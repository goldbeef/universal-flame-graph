// Package planner is the model planner (DESIGN §9.5): it turns a natural-language description into
// a recording plan: a builtin graph, a recipe, or a ProbeSpec.
//
// The model only submits plans (through the submit_plan tool) and never writes BPF code. It looks
// up the real environment of this machine with read-only tools (kernel functions, tracepoints, BTF
// signatures, ELF symbols, the recipe library); submitted specs go through the same checks as
// hand-written ones (spec.Parse + Env.Check), and failures go back to the model to retry. Messages
// are redacted first: the host name and user names in paths become placeholders, which are restored
// in what the model submits.
package planner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"ufg/internal/recipe"
	"ufg/internal/spec"
)

// Chatter is the chat interface, implemented by *Client; tests can replace it.
type Chatter interface {
	Chat(ctx context.Context, msgs []Message, tools []ToolDef) (Message, string, Usage, error)
}

// Request is one planning request.
type Request struct {
	Description string
	PID         uint32 // the target process; 0 for the whole system
	Kernel      string // kernel release (uname -r)
	Arch        string // GOARCH
	BTF         bool   // whether /sys/kernel/btf/vmlinux exists
	Root        bool
}

// Plan is the result of planning, one of three kinds (Kind):
//
//	builtin  a builtin flame graph: Builtin is the type, Args record's arguments (the type first)
//	recipe   a recipe: Recipe, Params; Spec is the expanded spec of probe-based recipes, and recipes
//	         that are builtin graphs set Builtin/Args as above
//	spec     custom probes: Spec, SpecYAML
type Plan struct {
	Kind      string
	Builtin   string
	Args      []string
	Recipe    string
	Params    map[string]string
	Spec      *spec.ProbeSpec
	SpecYAML  string // kind spec: the spec text the model submitted (placeholders restored) that passed the checks
	Rationale string
	// PID is the process the model chose to record, from the description or a change request, when
	// ufg plan was started without --pid (with --pid, -p comes from the command line and this is 0).
	// RecordArgs adds it as -p.
	PID      uint32
	Warnings []spec.Finding // warnings from the environment check (errors go back to the model, never here)
	Source   string         // "llm:<model>"
	Usage    Usage          // tokens so far
	Rounds   int            // model calls
}

// LLMPlanner drives the loop between the model and the tools.
type LLMPlanner struct {
	Chat  Chatter
	Model string // only for Plan.Source
	Tools *Tools
	// MaxRounds caps the model calls; MaxInvalid caps submissions that fail the checks (DESIGN: 3).
	MaxRounds, MaxInvalid int
	// Trace, when set, receives every message sent (after redaction), for --show-prompt.
	Trace func(Message)
	// Progress, when set, receives each round's progress: waiting for the model, the reply (time,
	// tokens, tools called), tools done. A reasoning model often takes ten seconds to a minute per
	// round, which looks like a hang without progress.
	Progress func(ProgressEvent)
	// Redactor defaults to DefaultRedactor() when nil.
	Redactor *Redactor
	// Ask, when set, makes the session interactive: the model may ask the user questions with
	// ask_user (or in plain text), and Ask gets the answer; options may be empty.
	Ask func(question string, options []string) (string, error)
}

// ErrNoPlan means the model gave no plan (e.g. it found the description too vague); Error() includes
// the model's explanation.
var ErrNoPlan = errors.New("the model did not submit a plan")

const systemPrompt = `You plan eBPF profiling sessions for ufg, a flame graph tool. The user describes a performance problem; you answer with a plan by calling submit_plan. ufg records a stack at each event and draws a flame graph whose width is the chosen value.

A plan is one of three kinds; prefer the simplest that answers the question:
- builtin: one of ufg's builtin flame graphs, with optional flags. These are purpose-built and cheap:
%s- recipe: a ready-made probe spec for a common problem (search_recipes / get_recipe), with optional params.
- spec: custom probes as a ProbeSpec, when neither fits.

Work in this order:
1. Call search_recipes first. If a recipe answers the question, submit kind recipe with its name (and params only where the user asked for something specific). If a builtin graph answers it, submit kind builtin.
2. Otherwise find real probe points on THIS machine with the list_* and get_* tools. Never guess symbol names: every function, tracepoint and field you use must come from a tool result. Prefer tracepoints over kprobes (stable across kernels; kernel functions can be inlined), and kprobes over uprobes unless the question is about a user-space function.
3. Submit with submit_plan. If it comes back with errors, fix them and submit again.
The process (-p), duration (-d) and output (-o) come from the user's command line; do not put them in the plan.

ProbeSpec reference (apiVersion ufg/v1; unknown keys are errors):
apiVersion: ufg/v1
name: short-kebab-name
title: "one line shown on the graph"
probes:                      # 1 to 16 probes; each gets its own root [probe:NAME] in the graph
  - name: fsync
    entry: kprobe:vfs_fsync_range          # probe point
    exit:  kretprobe:vfs_fsync_range       # only with mode latency
    match: [dev, sector]                   # optional, latency only: pair entry/exit by equal values instead of by thread
value: {mode: latency}       # count | latency | arg (arg: N, 1-6) | retval | field (field: NAME)
unit: bytes                  # optional; default from the mode
stack: user+kernel           # user | kernel | user+kernel
filter: {min: 1ms, max: 2s, comm: "thread-name"}   # optional; min/max are durations for latency, integers otherwise
sampling: {every: 10}        # optional; count mode only (perf probes: the period; or freq: 99)
palette: io                  # optional: hot | io | wakeup | offwake | mem

Probe points: kprobe:FUNC, kretprobe:FUNC, uprobe:PATH:SYM, uretprobe:PATH:SYM, tracepoint:CAT:NAME, usdt:PATH:PROVIDER:NAME, perf:sw:EVENT, perf:hw:EVENT. PATH is an absolute path, a library name such as libc, or pid:N.
Rules: mode arg needs a kprobe or uprobe entry (argN from get_function_signature); retval needs a kretprobe/uretprobe entry; field needs a tracepoint entry and an integer field; perf probes are count only; latency needs an exit: a kprobe entry pairs with kretprobe/kprobe/tracepoint, a uprobe or usdt entry with uretprobe/uprobe/usdt, a tracepoint entry with tracepoint/kprobe/kretprobe; usdt latency needs an explicit exit. Entry and exit pair by thread unless match is given (needed when the exit runs elsewhere, e.g. in an interrupt); match keys are tracepoint field names or argN, read by the same name on both sides.
Pitfalls: on newer kernels syscalls:sys_enter_* events that copy user buffers (e.g. sys_enter_write) miss most events in BPF; prefer sys_exit_*, raw_syscalls:sys_enter or a kprobe. pid/tid filtering comes from -p/-t on the command line (or submit_plan's pid), not from the spec.
The process, library and file paths you see may contain the placeholders <host> and $USER; keep them as they are in the spec.`

// Plan runs one-shot planning: the model may call the lookup tools many times; the first plan that
// passes the checks ends it.
func (p *LLMPlanner) Plan(ctx context.Context, req Request) (*Plan, error) {
	return p.Start(req).Next(ctx)
}

// Session is one planning conversation. In interactive mode (LLMPlanner.Ask set) the model may ask the
// user questions first; after a plan, the user may ask for changes (Revise) or edit it by hand
// (Check + Edited), and the conversation continues in the same context.
type Session struct {
	p    *LLMPlanner
	req  Request
	red  *Redactor
	msgs []Message
	sent int
	note string // to tell the model before the next user message (e.g. the user edited the spec)
	// pid is the target process: --pid, or the pid of the last plan the model submitted (0: the
	// whole system). Spec checks and the lookup tools use it.
	pid   uint32
	usage Usage
	calls int
}

const interactivePrompt = `

This is an interactive session: the user is at a terminal.
- If the description is ambiguous in a way that changes which probes to use (which process, which operation, which kind of latency), call ask_user with one short question and a few options. Ask at most two questions before the first plan; prefer finding facts with the tools over asking.
- After submit_plan is accepted, the user reviews the plan and may ask for changes (another probe type, other probe points, a different value or filter). Then revise the spec and call submit_plan again with the complete new spec.
- The user may also accept a plan and go on: change it further, or describe another problem. Each time, call submit_plan with a complete plan.`

// Start starts a planning conversation.
func (p *LLMPlanner) Start(req Request) *Session {
	red := p.Redactor
	if red == nil {
		red = DefaultRedactor()
	}
	sys := fmt.Sprintf(systemPrompt, builtinReference())
	if p.Ask != nil {
		sys += interactivePrompt
	}
	return &Session{p: p, req: req, red: red, pid: req.PID, msgs: []Message{
		{Role: "system", Content: sys},
		{Role: "user", Content: red.Redact(userPrompt(req))},
	}}
}

// Usage returns the tokens and model calls of the conversation so far.
func (s *Session) Usage() (Usage, int) { return s.usage, s.calls }

// Revise adds the user's requested changes to the conversation; call Next for the revised plan.
func (s *Session) Revise(feedback string) {
	s.msgs = append(s.msgs, Message{Role: "user", Content: s.red.Redact(s.note +
		"The user reviewed the plan and asks for changes:\n" + strings.TrimSpace(feedback) +
		"\nRevise the spec accordingly and call submit_plan again with the complete spec.")})
	s.note = ""
}

// Edited records a spec the user edited by hand (already checked with Check); the next Revise tells
// the model to build on it.
func (s *Session) Edited(specYAML string) {
	s.note = "The user edited the plan by hand; the current spec is:\n" + specYAML + "\n\n"
}

// Accepted records that the user accepted the current plan (it was saved, and maybe recorded); the
// next message tells the model that what follows may change that plan or be a new problem.
func (s *Session) Accepted() {
	s.note += "The user accepted that plan (it was saved, and may have been recorded) and keeps planning: " +
		"the next request may change it or be a new problem.\n\n"
}

// Check checks a spec without the model (e.g. one the user edited) and returns a plan if it passes.
func (s *Session) Check(specYAML, rationale string) (*Plan, error) {
	sp, findings, errText := s.validate(specYAML, s.pid)
	if errText != "" {
		return nil, errors.New(strings.TrimSpace(errText))
	}
	return &Plan{Kind: KindSpec, Spec: sp, SpecYAML: specYAML, Rationale: rationale, Warnings: findings, PID: s.planPID(s.pid),
		Source: "llm:" + s.p.Model + " (edited by hand)", Usage: s.usage, Rounds: s.calls}, nil
}

// Next continues the conversation until the model submits a plan that passes the checks.
func (s *Session) Next(ctx context.Context) (*Plan, error) {
	p := s.p
	maxRounds, maxInvalid := p.MaxRounds, p.MaxInvalid
	if maxRounds <= 0 {
		maxRounds = 25
	}
	if maxInvalid <= 0 {
		maxInvalid = 3
	}
	defs := p.Tools.Defs()
	if p.Ask != nil {
		defs = append(defs, askUserDef)
	}
	invalid, nudged := 0, false
	progress := func(round int, e ProgressEvent) {
		if p.Progress != nil {
			e.Round = round
			p.Progress(e)
		}
	}
	for rounds := 0; rounds < maxRounds; rounds++ {
		s.flush()
		round := s.calls + 1
		progress(round, ProgressEvent{Phase: PhaseWaiting})
		start := time.Now()
		reply, finish, usage, err := p.Chat.Chat(ctx, s.msgs, defs)
		if err == nil {
			progress(round, ProgressEvent{Phase: PhaseReply, Elapsed: time.Since(start), Usage: usage, Calls: s.describeCalls(reply)})
		} else {
			progress(round, ProgressEvent{Phase: PhaseFailed, Elapsed: time.Since(start)})
		}
		s.calls++
		s.usage.Prompt += usage.Prompt
		s.usage.Completion += usage.Completion
		if err != nil {
			return nil, err
		}
		if finish == "length" {
			return nil, errors.New("the model's reply was cut off (finish_reason length)")
		}
		reply.Role = "assistant"
		s.msgs = append(s.msgs, reply)
		s.sent = len(s.msgs) // the model's own replies do not count as "sent"
		if len(reply.ToolCalls) == 0 {
			text := strings.TrimSpace(reply.Content)
			if p.Ask != nil && text != "" {
				// interactive: the model asked or explained in plain text; let the user answer
				answer, err := p.Ask(s.red.Restore(text), nil)
				if err != nil {
					return nil, err
				}
				s.msgs = append(s.msgs, Message{Role: "user", Content: s.red.Redact(answer)})
				continue
			}
			// the model answered without submitting a plan: remind it once, then hand its explanation to the user
			if nudged {
				return nil, fmt.Errorf("%w: %s", ErrNoPlan, text)
			}
			nudged = true
			s.msgs = append(s.msgs, Message{Role: "user", Content: "Please call submit_plan with a ProbeSpec. If the description is too vague to plan, submit the most likely useful spec and say what you assumed in the rationale."})
			continue
		}
		// every tool call needs a reply (the conversation may go on), so handle all of this round's calls first
		var accepted *Plan
		var lastErr string
		var toolTime time.Duration
		for _, call := range reply.ToolCalls {
			var result string
			switch call.Function.Name {
			case submitTool:
				if accepted != nil {
					result = "ignored: a plan from this turn was already accepted"
					break
				}
				plan, errText := s.submit(call.Function.Arguments)
				if plan != nil {
					accepted = plan
					result = "accepted"
					if p.Ask != nil {
						result += "; it is shown to the user, who may ask for changes"
					}
					break
				}
				invalid++
				lastErr, result = errText, errText
			case askUserTool:
				if p.Ask == nil {
					result = "error: ask_user is not available"
					break
				}
				var a struct {
					Question string   `json:"question"`
					Options  []string `json:"options"`
				}
				if err := json.Unmarshal([]byte(call.Function.Arguments), &a); err != nil {
					result = "invalid JSON arguments: " + err.Error()
					break
				}
				for i := range a.Options {
					a.Options[i] = s.red.Restore(a.Options[i])
				}
				answer, err := p.Ask(s.red.Restore(a.Question), a.Options)
				if err != nil {
					return nil, err
				}
				result = "The user answered: " + s.red.Redact(answer)
			default:
				t0 := time.Now()
				tools := p.Tools
				if s.pid != s.req.PID { // the model chose the process: look things up in it
					t := *p.Tools
					t.PID = s.pid
					tools = &t
				}
				out, _ := tools.Run(call.Function.Name, call.Function.Arguments)
				toolTime += time.Since(t0)
				result = s.red.Redact(out)
			}
			s.msgs = append(s.msgs, Message{Role: "tool", ToolCallID: call.ID, Content: result})
		}
		if toolTime > 0 {
			progress(round, ProgressEvent{Phase: PhaseTools, Elapsed: toolTime})
		}
		if accepted != nil {
			accepted.Usage, accepted.Rounds = s.usage, s.calls
			return accepted, nil
		}
		if invalid >= maxInvalid {
			return nil, fmt.Errorf("the model's spec failed validation %d times; last errors:\n%s", invalid, lastErr)
		}
	}
	return nil, fmt.Errorf("no valid plan after %d model calls", maxRounds)
}

// flush hands the messages not yet sent to Trace (--show-prompt).
func (s *Session) flush() {
	if s.p.Trace != nil {
		for _, m := range s.msgs[s.sent:] {
			s.p.Trace(m)
		}
	}
	s.sent = len(s.msgs)
}

// submit checks a plan the model submitted: it returns the plan, or an error text for the model.
func (s *Session) submit(argsJSON string) (*Plan, string) {
	var a struct {
		Kind      string            `json:"kind"`
		Builtin   string            `json:"builtin"`
		Flags     map[string]string `json:"flags"`
		Recipe    string            `json:"recipe"`
		Params    map[string]string `json:"params"`
		SpecYAML  string            `json:"spec_yaml"`
		Rationale string            `json:"rationale"`
		PID       json.RawMessage   `json:"pid"`
	}
	if err := json.Unmarshal([]byte(argsJSON), &a); err != nil {
		return nil, "invalid JSON arguments: " + err.Error()
	}
	pid, errText := s.targetPID(a.PID)
	if errText != "" {
		return nil, s.red.Redact(errText)
	}
	if a.Kind == "" && a.SpecYAML != "" {
		a.Kind = KindSpec
	}
	rationale := s.red.Restore(strings.TrimSpace(a.Rationale))
	restore := func(m map[string]string) map[string]string {
		out := make(map[string]string, len(m))
		for k, v := range m {
			out[k] = s.red.Restore(v)
		}
		return out
	}
	var plan *Plan
	switch a.Kind {
	case KindBuiltin:
		args, err := builtinArgs(a.Builtin, restore(a.Flags))
		if err != nil {
			return nil, s.red.Redact("the plan is invalid; fix it and submit again: " + err.Error())
		}
		plan = &Plan{Kind: KindBuiltin, Builtin: a.Builtin, Args: args}
	case KindRecipe:
		p, errText := s.recipePlan(a.Recipe, restore(a.Params), pid)
		if errText != "" {
			return nil, s.red.Redact(errText)
		}
		plan = p
	case KindSpec:
		y := s.red.Restore(a.SpecYAML)
		sp, findings, errText := s.validate(y, pid)
		if errText != "" {
			return nil, s.red.Redact(errText)
		}
		plan = &Plan{Kind: KindSpec, Spec: sp, SpecYAML: y, Warnings: findings}
	default:
		return nil, fmt.Sprintf("kind %q: want builtin, recipe or spec", a.Kind)
	}
	plan.Rationale, plan.Source = rationale, "llm:"+s.p.Model
	plan.PID = s.planPID(pid)
	s.pid = pid
	return plan, ""
}

// targetPID reads submit_plan's pid (a number, or a string of digits; absent or 0 for none) and
// returns the process the plan records: --pid when it was given, else the model's pid, which must
// be a running process. A pid other than --pid is an error text for the model.
func (s *Session) targetPID(raw json.RawMessage) (uint32, string) {
	v := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if v == "" || v == "null" || v == "0" {
		return s.req.PID, ""
	}
	n, err := strconv.ParseUint(v, 10, 32)
	if err != nil || n == 0 {
		return 0, fmt.Sprintf("pid %s: want a process id, a positive integer", v)
	}
	pid := uint32(n)
	switch {
	case s.req.PID != 0 && pid != s.req.PID:
		return 0, fmt.Sprintf("the target is fixed to process %d (by --pid, or named in the description); leave pid out (to look at process %d, the user must restart ufg plan with --pid %d)", s.req.PID, pid, pid)
	case s.req.PID == 0:
		if _, err := os.Stat(filepath.Join(s.p.Tools.Env.ProcRoot, strconv.Itoa(int(pid)))); err != nil {
			return 0, fmt.Sprintf("there is no process %d on this machine; ask the user for the right pid, or leave pid out to record the whole system", pid)
		}
	}
	return pid, ""
}

// planPID is the Plan.PID for a target process: 0 when it is --pid (the command line already has -p).
func (s *Session) planPID(pid uint32) uint32 {
	if pid == s.req.PID {
		return 0
	}
	return pid
}

// recipePlan checks a recipe and its params: kernel version, params, and for probe-based recipes the
// expanded spec against this machine.
func (s *Session) recipePlan(name string, params map[string]string, pid uint32) (*Plan, string) {
	r, err := recipe.Get(name)
	if err != nil {
		return nil, "the plan is invalid; fix it and submit again: " + err.Error()
	}
	if s.req.Kernel != "" {
		if err := r.CheckKernel(s.req.Kernel); err != nil {
			return nil, "this recipe does not fit this machine: " + err.Error()
		}
	}
	p, err := RecipePlan(r, params, "")
	if err != nil {
		return nil, "the plan is invalid; fix it and submit again: " + err.Error()
	}
	if p.Spec != nil {
		findings := s.p.Tools.Env.Check(p.Spec, pid)
		if spec.HasErrors(findings) {
			var b strings.Builder
			b.WriteString("recipe " + name + " does not fit this machine:\n")
			for _, f := range findings {
				b.WriteString(f.String() + "\n")
			}
			return nil, b.String()
		}
		p.Warnings = findings
	}
	return p, ""
}

// SeedRecipe makes a recipe plan obtained without the model (by keyword) the starting point of the
// conversation: the next change request mentions it.
func (s *Session) SeedRecipe(p *Plan, summary string) {
	s.note = fmt.Sprintf("ufg's keyword matcher picked recipe %s (%s) without asking you; the user reviewed it.\n\n", p.Recipe, summary)
}

// CheckRecipe checks a recipe plan without the model (e.g. a keyword-matched recipe).
func (s *Session) CheckRecipe(name string, params map[string]string, rationale string) (*Plan, error) {
	p, errText := s.recipePlan(name, params, s.pid)
	if errText != "" {
		return nil, errors.New(strings.TrimSpace(errText))
	}
	p.Rationale, p.Source, p.PID = rationale, "recipe", s.planPID(s.pid)
	return p, nil
}

// validate parses a spec and checks it against this machine, returning an error text (not redacted).
func (s *Session) validate(y string, pid uint32) (*spec.ProbeSpec, []spec.Finding, string) {
	sp, err := spec.Parse([]byte(y))
	if err != nil {
		return nil, nil, "the spec is invalid; fix it and submit again:\n" + err.Error()
	}
	findings := s.p.Tools.Env.Check(sp, pid)
	if spec.HasErrors(findings) {
		var b strings.Builder
		b.WriteString("the spec does not fit this machine; fix it and submit again:\n")
		for _, f := range findings {
			b.WriteString(f.String() + "\n")
		}
		return nil, nil, b.String()
	}
	return sp, findings, ""
}

func userPrompt(req Request) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Problem description: %s\n\nMachine: Linux %s, %s", req.Description, req.Kernel, req.Arch)
	if req.BTF {
		b.WriteString(", kernel BTF available")
	}
	if !req.Root {
		b.WriteString(", ufg is NOT running as root (it will need root to record)")
	}
	if req.PID != 0 {
		fmt.Fprintf(&b, "\nTarget: process %d, fixed by --pid (recording is limited to it with -p; list_process_libs shows its libraries; leave pid out of submit_plan)", req.PID)
	} else {
		b.WriteString("\nTarget: the whole system (no --pid given). If the user names one process to look at, by its pid (here or in a later change request), set pid in submit_plan: ufg then records only that process. ufg cannot find a pid by program name; ask the user for it")
	}
	return b.String()
}

// NewRequest fills in a request with this machine's environment.
func NewRequest(desc string, pid uint32) Request {
	r := Request{Description: desc, PID: pid, Arch: runtime.GOARCH, Root: os.Geteuid() == 0}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		r.Kernel = strings.TrimSpace(string(b))
	}
	_, err := os.Stat("/sys/kernel/btf/vmlinux")
	r.BTF = err == nil
	return r
}

// Redactor replaces the host name and user names in text sent to the model with placeholders, and
// restores them in the model's output.
type Redactor struct {
	pairs [][2]string // {real value, placeholder}, longest real value first
}

// DefaultRedactor redacts this machine's host name and the current user (and SUDO_USER).
func DefaultRedactor() *Redactor {
	var r Redactor
	if h, err := os.Hostname(); err == nil {
		r.Add(h, "<host>")
	}
	for _, name := range []string{os.Getenv("SUDO_USER"), currentUser()} {
		if name != "" && name != "root" {
			for _, dir := range []string{"/home/", "/Users/"} {
				r.Add(dir+name+"/", dir+"$USER/")
			}
		}
	}
	return &r
}

func currentUser() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

// Add adds a replacement; values shorter than 3 characters are skipped so ordinary words survive.
func (r *Redactor) Add(real, placeholder string) {
	if len(real) < 3 {
		return
	}
	for _, p := range r.pairs {
		if p[0] == real {
			return
		}
	}
	r.pairs = append(r.pairs, [2]string{real, placeholder})
	for i := len(r.pairs) - 1; i > 0 && len(r.pairs[i][0]) > len(r.pairs[i-1][0]); i-- {
		r.pairs[i], r.pairs[i-1] = r.pairs[i-1], r.pairs[i]
	}
}

// Redact replaces real values with placeholders.
func (r *Redactor) Redact(s string) string {
	for _, p := range r.pairs {
		s = strings.ReplaceAll(s, p[0], p[1])
	}
	return s
}

// Restore replaces placeholders with the real values.
func (r *Redactor) Restore(s string) string {
	for _, p := range r.pairs {
		s = strings.ReplaceAll(s, p[1], p[0])
	}
	return s
}

// Phases of progress events.
const (
	PhaseWaiting = "waiting" // started waiting for the model
	PhaseReply   = "reply"   // the model replied
	PhaseFailed  = "failed"  // the call failed (the error is returned separately)
	PhaseTools   = "tools"   // this round's tools are done
)

// ProgressEvent is the progress of a planning round (see LLMPlanner.Progress).
type ProgressEvent struct {
	Round   int // which model call, from 1
	Phase   string
	Elapsed time.Duration // reply / failed: time waiting for the model; tools: time running the tools
	Usage   Usage         // reply: tokens of this call
	Calls   []string      // reply: the tools the model called (name and short arguments); "(text)" for a text reply
}

// describeCalls describes the tool calls of a reply briefly, for progress (placeholders restored).
func (s *Session) describeCalls(reply Message) []string {
	if len(reply.ToolCalls) == 0 {
		return []string{"(text)"}
	}
	var out []string
	for _, c := range reply.ToolCalls {
		args := s.red.Restore(c.Function.Arguments)
		if c.Function.Name == submitTool {
			var a struct {
				Kind, Builtin, Recipe string
			}
			_ = json.Unmarshal([]byte(c.Function.Arguments), &a)
			args = strings.TrimSpace(a.Kind + " " + a.Builtin + a.Recipe)
		} else {
			var m map[string]any
			if json.Unmarshal([]byte(args), &m) == nil {
				var parts []string
				for _, k := range sortedKeys(m) {
					parts = append(parts, fmt.Sprintf("%v", m[k]))
				}
				args = strings.Join(parts, ", ")
			}
		}
		if r := []rune(args); len(r) > 50 {
			args = string(r[:49]) + "…"
		}
		out = append(out, c.Function.Name+"("+args+")")
	}
	return out
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
