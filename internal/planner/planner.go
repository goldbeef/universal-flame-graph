// Package planner 是大模型规划器（DESIGN §9.5）：把一句自然语言描述翻译成 ProbeSpec。
//
// 模型只输出 ProbeSpec（经 submit_plan 工具），绝不生成 BPF 代码；它通过只读工具查询本机的
// 真实环境（内核函数、tracepoint、BTF 签名、ELF 符号、配方库），提交的 spec 走与手写 spec
// 相同的校验（spec.Parse + Env.Check），失败时把错误回传给模型重试。发送的内容先脱敏：
// 主机名与路径中的用户名换成占位符，模型提交的 spec 再换回来。
package planner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"runtime"
	"sort"
	"strings"
	"time"

	"ufg/internal/recipe"
	"ufg/internal/spec"
)

// Chatter 是对话接口，由 *Client 实现；测试中可替换。
type Chatter interface {
	Chat(ctx context.Context, msgs []Message, tools []ToolDef) (Message, string, Usage, error)
}

// Request 是一次规划请求。
type Request struct {
	Description string
	PID         uint32 // 目标进程，0 表示全系统
	Kernel      string // 内核版本（uname -r）
	Arch        string // GOARCH
	BTF         bool   // /sys/kernel/btf/vmlinux 是否存在
	Root        bool
}

// Plan 是规划结果，三种形式之一（Kind）：
//
//	builtin  内置火焰图：Builtin 是类型，Args 是 record 参数（类型在前）
//	recipe   配方：Recipe、Params；基于探针的配方 Spec 是展开后的 spec，指向内置图的配方 Builtin/Args 同上
//	spec     自定义探针：Spec、SpecYAML
type Plan struct {
	Kind      string
	Builtin   string
	Args      []string
	Recipe    string
	Params    map[string]string
	Spec      *spec.ProbeSpec
	SpecYAML  string // kind spec：模型提交（已换回脱敏占位符）并通过校验的 spec 原文
	Rationale string
	Warnings  []spec.Finding // 环境检查的警告（错误会被退回模型，不会出现在这里）
	Source    string         // "llm:<model>"
	Usage     Usage          // 累计 token
	Rounds    int            // 模型调用次数
}

// LLMPlanner 驱动模型与工具的循环。
type LLMPlanner struct {
	Chat  Chatter
	Model string // 只用于 Plan.Source
	Tools *Tools
	// MaxRounds 是模型调用次数上限；MaxInvalid 是提交未通过校验的次数上限（DESIGN：最多 3 轮）。
	MaxRounds, MaxInvalid int
	// Trace 非空时收到每条发出的消息（脱敏后），用于 --show-prompt。
	Trace func(Message)
	// Progress 非空时收到每一轮的进度：开始等模型、模型回复了（耗时、token、调用了哪些工具）、
	// 工具执行完。推理模型一轮常要十几秒到一分钟，没有进度时看起来像卡住了。
	Progress func(ProgressEvent)
	// Redactor 为 nil 时用 DefaultRedactor()。
	Redactor *Redactor
	// Ask 非空时为交互模式：模型可以调用 ask_user 向用户提问（以及用文字提问），由 Ask 取得回答；
	// options 可以为空。
	Ask func(question string, options []string) (string, error)
}

// ErrNoPlan 表示模型没有给出方案（例如认为描述不足以规划）；Error() 带上模型的说明。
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
Pitfalls: on newer kernels syscalls:sys_enter_* events that copy user buffers (e.g. sys_enter_write) miss most events in BPF; prefer sys_exit_*, raw_syscalls:sys_enter or a kprobe. pid/tid filtering comes from the command line (-p/-t), not from the spec.
The process, library and file paths you see may contain the placeholders <host> and $USER; keep them as they are in the spec.`

// Plan 运行一次性的规划：模型可以多次调用查询工具，交出第一份通过校验的方案即结束。
func (p *LLMPlanner) Plan(ctx context.Context, req Request) (*Plan, error) {
	return p.Start(req).Next(ctx)
}

// Session 是一次规划对话。交互模式（LLMPlanner.Ask 非空）下，模型可以先向用户提问；
// 交出方案后用户可以提修改意见（Revise）或手工编辑（Check + Edited），对话在同一上下文中继续。
type Session struct {
	p     *LLMPlanner
	req   Request
	red   *Redactor
	msgs  []Message
	sent  int
	note  string // 下一条用户消息之前要告诉模型的事（例如用户手工改过 spec）
	usage Usage
	calls int
}

const interactivePrompt = `

This is an interactive session: the user is at a terminal.
- If the description is ambiguous in a way that changes which probes to use (which process, which operation, which kind of latency), call ask_user with one short question and a few options. Ask at most two questions before the first plan; prefer finding facts with the tools over asking.
- After submit_plan is accepted, the user reviews the plan and may ask for changes (another probe type, other probe points, a different value or filter). Then revise the spec and call submit_plan again with the complete new spec.`

// Start 开始一次规划对话。
func (p *LLMPlanner) Start(req Request) *Session {
	red := p.Redactor
	if red == nil {
		red = DefaultRedactor()
	}
	sys := fmt.Sprintf(systemPrompt, builtinReference())
	if p.Ask != nil {
		sys += interactivePrompt
	}
	return &Session{p: p, req: req, red: red, msgs: []Message{
		{Role: "system", Content: sys},
		{Role: "user", Content: red.Redact(userPrompt(req))},
	}}
}

// Usage 返回本次对话累计的 token 与模型调用次数。
func (s *Session) Usage() (Usage, int) { return s.usage, s.calls }

// Revise 把用户对方案的修改意见加入对话；之后调用 Next 得到修改后的方案。
func (s *Session) Revise(feedback string) {
	s.msgs = append(s.msgs, Message{Role: "user", Content: s.red.Redact(s.note +
		"The user reviewed the plan and asks for changes:\n" + strings.TrimSpace(feedback) +
		"\nRevise the spec accordingly and call submit_plan again with the complete spec.")})
	s.note = ""
}

// Edited 记下用户手工改过的 spec（已用 Check 校验过）；在下一次 Revise 时告诉模型，修改在它的基础上进行。
func (s *Session) Edited(specYAML string) {
	s.note = "The user edited the plan by hand; the current spec is:\n" + specYAML + "\n\n"
}

// Check 不经过模型，校验一份 spec（例如用户手工编辑的），通过时返回方案。
func (s *Session) Check(specYAML, rationale string) (*Plan, error) {
	sp, findings, errText := s.validate(specYAML)
	if errText != "" {
		return nil, errors.New(strings.TrimSpace(errText))
	}
	return &Plan{Kind: KindSpec, Spec: sp, SpecYAML: specYAML, Rationale: rationale, Warnings: findings,
		Source: "llm:" + s.p.Model + " (edited by hand)", Usage: s.usage, Rounds: s.calls}, nil
}

// Next 让对话继续，直到模型交出一份通过校验的方案。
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
		s.sent = len(s.msgs) // 模型自己的回复不算「发送」
		if len(reply.ToolCalls) == 0 {
			text := strings.TrimSpace(reply.Content)
			if p.Ask != nil && text != "" {
				// 交互模式：模型用文字提问或说明，交给用户回答
				answer, err := p.Ask(s.red.Restore(text), nil)
				if err != nil {
					return nil, err
				}
				s.msgs = append(s.msgs, Message{Role: "user", Content: s.red.Redact(answer)})
				continue
			}
			// 模型直接回答而没有提交方案：提醒一次，再不提交就把它的说明交给用户。
			if nudged {
				return nil, fmt.Errorf("%w: %s", ErrNoPlan, text)
			}
			nudged = true
			s.msgs = append(s.msgs, Message{Role: "user", Content: "Please call submit_plan with a ProbeSpec. If the description is too vague to plan, submit the most likely useful spec and say what you assumed in the rationale."})
			continue
		}
		// 每个工具调用都要有回复（对话之后还要继续），所以先处理完这一轮的全部调用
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
				out, _ := p.Tools.Run(call.Function.Name, call.Function.Arguments)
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

// flush 把尚未发出的消息交给 Trace（--show-prompt）。
func (s *Session) flush() {
	if s.p.Trace != nil {
		for _, m := range s.msgs[s.sent:] {
			s.p.Trace(m)
		}
	}
	s.sent = len(s.msgs)
}

// submit 校验模型提交的方案；通过时返回方案，否则返回给模型的错误说明。
func (s *Session) submit(argsJSON string) (*Plan, string) {
	var a struct {
		Kind      string            `json:"kind"`
		Builtin   string            `json:"builtin"`
		Flags     map[string]string `json:"flags"`
		Recipe    string            `json:"recipe"`
		Params    map[string]string `json:"params"`
		SpecYAML  string            `json:"spec_yaml"`
		Rationale string            `json:"rationale"`
	}
	if err := json.Unmarshal([]byte(argsJSON), &a); err != nil {
		return nil, "invalid JSON arguments: " + err.Error()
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
		p, errText := s.recipePlan(a.Recipe, restore(a.Params))
		if errText != "" {
			return nil, s.red.Redact(errText)
		}
		plan = p
	case KindSpec:
		y := s.red.Restore(a.SpecYAML)
		sp, findings, errText := s.validate(y)
		if errText != "" {
			return nil, s.red.Redact(errText)
		}
		plan = &Plan{Kind: KindSpec, Spec: sp, SpecYAML: y, Warnings: findings}
	default:
		return nil, fmt.Sprintf("kind %q: want builtin, recipe or spec", a.Kind)
	}
	plan.Rationale, plan.Source = rationale, "llm:"+s.p.Model
	return plan, ""
}

// recipePlan 校验配方与参数：内核版本、参数，基于探针的配方再按本机环境检查展开后的 spec。
func (s *Session) recipePlan(name string, params map[string]string) (*Plan, string) {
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
		findings := s.p.Tools.Env.Check(p.Spec, s.req.PID)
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

// SeedRecipe 把不经模型得到的配方方案（关键词匹配）作为对话的起点：之后的修改意见会带上它。
func (s *Session) SeedRecipe(p *Plan, summary string) {
	s.note = fmt.Sprintf("ufg's keyword matcher picked recipe %s (%s) without asking you; the user reviewed it.\n\n", p.Recipe, summary)
}

// CheckRecipe 不经过模型，校验一个配方方案（例如关键词匹配到的配方）。
func (s *Session) CheckRecipe(name string, params map[string]string, rationale string) (*Plan, error) {
	p, errText := s.recipePlan(name, params)
	if errText != "" {
		return nil, errors.New(strings.TrimSpace(errText))
	}
	p.Rationale, p.Source = rationale, "recipe"
	return p, nil
}

// validate 解析并按本机环境检查 spec；不通过时返回错误说明（未脱敏）。
func (s *Session) validate(y string) (*spec.ProbeSpec, []spec.Finding, string) {
	sp, err := spec.Parse([]byte(y))
	if err != nil {
		return nil, nil, "the spec is invalid; fix it and submit again:\n" + err.Error()
	}
	findings := s.p.Tools.Env.Check(sp, s.req.PID)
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
		fmt.Fprintf(&b, "\nTarget: process %d (recording is limited to it with -p; list_process_libs shows its libraries)", req.PID)
	} else {
		b.WriteString("\nTarget: the whole system (no --pid given)")
	}
	return b.String()
}

// NewRequest 按本机环境填好请求的环境信息。
func NewRequest(desc string, pid uint32) Request {
	r := Request{Description: desc, PID: pid, Arch: runtime.GOARCH, Root: os.Geteuid() == 0}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		r.Kernel = strings.TrimSpace(string(b))
	}
	_, err := os.Stat("/sys/kernel/btf/vmlinux")
	r.BTF = err == nil
	return r
}

// Redactor 把发送给模型的文本中的主机名与用户名换成占位符，并能把模型的输出换回来。
type Redactor struct {
	pairs [][2]string // {真实值, 占位符}，按真实值长度从长到短
}

// DefaultRedactor 用本机的主机名与当前用户名（以及 SUDO_USER）构造脱敏器。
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

// Add 增加一对替换；太短的值（少于 3 个字符）不替换，免得误伤普通单词。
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

// Redact 把真实值换成占位符。
func (r *Redactor) Redact(s string) string {
	for _, p := range r.pairs {
		s = strings.ReplaceAll(s, p[0], p[1])
	}
	return s
}

// Restore 把占位符换回真实值。
func (r *Redactor) Restore(s string) string {
	for _, p := range r.pairs {
		s = strings.ReplaceAll(s, p[1], p[0])
	}
	return s
}

// 进度事件的阶段。
const (
	PhaseWaiting = "waiting" // 开始等模型回复
	PhaseReply   = "reply"   // 模型回复了
	PhaseFailed  = "failed"  // 调用出错（错误另行返回）
	PhaseTools   = "tools"   // 这一轮的工具执行完
)

// ProgressEvent 是一轮规划的进度（见 LLMPlanner.Progress）。
type ProgressEvent struct {
	Round   int // 第几次调用模型，从 1 开始
	Phase   string
	Elapsed time.Duration // reply / failed：等模型的时间；tools：执行工具的时间
	Usage   Usage         // reply：这一次调用的 token
	Calls   []string      // reply：模型调用的工具（名字与简短参数）；回复文字时为 "(text)"
}

// describeCalls 把一次回复里的工具调用写成简短的说明，供进度显示（还原了脱敏占位符）。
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
