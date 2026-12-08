package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"ufg/internal/planner"
	"ufg/internal/recipe"
	"ufg/internal/spec"
)

// setFlag collects repeatable --set NAME=VALUE[,NAME=VALUE...].
type setFlag []string

func (s *setFlag) String() string     { return strings.Join(*s, ",") }
func (s *setFlag) Set(v string) error { *s = append(*s, v); return nil }

const recipesUsage = `Usage:
  ufg recipes                                  list all recipes
  ufg recipes search WORDS...                  find recipes by keywords (best match first)
  ufg recipes show NAME [--set NAME=VALUE,...] description, params and the expanded spec

Run a recipe with: sudo ufg record --recipe NAME [--set NAME=VALUE,...] [-p PID] [-d 30s] [-o out.svg]
Builtin recipes (cpu, page-faults, offcpu, wakeup, offwake) take their graph's flags instead of --set.
`

// runRecipes implements ufg recipes [search WORDS... | show NAME [--set ...]].
func runRecipes(args []string, w io.Writer) error {
	if len(args) == 0 {
		listRecipes(w, recipe.All(), nil)
		return nil
	}
	switch args[0] {
	case "-h", "-help", "--help", "help":
		fmt.Fprint(w, recipesUsage)
		return nil
	case "search":
		text := strings.Join(args[1:], " ")
		if text == "-h" || text == "--help" {
			fmt.Fprint(w, recipesUsage)
			return nil
		}
		if strings.TrimSpace(text) == "" {
			return errors.New("usage: ufg recipes search WORDS...")
		}
		cands := recipe.Search(text)
		if len(cands) == 0 {
			return fmt.Errorf("no recipe matches %q (see 'ufg recipes' for all)", text)
		}
		var rs []*recipe.Recipe
		matched := map[string][]string{}
		for _, c := range cands {
			rs = append(rs, c.Recipe)
			matched[c.Recipe.Name] = c.Matched
		}
		listRecipes(w, rs, matched)
		return nil
	case "show":
		fs := flag.NewFlagSet("recipes show", flag.ContinueOnError)
		var sets setFlag
		fs.Var(&sets, "set", "recipe parameters NAME=VALUE[,NAME=VALUE...] (repeatable)")
		if len(args) >= 2 && (args[1] == "-h" || args[1] == "--help") {
			fmt.Fprint(w, recipesUsage)
			return nil
		}
		if len(args) < 2 || strings.HasPrefix(args[1], "-") {
			return errors.New("usage: ufg recipes show NAME [--set NAME=VALUE,...]")
		}
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
		}
		r, err := recipe.Get(args[1])
		if err != nil {
			return err
		}
		if r.Builtin != "" && len(sets) > 0 { // as in record: builtin recipes take no params
			return builtinRecipeSetError(r)
		}
		set, err := recipe.ParseSet(sets)
		if err != nil {
			return err
		}
		return showRecipe(w, r, set)
	}
	return fmt.Errorf("unknown recipes command %q: want search or show (or nothing, to list; -h for help)", args[0])
}

func listRecipes(w io.Writer, rs []*recipe.Recipe, matched map[string][]string) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	// The summary goes last: tabwriter aligns by characters, and CJK characters are two columns wide,
	// so a summary in the middle would push the later columns out of line.
	fmt.Fprintln(tw, "NAME\tPARAMS\tSUMMARY")
	for _, r := range rs {
		params := strings.Join(r.ParamNames(), ",")
		if r.Builtin != "" {
			params = "(builtin " + r.Builtin + ")"
		}
		sum := r.Summary
		if m := matched[r.Name]; len(m) > 0 {
			sum += "  [" + strings.Join(m, ", ") + "]"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", r.Name, params, sum)
	}
	tw.Flush()
}

func showRecipe(w io.Writer, r *recipe.Recipe, set map[string]string) error {
	fmt.Fprintf(w, "%s — %s\n", r.Name, r.Summary)
	if r.Description != "" {
		fmt.Fprintf(w, "\n%s", indent(r.Description, "  "))
	}
	if r.Requires.Kernel != "" || r.Requires.Note != "" {
		fmt.Fprintln(w, "\nRequires:")
		if r.Requires.Kernel != "" {
			fmt.Fprintf(w, "  Linux %s or later\n", r.Requires.Kernel)
		}
		if r.Requires.Note != "" {
			fmt.Fprintf(w, "  %s\n", r.Requires.Note)
		}
	}
	if r.Builtin != "" {
		fmt.Fprintf(w, "\nBuiltin flame graph: ufg record %s [flags]  (same as ufg record --recipe %s)\n", r.Builtin, r.Name)
		return nil
	}
	if len(r.Params) > 0 {
		fmt.Fprintln(w, "\nParams (--set NAME=VALUE):")
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for _, n := range r.ParamNames() {
			p := r.Params[n]
			fmt.Fprintf(tw, "  %s\t%s\tdefault %s\t%s\n", n, p.Type, p.Default, p.Help)
		}
		tw.Flush()
	}
	text, err := r.SpecYAML(set)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "\nSpec (save it and run with ufg record -f FILE to customize):\n---\n%s", text)
	return nil
}

func indent(s, prefix string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		if l != "" {
			lines[i] = prefix + l
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

// runPlan implements ufg plan [flags] DESCRIPTION [record flags...]: it turns a description into a
// recording plan. It matches recipes by keyword first (no model needed); when nothing clearly
// matches and --llm is given, a model plans it (internal/planner, an OpenAI-compatible API;
// OPENAI_BASE_URL may point at a local or self-hosted server). The plan is saved, then recorded
// once confirmed.
func runPlan(args []string) error {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	run := fs.Bool("run", false, "record right away with the plan (asks for confirmation unless --yes)")
	yes := fs.Bool("yes", false, "with --run: do not ask before attaching an LLM-made plan")
	interactive := fs.Bool("i", false, "review the plan before recording: accept it, ask for changes (with --llm cloud, over several rounds), edit it, or quit; on by default at a terminal, -i=false turns it off")
	llm := fs.String("llm", "off", "off: recipes only; cloud: let a model plan when no recipe matches (OpenAI by default; set OPENAI_BASE_URL for a local or self-hosted OpenAI-compatible server, e.g. http://127.0.0.1:11434/v1)")
	effort := fs.String("llm-effort", "", effortHelp)
	model := fs.String("llm-model", "", "model name (default: $UFG_LLM_MODEL; else "+planner.DefaultModel+" on OpenAI, or the only model of a self-hosted server)")
	showPrompt := fs.Bool("show-prompt", false, "print every message sent to the model (after redaction)")
	pid := fs.Uint("pid", 0, "the process the problem is about (the model can list its libraries; --run records only it)")
	out := fs.String("o", "", "where to save an LLM-made plan (default plan-<time>.yaml)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), `Usage: ufg plan [flags] "DESCRIPTION" [record flags...]`)
		fmt.Fprintln(fs.Output(), `  No DESCRIPTION (or "" or -): read it from the terminal (one line) or from stdin (all of it)`)
		fmt.Fprintln(fs.Output(), `  e.g. ufg plan "who is triggering TCP retransmits"`)
		fmt.Fprintln(fs.Output(), `       ufg plan --llm cloud                             # type the description at the prompt`)
		fmt.Fprintln(fs.Output(), `       cat issue.txt | ufg plan --llm cloud --pid 1234 -   # an issue or alert text as the description`)
		fmt.Fprintln(fs.Output(), `       ufg plan --llm cloud --pid 1234 "writing logs sometimes stalls for hundreds of ms"`)
		fmt.Fprintln(fs.Output(), `       OPENAI_BASE_URL=http://127.0.0.1:11434/v1 ufg plan --llm cloud "who keeps opening files"   # a local model`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	// No description (or "" / -): read it from the terminal or stdin, see readDescription
	var text string
	var rest []string
	if fs.NArg() > 0 {
		text, rest = strings.TrimSpace(fs.Arg(0)), fs.Args()[1:]
	}
	// plan's own flags go before the description; arguments after it go to record as they are.
	for _, a := range rest {
		name := strings.TrimLeft(strings.SplitN(a, "=", 2)[0], "-")
		if strings.HasPrefix(a, "-") && fs.Lookup(name) != nil && name != "o" {
			return fmt.Errorf("put plan flags such as %s before the description (arguments after it go to ufg record)", a)
		}
	}
	switch *llm {
	case "off", "cloud":
	default:
		return fmt.Errorf("--llm %q: want off or cloud (for a local model, use cloud with OPENAI_BASE_URL pointing at it)", *llm)
	}
	// At a terminal the plan is reviewed before recording unless -i=false; -i on a non-terminal is an
	// error (in planWithLLM), so scripts and pipes keep printing the command.
	review := *interactive || (isTerminal(os.Stdin) && !flagSet(fs, "i"))
	llmC := llmChoice{model: *model, effort: *effort, off: *llm == "off"}
	if text == "" || text == "-" {
		var err error
		if text, err = readDescription(stdin, isTerminal(os.Stdin), os.Stderr); err != nil {
			return err
		}
	}
	// a pid named in the description ("oncpu for pid 1234") is the target when --pid is not given,
	// for the recipe matcher and the model alike
	if *pid == 0 && !hasTargetFlag(rest) {
		n, err := pidFromDescription(text, "/proc")
		if err != nil {
			return err
		}
		if n != 0 {
			*pid = uint(n)
			fmt.Fprintf(os.Stderr, "(target: process %d, named in the description; --pid sets it explicitly)\n", n)
		}
	}
	if *pid != 0 {
		rest = append([]string{"-p", strconv.FormatUint(uint64(*pid), 10)}, rest...)
	}

	p := recipe.PlanFor(text)
	if len(p.Ignored) > 0 {
		fmt.Fprintf(os.Stderr, "(not matching recipes against the negated %s)\n", quoteAll(p.Ignored))
	}
	if p.Chosen != nil {
		r := p.Chosen.Recipe
		cmd := append([]string{"--recipe", r.Name}, rest...)
		if review {
			// the recipe is the first plan, to accept or change (only changes call the model)
			return planWithLLM(text, rest, uint32(*pid), llmC, *out, *showPrompt, *run, *yes, true, r, p.Chosen.Matched)
		}
		fmt.Fprintf(os.Stderr, "Plan: %s — %s  [matched: %s]\n", r.Name, r.Summary, strings.Join(p.Chosen.Matched, ", "))
		if len(r.Params) > 0 {
			fmt.Fprintf(os.Stderr, "  params: %s (ufg recipes show %s)\n", strings.Join(r.ParamNames(), ", "), r.Name)
		}
		if !*run {
			def := ""
			if rp, err := planner.RecipePlan(r, nil, ""); err == nil {
				def = rp.OutputName()
			}
			_, err := offerRecord(cmd, def)
			return err
		}
		return runRecord(cmd)
	}
	if *llm == "off" {
		if len(p.Candidates) == 0 {
			fmt.Fprintf(os.Stderr, "No recipe matches %q. Add --llm cloud to let a model plan it, see 'ufg recipes', or write a probe spec (ufg probe ls ...).\n", text)
			return errors.New("no plan")
		}
		fmt.Fprintf(os.Stderr, "%q could mean several things; pick one (or add --llm cloud to let a model decide):\n", text)
		for _, c := range p.Candidates {
			fmt.Fprintf(os.Stderr, "  ufg record --recipe %-18s # %s  [%s]\n", c.Recipe.Name, c.Recipe.Summary, strings.Join(c.Matched, ", "))
		}
		return errors.New("ambiguous description")
	}
	return planWithLLM(text, rest, uint32(*pid), llmC, *out, *showPrompt, *run, *yes, review, nil, nil)
}

// descPID matches a pid named in a description: "pid 1234", "PID=1234", "pid:1234", "pid#1234".
var descPID = regexp.MustCompile(`(?i)\bpid\s*[=:#]?\s*(\d+)\b`)

// pidFromDescription returns the process a description names by pid (0 when it names none). It is
// an error when it names several different pids, or one with no process under procRoot.
func pidFromDescription(text, procRoot string) (uint32, error) {
	var pid uint32
	for _, m := range descPID.FindAllStringSubmatch(text, -1) {
		n, err := strconv.ParseUint(m[1], 10, 32)
		if err != nil || n == 0 {
			continue
		}
		if pid != 0 && uint32(n) != pid {
			return 0, fmt.Errorf("the description names more than one process (pid %d and pid %d); pick one with --pid", pid, n)
		}
		pid = uint32(n)
	}
	if pid == 0 {
		return 0, nil
	}
	if _, err := os.Stat(filepath.Join(procRoot, strconv.FormatUint(uint64(pid), 10))); err != nil {
		return 0, fmt.Errorf("the description names pid %d, but there is no such process", pid)
	}
	return pid, nil
}

// hasTargetFlag reports whether record arguments already pick the process or thread (-p / -t).
func hasTargetFlag(args []string) bool {
	for _, a := range args {
		switch strings.TrimLeft(strings.SplitN(a, "=", 2)[0], "-") {
		case "p", "pid", "t", "tid":
			if strings.HasPrefix(a, "-") {
				return true
			}
		}
	}
	return false
}

// errChatter stands in for a model client that could not be set up: when the review starts from a
// recipe, the model is only needed if the user asks for changes (and with --llm off there is none).
type errChatter struct{ err error }

func (e errChatter) Chat(context.Context, []planner.Message, []planner.ToolDef) (planner.Message, string, planner.Usage, error) {
	return planner.Message{}, "", planner.Usage{}, fmt.Errorf("no model available for changes: %w", e.err)
}

// llmChoice is --llm-model and --llm-effort; off is --llm off (a recipe plan can then be accepted
// or edited, but not revised by a model).
type llmChoice struct {
	model, effort string
	off           bool
}

// planWithLLM has the model plan (or, with -i, starts from the recipe seed the keyword matcher
// picked), saves the plan and records if asked to.
func planWithLLM(text string, rest []string, pid uint32, llm llmChoice, out string, showPrompt, run, yes, interactive bool, seed *recipe.Recipe, matched []string) error {
	if interactive && !isTerminal(os.Stdin) {
		return errors.New("-i needs a terminal on stdin")
	}
	var chat planner.Chatter
	modelName := "none"
	var client *planner.Client
	var err error
	if llm.off {
		err = errors.New("add --llm cloud to let a model make changes")
	} else {
		client, err = planner.NewClientFromEnv(context.Background(), llm.model)
	}
	if err == nil {
		if err := applyEffort(client, llm.effort); err != nil {
			return err
		}
	}
	switch {
	case err == nil:
		chat, modelName = client, client.Model
	case seed != nil:
		chat = errChatter{err}
	default:
		return err
	}
	pl := &planner.LLMPlanner{Chat: chat, Model: modelName, Tools: &planner.Tools{Env: spec.DefaultEnv(), PID: pid},
		Progress: planProgress(modelName)}
	if showPrompt {
		pl.Trace = func(m planner.Message) {
			label := m.Role
			if m.ToolCallID != "" {
				label += " " + m.ToolCallID
			}
			fmt.Fprintf(os.Stderr, "--- sent (%s) ---\n%s\n", label, m.Content)
		}
	}
	if seed == nil {
		effort := ""
		if client.Effort != "" {
			effort = ", effort " + client.Effort
		}
		fmt.Fprintf(os.Stderr, "No recipe fits; planning with %s (%s%s)...\n", client.Model, client.Server(), effort)
	}
	req := planner.NewRequest(text, pid)
	if interactive {
		// the review keeps going after a plan is accepted: each accepted plan is saved (and recorded
		// if wanted), then the user may change it or ask for another, until q
		accepted := 0
		recorded := map[string]int{} // recordings per output name, so a later one does not overwrite an earlier
		err := planInteractive(pl, req, text, out, seed, matched, func(plan *planner.Plan, desc string) error {
			accepted++
			base := outputValue(rest)
			if base == "" {
				base = plan.OutputName()
			}
			did, err := finishPlan(plan, desc, numbered(out, accepted), rest, run, true, true, numbered(base, recorded[base]+1))
			if did {
				recorded[base]++
			}
			return err
		})
		if err == nil && accepted == 0 {
			err = errors.New("plan discarded")
		}
		return err
	}
	plan, err := pl.Plan(context.Background(), req)
	if err != nil {
		return err
	}
	_, err = finishPlan(plan, text, out, rest, run, yes, false, plan.OutputName())
	return err
}

// numbered gives the nth file name for -o when several plans are accepted in one review: x.yaml,
// x-2.yaml, x-3.yaml... An empty name stays empty (each plan is then named by time).
func numbered(out string, n int) string {
	if out == "" || n <= 1 {
		return out
	}
	ext := filepath.Ext(out)
	return fmt.Sprintf("%s-%d%s", strings.TrimSuffix(out, ext), n, ext)
}

// finishPlan saves a plan, shows it (unless the review already did) and records if asked to, writing
// the graph to recOut unless the command has -o (recOut differs from record's default only when a
// review records more than once to the same name). It reports whether it recorded.
func finishPlan(plan *planner.Plan, text, out string, rest []string, run, yes, reviewed bool, recOut string) (bool, error) {
	now := time.Now()
	if out == "" {
		out = plan.FileName(now)
	}
	mode := os.FileMode(0o644)
	if !plan.IsSpec() {
		mode = 0o755 // a shell script
	}
	if err := os.WriteFile(out, []byte(plan.FileContent(text, now)), mode); err != nil {
		return false, err
	}
	if !reviewed {
		fmt.Fprintf(os.Stderr, "\nPlan (%s, %d model calls, %d+%d tokens):\n%s\n\n", plan.Source, plan.Rounds, plan.Usage.Prompt, plan.Usage.Completion,
			indent(plan.Rationale, "  "))
		if plan.IsSpec() {
			fmt.Fprintln(os.Stderr, strings.TrimSpace(plan.SpecYAML))
		} else {
			fmt.Fprint(os.Stderr, describePlan(plan))
		}
		for _, f := range plan.Warnings {
			fmt.Fprintln(os.Stderr, "ufg:", f)
		}
	}
	cmd := append(plan.RecordArgs(out), rest...)
	fmt.Fprintf(os.Stderr, "\nSaved to %s (rerun without the model: ufg record %s)\n", out, shellJoin(cmd))
	if recOut != "" && recOut != outputValue(cmd) && (outputValue(cmd) != "" || recOut != plan.OutputName()) {
		cmd = withOutput(cmd, recOut) // a numbered name, so an earlier recording of this review is kept
	}
	if !run {
		return offerRecord(cmd, recOut)
	}
	if !yes {
		fmt.Fprint(os.Stderr, "Record with this plan? [y/N] ")
		answer, _ := stdin.ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
			return false, errors.New("not recording (the plan is saved)")
		}
	}
	return true, runRecord(cmd)
}

// outputValue returns the -o value in record arguments ("" when there is none).
func outputValue(args []string) string {
	v := ""
	for i, a := range args {
		switch {
		case (a == "-o" || a == "--o") && i+1 < len(args):
			v = args[i+1]
		case strings.HasPrefix(a, "-o="), strings.HasPrefix(a, "--o="):
			v = a[strings.Index(a, "=")+1:]
		}
	}
	return v
}

// withOutput returns args with -o set to out (any -o already there is replaced).
func withOutput(args []string, out string) []string {
	var r []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case (a == "-o" || a == "--o") && i+1 < len(args):
			i++
		case strings.HasPrefix(a, "-o="), strings.HasPrefix(a, "--o="):
		default:
			r = append(r, a)
		}
	}
	return append(r, "-o", out)
}

func shellJoin(args []string) string { return planner.ShellJoin(args) }

// stdin is the one buffered reader of standard input, shared by the review and the record question
// so that no reader buffers lines another one should get.
var stdin = bufio.NewReader(os.Stdin)

// loadRecipe loads a recipe: a spec recipe yields the ProbeSpec with params filled in, a builtin
// recipe yields the builtin graph type. The kernel version (requires.kernel) is checked first.
func loadRecipe(name string, sets []string) (typ string, ps *spec.ProbeSpec, err error) {
	r, err := recipe.Get(name)
	if err != nil {
		return "", nil, err
	}
	if rel, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		if err := r.CheckKernel(strings.TrimSpace(string(rel))); err != nil {
			return "", nil, err
		}
	}
	if r.Requires.Note != "" {
		fmt.Fprintf(os.Stderr, "ufg: note: recipe %s: %s\n", r.Name, r.Requires.Note)
	}
	if r.Builtin != "" {
		if len(sets) > 0 {
			return "", nil, builtinRecipeSetError(r)
		}
		return r.Builtin, nil, nil
	}
	set, err := recipe.ParseSet(sets)
	if err != nil {
		return "", nil, err
	}
	ps, err = r.Instantiate(set)
	return "", ps, err
}

func quoteAll(ss []string) string {
	q := make([]string, len(ss))
	for i, s := range ss {
		q[i] = strconv.Quote(s)
	}
	return strings.Join(q, ", ")
}

// builtinRecipeSetError: builtin recipes have no params; point --set at the builtin graph's flags.
func builtinRecipeSetError(r *recipe.Recipe) error {
	return fmt.Errorf("recipe %s is the builtin graph %s; it takes no --set, use the flags of 'ufg record %s' instead (see 'ufg recipes show %s')", r.Name, r.Builtin, r.Builtin, r.Name)
}

// maxDescription limits a description read from stdin (a pasted issue or alert), so whole logs are
// not sent to the model.
const maxDescription = 8 << 10

// readDescription reads the description when it is missing, empty or -: one line at a prompt on a
// terminal, otherwise all of stdin.
func readDescription(in io.Reader, terminal bool, prompt io.Writer) (string, error) {
	var text string
	if terminal {
		fmt.Fprint(prompt, "Describe the problem (ufg plan -h for help): ")
		line, err := bufio.NewReader(in).ReadString('\n')
		if err != nil && err != io.EOF {
			return "", err
		}
		text = line
	} else {
		data, err := io.ReadAll(io.LimitReader(in, maxDescription+1))
		if err != nil {
			return "", err
		}
		if len(data) > maxDescription {
			return "", fmt.Errorf("the description on stdin is over %d KiB; trim it to the symptoms (not whole logs)", maxDescription>>10)
		}
		text = string(data)
	}
	if text = strings.TrimSpace(text); text == "" {
		return "", errors.New("empty description: say what is wrong, e.g. ufg plan \"writing logs sometimes stalls for hundreds of ms\"")
	}
	return text, nil
}

// offerRecord finishes when --run is not given: on a terminal (as root) it asks whether to record
// with the plan now; otherwise (scripts, pipes, not root) it prints the command. The plan is saved
// either way, and the command always goes to stdout for scripts. def is the output file when cmd has
// no -o (record's default); when asking, it is written out with -o so the user sees where the graph
// goes. It reports whether it recorded.
func offerRecord(cmd []string, def string) (bool, error) {
	line := "ufg record " + shellJoin(cmd)
	if !isTerminal(os.Stdin) {
		fmt.Println(line)
		return false, nil
	}
	if os.Geteuid() != 0 {
		fmt.Fprintf(os.Stderr, "\nRecording needs root; run:\n  sudo %s\n", line)
		fmt.Println(line)
		return false, nil
	}
	if def != "" && outputValue(cmd) == "" {
		cmd = withOutput(cmd, def)
		line = "ufg record " + shellJoin(cmd)
	}
	fmt.Fprintf(os.Stderr, "\nRecord now: %s\n  (%s)\n[y/N] ", line, recordScope(cmd))
	answer, _ := stdin.ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
		fmt.Fprintln(os.Stderr, "Not recording. Run it later with:")
		fmt.Println(line)
		return false, nil
	}
	return true, runRecord(cmd)
}

// recordScope says in one line what a record command will record: which process, how long, where
// to (record's defaults when not given).
func recordScope(cmd []string) string {
	val := func(names ...string) string {
		for i, a := range cmd {
			for _, n := range names {
				if a == n && i+1 < len(cmd) {
					return cmd[i+1]
				}
				if v, ok := strings.CutPrefix(a, n+"="); ok {
					return v
				}
			}
		}
		return ""
	}
	who := "the whole system"
	if p := val("-p", "--p", "-pid", "--pid"); p != "" {
		who = "process " + p
	} else if t := val("-t", "--t"); t != "" {
		who = "thread " + t
	}
	how := "10s"
	if d := val("-d", "--d"); d == "0" || d == "0s" {
		how = "until Ctrl-C"
	} else if d != "" {
		how = d
	}
	out := val("-o", "--o")
	if out == "" {
		out = "the default file name (TYPE.svg)"
	}
	return fmt.Sprintf("%s, %s, output %s", who, how, out)
}
