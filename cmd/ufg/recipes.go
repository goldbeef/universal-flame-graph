package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"ufg/internal/planner"
	"ufg/internal/recipe"
	"ufg/internal/spec"
)

// setFlag 收集可重复的 --set NAME=VALUE[,NAME=VALUE...]。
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

// runRecipes 实现 ufg recipes [search WORDS... | show NAME [--set ...]]。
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
		if r.Builtin != "" && len(sets) > 0 { // 与 record 一致：内置图配方没有参数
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
	// 摘要放最后一列：tabwriter 按字符数对齐，中文占两列宽，放在中间会把后面的列挤歪。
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

// runPlan 实现 ufg plan [flags] DESCRIPTION [record flags...]：把一句描述变成采集方案。
// 先按关键词匹配配方（不需要大模型）；没有明确命中、并且给了 --llm 时，交给大模型规划
// （internal/planner，OpenAI 兼容的接口；OPENAI_BASE_URL 可指向本地或自建的模型服务），方案保存成
// plan-<时间>.yaml 后再按确认执行。
func runPlan(args []string) error {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	run := fs.Bool("run", false, "record right away with the plan (asks for confirmation unless --yes)")
	yes := fs.Bool("yes", false, "with --run: do not ask before attaching an LLM-made plan")
	interactive := fs.Bool("i", false, "interactive (with --llm cloud): the model may ask questions; review the plan, ask for changes or edit it, then accept")
	llm := fs.String("llm", "off", "off: recipes only; cloud: let a model plan when no recipe matches (OpenAI by default; set OPENAI_BASE_URL for a local or self-hosted OpenAI-compatible server, e.g. http://127.0.0.1:11434/v1)")
	effort := fs.String("llm-effort", "", effortHelp)
	model := fs.String("llm-model", "", "model name (default: $UFG_LLM_MODEL; else "+planner.DefaultModel+" on OpenAI, or the only model of a self-hosted server)")
	showPrompt := fs.Bool("show-prompt", false, "print every message sent to the model (after redaction)")
	pid := fs.Uint("pid", 0, "the process the problem is about (the model can list its libraries; --run records only it)")
	out := fs.String("o", "", "where to save an LLM-made plan (default plan-<time>.yaml)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), `Usage: ufg plan [flags] "DESCRIPTION" [record flags...]`)
		fmt.Fprintln(fs.Output(), `  No DESCRIPTION (or "" or -): read it from the terminal (one line) or from stdin (all of it)`)
		fmt.Fprintln(fs.Output(), `  e.g. ufg plan "谁在触发 TCP 重传"`)
		fmt.Fprintln(fs.Output(), `       ufg plan --llm cloud -i                          # type the description at the prompt`)
		fmt.Fprintln(fs.Output(), `       cat issue.txt | ufg plan --llm cloud --pid 1234 -   # an issue or alert text as the description`)
		fmt.Fprintln(fs.Output(), `       ufg plan --llm cloud --pid 1234 "写日志偶尔卡几百毫秒"`)
		fmt.Fprintln(fs.Output(), `       OPENAI_BASE_URL=http://127.0.0.1:11434/v1 ufg plan --llm cloud "谁在频繁打开文件"   # 本地模型`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	// 没写描述（或写成 "" / -）时从终端或标准输入读，见 readDescription
	var text string
	var rest []string
	if fs.NArg() > 0 {
		text, rest = strings.TrimSpace(fs.Arg(0)), fs.Args()[1:]
	}
	// plan 自己的参数要写在描述前面；描述之后的参数原样交给 record。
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
	if *interactive && *llm == "off" {
		return errors.New("-i is the interactive mode of the model planner; add --llm cloud")
	}
	if *pid != 0 {
		rest = append([]string{"-p", strconv.FormatUint(uint64(*pid), 10)}, rest...)
	}
	if text == "" || text == "-" {
		var err error
		if text, err = readDescription(os.Stdin, isTerminal(os.Stdin), os.Stderr); err != nil {
			return err
		}
	}

	p := recipe.PlanFor(text)
	if len(p.Ignored) > 0 {
		fmt.Fprintf(os.Stderr, "(not matching recipes against the negated %s)\n", quoteAll(p.Ignored))
	}
	if p.Chosen != nil {
		r := p.Chosen.Recipe
		cmd := append([]string{"--recipe", r.Name}, rest...)
		fmt.Fprintf(os.Stderr, "Plan: %s — %s  [matched: %s]\n", r.Name, r.Summary, strings.Join(p.Chosen.Matched, ", "))
		if *interactive {
			// 交互：配方作为第一版方案，确认或提修改意见（这时才调用模型）
			return planWithLLM(text, rest, uint32(*pid), llmChoice{*model, *effort}, *out, *showPrompt, *run, *yes, true, r, p.Chosen.Matched)
		}
		if len(r.Params) > 0 {
			fmt.Fprintf(os.Stderr, "  params: %s (ufg recipes show %s)\n", strings.Join(r.ParamNames(), ", "), r.Name)
		}
		if !*run {
			return offerRecord(cmd)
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
	return planWithLLM(text, rest, uint32(*pid), llmChoice{*model, *effort}, *out, *showPrompt, *run, *yes, *interactive, nil, nil)
}

// errChatter 代替没能建立的模型客户端：交互模式从配方开始时，不改方案就用不到模型。
type errChatter struct{ err error }

func (e errChatter) Chat(context.Context, []planner.Message, []planner.ToolDef) (planner.Message, string, planner.Usage, error) {
	return planner.Message{}, "", planner.Usage{}, fmt.Errorf("no model available for changes: %w", e.err)
}

// planWithLLM 让模型规划（或在交互模式下从关键词匹配到的配方 seed 开始），保存方案，按需采集。
// llmChoice 是 --llm-model 与 --llm-effort。
type llmChoice struct{ model, effort string }

func planWithLLM(text string, rest []string, pid uint32, llm llmChoice, out string, showPrompt, run, yes, interactive bool, seed *recipe.Recipe, matched []string) error {
	if interactive && !isTerminal(os.Stdin) {
		return errors.New("-i needs a terminal on stdin")
	}
	var chat planner.Chatter
	modelName := "none"
	client, err := planner.NewClientFromEnv(context.Background(), llm.model)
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
	var plan *planner.Plan
	if interactive {
		plan, err = planInteractive(pl, planner.NewRequest(text, pid), text, out, seed, matched)
		if err != nil {
			return err
		}
		if plan == nil {
			return errors.New("plan discarded")
		}
		yes = true // 在交互中已经确认过
	} else if plan, err = pl.Plan(context.Background(), planner.NewRequest(text, pid)); err != nil {
		return err
	}
	now := time.Now()
	if out == "" {
		out = plan.FileName(now)
	}
	mode := os.FileMode(0o644)
	if !plan.IsSpec() {
		mode = 0o755 // shell 脚本
	}
	if err := os.WriteFile(out, []byte(plan.FileContent(text, now)), mode); err != nil {
		return err
	}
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
	cmd := append(plan.RecordArgs(out), rest...)
	fmt.Fprintf(os.Stderr, "\nSaved to %s (rerun without the model: ufg record %s)\n", out, shellJoin(cmd))
	if !run {
		return offerRecord(cmd)
	}
	if !yes {
		fmt.Fprint(os.Stderr, "Record with this plan? [y/N] ")
		answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
			return errors.New("not recording (the plan is saved)")
		}
	}
	return runRecord(cmd)
}

func shellJoin(args []string) string { return planner.ShellJoin(args) }

// loadRecipe 取出配方：spec 配方返回代入参数后的 ProbeSpec；builtin 配方返回内置图类型。
// 先检查内核版本（requires.kernel）。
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

// builtinRecipeSetError：内置图配方没有参数，--set 时指向内置图的参数。
func builtinRecipeSetError(r *recipe.Recipe) error {
	return fmt.Errorf("recipe %s is the builtin graph %s; it takes no --set, use the flags of 'ufg record %s' instead (see 'ufg recipes show %s')", r.Name, r.Builtin, r.Builtin, r.Name)
}

// maxDescription 限制从标准输入读入的描述（粘贴的工单、报警文本），避免把整份日志发给模型。
const maxDescription = 8 << 10

// readDescription 在描述为空或为 - 时读入描述：终端上提示并读一行；否则读入标准输入的全部内容。
func readDescription(in io.Reader, terminal bool, prompt io.Writer) (string, error) {
	var text string
	if terminal {
		fmt.Fprint(prompt, "Describe the problem (描述要排查的问题; ufg plan -h for help): ")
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
		return "", errors.New("empty description: say what is wrong, e.g. ufg plan \"写日志偶尔卡几百毫秒\"")
	}
	return text, nil
}

// offerRecord 在没有 --run 时收尾：终端上（root）问是否现在就用这个方案采集；否则（脚本、管道、
// 非 root）打印命令，方案照样保存。命令总是打印到标准输出，便于脚本取用。
func offerRecord(cmd []string) error {
	line := "ufg record " + shellJoin(cmd)
	if !isTerminal(os.Stdin) {
		fmt.Println(line)
		return nil
	}
	if os.Geteuid() != 0 {
		fmt.Fprintf(os.Stderr, "\nRecording needs root; run:\n  sudo %s\n", line)
		fmt.Println(line)
		return nil
	}
	fmt.Fprintf(os.Stderr, "\nRecord now: %s\n  (%s)\n[y/N] ", line, recordScope(cmd))
	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
		fmt.Fprintln(os.Stderr, "Not recording. Run it later with:")
		fmt.Println(line)
		return nil
	}
	return runRecord(cmd)
}

// recordScope 用一句话说明这条 record 命令会采什么：哪个进程、多久、写到哪里（没写的按 record 的默认值）。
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
