package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"ufg/internal/recipe"
	"ufg/internal/spec"
)

// setFlag 收集可重复的 --set NAME=VALUE[,NAME=VALUE...]。
type setFlag []string

func (s *setFlag) String() string     { return strings.Join(*s, ",") }
func (s *setFlag) Set(v string) error { *s = append(*s, v); return nil }

// runRecipes 实现 ufg recipes [search WORDS... | show NAME [--set ...]]。
func runRecipes(args []string, w io.Writer) error {
	if len(args) == 0 {
		listRecipes(w, recipe.All(), nil)
		return nil
	}
	switch args[0] {
	case "search":
		text := strings.Join(args[1:], " ")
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
		set, err := recipe.ParseSet(sets)
		if err != nil {
			return err
		}
		return showRecipe(w, r, set)
	}
	return fmt.Errorf("unknown recipes command %q: want search or show (or nothing, to list)", args[0])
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

// runPlan 实现 ufg plan [--run] DESCRIPTION [record flags...]：把一句描述匹配到配方，
// 打印方案；--run 时直接按该配方采集，其余参数交给 record。
func runPlan(args []string) error {
	run := false
	if len(args) > 0 && (args[0] == "--run" || args[0] == "-run") {
		run, args = true, args[1:]
	}
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New(`usage: ufg plan [--run] "DESCRIPTION" [record flags...], e.g. ufg plan "谁在触发 TCP 重传"`)
	}
	text, rest := args[0], args[1:]
	p := recipe.PlanFor(text)
	if p.Chosen == nil {
		if len(p.Candidates) == 0 {
			fmt.Fprintf(os.Stderr, "No recipe matches %q. See 'ufg recipes' for all recipes, or write a probe spec (ufg probe ls ...).\n", text)
			return errors.New("no plan")
		}
		fmt.Fprintf(os.Stderr, "%q could mean several things; pick one:\n", text)
		for _, c := range p.Candidates {
			fmt.Fprintf(os.Stderr, "  ufg record --recipe %-18s # %s  [%s]\n", c.Recipe.Name, c.Recipe.Summary, strings.Join(c.Matched, ", "))
		}
		return errors.New("ambiguous description")
	}
	r := p.Chosen.Recipe
	cmd := append([]string{"--recipe", r.Name}, rest...)
	fmt.Fprintf(os.Stderr, "Plan: %s — %s  [matched: %s]\n", r.Name, r.Summary, strings.Join(p.Chosen.Matched, ", "))
	if len(r.Params) > 0 {
		fmt.Fprintf(os.Stderr, "  params: %s (ufg recipes show %s)\n", strings.Join(r.ParamNames(), ", "), r.Name)
	}
	if !run {
		fmt.Fprintf(os.Stderr, "Run it with --run, or:\n")
		fmt.Println("ufg record " + shellJoin(cmd))
		return nil
	}
	return runRecord(cmd)
}

func shellJoin(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		if a == "" || strings.ContainsAny(a, " \t'\"$\\*?;&|<>()") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		out[i] = a
	}
	return strings.Join(out, " ")
}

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
			return "", nil, fmt.Errorf("recipe %s is the builtin graph %s; it takes no --set (use its flags, see ufg record -h)", r.Name, r.Builtin)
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
