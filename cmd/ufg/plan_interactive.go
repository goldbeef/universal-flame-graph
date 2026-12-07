package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"ufg/internal/planner"
	"ufg/internal/profile"
	"ufg/internal/recipe"
	"ufg/internal/spec"
)

// planInteractive is ufg plan -i: the model may ask questions first; once it submits a plan, the
// user accepts it (y), asks for changes, edits it by hand, or quits (q). It returns the accepted
// plan, or nil if the user quit. Ctrl-C saves the last plan that passed validation.
// With a non-nil seed (a recipe the keyword matcher picked), that recipe is the first plan, shown
// without calling the model; the model is only asked once the user requests changes.
func planInteractive(pl *planner.LLMPlanner, req planner.Request, text, out string, seed *recipe.Recipe, matched []string) (*planner.Plan, error) {
	in := bufio.NewReader(os.Stdin)
	readLine := func() (string, error) {
		line, err := in.ReadString('\n')
		if err != nil && (err != io.EOF || line == "") {
			return "", err
		}
		return strings.TrimSpace(line), nil
	}
	pl.Ask = func(q string, options []string) (string, error) {
		fmt.Fprintf(os.Stderr, "\nThe model asks: %s\n", q)
		for i, o := range options {
			fmt.Fprintf(os.Stderr, "  %d) %s\n", i+1, o)
		}
		fmt.Fprint(os.Stderr, "> ")
		a, err := readLine()
		if err != nil {
			return "", fmt.Errorf("no answer: %w", err)
		}
		if n, err := strconv.Atoi(a); err == nil && n >= 1 && n <= len(options) {
			a = options[n-1]
		}
		return a, nil
	}

	// Ctrl-C: save the last plan that passed validation, then exit
	var mu sync.Mutex
	var last *planner.Plan
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	go func() {
		if _, ok := <-sig; !ok {
			return
		}
		mu.Lock()
		p := last
		mu.Unlock()
		if p != nil {
			path := out
			if path == "" {
				path = p.FileName(time.Now())
			}
			if err := os.WriteFile(path, []byte(p.FileContent(text, time.Now())), 0o644); err == nil {
				fmt.Fprintf(os.Stderr, "\nInterrupted; the last valid plan is saved to %s\n", path)
			}
		} else {
			fmt.Fprintln(os.Stderr, "\nInterrupted; no plan yet.")
		}
		os.Exit(130)
	}()
	setLast := func(p *planner.Plan) {
		mu.Lock()
		last = p
		mu.Unlock()
	}

	ctx := context.Background()
	s := pl.Start(req)
	var plan *planner.Plan
	var err error
	if seed != nil {
		why := fmt.Sprintf("The keyword matcher picked recipe %s (%s): %s", seed.Name, strings.Join(matched, ", "), seed.Summary)
		if plan, err = s.CheckRecipe(seed.Name, nil, why); err != nil {
			return nil, err
		}
		s.SeedRecipe(plan, seed.Summary)
	} else if plan, err = s.Next(ctx); err != nil {
		return nil, err
	}
	for {
		setLast(plan)
		showPlan(plan, s)
		if plan.Spec != nil {
			fmt.Fprint(os.Stderr, "\n[y] accept  [e] edit the YAML  [q] quit  or type the changes you want\n> ")
		} else { // a builtin flame graph has no YAML to edit
			fmt.Fprint(os.Stderr, "\n[y] accept  [q] quit  or type the changes you want\n> ")
		}
		a, err := readLine()
		if err != nil {
			return nil, fmt.Errorf("no answer: %w", err)
		}
		switch strings.ToLower(a) {
		case "":
			continue
		case "y", "yes":
			return plan, nil
		case "q", "quit":
			return nil, nil
		case "e", "edit":
			if plan.Spec == nil {
				fmt.Fprintf(os.Stderr, "A builtin flame graph has no YAML to edit; type the change instead (e.g. \"only the D state\", \"sample at 199 Hz\").\n")
				continue
			}
			if plan.Kind == planner.KindRecipe {
				fmt.Fprintf(os.Stderr, "Editing the spec of recipe %s; after editing it becomes custom probes.\n", plan.Recipe)
			}
			y, err := editText(plan.SpecYAML)
			if err != nil {
				fmt.Fprintln(os.Stderr, "ufg:", err)
				continue
			}
			if strings.TrimSpace(y) == strings.TrimSpace(plan.SpecYAML) {
				fmt.Fprintln(os.Stderr, "(unchanged)")
				continue
			}
			p, err := s.Check(y, plan.Rationale)
			if err != nil {
				fmt.Fprintf(os.Stderr, "ufg: the edited spec is not valid, keeping the previous plan:\n%s\n", indent(err.Error(), "  "))
				continue
			}
			s.Edited(y)
			plan = p
		default:
			s.Revise(a)
			fmt.Fprintln(os.Stderr, "Revising...")
			p, err := s.Next(ctx)
			if err != nil {
				fmt.Fprintf(os.Stderr, "ufg: %v\n(keeping the previous plan; try again or rephrase)\n", err)
				continue
			}
			plan = p
		}
	}
}

// showPlan shows a plan as a table (each probe's type and name, value, filters), then the rationale and warnings.
func showPlan(p *planner.Plan, s *planner.Session) {
	usage, calls := s.Usage()
	fmt.Fprintf(os.Stderr, "\nPlan (%s; %d model calls, %d+%d tokens so far)\n", p.Source, calls, usage.Prompt, usage.Completion)
	fmt.Fprint(os.Stderr, describePlan(p))
	if r := strings.TrimSpace(p.Rationale); r != "" {
		fmt.Fprintf(os.Stderr, "Why: %s\n", r)
	}
	for _, f := range p.Warnings {
		fmt.Fprintln(os.Stderr, "ufg:", f)
	}
}

// describePlan shows a plan by its kind: a builtin graph with its flags, a recipe with its params (and
// the expanded probes), or custom probes.
func describePlan(p *planner.Plan) string {
	var b strings.Builder
	switch p.Kind {
	case planner.KindBuiltin:
		fmt.Fprintf(&b, "  builtin flame graph: %s — %s\n", p.Builtin, profile.Types[p.Builtin].Description)
	case planner.KindRecipe:
		r, err := recipe.Get(p.Recipe)
		summary := ""
		if err == nil {
			summary = " — " + r.Summary
		}
		fmt.Fprintf(&b, "  recipe: %s%s\n", p.Recipe, summary)
		if p.Builtin != "" {
			fmt.Fprintf(&b, "  (the builtin flame graph %s)\n", p.Builtin)
		} else if err == nil && len(r.Params) > 0 {
			var ps []string
			for _, name := range r.ParamNames() {
				v, set := p.Params[name]
				if !set {
					v = r.Params[name].Default + " (default)"
				}
				ps = append(ps, name+"="+v)
			}
			fmt.Fprintf(&b, "  params: %s\n", strings.Join(ps, ", "))
		}
	}
	if p.Spec != nil {
		b.WriteString(probeTable(p.Spec))
	}
	if !p.IsSpec() {
		fmt.Fprintf(&b, "  command: ufg record %s\n", shellJoin(p.RecordArgs("")))
	}
	return b.String()
}

// probeTable lists the probes: name, kind, entry, exit and match keys of each, then the value and filters.
func probeTable(sp *spec.ProbeSpec) string {
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  #\tNAME\tTYPE\tENTRY\tEXIT\tMATCH")
	for i, pr := range sp.Probes {
		exit := pr.Exit
		if exit == "" {
			exit = "-"
		}
		match := strings.Join(pr.Match, ",")
		if match == "" {
			match = "-"
		}
		fmt.Fprintf(tw, "  %d\t%s\t%s\t%s\t%s\t%s\n", i+1, pr.Name, pr.EntryPoint.Kind, pr.Entry, exit, match)
	}
	tw.Flush()
	v := "value: " + sp.Value.Mode
	switch {
	case sp.Value.Arg > 0:
		v += fmt.Sprintf(" (arg %d)", sp.Value.Arg)
	case sp.Value.Field != "":
		v += " (field " + sp.Value.Field + ")"
	}
	if sp.Unit != "" {
		v += ", unit " + sp.Unit
	}
	if sp.Stack != "" {
		v += ", stack " + sp.Stack
	}
	var f []string
	if sp.Filter.Comm != "" {
		f = append(f, "comm="+sp.Filter.Comm)
	}
	if sp.Filter.Min != "" {
		f = append(f, "min="+sp.Filter.Min)
	}
	if sp.Filter.Max != "" {
		f = append(f, "max="+sp.Filter.Max)
	}
	if sp.Sampling.Every > 1 { // 1 is the default
		f = append(f, fmt.Sprintf("every=%d", sp.Sampling.Every))
	}
	if sp.Sampling.Freq > 0 {
		f = append(f, fmt.Sprintf("freq=%dHz", sp.Sampling.Freq))
	}
	if len(f) > 0 {
		v += "; filter " + strings.Join(f, " ")
	}
	return b.String() + "  " + v + "\n"
}

// editText edits text with $VISUAL / $EDITOR (vi by default).
func editText(text string) (string, error) {
	f, err := os.CreateTemp("", "ufg-plan-*.yaml")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		return "", err
	}
	f.Close()
	editor := os.Getenv("VISUAL")
	if editor == "" {
		editor = os.Getenv("EDITOR")
	}
	if editor == "" {
		editor = "vi"
	}
	args := strings.Fields(editor) // e.g. "code -w"
	cmd := exec.Command(args[0], append(args[1:], f.Name())...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("editor %q: %w", editor, err)
	}
	data, err := os.ReadFile(f.Name())
	if err != nil {
		return "", err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return "", errors.New("the edited file is empty")
	}
	return string(data), nil
}
