package planner

import (
	"fmt"
	"strings"
	"time"
)

// FileContent returns what is saved to plan-<time>.yaml / .sh: comments with the source, description
// and rationale, then the spec itself (reused with `ufg record -f`) or a shell script that runs ufg
// record, so the plan can be rerun without the model (DESIGN §9.5, "Reproducible").
func (p *Plan) FileContent(description string, at time.Time) string {
	var b strings.Builder
	comment := func(label, text string) {
		lines := strings.Split(strings.TrimSpace(text), "\n")
		fmt.Fprintf(&b, "# %s: %s\n", label, lines[0])
		for _, l := range lines[1:] {
			fmt.Fprintf(&b, "#   %s\n", l)
		}
	}
	if !p.IsSpec() {
		// builtin graphs and recipes are one command: save a shell script that passes extra arguments to record
		b.WriteString("#!/bin/sh\n")
	}
	fmt.Fprintf(&b, "# Planned by ufg plan (%s) at %s\n", p.Source, at.Format(time.RFC3339))
	comment("Description", description)
	comment("Rationale", p.Rationale)
	if !p.IsSpec() {
		b.WriteString("# Run: sh <this file> [record flags, e.g. -p PID -d 30s -o out.svg]; UFG=/path/to/ufg if ufg is not on PATH\n")
		b.WriteString("exec \"${UFG:-ufg}\" record " + ShellJoin(p.RecordArgs("")) + " \"$@\"\n")
		return b.String()
	}
	b.WriteString("# Rerun without the model: ufg record -f <this file> [flags]\n")
	y := strings.TrimSpace(p.SpecYAML)
	b.WriteString(y + "\n")
	return b.String()
}

// FileName returns the default file name of the plan: .yaml for custom probes (ufg record -f), else .sh.
func (p *Plan) FileName(at time.Time) string {
	if !p.IsSpec() {
		return "plan-" + at.Format("20060102-150405") + ".sh"
	}
	return FileName(at)
}

// FileName returns the default file name of a custom-probe plan.
func FileName(at time.Time) string {
	return "plan-" + at.Format("20060102-150405") + ".yaml"
}

// ShellJoin joins arguments into a shell command line, single-quoting where needed.
func ShellJoin(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		if a == "" || strings.ContainsAny(a, " \t'\"$\\*?;&|<>()`!#~{}[]") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		out[i] = a
	}
	return strings.Join(out, " ")
}
