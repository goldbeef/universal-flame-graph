package planner

import (
	"fmt"
	"strings"
	"time"
)

// FileContent 返回保存到 plan-<时间>.yaml 的内容：开头的注释记下来源、描述与理由，其后是
// spec 本身。文件可以直接用 `ufg record -f` 复用，不再经过模型（DESIGN §9.5「可复现」）。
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
		// 内置火焰图与配方：一条命令就能复现，保存成 shell 脚本，追加的参数交给 record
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

// FileName 返回默认的方案文件名：自定义探针是 .yaml（ufg record -f），其余是 .sh。
func (p *Plan) FileName(at time.Time) string {
	if !p.IsSpec() {
		return "plan-" + at.Format("20060102-150405") + ".sh"
	}
	return FileName(at)
}

// FileName 返回默认的（自定义探针）方案文件名。
func FileName(at time.Time) string {
	return "plan-" + at.Format("20060102-150405") + ".yaml"
}

// ShellJoin 把参数拼成 shell 命令行，需要时加单引号。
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
