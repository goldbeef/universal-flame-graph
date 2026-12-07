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
	fmt.Fprintf(&b, "# Planned by ufg plan (%s) at %s\n", p.Source, at.Format(time.RFC3339))
	comment("Description", description)
	comment("Rationale", p.Rationale)
	b.WriteString("# Rerun without the model: ufg record -f <this file> [flags]\n")
	y := strings.TrimSpace(p.SpecYAML)
	b.WriteString(y + "\n")
	return b.String()
}

// FileName 返回默认的方案文件名。
func FileName(at time.Time) string {
	return "plan-" + at.Format("20060102-150405") + ".yaml"
}
