package render

import (
	"fmt"
	"io"
	"math"

	"ufg/internal/profile"
)

// DiffOptions 控制差分火焰图。
type DiffOptions struct {
	Options
	// ShapeBefore 按 before 的形状画图（帧宽取 before 的值）：after 中消失的路径仍然可见。
	// 默认按 after 的形状画，after 中新出现的路径可见。
	ShapeBefore bool
	// Normalize 先把 before 按总量缩放到与 after 相同，再比较。两次采集的时长或负载不同时，
	// 比较的是占比的变化而不是绝对值。
	Normalize bool
}

// DiffSVG 画差分火焰图：形状取一份 profile，每一帧按 after 与 before 的差着色。
// 差值用帧的总量（含子孙）计算：红色表示 after 中更多，蓝色表示更少，颜色越深变化越大；
// 两份中都一样的帧接近白色。
func DiffSVG(w io.Writer, before, after *profile.Profile, opt DiffOptions) error {
	if before.Unit != after.Unit {
		return fmt.Errorf("cannot compare %s with %s", before.Unit, after.Unit)
	}
	bt, at := before.Total(), after.Total()
	scale := 1.0 // before 的值乘以 scale 后与 after 比较
	if opt.Normalize && bt > 0 && at > 0 {
		scale = float64(at) / float64(bt)
	}

	shape, other := after, before
	if opt.ShapeBefore {
		shape, other = before, after
	}
	root := profile.BuildTree(shape)
	otherVals := map[*profile.Node]uint64{}
	matchTree(root, profile.BuildTree(other), otherVals)

	// 每一帧的 before / after（before 已缩放）
	vals := func(n *profile.Node) (b, a float64) {
		if opt.ShapeBefore {
			return float64(n.Total) * scale, float64(otherVals[n])
		}
		return float64(otherVals[n]) * scale, float64(n.Total)
	}
	// 颜色深浅以最大的变化为满格。虚拟的根节点 all 不参与：不缩放时它的变化就是总量之差，
	// 总会是最大的，会把其他帧的颜色都冲淡。
	maxDelta := 0.0
	var walk func(n *profile.Node)
	walk = func(n *profile.Node) {
		for _, c := range n.Children {
			b, a := vals(c)
			maxDelta = math.Max(maxDelta, math.Abs(a-b))
			walk(c)
		}
	}
	walk(root)

	opt.FrameColor = func(n *profile.Node) string {
		b, a := vals(n)
		return diffColor(a-b, maxDelta)
	}
	opt.FrameInfo = func(n *profile.Node) string {
		b, a := vals(n)
		info := fmt.Sprintf("%s (before %s, after %s, %s", n.Frame.Name,
			formatScaled(before, b), after.FormatValue(uint64(math.Round(a))), signedChange(a, b))
		return info + ")"
	}
	if opt.Title == "" {
		opt.Title = "Differential Flame Graph"
		if t, ok := profile.Types[after.Type]; ok {
			opt.Title = "Differential " + t.Title // 例如 Differential On-CPU Flame Graph
		}
	}
	if opt.Subtitle == "" {
		opt.Subtitle = fmt.Sprintf("before %s · after %s", before.FormatValue(bt), after.FormatValue(at))
		if scale != 1 {
			opt.Subtitle += fmt.Sprintf(" · before scaled ×%.3g", scale)
		}
		shapeName := "after"
		if opt.ShapeBefore {
			shapeName = "before"
		}
		opt.Subtitle += " · widths: " + shapeName + " · red: more in after, blue: less"
	}
	if opt.Palette == "" {
		opt.Palette = "hot" // 只用于 applyDefaults，颜色由 FrameColor 决定
	}
	opt.diff = true
	return svgTree(w, shape, root, opt.Options)
}

// matchTree 沿相同的帧路径匹配两棵树，把 other 中对应节点的总量记到 vals[shape 节点]。
func matchTree(shape, other *profile.Node, vals map[*profile.Node]uint64) {
	if other == nil {
		return
	}
	vals[shape] = other.Total
	idx := make(map[profile.Frame]*profile.Node, len(other.Children))
	for _, c := range other.Children {
		idx[c.Frame] = c
	}
	for _, c := range shape.Children {
		matchTree(c, idx[c.Frame], vals)
	}
}

// diffColor：delta > 0 为红，< 0 为蓝，深浅与 |delta| / max 成正比，0 为白色。
func diffColor(delta, max float64) string {
	t := 0.0
	if max > 0 {
		t = math.Min(1, math.Abs(delta)/max)
	}
	light := 255 - 175*t // 变化最大时 80
	if delta >= 0 {
		return rgb(255, light, light)
	}
	return rgb(light, light, 255)
}

// formatScaled 按 p 的单位格式化一个（可能是缩放后的）值。
func formatScaled(p *profile.Profile, v float64) string {
	return p.FormatValue(uint64(math.Round(v)))
}

// signedChange 写出 after 相对 before 的变化，例如 "+12.5%"、"new"、"gone"。
func signedChange(a, b float64) string {
	switch {
	case b == 0 && a == 0:
		return "no change"
	case b == 0:
		return "new"
	case a == 0:
		return "gone"
	}
	return fmt.Sprintf("%+.1f%%", 100*(a-b)/b)
}
