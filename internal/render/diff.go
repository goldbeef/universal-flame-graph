package render

import (
	"fmt"
	"io"
	"math"

	"ufg/internal/profile"
)

// DiffOptions control differential flame graphs.
type DiffOptions struct {
	Options
	// ShapeBefore draws the graph in the shape of before (frame widths from before), so paths that
	// disappeared in after stay visible. By default the shape is after's, so new paths are visible.
	ShapeBefore bool
	// Normalize scales before to after's total first. When the two recordings differ in length or
	// load, this compares changes in share rather than absolute values.
	Normalize bool
}

// DiffSVG draws a differential flame graph: the shape comes from one profile, and each frame is
// colored by the difference between after and before, computed on the frame's total (including
// descendants). Red means more in after, blue less, darker for bigger changes; frames that are the
// same in both are nearly white.
func DiffSVG(w io.Writer, before, after *profile.Profile, opt DiffOptions) error {
	if before.Unit != after.Unit {
		return fmt.Errorf("cannot compare %s with %s", before.Unit, after.Unit)
	}
	bt, at := before.Total(), after.Total()
	scale := 1.0 // before values are multiplied by scale before comparing with after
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

	// before / after of each frame (before already scaled)
	vals := func(n *profile.Node) (b, a float64) {
		if opt.ShapeBefore {
			return float64(n.Total) * scale, float64(otherVals[n])
		}
		return float64(otherVals[n]) * scale, float64(n.Total)
	}
	// The biggest change gets the full color. The virtual root "all" is left out: unscaled, its change
	// is the difference of the totals, always the biggest, which would wash out every other frame.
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
			opt.Title = "Differential " + t.Title // e.g. Differential On-CPU Flame Graph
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
		opt.Palette = "hot" // only for applyDefaults; FrameColor decides the colors
	}
	opt.diff = true
	return svgTree(w, shape, root, opt.Options)
}

// matchTree walks the two trees along identical frame paths, recording the total of the matching
// node of other in vals[shape node].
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

// diffColor: red for delta > 0, blue for < 0, darker in proportion to |delta| / max, white for 0.
func diffColor(delta, max float64) string {
	t := 0.0
	if max > 0 {
		t = math.Min(1, math.Abs(delta)/max)
	}
	// 80 at the biggest change. The explicit conversion keeps the compiler from fusing the multiply
	// and subtract (FMA on arm64, not on amd64), which would give a different color per architecture.
	light := math.Round(255 - float64(175*t))
	if delta >= 0 {
		return rgb(255, light, light)
	}
	return rgb(light, light, 255)
}

// formatScaled formats a (possibly scaled) value in p's unit.
func formatScaled(p *profile.Profile, v float64) string {
	return p.FormatValue(uint64(math.Round(v)))
}

// signedChange describes the change from before to after, e.g. "+12.5%", "new", "gone".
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
