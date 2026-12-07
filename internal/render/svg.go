package render

import (
	"bufio"
	_ "embed"
	"fmt"
	"io"
	"strings"

	"ufg/internal/profile"
)

//go:embed flamegraph.js
var flamegraphJS string

// Options control SVG rendering. Zero fields take the defaults.
type Options struct {
	Title       string  // default: the type's title
	Subtitle    string  // default: the total and lost events
	Width       int     // width in pixels, default 1200
	FrameHeight int     // height of each level, default 16
	FontSize    float64 // default 12
	MinWidth    float64 // frames narrower than this many pixels are not drawn, default 0.1; negative: keep all
	Inverted    bool    // icicle: the root at the top
	Palette     string  // overrides the type's default palette

	// FrameColor and FrameInfo override each frame's color and hover text (for differential graphs);
	// when nil, frames are colored by Palette and the text is "name (value, share)".
	FrameColor func(n *profile.Node) string
	FrameInfo  func(n *profile.Node) string

	diff bool // a differential graph: marked in the SVG so ReadSVG refuses it (the values are only the shape)
}

const xpad = 10.0

func (o *Options) applyDefaults(p *profile.Profile) {
	t, known := profile.Types[p.Type]
	if o.Width <= 0 {
		o.Width = 1200
	}
	if o.FrameHeight <= 0 {
		o.FrameHeight = 16
	}
	if o.FontSize <= 0 {
		o.FontSize = 12
	}
	switch {
	case o.MinWidth == 0:
		o.MinWidth = 0.1
	case o.MinWidth < 0:
		o.MinWidth = 0
	}
	if o.Title == "" {
		o.Title = "Flame Graph"
		if known {
			o.Title = t.Title
		}
	}
	if o.Palette == "" {
		o.Palette = "hot"
		if known {
			o.Palette = t.Palette
		}
	}
	if o.Subtitle == "" {
		o.Subtitle = "Total: " + p.FormatValue(p.Total())
		if hz := p.Frequency(); hz > 0 {
			o.Subtitle += " @ " + profile.FormatFrequency(hz)
		}
		if p.Lost > 0 {
			o.Subtitle += fmt.Sprintf(" · Lost events: %d", p.Lost)
		}
	}
}

type box struct {
	node  *profile.Node
	start uint64 // start offset within the root's value range
	depth int
}

// layout lays out the tree as flamegraph.pl does: children side by side in name order within their
// parent's range; nodes (and their subtrees) narrower than minWidth pixels are dropped.
func layout(root *profile.Node, scale, minWidth float64) (boxes []box, maxDepth int) {
	var walk func(n *profile.Node, start uint64, depth int)
	walk = func(n *profile.Node, start uint64, depth int) {
		if float64(n.Total)*scale < minWidth {
			return
		}
		boxes = append(boxes, box{node: n, start: start, depth: depth})
		if depth > maxDepth {
			maxDepth = depth
		}
		off := start
		for _, c := range n.Children {
			walk(c, off, depth+1)
			off += c.Total
		}
	}
	walk(root, 0, 0)
	return boxes, maxDepth
}

var xmlEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")

func esc(s string) string { return xmlEscaper.Replace(s) }

// fitText truncates text by average character width, with the same algorithm as fit() in the JS.
func fitText(name string, width, fontSize float64) string {
	maxChars := int((width - 6) / (fontSize * 0.59))
	if maxChars < 3 {
		return ""
	}
	r := []rune(name)
	if len(r) <= maxChars {
		return name
	}
	return string(r[:maxChars-2]) + ".."
}

// SVG renders the profile as an interactive SVG: hover for details, click to zoom, Ctrl-F to search.
func SVG(w io.Writer, p *profile.Profile, opt Options) error {
	return svgTree(w, p, profile.BuildTree(p), opt)
}

// svgTree renders a tree that is already built; p provides the unit of the values and the default title.
func svgTree(w io.Writer, p *profile.Profile, root *profile.Node, opt Options) error {
	opt.applyDefaults(p)

	fs := opt.FontSize
	fh := float64(opt.FrameHeight)
	width := float64(opt.Width)
	ypad1 := fs * 4.5  // title + subtitle
	ypad2 := fs*2 + 10 // the details line at the bottom

	var boxes []box
	maxDepth := 0
	scale := 0.0
	if root.Total > 0 {
		scale = (width - 2*xpad) / float64(root.Total)
		boxes, maxDepth = layout(root, scale, opt.MinWidth)
	}
	height := ypad1 + float64(maxDepth+1)*fh + ypad2

	bw := bufio.NewWriter(w)
	pf := func(format string, args ...any) { fmt.Fprintf(bw, format, args...) }

	pf(`<?xml version="1.0" standalone="no"?>
<svg version="1.1" xmlns="http://www.w3.org/2000/svg" width="%d" height="%.0f" viewBox="0 0 %d %.0f" onload="init()">
`, opt.Width, height, opt.Width, height)
	pf(`<defs><linearGradient id="bg" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#eeeeee" offset="5%%"/><stop stop-color="#eeeeb0" offset="95%%"/></linearGradient></defs>
<style type="text/css">
text { font-family: Verdana, "PingFang SC", "Microsoft YaHei", sans-serif; font-size: %.0fpx; fill: #000; }
#title { text-anchor: middle; font-size: %.0fpx; }
#subtitle { text-anchor: middle; fill: #555; }
#search, #matched { text-anchor: end; }
#search, #unzoom { cursor: pointer; }
.hide { display: none; }
g.f:hover rect { stroke: #000; stroke-width: 0.5; cursor: pointer; }
g.parent { opacity: 0.5; }
</style>
<script type="text/ecmascript"><![CDATA[
var width = %d, xpad = %g, fontSize = %g, minWidth = %g, total = %d;
%s]]></script>
`, fs, fs+5, opt.Width, xpad, fs, opt.MinWidth, root.Total, flamegraphJS)

	pf(`<rect x="0" y="0" width="%d" height="%.0f" fill="url(#bg)"/>
<text id="title" x="%.1f" y="%.1f">%s</text>
<text id="subtitle" x="%.1f" y="%.1f">%s</text>
<text id="unzoom" class="hide" x="%.1f" y="%.1f">Reset Zoom</text>
<text id="search" x="%.1f" y="%.1f">Search</text>
<text id="details" x="%.1f" y="%.1f"> </text>
<text id="matched" x="%.1f" y="%.1f"> </text>
`,
		opt.Width, height,
		width/2, fs*2, esc(opt.Title),
		width/2, fs*3.5, esc(opt.Subtitle),
		xpad, fs*2,
		width-xpad, fs*2,
		xpad, height-fs,
		width-xpad, height-fs)

	if root.Total == 0 {
		pf(`<text x="%.1f" y="%.1f" style="text-anchor:middle">No samples</text>
`, width/2, ypad1+fh)
	}

	// data attributes let ReadSVG reconstruct the profile from the SVG (so ufg explain can read SVGs)
	pf(`<g id="frames" data-type="%s" data-unit="%s"`, esc(p.Type), esc(string(p.Unit)))
	if hz := p.Frequency(); hz > 0 {
		pf(` data-freq="%d"`, hz)
	}
	if opt.diff {
		pf(` data-diff="1"`)
	}
	pf(">\n")
	total := float64(root.Total)
	for _, b := range boxes {
		n := b.node
		x := xpad + float64(b.start)*scale
		bwid := float64(n.Total) * scale
		var y float64
		if opt.Inverted {
			y = ypad1 + float64(b.depth)*fh
		} else {
			y = height - ypad2 - float64(b.depth+1)*fh
		}
		var fill, info string
		if opt.FrameColor != nil {
			fill = opt.FrameColor(n)
		} else {
			fill = Color(opt.Palette, n.Frame)
		}
		if opt.FrameInfo != nil {
			info = opt.FrameInfo(n)
		} else {
			info = fmt.Sprintf("%s (%s, %.2f%%", n.Frame.Name, p.FormatValue(n.Total), 100*float64(n.Total)/total)
			if n.Self > 0 && len(n.Children) > 0 {
				info += ", self " + p.FormatValue(n.Self)
			}
			info += ")"
		}
		pf(`<g class="f" data-n="%s" data-s="%d" data-v="%d" data-d="%d"%s><title>%s</title><rect x="%.2f" y="%.1f" width="%.2f" height="%.1f" rx="2" fill="%s" data-c="%s"/><text x="%.2f" y="%.1f">%s</text></g>
`,
			esc(n.Frame.Name), b.start, n.Total, b.depth, kindAttrs(n.Frame), esc(info),
			x, y, bwid, fh-1, fill, fill,
			x+3, y+fh-4.5, esc(fitText(n.Frame.Name, bwid, fs)))
	}
	pf("</g>\n</svg>\n")
	return bw.Flush()
}
