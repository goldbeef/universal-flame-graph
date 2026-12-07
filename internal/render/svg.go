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

// Options 控制 SVG 渲染。零值字段使用默认值。
type Options struct {
	Title       string  // 默认取类型标题
	Subtitle    string  // 默认显示总量与丢失事件数
	Width       int     // 图宽（像素），默认 1200
	FrameHeight int     // 每层高度，默认 16
	FontSize    float64 // 默认 12
	MinWidth    float64 // 小于该像素宽度的帧不绘制，默认 0.1；负数表示不裁剪
	Inverted    bool    // icicle：根在顶部
	Palette     string  // 覆盖类型默认配色

	// FrameColor 与 FrameInfo 覆盖每一帧的颜色与悬停说明（差分火焰图用），为 nil 时按 Palette 着色、
	// 说明为「名字 (数值, 占比)」。
	FrameColor func(n *profile.Node) string
	FrameInfo  func(n *profile.Node) string

	diff bool // 差分火焰图：写进 SVG，ReadSVG 据此拒绝（数值只是形状）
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
	start uint64 // 在根节点值域内的起始偏移
	depth int
}

// layout 按 flamegraph.pl 的方式布局：子节点在父节点范围内按名称顺序依次排开，
// 宽度不足 minWidth 像素的节点（及其子树）被裁掉。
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

// fitText 按平均字宽截断文本，与 JS 中的 fit() 保持同一算法。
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

// SVG 把 profile 渲染为可交互的 SVG：悬停显示详情，点击缩放，Ctrl-F 搜索。
func SVG(w io.Writer, p *profile.Profile, opt Options) error {
	return svgTree(w, p, profile.BuildTree(p), opt)
}

// svgTree 渲染一棵已经建好的树；p 提供数值的单位与默认标题。
func svgTree(w io.Writer, p *profile.Profile, root *profile.Node, opt Options) error {
	opt.applyDefaults(p)

	fs := opt.FontSize
	fh := float64(opt.FrameHeight)
	width := float64(opt.Width)
	ypad1 := fs * 4.5  // 标题 + 副标题
	ypad2 := fs*2 + 10 // 底部详情行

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

	// 数据属性：让 ReadSVG 能从 SVG 还原出 profile（ufg explain 可以直接读 SVG）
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
