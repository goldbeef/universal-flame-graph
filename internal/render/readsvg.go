package render

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"ufg/internal/profile"
)

// 帧类型 / 角色在 SVG 中的写法（data-k / data-r），用户帧与主体角色省略。
var kindCodes = map[profile.FrameKind]string{
	profile.KindKernel:    "k",
	profile.KindJIT:       "j",
	profile.KindProcess:   "p",
	profile.KindSeparator: "s",
	profile.KindUnknown:   "u",
}

func kindAttrs(f profile.Frame) string {
	s := ""
	if c, ok := kindCodes[f.Kind]; ok {
		s += ` data-k="` + c + `"`
	}
	if f.Role == profile.RoleWaker {
		s += ` data-r="w"`
	}
	return s
}

// ErrDiffSVG 表示输入是差分火焰图：宽度取自其中一份 profile，前后的差异只在颜色里，无法还原。
var ErrDiffSVG = errors.New("this is a differential flame graph; its widths come from one profile and the change is only in the colors. Explain the two folded files instead")

// SVGInfo 是从 SVG 中读出的、profile 之外的信息。
type SVGInfo struct {
	KindsKnown bool // 较新的 ufg 生成，帧带有 data-k / data-r；较早的 SVG 里内核、JIT 帧无法区分
}

type svgBox struct {
	name       string
	start, val uint64
	depth      int
	kind       profile.FrameKind
	role       profile.Role
}

var (
	freqInSubtitle = regexp.MustCompile(`@ (\d+)Hz`)
)

// ReadSVG 从 ufg 生成的 SVG 火焰图还原 profile：每个帧都带有名字、起始偏移、值与深度
// （data-n / data-s / data-v / data-d），据此重建调用树，每个节点的 self（值减去子节点之和）
// 就是以它为叶子的样本。渲染时宽度不足 min-width 的帧被裁掉了，它们的权重因此算在父帧的 self 里。
//
// 类型、单位、频率取自 <g id="frames"> 的属性；较早生成的 SVG 没有这些属性时，按标题匹配类型、
// 从副标题读频率。
func ReadSVG(r io.Reader) (*profile.Profile, SVGInfo, error) {
	var info SVGInfo
	dec := xml.NewDecoder(r)
	dec.Strict = false
	dec.Entity = xml.HTMLEntity
	var boxes []svgBox
	var typ, unit, title, subtitle string
	var freq uint64
	sawFrames, isSVG := false, false
	var textID string
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, info, fmt.Errorf("reading SVG: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			attr := func(name string) (string, bool) {
				for _, a := range t.Attr {
					if a.Name.Local == name {
						return a.Value, true
					}
				}
				return "", false
			}
			switch t.Name.Local {
			case "svg":
				isSVG = true
			case "text":
				textID, _ = attr("id")
			case "g":
				if id, _ := attr("id"); id == "frames" {
					sawFrames = true
					typ, _ = attr("data-type")
					unit, _ = attr("data-unit")
					if v, ok := attr("data-freq"); ok {
						freq, _ = strconv.ParseUint(v, 10, 64)
					}
					if d, _ := attr("data-diff"); d == "1" {
						return nil, info, ErrDiffSVG
					}
					continue
				}
				if c, _ := attr("class"); c != "f" {
					continue
				}
				b, err := parseBox(attr)
				if err != nil {
					return nil, info, err
				}
				if _, ok := attr("data-k"); ok {
					info.KindsKnown = true
				}
				if _, ok := attr("data-r"); ok {
					info.KindsKnown = true
				}
				boxes = append(boxes, b)
			}
		case xml.CharData:
			switch textID {
			case "title":
				title += string(t)
			case "subtitle":
				subtitle += string(t)
			}
		case xml.EndElement:
			if t.Name.Local == "text" {
				textID = ""
			}
		}
	}
	if !isSVG {
		return nil, info, errors.New("not an SVG file")
	}
	if !sawFrames || len(boxes) == 0 {
		return nil, info, errors.New("no flame graph frames found; only SVGs made by ufg (record or render) can be read back")
	}
	if strings.HasPrefix(strings.TrimSpace(title), "Differential") {
		return nil, info, ErrDiffSVG
	}

	// 旧的 SVG：按标题认类型，从副标题读频率
	if typ == "" {
		for name, t := range profile.Types {
			if strings.TrimSpace(title) == t.Title {
				typ = name
			}
		}
	}
	if freq == 0 {
		if m := freqInSubtitle.FindStringSubmatch(subtitle); m != nil {
			freq, _ = strconv.ParseUint(m[1], 10, 64)
		}
	}

	p := &profile.Profile{Type: typ, Unit: profile.UnitSamples, Meta: map[string]string{}}
	if t, ok := profile.Types[typ]; ok {
		p.Unit = t.Unit
	}
	if unit != "" {
		p.Unit = profile.Unit(unit)
	}
	if freq > 0 && p.Unit == profile.UnitSamples {
		p.Meta[profile.MetaFrequency] = profile.FormatFrequency(freq)
	}
	if err := rebuild(p, boxes); err != nil {
		return nil, info, err
	}
	return p, info, nil
}

func parseBox(attr func(string) (string, bool)) (svgBox, error) {
	var b svgBox
	name, ok := attr("data-n")
	sv, ok1 := attr("data-s")
	vv, ok2 := attr("data-v")
	dv, ok3 := attr("data-d")
	if !ok || !ok1 || !ok2 || !ok3 {
		return b, errors.New("a frame lacks data-n/data-s/data-v/data-d; only SVGs made by ufg can be read back")
	}
	var err1, err2, err3 error
	b.name = name
	b.start, err1 = strconv.ParseUint(sv, 10, 64)
	b.val, err2 = strconv.ParseUint(vv, 10, 64)
	b.depth, err3 = strconv.Atoi(dv)
	if err1 != nil || err2 != nil || err3 != nil || b.depth < 0 {
		return b, fmt.Errorf("bad frame attributes for %q", name)
	}
	if k, ok := attr("data-k"); ok {
		for kind, c := range kindCodes {
			if c == k {
				b.kind = kind
			}
		}
	}
	if r, _ := attr("data-r"); r == "w" {
		b.role = profile.RoleWaker
	}
	return b, nil
}

// rebuild 由各帧的 (深度, 起始偏移, 值) 重建调用树并生成样本。深度 0 是虚拟根节点 all，不进栈。
func rebuild(p *profile.Profile, boxes []svgBox) error {
	sort.Slice(boxes, func(i, j int) bool {
		if boxes[i].depth != boxes[j].depth {
			return boxes[i].depth < boxes[j].depth
		}
		return boxes[i].start < boxes[j].start
	})
	type node struct {
		box      svgBox
		parent   int
		childSum uint64
	}
	nodes := make([]node, len(boxes))
	byDepth := map[int][]int{} // 每层按起始偏移排好序的节点下标
	for i, b := range boxes {
		nodes[i] = node{box: b, parent: -1}
		if b.depth > 0 {
			// 父节点：上一层中起始偏移 <= 本节点、且区间覆盖本节点的那个
			up := byDepth[b.depth-1]
			k := sort.Search(len(up), func(j int) bool { return boxes[up[j]].start > b.start }) - 1
			if k < 0 || boxes[up[k]].start+boxes[up[k]].val < b.start+b.val {
				return fmt.Errorf("frame %q at depth %d has no enclosing parent; the SVG is not a flame graph ufg can read", b.name, b.depth)
			}
			nodes[i].parent = up[k]
			nodes[up[k]].childSum += b.val
		}
		byDepth[b.depth] = append(byDepth[b.depth], i)
	}
	for i := range nodes {
		n := nodes[i]
		if n.box.val <= n.childSum || n.box.depth == 0 {
			continue
		}
		var stack []profile.Frame
		for j := i; j >= 0 && nodes[j].box.depth > 0; j = nodes[j].parent {
			b := nodes[j].box
			stack = append(stack, profile.Frame{Name: b.name, Kind: b.kind, Role: b.role})
		}
		for l, r := 0, len(stack)-1; l < r; l, r = l+1, r-1 {
			stack[l], stack[r] = stack[r], stack[l]
		}
		p.Samples = append(p.Samples, profile.Sample{Stack: stack, Value: n.box.val - n.childSum})
	}
	return nil
}
