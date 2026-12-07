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

// How frame kinds / roles are written in SVGs (data-k / data-r); user frames and the primary role are omitted.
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

// ErrDiffSVG means the input is a differential flame graph: widths come from one of the profiles and
// the difference is only in the colors, so it cannot be reconstructed.
var ErrDiffSVG = errors.New("this is a differential flame graph; its widths come from one profile and the change is only in the colors. Explain the two folded files instead")

// SVGInfo is what is read from an SVG besides the profile.
type SVGInfo struct {
	KindsKnown bool // made by a newer ufg, frames carry data-k / data-r; in older SVGs kernel and JIT frames cannot be told apart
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

// ReadSVG reconstructs a profile from a flame graph SVG made by ufg: every frame carries its name,
// start offset, value and depth (data-n / data-s / data-v / data-d), from which the call tree is
// rebuilt; each node's self (value minus its children's) is the samples with it as the leaf. Frames
// narrower than min-width were dropped at render time, so their weight counts toward the parent's self.
//
// Type, unit and frequency come from the attributes of <g id="frames">; older SVGs without them get the
// type from the title and the frequency from the subtitle.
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

	// an older SVG: type from the title, frequency from the subtitle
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

// rebuild rebuilds the call tree from each frame's (depth, start offset, value) and produces samples.
// Depth 0 is the virtual root "all", which is not part of the stacks.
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
	byDepth := map[int][]int{} // node indexes per depth, sorted by start offset
	for i, b := range boxes {
		nodes[i] = node{box: b, parent: -1}
		if b.depth > 0 {
			// the parent: the node one level up whose range starts at or before this node and covers it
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
