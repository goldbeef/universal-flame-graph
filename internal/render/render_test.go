package render

import (
	"bytes"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"ufg/internal/profile"
)

func readTestdata(t *testing.T, name, typ string) *profile.Profile {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := profile.ReadFolded(f, typ)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func renderSVG(t *testing.T, p *profile.Profile, opt Options) string {
	t.Helper()
	var buf bytes.Buffer
	if err := SVG(&buf, p, opt); err != nil {
		t.Fatal(err)
	}
	// It must be well-formed XML.
	dec := xml.NewDecoder(bytes.NewReader(buf.Bytes()))
	for {
		_, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("SVG is not well-formed XML: %v", err)
		}
	}
	return buf.String()
}

var frameRe = regexp.MustCompile(`<g class="f" data-n="([^"]*)" data-s="(\d+)" data-v="(\d+)" data-d="(\d+)"[^>]*><title>[^<]*</title><rect x="([\d.]+)" y="([\d.]+)" width="([\d.]+)"[^>]*fill="([^"]+)"`)

type frameAttr struct {
	name    string
	s, v, d uint64
	x, y, w float64
	fill    string
}

func frames(svg string) []frameAttr {
	var out []frameAttr
	for _, m := range frameRe.FindAllStringSubmatch(svg, -1) {
		fa := frameAttr{name: m[1], fill: m[8]}
		fa.s, _ = strconv.ParseUint(m[2], 10, 64)
		fa.v, _ = strconv.ParseUint(m[3], 10, 64)
		fa.d, _ = strconv.ParseUint(m[4], 10, 64)
		fa.x, _ = strconv.ParseFloat(m[5], 64)
		fa.y, _ = strconv.ParseFloat(m[6], 64)
		fa.w, _ = strconv.ParseFloat(m[7], 64)
		out = append(out, fa)
	}
	return out
}

func find(fs []frameAttr, name string) (frameAttr, bool) {
	for _, f := range fs {
		if f.name == name {
			return f, true
		}
	}
	return frameAttr{}, false
}

func TestSVGLayout(t *testing.T) {
	p := readTestdata(t, "oncpu.folded", "oncpu")
	svg := renderSVG(t, p, Options{})
	fs := frames(svg)
	root, ok := find(fs, "all")
	if !ok {
		t.Fatal("no root frame")
	}
	if root.v != p.Total() || root.x != xpad || root.w != 1200-2*xpad {
		t.Errorf("root frame = %+v", root)
	}
	// A normal flame graph: children above parents.
	nginx, _ := find(fs, "nginx")
	if nginx.d != 1 || !(nginx.y < root.y) {
		t.Errorf("nginx frame = %+v, root y %.1f", nginx, root.y)
	}
	// Kernel frames use the orange of the hot palette, unlike user frames.
	k, ok := find(fs, "do_syscall_64")
	if !ok || !strings.HasPrefix(k.fill, "rgb(2") {
		t.Errorf("kernel frame = %+v", k)
	}
	if !strings.Contains(svg, "On-CPU Flame Graph") || !strings.Contains(svg, "Total: 770 samples") {
		t.Error("missing title or subtitle")
	}
}

func TestSVGShowsCPUTime(t *testing.T) {
	p := readTestdata(t, "oncpu.folded", "oncpu")
	p.Meta[profile.MetaFrequency] = profile.FormatFrequency(99)
	svg := renderSVG(t, p, Options{})
	if !strings.Contains(svg, "Total: 770 samples ≈ 7.778s CPU @ 99Hz") {
		t.Error("subtitle lacks CPU time")
	}
	if !strings.Contains(svg, "<title>all (770 samples ≈ 7.778s CPU, 100.00%)</title>") {
		t.Error("tooltip lacks CPU time")
	}
}

func TestSVGInverted(t *testing.T) {
	p := readTestdata(t, "oncpu.folded", "oncpu")
	fs := frames(renderSVG(t, p, Options{Inverted: true}))
	root, _ := find(fs, "all")
	nginx, _ := find(fs, "nginx")
	if !(nginx.y > root.y) {
		t.Errorf("inverted: nginx y %.1f should be below root y %.1f", nginx.y, root.y)
	}
}

func TestSVGMinWidthPrunes(t *testing.T) {
	p := &profile.Profile{Unit: profile.UnitSamples, Samples: []profile.Sample{
		{Stack: []profile.Frame{{Name: "big"}}, Value: 1_000_000},
		{Stack: []profile.Frame{{Name: "tiny"}, {Name: "tinychild"}}, Value: 1},
	}}
	fs := frames(renderSVG(t, p, Options{}))
	if _, ok := find(fs, "tiny"); ok {
		t.Error("tiny frame should be pruned at default min width")
	}
	if _, ok := find(fs, "tinychild"); ok {
		t.Error("children of pruned frames should be pruned")
	}
	fs = frames(renderSVG(t, p, Options{MinWidth: -1}))
	if _, ok := find(fs, "tinychild"); !ok {
		t.Error("negative min width should keep all frames")
	}
}

func TestSVGOffwakeColorsByRole(t *testing.T) {
	p := readTestdata(t, "offwake.folded", "offwake")
	svg := renderSVG(t, p, Options{})
	fs := frames(svg)
	blocked, ok1 := find(fs, "LockAcquireExtended")
	waker, ok2 := find(fs, "LWLockRelease")
	if !ok1 || !ok2 {
		t.Fatal("expected frames missing")
	}
	if blocked.fill != Color("io", profile.Frame{Name: blocked.name}) {
		t.Errorf("blocked frame should use io palette, got %s", blocked.fill)
	}
	if waker.fill != Color("wakeup", profile.Frame{Name: waker.name}) {
		t.Errorf("waker frame should use wakeup palette, got %s", waker.fill)
	}
	if !strings.Contains(svg, "Total: 1.4s") {
		t.Error("subtitle should show total in time units")
	}
}

func TestSVGEscapesAndEmpty(t *testing.T) {
	p := &profile.Profile{Unit: profile.UnitSamples, Samples: []profile.Sample{
		{Stack: []profile.Frame{{Name: `std::vector<int>::push_back"&'`}}, Value: 1},
	}}
	renderSVG(t, p, Options{Title: "<b>&</b>"}) // renderSVG checks well-formedness
	svg := renderSVG(t, &profile.Profile{Unit: profile.UnitSamples}, Options{})
	if !strings.Contains(svg, "No samples") {
		t.Error("empty profile should say No samples")
	}
}

func TestFitText(t *testing.T) {
	if got := fitText("short", 1000, 12); got != "short" {
		t.Errorf("got %q", got)
	}
	if got := fitText("a_rather_long_function_name", 60, 12); got != "a_rat.." {
		t.Errorf("got %q", got)
	}
	if got := fitText("abc", 10, 12); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestColorDeterministic(t *testing.T) {
	f := profile.Frame{Name: "ngx_http_handler"}
	for _, pal := range Palettes {
		if Color(pal, f) != Color(pal, f) {
			t.Errorf("palette %s not deterministic", pal)
		}
	}
	if Color("io", f) == Color("hot", f) {
		t.Error("palettes should differ")
	}
}

func TestWriteFormats(t *testing.T) {
	p := readTestdata(t, "oncpu.folded", "oncpu")
	var buf bytes.Buffer
	if err := Write(&buf, p, "folded", Options{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "longest_match 310\n") {
		t.Errorf("folded output:\n%s", buf.String())
	}
	if err := Write(&buf, p, "png", Options{}); err == nil {
		t.Error("unknown format should fail")
	}
	if FormatFromPath("x.pb.gz") != "pprof" || FormatFromPath("x.pprof") != "pprof" {
		t.Error("FormatFromPath pprof")
	}
	if FormatFromPath("x.folded") != "folded" || FormatFromPath("x.SVG") != "svg" {
		t.Error("FormatFromPath")
	}
}
