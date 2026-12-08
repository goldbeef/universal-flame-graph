package render

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"ufg/internal/profile"
)

func folded(t *testing.T, s string) *profile.Profile {
	t.Helper()
	p, err := profile.ReadFolded(strings.NewReader(s), "")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// fills returns the fill color and hover text of each frame name.
func fills(t *testing.T, svg string) map[string][2]string {
	t.Helper()
	re := regexp.MustCompile(`data-n="([^"]*)"[^>]*><title>([^<]*)</title><rect [^>]*fill="([^"]*)"`)
	out := map[string][2]string{}
	for _, m := range re.FindAllStringSubmatch(svg, -1) {
		out[m[1]] = [2]string{m[3], m[2]}
	}
	return out
}

func TestDiffSVG(t *testing.T) {
	before := folded(t, "main;slow 10\nmain;fast 10\nmain;gone 5\n")
	after := folded(t, "main;slow 30\nmain;fast 10\nmain;new 10\n")

	render := func(o DiffOptions) map[string][2]string {
		var b bytes.Buffer
		if err := DiffSVG(&b, before, after, o); err != nil {
			t.Fatal(err)
		}
		return fills(t, b.String())
	}

	// not scaled: main +25 (largest, deepest red), slow +20 (red), fast unchanged (white), new is new (red)
	f := render(DiffOptions{})
	if got := f["main"][0]; got != rgb(255, 80, 80) {
		t.Errorf("main fill = %s, want the deepest red", got)
	}
	if got := f["slow"][0]; got != rgb(255, 115, 115) { // 255-175*0.8 = 115, on every architecture
		t.Errorf("slow fill = %s, want red at 20/25", got)
	}
	if got := f["fast"][0]; got != rgb(255, 255, 255) {
		t.Errorf("fast fill = %s, want white", got)
	}
	if !strings.Contains(f["new"][1], "new") || !strings.Contains(f["slow"][1], "+200.0%") {
		t.Errorf("tooltips: new %q, slow %q", f["new"][1], f["slow"][1])
	}
	if _, ok := f["gone"]; ok {
		t.Error("after-shaped graph should not draw frames that only exist in before")
	}

	// scaled: before totals 25 → 50 (×2), fast 10→20 vs 10, so fewer (blue)
	f = render(DiffOptions{Normalize: true})
	if got := f["fast"][0]; !strings.HasPrefix(got, "rgb(") || got == rgb(255, 255, 255) || !isBlue(got) {
		t.Errorf("normalized fast fill = %s, want blue", got)
	}

	// the shape of before: gone is visible and marked as gone (blue)
	f = render(DiffOptions{ShapeBefore: true})
	if g, ok := f["gone"]; !ok || !isBlue(g[0]) || !strings.Contains(g[1], "gone") {
		t.Errorf("before-shaped gone = %v, want a blue frame marked gone", g)
	}
	if _, ok := f["new"]; ok {
		t.Error("before-shaped graph should not draw frames that only exist in after")
	}
}

func isBlue(c string) bool {
	var r, g, b int
	n, _ := fmt.Sscanf(c, "rgb(%d,%d,%d)", &r, &g, &b)
	return n == 3 && b == 255 && r < 255
}

func TestDiffSVGUnitMismatch(t *testing.T) {
	a := folded(t, "x 1\n")
	b := folded(t, "x 1\n")
	b.Unit = profile.UnitNanoseconds
	if err := DiffSVG(&bytes.Buffer{}, a, b, DiffOptions{}); err == nil {
		t.Error("comparing samples with nanoseconds should fail")
	}
}
