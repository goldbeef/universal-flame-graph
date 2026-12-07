package render

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
	"testing"

	"ufg/internal/profile"
)

func foldedOf(t *testing.T, p *profile.Profile) string {
	t.Helper()
	var b bytes.Buffer
	if err := profile.WriteFolded(&b, p); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func roundTrip(t *testing.T, p *profile.Profile, opt Options) (*profile.Profile, SVGInfo, string) {
	t.Helper()
	var svg bytes.Buffer
	if err := SVG(&svg, p, opt); err != nil {
		t.Fatal(err)
	}
	q, info, err := ReadSVG(bytes.NewReader(svg.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	return q, info, svg.String()
}

const offwakeFolded = `app;main;pthread_cond_wait;futex_wait_[k];schedule_[k];--;worker_[w];pthread_cond_signal_[w];futex_wake_[k]_[w] 3000000
app;main;read;vfs_read_[k];schedule_[k] 1500000
app;main;read;vfs_read_[k];schedule_[k];--;irq_[k]_[w] 500000
app;helper;nanosleep_[j] 7
`

func TestReadSVGRoundTrip(t *testing.T) {
	p, err := profile.ReadFolded(strings.NewReader(offwakeFolded), "offwake")
	if err != nil {
		t.Fatal(err)
	}
	for i := range p.Samples {
		p.Samples[i].Stack[0].Kind = profile.KindProcess // like record: process frames at the root
	}
	q, info, _ := roundTrip(t, p, Options{MinWidth: -1})
	if got, want := foldedOf(t, q), foldedOf(t, p); got != want {
		t.Errorf("round trip changed the stacks:\n got %s\nwant %s", got, want)
	}
	if !info.KindsKnown || q.Type != "offwake" || q.Unit != profile.UnitNanoseconds {
		t.Errorf("info %+v, type %q, unit %q", info, q.Type, q.Unit)
	}
	for _, s := range q.Samples {
		if s.Stack[0].Kind != profile.KindProcess {
			t.Errorf("stack %v: root lost its process kind", s.Stack)
		}
	}

	// on-CPU: the frequency comes back too
	c, _ := profile.ReadFolded(strings.NewReader("app;_start;main;work 30\napp;_start;main;idle 3\n"), "oncpu")
	c.Meta[profile.MetaFrequency] = "99Hz"
	q, _, _ = roundTrip(t, c, Options{})
	if q.Frequency() != 99 || q.Total() != 33 {
		t.Errorf("oncpu round trip: freq %d, total %d", q.Frequency(), q.Total())
	}
}

// Frames too narrow to draw count toward the parent's self; the total is unchanged.
func TestReadSVGPruned(t *testing.T) {
	p, _ := profile.ReadFolded(strings.NewReader("app;main;big 1000000\napp;main;tiny 1\n"), "oncpu")
	q, _, svg := roundTrip(t, p, Options{})
	if strings.Contains(svg, `data-n="tiny"`) {
		t.Fatal("expected tiny to be pruned at the default min-width")
	}
	if q.Total() != p.Total() {
		t.Errorf("total %d, want %d", q.Total(), p.Total())
	}
	if !strings.Contains(foldedOf(t, q), "app;main 1\n") {
		t.Errorf("pruned weight should become main's self:\n%s", foldedOf(t, q))
	}
}

// SVGs made earlier lack data-type / data-k and the like: the type comes from the title, the frequency
// from the subtitle.
func TestReadSVGOld(t *testing.T) {
	c, _ := profile.ReadFolded(strings.NewReader("app;_start;main;work_[k] 30\n"), "oncpu")
	c.Meta[profile.MetaFrequency] = "99Hz"
	var svg bytes.Buffer
	SVG(&svg, c, Options{})
	old := regexp.MustCompile(` data-(type|unit|freq|k|r)="[^"]*"`).ReplaceAllString(svg.String(), "")
	q, info, err := ReadSVG(strings.NewReader(old))
	if err != nil {
		t.Fatal(err)
	}
	if info.KindsKnown || q.Type != "oncpu" || q.Frequency() != 99 || q.Total() != 30 {
		t.Errorf("old SVG: info %+v, type %q, freq %d, total %d", info, q.Type, q.Frequency(), q.Total())
	}
}

func TestReadSVGRejects(t *testing.T) {
	a, _ := profile.ReadFolded(strings.NewReader("app;main;x 1\n"), "oncpu")
	var d bytes.Buffer
	if err := DiffSVG(&d, a, a, DiffOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadSVG(&d); !errors.Is(err, ErrDiffSVG) {
		t.Errorf("diff SVG: err = %v", err)
	}
	if _, _, err := ReadSVG(strings.NewReader(`<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>`)); err == nil {
		t.Error("an SVG without frames should be rejected")
	}
	if _, _, err := ReadSVG(strings.NewReader("app;main 1\n")); err == nil {
		t.Error("a folded file is not an SVG")
	}
}
