package profile

import (
	"bytes"
	"strings"
	"testing"
)

func mustRead(t *testing.T, in, typ string) *Profile {
	t.Helper()
	p, err := ReadFolded(strings.NewReader(in), typ)
	if err != nil {
		t.Fatalf("ReadFolded: %v", err)
	}
	return p
}

func TestReadFoldedAnnotations(t *testing.T) {
	p := mustRead(t, "# comment\n\nmain;foo;sys_read_[k] 3\nmain;bar_[j] 2.6\n", "oncpu")
	if len(p.Samples) != 2 {
		t.Fatalf("got %d samples, want 2", len(p.Samples))
	}
	s := p.Samples[0]
	if s.Value != 3 || len(s.Stack) != 3 {
		t.Fatalf("sample 0 = %+v", s)
	}
	if got := s.Stack[2]; got.Name != "sys_read" || got.Kind != KindKernel {
		t.Errorf("kernel frame = %+v", got)
	}
	if got := p.Samples[1]; got.Value != 3 || got.Stack[1].Kind != KindJIT || got.Stack[1].Name != "bar" {
		t.Errorf("float value / jit frame = %+v", got)
	}
	if p.Unit != UnitSamples {
		t.Errorf("unit = %s", p.Unit)
	}
}

func TestReadFoldedOffwakeRoles(t *testing.T) {
	p := mustRead(t, "app;read;schedule_[k];--;try_to_wake_up_[k];writer 10\n", "offwake")
	st := p.Samples[0].Stack
	wantRoles := []Role{RolePrimary, RolePrimary, RolePrimary, RolePrimary, RoleWaker, RoleWaker}
	for i, f := range st {
		if f.Role != wantRoles[i] {
			t.Errorf("frame %d %q role = %d, want %d", i, f.Name, f.Role, wantRoles[i])
		}
	}
	if st[3].Kind != KindSeparator {
		t.Errorf("separator kind = %d", st[3].Kind)
	}
	if p.Unit != UnitNanoseconds {
		t.Errorf("unit = %s", p.Unit)
	}
}

func TestReadFoldedErrors(t *testing.T) {
	for _, in := range []string{"nospace\n", "a;b x\n", "a;b -1\n"} {
		if _, err := ReadFolded(strings.NewReader(in), ""); err == nil {
			t.Errorf("ReadFolded(%q) succeeded, want error", in)
		}
	}
}

func TestFoldedRoundTrip(t *testing.T) {
	in := &Profile{Samples: []Sample{
		{Stack: []Frame{{Name: "app"}, {Name: "f;g"}, {Name: "vfs_read", Kind: KindKernel}}, Value: 5},
		{Stack: []Frame{{Name: "app"}, {Name: "f;g"}, {Name: "vfs_read", Kind: KindKernel}}, Value: 7},
		{Stack: []Frame{
			{Name: "app"}, {Name: "schedule", Kind: KindKernel},
			{Name: Separator, Kind: KindSeparator},
			{Name: "try_to_wake_up", Kind: KindKernel, Role: RoleWaker}, {Name: "w", Role: RoleWaker},
		}, Value: 1},
	}}
	var buf bytes.Buffer
	if err := WriteFolded(&buf, in); err != nil {
		t.Fatal(err)
	}
	want := "app;f:g;vfs_read_[k] 12\n" +
		"app;schedule_[k];--;try_to_wake_up_[k]_[w];w_[w] 1\n"
	if buf.String() != want {
		t.Fatalf("WriteFolded =\n%s\nwant\n%s", buf.String(), want)
	}
	out := mustRead(t, buf.String(), "")
	var buf2 bytes.Buffer
	if err := WriteFolded(&buf2, out); err != nil {
		t.Fatal(err)
	}
	if buf2.String() != want {
		t.Errorf("round trip changed output:\n%s", buf2.String())
	}
	if f := out.Samples[1].Stack[3]; f.Kind != KindKernel || f.Role != RoleWaker || f.Name != "try_to_wake_up" {
		t.Errorf("waker kernel frame = %+v", f)
	}
}

func TestBuildTree(t *testing.T) {
	p := mustRead(t, "a;c 1\na;b;x 2\na;b 3\nz 4\n", "")
	root := BuildTree(p)
	if root.Total != 10 {
		t.Fatalf("root total = %d", root.Total)
	}
	if len(root.Children) != 2 || root.Children[0].Frame.Name != "a" || root.Children[1].Frame.Name != "z" {
		t.Fatalf("root children not sorted: %+v", root.Children)
	}
	a := root.Children[0]
	if a.Total != 6 || a.Self != 0 {
		t.Errorf("a total/self = %d/%d", a.Total, a.Self)
	}
	b := a.Children[0]
	if b.Frame.Name != "b" || b.Total != 5 || b.Self != 3 {
		t.Errorf("b = %s total %d self %d", b.Frame.Name, b.Total, b.Self)
	}
	if d := root.Depth(); d != 3 {
		t.Errorf("depth = %d, want 3", d)
	}
}

func TestBuildTreeKeepsRolesApart(t *testing.T) {
	// Frames of the same name in different roles must not merge (both the blocked and the waker side of
	// off-wake may have schedule).
	p := &Profile{Samples: []Sample{
		{Stack: []Frame{{Name: "f"}}, Value: 1},
		{Stack: []Frame{{Name: "f", Role: RoleWaker}}, Value: 1},
	}}
	if n := len(BuildTree(p).Children); n != 2 {
		t.Errorf("got %d children, want 2", n)
	}
}

func TestUnitFormat(t *testing.T) {
	cases := map[string]string{
		UnitNanoseconds.Format(1_500_000):       "1.5ms",
		UnitNanoseconds.Format(415_016_440_000): "6m55.016s",
		UnitNanoseconds.Format(1_234):           "1µs",
		UnitSamples.Format(3):                   "3 samples",
		UnitFaults.Format(1):                    "1 faults",
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestFormatValueCPUTime(t *testing.T) {
	p := &Profile{Unit: UnitSamples, Meta: map[string]string{MetaFrequency: FormatFrequency(99)}}
	if hz := p.Frequency(); hz != 99 {
		t.Fatalf("Frequency = %d", hz)
	}
	cases := map[uint64]string{
		331: "331 samples ≈ 3.343s CPU",
		3:   "3 samples ≈ 30.303ms CPU",
		0:   "0 samples ≈ 0s CPU",
	}
	for v, want := range cases {
		if got := p.FormatValue(v); got != want {
			t.Errorf("FormatValue(%d) = %q, want %q", v, got, want)
		}
	}
	// With an unknown or invalid frequency, or not sample counts, only the raw value is shown.
	for _, q := range []*Profile{
		{Unit: UnitSamples, Meta: map[string]string{}},
		{Unit: UnitSamples, Meta: map[string]string{MetaFrequency: "fast"}},
		{Unit: UnitFaults, Meta: map[string]string{MetaFrequency: "99Hz"}},
	} {
		if got, want := q.FormatValue(5), q.Unit.Format(5); got != want {
			t.Errorf("FormatValue without usable frequency = %q, want %q", got, want)
		}
	}
}
