package collector

import (
	"reflect"
	"slices"
	"testing"

	"ufg/internal/profile"
)

func TestParseStates(t *testing.T) {
	cases := map[string]uint32{"R,S,D": StateAll, "d": StateD, " S , R ": StateS | StateR}
	for in, want := range cases {
		got, err := ParseStates(in)
		if err != nil || got != want {
			t.Errorf("ParseStates(%q) = %b, %v; want %b", in, got, err, want)
		}
	}
	for _, in := range []string{"", "X", ","} {
		if _, err := ParseStates(in); err == nil {
			t.Errorf("ParseStates(%q) succeeded", in)
		}
	}
}

func TestParseCPUList(t *testing.T) {
	got, err := parseCPUList("0-2,5,7-8\n")
	if err != nil || !reflect.DeepEqual(got, []int{0, 1, 2, 5, 7, 8}) {
		t.Errorf("got %v, %v", got, err)
	}
	for _, in := range []string{"", "a", "3-1", "1-x"} {
		if _, err := parseCPUList(in); err == nil {
			t.Errorf("parseCPUList(%q) succeeded", in)
		}
	}
}

func TestNewUnknownType(t *testing.T) {
	if _, err := New("nope"); err == nil {
		t.Error("New(nope) succeeded")
	}
}

func TestDropRepeatedLeaf(t *testing.T) {
	cases := []struct{ in, want []uint64 }{
		{[]uint64{0x10, 0x10, 0x20}, []uint64{0x10, 0x20}},       // tracepoint: the pc equals the first return address
		{[]uint64{0x10, 0x20, 0x20}, []uint64{0x10, 0x20, 0x20}}, // deeper repeats (recursion) stay
		{[]uint64{0x10, 0x20}, []uint64{0x10, 0x20}},
		{[]uint64{0x10}, []uint64{0x10}},
		{nil, nil},
	}
	for _, c := range cases {
		if got := dropRepeatedLeaf(c.in); !slices.Equal(got, c.want) {
			t.Errorf("dropRepeatedLeaf(%x) = %x, want %x", c.in, got, c.want)
		}
	}
}

func TestTrimTracingLeaf(t *testing.T) {
	names := []string{"worker_thread", "schedule", "__schedule", "__bpf_trace_sched_switch", "bpf_trace_run4", "bpf_prog_6deef7357e7b4530", "bpf_prog_6deef7357e7b4530"}
	var in []profile.Frame
	for _, n := range names {
		in = append(in, profile.Frame{Name: n, Kind: profile.KindKernel})
	}
	got := trimTracingLeaf(in)
	if len(got) != 3 || got[2].Name != "__schedule" {
		t.Errorf("trimTracingLeaf = %+v", got)
	}
	// When JIT addresses resolve to unrecognizable names, frames after the machinery go too.
	junk := []profile.Frame{{Name: "schedule"}, {Name: "__bpf_trace_sched_switch"}, {Name: "bpf_trace_run4"}, {Name: "kprobe_insn_page"}, {Name: "kprobe_insn_page"}}
	if got := trimTracingLeaf(junk); len(got) != 1 || got[0].Name != "schedule" {
		t.Errorf("trimTracingLeaf(junk) = %+v", got)
	}
	// Frames of the same name outside the window (far from the leaf) are untouched.
	var deep []profile.Frame
	deep = append(deep, profile.Frame{Name: "bpf_prog_x"})
	for i := 0; i < tracingWindow; i++ {
		deep = append(deep, profile.Frame{Name: "f"})
	}
	if got := trimTracingLeaf(deep); len(got) != len(deep) {
		t.Errorf("trimmed a frame outside the leaf window: %d -> %d", len(deep), len(got))
	}
	if got := trimTracingLeaf(nil); len(got) != 0 {
		t.Errorf("nil input: %+v", got)
	}
}

func TestInsertLeafCaller(t *testing.T) {
	// Address space: 0x1000 leaf, 0x2000 caller, 0x3000 grand, 0x4000 an unresolved function in another module.
	resolve := func(ip uint64) profile.Frame {
		switch ip &^ 0xfff {
		case 0x1000:
			return profile.Frame{Name: "leaf", Kind: profile.KindUser}
		case 0x2000:
			return profile.Frame{Name: "caller", Kind: profile.KindUser}
		case 0x3000:
			return profile.Frame{Name: "grand", Kind: profile.KindUser}
		case 0x4000, 0x5000:
			return profile.Frame{Name: "[lib.so]", Kind: profile.KindUnknown}
		}
		return profile.Frame{Name: "[unknown]", Kind: profile.KindUnknown}
	}
	pac := uint64(0x0055) << 48 // arm64 pointer authentication bits
	cases := []struct {
		name string
		user []uint64
		lr   uint64
		want []uint64
	}{
		{"frameless leaf: caller restored", []uint64{0x1010, 0x3020}, 0x2030, []uint64{0x1010, 0x2030, 0x3020}},
		{"signed LR is stripped", []uint64{0x1010, 0x3020}, 0x2030 | pac, []uint64{0x1010, 0x2030, 0x3020}},
		{"leaf with frame record: LR equals user[1]", []uint64{0x1010, 0x2030, 0x3020}, 0x2030, []uint64{0x1010, 0x2030, 0x3020}},
		{"LR inside the leaf (stale)", []uint64{0x1010, 0x2030, 0x3020}, 0x1008, []uint64{0x1010, 0x2030, 0x3020}},
		{"LR outside any mapping", []uint64{0x1010, 0x3020}, 0x9000, []uint64{0x1010, 0x3020}},
		{"same unresolved module: ambiguous", []uint64{0x4010, 0x3020}, 0x5030, []uint64{0x4010, 0x3020}},
		{"no LR", []uint64{0x1010, 0x3020}, 0, []uint64{0x1010, 0x3020}},
		{"single-frame stack", []uint64{0x1010}, 0x2030, []uint64{0x1010, 0x2030}},
		{"no user stack", nil, 0x2030, nil},
	}
	for _, c := range cases {
		in := append([]uint64(nil), c.user...)
		got := insertLeafCaller(in, c.lr, resolve)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: got %#x, want %#x", c.name, got, c.want)
		}
		if !slices.Equal(in, c.user) {
			t.Errorf("%s: input modified to %#x", c.name, in)
		}
	}
}

func TestCommFrames(t *testing.T) {
	names := func(fs []profile.Frame) []string {
		var out []string
		for _, f := range fs {
			if f.Kind != profile.KindProcess {
				t.Errorf("frame %q has kind %d, want KindProcess", f.Name, f.Kind)
			}
			out = append(out, f.Name)
		}
		return out
	}
	cases := []struct {
		mode, pcomm, comm string
		want              []string
	}{
		{CommBoth, "java", "GC Thread#0", []string{"java", "GC Thread#0"}},
		{CommBoth, "redis-server", "redis-server", []string{"redis-server"}}, // single-threaded: no repeat
		{CommBoth, "", "kworker/0:1", []string{"kworker/0:1"}},               // no process name: the thread name
		{CommProcess, "java", "GC Thread#0", []string{"java"}},
		{CommThread, "java", "GC Thread#0", []string{"GC Thread#0"}},
	}
	for _, c := range cases {
		if got := names(commFrames(c.mode, c.pcomm, c.comm)); !slices.Equal(got, c.want) {
			t.Errorf("commFrames(%s, %q, %q) = %q, want %q", c.mode, c.pcomm, c.comm, got, c.want)
		}
	}
	for _, m := range CommModes {
		if ValidComm(m) != nil {
			t.Errorf("ValidComm(%q) failed", m)
		}
	}
	if ValidComm("pid") == nil {
		t.Error(`ValidComm("pid") succeeded`)
	}
}
