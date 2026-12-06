package collector

import (
	"reflect"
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
	// JIT 地址被解析成无法识别的名字时，框架帧之后的帧也一并去掉。
	junk := []profile.Frame{{Name: "schedule"}, {Name: "__bpf_trace_sched_switch"}, {Name: "bpf_trace_run4"}, {Name: "kprobe_insn_page"}, {Name: "kprobe_insn_page"}}
	if got := trimTracingLeaf(junk); len(got) != 1 || got[0].Name != "schedule" {
		t.Errorf("trimTracingLeaf(junk) = %+v", got)
	}
	// 窗口之外（远离叶子）的同名帧不受影响。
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
