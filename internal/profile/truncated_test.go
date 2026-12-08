package profile

import (
	"strings"
	"testing"
)

func TestTruncatedUserStacks(t *testing.T) {
	proc := Frame{Name: "app", Kind: KindProcess}
	u := func(n string) Frame { return Frame{Name: n, Kind: KindUser} }
	k := func(n string) Frame { return Frame{Name: n, Kind: KindKernel} }
	p := &Profile{Samples: []Sample{
		{Stack: []Frame{proc, u("_start"), u("main"), u("work")}, Value: 10},                  // complete
		{Stack: []Frame{proc, u("thread_start"), u("worker"), k("schedule")}, Value: 5},       // complete (thread)
		{Stack: []Frame{proc, u("middle"), u("leaf")}, Value: 30},                             // truncated
		{Stack: []Frame{proc, u("leaf"), k("do_sys_open")}, Value: 7},                         // truncated
		{Stack: []Frame{proc, {Name: "[app]", Kind: KindUnknown}, u("f")}, Value: 100},        // unsymbolized root: no verdict
		{Stack: []Frame{{Name: "kworker", Kind: KindProcess}, k("worker_thread")}, Value: 50}, // no user stack
		// arm64 skipped main along x29: the outermost is _start, but the leaf's caller follows __libc_start_main directly
		{Stack: []Frame{proc, u("_start"), u("__libc_start_main"), u("path_a_middle"), u("path_a_leaf")}, Value: 20},
		{Stack: []Frame{proc, u("_start"), u("__libc_start_main"), u("__libc_start_call_main"), u("main")}, Value: 3},
		{Stack: []Frame{proc, u("_start"), u("__libc_start_main"), {Name: "[libc.so.6]", Kind: KindUnknown}, u("main")}, Value: 4},
		// Go: a goroutine, a thread's g0 stack, and runtime code switched onto g0 are all complete
		{Stack: []Frame{proc, u("runtime.goexit.abi0"), u("runtime.main"), u("main.main")}, Value: 1000},
		{Stack: []Frame{proc, u("runtime.mstart.abi0"), u("runtime.mstart0"), u("runtime.sysmon")}, Value: 1000},
		{Stack: []Frame{proc, u("runtime.mcall"), u("runtime.park_m"), k("schedule")}, Value: 1000},
		{Stack: []Frame{proc, u("runtime.systemstack.abi0"), u("runtime.exitsyscall.func3")}, Value: 1000},
		{Stack: []Frame{proc, u("runtime.morestack.abi0"), u("runtime.newstack")}, Value: 1000},
	}}
	tr, judged, users := TruncatedUserStacks(p)
	if tr != 57 || judged != 5079 || users != 5179 {
		t.Errorf("TruncatedUserStacks = %d/%d/%d, want 57/5079/5179", tr, judged, users)
	}
}

func TestMostlyTruncated(t *testing.T) {
	proc := Frame{Name: "app", Kind: KindProcess}
	u := func(n string) Frame { return Frame{Name: n, Kind: KindUser} }
	libc := Frame{Name: "[libc.so.6]", Kind: KindUnknown}
	// a libc without local symbols: the thread entries cannot be named, so almost nothing can be
	// judged; the few truncated stacks that can must not make the whole profile look incomplete
	p := &Profile{Samples: []Sample{
		{Stack: []Frame{proc, libc, libc, u("thread_native_entry"), u("run")}, Value: 1000},
		{Stack: []Frame{proc, u("accept")}, Value: 5},
	}}
	if bad, _ := MostlyTruncated(p, 0.5); bad {
		t.Error("judged 5 of 1005 by weight: no verdict expected")
	}
	p.Samples = append(p.Samples, Sample{Stack: []Frame{proc, u("middle"), u("leaf")}, Value: 500})
	if bad, share := MostlyTruncated(p, 0.5); !bad || share != 1 {
		t.Errorf("MostlyTruncated = %v, %v; want true, 1", bad, share)
	}
}

func TestInferProcessFrames(t *testing.T) {
	p, err := ReadFolded(strings.NewReader(`app;_start;main;work 10
app;worker-1;start_thread;loop;work 5
app;worker-1;loop;work 2
app;deep_fn;work 1
other;helper 1
`), "")
	if err != nil {
		t.Fatal(err)
	}
	if n := InferProcessFrames(p); n != 4 {
		t.Errorf("changed %d samples, want 4", n)
	}
	// frames marked process / thread at the root of each stack; other never precedes a complete stack, so it is uncertain and left alone
	want := map[string]int{
		"app;_start;main;work":                1,
		"app;worker-1;start_thread;loop;work": 2,
		"app;worker-1;loop;work":              2,
		"app;deep_fn;work":                    1,
		"other;helper":                        0,
	}
	for _, s := range p.Samples {
		key, n := encodeStack(s.Stack), 0
		for n < len(s.Stack) && s.Stack[n].Kind == KindProcess {
			n++
		}
		if w, ok := want[key]; !ok || n != w {
			t.Errorf("%s: %d process frames, want %d", key, n, w)
		}
	}
	// complete stacks are no longer taken as incomplete: only app;worker-1;loop and app;deep_fn remain
	// (other;helper has no process frame; its root other counts as a function, so it is incomplete too)
	if trunc, judged, _ := TruncatedUserStacks(p); trunc != 4 || judged != 19 {
		t.Errorf("truncated %d of %d, want 4 of 19", trunc, judged)
	}
	if InferProcessFrames(p) != 0 {
		t.Error("second call should see the process frames and change nothing")
	}
}
