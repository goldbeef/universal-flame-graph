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
		{Stack: []Frame{proc, u("_start"), u("main"), u("work")}, Value: 10},                  // 完整
		{Stack: []Frame{proc, u("thread_start"), u("worker"), k("schedule")}, Value: 5},       // 完整（线程）
		{Stack: []Frame{proc, u("middle"), u("leaf")}, Value: 30},                             // 截断
		{Stack: []Frame{proc, u("leaf"), k("do_sys_open")}, Value: 7},                         // 截断
		{Stack: []Frame{proc, {Name: "[app]", Kind: KindUnknown}, u("f")}, Value: 100},        // 根无法符号化：不判断
		{Stack: []Frame{{Name: "kworker", Kind: KindProcess}, k("worker_thread")}, Value: 50}, // 没有用户栈
		// arm64 沿 x29 跳过了 main：最外层是 _start，但 __libc_start_main 之后直接是叶子的调用者
		{Stack: []Frame{proc, u("_start"), u("__libc_start_main"), u("path_a_middle"), u("path_a_leaf")}, Value: 20},
		{Stack: []Frame{proc, u("_start"), u("__libc_start_main"), u("__libc_start_call_main"), u("main")}, Value: 3},
		{Stack: []Frame{proc, u("_start"), u("__libc_start_main"), {Name: "[libc.so.6]", Kind: KindUnknown}, u("main")}, Value: 4},
	}}
	tr, judged := TruncatedUserStacks(p)
	if tr != 57 || judged != 79 {
		t.Errorf("TruncatedUserStacks = %d/%d, want 57/79", tr, judged)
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
	// 每条栈根部被标成进程 / 线程帧的帧数；other 从未出现在完整的栈前面，不确定，不改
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
	// 完整的栈不再被当成不完整：只剩 app;worker-1;loop 与 app;deep_fn（other;helper 没有进程帧，
	// 根部 other 被当成函数，也算不完整）
	if trunc, judged := TruncatedUserStacks(p); trunc != 4 || judged != 19 {
		t.Errorf("truncated %d of %d, want 4 of 19", trunc, judged)
	}
	if InferProcessFrames(p) != 0 {
		t.Error("second call should see the process frames and change nothing")
	}
}
