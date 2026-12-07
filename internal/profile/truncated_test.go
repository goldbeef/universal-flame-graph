package profile

import "testing"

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
