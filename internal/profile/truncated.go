package profile

// entryPoints 是用户栈最外层的正常入口：主线程从 _start 开始，其他线程从 clone 的入口开始。
// 栈回溯到这里说明是完整的；没有帧指针的程序，回溯常在半路断掉，最外层是某个普通函数。
var entryPoints = map[string]bool{
	"_start":                 true,
	"__libc_start_main":      true,
	"__libc_start_call_main": true,
	"_dl_start_user":         true,
	"start_thread":           true,
	"thread_start":           true, // glibc 的 clone3 入口（arm64）
	"clone":                  true,
	"clone3":                 true,
	"__clone":                true,
	"__clone3":               true,
	"__GI___clone":           true,
	"__GI___clone3":          true,
	"runtime.goexit":         true, // Go：goroutine
	"runtime.rt0_go":         true,
	"runtime.mstart":         true,
	"runtime.main":           true,
}

// TruncatedUserStacks 估计有多少用户栈不完整（按权重）。两种情况：
//
//   - 没有回溯到入口：最外层是某个普通函数（x86_64 上没有帧指针的程序常见）；
//   - 跳过了中间的帧：主线程的栈经过 __libc_start_main，但紧接着的不是 main 或
//     __libc_start_call_main。arm64 上叶子沿 x29 回溯时会直接跳到 libc 保存的帧记录，
//     最外层仍是 _start，中间的 main 等却不见了。
//
// 只看每条栈的第一段用户态帧（进程名之后、内核帧之前）；最外层帧无法符号化的样本
// （去掉符号表的程序、JIT 代码）判断不了，不计入。返回值 truncated <= judged。
func TruncatedUserStacks(p *Profile) (truncated, judged uint64) {
	for _, s := range p.Samples {
		root := -1
		for i, f := range s.Stack {
			if f.Kind == KindProcess {
				continue
			}
			if f.Kind == KindUser || f.Kind == KindJIT || f.Kind == KindUnknown {
				root = i
			}
			break
		}
		if root < 0 || s.Stack[root].Kind != KindUser {
			continue
		}
		judged += s.Value
		if !entryPoints[s.Stack[root].Name] || skipsMain(s.Stack[root:]) {
			truncated += s.Value
		}
	}
	return truncated, judged
}

// skipsMain 报告从入口往里，__libc_start_main 之后是否直接跳到了 main 以外的函数。
// user 从最外层的用户帧开始。
func skipsMain(user []Frame) bool {
	for i, f := range user {
		if f.Kind != KindUser && f.Kind != KindUnknown && f.Kind != KindJIT {
			return false
		}
		if f.Name != "__libc_start_main" {
			continue
		}
		if i+1 >= len(user) {
			return false
		}
		next := user[i+1]
		if next.Kind != KindUser {
			return false // 下一层无法符号化（去掉符号的 libc），判断不了
		}
		return next.Name != "__libc_start_call_main" && next.Name != "main"
	}
	return false
}

// InferProcessFrames 为从 folded 读回的 profile 补上进程 / 线程帧的类型。folded 不记录帧的类型，
// 栈根部的进程名、线程名读回来是普通的用户帧，会被当成函数（也让 TruncatedUserStacks 误判）。
// 推断方法：完整的栈里，入口函数（_start、start_thread 等）之前的前一两帧就是进程 / 线程名；
// 这样认出来的名字，在其他（不完整的）栈的根部出现时也按进程 / 线程帧处理。
// 返回改动的样本数；profile 已经有进程帧（来自 ufg record）时不改动。
func InferProcessFrames(p *Profile) int {
	roots := map[string]bool{}
	for _, s := range p.Samples {
		if len(s.Stack) > 0 && s.Stack[0].Kind == KindProcess {
			return 0
		}
		for i := 1; i <= 2 && i < len(s.Stack); i++ {
			if s.Stack[i].Kind == KindUser && entryPoints[s.Stack[i].Name] {
				for _, f := range s.Stack[:i] {
					roots[f.Name] = true
				}
				break
			}
		}
	}
	changed := 0
	for _, s := range p.Samples {
		marked := false
		for i := 0; i < 2 && i < len(s.Stack)-1; i++ {
			f := &s.Stack[i]
			if f.Kind != KindUser || !roots[f.Name] || entryPoints[f.Name] {
				break
			}
			f.Kind = KindProcess
			marked = true
		}
		if marked {
			changed++
		}
	}
	return changed
}
