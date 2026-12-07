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
