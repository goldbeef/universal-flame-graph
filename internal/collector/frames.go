package collector

import (
	"fmt"
	"slices"
	"strings"

	"ufg/internal/profile"
)

// tracingPrefixes 是 BPF 跟踪基础设施自身的内核函数。tp_btf / kprobe 程序里抓到的内核栈，
// 叶子端会带上这几层（例如 __bpf_trace_sched_switch → bpf_trace_run4 → bpf_prog_xxx），
// 它们是采集器的痕迹而不是被观测线程的行为。层数随内核版本与架构变化，因此按名称剥离。
var tracingPrefixes = []string{
	"bpf_prog_",
	"bpf_trace_run",
	"__bpf_trace_",
	"bpf_trampoline_",
	"__traceiter_",
	"trace_call_bpf",
	"perf_trace_",
	"__probestub_",
}

func isTracingFrame(name string) bool {
	for _, p := range tracingPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// dropRepeatedLeaf 去掉内核栈叶子端重复的一个地址。kern 的顺序为叶 → 根。
//
// tracepoint 上的栈来自 perf_fetch_caller_regs：pc 取的是 perf_trace_* 的返回地址，回溯又从
// perf_trace_* 自己的帧开始，帧记录里的返回地址还是它，于是叶子端出现两个完全相同的地址
// （例如 try_to_free_pages 出现两次）。真实的栈里，叶子的 pc 不会等于它调用者帧里的返回地址，
// 所以只比较最靠叶子的两个地址，相等时去掉一个；递归调用在更深处的重复地址不受影响。
func dropRepeatedLeaf(kern []uint64) []uint64 {
	if len(kern) >= 2 && kern[0] == kern[1] {
		return kern[1:]
	}
	return kern
}

// tracingWindow 是叶子端检查跟踪框架帧的范围。
const tracingWindow = 8

// trimTracingLeaf 去掉叶子端的跟踪基础设施帧。kern 的顺序为根 → 叶。
//
// 在最靠叶子的 tracingWindow 帧内，找到离根最近的跟踪框架帧，把它及其后的帧全部去掉。
// 不能只剥离名字匹配的帧：符号表若在 BPF 程序加载前读取，bpf_prog_<tag> 的 JIT 地址
// 会被就近解析成别的符号（如 kprobe_insn_page），名字无法识别，但它们总在框架帧之后。
func trimTracingLeaf(kern []profile.Frame) []profile.Frame {
	cut := len(kern)
	for i := len(kern) - 1; i >= 0 && i >= len(kern)-tracingWindow; i-- {
		if isTracingFrame(kern[i].Name) {
			cut = i
		}
	}
	return kern[:cut]
}

// userAddrMask 去掉 arm64 指针认证（PAC）与地址标签占用的高位：用户态地址不超过 48 位。
// 内核在回溯帧记录时已对栈中的返回地址做了同样的处理，寄存器里的 LR 则可能仍带签名。
const userAddrMask = 1<<48 - 1

// insertLeafCaller 在需要时把链接寄存器补成用户栈的第二帧。user 以叶子为首，lr 为 0 表示没有取得。
// x86_64 上 lr 是栈顶 [sp] 中、前面紧挨一条 call 指令的值（BPF 侧已检查，见 bpf/common.h）。
//
// 内核沿帧指针回溯用户栈：user[0] 是 PC，其后是各帧记录中的返回地址。叶子函数若没有建立
// 帧记录（libc 中的 __lll_lock_wake 这类小函数、手写汇编，或处在序言/尾声中），它的调用者
// 只出现在 LR 里，回溯结果会直接从叶子跳到调用者的调用者。判断规则：
//   - lr 等于 user[1]：叶子有帧记录且 LR 未变，user[1] 就是调用者，不补（否则会重复一帧）；
//   - lr 落在叶子函数自身：叶子有帧记录并且调用过别的函数，LR 已是陈旧值，不补；
//   - lr 不在任何映射中：不可信，不补。
//
// 叶子与 lr 都只能解析成同一个 [模块] 时无法区分前两种情况，保守起见也不补。
func insertLeafCaller(user []uint64, lr uint64, resolve func(uint64) profile.Frame) []uint64 {
	lr &= userAddrMask
	if lr == 0 || len(user) == 0 || (len(user) > 1 && user[1] == lr) {
		return user
	}
	caller := resolve(lr)
	if caller.Kind == profile.KindUnknown && caller.Name == "[unknown]" {
		return user
	}
	if caller.Name == resolve(user[0]).Name {
		return user
	}
	out := make([]uint64, 0, len(user)+1)
	out = append(out, user[0], lr)
	return append(out, user[1:]...)
}

// 栈根部的名字（--comm）。
const (
	CommBoth    = "both"    // 进程名 → 线程名；两者相同时只保留进程名
	CommProcess = "process" // 只用进程名（线程组 leader 的 comm）
	CommThread  = "thread"  // 只用线程名（与 BCC / perf 的 folded 输出一致）
)

// CommModes 是 --comm 的可选值。
var CommModes = []string{CommBoth, CommProcess, CommThread}

// ValidComm 检查 --comm 的取值。
func ValidComm(mode string) error {
	if slices.Contains(CommModes, mode) {
		return nil
	}
	return fmt.Errorf("invalid --comm %q (want %s)", mode, strings.Join(CommModes, "|"))
}

// commFrames 生成栈根部的进程/线程帧。pcomm 为进程名，comm 为线程名；
// pcomm 为空（读取失败）时退化为线程名。
//
// 默认（both）先按进程合并，展开后再按线程区分：多线程程序不会在根部散成几十块，
// 线程分工（IO 线程、工作线程）也依然可见；单线程程序线程名等于进程名，不会多出一层。
func commFrames(mode, pcomm, comm string) []profile.Frame {
	if pcomm == "" {
		pcomm = comm
	}
	proc := profile.Frame{Name: pcomm, Kind: profile.KindProcess}
	thread := profile.Frame{Name: comm, Kind: profile.KindProcess}
	switch {
	case mode == CommThread:
		return []profile.Frame{thread}
	case mode == CommProcess || comm == pcomm:
		return []profile.Frame{proc}
	}
	return []profile.Frame{proc, thread}
}
