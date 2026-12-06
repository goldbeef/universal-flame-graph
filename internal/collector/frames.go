package collector

import (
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
