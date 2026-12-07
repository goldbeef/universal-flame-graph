package collector

import (
	"fmt"
	"slices"
	"strings"

	"ufg/internal/profile"
)

// tracingPrefixes are kernel functions of the BPF tracing machinery itself. Kernel stacks taken in
// tp_btf / kprobe programs end with these frames (e.g. __bpf_trace_sched_switch → bpf_trace_run4 →
// bpf_prog_xxx): traces of the collector, not behavior of the observed thread. How many there are
// depends on the kernel version and architecture, so they are stripped by name.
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

// dropRepeatedLeaf drops a repeated address at the leaf of a kernel stack. kern runs leaf → root.
//
// Stacks at tracepoints come from perf_fetch_caller_regs: the pc is perf_trace_*'s return address,
// and the walk starts at perf_trace_*'s own frame, whose frame record holds that same return address,
// so the leaf shows the same address twice (try_to_free_pages twice, say). In a real stack the leaf's
// pc never equals the return address in its caller's frame, so only the two leafmost addresses are
// compared, and one is dropped if equal; repeated addresses deeper down (recursion) are untouched.
func dropRepeatedLeaf(kern []uint64) []uint64 {
	if len(kern) >= 2 && kern[0] == kern[1] {
		return kern[1:]
	}
	return kern
}

// tracingWindow is how many leaf frames are checked for tracing machinery.
const tracingWindow = 8

// trimTracingLeaf removes the tracing machinery frames at the leaf. kern runs root → leaf.
//
// Within the tracingWindow leafmost frames, find the tracing frame closest to the root and drop it and
// everything after it. Dropping only frames whose names match is not enough: if the symbol table was
// read before the BPF programs loaded, bpf_prog_<tag> JIT addresses resolve to nearby symbols (such
// as kprobe_insn_page) with unrecognizable names, but they always come after the machinery frames.
func trimTracingLeaf(kern []profile.Frame) []profile.Frame {
	cut := len(kern)
	for i := len(kern) - 1; i >= 0 && i >= len(kern)-tracingWindow; i-- {
		if isTracingFrame(kern[i].Name) {
			cut = i
		}
	}
	return kern[:cut]
}

// userAddrMask clears the high bits used by arm64 pointer authentication (PAC) and address tags: user
// addresses fit in 48 bits.
// The kernel already does this for return addresses on the stack when walking frame records, but
// the LR register may still be signed.
const userAddrMask = 1<<48 - 1

// insertLeafCaller inserts the link register as the second frame of a user stack when needed. user is
// leaf first; lr 0 means it was not captured.
// On x86_64, lr is the value at [sp] that directly follows a call instruction (checked in BPF, see
// bpf/common.h).
//
// The kernel walks user stacks by frame pointer: user[0] is the PC, followed by the return addresses
// in the frame records. When the leaf function has no frame record (small libc functions such as
// __lll_lock_wake, hand-written assembly, or a function in its prologue/epilogue), its caller is only
// in the LR, and the walk jumps from the leaf straight to the caller's caller. Rules:
//   - lr equals user[1]: the leaf has a frame record and the LR is unchanged, user[1] is the caller;
//     do not insert (it would duplicate a frame);
//   - lr is inside the leaf function itself: the leaf has a frame record and has called other
//     functions, so the LR is stale; do not insert;
//   - lr is in no mapping: not trustworthy; do not insert.
//
// When the leaf and lr both resolve only to the same [module], the first two cases cannot be told
// apart, so do not insert either.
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

// Names at the root of stacks (--comm).
const (
	CommBoth    = "both"    // process → thread; only the process when they are the same
	CommProcess = "process" // only the process name (the comm of the thread group leader)
	CommThread  = "thread"  // only the thread name (as in BCC / perf folded output)
)

// CommModes are the values of --comm.
var CommModes = []string{CommBoth, CommProcess, CommThread}

// ValidComm checks a --comm value.
func ValidComm(mode string) error {
	if slices.Contains(CommModes, mode) {
		return nil
	}
	return fmt.Errorf("invalid --comm %q (want %s)", mode, strings.Join(CommModes, "|"))
}

// commFrames makes the process / thread frames at the root of a stack. pcomm is the process name,
// comm the thread name; an empty pcomm (could not be read) falls back to the thread name.
//
// The default (both) merges by process first, then splits by thread: multi-threaded programs do not
// scatter into dozens of boxes at the root, the roles of threads (I/O threads, workers) stay
// visible, and single-threaded programs, whose thread name is the process name, get no extra level.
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
