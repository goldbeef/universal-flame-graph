// SPDX-License-Identifier: GPL-2.0
/*
 * Off-CPU time.
 *
 * When sched_switch fires, current is still prev, so:
 *   1. prev leaves: take its stack in its own context (the top is schedule(),
 *      below it the path that blocked) and store it with a timestamp in start[prev.tid];
 *   2. next runs: take start[next.tid]; blocked time = now - ts, added to counts[stack].
 *
 * Values are nanoseconds.
 */
#include "common.h"

struct start_val {
	__u64 ts;
	struct stack_key key;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);			/* tid */
	__type(value, struct start_val);
	__uint(max_entries, MAX_THREADS);
} start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct stack_key);
	__type(value, __u64);
	__uint(max_entries, MAX_KEYS);
} counts SEC(".maps");

SEC("tp_btf/sched_switch")
int BPF_PROG(sched_switch, bool preempt, struct task_struct *prev, struct task_struct *next)
{
	__u64 now = bpf_ktime_get_ns();
	struct start_val sv = {}, *svp;
	__u32 tid;
	__u64 delta;

	/* 1. prev leaves the CPU */
	if (task_allowed(prev->tgid, prev->pid) && state_allowed(get_task_state(prev))) {
		sv.ts = now;
		fill_current_key(ctx, &sv.key);
		tid = prev->pid;
		if (bpf_map_update_elem(&start, &tid, &sv, BPF_ANY))
			count_err(ERR_START_FULL);
	}

	/* 2. next gets the CPU */
	tid = next->pid;
	svp = bpf_map_lookup_elem(&start, &tid);
	if (!svp)
		return 0;
	delta = now - svp->ts;
	if (block_time_allowed(delta))
		add_value(&counts, &svp->key, delta);
	bpf_map_delete_elem(&start, &tid);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
