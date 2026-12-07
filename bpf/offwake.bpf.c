// SPDX-License-Identifier: GPL-2.0
/*
 * Off-wake time: the blocked stack joined with the waker's stack, weighted by the blocked time.
 *
 *   sched_switch(prev) : prev blocks; its stack → start[prev.tid]
 *   sched_waking(p)    : if p is in start, the waker's (current's) stack → wakers[p.tid]
 *   sched_switch(next) : next runs again, delta = now - start.ts,
 *                        counts[{blocked stack, waker stack}] += delta
 *
 * Only one level of wakers. Wakeup chains (chain graphs) are on the roadmap in DESIGN.md.
 */
#include "common.h"

/* Keep the layout of offwakeKey in internal/collector/offwake_linux.go. */
struct offwake_key {
	struct stack_key target;
	struct stack_key waker;		/* without an observed waker: stack ids -1, empty comm */
};

struct start_val {
	__u64 ts;
	struct stack_key key;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, struct start_val);
	__uint(max_entries, MAX_THREADS);
} start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, struct stack_key);
	__uint(max_entries, MAX_THREADS);
} wakers SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct offwake_key);
	__type(value, __u64);
	__uint(max_entries, MAX_KEYS);
} counts SEC(".maps");

SEC("tp_btf/sched_switch")
int BPF_PROG(sched_switch, bool preempt, struct task_struct *prev, struct task_struct *next)
{
	__u64 now = bpf_ktime_get_ns();
	struct offwake_key key = {};
	struct start_val sv = {}, *svp;
	struct stack_key *wk;
	__u32 tid;
	__u64 delta;

	if (task_allowed(prev->tgid, prev->pid) && state_allowed(get_task_state(prev))) {
		sv.ts = now;
		fill_current_key(ctx, &sv.key);
		tid = prev->pid;
		if (bpf_map_update_elem(&start, &tid, &sv, BPF_ANY))
			count_err(ERR_START_FULL);
		bpf_map_delete_elem(&wakers, &tid);
	}

	tid = next->pid;
	svp = bpf_map_lookup_elem(&start, &tid);
	if (!svp)
		return 0;
	delta = now - svp->ts;
	if (block_time_allowed(delta)) {
		key.target = svp->key;
		wk = bpf_map_lookup_elem(&wakers, &tid);
		if (wk) {
			key.waker = *wk;
		} else {
			key.waker.user_stack_id = -1;
			key.waker.kern_stack_id = -1;
		}
		add_value(&counts, &key, delta);
	}
	bpf_map_delete_elem(&start, &tid);
	bpf_map_delete_elem(&wakers, &tid);
	return 0;
}

SEC("tp_btf/sched_waking")
int BPF_PROG(sched_waking, struct task_struct *p)
{
	struct stack_key wk = {};
	__u32 tid = p->pid;

	if (!bpf_map_lookup_elem(&start, &tid))
		return 0;
	fill_current_key(ctx, &wk);
	bpf_map_update_elem(&wakers, &tid, &wk, BPF_ANY);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
