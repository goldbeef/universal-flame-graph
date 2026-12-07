// SPDX-License-Identifier: GPL-2.0
/*
 * Wakeup time: the waker's stack, weighted by how long the woken thread (the wakee) was blocked.
 *
 *   sched_switch : the wakee blocks and leaves the CPU; start[wakee.tid] = now
 *   sched_waking : fires in the waker's context (the entry of try_to_wake_up);
 *                  take current's (the waker's) stack, delta = now - start[wakee.tid]
 *
 * sched_waking rather than sched_wakeup: for remote wakeups (ttwu_queue) the latter may run on the
 * target CPU, where current is no longer the real waker.
 *
 * Filters (-p/-t, state) apply to the wakee: the question is "who wakes the threads I care about".
 */
#include "common.h"

/* Keep the layout of wakeupKey in internal/collector/wakeup_linux.go. */
struct wakeup_key {
	struct stack_key waker;
	char target_comm[TASK_COMM_LEN];	/* thread name of the woken thread */
	char target_pcomm[TASK_COMM_LEN];	/* process name of the woken thread */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);	/* wakee tid */
	__type(value, __u64);	/* when blocking started */
	__uint(max_entries, MAX_THREADS);
} start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct wakeup_key);
	__type(value, __u64);
	__uint(max_entries, MAX_KEYS);
} counts SEC(".maps");

SEC("tp_btf/sched_switch")
int BPF_PROG(sched_switch, bool preempt, struct task_struct *prev, struct task_struct *next)
{
	__u64 now = bpf_ktime_get_ns();
	__u32 tid;
	long state = get_task_state(prev);

	/* Only threads that really sleep (and will be woken); preempted threads never pass ttwu. */
	if (state != 0 && state_allowed(state) && task_allowed(prev->tgid, prev->pid)) {
		tid = prev->pid;
		if (bpf_map_update_elem(&start, &tid, &now, BPF_ANY))
			count_err(ERR_START_FULL);
	}

	/* A thread that runs without a wakeup we saw: clear its leftover state. */
	tid = next->pid;
	bpf_map_delete_elem(&start, &tid);
	return 0;
}

SEC("tp_btf/sched_waking")
int BPF_PROG(sched_waking, struct task_struct *p)
{
	struct wakeup_key key = {};
	__u32 tid = p->pid;
	__u64 *tsp, delta;

	tsp = bpf_map_lookup_elem(&start, &tid);
	if (!tsp)
		return 0;
	delta = bpf_ktime_get_ns() - *tsp;
	bpf_map_delete_elem(&start, &tid);
	if (!block_time_allowed(delta))
		return 0;

	/* The waker may be any task interrupted by an irq/softirq (idle included): no task filter. */
	fill_current_key(ctx, &key.waker);
	bpf_probe_read_kernel_str(&key.target_comm, sizeof(key.target_comm), p->comm);
	BPF_CORE_READ_STR_INTO(&key.target_pcomm, p, group_leader, comm);
	add_value(&counts, &key, delta);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
