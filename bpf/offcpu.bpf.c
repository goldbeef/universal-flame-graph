// SPDX-License-Identifier: GPL-2.0
/*
 * Off-CPU 时间。
 *
 * sched_switch 触发时 current 仍是 prev，因此：
 *   1. prev 被换下：在 prev 自己的上下文里抓栈（此时栈顶正是 schedule()，
 *      其下就是导致阻塞的调用路径），连同时间戳存入 start[prev.tid]；
 *   2. next 被换上：取出 start[next.tid]，阻塞时长 = now - ts，累加到 counts[栈]。
 *
 * value 单位为纳秒。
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

	/* 1. prev 下 CPU */
	if (task_allowed(prev->tgid, prev->pid) && state_allowed(get_task_state(prev))) {
		sv.ts = now;
		fill_current_key(ctx, &sv.key);
		tid = prev->pid;
		if (bpf_map_update_elem(&start, &tid, &sv, BPF_ANY))
			count_err(ERR_START_FULL);
	}

	/* 2. next 上 CPU */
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
