// SPDX-License-Identifier: GPL-2.0
/*
 * Off-Wake 时间：把「阻塞栈」和「唤醒者栈」拼成一条，以阻塞时长加权。
 *
 *   sched_switch(prev) : prev 阻塞，抓 prev 的栈 → start[prev.tid]
 *   sched_waking(p)    : 若 p 在 start 中，抓唤醒者（current）的栈 → wakers[p.tid]
 *   sched_switch(next) : next 恢复运行，delta = now - start.ts，
 *                        counts[{阻塞栈, 唤醒者栈}] += delta
 *
 * 只追溯一层唤醒者。多层唤醒链（chain graph）见 DESIGN.md 的路线图。
 */
#include "common.h"

/* 与 internal/collector/types_linux.go 中的 offwakeKey 保持相同布局。 */
struct offwake_key {
	struct stack_key target;
	struct stack_key waker;		/* 未观察到唤醒者时各栈 id 为 -1、comm 为空 */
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
