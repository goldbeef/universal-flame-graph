// SPDX-License-Identifier: GPL-2.0
/*
 * Wakeup 时间：记录「唤醒者」的栈，并以被唤醒线程（wakee）的阻塞时长加权。
 *
 *   sched_switch : wakee 阻塞下 CPU，记录 start[wakee.tid] = now
 *   sched_waking : 在唤醒者上下文中触发（try_to_wake_up 入口），
 *                  抓 current（唤醒者）的栈，delta = now - start[wakee.tid]
 *
 * 用 sched_waking 而不是 sched_wakeup：后者在远程唤醒（ttwu_queue）时
 * 可能运行在目标 CPU 上，current 不再是真正的唤醒者。
 *
 * 过滤条件（-p/-t、state）作用于 wakee：回答的是「谁唤醒了我关心的线程」。
 */
#include "common.h"

/* 与 internal/collector/wakeup_linux.go 中的 wakeupKey 保持相同布局。 */
struct wakeup_key {
	struct stack_key waker;
	char target_comm[TASK_COMM_LEN];	/* 被唤醒线程的线程名 */
	char target_pcomm[TASK_COMM_LEN];	/* 被唤醒线程的进程名 */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);	/* wakee tid */
	__type(value, __u64);	/* 阻塞开始时间 */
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

	/* 只关心真正睡眠（会被唤醒）的线程；被抢占的线程不会经过 ttwu。 */
	if (state != 0 && state_allowed(state) && task_allowed(prev->tgid, prev->pid)) {
		tid = prev->pid;
		if (bpf_map_update_elem(&start, &tid, &now, BPF_ANY))
			count_err(ERR_START_FULL);
	}

	/* 没有被我们观察到唤醒就上 CPU 的线程，清理残留状态。 */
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

	/* 唤醒者可能是中断/软中断上下文里被打断的任意任务（含 idle），不做 task 过滤。 */
	fill_current_key(ctx, &key.waker);
	bpf_probe_read_kernel_str(&key.target_comm, sizeof(key.target_comm), p->comm);
	BPF_CORE_READ_STR_INTO(&key.target_pcomm, p, group_leader, comm);
	add_value(&counts, &key, delta);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
