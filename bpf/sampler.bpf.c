// SPDX-License-Identifier: GPL-2.0
/*
 * 通用 perf_event 采样器：on-cpu 与 pagefault 共用这一个程序，
 * 区别只在用户态打开的 perf 事件：
 *   on-cpu    : PERF_TYPE_SOFTWARE / PERF_COUNT_SW_CPU_CLOCK，按频率采样
 *   pagefault : PERF_TYPE_SOFTWARE / PERF_COUNT_SW_PAGE_FAULTS[_MAJ|_MIN]，按周期采样
 * 将来任意 perf 事件（cache-miss、context-switch、硬件计数器……）都可以复用它。
 *
 * value = 触发次数；用户态再乘以采样周期得到事件总数。
 */
#include "common.h"

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct stack_key);
	__type(value, __u64);
	__uint(max_entries, MAX_KEYS);
} counts SEC(".maps");

SEC("perf_event")
int sample(struct bpf_perf_event_data *ctx)
{
	struct stack_key key = {};
	__u64 id = bpf_get_current_pid_tgid();

	if (!task_allowed(id >> 32, (__u32)id))
		return 0;

	fill_current_key(ctx, &key);
	add_value(&counts, &key, 1);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
