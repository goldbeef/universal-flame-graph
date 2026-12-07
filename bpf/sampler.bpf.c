// SPDX-License-Identifier: GPL-2.0
/*
 * A generic perf_event sampler: on-cpu and pagefault share this program and differ only in the
 * perf event user space opens:
 *   on-cpu    : PERF_TYPE_SOFTWARE / PERF_COUNT_SW_CPU_CLOCK, sampled by frequency
 *   pagefault : PERF_TYPE_SOFTWARE / PERF_COUNT_SW_PAGE_FAULTS[_MAJ|_MIN], sampled by period
 * Any other perf event (cache misses, context switches, hardware counters, ...) can reuse it.
 *
 * value = number of hits; user space multiplies by the period to get the event count.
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
