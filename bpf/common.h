/* SPDX-License-Identifier: GPL-2.0 */
/*
 * 所有火焰图 BPF 程序共享的定义：栈 key、过滤配置、栈表、统计计数与辅助函数。
 * 每个 .bpf.c 独立编译成一个 BPF object，因此这里定义的 map 在各 object 中各有一份。
 */
#ifndef __UFG_COMMON_H
#define __UFG_COMMON_H

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define TASK_COMM_LEN	16
#define MAX_STACK_DEPTH	127
#define MAX_STACKS	16384
#define MAX_KEYS	16384
#define MAX_THREADS	65536

#define EFAULT	14
#define EEXIST	17

/* 与 internal/collector/types_linux.go 中的 stackKey 严格保持相同布局。 */
struct stack_key {
	__u32 tgid;
	__u32 tid;
	__s32 user_stack_id;	/* <0 表示无用户栈 */
	__s32 kern_stack_id;	/* <0 表示无内核栈 */
	char comm[TASK_COMM_LEN];
};

/* ---- 由用户态在加载前写入 .rodata，校验器会据此做死代码消除 ---- */
const volatile __u32 targ_tgid = 0;		/* 0 = 不过滤 */
const volatile __u32 targ_tid = 0;		/* 0 = 不过滤 */
const volatile bool user_stacks = true;
const volatile bool kernel_stacks = true;
const volatile bool include_idle = false;	/* 是否统计 swapper/idle (tid 0) */

struct {
	__uint(type, BPF_MAP_TYPE_STACK_TRACE);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, MAX_STACK_DEPTH * sizeof(__u64));
	__uint(max_entries, MAX_STACKS);
} stacks SEC(".maps");

/* 丢失事件统计，用户态读取后写进 Profile.Lost 并提示用户调大 map。 */
enum ufg_err {
	ERR_STACK_COLLISION = 0,	/* bpf_get_stackid 返回 -EEXIST：栈表冲突/已满 */
	ERR_COUNTS_FULL,		/* 聚合 map 已满 */
	ERR_START_FULL,			/* 线程状态 map 已满 */
	ERR_MAX,
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, ERR_MAX);
} errors SEC(".maps");

static __always_inline void count_err(__u32 which)
{
	__u64 *v = bpf_map_lookup_elem(&errors, &which);

	if (v)
		(*v)++;
}

static __always_inline bool task_allowed(__u32 tgid, __u32 tid)
{
	if (!include_idle && tid == 0)
		return false;
	if (targ_tgid && tgid != targ_tgid)
		return false;
	if (targ_tid && tid != targ_tid)
		return false;
	return true;
}

/* 采集「当前任务」的栈：只能在当前任务上下文中调用。 */
static __always_inline void fill_current_key(void *ctx, struct stack_key *key)
{
	__u64 id = bpf_get_current_pid_tgid();
	long ret;

	key->tgid = id >> 32;
	key->tid = (__u32)id;
	bpf_get_current_comm(&key->comm, sizeof(key->comm));

	key->user_stack_id = -1;
	if (user_stacks) {
		ret = bpf_get_stackid(ctx, &stacks, BPF_F_USER_STACK);
		key->user_stack_id = ret;
		/* -EFAULT 表示没有用户栈（内核线程），属正常情况 */
		if (ret == -EEXIST)
			count_err(ERR_STACK_COLLISION);
	}

	key->kern_stack_id = -1;
	if (kernel_stacks) {
		ret = bpf_get_stackid(ctx, &stacks, 0);
		key->kern_stack_id = ret;
		if (ret == -EEXIST)
			count_err(ERR_STACK_COLLISION);
	}
}

/* 在 map 中对 key 累加 delta，map 满时计入统计。 */
static __always_inline void add_value(void *map, const void *key, __u64 delta)
{
	static const __u64 zero;
	__u64 *val;

	val = bpf_map_lookup_elem(map, key);
	if (!val) {
		bpf_map_update_elem(map, key, &zero, BPF_NOEXIST);
		val = bpf_map_lookup_elem(map, key);
		if (!val) {
			count_err(ERR_COUNTS_FULL);
			return;
		}
	}
	__sync_fetch_and_add(val, delta);
}

/* ---- 调度相关（offcpu / wakeup / offwake 共用） ---- */

/* 5.14 把 task_struct::state 改名为 __state，用 CO-RE 兼容新旧内核。 */
struct task_struct___o {
	volatile long int state;
} __attribute__((preserve_access_index));

struct task_struct___x {
	unsigned int __state;
} __attribute__((preserve_access_index));

static __always_inline long get_task_state(void *task)
{
	struct task_struct___x *t = task;

	if (bpf_core_field_exists(t->__state))
		return BPF_CORE_READ(t, __state);
	return BPF_CORE_READ((struct task_struct___o *)task, state);
}

/*
 * 阻塞状态过滤位：
 *   bit0 = R  被抢占（state == TASK_RUNNING，属于 CPU 竞争而非主动阻塞）
 *   bit1 = S  可中断睡眠（锁、网络、futex、epoll 等）
 *   bit2 = D  不可中断睡眠（磁盘 I/O、部分内核锁）
 */
#define STATE_R	(1U << 0)
#define STATE_S	(1U << 1)
#define STATE_D	(1U << 2)

const volatile __u32 state_mask = STATE_R | STATE_S | STATE_D;
const volatile __u64 min_block_ns = 1000;		/* 小于 1us 的阻塞视为噪音 */
const volatile __u64 max_block_ns = (__u64)-1;

static __always_inline bool state_allowed(long state)
{
	if (state == 0)
		return state_mask & STATE_R;
	if (state & 1)
		return state_mask & STATE_S;
	if (state & 2)
		return state_mask & STATE_D;
	return false;
}

static __always_inline bool block_time_allowed(__u64 delta)
{
	return delta >= min_block_ns && delta <= max_block_ns;
}

#endif /* __UFG_COMMON_H */
