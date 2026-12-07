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

/* 与 internal/collector/bpf_linux.go 中的 stackKey 严格保持相同布局。 */
struct stack_key {
	__u32 tgid;
	__u32 tid;
	__s32 user_stack_id;	/* <0 表示无用户栈 */
	__s32 kern_stack_id;	/* <0 表示无内核栈 */
	char comm[TASK_COMM_LEN];	/* 线程名 */
	char pcomm[TASK_COMM_LEN];	/* 进程名：线程组 leader 的 comm */
	__u64 user_lr;		/* 用户态链接寄存器（arm64 x30）；0 表示未取得。见 current_user_lr */
	__u64 user_hash;	/* user_stack_id 为 USTACK_DWARF 时：栈在 ustacks 中的键（见 unwind.h） */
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

/*
 * 当前任务的用户态链接寄存器。
 *
 * 内核沿帧指针回溯用户栈：第一帧是 PC，之后依次是各帧记录里保存的返回地址。若叶子函数
 * 没有建立帧记录（小的 libc 系统调用包装、手写汇编等），它的调用者的返回地址只在 LR 中，
 * 不在任何帧记录里，于是叶子的直接调用者会从栈中消失。这里把 LR 一并记下，由用户态判断
 * 是否需要补上这一帧（internal/collector/frames.go 的 insertLeafCaller）。
 *
 * task_pt_regs 保存的是任务最近一次从用户态进入内核时的寄存器：对系统调用、缺页、
 * 用户态被时钟中断打断都适用。bpf_task_pt_regs 需要 5.15+，旧内核上返回 0（不补帧）。
 *
 * x86_64 没有链接寄存器，叶子还没建立帧记录（或根本不建立）时，返回地址在栈顶 [sp]。
 * 但函数中间的 [sp] 多半是局部变量或保存的寄存器，所以只有当它前面紧挨着一条 call 指令
 * 时才当作候选返回地址（x86_after_call）；用户态的 insertLeafCaller 再做同样的校验。
 */
#if defined(__TARGET_ARCH_x86)
#define X86_PT_REGS_SP	(19 * 8)	/* struct pt_regs 中 sp 的偏移（arch/x86/include/asm/ptrace.h） */

/*
 * b 是地址 ret 之前的 8 个字节（b[7] 紧挨 ret）。判断 ret 前面是否恰好是一条 call 指令：
 * E8 rel32（5 字节），或 FF /2 的间接调用（2–7 字节，含 SIB、disp8/disp32、RIP 相对寻址）。
 */
static __always_inline bool x86_after_call(const __u8 *b)
{
	if (b[3] == 0xE8)
		return true;
#pragma unroll
	for (int k = 2; k <= 7; k++) {
		__u8 modrm, mod, rm;
		int len = 2;

		if (b[8 - k] != 0xFF)
			continue;
		modrm = b[9 - k];
		if (((modrm >> 3) & 7) != 2)	/* reg 字段为 2：call */
			continue;
		mod = modrm >> 6;
		rm = modrm & 7;
		if (mod != 3 && rm == 4) {	/* 带 SIB 字节 */
			if (k < 3)
				continue;
			len++;
			if (mod == 0 && (b[10 - k] & 7) == 5)
				len += 4;
		}
		if (mod == 1)
			len += 1;
		else if (mod == 2 || (mod == 0 && rm == 5))
			len += 4;
		if (len == k)
			return true;
	}
	return false;
}
#endif

static __always_inline __u64 current_user_lr(void)
{
#if defined(__TARGET_ARCH_arm64)
	if (!bpf_core_enum_value_exists(enum bpf_func_id, BPF_FUNC_task_pt_regs))
		return 0;
	/* arm64 的 pt_regs 以 user_pt_regs 开头；不用 PT_REGS_RET_CORE，它的 const 转换会触发新版 clang 的告警 */
	struct user_pt_regs *regs = (struct user_pt_regs *)bpf_task_pt_regs(bpf_get_current_task_btf());

	if (!regs)
		return 0;
	return BPF_CORE_READ(regs, regs[30]);
#elif defined(__TARGET_ARCH_x86)
	if (!bpf_core_enum_value_exists(enum bpf_func_id, BPF_FUNC_task_pt_regs))
		return 0;
	unsigned long regs = (unsigned long)bpf_task_pt_regs(bpf_get_current_task_btf());
	__u64 sp = 0, ret = 0;
	__u8 b[8];

	if (!regs || bpf_probe_read_kernel(&sp, sizeof(sp), (void *)(regs + X86_PT_REGS_SP)))
		return 0;
	if (!sp || bpf_probe_read_user(&ret, sizeof(ret), (void *)sp))
		return 0;
	if (ret < 8 || bpf_probe_read_user(b, sizeof(b), (void *)(ret - 8)))
		return 0;
	return x86_after_call(b) ? ret : 0;
#else
	return 0;
#endif
}

#include "unwind.h"

/* 采集「当前任务」的栈：只能在当前任务上下文中调用。 */
static __always_inline void fill_current_key(void *ctx, struct stack_key *key)
{
	__u64 id = bpf_get_current_pid_tgid();
	long ret;

	key->tgid = id >> 32;
	key->tid = (__u32)id;
	bpf_get_current_comm(&key->comm, sizeof(key->comm));
	/* 在内核里读进程名，而不是事后读 /proc/<pid>/comm：短命进程届时可能已经退出。 */
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	BPF_CORE_READ_STR_INTO(&key->pcomm, task, group_leader, comm);

	key->user_stack_id = -1;
	key->user_hash = 0;
	if (user_stacks && !dwarf_user_stack(key)) {
		ret = bpf_get_stackid(ctx, &stacks, BPF_F_USER_STACK);
		key->user_stack_id = ret;
		/* -EFAULT 表示没有用户栈（内核线程），属正常情况 */
		if (ret == -EEXIST)
			count_err(ERR_STACK_COLLISION);
		if (ret >= 0)
			key->user_lr = current_user_lr();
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
	__u64 zero = 0;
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
