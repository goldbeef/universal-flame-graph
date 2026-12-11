/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Definitions shared by all flame graph BPF programs: the stack key, filter configuration, stack
 * table, counters and helpers.
 * Each .bpf.c compiles into its own BPF object, so every object has its own copy of these maps.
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

/* Keep exactly the layout of stackKey in internal/collector/bpf_linux.go. */
struct stack_key {
	__u32 tgid;
	__u32 tid;
	__s32 user_stack_id;	/* <0: no user stack */
	__s32 kern_stack_id;	/* <0: no kernel stack */
	char comm[TASK_COMM_LEN];	/* thread name */
	char pcomm[TASK_COMM_LEN];	/* process name: the comm of the thread group leader */
	__u64 user_lr;		/* user link register (arm64 x30); 0 if not captured. See current_user_lr */
	__u64 user_hash;	/* when user_stack_id is USTACK_DWARF: the key of the stack in ustacks (see unwind.h) */
	__u64 lua_hash;		/* the Lua call chain in lua_stacks (see lua.h); 0: none */
};

/* ---- set in .rodata by user space before loading; the verifier prunes dead code by them ---- */
const volatile __u32 targ_tgid = 0;		/* 0 = no filter */
const volatile bool targ_more = false;		/* also the processes in targ_tgids (-p with a list) */
const volatile __u32 targ_tid = 0;		/* 0 = no filter */
const volatile bool user_stacks = true;
const volatile bool kernel_stacks = true;
const volatile bool include_idle = false;	/* count swapper/idle (tid 0) */

struct {
	__uint(type, BPF_MAP_TYPE_STACK_TRACE);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, MAX_STACK_DEPTH * sizeof(__u64));
	__uint(max_entries, MAX_STACKS);
} stacks SEC(".maps");

/* Lost event counters; user space reads them into Profile.Lost and suggests larger maps. */
enum ufg_err {
	ERR_STACK_COLLISION = 0,	/* bpf_get_stackid returned -EEXIST: stack table collision / full */
	ERR_COUNTS_FULL,		/* aggregation map full */
	ERR_START_FULL,			/* thread state map full */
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

/* The other processes of -p PID,PID,...; the first is targ_tgid. */
#define MAX_TARGETS 1024
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, __u8);
	__uint(max_entries, MAX_TARGETS);
} targ_tgids SEC(".maps");

static __always_inline bool task_allowed(__u32 tgid, __u32 tid)
{
	if (!include_idle && tid == 0)
		return false;
	if (targ_tgid && tgid != targ_tgid && !(targ_more && bpf_map_lookup_elem(&targ_tgids, &tgid)))
		return false;
	if (targ_tid && tid != targ_tid)
		return false;
	return true;
}

/*
 * The user link register of the current task.
 *
 * The kernel walks user stacks by frame pointer: the first frame is the PC, then the return
 * addresses saved in each frame record. When the leaf function has no frame record (small libc
 * syscall wrappers, hand-written assembly, ...), its caller's return address is only in the LR, in no
 * frame record, so the leaf's direct caller disappears from the stack. The LR is recorded too, and
 * user space decides whether to insert that frame (insertLeafCaller in internal/collector/frames.go).
 *
 * task_pt_regs holds the registers from the task's last entry from user space into the kernel: right
 * for syscalls, page faults and user code interrupted by the timer. bpf_task_pt_regs needs 5.15+;
 * older kernels return 0 (no frame inserted).
 *
 * x86_64 has no link register; while the leaf has not built a frame record (or never does), the
 * return address is at the top of the stack, [sp]. In the middle of a function [sp] is mostly locals
 * or saved registers, so it is a candidate return address only when a call instruction directly
 * precedes it (x86_after_call); insertLeafCaller in user space checks the same again.
 */
#if defined(__TARGET_ARCH_x86)
#define X86_PT_REGS_SP	(19 * 8)	/* offset of sp in struct pt_regs (arch/x86/include/asm/ptrace.h) */

/*
 * b holds the 8 bytes before address ret (b[7] right before ret). Is ret directly preceded by a call:
 * E8 rel32 (5 bytes), or an FF /2 indirect call (2-7 bytes, with SIB, disp8/disp32, RIP-relative)?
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
		if (((modrm >> 3) & 7) != 2)	/* reg field 2: call */
			continue;
		mod = modrm >> 6;
		rm = modrm & 7;
		if (mod != 3 && rm == 4) {	/* with a SIB byte */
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
	/* arm64 pt_regs starts with user_pt_regs; not PT_REGS_RET_CORE, whose const cast warns in newer clang */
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
#include "lua.h"

/* Takes the stacks of the current task: call only in the current task's context. */
static __always_inline void fill_current_key(void *ctx, struct stack_key *key)
{
	__u64 id = bpf_get_current_pid_tgid();
	long ret;

	key->tgid = id >> 32;
	key->tid = (__u32)id;
	bpf_get_current_comm(&key->comm, sizeof(key->comm));
	/* Read the process name in the kernel, not later from /proc/<pid>/comm: short-lived processes may be gone by then. */
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	BPF_CORE_READ_STR_INTO(&key->pcomm, task, group_leader, comm);

	key->user_stack_id = -1;
	key->user_hash = 0;
	key->lua_hash = 0;
	if (user_stacks)
		lua_capture(key);
	if (user_stacks && !dwarf_user_stack(key)) {
		ret = bpf_get_stackid(ctx, &stacks, BPF_F_USER_STACK);
		key->user_stack_id = ret;
		/* -EFAULT means no user stack (a kernel thread), which is normal */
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

/* Adds delta to key in the map, counting a loss when the map is full. */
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

/* ---- scheduler (shared by offcpu / wakeup / offwake) ---- */

/* 5.14 renamed task_struct::state to __state; CO-RE handles both. */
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
 * Blocked-state filter bits:
 *   bit0 = R  preempted (state == TASK_RUNNING: CPU contention, not blocking)
 *   bit1 = S  interruptible sleep (locks, network, futex, epoll, ...)
 *   bit2 = D  uninterruptible sleep (disk I/O, some kernel locks)
 */
#define STATE_R	(1U << 0)
#define STATE_S	(1U << 1)
#define STATE_D	(1U << 2)

const volatile __u32 state_mask = STATE_R | STATE_S | STATE_D;
const volatile __u64 min_block_ns = 1000;		/* blocks under 1us are noise */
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
