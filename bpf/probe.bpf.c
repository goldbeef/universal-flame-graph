// SPDX-License-Identifier: GPL-2.0
/*
 * The generic program for custom probes (ProbeSpec, DESIGN §9.3).
 *
 * A spec may have several probes. Each probe loads its own copy of this object, with its probe id and
 * value parameters in its own .rodata; objects after the first share the first one's maps through
 * MapReplacements (stack table, aggregation, entry table), so all probes land in the same counts,
 * told apart by probe_id. This avoids the 5.15+ attach cookie, and probes can have different
 * tracepoint field offsets.
 *
 * The programs come in two groups by attach point, and the three in a group are picked by value mode:
 *   kprobe type (used by kprobe / kretprobe / uprobe / uretprobe)
 *     kp_event  single point: count / arg / retval
 *     kp_entry  latency entry: record {ts, stack} in start[tid, probe]
 *     kp_exit   latency exit: take the entry record and add the elapsed time
 *   tracepoint type
 *     tp_event / tp_entry / tp_exit  as above; single points take count / field
 * A latency entry and exit may be of different types (a tracepoint entry with a kretprobe exit, say)
 * and pair by thread by default; when they are not on the same thread (block requests: issued in a
 * process, completed in an interrupt), they pair by the one or two values of the spec's match
 * (tracepoint fields or function arguments, read at entry and exit each from its own place).
 */
#include "common.h"

/* Value sources, as in internal/collector/probe_linux.go. */
#define VAL_COUNT	0
#define VAL_ARG		1
#define VAL_RETVAL	2
#define VAL_FIELD	3

const volatile __u32 probe_id = 0;
const volatile __u32 value_src = VAL_COUNT;
const volatile __u32 arg_index = 1;		/* VAL_ARG：1..6 */
const volatile __u32 field_offset = 0;		/* VAL_FIELD: offset in the tracepoint record */
const volatile __u32 field_size = 8;		/* VAL_FIELD：1 / 2 / 4 / 8 */
const volatile bool value_signed = false;	/* negative values (such as -errno returns) are not counted */
const volatile __u64 min_value = 0;
const volatile __u64 max_value = 0;		/* 0 = no limit */
const volatile __u32 sample_every = 1;		/* record one event in N (count only) */
const volatile char targ_comm[TASK_COMM_LEN] = {};	/* exact thread name; empty = no filter */
const volatile __u64 event_weight = 1;		/* pe_event: events per sample (the period when sampling by period) */
const volatile bool uprobe_entry = false;	/* attached at a user function entry (uprobe), see entry_caller */
/*
 * System-wide, exclude ufg itself: while recording it walks maps and reads /proc to prefetch
 * symbols, hitting common kernel functions such as vfs_read and rcu so often that it would drown
 * the results. 0 (no exclusion) when a pid is given.
 */
const volatile __u32 self_tgid = 0;

/*
 * Pairing by value (match): match_n keys (0 = pair by thread), each read one way at entry and one at exit.
 * src is VAL_ARG (off is the argument number 1..6) or VAL_FIELD (off / size: the tracepoint field's
 * offset and size).
 */
#define MAX_MATCH 2
const volatile __u32 match_n = 0;
const volatile __u32 entry_match_src[MAX_MATCH] = {};
const volatile __u32 entry_match_off[MAX_MATCH] = {};
const volatile __u32 entry_match_size[MAX_MATCH] = {};
const volatile __u32 exit_match_src[MAX_MATCH] = {};
const volatile __u32 exit_match_off[MAX_MATCH] = {};
const volatile __u32 exit_match_size[MAX_MATCH] = {};

/* The layout of probeKey in internal/collector/probe_linux.go. */
struct probe_key {
	struct stack_key key;
	__u32 probe_id;
	__u32 pad;
};

/* Pairing by thread: k[0] = tid, k[1] = 0; pairing by value: the values match reads. */
struct start_key {
	__u64 k[MAX_MATCH];
	__u32 probe_id;
	__u32 pad;
};

struct start_val {
	__u64 ts;
	struct probe_key key;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct probe_key);
	__type(value, __u64);
	__uint(max_entries, MAX_KEYS);
} counts SEC(".maps");

/*
 * LRU: when pairing by value, some entries never see their exit (a merged block request completes
 * with another sector, say), and they must not fill up the table.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct start_key);
	__type(value, struct start_val);
	__uint(max_entries, MAX_THREADS);
} start SEC(".maps");

/* Counters for sample_every: per CPU, indexed by probe_id. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, 16);	/* spec.MaxProbes */
} sample_ctr SEC(".maps");

/*
 * The registers of function arguments and return values. arm64 uses libbpf's PT_REGS_* macros; the
 * x86_64 macros need the x86 struct pt_regs in vmlinux.h, but the repository's vmlinux.h is from
 * arm64, so the kernel's layout (arch/x86/include/asm/ptrace.h, relied on by the entry code and
 * unchanged for years) is declared here.
 * Note: the x86 __x64_sys_* syscall wrappers take a single argument (a pointer to the user pt_regs),
 * so for argument values attach to tracepoint:syscalls:* instead.
 */
#if defined(__TARGET_ARCH_x86)
struct ufg_x86_regs {
	unsigned long r15, r14, r13, r12, bp, bx, r11, r10, r9, r8;
	unsigned long ax, cx, dx, si, di, orig_ax, ip, cs, flags, sp, ss;
};
#define REGS(x)		((struct ufg_x86_regs *)(x))
#define ARG1(x)		(REGS(x)->di)
#define ARG2(x)		(REGS(x)->si)
#define ARG3(x)		(REGS(x)->dx)
#define ARG4(x)		(REGS(x)->cx)
#define ARG5(x)		(REGS(x)->r8)
#define ARG6(x)		(REGS(x)->r9)
#define RETVAL(x)	(REGS(x)->ax)
#else
#define ARG1(x)		PT_REGS_PARM1(x)
#define ARG2(x)		PT_REGS_PARM2(x)
#define ARG3(x)		PT_REGS_PARM3(x)
#define ARG4(x)		PT_REGS_PARM4(x)
#define ARG5(x)		PT_REGS_PARM5(x)
#define ARG6(x)		PT_REGS_PARM6(x)
#define RETVAL(x)	PT_REGS_RC(x)
#endif

/* Does the current task pass the pid / tid / comm filters? */
static __always_inline bool current_allowed(void)
{
	__u64 id = bpf_get_current_pid_tgid();

	if (!task_allowed(id >> 32, (__u32)id))
		return false;
	if (self_tgid && (id >> 32) == self_tgid)
		return false;
	if (targ_comm[0]) {
		char comm[TASK_COMM_LEN];

		bpf_get_current_comm(comm, sizeof(comm));
		for (int i = 0; i < TASK_COMM_LEN; i++) {
			if (comm[i] != targ_comm[i])
				return false;
			if (!comm[i])
				break;
		}
	}
	return true;
}

/* With sample_every > 1, let one event in N through. */
static __always_inline bool sampled(void)
{
	__u32 idx = probe_id;
	__u64 *c;

	if (sample_every <= 1)
		return true;
	c = bpf_map_lookup_elem(&sample_ctr, &idx);
	if (!c)
		return true;
	return (++*c % sample_every) == 0;
}

static __always_inline bool value_allowed(__u64 v)
{
	if (value_signed && (__s64)v < 0)
		return false;
	if (v < min_value)
		return false;
	if (max_value && v > max_value)
		return false;
	return true;
}

/*
 * A uprobe fires at the function's first instruction, before it builds a frame record, so its caller
 * is only in the return address: the LR on arm64, already taken by fill_current_key; [sp] on x86_64,
 * read here, and likewise left to insertLeafCaller in user space. This only holds at function entry,
 * so it is only for uprobes (not uretprobes).
 */
static __always_inline void entry_caller(void *ctx, struct stack_key *k)
{
#if defined(__TARGET_ARCH_x86)
	__u64 ret = 0;

	if (uprobe_entry && k->user_stack_id >= 0 &&
	    !bpf_probe_read_user(&ret, sizeof(ret), (void *)REGS(ctx)->sp))
		k->user_lr = ret;
#endif
}

static __always_inline void record(void *ctx, __u64 v)
{
	struct probe_key k = {};

	if (!value_allowed(v))
		return;
	fill_current_key(ctx, &k.key);
	entry_caller(ctx, &k.key);
	k.probe_id = probe_id;
	add_value(&counts, &k, v);
}


/*
 * Read registers with bpf_probe_read_kernel instead of dereferencing ctx: clang merges the switch into
 * "ctx + computed offset", and the verifier rejects dereferencing a ctx pointer with a modified offset.
 */
static __always_inline __u64 reg_arg_n(struct pt_regs *ctx, __u32 n)
{
	__u64 v = 0;

	switch (n) {
	case 1: bpf_probe_read_kernel(&v, sizeof(v), &ARG1(ctx)); break;
	case 2: bpf_probe_read_kernel(&v, sizeof(v), &ARG2(ctx)); break;
	case 3: bpf_probe_read_kernel(&v, sizeof(v), &ARG3(ctx)); break;
	case 4: bpf_probe_read_kernel(&v, sizeof(v), &ARG4(ctx)); break;
	case 5: bpf_probe_read_kernel(&v, sizeof(v), &ARG5(ctx)); break;
	case 6: bpf_probe_read_kernel(&v, sizeof(v), &ARG6(ctx)); break;
	}
	return v;
}

static __always_inline __u64 reg_arg(struct pt_regs *ctx)
{
	return reg_arg_n(ctx, arg_index);
}

/* Reads a field of the tracepoint record, sign-extending signed fields so value_signed sees negatives. */
static __always_inline __u64 tp_field_at(void *ctx, __u32 field_offset, __u32 field_size, bool value_signed)
{
	__u64 v = 0;

	switch (field_size) {
	case 1: {
		__u8 x = 0;
		bpf_probe_read_kernel(&x, 1, ctx + field_offset);
		v = value_signed ? (__u64)(__s64)(__s8)x : x;
		break;
	}
	case 2: {
		__u16 x = 0;
		bpf_probe_read_kernel(&x, 2, ctx + field_offset);
		v = value_signed ? (__u64)(__s64)(__s16)x : x;
		break;
	}
	case 4: {
		__u32 x = 0;
		bpf_probe_read_kernel(&x, 4, ctx + field_offset);
		v = value_signed ? (__u64)(__s64)(__s32)x : x;
		break;
	}
	default:
		bpf_probe_read_kernel(&v, 8, ctx + field_offset);
	}
	return v;
}

static __always_inline __u64 tp_field(void *ctx)
{
	return tp_field_at(ctx, field_offset, field_size, value_signed);
}

/* Fills the entry table key: by thread, or the match values read at entry (is_exit = false) or exit. */
static __always_inline void start_key_of(void *ctx, bool is_exit, struct start_key *sk)
{
	sk->k[0] = (__u32)bpf_get_current_pid_tgid();
	sk->k[1] = 0;
	sk->probe_id = probe_id;
	sk->pad = 0;
	if (!match_n)
		return;
#pragma unroll
	for (int i = 0; i < MAX_MATCH; i++) {
		__u32 src = is_exit ? exit_match_src[i] : entry_match_src[i];
		__u32 off = is_exit ? exit_match_off[i] : entry_match_off[i];
		__u32 size = is_exit ? exit_match_size[i] : entry_match_size[i];

		if (i >= match_n)
			sk->k[i] = 0;
		else if (src == VAL_ARG)
			sk->k[i] = reg_arg_n(ctx, off);
		else
			sk->k[i] = tp_field_at(ctx, off, size, false);
	}
}

static __always_inline void entry(void *ctx)
{
	struct start_val sv = {};
	struct start_key sk;

	if (!current_allowed())
		return;
	start_key_of(ctx, false, &sk);
	fill_current_key(ctx, &sv.key.key);
	entry_caller(ctx, &sv.key.key);
	sv.key.probe_id = probe_id;
	sv.ts = bpf_ktime_get_ns();	/* after taking the stack, so its cost is not counted */
	if (bpf_map_update_elem(&start, &sk, &sv, BPF_ANY))
		count_err(ERR_START_FULL);
}

/* No pid / comm filter at exit: paired by value, exits often run in interrupts or other threads, and only entries that passed the filters have records. */
static __always_inline void exit(void *ctx)
{
	struct start_key sk;
	struct start_val *sv;
	__u64 delta;

	start_key_of(ctx, true, &sk);
	sv = bpf_map_lookup_elem(&start, &sk);
	if (!sv)
		return;
	delta = bpf_ktime_get_ns() - sv->ts;
	if (value_allowed(delta))
		add_value(&counts, &sv->key, delta);
	bpf_map_delete_elem(&start, &sk);
}

SEC("kprobe")
int kp_event(struct pt_regs *ctx)
{
	__u64 v = sample_every;

	if (!current_allowed() || !sampled())
		return 0;
	if (value_src == VAL_ARG)
		v = reg_arg(ctx);
	else if (value_src == VAL_RETVAL)
		v = RETVAL(ctx);
	record(ctx, v);
	return 0;
}

SEC("kprobe")
int kp_entry(struct pt_regs *ctx)
{
	entry(ctx);
	return 0;
}

SEC("kprobe")
int kp_exit(struct pt_regs *ctx)
{
	exit(ctx);
	return 0;
}

SEC("tracepoint")
int tp_event(void *ctx)
{
	__u64 v = sample_every;

	if (!current_allowed() || !sampled())
		return 0;
	if (value_src == VAL_FIELD)
		v = tp_field(ctx);
	record(ctx, v);
	return 0;
}

SEC("tracepoint")
int tp_entry(void *ctx)
{
	entry(ctx);
	return 0;
}

SEC("tracepoint")
int tp_exit(void *ctx)
{
	exit(ctx);
	return 0;
}

/*
 * Perf events (perf:sw:* / perf:hw:*): the kernel samples by period or frequency; each sample counts
 * event_weight. No sample_every: the kernel already samples.
 */
SEC("perf_event")
int pe_event(struct bpf_perf_event_data *ctx)
{
	if (!current_allowed())
		return 0;
	record(ctx, event_weight);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
