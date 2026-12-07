// SPDX-License-Identifier: GPL-2.0
/*
 * 自定义探针（ProbeSpec，DESIGN §9.3）的通用程序。
 *
 * 一个 spec 可以有多个探针。每个探针单独加载一份本 object，探针编号与取值参数写在各自的
 * .rodata 中；第一份之外的 object 通过 MapReplacements 共用第一份的 map（栈表、聚合表、
 * 入口表），因此所有探针的结果都在同一个 counts 里，按 probe_id 区分。
 * 这样不依赖 5.15+ 的 attach cookie，各探针也可以有不同的 tracepoint 字段偏移。
 *
 * 程序按挂载点分两组，同组内的三个程序按取值模式选用：
 *   kprobe 类型（kprobe / kretprobe / uprobe / uretprobe 都用这一类型）
 *     kp_event  单点：count / arg / retval
 *     kp_entry  latency 入口：记下 {ts, 栈} 到 start[tid, probe]
 *     kp_exit   latency 出口：取出入口记录，累加耗时
 *   tracepoint 类型
 *     tp_event / tp_entry / tp_exit  同上，单点取值为 count / field
 * latency 的入口与出口可以是不同类型（例如 tracepoint 入口 + kretprobe 出口），默认按线程配对；
 * 入口和出口不在同一线程上时（如块设备请求：提交在进程里，完成在中断里），按 spec 的 match
 * 给出的一到两个值配对（tracepoint 字段或函数参数，入口和出口各自从自己的位置读出）。
 */
#include "common.h"

/* 取值来源，与 internal/collector/probe_linux.go 一致。 */
#define VAL_COUNT	0
#define VAL_ARG		1
#define VAL_RETVAL	2
#define VAL_FIELD	3

const volatile __u32 probe_id = 0;
const volatile __u32 value_src = VAL_COUNT;
const volatile __u32 arg_index = 1;		/* VAL_ARG：1..6 */
const volatile __u32 field_offset = 0;		/* VAL_FIELD：tracepoint 记录中的偏移 */
const volatile __u32 field_size = 8;		/* VAL_FIELD：1 / 2 / 4 / 8 */
const volatile bool value_signed = false;	/* 负值（如返回 -errno）不计入 */
const volatile __u64 min_value = 0;
const volatile __u64 max_value = 0;		/* 0 = 不限 */
const volatile __u32 sample_every = 1;		/* 每 N 次事件记录一次（仅 count） */
const volatile char targ_comm[TASK_COMM_LEN] = {};	/* 线程名精确匹配，空串 = 不过滤 */
const volatile __u64 event_weight = 1;		/* pe_event：每个样本代表的事件数（按周期采样时为周期） */
const volatile bool uprobe_entry = false;	/* 挂在用户态函数入口（uprobe）上，见 entry_caller */
/*
 * 全系统采集时排除 ufg 自己：它在采集期间遍历 map、读 /proc 预取符号，会大量触发
 * vfs_read、rcu 等常见内核函数，结果会被它自己淹没。指定了 pid 时为 0（不排除）。
 */
const volatile __u32 self_tgid = 0;

/*
 * 按值配对（match）：match_n 个键（0 = 按线程配对），入口和出口各有一组读取方式。
 * src 为 VAL_ARG（off 是参数序号 1..6）或 VAL_FIELD（off / size 是 tracepoint 字段的偏移与大小）。
 */
#define MAX_MATCH 2
const volatile __u32 match_n = 0;
const volatile __u32 entry_match_src[MAX_MATCH] = {};
const volatile __u32 entry_match_off[MAX_MATCH] = {};
const volatile __u32 entry_match_size[MAX_MATCH] = {};
const volatile __u32 exit_match_src[MAX_MATCH] = {};
const volatile __u32 exit_match_off[MAX_MATCH] = {};
const volatile __u32 exit_match_size[MAX_MATCH] = {};

/* 与 internal/collector/probe_linux.go 中的 probeKey 布局一致。 */
struct probe_key {
	struct stack_key key;
	__u32 probe_id;
	__u32 pad;
};

/* 按线程配对时 k[0] = tid、k[1] = 0；按值配对时是 match 读出的值。 */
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
 * LRU：按值配对时，有的入口永远等不到出口（例如块设备请求被合并，完成时报的是另一个扇区），
 * 不能让这些条目把表占满。
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct start_key);
	__type(value, struct start_val);
	__uint(max_entries, MAX_THREADS);
} start SEC(".maps");

/* sample_every 的计数器：每个 CPU 一份，下标是 probe_id。 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, 16);	/* spec.MaxProbes */
} sample_ctr SEC(".maps");

/*
 * 函数参数与返回值所在的寄存器。arm64 用 libbpf 的 PT_REGS_* 宏；x86_64 的宏要求 vmlinux.h
 * 里有 x86 版 struct pt_regs，而仓库中的 vmlinux.h 来自 arm64，因此按内核的布局
 * （arch/x86/include/asm/ptrace.h，入口代码依赖它，多年未变）自行声明。
 * 注意：x86 的 __x64_sys_* 系统调用包装函数只有一个参数（指向用户态 pt_regs 的指针），
 * 按参数取值时应挂在 tracepoint:syscalls:* 上。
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

/* 当前任务是否通过 pid / tid / comm 过滤。 */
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

/* sample_every > 1 时，每 N 次事件只放行一次。 */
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
 * uprobe 在函数的第一条指令上触发，此时函数还没有建立帧记录，它的调用者只在返回地址里：
 * arm64 是 LR，fill_current_key 已经取到；x86_64 是栈顶 [sp]，在这里读出来，同样交给
 * 用户态的 insertLeafCaller 补帧。只在函数入口成立，因此只用于 uprobe（不用于 uretprobe）。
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
 * 用 bpf_probe_read_kernel 读寄存器，而不是直接解引用 ctx：clang 会把 switch 合并成
 * 「ctx + 计算出的偏移」，校验器不允许解引用改过偏移的 ctx 指针。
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

/* 读 tracepoint 记录中的字段；有符号字段做符号扩展，以便 value_signed 判断负值。 */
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

/* 填入口表的键：按线程，或按 match 从入口（is_exit = false）或出口读出的值。 */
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
	sv.ts = bpf_ktime_get_ns();	/* 抓栈之后再取时间，不把抓栈的开销算进耗时 */
	if (bpf_map_update_elem(&start, &sk, &sv, BPF_ANY))
		count_err(ERR_START_FULL);
}

/* 出口不做 pid / comm 过滤：按值配对时出口常在中断或别的线程里，只有被过滤放行的入口才有记录。 */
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
 * perf 事件（perf:sw:* / perf:hw:*）：由内核按周期或频率采样，每个样本记 event_weight。
 * 不用 sample_every：采样已经在内核里做了。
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
