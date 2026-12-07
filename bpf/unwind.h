/* SPDX-License-Identifier: GPL-2.0 */
/*
 * 按 .eh_frame 规则在 BPF 中展开用户栈（DESIGN §7.3）。
 *
 * 规则表由用户态（internal/unwind）从目标进程映射的每个 ELF 的 .eh_frame 生成：
 *   unwind_entries  所有文件的紧凑规则首尾相接放在一个数组里，每个文件占一段，按 PC 升序；
 *   unwind_procs    每个目标进程一项：可执行映射的地址范围、装载偏移和规则段的位置，按地址升序。
 * 只有在 unwind_procs 中的进程走这里，其余进程仍用 bpf_get_stackid 沿帧指针回溯。
 *
 * 每一步：在映射表中找到 PC 所属的文件 → 在它的规则段中二分查找 → 算出 CFA（调用前的
 * 栈指针）→ 从栈上读出返回地址和保存的帧指针。找不到规则（JIT 代码、没有 .eh_frame 的
 * 文件、FDE 之间的空隙）时按帧指针走一步。步数用 bpf_loop 驱动（5.17+）。
 *
 * 展开结果写进 ustacks（键为整条栈的 64 位哈希），stack_key.user_stack_id 记为
 * USTACK_DWARF、user_hash 记哈希；用户态据此到 ustacks 中取栈。
 */
#ifndef __UFG_UNWIND_H
#define __UFG_UNWIND_H

#define UNWIND_MAX_MAPPINGS	256	/* 2 的幂：二分查找 8 步 */
#define UNWIND_SEARCH_STEPS	24	/* 规则段二分查找的步数上限：每个文件至多 2^24 条 */
#define USTACK_DWARF		(-2)	/* stack_key.user_stack_id：栈在 ustacks 中 */

/* 与 internal/unwind 的 CFAType 一致 */
enum {
	CFA_UNKNOWN = 0,
	CFA_SP,
	CFA_FP,
	CFA_PLT,
	CFA_END,
};

/* 与 internal/collector 中的 unwindEntry 严格保持相同布局（16 字节）。 */
struct ufg_unwind_entry {
	__u32 pc;	/* ELF 虚拟地址（低 32 位，文件内） */
	__s32 cfa_off;
	__s16 fp_off;	/* 0：帧指针未保存 */
	__s16 ra_off;	/* arm64 上 0 表示返回地址仍在 x30；x86_64 恒为 -8 */
	__u8 cfa_type;
	__u8 plt;
	__u16 pad;
};

struct ufg_unwind_mapping {
	__u64 start, end;	/* 映射的地址范围 [start, end) */
	__u64 bias;		/* ELF 虚拟地址 = 运行时地址 - bias */
	__u32 tab_start;	/* 规则段在 unwind_entries 中的位置；tab_len 为 0 表示该文件没有规则 */
	__u32 tab_len;
};

struct ufg_unwind_proc {
	__u32 n;
	__u32 pad;
	struct ufg_unwind_mapping m[UNWIND_MAX_MAPPINGS];
};

struct ufg_ustack {
	__u64 pcs[MAX_STACK_DEPTH];
};

/* 展开过程的状态，放在每 CPU 的临时区里（栈空间放不下 127 帧）。 */
struct ufg_unwind_state {
	__u64 pc, sp, fp, lr;
	__u64 hash;
	__u32 tgid;
	__u32 n;
	__u32 leaf_fp;	/* 最内层帧没有规则、按帧指针走的（JIT 代码等）：交给用户态补叶子的调用者 */
	__u32 pad;
	struct ufg_ustack st;
};

const volatile bool dwarf_unwind = false;	/* 用户态在有目标进程的规则表时打开 */

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct ufg_unwind_entry);
	__uint(max_entries, 1);		/* 用户态按规则总数设置 */
} unwind_entries SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, struct ufg_unwind_proc);
	__uint(max_entries, 64);
} unwind_procs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u64);
	__type(value, struct ufg_ustack);
	__uint(max_entries, MAX_STACKS);	/* 用户态按 StackStorage 设置 */
} ustacks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct ufg_unwind_state);
	__uint(max_entries, 1);
} unwind_scratch SEC(".maps");

/*
 * 展开在哪里停下（与 internal/collector 的 unwindStopReasons 顺序一致）。正常结束是 END；
 * 其余说明规则缺失或栈内容读不出来，写进 folded 的注解（unwind.<原因>），便于排查。
 */
enum {
	UNW_END = 0,		/* 到达栈底（返回地址为 undefined） */
	UNW_DEPTH,		/* 达到 MAX_STACK_DEPTH */
	UNW_NO_RULE,		/* 没有规则，按帧指针走了一步（不是停止原因，只计数） */
	UNW_LR_DEEP,		/* 返回地址在 x30，但已不是最内层帧 */
	UNW_READ_RA,		/* 读返回地址失败 */
	UNW_READ_FP,		/* 读保存的帧指针失败 */
	UNW_FP_STEP,		/* 按帧指针走一步失败（fp 为 0 或读不出帧记录） */
	UNW_BAD_CFA,		/* 返回地址为 0，或 CFA 不在当前 SP 之上 */
	UNW_MAX,
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, UNW_MAX);
} unwind_stats SEC(".maps");

static __always_inline long unw_stop(__u32 why)
{
	__u64 *v = bpf_map_lookup_elem(&unwind_stats, &why);

	if (v)
		(*v)++;
	return 1;
}

/* arm64 的返回地址可能带指针认证码（PAC），只保留 48 位用户虚拟地址。 */
#if defined(__TARGET_ARCH_arm64)
#define STRIP_PAC(x)	((x) & 0x0000ffffffffffffULL)
#else
#define STRIP_PAC(x)	(x)
#endif

/*
 * 二分查找的一步，不用条件分支：le 为 1 时 lo = mid+1，为 0 时 hi = mid。
 *
 * 写成 if/else 时，校验器在每一步都要分别探索两条路径，lo、hi 的取值组合使状态难以合并：
 * 24 步的查找嵌在 bpf_loop 的回调里，校验的指令数达到数十万条，在内存小的机器上
 * （412MB）校验器本身就会耗尽内核内存。换成算术后每一步只有一条路径。
 * 空的 asm 让编译器看不出 le 只取 0 或 1，不会再把它变回条件跳转。
 */
static __always_inline void search_step(__u32 *lo, __u32 *hi, __u32 mid, __u64 le)
{
	__u32 m;

	asm volatile("" : "+r"(le));
	m = -(__u32)le;		/* le 为 1 时全 1，为 0 时全 0 */
	*lo = (*lo & ~m) | ((mid + 1) & m);
	*hi = (*hi & m) | (mid & ~m);
}

/* a <= b 时返回 1，否则 0（a、b 都小于 2^63），不产生分支。 */
static __always_inline __u64 le_mask(__u64 a, __u64 b)
{
	return ((b - a) >> 63) ^ 1;
}

static __always_inline struct ufg_unwind_mapping *find_mapping(struct ufg_unwind_proc *p, __u64 pc)
{
	__u32 lo = 0, hi = p->n;

	if (hi > UNWIND_MAX_MAPPINGS)
		hi = UNWIND_MAX_MAPPINGS;
	/* 找最后一个 start <= pc 的映射 */
	for (int i = 0; i < 9; i++) {
		if (lo >= hi)
			break;
		__u32 mid = (lo + hi) / 2;

		search_step(&lo, &hi, mid, le_mask(p->m[mid & (UNWIND_MAX_MAPPINGS - 1)].start, pc));
	}
	if (lo == 0)
		return NULL;
	struct ufg_unwind_mapping *m = &p->m[(lo - 1) & (UNWIND_MAX_MAPPINGS - 1)];

	return pc < m->end ? m : NULL;
}

/* 在 [start, start+len) 中找最后一条 pc <= addr 的规则。 */
static __always_inline struct ufg_unwind_entry *find_entry(__u32 start, __u32 len, __u32 addr)
{
	__u32 lo = start, hi = start + len;
	struct ufg_unwind_entry *e;

	for (int i = 0; i < UNWIND_SEARCH_STEPS; i++) {
		if (lo >= hi)
			break;
		__u32 mid = lo + (hi - lo) / 2;

		e = bpf_map_lookup_elem(&unwind_entries, &mid);
		if (!e)
			return NULL;
		search_step(&lo, &hi, mid, le_mask(e->pc, addr));
	}
	if (lo == start)
		return NULL;
	lo--;
	return bpf_map_lookup_elem(&unwind_entries, &lo);
}

/* 按帧指针走一步：帧记录为 [fp] = 上一层 fp，[fp+8] = 返回地址（x86_64 与 arm64 相同）。 */
static __always_inline bool fp_step(struct ufg_unwind_state *s, __u64 *ra, __u64 *cfa, __u64 *fp)
{
	__u64 rec[2];

	if (!s->fp || bpf_probe_read_user(rec, sizeof(rec), (void *)s->fp))
		return false;
	*fp = rec[0];
	*ra = rec[1];
	*cfa = s->fp + 16;
	return true;
}

static long unwind_step(__u64 i, void *ctx)
{
	__u32 zero = 0;
	struct ufg_unwind_state *s = bpf_map_lookup_elem(&unwind_scratch, &zero);

	if (!s)
		return 1;
	__u32 n = s->n;
	__u64 pc = s->pc;

	if (n >= MAX_STACK_DEPTH)
		return unw_stop(UNW_DEPTH);
	s->st.pcs[n] = pc;
	s->n = n + 1;
	s->hash = (s->hash ^ pc) * 0x100000001b3ULL;

	struct ufg_unwind_proc *p = bpf_map_lookup_elem(&unwind_procs, &s->tgid);
	struct ufg_unwind_mapping *m = p ? find_mapping(p, pc) : NULL;
	struct ufg_unwind_entry *e = NULL;
	__u64 ra = 0, cfa = 0, fp = s->fp;
	bool in_lr = false;

	if (m && m->tab_len) {
		/* 返回地址指向 call 的下一条指令；查规则用 call 指令本身（函数可能以 call 结尾） */
		__u64 addr = (i == 0 ? pc : pc - 1) - m->bias;

		e = find_entry(m->tab_start, m->tab_len, (__u32)addr);
	}
	if (e && e->cfa_type == CFA_END)
		return unw_stop(UNW_END);
	if (e && e->cfa_type != CFA_UNKNOWN) {
		__u64 base = e->cfa_type == CFA_FP ? s->fp : s->sp;

		cfa = base + (__s64)e->cfa_off;
		if (e->cfa_type == CFA_PLT && (pc & 15) >= e->plt)
			cfa += 8;
		if (e->ra_off == 0) {
			/* arm64：返回地址还在 x30，只在最内层帧成立 */
			if (i != 0)
				return unw_stop(UNW_LR_DEEP);
			ra = s->lr;
			in_lr = true;
		} else if (bpf_probe_read_user(&ra, sizeof(ra), (void *)(cfa + (__s64)e->ra_off))) {
			return unw_stop(UNW_READ_RA);
		}
		if (e->fp_off && bpf_probe_read_user(&fp, sizeof(fp), (void *)(cfa + (__s64)e->fp_off)))
			return unw_stop(UNW_READ_FP);
	} else {
		if (i == 0)
			s->leaf_fp = 1;
		unw_stop(UNW_NO_RULE);
		if (!fp_step(s, &ra, &cfa, &fp))
			return unw_stop(UNW_FP_STEP);
	}
	ra = STRIP_PAC(ra);
	/*
	 * 栈向低地址增长：调用者的 CFA 必须在当前 SP 之上，否则规则或栈内容不可信。
	 * 例外是还没有建立栈帧的叶子（arm64，返回地址在 x30）：CFA 就等于 SP。
	 */
	if (!ra || cfa < s->sp || (cfa == s->sp && !in_lr))
		return unw_stop(UNW_BAD_CFA);
	s->pc = ra;
	s->sp = cfa;
	s->fp = fp;
	return 0;
}

/* 读出当前任务进入内核前的用户态寄存器。 */
static __always_inline bool user_regs(struct ufg_unwind_state *s)
{
	if (!bpf_core_enum_value_exists(enum bpf_func_id, BPF_FUNC_task_pt_regs))
		return false;
#if defined(__TARGET_ARCH_arm64)
	struct user_pt_regs *regs = (struct user_pt_regs *)bpf_task_pt_regs(bpf_get_current_task_btf());

	if (!regs)
		return false;
	s->pc = BPF_CORE_READ(regs, pc);
	s->sp = BPF_CORE_READ(regs, sp);
	s->fp = BPF_CORE_READ(regs, regs[29]);
	s->lr = BPF_CORE_READ(regs, regs[30]);
	return true;
#elif defined(__TARGET_ARCH_x86)
	/* x86_64 的 struct pt_regs：bp 第 4 项、ip 第 16 项、sp 第 19 项（arch/x86/include/asm/ptrace.h） */
	unsigned long regs = (unsigned long)bpf_task_pt_regs(bpf_get_current_task_btf());

	if (!regs)
		return false;
	if (bpf_probe_read_kernel(&s->fp, 8, (void *)(regs + 4 * 8)) ||
	    bpf_probe_read_kernel(&s->pc, 8, (void *)(regs + 16 * 8)) ||
	    bpf_probe_read_kernel(&s->sp, 8, (void *)(regs + 19 * 8)))
		return false;
	s->lr = 0;
	return true;
#else
	return false;
#endif
}

/*
 * 对有规则表的目标进程按 .eh_frame 展开当前任务的用户栈。返回 true 表示已处理
 * （key 中填好了 USTACK_DWARF 与哈希，或因故没有用户栈）；false 表示应走帧指针回溯。
 */
static __always_inline bool dwarf_user_stack(struct stack_key *key)
{
	__u32 zero = 0;

	if (!dwarf_unwind || !bpf_core_enum_value_exists(enum bpf_func_id, BPF_FUNC_loop))
		return false;
	if (!bpf_map_lookup_elem(&unwind_procs, &key->tgid))
		return false;
	struct ufg_unwind_state *s = bpf_map_lookup_elem(&unwind_scratch, &zero);

	if (!s || !user_regs(s))
		return false;
	s->tgid = key->tgid;
	s->n = 0;
	s->leaf_fp = 0;
	s->hash = 0xcbf29ce484222325ULL;
	bpf_loop(MAX_STACK_DEPTH, unwind_step, NULL, 0);
	__u32 n = s->n;

	if (n == 0)
		return true;
	if (n < MAX_STACK_DEPTH)
		s->st.pcs[n] = 0;	/* 终止符：用户态读到 0 为止 */
	if (bpf_map_update_elem(&ustacks, &s->hash, &s->st, BPF_NOEXIST) && !bpf_map_lookup_elem(&ustacks, &s->hash)) {
		count_err(ERR_STACK_COLLISION);
		return true;
	}
	key->user_stack_id = USTACK_DWARF;
	key->user_hash = s->hash;
	/*
	 * 最内层帧按帧指针走时，和 bpf_get_stackid 一样可能漏掉叶子的直接调用者（它只在 LR 或
	 * 栈顶）。同样记下候选，由用户态的 insertLeafCaller 判断；按规则展开时不需要。
	 */
	if (s->leaf_fp)
		key->user_lr = current_user_lr();
	return true;
}

#endif /* __UFG_UNWIND_H */
