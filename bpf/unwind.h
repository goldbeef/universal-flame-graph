/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Unwinding user stacks in BPF by .eh_frame rules (DESIGN §7.3).
 *
 * User space (internal/unwind) builds the rule tables from the .eh_frame of every ELF file the target
 * process maps:
 *   unwind_entries  the compact rules of all files back to back in one array, one range per file,
 *                   sorted by PC;
 *   unwind_procs    one item per target process: address ranges, load biases and rule ranges of its
 *                   executable mappings, sorted by address.
 * Only processes in unwind_procs come here; the others still walk frame pointers with bpf_get_stackid.
 *
 * Each step: find the file of the PC in the mapping table → binary-search its rules → compute the CFA
 * (the stack pointer before the call) → read the return address and saved frame pointer from the
 * stack. Without a rule (JIT code, files without .eh_frame, gaps between FDEs), take a frame-pointer
 * step. bpf_loop drives the steps (5.17+).
 *
 * The result goes into ustacks (keyed by a 64-bit hash of the whole stack), with
 * stack_key.user_stack_id = USTACK_DWARF and user_hash = the hash; user space reads the stack from
 * ustacks by it.
 */
#ifndef __UFG_UNWIND_H
#define __UFG_UNWIND_H

#define UNWIND_MAX_MAPPINGS	256	/* a power of 2: 8 binary search steps */
#define UNWIND_SEARCH_STEPS	24	/* max binary search steps in a rule range: at most 2^24 rules per file */
#define USTACK_DWARF		(-2)	/* stack_key.user_stack_id: the stack is in ustacks */

/* As CFAType in internal/unwind */
enum {
	CFA_UNKNOWN = 0,
	CFA_SP,
	CFA_FP,
	CFA_PLT,
	CFA_END,
};

/* Keep exactly the layout of unwindEntry in internal/collector (16 bytes). */
struct ufg_unwind_entry {
	__u32 pc;	/* ELF virtual address (low 32 bits, within the file) */
	__s32 cfa_off;
	__s16 fp_off;	/* 0: frame pointer not saved */
	__s16 ra_off;	/* 0 on arm64: the return address is still in x30; always -8 on x86_64 */
	__u8 cfa_type;
	__u8 plt;
	__u16 pad;
};

struct ufg_unwind_mapping {
	__u64 start, end;	/* address range of the mapping [start, end) */
	__u64 bias;		/* ELF virtual address = runtime address - bias */
	__u32 tab_start;	/* where the rules are in unwind_entries; tab_len 0 means the file has none */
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

/* Unwinding state, in a per-CPU scratch area (127 frames do not fit on the stack). */
struct ufg_unwind_state {
	__u64 pc, sp, fp, lr;
	__u64 hash;
	__u32 tgid;
	__u32 n;
	__u32 leaf_fp;	/* the innermost frame had no rule and took a frame-pointer step (JIT code etc.): user space inserts the leaf's caller */
	__u32 pad;
	struct ufg_ustack st;
};

const volatile bool dwarf_unwind = false;	/* set by user space when it has rule tables for the target */

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct ufg_unwind_entry);
	__uint(max_entries, 1);		/* set by user space to the number of rules */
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
	__uint(max_entries, MAX_STACKS);	/* set by user space from StackStorage */
} ustacks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct ufg_unwind_state);
	__uint(max_entries, 1);
} unwind_scratch SEC(".maps");

/*
 * Why unwinding stopped (in the order of unwindStopReasons in internal/collector). END is normal;
 * the others mean missing rules or unreadable stack contents, and go into the folded annotations
 * (unwind.<reason>) for troubleshooting.
 */
enum {
	UNW_END = 0,		/* reached the bottom (undefined return address) */
	UNW_DEPTH,		/* reached MAX_STACK_DEPTH */
	UNW_NO_RULE,		/* no rule, took a frame-pointer step (not a stop reason, only counted) */
	UNW_LR_DEEP,		/* the return address is in x30, but this is not the innermost frame */
	UNW_READ_RA,		/* reading the return address failed */
	UNW_READ_FP,		/* reading the saved frame pointer failed */
	UNW_FP_STEP,		/* a frame-pointer step failed (fp 0 or unreadable frame record) */
	UNW_BAD_CFA,		/* return address 0, or the CFA not above the current SP */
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

/* arm64 return addresses may carry a pointer authentication code (PAC); keep the 48-bit user address. */
#if defined(__TARGET_ARCH_arm64)
#define STRIP_PAC(x)	((x) & 0x0000ffffffffffffULL)
#else
#define STRIP_PAC(x)	(x)
#endif

/*
 * One binary search step without branches: lo = mid+1 when le is 1, hi = mid when it is 0.
 *
 * Written as if/else, the verifier explores both paths at every step, and the combinations of lo and
 * hi keep states from merging: with 24 steps inside a bpf_loop callback, hundreds of thousands of
 * instructions get verified, and on a small machine (412MB) the verifier itself runs the kernel out
 * of memory. With arithmetic each step has a single path.
 * The empty asm hides from the compiler that le is only 0 or 1, so it cannot turn it back into a
 * conditional jump.
 */
static __always_inline void search_step(__u32 *lo, __u32 *hi, __u32 mid, __u64 le)
{
	__u32 m;

	asm volatile("" : "+r"(le));
	m = -(__u32)le;		/* all ones when le is 1, all zeros when 0 */
	*lo = (*lo & ~m) | ((mid + 1) & m);
	*hi = (*hi & m) | (mid & ~m);
}

/* 1 if a <= b, else 0 (a, b below 2^63), without branches. */
static __always_inline __u64 le_mask(__u64 a, __u64 b)
{
	return ((b - a) >> 63) ^ 1;
}

static __always_inline struct ufg_unwind_mapping *find_mapping(struct ufg_unwind_proc *p, __u64 pc)
{
	__u32 lo = 0, hi = p->n;

	if (hi > UNWIND_MAX_MAPPINGS)
		hi = UNWIND_MAX_MAPPINGS;
	/* find the last mapping with start <= pc */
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

/* Finds the last rule with pc <= addr in [start, start+len). */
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

/* One frame-pointer step: the frame record is [fp] = the outer fp, [fp+8] = return address (same on x86_64 and arm64). */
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
		/* the return address points after the call; look up the rule of the call itself (a function may end with a call) */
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
			/* arm64: the return address is still in x30, valid only in the innermost frame */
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
	 * The stack grows down: the caller's CFA must be above the current SP, or the rules or stack contents
	 * cannot be trusted. The exception is a leaf without a frame yet (arm64, return address in x30),
	 * where the CFA equals the SP.
	 */
	if (!ra || cfa < s->sp || (cfa == s->sp && !in_lr))
		return unw_stop(UNW_BAD_CFA);
	s->pc = ra;
	s->sp = cfa;
	s->fp = fp;
	return 0;
}

/* Reads the current task's user registers from before it entered the kernel. */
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
	/* x86_64 struct pt_regs: bp is item 4, ip item 16, sp item 19 (arch/x86/include/asm/ptrace.h) */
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
 * Unwinds the current task's user stack by .eh_frame for target processes with rule tables. true means
 * handled (key has USTACK_DWARF and the hash, or there is no user stack); false means walk frame
 * pointers instead.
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
		s->st.pcs[n] = 0;	/* terminator: user space reads up to 0 */
	if (bpf_map_update_elem(&ustacks, &s->hash, &s->st, BPF_NOEXIST) && !bpf_map_lookup_elem(&ustacks, &s->hash)) {
		count_err(ERR_STACK_COLLISION);
		return true;
	}
	key->user_stack_id = USTACK_DWARF;
	key->user_hash = s->hash;
	/*
	 * When the innermost frame takes a frame-pointer step, it may miss the leaf's direct caller just like
	 * bpf_get_stackid (the caller is only in the LR or at the top of the stack). Record the candidate the
	 * same way for insertLeafCaller in user space; not needed when unwinding by rules.
	 */
	if (s->leaf_fp)
		key->user_lr = current_user_lr();
	return true;
}

#endif /* __UFG_UNWIND_H */
