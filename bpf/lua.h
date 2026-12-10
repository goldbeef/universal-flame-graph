/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Lua call chains (DESIGN §5.3, "Lua").
 *
 * A PUC Lua 5.4 interpreter runs all Lua functions inside luaV_execute, so the native stack shows no
 * Lua names. For processes user space registered in lua_procs (internal/lua finds the interpreter and
 * its struct offsets), each stack capture also walks the running lua_State's CallInfo list:
 *
 *   ci = L->ci;  while (ci != &L->base_ci) { ...; ci = ci->previous; }
 *
 * one CallInfo per bpf_loop step (so 5.17+).
 *
 * BPF reads user memory without taking page faults, and some of the chain's memory needs one: after
 * a fork, the child's pages are marked not yet accessed, and on arm64 CPUs that do not set the access
 * flag in hardware (Apple silicon, as in its VMs) the first access faults. The child never touches
 * the variable globalL again, nor the CallInfos of the calls from before the fork (it does not
 * return there). So user space reads L from globalL (lua.c sets it once, at startup) and stores it
 * in lua_procs, and when a read fails, BPF records the CallInfo it stopped at (lua_stack.cont) and
 * user space reads the rest of the chain from there through /proc/PID/mem. Those older calls are
 * the ones that stay put while the process runs below them.
 *
 * The walk records, leaf first, the Proto address of every Lua function call, with bit 63 set when
 * the call started a new luaV_execute (CIST_FRESH): user space pairs those runs with the luaV_execute
 * frames of the native stack. C function calls are skipped; they are in the native stack already.
 *
 * The chain goes into lua_stacks, keyed by its hash (which includes the tgid: forked children share
 * the addresses but may exit at different times), and stack_key.lua_hash refers to it (0: none).
 */
#ifndef __UFG_LUA_H
#define __UFG_LUA_H

#define LUA_MAX_FRAMES		64
#define LUA_TAG_LCLOSURE	(6 | (1 << 6))	/* LUA_VLCL with the collectable bit */
#define LUA_FRESH_BIT		(1ULL << 63)

/* Keep exactly the layout of the first block of Offsets in internal/lua (8 x u32). */
struct lua_offsets {
	__u32 state_ci, state_base_ci;
	__u32 ci_func, ci_previous, ci_callstatus;
	__u32 closure_proto;
	__u32 status_c, status_fresh;
};

/* Keep exactly the layout of luaProc in internal/collector/lua_linux.go. */
struct lua_proc {
	__u64 state;		/* the lua_State, read by user space from globalL (it never changes) */
	struct lua_offsets o;
};

/* Keep exactly the layout of luaStack in internal/collector/lua_linux.go. */
struct lua_stack {
	__u32 n;
	__u32 tgid;		/* the process the Proto addresses belong to (part of the hash) */
	__u64 cont;		/* the first CallInfo BPF could not read (0: the chain is whole); user space goes on from it */
	__u64 f[LUA_MAX_FRAMES];
};

const volatile bool lua_enabled = false;	/* set by user space when user stacks are recorded */

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);		/* tgid */
	__type(value, struct lua_proc);
	__uint(max_entries, 4096);
} lua_procs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u64);		/* hash of the chain */
	__type(value, struct lua_stack);
	__uint(max_entries, MAX_STACKS);
} lua_stacks SEC(".maps");

/* The walk's state; the chain is built in st and copied into lua_stacks. */
struct lua_walk {
	__u64 ci, base, hash;
	__u32 tgid, n;
	struct lua_stack st;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct lua_walk);
	__uint(max_entries, 1);
} lua_scratch SEC(".maps");

static __always_inline __u64 lua_read_ptr(__u64 addr)
{
	__u64 v = 0;

	if (bpf_probe_read_user(&v, sizeof(v), (void *)addr))
		return 0;
	return v;
}

/* One CallInfo per bpf_loop step: 0 goes on, 1 stops. */
static long lua_step(__u64 i, void *ctx)
{
	__u32 zero = 0;
	struct lua_walk *w = bpf_map_lookup_elem(&lua_scratch, &zero);
	struct lua_proc *p;
	__u64 ci, func, cl, proto;
	__u16 status = 0;
	__u8 tag = 0;

	if (!w)
		return 1;
	ci = w->ci;
	if (!ci || ci == w->base || w->n >= LUA_MAX_FRAMES)
		return 1;
	p = bpf_map_lookup_elem(&lua_procs, &w->tgid);
	if (!p)
		return 1;
	/* a failed read leaves the rest to user space: w->st.cont is where it goes on */
	if (bpf_probe_read_user(&status, sizeof(status), (void *)(ci + p->o.ci_callstatus)))
		goto cont;
	w->ci = lua_read_ptr(ci + p->o.ci_previous);
	if (!w->ci)
		goto cont;
	if (status & p->o.status_c)
		return 0;	/* C functions are in the native stack */
	func = lua_read_ptr(ci + p->o.ci_func);	/* StkIdRel: the pointer to the function's stack slot */
	if (!func || bpf_probe_read_user(&tag, sizeof(tag), (void *)(func + 8)))
		goto cont;
	if (tag != LUA_TAG_LCLOSURE)
		return 0;
	cl = lua_read_ptr(func);	/* TValue.value_.gc: the LClosure */
	proto = cl ? lua_read_ptr(cl + p->o.closure_proto) : 0;
	if (!proto)
		goto cont;
	if (status & p->o.status_fresh)
		proto |= LUA_FRESH_BIT;
	w->st.f[w->n & (LUA_MAX_FRAMES - 1)] = proto;
	w->n++;
	w->hash = (w->hash ^ proto) * 1099511628211ULL;
	return 0;
cont:
	w->st.cont = ci;
	return 1;
}

/* Records the Lua chain of the current task in lua_stacks and sets key->lua_hash (needs bpf_loop, 5.17+). */
static __always_inline void lua_capture(struct stack_key *key)
{
	struct lua_proc *p;
	struct lua_walk *w;
	__u64 L;
	__u32 zero = 0;

	key->lua_hash = 0;
	if (!lua_enabled || !bpf_core_enum_value_exists(enum bpf_func_id, BPF_FUNC_loop))
		return;
	p = bpf_map_lookup_elem(&lua_procs, &key->tgid);
	if (!p)
		return;
	w = bpf_map_lookup_elem(&lua_scratch, &zero);
	if (!w)
		return;
	L = p->state;
	w->ci = lua_read_ptr(L + p->o.state_ci);
	w->base = L + p->o.state_base_ci;
	w->tgid = key->tgid;
	w->n = 0;
	w->st.cont = 0;
	w->hash = (14695981039346656037ULL ^ key->tgid) * 1099511628211ULL;	/* FNV-1a */
	bpf_loop(LUA_MAX_FRAMES, lua_step, NULL, 0);
	if (!w->n && !w->st.cont)
		return;
	w->st.n = w->n;
	w->st.tgid = key->tgid;
	__u64 hash = (w->hash ^ w->st.cont) * 1099511628211ULL ^ w->n;

	if (!hash)
		hash = 1;
	/* BPF_NOEXIST: an existing entry has the same chain (or, rarely, a colliding one, which user space cannot tell) */
	bpf_map_update_elem(&lua_stacks, &hash, &w->st, BPF_NOEXIST);
	key->lua_hash = hash;
}

#endif /* __UFG_LUA_H */
