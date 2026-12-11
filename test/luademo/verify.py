#!/usr/bin/env python3
"""Checks the folded files recorded by run.sh: each Lua demo's call chains are whole (from the
interpreter's main down to the system call), in order, named from the interpreter's own call list,
and the values come out in the expected 2:1 ratios.

Lua frames come from ufg's Lua support as lua::<name>:<file>:<line>; they are compared as lua:<name>.
Each demo process is single-threaded, so its process and thread frames are one frame, its name.

Usage: verify.py <folded dir> [seconds per recording]
"""
import os
import re
import sys

failures = 0


def check(ok, msg):
    global failures
    print("  %s  %s" % ("PASS" if ok else "FAIL", msg))
    if not ok:
        failures += 1


class Frame:
    """One frame of a folded stack: the name without suffixes."""

    def __init__(self, raw):
        self.waker = raw.endswith("_[w]")
        if self.waker:
            raw = raw[: -len("_[w]")]
        self.kernel = raw.endswith("_[k]")
        self.jit = raw.endswith("_[j]")
        if self.kernel or self.jit:
            raw = raw[:-4]
        m = re.match(r"^lua::(.+?):[^:]+(?::\d+)?$", raw)
        self.name = "lua:" + m.group(1) if m else raw


def load(path):
    samples = []
    with open(path) as f:
        for line in f:
            stack, _, value = line.rstrip("\n").rpartition(" ")
            samples.append(([Frame(r) for r in stack.split(";")], int(value)))
    return samples


def lua(frames):
    return [f for f in frames if f.name.startswith("lua:")]


def names(frames):
    return [f.name for f in frames]


def has_chain(frames, chain):
    ns = names(frames)
    return any(ns[i : i + len(chain)] == chain for i in range(len(ns) - len(chain) + 1))


def split(frames):
    """Splits an off-wake stack into the blocked side and the waker side (in recorded order)."""
    i = next((i for i, f in enumerate(frames) if f.name == "--"), len(frames))
    return frames[:i], frames[i + 1 :]


def of_proc(samples, proc):
    """Samples of one demo process (<name>;...), the name frame cut off."""
    return [(fr[1:], v) for fr, v in samples if len(fr) > 1 and fr[0].name == proc]


def only_check(label, samples, procs):
    """Every stack starts at one of the demo's processes: run.sh records the demo's pids only."""
    others = sorted({fr[0].name for fr, _ in samples if fr and fr[0].name not in procs})
    check(not others, "%s: only the demo's processes (others: %s)" % (label, ", ".join(others) or "none"))


WAKE_PROCS = {"lua", "lua-reader", "lua-waker-a", "lua-waker-b"}
LOCK_PROCS = {"lua", "lua-holder", "lua-waiter"}


def woken(samples, blocked, waker):
    """Wakeup samples of process blocked woken by process waker (<blocked>;<waker>;...): the waker's stack."""
    return [(fr[2:], v) for fr, v in samples if len(fr) > 2 and fr[0].name == blocked and fr[1].name == waker]


# The kernel frames through which a task switched out by an interrupt while running (preempted, not
# blocked) enters the scheduler (arm64, and x86_64), and the kernel's own preemption points
# (preempt_schedule*, e.g. in a might_resched inside a syscall).
PREEMPT = {"do_notify_resume", "exit_to_user_mode_loop", "irqentry_exit", "irqentry_exit_to_user_mode",
           "preempt_schedule_common", "preempt_schedule"}


def without_preempt(samples, part=lambda fr: fr):
    kept = [(fr, v) for fr, v in samples if not any(f.name in PREEMPT for f in part(fr))]
    return kept, sum(v for _, v in samples) - sum(v for _, v in kept)


# The kernel frames of a user page fault (x86_64, arm64). A thread can block in one (a page being read
# back or migrated, on a machine short of memory): real off-CPU time, but not the wait a demo measures.
FAULT = {"asm_exc_page_fault", "exc_page_fault", "el0_da", "el0_ia", "do_mem_abort"}


def without_faults(samples, part=lambda fr: fr):
    """Drops stacks blocked in a page fault; returns the rest and the weight dropped."""
    kept = [(fr, v) for fr, v in samples if not any(f.name in FAULT for f in part(fr))]
    return kept, sum(v for _, v in samples) - sum(v for _, v in kept)


def ratio_ok(a, b, lo=1.6, hi=2.5):
    r = a / b if b else float("inf")
    return lo <= r <= hi, r


def secs(v):
    return "%.3fs" % (v / 1e9)


def frame_is(name, want):
    """want matches name exactly, or, written "*suffix", any name ending in suffix."""
    return name.endswith(want[1:]) if want.startswith("*") else name == want


def lua_chain_check(label, samples, leaf, chain, native_tail=(), unit=""):
    """All samples whose Lua frames contain leaf have the Lua chain, and then the native frames
    native_tail (in order, not necessarily adjacent). Pipe functions are given as "*pipe_write": since
    kernel 6.16 they are anon_pipe_write / anon_pipe_read."""
    total = good = 0
    bad = None
    for fr, v in samples:
        if leaf not in names(lua(fr)):
            continue
        total += v
        ns = names(fr)
        tail_ok = True
        pos = ns.index(leaf)
        for t in native_tail:
            hit = next((i for i in range(pos, len(ns)) if frame_is(ns[i], t)), None)
            if hit is None:
                tail_ok = False
                break
            pos = hit
        if has_chain(lua(fr), chain) and tail_ok:
            good += v
        elif bad is None:
            bad = ";".join(ns)[-300:]
    shown = "%s/%s" % (secs(good), secs(total)) if unit == "ns" else "%d/%d" % (good, total)
    check(total > 0 and good == total, "%s: %s have the chain %s%s%s" % (
        label, shown, " -> ".join(chain), "".join(" ... " + t for t in native_tail),
        "" if bad is None else " (first bad: ...%s)" % bad))
    return good


def rooted_check(label, samples, root=("lua:main chunk",), forked=False):
    """Every stack in Lua code has the Lua chain from the main chunk, and starts at the program entry
    (_start ... main): the native walk got through the interpreter.

    For forked processes the native root is only reported. BPF reads user memory without taking page
    faults, and after a fork, on arm64 CPUs that do not set the access flag in hardware (Apple silicon
    VMs), the child's pages need a fault on first access. The child never touches again the stack
    pages with the frame records from before the fork, so the kernel's frame-pointer walk stops at a
    varying depth (from _start down to luaD_callnoyield). ufg completes the Lua chain from
    /proc/<pid>/mem (DESIGN §5.3), not the native one."""
    demo = [(fr, v) for fr, v in samples if lua(fr)]
    total = sum(v for _, v in demo)
    whole = sum(v for fr, v in demo if names(lua(fr))[: len(root)] == list(root))
    native = sum(v for fr, v in demo if fr and fr[0].name == "_start" and "main" in names(fr))
    check(total > 0 and whole == total, "%s: every stack in Lua code has the chain %s (%d%%)" % (
        label, " -> ".join(root), 100 * whole // max(total, 1)))
    msg = "%s: native stacks from _start: %d%%" % (label, 100 * native // max(total, 1))
    if forked:
        print("        (%s; not checked in forked processes)" % msg)
    else:
        check(total > 0 and native == total, msg)


# A forked process's Lua chain starts like its parent's: the main chunk, the demo function, start().
FORKED = ("lua:main chunk", "lua:wake", "lua:start")
FORKED_LOCK = ("lua:main chunk", "lua:lock", "lua:start")


def verify_oncpu(out, secs_):
    print("[oncpu] luademo.lua oncpu: path_a (2 units) vs path_b (1 unit)")
    s = of_proc(load(os.path.join(out, "oncpu.folded")), "lua-worker")
    rooted_check("lua-worker", s)
    a = lua_chain_check("path_a", s, "lua:path_a_leaf", ["lua:oncpu", "lua:worker_loop", "lua:path_a_outer", "lua:path_a_middle", "lua:path_a_leaf", "lua:spin"])
    b = lua_chain_check("path_b", s, "lua:path_b_leaf", ["lua:oncpu", "lua:worker_loop", "lua:path_b_outer", "lua:path_b_middle", "lua:path_b_leaf", "lua:spin"])
    ok, r = ratio_ok(a, b)
    check(ok, "path_a/path_b = %.2f (want about 2)" % r)


def verify_offcpu(out, secs_):
    print("[offcpu] luademo.lua offcpu: sleep_a (60ms) vs sleep_b (30ms)")
    s = of_proc(load(os.path.join(out, "offcpu.folded")), "lua-sleeper")
    rooted_check("lua-sleeper", s)
    total = sum(v for _, v in s)
    s, f = without_faults(s)
    print("        (lua-sleeper blocked in page faults, not checked: %s)" % secs(f))
    tail = ("l_sleep_ms", "do_nanosleep")
    a = lua_chain_check("sleep_a", s, "lua:sleep_a_inner", ["lua:sleeper_loop", "lua:sleep_a_outer", "lua:sleep_a_inner"], tail, unit="ns")
    b = lua_chain_check("sleep_b", s, "lua:sleep_b_inner", ["lua:sleeper_loop", "lua:sleep_b_outer", "lua:sleep_b_inner"], tail, unit="ns")
    ok, r = ratio_ok(a, b)
    check(ok, "sleep_a/sleep_b = %.2f (want about 2)" % r)
    frac = total / 1e9 / secs_
    check(0.85 <= frac <= 1.05, "lua-sleeper blocked %s in a %gs window (want 85%%-105%%)" % (secs(total), secs_))


def verify_wake(out, secs_):
    print("[wakeup] luademo.lua wake: lua-reader woken by lua-waker-a (60ms) and lua-waker-b (30ms) writing to its pipe")
    s = load(os.path.join(out, "wakeup.folded"))
    only_check("wakeup.folded", s, WAKE_PROCS)
    w = {}
    for k in "ab":
        waker = "lua-waker-" + k
        mine, p = without_preempt(woken(s, "lua-reader", waker))
        rooted_check("%s's stacks waking lua-reader" % waker, mine, FORKED, forked=True)
        w[k] = lua_chain_check("lua-reader <- %s" % waker, mine, "lua:waker_%s_notify" % k,
                               ["lua:waker_%s_loop" % k, "lua:waker_%s_notify" % k], ("l_write1", "*pipe_write"), unit="ns")
        total = sum(v for _, v in mine)
        check(total > 0 and w[k] == total, "%s: all %s of its wakeups of lua-reader come from waker_%s_notify" % (waker, secs(total), k))
    ok, r = ratio_ok(w["a"], w["b"])
    check(ok, "waker_a/waker_b = %.2f (want about 2)" % r)

    print("[offwake] luademo.lua wake: reader_a_wait must pair only with waker_a_notify, reader_b_wait with waker_b_notify")
    all_ = load(os.path.join(out, "offwake.folded"))
    only_check("offwake.folded", all_, WAKE_PROCS)
    s, p = without_preempt(of_proc(all_, "lua-reader"), lambda fr: split(fr)[0])
    print("        (lua-reader preempted, not checked: %s)" % secs(p))
    s, f = without_faults(s, lambda fr: split(fr)[0])
    print("        (lua-reader blocked in page faults, not checked: %s)" % secs(f))
    rooted_check("lua-reader blocked side", [(split(fr)[0], v) for fr, v in s], FORKED, forked=True)
    pair = {}
    for k, other in (("a", "b"), ("b", "a")):
        mine = [(fr, v) for fr, v in s if "lua:reader_%s_wait" % k in names(split(fr)[0])]
        t = sum(v for _, v in mine)
        g = sum(v for fr, v in mine if "lua:waker_%s_notify" % k in names(split(fr)[1]))
        crossed = sum(v for fr, v in mine if "lua:waker_%s_notify" % other in names(split(fr)[1]))
        pair[k] = g
        check(t > 0 and g == t, "reader_%s_wait: %s/%s paired with waker_%s_notify" % (k, secs(g), secs(t), k))
        check(crossed == 0, "reader_%s_wait -- waker_%s_notify (crossed): %s (want 0)" % (k, other, secs(crossed)))
        lua_chain_check("reader_%s_wait blocked side" % k, [(split(fr)[0], v) for fr, v in mine], "lua:reader_%s_wait" % k,
                        ["lua:reader_loop", "lua:reader_%s_wait" % k], ("l_read1", "*pipe_read"), unit="ns")
    ok, r = ratio_ok(pair["a"], pair["b"])
    check(ok, "reader_a_wait/reader_b_wait = %.2f (want about 2)" % r)


def verify_lock(out, secs_):
    print("[wakeup] luademo.lua lock: lua-waiter woken by flock(LOCK_UN) in holder_unlock_a (60ms hold) / holder_unlock_b (30ms)")
    all_ = load(os.path.join(out, "lock-wakeup.folded"))
    only_check("lock-wakeup.folded", all_, LOCK_PROCS)
    s, p = without_preempt(woken(all_, "lua-waiter", "lua-holder"))
    rooted_check("lua-holder's stacks waking lua-waiter", s, FORKED_LOCK, forked=True)
    u = {}
    for k in "ab":
        u[k] = lua_chain_check("lua-waiter <- lua-holder via hold_%s" % k, s, "lua:holder_unlock_%s" % k,
                               ["lua:holder_loop", "lua:hold_%s" % k, "lua:holder_unlock_%s" % k], ("l_unlock", "__locks_wake_up_blocks"), unit="ns")
    total = sum(v for _, v in s)
    check(total > 0 and u["a"] + u["b"] == total, "all %s of the holder's wakeups of the waiter come from holder_unlock_a/b" % secs(total))
    ok, r = ratio_ok(u["a"], u["b"])
    check(ok, "holder_unlock_a/holder_unlock_b = %.2f (want about 2)" % r)

    print("[offwake] luademo.lua lock: waiter blocked in flock(LOCK_EX) -- holder in flock(LOCK_UN)")
    all_ = load(os.path.join(out, "lock-offwake.folded"))
    only_check("lock-offwake.folded", all_, LOCK_PROCS)
    s, p = without_preempt(of_proc(all_, "lua-waiter"), lambda fr: split(fr)[0])
    print("        (lua-waiter preempted, not checked: %s)" % secs(p))
    s, f = without_faults(s, lambda fr: split(fr)[0])
    print("        (lua-waiter blocked in page faults, not checked: %s)" % secs(f))
    blocked = [(split(fr)[0], v) for fr, v in s]
    rooted_check("lua-waiter blocked side", blocked, FORKED_LOCK, forked=True)
    lua_chain_check("lua-waiter blocked side", blocked, "lua:waiter_lock",
                    ["lua:waiter_loop", "lua:waiter_lock"], ("l_lock", "locks_lock_inode_wait"), unit="ns")
    u = {k: sum(v for fr, v in s if "lua:holder_unlock_" + k in names(split(fr)[1])) for k in "ab"}
    ok, r = ratio_ok(u["a"], u["b"])
    check(ok, "paired with holder_unlock_a/holder_unlock_b = %.2f (want about 2)" % r)
    check((u["a"] + u["b"]) / 1e9 >= 0.8 * secs_, "waiter -- holder pairs: %s (want >= %.2fs)" % (secs(u["a"] + u["b"]), 0.8 * secs_))


def verify_pagefault(out, secs_):
    print("[pagefault --fault minor] luademo.lua pagefault: minor_a (2N pages) vs minor_b (N pages)")
    all_ = load(os.path.join(out, "pagefault.folded"))
    s = of_proc(all_, "lua-toucher")
    rooted_check("lua-toucher", s)
    a = lua_chain_check("minor_a", s, "lua:minor_a_touch", ["lua:toucher_loop", "lua:minor_a_outer", "lua:minor_a_touch", "lua:touch"], ("l_touch",))
    b = lua_chain_check("minor_b", s, "lua:minor_b_touch", ["lua:toucher_loop", "lua:minor_b_outer", "lua:minor_b_touch", "lua:touch"], ("l_touch",))
    total = sum(v for _, v in all_)
    check(total > 0 and (a + b) / total >= 0.9, "the touch paths hold %.1f%% of %d faults (want >= 90%%)" % (100 * (a + b) / max(total, 1), total))
    ok, r = ratio_ok(a, b, 1.9, 2.1)
    check(ok, "minor_a/minor_b = %.2f (want 2)" % r)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "out"
    secs_ = float(sys.argv[2]) if len(sys.argv) > 2 else 5
    for f in (verify_oncpu, verify_offcpu, verify_wake, verify_lock, verify_pagefault):
        try:
            f(out, secs_)
        except (OSError, IndexError, ValueError) as e:
            check(False, "%s: %r" % (f.__name__, e))
    print("\n%s: %d failure(s)" % ("ALL PASSED" if failures == 0 else "FAILED", failures))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
