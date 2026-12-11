#!/usr/bin/env python3
"""Checks the folded files recorded by run.sh: each Python demo's call chains are whole (from the
thread's start down to the system call), in order, named from the -X perf map, and the values come
out in the expected 2:1 ratios.

Python frames come from the perf map as py::<qualified name>:<file>; they are compared as py:<name>.
GIL handoffs (a thread waiting in take_gil, or waking the next holder of the GIL) show up next to the
demos' own waits and wakeups in the wakeup and off-wake graphs; they are reported, not checked.
Besides the Python frames, only kernel frames are checked by name: a stock interpreter (Ubuntu's
python3.12) has no names for its internal C functions without debug symbols.

Usage: verify.py <folded dir> [seconds per recording]
"""
import os
import re
import sys

failures = 0
# glibc's thread entry: thread_start on arm64, clone3 on x86_64. A libc without local symbols (Ubuntu
# 24.04's on x86_64) leaves it unnamed, [libc.so.6]; the Python chain above it still proves the walk.
ROOTS = {"thread_start", "clone3", "__clone3", "clone", "__clone"}


def is_root(f):
    return f.name in ROOTS or f.name.startswith("[libc")


def check(ok, msg):
    global failures
    print("  %s  %s" % ("PASS" if ok else "FAIL", msg))
    if not ok:
        failures += 1


class Frame:
    """One frame of a folded stack: the name without suffixes, and what kind of frame it is."""

    def __init__(self, raw):
        self.waker = raw.endswith("_[w]")
        if self.waker:
            raw = raw[: -len("_[w]")]
        self.kernel = raw.endswith("_[k]")
        self.jit = raw.endswith("_[j]")
        if self.kernel or self.jit:
            raw = raw[:-4]
        m = re.match(r"^py::([^:]+):", raw)
        self.name = "py:" + m.group(1) if m else raw


def load(path):
    samples = []
    with open(path) as f:
        for line in f:
            stack, _, value = line.rstrip("\n").rpartition(" ")
            samples.append(([Frame(r) for r in stack.split(";")], int(value)))
    return samples


def py(frames):
    """Only the Python frames (the interpreter's C frames between them vary with how each call is made)."""
    return [f for f in frames if f.name.startswith("py:")]


def names(frames):
    return [f.name for f in frames]


def has_chain(frames, chain):
    """chain appears in frames as consecutive frames."""
    ns = names(frames)
    return any(ns[i : i + len(chain)] == chain for i in range(len(ns) - len(chain) + 1))


def split(frames):
    """Splits an off-wake stack into the blocked side and the waker side (in recorded order)."""
    i = next((i for i, f in enumerate(frames) if f.name == "--"), len(frames))
    return frames[:i], frames[i + 1 :]


def of_thread(samples, thread):
    """Samples of one named demo thread (<process>;<thread>;...), process and thread frames cut off."""
    return [(fr[2:], v) for fr, v in samples if len(fr) > 2 and fr[1].name == thread]


def woken(samples, blocked, waker):
    """Wakeup samples of thread blocked woken by thread waker (<proc>;<blocked>;<proc>;<waker>;...): the waker's stack."""
    return [(fr[4:], v) for fr, v in samples if len(fr) > 4 and fr[1].name == blocked and fr[3].name == waker]


GIL = {"take_gil", "drop_gil", "_PyThreadState_Detach", "_PyThreadState_Attach", "PyEval_SaveThread", "PyEval_RestoreThread"}


def gil(frames):
    """The stack is a GIL handoff: a thread waiting for the GIL (take_gil), or waking the next one.
    Every thread switches the GIL around blocking calls, so these appear next to the demo's own
    waits and wakeups; they are counted separately. (take_gil and drop_gil are internal and unnamed
    in a stripped interpreter; PyEval_SaveThread / PyEval_RestoreThread, which call them, are
    exported.)"""
    return any(f.name in GIL for f in frames)


# The kernel frames through which a thread switched out by an interrupt while running (preempted,
# not blocked) enters the scheduler (arm64, and x86_64), and the kernel's own preemption points
# (preempt_schedule*, e.g. in a might_resched inside a syscall).
PREEMPT = {"do_notify_resume", "exit_to_user_mode_loop", "irqentry_exit", "irqentry_exit_to_user_mode",
           "preempt_schedule_common", "preempt_schedule"}


def preempted(frames):
    """The thread was switched out by an interrupt while running (involuntarily), not blocked."""
    return any(f.name in PREEMPT for f in frames)


def without_gil(samples, part=lambda fr: fr):
    """Drops GIL handoffs and preemptions; returns the rest and the weight dropped."""
    kept = [(fr, v) for fr, v in samples if not gil(part(fr)) and not preempted(part(fr))]
    return kept, sum(v for _, v in samples) - sum(v for _, v in kept)


def ratio_ok(a, b, lo=1.6, hi=2.5):
    r = a / b if b else float("inf")
    return lo <= r <= hi, r


def secs(v):
    return "%.3fs" % (v / 1e9)


def py_chain_check(label, samples, leaf, chain, native_tail=(), unit=""):
    """All samples whose Python frames contain leaf have the Python chain, and then the native frames
    native_tail (in order, not necessarily adjacent: the interpreter's frames sit between)."""
    total = good = 0
    bad = None
    for fr, v in samples:
        p = py(fr)
        if leaf not in names(p):
            continue
        total += v
        ns = names(fr)
        tail_ok = True
        pos = ns.index(leaf)
        for t in native_tail:
            if t not in ns[pos:]:
                tail_ok = False
                break
            pos = ns.index(t, pos)
        if has_chain(p, chain) and tail_ok:
            good += v
        elif bad is None:
            bad = ";".join(ns)[-300:]
    shown = "%s/%s" % (secs(good), secs(total)) if unit == "ns" else "%d/%d" % (good, total)
    check(total > 0 and good == total, "%s: %s have the chain %s%s%s" % (
        label, shown, " -> ".join(chain), "".join(" ... " + t for t in native_tail),
        "" if bad is None else " (first bad: ...%s)" % bad))
    return good


def rooted_check(label, samples):
    """Every stack in demo code starts at the thread's entry and goes through the interpreter's
    thread bootstrap: the walk got through every interpreter frame."""
    demo = [(fr, v) for fr, v in samples if any(f.name.startswith("py:") and not f.name.startswith("py:Thread.") for f in fr)]
    total = sum(v for _, v in demo)
    good = sum(v for fr, v in demo if fr and is_root(fr[0]) and "py:Thread._bootstrap" in names(fr))
    check(total > 0 and good == total, "%s: every stack in demo code starts at the thread entry and Thread._bootstrap (%d%%)" % (label, 100 * good // max(total, 1)))


def verify_oncpu(out, secs_):
    print("[oncpu] pydemo.py oncpu: pathA (2 units) vs pathB (1 unit)")
    s = of_thread(load(os.path.join(out, "oncpu.folded")), "py-worker")
    rooted_check("py-worker", s)
    a = py_chain_check("path_a", s, "py:path_a_leaf", ["py:worker_loop", "py:path_a_outer", "py:path_a_middle", "py:path_a_leaf", "py:spin"])
    b = py_chain_check("path_b", s, "py:path_b_leaf", ["py:worker_loop", "py:path_b_outer", "py:path_b_middle", "py:path_b_leaf", "py:spin"])
    ok, r = ratio_ok(a, b)
    check(ok, "path_a/path_b = %.2f (want about 2)" % r)


def verify_offcpu(out, secs_):
    print("[offcpu] pydemo.py offcpu: sleep_a (60ms) vs sleep_b (30ms)")
    s = of_thread(load(os.path.join(out, "offcpu.folded")), "py-sleeper")
    rooted_check("py-sleeper", s)
    tail = ("do_nanosleep",)
    a = py_chain_check("sleep_a", s, "py:sleep_a_inner", ["py:sleeper_loop", "py:sleep_a_outer", "py:sleep_a_inner"], tail, unit="ns")
    b = py_chain_check("sleep_b", s, "py:sleep_b_inner", ["py:sleeper_loop", "py:sleep_b_outer", "py:sleep_b_inner"], tail, unit="ns")
    ok, r = ratio_ok(a, b)
    check(ok, "sleep_a/sleep_b = %.2f (want about 2)" % r)
    total = sum(v for _, v in s)
    frac = total / 1e9 / secs_
    check(0.85 <= frac <= 1.05, "py-sleeper blocked %s in a %gs window (want 85%%-105%%)" % (secs(total), secs_))


def verify_wake(out, secs_):
    print("[wakeup] pydemo.py wake: py-reader woken by py-waker-a (60ms) and py-waker-b (30ms) releasing a lock")
    s = load(os.path.join(out, "wakeup.folded"))
    w = {}
    for k in "ab":
        waker = "py-waker-" + k
        mine, g = without_gil(woken(s, "py-reader", waker))
        print("        (GIL handoffs from %s to py-reader, not checked: %s)" % (waker, secs(g)))
        rooted_check("%s's stacks waking py-reader" % waker, mine)
        w[k] = py_chain_check("py-reader <- %s" % waker, mine, "py:waker_%s_notify" % k,
                              ["py:waker_%s_loop" % k, "py:waker_%s_notify" % k], ("futex_wake",), unit="ns")
        total = sum(v for _, v in mine)
        check(total > 0 and w[k] == total, "%s: all %s of its wakeups of py-reader come from waker_%s_notify" % (waker, secs(total), k))
    ok, r = ratio_ok(w["a"], w["b"])
    check(ok, "waker_a/waker_b = %.2f (want about 2)" % r)

    print("[offwake] pydemo.py wake: reader_a_wait must pair only with waker_a_notify, reader_b_wait with waker_b_notify")
    s, g = without_gil(of_thread(load(os.path.join(out, "offwake.folded")), "py-reader"), lambda fr: split(fr)[0])
    print("        (py-reader waiting for the GIL or preempted, not checked: %s)" % secs(g))
    rooted_check("py-reader blocked side", [(split(fr)[0], v) for fr, v in s])
    pair = {}
    for k, other in (("a", "b"), ("b", "a")):
        mine = [(fr, v) for fr, v in s if "py:reader_%s_wait" % k in names(split(fr)[0])]
        t = sum(v for _, v in mine)
        g = sum(v for fr, v in mine if "py:waker_%s_notify" % k in names(split(fr)[1]))
        crossed = sum(v for fr, v in mine if "py:waker_%s_notify" % other in names(split(fr)[1]))
        pair[k] = g
        check(t > 0 and g == t, "reader_%s_wait: %s/%s paired with waker_%s_notify" % (k, secs(g), secs(t), k))
        check(crossed == 0, "reader_%s_wait -- waker_%s_notify (crossed): %s (want 0)" % (k, other, secs(crossed)))
        py_chain_check("reader_%s_wait blocked side" % k, [(split(fr)[0], v) for fr, v in mine], "py:reader_%s_wait" % k,
                       ["py:reader_loop", "py:reader_%s_wait" % k], ("futex_wait",), unit="ns")
    ok, r = ratio_ok(pair["a"], pair["b"])
    check(ok, "reader_a_wait/reader_b_wait = %.2f (want about 2)" % r)


def verify_lock(out, secs_):
    print("[wakeup] pydemo.py lock: py-waiter woken by Lock.release in holder_unlock_a (60ms hold) / holder_unlock_b (30ms)")
    s, g = without_gil(woken(load(os.path.join(out, "lock-wakeup.folded")), "py-waiter", "py-holder"))
    print("        (GIL handoffs from py-holder to py-waiter, not checked: %s)" % secs(g))
    rooted_check("py-holder's stacks waking py-waiter", s)
    u = {}
    for k in "ab":
        u[k] = py_chain_check("py-waiter <- py-holder via hold_%s" % k, s, "py:holder_unlock_%s" % k,
                              ["py:holder_loop", "py:hold_%s" % k, "py:holder_unlock_%s" % k], ("futex_wake",), unit="ns")
    total = sum(v for _, v in s)
    check(total > 0 and u["a"] + u["b"] == total, "all %s of the holder's wakeups of the waiter come from holder_unlock_a/b" % secs(total))
    ok, r = ratio_ok(u["a"], u["b"])
    check(ok, "holder_unlock_a/holder_unlock_b = %.2f (want about 2)" % r)

    print("[offwake] pydemo.py lock: waiter blocked in Lock.acquire -- holder in Lock.release")
    s, g = without_gil(of_thread(load(os.path.join(out, "lock-offwake.folded")), "py-waiter"), lambda fr: split(fr)[0])
    print("        (py-waiter waiting for the GIL or preempted, not checked: %s)" % secs(g))
    blocked = [(split(fr)[0], v) for fr, v in s]
    rooted_check("py-waiter blocked side", blocked)
    py_chain_check("py-waiter blocked side", blocked, "py:waiter_lock",
                   ["py:waiter_loop", "py:waiter_lock"], ("futex_wait",), unit="ns")
    u = {k: sum(v for fr, v in s if "py:holder_unlock_" + k in names(split(fr)[1])) for k in "ab"}
    ok, r = ratio_ok(u["a"], u["b"])
    check(ok, "paired with holder_unlock_a/holder_unlock_b = %.2f (want about 2)" % r)
    # Lower than for C, Java or Go (80%): in the holder's 2ms gaps the waiter loops on the CPU holding
    # the GIL, and the holder, back from its sleep, waits for the GIL before taking the lock again.
    check((u["a"] + u["b"]) / 1e9 >= 0.7 * secs_, "waiter -- holder pairs: %s (want >= %.2fs)" % (secs(u["a"] + u["b"]), 0.7 * secs_))


def verify_pagefault(out, secs_):
    print("[pagefault --fault minor] pydemo.py pagefault: minor_a (2N pages) vs minor_b (N pages)")
    all_ = load(os.path.join(out, "pagefault.folded"))
    s = of_thread(all_, "py-toucher")
    rooted_check("py-toucher", s)
    a = py_chain_check("minor_a", s, "py:minor_a_touch", ["py:toucher_loop", "py:minor_a_outer", "py:minor_a_touch", "py:touch"])
    b = py_chain_check("minor_b", s, "py:minor_b_touch", ["py:toucher_loop", "py:minor_b_outer", "py:minor_b_touch", "py:touch"])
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
