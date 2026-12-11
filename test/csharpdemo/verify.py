#!/usr/bin/env python3
"""Checks the folded files recorded by run.sh: each demo's C# call chains are whole (from the
thread's start through the runtime's thread entry down to the demo methods), named from the perf
map, and the values come out in the expected 2:1 ratios.

.NET names in the perf map look like "uint64 [csharpdemo] CsDemo.Program::PathALeaf()[QuickJitted]";
they are compared as Class.Method (Program.PathALeaf). A method shows up under every tier the runtime
compiled it at (QuickJitted, OptimizedTier1, OSR ...), which splits a chain into several stacks of the
same names. Only the demo's own methods are checked as chains: they are NoInlining, but the JIT may
inline framework methods into them (Monitor.Exit into HolderUnlockA, say). The runtime's native code
(libcoreclr.so) has no symbols on Ubuntu without dotnet-runtime-dbg-8.0 and shows as [libcoreclr.so].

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
    """One frame of a folded stack: the name without suffixes, and what kind of frame it is."""

    def __init__(self, raw):
        self.waker = raw.endswith("_[w]")
        if self.waker:
            raw = raw[: -len("_[w]")]
        self.kernel = raw.endswith("_[k]")
        self.jit = raw.endswith("_[j]")
        if self.kernel or self.jit:
            raw = raw[:-4]
        m = re.search(r"([\w.+`<>]+)::([\w.`<>]+)\(", raw)
        self.name = "%s.%s" % (m.group(1).split(".")[-1], m.group(2)) if m else raw


def load(path):
    samples = []
    with open(path) as f:
        for line in f:
            stack, _, value = line.rstrip("\n").rpartition(" ")
            samples.append(([Frame(r) for r in stack.split(";")], int(value)))
    return samples


def names(frames):
    return [f.name for f in frames]


def has_chain(frames, chain):
    ns = names(frames)
    return any(ns[i : i + len(chain)] == chain for i in range(len(ns) - len(chain) + 1))


def split(frames):
    """Splits an off-wake stack into the blocked side and the waker side (in recorded order)."""
    i = next((i for i, f in enumerate(frames) if f.name == "--"), len(frames))
    return frames[:i], frames[i + 1 :]


def of_thread(samples, thread):
    """Samples of one demo thread (dotnet;<thread>;...), process and thread frames cut off."""
    return [(fr[2:], v) for fr, v in samples if len(fr) > 2 and fr[1].name == thread]


def woken(samples, blocked, waker):
    """Wakeup samples of thread blocked woken by thread waker (dotnet;<blocked>;dotnet;<waker>;...)."""
    return [(fr[4:], v) for fr, v in samples if len(fr) > 4 and fr[1].name == blocked and fr[3].name == waker]


# The kernel frames through which a thread switched out by an interrupt while running (preempted,
# not blocked) enters the scheduler (arm64, and x86_64), and the kernel's own preemption points
# (preempt_schedule*, e.g. in a might_resched inside a syscall).
PREEMPT = {"do_notify_resume", "exit_to_user_mode_loop", "irqentry_exit", "irqentry_exit_to_user_mode",
           "preempt_schedule_common", "preempt_schedule"}


def without_preempt(samples, part=lambda fr: fr):
    """Drops stacks of a thread switched out while running; returns the rest and the weight dropped."""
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


P = "Program."


def chain_check(label, samples, leaf, chain, native_tail=(), unit=""):
    """All samples containing leaf have the chain, then native_tail in order (not necessarily adjacent)."""
    total = good = 0
    bad = None
    for fr, v in samples:
        ns = names(fr)
        if leaf not in ns:
            continue
        total += v
        pos, tail_ok = ns.index(leaf), True
        for t in native_tail:
            if t not in ns[pos:]:
                tail_ok = False
                break
            pos = ns.index(t, pos)
        if has_chain(fr, chain) and tail_ok:
            good += v
        elif bad is None:
            bad = ";".join(ns)[-300:]
    shown = "%s/%s" % (secs(good), secs(total)) if unit == "ns" else "%d/%d" % (good, total)
    check(total > 0 and good == total, "%s: %s have the chain %s%s%s" % (
        label, shown, " -> ".join(chain), "".join(" ... " + t for t in native_tail),
        "" if bad is None else " (first bad: ...%s)" % bad))
    return good


ROOTS = {"thread_start", "clone3", "__clone3", "clone", "__clone"}


def rooted_check(label, samples):
    """Every stack in demo code starts at the thread's entry and goes through the runtime's managed
    thread entry (Thread.StartCallback): the walk got through the runtime's native frames."""
    demo = [(fr, v) for fr, v in samples if any(f.name.startswith(P) for f in fr)]
    total = sum(v for _, v in demo)
    good = sum(v for fr, v in demo if fr and (fr[0].name in ROOTS or fr[0].name.startswith("[libc")) and "Thread.StartCallback" in names(fr))
    check(total > 0 and good == total, "%s: every stack in demo code starts at the thread entry and Thread.StartCallback (%d%%)" % (label, 100 * good // max(total, 1)))


def jit_check(label, samples, method):
    """The demo frames are JIT frames named from the perf map."""
    t = sum(v for fr, v in samples if method in names(fr))
    j = sum(v for fr, v in samples if any(f.name == method and f.jit for f in fr))
    check(t > 0 and j == t, "%s: %s is a JIT frame named from the perf map in all %d" % (label, method, t))


def verify_oncpu(out, secs_):
    print("[oncpu] csharpdemo oncpu: PathA (2 units) vs PathB (1 unit)")
    s = of_thread(load(os.path.join(out, "oncpu.folded")), "cs-worker")
    rooted_check("cs-worker", s)
    jit_check("cs-worker", s, P + "Spin")
    a = chain_check("PathA", s, P + "PathALeaf", [P + "WorkerLoop", P + "PathAOuter", P + "PathAMiddle", P + "PathALeaf", P + "Spin"])
    b = chain_check("PathB", s, P + "PathBLeaf", [P + "WorkerLoop", P + "PathBOuter", P + "PathBMiddle", P + "PathBLeaf", P + "Spin"])
    ok, r = ratio_ok(a, b)
    check(ok, "PathA/PathB = %.2f (want about 2)" % r)


def verify_offcpu(out, secs_):
    print("[offcpu] csharpdemo offcpu: SleepA (60ms) vs SleepB (30ms)")
    s, p = without_preempt(of_thread(load(os.path.join(out, "offcpu.folded")), "cs-sleeper"))
    print("        (cs-sleeper preempted, not checked: %s)" % secs(p))
    rooted_check("cs-sleeper", s)
    total = sum(v for _, v in s)
    s, f = without_faults(s)
    print("        (cs-sleeper blocked in page faults, not checked: %s)" % secs(f))
    tail = ("Thread.Sleep", "schedule")
    a = chain_check("SleepA", s, P + "SleepAInner", [P + "SleeperLoop", P + "SleepAOuter", P + "SleepAInner"], tail, unit="ns")
    b = chain_check("SleepB", s, P + "SleepBInner", [P + "SleeperLoop", P + "SleepBOuter", P + "SleepBInner"], tail, unit="ns")
    ok, r = ratio_ok(a, b)
    check(ok, "SleepA/SleepB = %.2f (want about 2)" % r)
    frac = total / 1e9 / secs_
    check(0.85 <= frac <= 1.05, "cs-sleeper blocked %s in a %gs window (want 85%%-105%%)" % (secs(total), secs_))


def verify_wake(out, secs_):
    print("[wakeup] csharpdemo wake: cs-reader woken by cs-waker-a (60ms) and cs-waker-b (30ms) setting an AutoResetEvent")
    s = load(os.path.join(out, "wakeup.folded"))
    w = {}
    for k in "AB":
        waker = "cs-waker-" + k.lower()
        mine = woken(s, "cs-reader", waker)
        rooted_check("%s's stacks waking cs-reader" % waker, mine)
        w[k] = chain_check("cs-reader <- %s" % waker, mine, P + "Waker%sNotify" % k,
                           [P + "Waker%sLoop" % k, P + "Waker%sNotify" % k, "EventWaitHandle.Set"], ("futex_wake",), unit="ns")
        total = sum(v for _, v in mine)
        check(total > 0 and w[k] == total, "%s: all %s of its wakeups of cs-reader come from Waker%sNotify" % (waker, secs(total), k))
    ok, r = ratio_ok(w["A"], w["B"])
    check(ok, "WakerA/WakerB = %.2f (want about 2)" % r)

    print("[offwake] csharpdemo wake: ReaderAWait must pair only with WakerANotify, ReaderBWait with WakerBNotify")
    s, p = without_preempt(of_thread(load(os.path.join(out, "offwake.folded")), "cs-reader"), lambda fr: split(fr)[0])
    print("        (cs-reader preempted, not checked: %s)" % secs(p))
    s, f = without_faults(s, lambda fr: split(fr)[0])
    print("        (cs-reader blocked in page faults, not checked: %s)" % secs(f))
    rooted_check("cs-reader blocked side", [(split(fr)[0], v) for fr, v in s])
    pair = {}
    for k, other in (("A", "B"), ("B", "A")):
        mine = [(fr, v) for fr, v in s if P + "Reader%sWait" % k in names(split(fr)[0])]
        t = sum(v for _, v in mine)
        g = sum(v for fr, v in mine if P + "Waker%sNotify" % k in names(split(fr)[1]))
        crossed = sum(v for fr, v in mine if P + "Waker%sNotify" % other in names(split(fr)[1]))
        pair[k] = g
        check(t > 0 and g == t, "Reader%sWait: %s/%s paired with Waker%sNotify" % (k, secs(g), secs(t), k))
        check(crossed == 0, "Reader%sWait -- Waker%sNotify (crossed): %s (want 0)" % (k, other, secs(crossed)))
        chain_check("Reader%sWait blocked side" % k, [(split(fr)[0], v) for fr, v in mine], P + "Reader%sWait" % k,
                    [P + "ReaderLoop", P + "Reader%sWait" % k], ("futex_wait",), unit="ns")
    ok, r = ratio_ok(pair["A"], pair["B"])
    check(ok, "ReaderAWait/ReaderBWait = %.2f (want about 2)" % r)


def verify_lock(out, secs_):
    print("[wakeup] csharpdemo lock: cs-waiter woken by Monitor.Exit in HolderUnlockA (60ms hold) / HolderUnlockB (30ms)")
    s = woken(load(os.path.join(out, "lock-wakeup.folded")), "cs-waiter", "cs-holder")
    rooted_check("cs-holder's stacks waking cs-waiter", s)
    u = {}
    for k in "AB":
        u[k] = chain_check("cs-waiter <- cs-holder via Hold%s" % k, s, P + "HolderUnlock%s" % k,
                           [P + "HolderLoop", P + "Hold%s" % k, P + "HolderUnlock%s" % k], ("futex_wake",), unit="ns")
    total = sum(v for _, v in s)
    # Monitor wakes a waiter on Exit; now and then the runtime signals the lock's event elsewhere in
    # the holder (microseconds in total), so 99% rather than all
    check(total > 0 and (u["A"] + u["B"]) / total >= 0.99, "%s of the holder's %s of wakeups of the waiter come from HolderUnlockA/B (want >= 99%%)" % (secs(u["A"] + u["B"]), secs(total)))
    ok, r = ratio_ok(u["A"], u["B"])
    check(ok, "HolderUnlockA/HolderUnlockB = %.2f (want about 2)" % r)

    print("[offwake] csharpdemo lock: waiter blocked in Monitor.Enter -- holder in Monitor.Exit")
    s, p = without_preempt(of_thread(load(os.path.join(out, "lock-offwake.folded")), "cs-waiter"), lambda fr: split(fr)[0])
    print("        (cs-waiter preempted, not checked: %s)" % secs(p))
    s, f = without_faults(s, lambda fr: split(fr)[0])
    print("        (cs-waiter blocked in page faults, not checked: %s)" % secs(f))
    blocked = [(split(fr)[0], v) for fr, v in s]
    rooted_check("cs-waiter blocked side", blocked)
    chain_check("cs-waiter blocked side", blocked, P + "WaiterLock", [P + "WaiterLoop", P + "WaiterLock"], ("futex_wait",), unit="ns")
    u = {k: sum(v for fr, v in s if P + "HolderUnlock" + k in names(split(fr)[1])) for k in "AB"}
    ok, r = ratio_ok(u["A"], u["B"])
    check(ok, "paired with HolderUnlockA/HolderUnlockB = %.2f (want about 2)" % r)
    check((u["A"] + u["B"]) / 1e9 >= 0.8 * secs_, "waiter -- holder pairs: %s (want >= %.2fs)" % (secs(u["A"] + u["B"]), 0.8 * secs_))


def verify_pagefault(out, secs_):
    print("[pagefault --fault minor] csharpdemo pagefault: MinorA (2N pages) vs MinorB (N pages)")
    all_ = load(os.path.join(out, "pagefault.folded"))
    s = of_thread(all_, "cs-toucher")
    rooted_check("cs-toucher", s)
    jit_check("cs-toucher", s, P + "Touch")
    a = chain_check("MinorA", s, P + "MinorATouch", [P + "ToucherLoop", P + "MinorAOuter", P + "MinorATouch", P + "Touch"])
    b = chain_check("MinorB", s, P + "MinorBTouch", [P + "ToucherLoop", P + "MinorBOuter", P + "MinorBTouch", P + "Touch"])
    total = sum(v for _, v in all_)
    check(total > 0 and (a + b) / total >= 0.9, "the touch paths hold %.1f%% of %d faults (want >= 90%%)" % (100 * (a + b) / max(total, 1), total))
    ok, r = ratio_ok(a, b, 1.9, 2.1)
    check(ok, "MinorA/MinorB = %.2f (want 2)" % r)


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
