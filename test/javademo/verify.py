#!/usr/bin/env python3
"""Checks the folded files recorded by run.sh: each demo's Java call chains are whole and in order,
named (JIT frames from the perf map), and the values come out in the expected 2:1 ratios.

Only the demo's own methods are checked as chains: run.sh keeps them from being inlined, but the JIT
may inline JDK methods into them (Semaphore.release, ReentrantLock.unlock, ...), so those frames come
and go.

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
        self.raw = raw
        self.waker = raw.endswith("_[w]")
        if self.waker:
            raw = raw[: -len("_[w]")]
        self.kernel = raw.endswith("_[k]")
        self.jit = raw.endswith("_[j]")
        if self.kernel or self.jit:
            raw = raw[:-4]
        # JIT names are "RETURN Class.method(PARAMS)"; keep Class.method
        m = re.match(r"^\S+ ([\w.$]+)\(.*\)$", raw)
        self.name = m.group(1) if m else raw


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
    """chain appears in frames as consecutive frames."""
    ns = names(frames)
    return any(ns[i : i + len(chain)] == chain for i in range(len(ns) - len(chain) + 1))


def split(frames):
    """Splits an off-wake stack into the blocked side and the waker side (in recorded order)."""
    i = next((i for i, f in enumerate(frames) if f.name == "--"), len(frames))
    return frames[:i], frames[i + 1 :]


def thread_of(frames):
    """The thread name: the second frame when it is not the start of the stack (process;thread;...)."""
    return frames[1].name if len(frames) > 1 and frames[1].name not in ("thread_start", "start_thread") else frames[0].name


def chains(samples, leaf, chain, where=lambda fr: fr):
    """For the samples whose frames contain leaf: (total, weight with the whole chain, first bad stack)."""
    total = good = 0
    bad = None
    for fr, v in samples:
        part = where(fr)
        if leaf not in names(part):
            continue
        total += v
        if has_chain(part, chain):
            good += v
        elif bad is None:
            bad = ";".join(names(part))[-300:]
    return total, good, bad


def ratio_ok(a, b, lo=1.6, hi=2.5):
    r = a / b if b else float("inf")
    return lo <= r <= hi, r


def chain_check(label, samples, leaf, chain, where=lambda fr: fr, unit=""):
    t, g, bad = chains(samples, leaf, chain, where)
    shown = ("%.3fs/%.3fs" % (g / 1e9, t / 1e9)) if unit == "ns" else ("%d/%d" % (g, t))
    check(t > 0 and g == t, "%s: %s have the chain %s%s" % (label, shown, " -> ".join(chain), "" if bad is None else " (first bad: …%s)" % bad))
    return g


def verify_oncpu(out, secs):
    print("[oncpu] OnCpuDemo: pathA (2 units) vs pathB (1 unit), JIT-compiled")
    s = load(os.path.join(out, "oncpu.folded"))
    a = chain_check("pathA", s, "OnCpuDemo.pathALeaf", ["OnCpuDemo.main", "OnCpuDemo.pathAOuter", "OnCpuDemo.pathAMiddle", "OnCpuDemo.pathALeaf", "OnCpuDemo.spin"])
    b = chain_check("pathB", s, "OnCpuDemo.pathBLeaf", ["OnCpuDemo.main", "OnCpuDemo.pathBOuter", "OnCpuDemo.pathBMiddle", "OnCpuDemo.pathBLeaf", "OnCpuDemo.spin"])
    jit = sum(v for fr, v in s if "OnCpuDemo.spin" in names(fr) and next(f for f in fr if f.name == "OnCpuDemo.spin").jit)
    total = sum(v for _, v in s)
    check(total > 0 and jit == a + b, "the demo frames are JIT frames named from the perf map (%d of %d samples)" % (jit, a + b))
    ok, r = ratio_ok(a, b)
    check(ok, "pathA/pathB = %.2f (want about 2)" % r)


def verify_offcpu(out, secs):
    print("[offcpu] OffCpuDemo: sleepA (60ms) vs sleepB (30ms)")
    s = [(fr, v) for fr, v in load(os.path.join(out, "offcpu.folded")) if "OffCpuDemo.main" in names(fr)]
    tail = ["java.lang.Thread.sleep", "java.lang.Thread.sleep0", "JVM_Sleep"]
    a = chain_check("sleepA", s, "OffCpuDemo.sleepAInner", ["OffCpuDemo.main", "OffCpuDemo.sleepAOuter", "OffCpuDemo.sleepAInner"] + tail, unit="ns")
    b = chain_check("sleepB", s, "OffCpuDemo.sleepBInner", ["OffCpuDemo.main", "OffCpuDemo.sleepBOuter", "OffCpuDemo.sleepBInner"] + tail, unit="ns")
    sched = sum(v for fr, v in s if fr[-1].kernel and "schedule" in fr[-1].name)
    check(sched == a + b and a + b > 0, "the blocked stacks end in the kernel's schedule (%.3fs of %.3fs)" % (sched / 1e9, (a + b) / 1e9))
    ok, r = ratio_ok(a, b)
    check(ok, "sleepA/sleepB = %.2f (want about 2)" % r)
    frac = (a + b) / 1e9 / secs
    check(0.85 <= frac <= 1.05, "the main thread blocked %.3fs in a %ds window (want 85%%-105%%)" % ((a + b) / 1e9, secs))


def verify_wake(out, secs):
    print("[wakeup] WakeDemo: jw-reader woken by jw-waker-a (60ms) and jw-waker-b (30ms)")
    s = [(fr, v) for fr, v in load(os.path.join(out, "wakeup.folded")) if fr[1].name == "jw-reader"]
    w = {}
    for k in "AB":
        waker = "jw-waker-" + k.lower()
        mine = [(fr, v) for fr, v in s if len(fr) > 3 and fr[3].name == waker]
        w[k] = chain_check("jw-reader <- %s" % waker, mine, "WakeDemo.waker%sNotify" % k,
                           ["WakeDemo.waker%sLoop" % k, "WakeDemo.waker%sNotify" % k], unit="ns")
        total = sum(v for _, v in mine)
        check(total > 0 and w[k] == total, "%s: all %.3fs of its wakeups come from waker%sNotify" % (waker, total / 1e9, k))
    ok, r = ratio_ok(w["A"], w["B"])
    check(ok, "wakerA/wakerB = %.2f (want about 2)" % r)

    print("[offwake] WakeDemo: readerAWait must pair only with wakerANotify, readerBWait with wakerBNotify")
    s = [(fr, v) for fr, v in load(os.path.join(out, "offwake.folded")) if thread_of(fr) == "jw-reader"]
    pair = {}
    for k, other in (("A", "B"), ("B", "A")):
        blocked = lambda fr: split(fr)[0]
        waker = lambda fr: split(fr)[1]
        t = sum(v for fr, v in s if "WakeDemo.reader%sWait" % k in names(blocked(fr)))
        g = sum(v for fr, v in s if "WakeDemo.reader%sWait" % k in names(blocked(fr)) and "WakeDemo.waker%sNotify" % k in names(waker(fr)))
        crossed = sum(v for fr, v in s if "WakeDemo.reader%sWait" % k in names(blocked(fr)) and "WakeDemo.waker%sNotify" % other in names(waker(fr)))
        pair[k] = g
        check(t > 0 and g == t, "reader%sWait: %.3fs/%.3fs paired with waker%sNotify" % (k, g / 1e9, t / 1e9, k))
        check(crossed == 0, "reader%sWait -- waker%sNotify (crossed): %.3fs (want 0)" % (k, other, crossed / 1e9))
        chain_check("reader%sWait blocked side" % k, s, "WakeDemo.reader%sWait" % k,
                    ["WakeDemo.readerLoop", "WakeDemo.reader%sWait" % k], where=lambda fr: split(fr)[0], unit="ns")
    ok, r = ratio_ok(pair["A"], pair["B"])
    check(ok, "readerAWait/readerBWait = %.2f (want about 2)" % r)


def verify_lock(out, secs):
    print("[wakeup] LockDemo: jl-waiter woken by ReentrantLock.unlock in holderUnlockA (60ms hold) / holderUnlockB (30ms)")
    s = [(fr, v) for fr, v in load(os.path.join(out, "lock-wakeup.folded")) if fr[1].name == "jl-waiter" and len(fr) > 3 and fr[3].name == "jl-holder"]
    u = {}
    for k in "AB":
        u[k] = chain_check("jl-waiter <- jl-holder via hold%s" % k, s, "LockDemo.holderUnlock%s" % k,
                           ["LockDemo.holderLoop", "LockDemo.hold%s" % k, "LockDemo.holderUnlock%s" % k], unit="ns")
    total = sum(v for _, v in s)
    check(total > 0 and u["A"] + u["B"] == total, "all %.3fs of the holder's wakeups of the waiter come from holderUnlockA/B" % (total / 1e9))
    ok, r = ratio_ok(u["A"], u["B"])
    check(ok, "holderUnlockA/holderUnlockB = %.2f (want about 2)" % r)

    print("[offwake] LockDemo: waiter blocked in ReentrantLock.lock -- holder in ReentrantLock.unlock")
    s = [(fr, v) for fr, v in load(os.path.join(out, "lock-offwake.folded")) if thread_of(fr) == "jl-waiter"]
    chain_check("jl-waiter blocked side", s, "LockDemo.waiterLock",
                ["LockDemo.waiterLoop", "LockDemo.waiterLock"], where=lambda fr: split(fr)[0], unit="ns")
    u = {k: sum(v for fr, v in s if "LockDemo.holderUnlock" + k in names(split(fr)[1])) for k in "AB"}
    ok, r = ratio_ok(u["A"], u["B"])
    check(ok, "paired with holderUnlockA/holderUnlockB = %.2f (want about 2)" % r)
    check((u["A"] + u["B"]) / 1e9 >= 0.8 * secs, "waiter -- holder pairs: %.3fs (want >= %.2fs)" % ((u["A"] + u["B"]) / 1e9, 0.8 * secs))


def verify_pagefault(out, secs):
    print("[pagefault --fault minor] PageFaultDemo: minorA (2N pages) vs minorB (N pages)")
    s = load(os.path.join(out, "pagefault.folded"))
    a = chain_check("minorA", s, "PageFaultDemo.minorATouch", ["PageFaultDemo.minorAOuter", "PageFaultDemo.minorATouch", "PageFaultDemo.touch"])
    b = chain_check("minorB", s, "PageFaultDemo.minorBTouch", ["PageFaultDemo.minorBOuter", "PageFaultDemo.minorBTouch", "PageFaultDemo.touch"])
    total = sum(v for _, v in s)
    check(total > 0 and (a + b) / total >= 0.9, "the touch paths hold %.1f%% of %d faults (want >= 90%%)" % (100 * (a + b) / max(total, 1), total))
    ok, r = ratio_ok(a, b, 1.9, 2.1)
    check(ok, "minorA/minorB = %.2f (want 2)" % r)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "out"
    secs = float(sys.argv[2]) if len(sys.argv) > 2 else 5
    for f in (verify_oncpu, verify_offcpu, verify_wake, verify_lock, verify_pagefault):
        try:
            f(out, secs)
        except (OSError, StopIteration, IndexError) as e:
            check(False, "%s: %r" % (f.__name__, e))
    print("\n%s: %d failure(s)" % ("ALL PASSED" if failures == 0 else "FAILED", failures))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
