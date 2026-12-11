#!/usr/bin/env python3
"""Checks the folded files recorded by run.sh: each Go demo's call chains are whole (from the
goroutine's root, runtime.goexit, down to the system call) and in order, and the values come out in
the expected 2:1 ratios. The chan demo is checked for what it is meant to show: goroutines that block
in the Go scheduler do not appear in an off-CPU graph.

Usage: verify.py <folded dir> [seconds per recording]
"""
import os
import sys

failures = 0
PROC = "godemo"
GOROOT = "runtime.goexit.abi0"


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
        self.name = raw[:-4] if self.kernel else raw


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


def of_thread(samples, thread):
    """Samples of one named demo thread (godemo;<thread>;...), with the process and thread frames cut off."""
    return [(fr[2:], v) for fr, v in samples if len(fr) > 2 and fr[0].name == PROC and fr[1].name == thread]


def woken(samples, blocked, waker):
    """Wakeup samples of thread blocked woken by thread waker (godemo;<blocked>;godemo;<waker>;...): the waker's stack."""
    return [(fr[4:], v) for fr, v in samples
            if len(fr) > 4 and [f.name for f in fr[:4]] == [PROC, blocked, PROC, waker]]


# The kernel frames through which a thread switched out by an interrupt while running (preempted,
# not blocked) enters the scheduler (arm64, and x86_64), and the kernel's own preemption points
# (preempt_schedule*, e.g. in a might_resched inside a syscall).
PREEMPT = {"do_notify_resume", "exit_to_user_mode_loop", "irqentry_exit", "irqentry_exit_to_user_mode",
           "preempt_schedule_common", "preempt_schedule"}


def preempted(frames):
    """The thread was switched out by an interrupt while running (involuntarily), not blocked."""
    return any(f.name in PREEMPT for f in frames)


def blocked_waits(samples):
    """Off-wake samples without preemptions (which have no waker); returns them and the weight dropped."""
    kept = [(fr, v) for fr, v in samples if not preempted(split(fr)[0])]
    return kept, sum(v for _, v in samples) - sum(v for _, v in kept)


def ratio_ok(a, b, lo=1.6, hi=2.5):
    r = a / b if b else float("inf")
    return lo <= r <= hi, r


def secs(v):
    return "%.3fs" % (v / 1e9)


def chain_check(label, samples, leaf, chain, unit=""):
    """All samples that contain leaf have the whole chain; returns their weight."""
    total = good = 0
    bad = None
    for fr, v in samples:
        if leaf not in names(fr):
            continue
        total += v
        if has_chain(fr, chain):
            good += v
        elif bad is None:
            bad = ";".join(names(fr))[-300:]
    shown = "%s/%s" % (secs(good), secs(total)) if unit == "ns" else "%d/%d" % (good, total)
    check(total > 0 and good == total, "%s: %s have the chain %s%s" % (
        label, shown, " -> ".join(chain), "" if bad is None else " (first bad: ...%s)" % bad))
    return good


def rooted_check(label, samples):
    """Every stack of a demo thread that is in demo code starts at runtime.goexit: the walk got through
    the whole goroutine stack. (A demo thread can also wait in the runtime on its own g0 stack, for
    example for a P after being preempted; those stacks start at runtime.morestack or runtime.mcall.)"""
    demo = [(fr, v) for fr, v in samples if any(f.name.startswith("main.") for f in fr)]
    total = sum(v for _, v in demo)
    good = sum(v for fr, v in demo if fr and fr[0].name == GOROOT)
    check(total > 0 and good == total, "%s: every stack in demo code starts at %s (%d%%)" % (label, GOROOT, 100 * good // max(total, 1)))


def verify_oncpu(out, secs_):
    print("[oncpu] godemo oncpu: pathA (2 units) vs pathB (1 unit)")
    s = of_thread(load(os.path.join(out, "oncpu.folded")), "g-worker")
    rooted_check("g-worker", s)
    a = chain_check("pathA", s, "main.pathALeaf", ["main.workerLoop", "main.pathAOuter", "main.pathAMiddle", "main.pathALeaf", "main.spin"])
    b = chain_check("pathB", s, "main.pathBLeaf", ["main.workerLoop", "main.pathBOuter", "main.pathBMiddle", "main.pathBLeaf", "main.spin"])
    ok, r = ratio_ok(a, b)
    check(ok, "pathA/pathB = %.2f (want about 2)" % r)


def verify_offcpu(out, secs_):
    print("[offcpu] godemo offcpu: sleepA (60ms) vs sleepB (30ms), in the nanosleep system call")
    s = of_thread(load(os.path.join(out, "offcpu.folded")), "g-sleeper")
    rooted_check("g-sleeper", s)
    tail = ["main.sleepMs", "syscall.Nanosleep"]
    a = chain_check("sleepA", s, "main.sleepAInner", ["main.sleeperLoop", "main.sleepAOuter", "main.sleepAInner"] + tail, unit="ns")
    b = chain_check("sleepB", s, "main.sleepBInner", ["main.sleeperLoop", "main.sleepBOuter", "main.sleepBInner"] + tail, unit="ns")
    sched = sum(v for fr, v in s if fr[-1].kernel and "schedule" in fr[-1].name)
    check(sched == a + b and a + b > 0, "the blocked stacks end in the kernel's schedule (%s of %s)" % (secs(sched), secs(a + b)))
    ok, r = ratio_ok(a, b)
    check(ok, "sleepA/sleepB = %.2f (want about 2)" % r)
    frac = (a + b) / 1e9 / secs_
    check(0.85 <= frac <= 1.05, "g-sleeper blocked %s in a %gs window (want 85%%-105%%)" % (secs(a + b), secs_))


def verify_wake(out, secs_):
    print("[wakeup] godemo wake: gw-reader woken through pipes by gw-waker-a (60ms) and gw-waker-b (30ms)")
    s = load(os.path.join(out, "wakeup.folded"))
    w = {}
    for k in "AB":
        waker = "gw-waker-" + k.lower()
        mine = woken(s, "gw-reader", waker)
        rooted_check("%s's stacks waking gw-reader" % waker, mine)
        w[k] = chain_check("gw-reader <- %s" % waker, mine, "main.waker%sNotify" % k,
                           ["main.waker%sLoop" % k, "main.waker%sNotify" % k, "main.pipe.send", "syscall.write"], unit="ns")
        total = sum(v for _, v in mine)
        check(total > 0 and w[k] == total, "%s: all %s of its wakeups of gw-reader come from waker%sNotify" % (waker, secs(total), k))
    ok, r = ratio_ok(w["A"], w["B"])
    check(ok, "wakerA/wakerB = %.2f (want about 2)" % r)

    print("[offwake] godemo wake: readerAWait must pair only with wakerANotify, readerBWait with wakerBNotify")
    s, dropped = blocked_waits(of_thread(load(os.path.join(out, "offwake.folded")), "gw-reader"))
    print("        (gw-reader preempted, not checked: %s)" % secs(dropped))
    rooted_check("gw-reader blocked side", [(split(fr)[0], v) for fr, v in s])
    pair = {}
    for k, other in (("A", "B"), ("B", "A")):
        mine = [(fr, v) for fr, v in s if "main.reader%sWait" % k in names(split(fr)[0])]
        t = sum(v for _, v in mine)
        g = sum(v for fr, v in mine if "main.waker%sNotify" % k in names(split(fr)[1]))
        crossed = sum(v for fr, v in mine if "main.waker%sNotify" % other in names(split(fr)[1]))
        pair[k] = g
        check(t > 0 and g == t, "reader%sWait: %s/%s paired with waker%sNotify" % (k, secs(g), secs(t), k))
        check(crossed == 0, "reader%sWait -- waker%sNotify (crossed): %s (want 0)" % (k, other, secs(crossed)))
        chain_check("reader%sWait blocked side" % k, [(split(fr)[0], v) for fr, v in mine], "main.reader%sWait" % k,
                    ["main.readerLoop", "main.reader%sWait" % k, "main.pipe.recv", "syscall.read"], unit="ns")
    ok, r = ratio_ok(pair["A"], pair["B"])
    check(ok, "readerAWait/readerBWait = %.2f (want about 2)" % r)


def verify_lock(out, secs_):
    print("[wakeup] godemo lock: gl-waiter woken by flock(LOCK_UN) in holderUnlockA (60ms hold) / holderUnlockB (30ms)")
    s = woken(load(os.path.join(out, "lock-wakeup.folded")), "gl-waiter", "gl-holder")
    rooted_check("gl-holder's stacks waking gl-waiter", s)
    u = {}
    for k in "AB":
        u[k] = chain_check("gl-waiter <- gl-holder via hold%s" % k, s, "main.holderUnlock%s" % k,
                           ["main.holderLoop", "main.hold%s" % k, "main.holderUnlock%s" % k, "main.flock", "syscall.Flock"], unit="ns")
    total = sum(v for _, v in s)
    check(total > 0 and u["A"] + u["B"] == total, "all %s of the holder's wakeups of the waiter come from holderUnlockA/B" % secs(total))
    ok, r = ratio_ok(u["A"], u["B"])
    check(ok, "holderUnlockA/holderUnlockB = %.2f (want about 2)" % r)

    print("[offwake] godemo lock: waiter blocked in flock(LOCK_EX) -- holder in flock(LOCK_UN)")
    s, dropped = blocked_waits(of_thread(load(os.path.join(out, "lock-offwake.folded")), "gl-waiter"))
    print("        (gl-waiter preempted, not checked: %s)" % secs(dropped))
    blocked = [(split(fr)[0], v) for fr, v in s]
    rooted_check("gl-waiter blocked side", blocked)
    chain_check("gl-waiter blocked side", blocked, "main.waiterLock",
                ["main.waiterLoop", "main.waiterLock", "main.flock", "syscall.Flock"], unit="ns")
    u = {k: sum(v for fr, v in s if "main.holderUnlock" + k in names(split(fr)[1])) for k in "AB"}
    ok, r = ratio_ok(u["A"], u["B"])
    check(ok, "paired with holderUnlockA/holderUnlockB = %.2f (want about 2)" % r)
    check((u["A"] + u["B"]) / 1e9 >= 0.8 * secs_, "waiter -- holder pairs: %s (want >= %.2fs)" % (secs(u["A"] + u["B"]), 0.8 * secs_))


def verify_pagefault(out, secs_):
    print("[pagefault --fault minor] godemo pagefault: minorA (2N pages) vs minorB (N pages)")
    all_ = load(os.path.join(out, "pagefault.folded"))
    s = of_thread(all_, "g-toucher")
    rooted_check("g-toucher", s)
    a = chain_check("minorA", s, "main.minorATouch", ["main.toucherLoop", "main.minorAOuter", "main.minorATouch", "main.touch"])
    b = chain_check("minorB", s, "main.minorBTouch", ["main.toucherLoop", "main.minorBOuter", "main.minorBTouch", "main.touch"])
    total = sum(v for _, v in all_)
    check(total > 0 and (a + b) / total >= 0.9, "the touch paths hold %.1f%% of %d faults (want >= 90%%)" % (100 * (a + b) / max(total, 1), total))
    ok, r = ratio_ok(a, b, 1.9, 2.1)
    check(ok, "minorA/minorB = %.2f (want 2)" % r)


def verify_chan(out, secs_):
    print("[offcpu] godemo chan: goroutines blocked on a channel and in time.Sleep park in the Go scheduler")
    s = load(os.path.join(out, "chan-offcpu.folded"))
    total = sum(v for _, v in s)
    demo = sum(v for fr, v in s if any(f.name.startswith("main.chan") for f in fr))
    runtime = sum(v for fr, v in s if len(fr) > 1 and fr[1].name.startswith("runtime."))
    check(total > 0 and demo == 0, "no off-CPU time under main.chanConsume / main.chanProduce: %s of %s (want 0)" % (secs(demo), secs(total)))
    check(total > 0 and runtime == total, "all of it is in runtime threads' own stacks: %s of %s" % (secs(runtime), secs(total)))


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "out"
    secs_ = float(sys.argv[2]) if len(sys.argv) > 2 else 5
    for f in (verify_oncpu, verify_offcpu, verify_wake, verify_lock, verify_pagefault, verify_chan):
        try:
            f(out, secs_)
        except (OSError, IndexError) as e:
            check(False, "%s: %r" % (f.__name__, e))
    print("\n%s: %d failure(s)" % ("ALL PASSED" if failures == 0 else "FAILED", failures))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
