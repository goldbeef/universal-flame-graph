#!/usr/bin/env python3
"""Checks the folded files recorded by run.sh: each TypeScript demo's call chains are whole (from the
worker thread's start down to the system call), in order, named from V8's perf map, and the values
come out in the expected 2:1 ratios.

V8 names JavaScript frames JS:<tier><name> <file>:<line>:<column>, where the tier mark (~ interpreted,
^ Sparkplug, + Maglev, * TurboFan, and a ' on some optimized code) changes as a function is compiled
again. They are compared as js:<name>.

Usage: verify.py <folded dir> [seconds per recording]
"""
import os
import re
import sys

failures = 0
ROOT = "thread_start"  # glibc's thread entry on arm64 (clone3)
WORKER = "node::worker::Worker::Run"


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
        m = re.match(r"^JS:[~^+*]'?(\S+) ", raw)
        self.name = "js:" + m.group(1) if m else raw


def load(path):
    samples = []
    with open(path) as f:
        for line in f:
            stack, _, value = line.rstrip("\n").rpartition(" ")
            samples.append(([Frame(r) for r in stack.split(";")], int(value)))
    return samples


def js(frames):
    """Only the JavaScript frames (V8's builtins and C++ frames between them vary with the tier)."""
    return [f for f in frames if f.name.startswith("js:")]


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
    """Samples of one named worker thread (<process>;<thread>;...), process and thread frames cut off."""
    return [(fr[2:], v) for fr, v in samples if len(fr) > 2 and fr[1].name == thread]


def woken(samples, blocked, waker):
    """Wakeup samples of thread blocked woken by thread waker (<proc>;<blocked>;<proc>;<waker>;...): the waker's stack."""
    return [(fr[4:], v) for fr, v in samples if len(fr) > 4 and fr[1].name == blocked and fr[3].name == waker]


# The kernel frames through which a thread switched out by an interrupt while running (preempted,
# not blocked) enters the scheduler (arm64, and x86_64), and the kernel's own preemption points
# (preempt_schedule*, e.g. in a might_resched inside a syscall).
PREEMPT = {"do_notify_resume", "exit_to_user_mode_loop", "irqentry_exit", "irqentry_exit_to_user_mode",
           "preempt_schedule_common", "preempt_schedule"}


def preempted(frames):
    """The thread was switched out by an interrupt while running (involuntarily), not blocked."""
    return any(f.name in PREEMPT for f in frames)


def v8_lock(frames):
    """Blocked on V8's own lock: Atomics.wait and Atomics.notify share one process-wide mutex
    (FutexEmulation), so a thread in Atomics.notify can briefly wait for a thread in Atomics.wait."""
    return "v8::internal::FutexEmulation::Wake" in names(frames) and "absl::Mutex::Lock" in names(frames)


def v8_lock_wakeups(samples):
    """Drops wakeups by releasing V8's own lock (FutexEmulation's mutex, outside Atomics.notify);
    returns the rest and the weight dropped."""
    kept = [(fr, v) for fr, v in samples
            if "v8::internal::Builtin_AtomicsNotify" in names(fr) or "absl::Mutex::UnlockSlow" not in names(fr)]
    return kept, sum(v for _, v in samples) - sum(v for _, v in kept)


def demo_waits(samples):
    """Drops preemptions and waits on V8's own lock; returns the rest and the weight dropped."""
    kept = [(fr, v) for fr, v in samples if not preempted(split(fr)[0]) and not v8_lock(split(fr)[0])]
    return kept, sum(v for _, v in samples) - sum(v for _, v in kept)


def ratio_ok(a, b, lo=1.6, hi=2.5):
    r = a / b if b else float("inf")
    return lo <= r <= hi, r


def secs(v):
    return "%.3fs" % (v / 1e9)


def js_chain_check(label, samples, leaf, chain, native_tail=(), unit=""):
    """All samples whose JS frames contain leaf have the JS chain, and then the native frames
    native_tail (in order, not necessarily adjacent)."""
    total = good = 0
    bad = None
    for fr, v in samples:
        if leaf not in names(js(fr)):
            continue
        total += v
        ns = names(fr)
        pos = ns.index(leaf)
        tail_ok = True
        for t in native_tail:
            if t not in ns[pos:]:
                tail_ok = False
                break
            pos = ns.index(t, pos)
        if has_chain(js(fr), chain) and tail_ok:
            good += v
        elif bad is None:
            bad = ";".join(ns)[-300:]
    shown = "%s/%s" % (secs(good), secs(total)) if unit == "ns" else "%d/%d" % (good, total)
    check(total > 0 and good == total, "%s: %s have the chain %s%s%s" % (
        label, shown, " -> ".join(chain), "".join(" ... " + t for t in native_tail),
        "" if bad is None else " (first bad: ...%s)" % bad))
    return good


def rooted_check(label, samples):
    """Every stack in the demo's code starts at the thread's entry and goes through Node's worker
    startup: the walk got through V8's and Node's frames."""
    demo = [(fr, v) for fr, v in samples if "js:runRole" in names(fr)]
    total = sum(v for _, v in samples)
    good = sum(v for fr, v in demo if fr and fr[0].name == ROOT and WORKER in names(fr))
    check(total > 0 and good == total, "%s: every stack is in the demo's code and starts at %s via %s (%d%%)" % (label, ROOT, WORKER, 100 * good // max(total, 1)))


WAIT = ("v8::internal::Builtin_AtomicsWait", "futex_wait")
NOTIFY = ("v8::internal::Builtin_AtomicsNotify", "futex_wake")


def verify_oncpu(out, secs_):
    print("[oncpu] tsdemo.ts oncpu: pathA (2 units) vs pathB (1 unit)")
    s = of_thread(load(os.path.join(out, "oncpu.folded")), "ts-worker")
    rooted_check("ts-worker", s)
    a = js_chain_check("pathA", s, "js:pathALeaf", ["js:workerLoop", "js:pathAOuter", "js:pathAMiddle", "js:pathALeaf", "js:spin"])
    b = js_chain_check("pathB", s, "js:pathBLeaf", ["js:workerLoop", "js:pathBOuter", "js:pathBMiddle", "js:pathBLeaf", "js:spin"])
    ok, r = ratio_ok(a, b)
    check(ok, "pathA/pathB = %.2f (want about 2)" % r)


def verify_offcpu(out, secs_):
    print("[offcpu] tsdemo.ts offcpu: sleepA (60ms) vs sleepB (30ms), in Atomics.wait")
    s = of_thread(load(os.path.join(out, "offcpu.folded")), "ts-sleeper")
    rooted_check("ts-sleeper", s)
    a = js_chain_check("sleepA", s, "js:sleepAInner", ["js:sleeperLoop", "js:sleepAOuter", "js:sleepAInner", "js:sleepMs"], WAIT, unit="ns")
    b = js_chain_check("sleepB", s, "js:sleepBInner", ["js:sleeperLoop", "js:sleepBOuter", "js:sleepBInner", "js:sleepMs"], WAIT, unit="ns")
    ok, r = ratio_ok(a, b)
    check(ok, "sleepA/sleepB = %.2f (want about 2)" % r)
    total = sum(v for _, v in s)
    frac = total / 1e9 / secs_
    check(0.85 <= frac <= 1.05, "ts-sleeper blocked %s in a %gs window (want 85%%-105%%)" % (secs(total), secs_))


def verify_wake(out, secs_):
    print("[wakeup] tsdemo.ts wake: ts-reader woken by ts-waker-a (60ms) and ts-waker-b (30ms) through Atomics.notify")
    s = load(os.path.join(out, "wakeup.folded"))
    w = {}
    for k in "AB":
        waker = "ts-waker-" + k.lower()
        mine, dropped = v8_lock_wakeups(woken(s, "ts-reader", waker))
        print("        (%s waking ts-reader by releasing V8's lock, not checked: %s)" % (waker, secs(dropped)))
        rooted_check("%s's stacks waking ts-reader" % waker, mine)
        w[k] = js_chain_check("ts-reader <- %s" % waker, mine, "js:waker%sNotify" % k,
                              ["js:waker%sLoop" % k, "js:waker%sNotify" % k, "js:semPost"], NOTIFY, unit="ns")
        total = sum(v for _, v in mine)
        check(total > 0 and w[k] == total, "%s: all %s of its wakeups of ts-reader come from waker%sNotify" % (waker, secs(total), k))
    ok, r = ratio_ok(w["A"], w["B"])
    check(ok, "wakerA/wakerB = %.2f (want about 2)" % r)

    print("[offwake] tsdemo.ts wake: readerAWait must pair only with wakerANotify, readerBWait with wakerBNotify")
    s, dropped = demo_waits(of_thread(load(os.path.join(out, "offwake.folded")), "ts-reader"))
    print("        (ts-reader preempted or waiting for V8's lock, not checked: %s)" % secs(dropped))
    rooted_check("ts-reader blocked side", [(split(fr)[0], v) for fr, v in s])
    pair = {}
    for k, other in (("A", "B"), ("B", "A")):
        mine = [(fr, v) for fr, v in s if "js:reader%sWait" % k in names(split(fr)[0])]
        t = sum(v for _, v in mine)
        g = sum(v for fr, v in mine if "js:waker%sNotify" % k in names(split(fr)[1]))
        crossed = sum(v for fr, v in mine if "js:waker%sNotify" % other in names(split(fr)[1]))
        pair[k] = g
        check(t > 0 and g == t, "reader%sWait: %s/%s paired with waker%sNotify" % (k, secs(g), secs(t), k))
        check(crossed == 0, "reader%sWait -- waker%sNotify (crossed): %s (want 0)" % (k, other, secs(crossed)))
        js_chain_check("reader%sWait blocked side" % k, [(split(fr)[0], v) for fr, v in mine], "js:reader%sWait" % k,
                       ["js:readerLoop", "js:reader%sWait" % k, "js:semWait"], WAIT, unit="ns")
    ok, r = ratio_ok(pair["A"], pair["B"])
    check(ok, "readerAWait/readerBWait = %.2f (want about 2)" % r)


def verify_lock(out, secs_):
    print("[wakeup] tsdemo.ts lock: ts-waiter woken by mutexUnlock in holderUnlockA (60ms hold) / holderUnlockB (30ms)")
    s, dropped = v8_lock_wakeups(woken(load(os.path.join(out, "lock-wakeup.folded")), "ts-waiter", "ts-holder"))
    print("        (ts-holder waking ts-waiter by releasing V8's lock, not checked: %s)" % secs(dropped))
    rooted_check("ts-holder's stacks waking ts-waiter", s)
    u = {}
    for k in "AB":
        u[k] = js_chain_check("ts-waiter <- ts-holder via hold%s" % k, s, "js:holderUnlock%s" % k,
                              ["js:holderLoop", "js:hold%s" % k, "js:holderUnlock%s" % k, "js:mutexUnlock"], NOTIFY, unit="ns")
    total = sum(v for _, v in s)
    check(total > 0 and u["A"] + u["B"] == total, "all %s of the holder's wakeups of the waiter come from holderUnlockA/B" % secs(total))
    ok, r = ratio_ok(u["A"], u["B"])
    check(ok, "holderUnlockA/holderUnlockB = %.2f (want about 2)" % r)

    print("[offwake] tsdemo.ts lock: waiter blocked in mutexLock -- holder in mutexUnlock")
    s, dropped = demo_waits(of_thread(load(os.path.join(out, "lock-offwake.folded")), "ts-waiter"))
    print("        (ts-waiter preempted or waiting for V8's lock, not checked: %s)" % secs(dropped))
    blocked = [(split(fr)[0], v) for fr, v in s]
    rooted_check("ts-waiter blocked side", blocked)
    js_chain_check("ts-waiter blocked side", blocked, "js:waiterLock", ["js:waiterLoop", "js:waiterLock", "js:mutexLock"], WAIT, unit="ns")
    u = {k: sum(v for fr, v in s if "js:holderUnlock" + k in names(split(fr)[1])) for k in "AB"}
    ok, r = ratio_ok(u["A"], u["B"])
    check(ok, "paired with holderUnlockA/holderUnlockB = %.2f (want about 2)" % r)
    check((u["A"] + u["B"]) / 1e9 >= 0.8 * secs_, "waiter -- holder pairs: %s (want >= %.2fs)" % (secs(u["A"] + u["B"]), 0.8 * secs_))


def verify_pagefault(out, secs_):
    print("[pagefault --fault minor] tsdemo.ts pagefault: minorA (2N pages) vs minorB (N pages)")
    all_ = load(os.path.join(out, "pagefault.folded"))
    s = of_thread(all_, "ts-toucher")
    a = js_chain_check("minorA", s, "js:minorATouch", ["js:toucherLoop", "js:minorAOuter", "js:minorATouch", "js:touch"])
    b = js_chain_check("minorB", s, "js:minorBTouch", ["js:toucherLoop", "js:minorBOuter", "js:minorBTouch", "js:touch"])
    total = sum(v for _, v in all_)
    check(total > 0 and (a + b) / total >= 0.9, "the touch paths hold %.1f%% of %d faults (want >= 90%%)" % (100 * (a + b) / max(total, 1), total))
    ok, r = ratio_ok(a, b, 1.9, 2.1)
    check(ok, "minorA/minorB = %.2f (want 2)" % r)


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
