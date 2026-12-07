#!/usr/bin/env python3
"""校验 ufg 对 C 演示程序采集到的栈是否正确。

用法: verify.py <输出目录> <每项采集秒数>

核心判据（每种图都检查）：凡是包含演示程序叶子函数的栈，必须
  1. 带有完整、连续、顺序正确的用户态调用链，且叶子就是该函数；
  2. 用户帧全部位于内核帧之前（或在唤醒者一侧整体倒置）；
  3. 内核路径按预期顺序出现。
另外核对两条路径的权重比例、总量，以及 on-cpu 与 perf 的一致性。
"""
import os
import platform
import sys

failures = 0


def check(ok, msg):
    global failures
    print(("  PASS  " if ok else "  FAIL  ") + msg)
    if not ok:
        failures += 1


class Frame:
    def __init__(self, raw):
        self.waker = raw.endswith("_[w]")
        if self.waker:
            raw = raw[:-4]
        self.kernel = raw.endswith("_[k]")
        if self.kernel:
            raw = raw[:-4]
        self.jit = raw.endswith("_[j]")
        if self.jit:
            raw = raw[:-4]
        self.name = raw


def load(path):
    samples = []
    for line in open(path):
        line = line.rstrip("\n")
        if " " not in line:
            continue
        stack, value = line.rsplit(" ", 1)
        samples.append(([Frame(f) for f in stack.split(";")], int(value)))
    return samples


def head(fr, n):
    return ";".join(f.name for f in fr[:n])


def root_ok(fr, names):
    """fr 是否以 names（进程名、线程名等根部帧）开头。"""
    return [f.name for f in fr[:len(names)]] == names


def waker_tail_ok(waker, names):
    """offwake 的唤醒者一侧是倒置的，根部帧（进程、线程）在末尾；names 按根 → 叶给出。"""
    return [f.name for f in reversed(waker[-len(names):])] == names if len(waker) >= len(names) else False


def find_contiguous(names, chain):
    for i in range(len(names) - len(chain) + 1):
        if names[i:i + len(chain)] == chain:
            return i
    return -1


def in_order(names, wanted):
    """wanted 中的名字按顺序（不要求相邻）出现在 names 中；以 * 开头表示后缀匹配。"""
    i = 0
    for n in names:
        if i < len(wanted) and (n == wanted[i] or (wanted[i].startswith("*") and n.endswith(wanted[i][1:]))):
            i += 1
    return i == len(wanted)


def is_libc(name):
    return name == "[libc.so.6]" or name.startswith(("pthread_", "__pthread_", "__lll_", "lll_", "__GI_"))


def segment_ok(frames, chain, kernel_path, kernel_leaf=None, libc_tail=False):
    """frames 为一段「用户帧 + 内核帧」（根 → 叶）。返回 (是否正确, 原因)。

    libc_tail：允许演示函数之后还有 libc 内部的帧（例如经 pthread_mutex_lock 进入 futex）。"""
    user = [f.name for f in frames if not f.kernel]
    kern = [f.name for f in frames if f.kernel]
    first_kernel = next((i for i, f in enumerate(frames) if f.kernel), len(frames))
    if any(not f.kernel for f in frames[first_kernel:]):
        return False, "user frame after kernel frame"
    at = find_contiguous(user, chain)
    if at < 0:
        return False, "user chain broken: " + ";".join(user[-len(chain) - 2:])
    tail = user[at + len(chain):]
    if libc_tail and not all(is_libc(n) for n in tail):
        return False, "non-libc frames after %s: %s" % (chain[-1], ";".join(tail))
    if not libc_tail and user[-1] != chain[-1]:
        return False, "user leaf is %s, want %s" % (user[-1], chain[-1])
    if kernel_path and not in_order(kern, kernel_path):
        return False, "kernel path missing/out of order: " + ";".join(kern)
    if kernel_leaf and (not kern or kern[-1] not in kernel_leaf):
        return False, "kernel leaf is %s" % (kern[-1] if kern else "-")
    return True, ""


def integrity(samples, leaf, validate):
    """包含 leaf 的样本中，栈完全正确的权重占比；同时返回第一个错误样本。"""
    total = good = 0
    bad = None
    for frames, v in samples:
        if not any(f.name == leaf for f in frames):
            continue
        total += v
        ok, why = validate(frames)
        if ok:
            good += v
        elif bad is None:
            bad = why
    return total, good, bad


def show(samples, pred):
    best = max((s for s in samples if pred(s[0])), key=lambda s: s[1], default=None)
    if best:
        print("    heaviest: " + ";".join(f.name + ("_[k]" if f.kernel else "") for f in best[0]) + " %d" % best[1])


def verify_oncpu(out, secs):
    print("[oncpu] oncpu_demo: path_a (2 units) vs path_b (1 unit)")
    samples = [s for s in load(os.path.join(out, "oncpu.folded")) if s[0][0].name == "oncpu_demo"]
    total = sum(v for _, v in samples)
    chains = {
        "a": ["main", "path_a_outer", "path_a_middle", "path_a_leaf"],
        "b": ["main", "path_b_outer", "path_b_middle", "path_b_leaf"],
    }
    weights = {}
    for k, chain in chains.items():
        t, g, bad = integrity(samples, chain[-1], lambda fr, c=chain: segment_ok(fr[1:], c, None))
        weights[k] = g
        check(t > 0 and g == t, "path_%s: %d/%d samples have the exact chain %s%s"
              % (k, g, t, " -> ".join(chain), "" if bad is None else " (first bad: %s)" % bad))
    check(total > 0 and (weights["a"] + weights["b"]) / total >= 0.9,
          "chains cover %.1f%% of %d samples (want >= 90%%)" % (100 * (weights["a"] + weights["b"]) / max(total, 1), total))
    ratio = weights["a"] / max(weights["b"], 1)
    check(1.6 <= ratio <= 2.5, "path_a/path_b = %.2f (want about 2)" % ratio)
    show(samples, lambda fr: any(f.name == "path_a_leaf" for f in fr))
    verify_perf(out, ratio)


def verify_perf(out, ufg_ratio):
    path = os.path.join(out, "perf.txt")
    if not os.path.exists(path):
        print("  SKIP  perf not available")
        return
    # perf script：每个样本一行表头，随后每行一帧（叶子在前），空行分隔。
    stacks, cur = [], None
    for line in open(path):
        if not line.strip():
            if cur:
                stacks.append(list(reversed(cur)))
            cur = None
        elif not line[0].isspace():
            cur = []
        elif cur is not None:
            parts = line.split()
            if len(parts) >= 2:
                cur.append(parts[1].split("+0x")[0])
    if cur:
        stacks.append(list(reversed(cur)))
    # perf 在 arm64 上用帧指针展开时，会把采样时的 LR 作为一帧补进去（为没有帧记录的叶子函数
    # 补上调用者）。演示程序的叶子函数有帧记录，于是调用者会出现两次：一次是帧链中的返回地址，
    # 一次是 LR 减 1 的地址（如 path_a_middle+0xc 与 path_a_middle+0xb）。演示程序没有递归，
    # 因此合并相邻的同名帧即可还原真实调用链。
    stacks = [[f for i, f in enumerate(st) if i == 0 or f != st[i - 1]] for st in stacks]
    counts = {"a": 0, "b": 0}
    chains = {}
    for st in stacks:
        for k in counts:
            leaf = "path_%s_leaf" % k
            if leaf in st:
                counts[k] += 1
                i = st.index("main") if "main" in st else 0
                chains.setdefault(k, set()).add(" -> ".join(st[i:st.index(leaf) + 1]))
    perf_ratio = counts["a"] / max(counts["b"], 1)
    print("[oncpu vs perf] perf: %d samples, path_a/path_b = %.2f" % (len(stacks), perf_ratio))
    check(abs(ufg_ratio - perf_ratio) / perf_ratio < 0.15, "ufg ratio %.2f vs perf ratio %.2f (within 15%%)" % (ufg_ratio, perf_ratio))
    for k in ("a", "b"):
        want = " -> ".join(["main", "path_%s_outer" % k, "path_%s_middle" % k, "path_%s_leaf" % k])
        check(chains.get(k) == {want}, "perf sees the same chain for path_%s: %s" % (k, sorted(chains.get(k, []))))


def verify_offcpu(out, secs):
    print("[offcpu] offcpu_demo: sleep_a (60ms) vs sleep_b (30ms)")
    samples = [s for s in load(os.path.join(out, "offcpu.folded")) if s[0][0].name == "offcpu_demo"]
    kpath = ["*sys_nanosleep", "hrtimer_nanosleep", "do_nanosleep", "schedule"]
    weights = {}
    for k in ("a", "b"):
        chain = ["main", "sleep_%s_outer" % k, "sleep_%s_inner" % k]
        t, g, bad = integrity(samples, chain[-1], lambda fr, c=chain: segment_ok(fr[1:], c, kpath, ("__schedule", "schedule")))
        weights[k] = g
        check(t > 0 and g == t, "sleep_%s: %.3fs/%.3fs has chain %s, then kernel %s%s"
              % (k, g / 1e9, t / 1e9, " -> ".join(chain), " -> ".join(kpath), "" if bad is None else " (first bad: %s)" % bad))
    ratio = weights["a"] / max(weights["b"], 1)
    check(1.7 <= ratio <= 2.3, "sleep_a/sleep_b = %.2f (want about 2)" % ratio)
    blocked = (weights["a"] + weights["b"]) / 1e9
    check(0.9 * secs <= blocked <= 1.05 * secs, "blocked %.3fs in a %ds window (want 90%%-105%%)" % (blocked, secs))
    show(samples, lambda fr: any(f.name == "sleep_a_inner" for f in fr))


# 内核 6.16 起匿名管道的读写函数改名为 anon_pipe_write / anon_pipe_read，用后缀匹配两者。
# 多探针的 spec 按顺序加载：第一个探针挂好后，后面的还在加载（慢机器上每个约 0.5 秒），这段时间
# 第一个探针已经在记录，而 -d 从全部挂好后才开始计时，所以计入的耗时可以略超过 -d。
LATENCY_SLACK = 1.15

WRITE_PATH = ["*sys_write", "vfs_write", "*pipe_write"]
READ_PATH = ["*sys_read", "vfs_read", "*pipe_read", "schedule"]


def verify_wakeup(out, secs):
    print("[wakeup] wake_demo: ufg-reader woken by ufg-writer via pipe")
    samples = load(os.path.join(out, "wakeup.folded"))
    chain = ["writer_outer", "writer_notify"]

    def valid(fr):
        want = ["wake_demo", "ufg-reader", "wake_demo", "ufg-writer"]  # 被唤醒者 进程;线程，唤醒者 进程;线程
        if not root_ok(fr, want):
            return False, "root is %s, want %s" % (head(fr, 4), ";".join(want))
        return segment_ok(fr[4:], chain, WRITE_PATH, ("try_to_wake_up",))

    t, g, bad = integrity(samples, "writer_notify", valid)
    check(t > 0 and g == t, "%.3fs/%.3fs: ufg-reader <- ufg-writer, chain %s, kernel %s, leaf try_to_wake_up%s"
          % (g / 1e9, t / 1e9, " -> ".join(chain), " -> ".join(WRITE_PATH), "" if bad is None else " (first bad: %s)" % bad))
    check(g / 1e9 >= 0.85 * secs, "reader's blocked time attributed to writer_notify: %.3fs (want >= %.2fs)" % (g / 1e9, 0.85 * secs))
    show(samples, lambda fr: any(f.name == "writer_notify" for f in fr))


def verify_offwake(out, secs):
    print("[offwake] wake_demo: blocked reader stack -- waker writer stack")
    samples = load(os.path.join(out, "offwake.folded"))

    def valid(fr):
        if not root_ok(fr, ["wake_demo", "ufg-reader"]):
            return False, "root is %s" % head(fr, 2)
        sep = next((i for i, f in enumerate(fr) if f.name == "--"), -1)
        if sep < 0:
            return False, "no separator"
        ok, why = segment_ok(fr[2:sep], ["reader_outer", "reader_inner"], READ_PATH, ("__schedule", "schedule"))
        if not ok:
            return False, "blocked side: " + why
        waker = fr[sep + 1:]
        if not waker or not all(f.waker for f in waker):
            return False, "waker side frames missing waker role"
        if not waker_tail_ok(waker, ["wake_demo", "ufg-writer"]):
            return False, "waker root is %s" % ";".join(f.name for f in reversed(waker[-2:]))
        # 唤醒者一侧是倒置的：叶子在前。翻转回根 → 叶后用同样的规则检查。
        ok, why = segment_ok(list(reversed(waker[:-2])), ["writer_outer", "writer_notify"], WRITE_PATH, ("try_to_wake_up",))
        return ok, ("waker side: " + why) if not ok else ""

    t, g, bad = integrity(samples, "reader_inner", lambda fr: valid(fr) if any(f.name == "writer_notify" for f in fr) else (True, ""))
    paired = sum(v for fr, v in samples if any(f.name == "reader_inner" for f in fr) and any(f.name == "writer_notify" for f in fr) and valid(fr)[0])
    check(t > 0 and g == t, "%.3fs/%.3fs of reader stacks are well-formed on both sides of --%s"
          % (g / 1e9, t / 1e9, "" if bad is None else " (first bad: %s)" % bad))
    check(paired / 1e9 >= 0.85 * secs, "reader_inner -- writer_notify pairs: %.3fs (want >= %.2fs)" % (paired / 1e9, 0.85 * secs))
    show(samples, lambda fr: any(f.name == "writer_notify" for f in fr) and any(f.name == "reader_inner" for f in fr))


def verify_wakepair_wakeup(out, secs):
    print("[wakeup] wakepair_demo: pr-reader woken by pr-waker-a (60ms) and pr-waker-b (30ms)")
    samples = load(os.path.join(out, "wakepair-wakeup.folded"))
    weights = {}
    for k, other in (("a", "b"), ("b", "a")):
        comm, chain = "pr-waker-" + k, ["waker_%s_outer" % k, "waker_%s_notify" % k]

        def valid(fr, comm=comm, chain=chain, other=other):
            want = ["wakepair_demo", "pr-reader", "wakepair_demo", comm]
            if not root_ok(fr, want):
                return False, "root is %s, want %s" % (head(fr, 4), ";".join(want))
            if any(f.name.startswith("waker_%s_" % other) for f in fr):
                return False, "frames of waker_%s under %s" % (other, comm)
            return segment_ok(fr[4:], chain, WRITE_PATH, ("try_to_wake_up",))

        t, g, bad = integrity(samples, chain[-1], valid)
        weights[k] = g
        check(t > 0 and g == t, "%.3fs/%.3fs: pr-reader <- %s, chain %s, kernel write path, leaf try_to_wake_up%s"
              % (g / 1e9, t / 1e9, comm, " -> ".join(chain), "" if bad is None else " (first bad: %s)" % bad))
    ratio = weights["a"] / max(weights["b"], 1)
    check(1.7 <= ratio <= 2.3, "waker_a/waker_b = %.2f (want about 2)" % ratio)
    total = (weights["a"] + weights["b"]) / 1e9
    check(total >= 0.85 * secs, "reader's blocked time attributed to the two wakers: %.3fs (want >= %.2fs)" % (total, 0.85 * secs))
    show(samples, lambda fr: any(f.name == "waker_b_notify" for f in fr))


def verify_wakepair_offwake(out, secs):
    print("[offwake] wakepair_demo: reader_a_wait must pair only with waker_a_notify, reader_b_wait with waker_b_notify")
    samples = load(os.path.join(out, "wakepair-offwake.folded"))
    weights, crossed = {"a": 0, "b": 0}, 0
    for k, other in (("a", "b"), ("b", "a")):
        def valid(fr, k=k):
            if not root_ok(fr, ["wakepair_demo", "pr-reader"]):
                return False, "root is %s" % head(fr, 2)
            sep = next((i for i, f in enumerate(fr) if f.name == "--"), -1)
            if sep < 0:
                return False, "no separator"
            ok, why = segment_ok(fr[2:sep], ["reader_loop", "reader_%s_wait" % k], READ_PATH, ("__schedule", "schedule"))
            if not ok:
                return False, "blocked side: " + why
            waker = fr[sep + 1:]
            if not all(f.waker for f in waker) or not waker_tail_ok(waker, ["wakepair_demo", "pr-waker-" + k]):
                return False, "waker root is %s, want wakepair_demo;pr-waker-%s" % (";".join(f.name for f in reversed(waker[-2:])), k)
            ok, why = segment_ok(list(reversed(waker[:-2])), ["waker_%s_outer" % k, "waker_%s_notify" % k], WRITE_PATH, ("try_to_wake_up",))
            return ok, ("waker side: " + why) if not ok else ""

        t, g, bad = integrity(samples, "reader_%s_wait" % k, valid)
        weights[k] = g
        crossed += sum(v for fr, v in samples
                       if any(f.name == "reader_%s_wait" % k for f in fr) and any(f.name == "waker_%s_notify" % other for f in fr))
        check(t > 0 and g == t, "reader_%s_wait: %.3fs/%.3fs paired with waker_%s_notify, both sides well-formed%s"
              % (k, g / 1e9, t / 1e9, k, "" if bad is None else " (first bad: %s)" % bad))
    check(crossed == 0, "crossed pairs (reader_a -- waker_b or reader_b -- waker_a): %.3fs (want 0)" % (crossed / 1e9))
    ratio = weights["a"] / max(weights["b"], 1)
    check(1.7 <= ratio <= 2.3, "reader_a/reader_b blocked time = %.2f (want about 2)" % ratio)
    total = (weights["a"] + weights["b"]) / 1e9
    check(total >= 0.85 * secs, "paired blocked time %.3fs (want >= %.2fs)" % (total, 0.85 * secs))
    show(samples, lambda fr: any(f.name == "reader_b_wait" for f in fr))


def pagefault_samples(out, name):
    return [s for s in load(os.path.join(out, name)) if s[0][0].name == "pagefault_demo"]


def perf_stat(out, name, event):
    """读取 perf stat -x, 的计数；不可用时返回 None。"""
    path = os.path.join(out, name + ".stat")
    if not os.path.exists(path):
        return None
    for line in open(path):
        parts = line.strip().split(",")
        if len(parts) >= 3 and parts[2] == event and parts[0].isdigit():
            return int(parts[0])
    return None


def check_against_perf(out, name, event, ufg_total):
    want = perf_stat(out, name, event)
    if want is None:
        print("  SKIP  perf stat not available")
        return
    check(want > 0 and abs(ufg_total - want) / want <= 0.1,
          "ufg counted %d %s, perf stat counted %d (within 10%%)" % (ufg_total, event, want))


def verify_pagefault_minor(out, secs):
    print("[pagefault --fault minor] pagefault_demo: minor_a (2N pages) vs minor_b (N pages)")
    samples = pagefault_samples(out, "pagefault-minor.folded")
    weights = {}
    for k in ("a", "b"):
        chain = ["main", "minor_%s_outer" % k, "minor_%s_touch" % k]
        t, g, bad = integrity(samples, chain[-1], lambda fr, c=chain: segment_ok(fr[1:], c, None))
        weights[k] = g
        check(t > 0 and g == t, "minor_%s: %d/%d faults have the exact chain %s%s"
              % (k, g, t, " -> ".join(chain), "" if bad is None else " (first bad: %s)" % bad))
    ratio = weights["a"] / max(weights["b"], 1)
    check(1.8 <= ratio <= 2.2, "minor_a/minor_b = %.2f (want 2)" % ratio)
    check_against_perf(out, "pagefault-minor", "minor-faults", sum(v for _, v in samples))
    show(samples, lambda fr: any(f.name == "minor_a_touch" for f in fr))


def verify_pagefault_major(out, secs):
    print("[pagefault --fault major] pagefault_demo: major faults belong to major_read only")
    samples = pagefault_samples(out, "pagefault-major.folded")
    total = sum(v for _, v in samples)
    chain = ["main", "major_outer", "major_read"]
    t, g, bad = integrity(samples, chain[-1], lambda fr: segment_ok(fr[1:], chain, None))
    check(t > 0 and g == t, "major_read: %d/%d faults have the exact chain %s%s"
          % (g, t, " -> ".join(chain), "" if bad is None else " (first bad: %s)" % bad))
    check(total > 0 and g / total >= 0.9, "major_read holds %.1f%% of %d major faults (want >= 90%%)" % (100 * g / max(total, 1), total))
    minor = sum(v for fr, v in samples if any(f.name.startswith("minor_") for f in fr))
    check(minor == 0, "anonymous-memory paths have %d major faults (want 0)" % minor)
    check_against_perf(out, "pagefault-major", "major-faults", total)
    show(samples, lambda fr: any(f.name == "major_read" for f in fr))


FUTEX_WAKE = ["*sys_futex", "do_futex", "futex_wake", "wake_up_q", "try_to_wake_up"]
FUTEX_WAIT = ["*sys_futex", "do_futex", "futex_wait", "schedule"]


def verify_mutex_wakeup(out, secs):
    print("[wakeup] mutex_demo: mx-waiter woken by pthread_mutex_unlock in holder_unlock_a (60ms hold) / holder_unlock_b (30ms hold)")
    samples = load(os.path.join(out, "mutex-wakeup.folded"))
    weights = {}
    for k, other in (("a", "b"), ("b", "a")):
        chain = ["holder_loop", "hold_" + k, "holder_unlock_" + k]

        def valid(fr, chain=chain, other=other):
            want = ["mutex_demo", "mx-waiter", "mutex_demo", "mx-holder"]
            if not root_ok(fr, want):
                return False, "root is %s, want %s" % (head(fr, 4), ";".join(want))
            if any(f.name.endswith("_" + other) and f.name.startswith("hold") for f in fr):
                return False, "frames of path %s mixed in" % other
            return segment_ok(fr[4:], chain, FUTEX_WAKE, ("try_to_wake_up",), libc_tail=True)

        t, g, bad = integrity(samples, chain[-1], valid)
        weights[k] = g
        check(t > 0 and g == t, "%.3fs/%.3fs: mx-waiter <- mx-holder via %s, kernel %s%s"
              % (g / 1e9, t / 1e9, " -> ".join(chain), " -> ".join(FUTEX_WAKE), "" if bad is None else " (first bad: %s)" % bad))
    ratio = weights["a"] / max(weights["b"], 1)
    check(1.7 <= ratio <= 2.3, "holder_unlock_a/holder_unlock_b = %.2f (want about 2)" % ratio)
    total = (weights["a"] + weights["b"]) / 1e9
    check(total >= 0.85 * secs, "waiter's blocked time attributed to the two unlocks: %.3fs (want >= %.2fs)" % (total, 0.85 * secs))
    show(samples, lambda fr: any(f.name == "holder_unlock_a" for f in fr))


def verify_mutex_offwake(out, secs):
    print("[offwake] mutex_demo: waiter blocked in pthread_mutex_lock -- holder in pthread_mutex_unlock")
    samples = load(os.path.join(out, "mutex-offwake.folded"))
    weights = {"a": 0, "b": 0}

    def valid(fr):
        if not root_ok(fr, ["mutex_demo", "mx-waiter"]):
            return False, "root is %s" % head(fr, 2)
        sep = next((i for i, f in enumerate(fr) if f.name == "--"), -1)
        if sep < 0:
            return False, "no separator"
        ok, why = segment_ok(fr[2:sep], ["waiter_loop", "waiter_lock"], FUTEX_WAIT, ("__schedule", "schedule"), libc_tail=True)
        if not ok:
            return False, "blocked side: " + why
        waker = fr[sep + 1:]
        if not all(f.waker for f in waker) or not waker_tail_ok(waker, ["mutex_demo", "mx-holder"]):
            return False, "waker root is %s, want mutex_demo;mx-holder" % ";".join(f.name for f in reversed(waker[-2:]))
        side = list(reversed(waker[:-2]))
        k = "a" if any(f.name == "holder_unlock_a" for f in side) else "b"
        ok, why = segment_ok(side, ["holder_loop", "hold_" + k, "holder_unlock_" + k], FUTEX_WAKE, ("try_to_wake_up",), libc_tail=True)
        return ok, ("waker side: " + why) if not ok else ""

    t, g, bad = integrity(samples, "waiter_lock", valid)
    for fr, v in samples:
        if any(f.name == "waiter_lock" for f in fr) and valid(fr)[0]:
            weights["a" if any(f.name == "holder_unlock_a" for f in fr) else "b"] += v
    check(t > 0 and g == t, "%.3fs/%.3fs of waiter stacks are well-formed on both sides of --%s"
          % (g / 1e9, t / 1e9, "" if bad is None else " (first bad: %s)" % bad))
    ratio = weights["a"] / max(weights["b"], 1)
    check(1.7 <= ratio <= 2.3, "paired with holder_unlock_a/holder_unlock_b = %.2f (want about 2)" % ratio)
    check(g / 1e9 >= 0.85 * secs, "waiter -- holder pairs: %.3fs (want >= %.2fs)" % (g / 1e9, 0.85 * secs))
    show(samples, lambda fr: any(f.name == "waiter_lock" for f in fr) and any(f.name == "holder_unlock_a" for f in fr))


def verify_debuginfo(out, secs):
    print("[debug file] oncpu_demo_stripped: symbols only in .debug/oncpu_demo_stripped.debug (.gnu_debuglink)")
    comm = "oncpu_demo_stri"  # comm 最长 15 字节
    samples = [s for s in load(os.path.join(out, "oncpu-stripped.folded")) if s[0][0].name == comm]
    total = sum(v for _, v in samples)
    good = 0
    for k in ("a", "b"):
        chain = ["main", "path_%s_outer" % k, "path_%s_middle" % k, "path_%s_leaf" % k]
        t, g, bad = integrity(samples, chain[-1], lambda fr, c=chain: segment_ok(fr[1:], c, None))
        good += g
        check(t > 0 and g == t, "path_%s: %d/%d samples resolved to %s%s"
              % (k, g, t, " -> ".join(chain), "" if bad is None else " (first bad: %s)" % bad))
    check(total > 0 and good / total >= 0.9, "resolved chains cover %.1f%% of %d samples" % (100 * good / max(total, 1), total))
    ctrl = [s for s in load(os.path.join(out, "oncpu-stripped-nodebug.folded")) if s[0][0].name == comm]
    leaked = sum(v for fr, v in ctrl if any(f.name.startswith("path_") for f in fr))
    unresolved = sum(v for fr, v in ctrl if fr[-1].name == "[oncpu_demo_stripped]")
    ctotal = sum(v for _, v in ctrl)
    check(ctotal > 0 and leaked == 0 and unresolved / ctotal >= 0.9,
          "control without the debug file: %d/%d samples end in [oncpu_demo_stripped], %d named path_* (want 0)" % (unresolved, ctotal, leaked))


def verify_leaf(out, secs):
    print("[frameless leaf] leaf_demo: callers of naked (frame-record-less) leaf functions must not be dropped")
    # 调用者靠返回地址补回：arm64 取 LR，x86_64 取栈顶 [sp]（前面须紧挨 call 指令），见 DESIGN §7.3。
    for name, mid, leaf, kpath in (("leaf-oncpu", "spin_mid", "naked_spin", None),
                                   ("leaf-offcpu", "sleep_mid", "naked_nanosleep", ["*sys_nanosleep", "hrtimer_nanosleep", "do_nanosleep", "schedule"])):
        samples = [s for s in load(os.path.join(out, name + ".folded")) if s[0][0].name == "leaf_demo"]
        outer = mid.replace("_mid", "_outer")
        chain = ["main", outer, mid, leaf]
        t, g, bad = integrity(samples, leaf, lambda fr, c=chain: segment_ok(fr[1:], c, kpath))
        check(t > 0 and g == t, "%s: %d/%d of the weight has the exact chain %s%s"
              % (name, g, t, " -> ".join(chain), "" if bad is None else " (first bad: %s)" % bad))


def verify_comm_modes(out, secs):
    print("[--comm] wakepair_demo wakeup graph recorded with each --comm mode")
    expect = {
        "wakepair-wakeup": ("both", ["wakepair_demo", "pr-reader", "wakepair_demo", "pr-waker-a"]),
        "wakepair-wakeup-thread": ("thread", ["pr-reader", "pr-waker-a"]),
        "wakepair-wakeup-process": ("process", ["wakepair_demo", "wakepair_demo"]),
    }
    for name, (mode, want) in expect.items():
        samples = [s for s in load(os.path.join(out, name + ".folded")) if any(f.name == "waker_a_notify" for f in s[0])]
        t = sum(v for _, v in samples)
        g = sum(v for fr, v in samples if root_ok(fr, want) and len(fr) > len(want) and fr[len(want)].name not in ("pr-reader", "pr-waker-a", "wakepair_demo"))
        check(t > 0 and g == t, "--comm %-7s: %.3fs/%.3fs of waker_a stacks start with exactly %s"
              % (mode, g / 1e9, t / 1e9, ";".join(want)))


def verify_cpp(out, secs):
    print("[demangle] cpp_demo: C++ names are demangled (default short, and --demangle full)")
    for name, suffix in (("cpp", ""), ("cpp-full", "(long)")):
        samples = [s for s in load(os.path.join(out, name + ".folded")) if s[0][0].name == "cpp_demo"]
        total = sum(v for _, v in samples)
        weights = {}
        for k, n in (("a", 2), ("b", 1)):
            chain = ["main", "ufg::Engine::run_%s%s" % (k, suffix), "ufg::Worker<%d>::spin%s" % (n, suffix)]
            t, g, bad = integrity(samples, chain[-1], lambda fr, c=chain: segment_ok(fr[1:], c, None))
            weights[k] = g
            check(t > 0 and g == t, "%s: %d/%d samples have the chain %s%s"
                  % (name, g, t, " -> ".join(chain), "" if bad is None else " (first bad: %s)" % bad))
        mangled = sum(v for fr, v in samples if any(f.name.startswith(("_Z", "_R")) for f in fr))
        check(total > 0 and mangled == 0, "%s: %d of %d samples still contain mangled names (want 0)" % (name, mangled, total))
        ratio = weights["a"] / max(weights["b"], 1)
        check(1.6 <= ratio <= 2.5, "%s: run_a/run_b = %.2f (want about 2)" % (name, ratio))


def verify_jit(out, secs):
    print("[JIT] jit_demo: generated code is named from /tmp/perf-<pid>.map")
    samples = [s for s in load(os.path.join(out, "jit.folded")) if s[0][0].name == "jit_demo"]
    weights = {}
    for k in ("a", "b"):
        chain = ["main", "jit_outer", "jit_call", "jit_spin_" + k]

        def valid(fr, c=chain):
            ok, why = segment_ok(fr[1:], c, None)
            if ok and not fr[-1].jit:
                return False, "leaf %s is not marked as JIT" % fr[-1].name
            return ok, why

        t, g, bad = integrity(samples, chain[-1], valid)
        weights[k] = g
        check(t > 0 and g == t, "jit_spin_%s: %d/%d samples have the chain %s with a JIT leaf%s"
              % (k, g, t, " -> ".join(chain), "" if bad is None else " (first bad: %s)" % bad))
    total = sum(v for _, v in samples)
    check(total > 0 and (weights["a"] + weights["b"]) / total >= 0.9,
          "JIT chains cover %.1f%% of %d samples" % (100 * (weights["a"] + weights["b"]) / max(total, 1), total))
    ratio = weights["a"] / max(weights["b"], 1)
    check(1.6 <= ratio <= 2.5, "jit_spin_a/jit_spin_b = %.2f (want about 2)" % ratio)


MALLOC = ("malloc", "__libc_malloc")


def probe_samples(out, name, probe):
    """name.folded 中以 [probe:<probe>];probe_demo 开头的样本，去掉这两层根帧。"""
    return [(fr[2:], v) for fr, v in load(os.path.join(out, name + ".folded"))
            if root_ok(fr, ["[probe:%s]" % probe, "probe_demo"])]


def chain_weights(samples, chains, leaf_alts=None):
    """按调用链汇总权重：返回 {键: 权重}、总权重和第一个不匹配的样本。
    leaf_alts：叶子的可选名字（如 malloc 的别名），链的最后一项用其中任意一个都算。"""
    weights = {k: 0 for k in chains}
    bad = None
    for fr, v in samples:
        for k, chain in chains.items():
            alts = [chain[:-1] + [leaf] for leaf in (leaf_alts or [chain[-1]])]
            if any(segment_ok(fr, c, None)[0] for c in alts):
                weights[k] += v
                break
        else:
            bad = bad or ";".join(f.name for f in fr)
    return weights, sum(v for _, v in samples), bad


def verify_probe(out, secs):
    print("[custom probes] probe_demo: uprobe count / arg (one-line) and uprobe+uretprobe latency (YAML spec)")
    chains = {"big": ["main", "alloc_round", "alloc_big", "malloc"],
              "small": ["main", "alloc_round", "alloc_small", "malloc"]}
    for name, unit, want in (("probe-malloc-count", "calls", 0.25), ("probe-malloc-bytes", "bytes", 4.0)):
        w, total, bad = chain_weights(probe_samples(out, name, "malloc"), chains, MALLOC)
        check(total > 0 and w["big"] + w["small"] == total,
              "%s: %d/%d %s have the chain main -> alloc_round -> alloc_{big,small} -> malloc%s"
              % (name, w["big"] + w["small"], total, unit, "" if bad is None else " (first bad: %s)" % bad))
        ratio = w["big"] / max(w["small"], 1)
        check(abs(ratio - want) / want < 0.05, "%s: alloc_big/alloc_small = %.3f (want %.2f)" % (name, ratio, want))

    w = {}
    for probe, fn in (("slow", "slow_op"), ("fast", "fast_op")):
        samples = probe_samples(out, "probe-latency", probe)
        got, total, bad = chain_weights(samples, {probe: ["main", "op_round", fn]})
        w[probe] = got[probe]
        check(total > 0 and got[probe] == total, "probe %s: %.3fs/%.3fs of latency has the chain main -> op_round -> %s%s"
              % (probe, got[probe] / 1e9, total / 1e9, fn, "" if bad is None else " (first bad: %s)" % bad))
    ratio = w["slow"] / max(w["fast"], 1)
    check(1.8 <= ratio <= 2.2, "latency slow_op/fast_op = %.2f (want about 2: 20ms vs 2 x 5ms)" % ratio)
    busy = (w["slow"] + w["fast"]) / 1e9
    check(0.6 * secs <= busy <= LATENCY_SLACK * secs, "slow_op + fast_op latency %.2fs of a %ds recording (want most of it)" % (busy, secs))


def verify_usdt(out, secs):
    print("[USDT] usdt_demo: probes from <sys/sdt.h>, with a semaphore (two sites) and without")

    def samples(name, probe):
        return [(fr[2:], v) for fr, v in load(os.path.join(out, name + ".folded"))
                if root_ok(fr, ["[probe:%s]" % probe, "usdt_demo"])]

    w, total, bad = chain_weights(samples("usdt-req-count", "req__start"),
                                  {"slow": ["main", "serve", "handle_slow"], "fast": ["main", "serve", "handle_fast"]})
    check(total > 0 and w["slow"] + w["fast"] == total,
          "req__start (semaphore, 2 sites): %d/%d events have the chain main -> serve -> handle_{slow,fast}%s"
          % (w["slow"] + w["fast"], total, "" if bad is None else " (first bad: %s)" % bad))
    ratio = w["fast"] / max(w["slow"], 1)
    check(abs(ratio - 2) / 2 < 0.05, "req__start: handle_fast/handle_slow = %.3f (want 2)" % ratio)

    w, total, bad = chain_weights(samples("usdt-tick-count", "tick"),
                                  {"a": ["main", "emit", "emit_a", "plain_tick"], "b": ["main", "emit", "emit_b", "plain_tick"]})
    check(total > 0 and w["a"] + w["b"] == total,
          "tick (no semaphore): %d/%d events have the chain main -> emit -> emit_{a,b} -> plain_tick%s"
          % (w["a"] + w["b"], total, "" if bad is None else " (first bad: %s)" % bad))
    ratio = w["a"] / max(w["b"], 1)
    check(abs(ratio - 2) / 2 < 0.05, "tick: emit_a/emit_b = %.3f (want 2)" % ratio)

    w, total, bad = chain_weights(samples("usdt-latency", "req"),
                                  {"slow": ["main", "serve", "handle_slow"], "fast": ["main", "serve", "handle_fast"]})
    check(total > 0 and w["slow"] + w["fast"] == total,
          "req__start -> req__done: %.3fs/%.3fs of latency has the chain main -> serve -> handle_{slow,fast}%s"
          % ((w["slow"] + w["fast"]) / 1e9, total / 1e9, "" if bad is None else " (first bad: %s)" % bad))
    ratio = w["slow"] / max(w["fast"], 1)
    check(1.8 <= ratio <= 2.2, "latency handle_slow/handle_fast = %.2f (want about 2: 20ms vs 2 x 5ms)" % ratio)
    busy = total / 1e9
    check(0.6 * secs <= busy <= LATENCY_SLACK * secs, "request latency %.2fs of a %ds recording (want most of it)" % (busy, secs))


def main():
    out, secs = sys.argv[1], int(sys.argv[2])
    for fn in (verify_oncpu, verify_offcpu, verify_wakeup, verify_offwake,
               verify_wakepair_wakeup, verify_wakepair_offwake,
               verify_pagefault_minor, verify_pagefault_major,
               verify_mutex_wakeup, verify_mutex_offwake, verify_debuginfo, verify_leaf, verify_comm_modes,
               verify_cpp, verify_jit, verify_probe, verify_usdt):
        try:
            fn(out, secs)
        except FileNotFoundError as e:
            check(False, "missing output: %s" % e.filename)
    print("\n%s: %d failure(s)" % ("FAILED" if failures else "ALL PASSED", failures))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
