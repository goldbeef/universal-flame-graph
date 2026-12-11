# ufg — a universal flame graph generator: design

> Status: draft v0.1 · 2026-12-05
> Stack: Go + cilium/ebpf (BPF programs in C, CO-RE, embedded with bpf2go)

---

## 1. Goals and non-goals

### Goals

1. **One binary, five flame graphs**: builtin `oncpu`, `offcpu`, `wakeup`, `offwake` and `pagefault`, with "record → symbolize → render" in one command.
2. **Universal**: the five graphs share one data model, symbolizer and renderer. A new kind of flame graph needs only a BPF program and a thin Go collector.
3. **Low overhead**: aggregate by stack in the kernel; user space reads the maps once at the end instead of receiving every event.
4. **Fits the ecosystem**: export the standard folded format for flamegraph.pl, inferno and speedscope, and read folded files for offline rendering, such as data from BCC or perf.
5. **Easy to deploy**: a single statically linked binary. Thanks to CO-RE, target machines need no compiler or kernel headers.
6. **Extensible to any probe**: users can tie any kprobe, uprobe, tracepoint or perf event to stacks with a declarative ProbeSpec, or describe the problem in natural language and have the recipe library or the optional model planner produce the plan; see §9.

### Non-goals (v1)

- No recording on macOS/Windows, though offline rendering with `ufg render` works everywhere.
- No continuous profiling service (like Parca/Pyroscope); one-off recordings only.
- User stacks are walked by frame pointer by default; `--unwind dwarf` unwinds the stacks of a given process by `.eh_frame` (§7.3). System-wide DWARF unwinding is out of scope.

---

## 2. Architecture

### 2.1 Overview

```
                          ┌──────────── input ───────────┐
   ufg record <builtin>   ufg record -f spec.yaml / --recipe   ufg plan "description"   ufg render -i x.folded
          │                       │                              │                   │
          │                       │                ┌─────────────┴────────────┐      │
          │                       │                │ Planner                  │      │
          │                       │                │  RecipePlanner (keywords)│      │
          │                       │                │  LLMPlanner (optional)   │      │
          │                       │                └─────────────┬────────────┘      │
          │                       ▼                              ▼                   │
          │                  ProbeSpec ◄─────────────────────────┘                   │
          │                       │                                                  │
          │                 Validator + precheck (symbols exist, blacklist, inlining, overhead)
          ▼                       ▼                                                  │
   ┌──────────────── Collector (Go, cilium/ebpf) ────────────────┐                   │
   │ set .rodata → load precompiled BPF → attach → wait → read maps │                │
   └──────────────────────────────┬──────────────────────────────┘                   │
                                  │ RawSample{stack segments[], value}               │
                                  ▼                                                  │
                    Symbolizer (kallsyms / ELF / perf-PID.map)                        │
                                  ▼                                                  │
                    profile.Profile{Type, Unit, Samples[]} ◄────── ReadFolded ───────┘
                                  ▼
                     Render: folded / SVG / pprof
```

### 2.2 Kernel side (all precompiled, CO-RE)

| BPF program | Attach point | Used for |
|---|---|---|
| `sampler.bpf.c` | perf_event (CPU_CLOCK / PAGE_FAULTS) | on-cpu, pagefault |
| `offcpu.bpf.c` | `tp_btf/sched_switch` | off-cpu |
| `wakeup.bpf.c` | `sched_switch` + `sched_waking` | wakeup |
| `offwake.bpf.c` | `sched_switch` + `sched_waking` | offwake |
| `probe.bpf.c` | any kprobe, uprobe, tracepoint, USDT probe or perf event | custom probes (ProbeSpec, §9) |

Shared conventions: the output is always `counts: key → u64`, where the key contains one or more `stack_id`s; stacks live in `stacks` (a STACK_TRACE map); loss counters in `errors`. In user space the only differences are how many stack segments a key has and how they are joined.

### 2.3 User-space modules

| Module | Responsibility |
|---|---|
| `internal/profile` | the common data model (Frame/Sample/Profile), call trees, folded I/O, pprof export |
| `internal/collector` | the Collector interface and registry: five builtin graphs + generic probes |
| `internal/spec` | ProbeSpec parsing (YAML / one-liner), static validation, environment checks and probe listings, overhead estimates (the precheck itself attaches BPF and lives in `internal/collector`) |
| `internal/recipe` | builtin recipes (`internal/recipe/recipes/*.yaml`, go:embed), params, the RecipePlanner (keyword matching) |
| `internal/planner` | the LLMPlanner (optional, M7, OpenAI-compatible), lookup tools, redaction |
| `internal/explain` | explaining flame graphs with a model: summary and prompt |
| `internal/symbolize` | kernel and user symbolization |
| `internal/unwind` | `.eh_frame` parsing into compact unwind rules for `--unwind dwarf` |
| `internal/render` | folded, interactive SVG, palettes by type, differential flame graphs (HTML is on the roadmap) |

### 2.4 Design principles

1. **One model**: every flame graph reduces to "frames from root to leaf + a value". Recording and rendering only meet through `Profile`.
2. **No compilation at run time**: all BPF is precompiled. A ProbeSpec customizes the programs only through `.rodata` parameters and attach points (see §9.3).
3. **Models are optional**: the core does not depend on a model. A model is just one producer of plans, and its output goes through the same checks.

### 2.5 Implementation status (2026-12-07)

- **M1 done**: `internal/profile` (data model, call trees, folded I/O), `internal/render` (interactive SVG: hover, click to zoom, Ctrl-F search; five palettes), kallsyms symbolization, `ufg list` / `ufg render`.
- **M2 done**: the `oncpu` and `offcpu` collectors, `ufg record`, user ELF symbolization, prefetching process mappings every 200ms while recording, lost events by category, `--stack-storage`. Against BCC `profile`, per-process on-CPU shares differ by ≤2 percentage points; against bpftrace, per-process off-CPU shares differ by ≤0.6 points.
- **M3 done**: the `wakeup`, `offwake` and `pagefault` (`--fault all|major|minor`, `--period`) collectors; stripping tracing-machinery frames at the leaf of kernel stacks; the aggregation map scales with `--stack-storage`. Integration tests check known answers:
  - pagefault: touching 5000 new pages counts 5000 for all/minor and 0 for major, and still 5000 with `--period 10` after scaling;
  - wakeup / offwake: in a pipe read/write wakeup chain, `pipeWriter` and `pipe_write` in the waker stack and `pipeReader` in the blocked stack are all tied together correctly, with blocked times matching theory.
- **Stack verification (`test/cdemo/`)**: demos in C, each with fixed call chains and a 2:1 time ratio, cross-compiled, recorded on Linux by `run.sh` and checked stack by stack by `verify.py`. The core rule: every stack containing a demo leaf function must carry the whole user call chain, contiguous and in order, with user frames before kernel frames and the kernel path in order; on the waker side of offwake everything must be reversed. Results:
  - oncpu: 450 samples, 100% complete chains, path ratio 2.10 (perf: 2.09), call chains identical to perf frame by frame (perf inserts the LR on arm64, which repeats the caller once; merged before comparing);
  - offcpu: the user chain followed by `__arm64_sys_nanosleep → hrtimer_nanosleep → do_nanosleep → schedule`, ratio 1.94, 4.88s counted in a 5s window;
  - wakeup: `ufg-reader ← ufg-writer`, waker stack `writer_outer → writer_notify → … → vfs_write → pipe_write → … → try_to_wake_up`, 4.92s counted;
  - offwake: blocked side `reader_outer → reader_inner → … → pipe_read → schedule`, after `--` the whole write path reversed, ending in `ufg-writer`, 4.93s counted;
  - wakeup/offwake pairing (`wakepair_demo`): one reader woken in turn by two wakers; in wakeup the two wakers' stacks never mix, ratio 2.01; in offwake `reader_a_wait` pairs only with `waker_a_notify` and `reader_b_wait` only with `waker_b_notify`, crossed pairs weigh 0;
  - pagefault (`pagefault_demo`): both minor paths 100% complete, ratio 2.00, total identical to `perf stat` (67584); major faults 100% in `major_outer → major_read` (made with unmap + `fadvise(DONTNEED)` + `MADV_RANDOM`), anonymous memory paths 0, total 87844 vs 87912 for perf stat;
  - mutex contention (`mutex_demo`, through real glibc `pthread_mutex_lock/unlock`): in wakeup `mx-waiter ← mx-holder`, waker stacks `hold_x → holder_unlock_x → (libc) → __arm64_sys_futex → futex_wake → wake_up_q → try_to_wake_up`, the two unlock sites 1.98; offwake blocked side `waiter_lock → pthread_mutex_lock → (libc) → futex_wait → futex_wait_queue → schedule`, both sides 100% complete;
  - leaves without frame records (`leaf_demo`, naked functions): on-CPU and off-CPU both restore `main → *_outer → *_mid → naked_*`, where the version before the fix lacked `*_mid`; the other demos' leaves have frame records, and their chains are checked for repeated frames;
  - debug files (`oncpu_demo_stripped`): oncpu_demo stripped, with symbols only in `.debug/oncpu_demo_stripped.debug`; ufg restores 100% complete chains through `.gnu_debuglink`; in the control run with the debug file moved away, every sample shows only `[oncpu_demo_stripped]`.
- All of the above verified on Ubuntu 22.04 / kernel 6.8 / arm64; for x86_64 see "x86_64" below.
- **Known limits**: short-lived processes that exit before being prefetched cannot be symbolized (to be solved with exec/exit hooks in v2); with frequent process creation the stack table sees more collisions, which `--stack-storage` eases.
- **Debug files**: stripped binaries get debug files by build-id / `.gnu_debuglink`, whose symbol tables are merged (§5.3). Unit tests with the samples in `internal/symbolize/testdata/debuginfo/` cover every lookup location and rejection on CRC or build-id mismatch; for the integration check see `oncpu_demo_stripped` above.
- **Leaf functions without frame records (arm64)**: when a leaf function has no frame record, its caller's return address is only in the LR, and a frame-pointer walk alone loses the leaf's direct caller (such as the former in `__pthread_mutex_unlock_usercnt → __lll_lock_wake`). BPF records the user LR through `bpf_task_pt_regs` (`stack_key.user_lr`), and user space inserts that frame (`insertLeafCaller`) when "LR ≠ the second frame of the stack, LR is not inside the leaf function, and LR resolves", so there are no repeated frames as with perf. Needs 5.15+ (skipped automatically on older kernels). x86_64 has no link register and the return address is at the top of the stack: BPF reads the user `[sp]` and takes it as a candidate only when a call instruction directly precedes it (`E8 rel32`, or the various `FF /2` indirect calls), then hands it to the same `insertLeafCaller`. In the middle of a function, `[sp]` is mostly locals or saved registers, which the call instruction check keeps out.
- **M4 done** (interactive HTML and snapshots before process exit moved to the roadmap, see §11):
  - Done: C++ / Rust demangling (`--demangle short|full|none`); JIT symbols (`/tmp/perf-<pid>.map`). C demo checks: `cpp_demo` gives `main → ufg::Engine::run_a → ufg::Worker<2>::spin` by default and `ufg::Engine::run_a(long)` with parameters under `--demangle full`, with no mangled names left; `jit_demo` generates two identical pieces of code in an anonymous mapping, told apart by the perf map as `jit_spin_a` / `jit_spin_b` (about 2:1), JIT frames marked `_[j]`, and their caller `jit_call` restored from the LR.
- **M5 done**: custom probes (§9). `internal/spec` (YAML and one-liner parsing of ProbeSpecs, static validation, environment checks, overhead estimates), `bpf/probe.bpf.c` (kprobe/kretprobe, uprobe/uretprobe, tracepoint; count / latency / arg / retval / field), `ufg record -f spec.yaml` and `ufg record <probe point> --value …`, `ufg probe ls kernel|tracepoint|user`. Checks:
  - Go integration tests (`TestProbe*`): the test thread writes 1000 bytes to /dev/null 20 times; the tracepoint and kprobe counts are exactly 20 under `probeWrite`, and `kprobe:vfs_write` arg3, `kretprobe:vfs_write` retval and the `count` field of `sys_enter_write` are all exactly 20000; `sampling.every 5` still gives 20 after scaling; min / max filters are right at the boundaries, inclusive and exclusive. Latency: 5 nanosleeps of 50ms, with `hrtimer_nanosleep` kprobe+kretprobe and the `sys_enter/exit_nanosleep` tracepoints in one spec, each counting about 254ms. The precheck's measured rate matches the workload (about 820 per second); system-wide recording does not record ufg itself.
  - C demo (`probe_demo`, through real glibc malloc): the one-liner `uprobe:libc:malloc` counts alloc_big : alloc_small at exactly 1 : 4, and `--value arg1` bytes at exactly 4 : 1, 100% with `main → alloc_round → alloc_{big,small} → malloc` (malloc's direct caller restored from the return address at entry); two uprobe/uretprobe pairs in a YAML spec give a latency ratio of 1.88 (theory 2 : 1; fast_op's fixed overhead weighs more), both chains 100% complete.
- **USDT (count / latency) done**: `usdt:PATH:PROVIDER:NAME`, `ufg probe ls usdt`. Unit tests check the parse independently with `internal/spec/testdata/usdt/` (built with the real `<sys/sdt.h>`: a probe with a semaphore expanded in two places and one without): every location is a `nop` in the file, inside the function that uses it, and the semaphore points at a variable in the `.probes` section. C demo (`usdt_demo`): `req__start` with a semaphore and two locations counts handle_fast : handle_slow = 2.02, `tick` without a semaphore 2.000, both 100% complete; latency `req__start → req__done` 1.86 (theory 2 : 1), 3.92s counted in 4s.
- **M6 done**: the recipe library (§9.4). Three prerequisites: `perf:` probes, pairing by value (`match`), and recipe `requires`. Checks:
  - `perf:` probes (`TestProbePerf`): `perf:sw:page-faults` gives exactly 5000 under `touchPages` (as the builtin pagefault graph, and still 5000 with `sampling.every 10` after scaling), major 0; `perf:sw:cpu-clock` at 199 Hz × 600ms takes 119 samples. Against the builtin graphs on the C demos: `pagefault_demo` has the same ratios for both minor paths and the major path, and `oncpu_demo` gives 196 / 97 (builtin oncpu: 195 / 98).
  - `match` (`TestProbeMatch`): thread A does `write(fd, K)`, thread B `read(fd, K)` 20ms later; entries and exits paired by `[fd, count]` or `count` count 215.9ms over 10 rounds (theory 200ms plus scheduling delay); the same spec paired by thread gives 0. On a real block device, `dd oflag=direct` requests paired by `[dev, sector]` record their latency under `dd`'s submission stack, some issued by kworker (see the recipe's limits).
  - Recipes (`internal/recipe`): all 15 recipes fill in with default params and pass the checks; string params cannot change the spec with quotes, newlines or braces; the planner's 27 "description → recipe" cases all hit (including descriptions that should give several candidates or none). Integration tests (`recipe_linux_test.go`) check values on known workloads: syscall-latency (10 × 20ms nanosleep, 209-216ms), futex-wait (10 × 20ms timed waits, 214ms), context-switches (50 sleeps, exactly 50), mmap-growth (20 × 3MB, exactly 62914560 bytes), page-faults (5000, still 5000 with every 10), cpu (116 samples); fsync-latency and block-io-latency only check "non-zero and within the run time" and the `min` filter; cache-misses gives a clear error in VMs without hardware counters. In the C demo, `--recipe malloc-bytes` replaces the one-liner `--value arg1` with the ratio still exactly 4 : 1.
  - tcp-retransmit: with a temporary `tc qdisc … netem loss 5%` on the VM's `lo` and a 4-second TCP transfer over loopback in Python, recording system-wide with the recipe, the count matched the RetransSegs increase in `/proc/net/snmp` over the same period exactly (131 / 131 and 320 / 320 in two runs); in the second run 308 kernel stacks went through `tcp_ack` (fast retransmit / RACK) and 12 through `tcp_retransmit_timer` (timeout). About half the events happened in softirq with swapper as the current task, as the recipe's description says. netem was removed afterwards. This test changes the network configuration and is not automated.
  - direct-reclaim: rather than creating whole-machine memory pressure (which may trigger the OOM killer and kill sshd), dd wrote a 256MB buffered file in a temporary cgroup (`memory.max=64M`), so only that cgroup was under pressure. All reclaim stalls (22.4ms) were recorded under the `memcg` probe and `dd → write → ext4_buffered_write_iter → generic_perform_write → …`, with whole-machine direct reclaim 0; a one-liner count of `mm_vmscan_memcg_reclaim_begin` gave 1806, exactly the `max` count in the cgroup's `memory.events` (1806). The cgroup and file were removed afterwards. Whole-machine direct reclaim (the `direct` probe) was not tested here.
  - Whole-machine direct reclaim (arm64 VM, 6.8, 3.8GB of memory, no swap): holding 2.4GB of anonymous memory, then 4 processes repeatedly allocating and filling 300MB while reading a large file, for about 8 seconds; the recipe recorded 5 `direct` stalls, matching both the allocstall increase in `/proc/vmstat` and the number of `mm_vmscan_direct_reclaim_begin` events in tracefs (5). With a single large allocation kswapd keeps up and there is almost no direct reclaim.
  - Entries and exits of different types (arm64 VM, paired by thread): `kprobe:hrtimer_nanosleep → tracepoint:syscalls:sys_exit_clock_nanosleep` and `tracepoint:syscalls:sys_enter_clock_nanosleep → kretprobe:hrtimer_nanosleep` both recorded 1075ms over 100 × 10ms `clock_nanosleep`. A user entry with a kernel exit is rejected by the checks. On x86_64 (kernel 7.0) the same test gave 1011ms for both pairs.
  - **A repeated leaf frame in tracepoint kernel stacks**: perf_fetch_caller_regs sets the pc to perf_trace_*'s return address, and the walk starts at perf_trace_*'s frame, so the leaf has two identical addresses (`try_to_free_pages` twice on arm64). A leaf's pc can never equal the return address in its caller's frame, so when the two leafmost kernel addresses are equal, one is dropped (`dropRepeatedLeaf`); rerun after the fix, the leaf no longer repeats. On x86_64 the kernel leaf of `sched:sched_process_exec` is `exec_binprm` without a repeat (20 runs of `/bin/true` gave 20).
  - Hardware perf events: neither the arm64 VM nor the x86 t3.nano has a PMU (no `cpu` under `/sys/bus/event_source/devices`); the `cache-misses` recipe fails at attach time and says VMs usually lack hardware counters. Values with a PMU are not verified yet.
- **x86_64**: the full `make vm-test` (`UFG_VM_LOGIN=x86.txt`) on Ubuntu 24.04 on AWS (kernel 7.0, 2 cores, 412MB of memory): the Go integration tests (collector, symbolize, recipe) and the C demo stack checks all pass; rerun on the arm64 VM after the fixes, also all passing. Problems found on the first run and how they were handled:
  - **`-d` counted load time as recording time**: loading BPF took about 0.7s on this machine, so `-d 3s` recorded only about 2.3s (20% fewer page faults than perf stat). `collector.Record` now starts timing once the probes are attached; after the fix the fault total equals perf stat's exactly (3840). Test workloads now wait for `Start` to return instead of a fixed few hundred milliseconds.
  - **Lost leaf callers on x86**: JIT code (no frame records) lost `jit_call`, and USDT probes placed before the prologue (shrink-wrapping) lost `serve`. Restored by the `[sp]` + call instruction check above, after which the JIT, USDT and `leaf_demo` (first run on x86) chains are all 100% complete, with ratios 2.09 and 2.03.
  - **Syscall entry tracepoints miss events on kernel 7.0**: `sys_enter_write` and the like have fields that copy user buffer contents (`__data_loc char[] __buf_val`), and BPF programs see only a small part of their events. With one lseek and one write per round in the same loop: `sys_enter_lseek` 208, `sys_exit_write` 209, `sys_enter_write` only 2-11. The fields themselves read correctly (count is 1000 every time). The environment check warns about such tracepoints and suggests `sys_exit_*`, `raw_syscalls:sys_enter` or a kprobe; the tests now use the `ret` field of `sys_exit_write`, and the pairing-by-value test pairs `flock(fd, LOCK_SH)` → `fcntl(fd, F_GETFD)` by `[fd, cmd]`.
  - **`vfs_fsync_range` inlined**: on kernel 7.0 `vfs_fsync` inlines `vfs_fsync_range`, so fsync no longer passes its entry (kprobe count 0, while `do_fsync` and `sys_enter_fsync` both gave 37). The fsync-latency recipe now uses two tracepoint probes, `sys_enter/exit_fsync` and `sys_enter/exit_fdatasync`, and no longer covers msync and sync_file_range.
  - **Anonymous pipe functions renamed since kernel 6.16**: `pipe_write` / `pipe_read` became `anon_pipe_write` / `anon_pipe_read`; verify.py matches both by suffix.
  - **The time of multi-probe specs may slightly exceed `-d`**: probes load in order, and the first one records while the rest are still loading (about 0.5s on a slow machine); verify.py's upper bound is relaxed to 1.15×.
- **M7 done** (the model planner, §9.5): `internal/planner`, OpenAI's Chat Completions API (tool calling), `ufg plan --llm cloud`. Checks:
  - Unit tests with a fake OpenAI server (`httptest`) replying from a script: the normal flow (look up recipes, look up tracepoints and field formats, submit), a spec rejected twice and then fixed (a field that is not an integer; a function that does not exist, with "did you mean"), giving up after 3 failures in a row, reminding once when the model calls no tool and then handing its explanation to the user, the call limit, HTTP 401; redaction: `/home/alice/` in the process library list sent becomes `/home/$USER/`, non-file mappings such as `[heap]` are not sent, uprobe paths the model writes with placeholders are restored before checking, and rejection errors contain no real user name either; saved plan files read back with `spec.Parse`.
  - End to end (arm64 VM, fake OpenAI server): `ufg plan --llm cloud --pid N --run --yes` goes through "no recipe → three model calls → checks pass → plan saved → attach and record", with tools returning real data from the VM (`syscalls:sys_*_fsync`, the fields of `sys_enter_fsync`), recording the fsync stacks of a Python process.
  - Real calls (arm64 VM, `gpt-5`): "a process opens files often; which code opens them, and how many times each", 3 calls, 5505 + 2936 tokens. The model chose `sys_exit_openat` rather than `sys_enter_openat`, which misses events (the reminder in the system prompt worked), and also attached three open-like tracepoints that stayed at 0; 852 opens recorded in 3 seconds, matching the workload (about 290 per second). The evaluation set (§12 item 7) has not been run yet.
  - The M6 recipe matching was fixed along the way: generic words alone ("stall", "slow", "latency") no longer pick a recipe (before, "数据库提交时偶尔卡顿", "database commits sometimes stall", picked the memory reclaim recipe through 卡顿, "stall"), and such words score half.
- **Not written**: USDT arguments; the evaluation set. Local models: `--llm cloud` with `OPENAI_BASE_URL` pointing at a local compatible server (Ollama, vLLM, ...), no key needed, the model picked automatically; there is no separate `local` value.

---

## 3. The common data model

### 3.1 Kernel keys

```c
struct stack_key {            // one "thread + stacks" segment
    __u32 tgid, tid;
    __s32 user_stack_id;      // <0: no user stack
    __s32 kern_stack_id;      // <0: no kernel stack
    char  comm[16];           // thread name
    char  pcomm[16];          // process name (group_leader->comm, read in the kernel, so short-lived processes have it too)
    __u64 user_lr;            // user LR, to restore the caller of leaves without frame records (§2.5)
    __u64 user_hash;          // with --unwind dwarf: the key of the stack in ustacks (§7.3)
};
```

| Type | counts key | value |
|---|---|---|
| oncpu / pagefault | `stack_key` | hits |
| offcpu | `stack_key` (the blocked thread) | blocked nanoseconds |
| wakeup | `{stack_key waker; char target_comm[16]; char target_pcomm[16]}` | the wakee's blocked nanoseconds |
| offwake | `{stack_key target; stack_key waker}` | blocked nanoseconds |

The Go side decodes with structs of the same layout rather than bpf2go's generated type names, so the four programs share one reading path.

### 3.2 The user-space model (`internal/profile`)

```go
type Frame   struct { Name string; Kind FrameKind; Role Role }
type Sample  struct { Stack []Frame /* root → leaf */; Value uint64 }
type Profile struct { Type string; Unit Unit; Samples []Sample; Meta map[string]string; Lost uint64 }
```

- `FrameKind`: `User` / `Kernel` / `JIT` / `Process` (synthetic process name frames) / `Separator` (`--`) / `Unknown`.
- `Role`: `Primary` / `Waker`. One stack of the off-wake graph has both roles, and the renderer picks palettes by role.
- `Unit`: `samples` / `ns` / `faults`, which tooltips and titles format by.

### 3.3 Joining segments

Each stack segment expands from root to leaf:

```
[process] ; [thread] ; user[n-1] … user[0] ; kern[m-1] … kern[0]
```

`--comm` decides the process / thread frames at the root:

| `--comm` | Root | Use |
|---|---|---|
| `both` (default) | process → thread; only the process when they are equal (single-threaded programs, main threads) | shares by process first, the roles of threads when expanded |
| `process` | the process name only | a system-wide overview |
| `thread` | the thread name only | the same as BCC / perf folded output, for comparison |

With thread names only, multi-threaded programs scatter into dozens of boxes at the root (Java's `GC Thread#0..7`, `C2 CompilerThre`, ...) and the share of the whole process is lost; with process names only, the roles of threads are invisible. The default two levels give both, without affecting single-threaded programs. Note that the "process name" is the comm of the thread group leader, so when the main thread renames itself with `pthread_setname_np`, the process name changes too. Numbered thread names (`GC Thread#0..7`) are not merged for now, to avoid merging threads that should stay apart.

The kernel returns IP arrays leaf first, so they are reversed. User stacks come before kernel stacks, since syscalls enter the kernel from user space.

| Type | Frames of one sample |
|---|---|
| oncpu / offcpu / pagefault | `seg(self)` |
| wakeup | the wakee's process/thread frames → `seg(waker)` |
| offwake | `seg(target)` → `--` → `reverse(seg(waker))` |

offwake uses the classic layout of Brendan Gregg's offwaketime: the waker's stack is stacked upside down on top of the blocked stack, the two leaves meeting at `--`. The bottom half answers "what is it waiting for", the top half "who ended the wait, and from which path".

### 3.4 The folded format and annotations

The output format is `a;b;c 123`, following flamegraph.pl's suffix conventions with one extension:

| Suffix | Meaning |
|---|---|
| `_[k]` | kernel frame |
| `_[j]` | JIT frame |
| `_[w]` | the waker side (this project's extension) |

When reading, frames after `--` are taken as the waker side, so the output of BCC's `offwaketime -f` is colored correctly without annotations.

---

## 4. The five flame graphs

### 4.1 On-CPU

| | Design |
|---|---|
| Question | Which code paths does the CPU time go to |
| Attach point | a `PERF_TYPE_SOFTWARE / PERF_COUNT_SW_CPU_CLOCK` event per online CPU, sampled by frequency, with `sampler.bpf.c` attached through `PERF_EVENT_IOC_SET_BPF` |
| key / value | `stack_key` → hits |
| Defaults | `-F 99`. 99 rather than 100, to avoid sampling in lockstep with periodic tasks |
| Filters | `-p/-t`, `--user-only/--kernel-only`, `--include-idle` (the idle task, tid 0, is dropped by default) |
| Palette | `hot`: red-yellow for user space, orange for the kernel |
| Notes | uses the software clock, so it works in VMs and containers; hardware cycles are on the roadmap |

### 4.2 Off-CPU

| | Design |
|---|---|
| Question | What threads wait for while off the CPU: locks, I/O, sleep, scheduling delay |
| Attach point | `tp_btf/sched_switch` |
| Algorithm | When it fires, `current == prev`. (1) When prev leaves the CPU, take its stack in its own context and record `start[prev.tid] = {ts, key}`. (2) When next comes on the CPU, take `start[next.tid]` and add `now - ts` |
| key / value | `stack_key` → nanoseconds |
| Filters | `--state R,S,D` (all three by default; `R` means preempted, which reflects CPU contention), `--min-block 1us`, `--max-block` |
| Palette | `io`: blues |
| Pitfalls | (1) The stack must be taken when prev leaves; when next comes on, current has already changed. (2) Since 5.14 `task_struct::state` is renamed `__state`, handled with CO-RE's `bpf_core_field_exists`. (3) The overhead is proportional to the scheduling rate, which can reach hundreds of thousands per second on a busy machine; the docs should say so |

### 4.3 Wakeup

| | Design |
|---|---|
| Question | Who woke the thread I care about, and from which code path |
| Attach point | `tp_btf/sched_switch` (records when the wakee starts blocking) + `tp_btf/sched_waking` (takes the stack in the waker's context) |
| Why sched_waking | It fires at the entry of `try_to_wake_up`, in the waker's context. `sched_wakeup` may run on the target CPU for remote wakeups (ttwu_queue), where current is no longer the real waker |
| key / value | `{waker stack_key, target_comm, target_pcomm}` → the wakee's blocked nanoseconds |
| Filter semantics | `-p/-t/--state` apply to the **wakee**; wakers are not filtered, since they may be any task interrupted in interrupt context |
| Frame order | the wakee's process/thread frames → the waker's process/thread frames → the waker's stack (root → leaf, `try_to_wake_up` at the top) |
| Palette | `wakeup`: cyans |
| Direction | As in the other graphs: entry points at the bottom, leaves at the top. Waker stacks merge from their entry points, answering "which code of the waker is waking me", which is where a fix eventually goes. Waker stacks are not turned leaf first: that would merge them by wakeup mechanism first (`futex_wake`, `pipe_write`, timer interrupts, ...), a view the offwake graph already gives (its waker side is exactly leaf first, and carries the blocked stack). For an upside-down icicle view use `--inverted` |

### 4.4 Off-Wake

| | Design |
|---|---|
| Question | Off-cpu and wakeup in one graph: the blocking path and the path that ended the block |
| Attach point | as wakeup, plus a `wakers` map |
| Algorithm | prev blocks: `start[tid] = {ts, blocked stack}`, clearing any stale `wakers[tid]`. sched_waking(p): if p is in start, `wakers[p] = waker stack`. next resumes: combine `{blocked stack, waker stack}` and add the blocked time |
| No waker | e.g. after preemption, which does not go through ttwu. The waker stack id is then -1, and the graph shows only the blocked stack and `--` |
| key / value | `{target stack_key, waker stack_key}` → nanoseconds (an 80-byte key) |
| Palette | `offwake`: blue lower half, gray `--`, cyan upper half |
| Limits | Only **one level** of wakers. Chains where A is woken by B while B waits for C (chain graphs) are on the roadmap |

### 4.5 Page Fault

| | Design |
|---|---|
| Question | Which code paths touch new memory, causing RSS growth or major faults |
| Attach point | reuses `sampler.bpf.c` with the perf event `PERF_COUNT_SW_PAGE_FAULTS`; `--fault=major` and `--fault=minor` use `_MAJ` / `_MIN` |
| Why not `exceptions:page_fault_user` | that tracepoint exists only on x86; the software perf events exist on every architecture |
| key / value | `stack_key` → hits × sampling period |
| Defaults | `--period 1`, recording every fault. Raise it during fault storms to cut overhead |
| Palette | `mem`: greens |

### 4.6 Summary

| Type | Attach point | BPF program | Unit | Palette |
|---|---|---|---|---|
| oncpu | perf SW CPU_CLOCK | sampler | samples | hot |
| offcpu | tp_btf/sched_switch | offcpu | ns | io |
| wakeup | sched_switch + sched_waking | wakeup | ns | wakeup |
| offwake | sched_switch + sched_waking | offwake | ns | offwake |
| pagefault | perf SW PAGE_FAULTS | sampler | faults | mem |

### 4.7 Example: making and reading graphs with the C demos

The demos in `test/cdemo/` have fixed call chains and known ratios, which makes them good for learning what each graph looks like (the demos and their verification results are in §2.5).

**Making them**

```bash
make cdemo build-linux                         # on a Mac: cross-compile the demos and ufg
# on Linux (root): record all 19 folded files into out/ and check them one by one
./run.sh ../ufg-linux-arm64 5
# anywhere: render a folded file as SVG (test/cdemo/render.sh renders them all)
ufg render --type offwake -o wakepair-offwake.svg out/wakepair-offwake.folded
open *.svg                                     # macOS: view in the browser
```

`test/cdemo/README.md` describes every graph of the demos, with the numbers of a recorded run. The same five builtin graphs have Java demos in `test/javademo` (JIT frames through the perf map), Go demos in `test/godemo` (`make godemo`; goroutine stacks, and why goroutines that block in the Go scheduler do not show in off-CPU graphs), Python demos in `test/pydemo` (`python -X perf`; the GIL) and TypeScript demos in `test/tsdemo` (Node's `--perf-basic-prof`; V8's compilation tiers), each with its own README, checks and SVGs. The SVGs are interactive: click a box to zoom into it, click `all` to reset; `Ctrl-F` or the search at the top right highlights functions by name.

**What each graph looks like**

| File | Demo | What you see |
|---|---|---|
| `oncpu.svg` | `oncpu_demo` | two towers, `path_a` / `path_b`, about 2:1 wide; each tower reads bottom-up `oncpu_demo → _start → __libc_start_main → main → path_x_outer → path_x_middle → path_x_leaf` |
| `offcpu.svg` | `offcpu_demo` | two sleep paths, about 2:1 wide; above the user frame `sleep_x_inner` the kernel path `__arm64_sys_nanosleep → hrtimer_nanosleep → do_nanosleep → schedule` |
| `wakeup.svg`<br>`wakepair-wakeup.svg` | `wake_demo`<br>`wakepair_demo` | at the bottom the wakee's process and thread names (`wake_demo;ufg-reader`), above them the waker's process name, thread name and stack: `writer_notify → … → pipe_write → … → try_to_wake_up`; in wakepair the towers of `pr-waker-a` and `pr-waker-b` are about 2:1 and never mix |
| `offwake.svg`<br>`wakepair-offwake.svg` | `wake_demo`<br>`wakepair_demo` | the blue lower half is the blocked side (`reader_x_wait → … → pipe_read → schedule`), the gray `--` in the middle separates, the cyan upper half is the reversed waker side (`try_to_wake_up` at the bottom, the waker's thread and process names at the top); above `reader_a_wait` there is only `pr-waker-a`, above `reader_b_wait` only `pr-waker-b` |
| `pagefault-minor.svg` | `pagefault_demo` | faults land in `minor_a_touch` / `minor_b_touch`, 2:1 wide |
| `pagefault-major.svg` | `pagefault_demo` | a single tower `main → major_outer → major_read`; the anonymous memory paths do not appear |
| `mutex-wakeup.svg`<br>`mutex-offwake.svg` | `mutex_demo` | the wakers are `pthread_mutex_unlock → futex_wake` in `holder_unlock_a/b`, about 2:1; the offwake blocked side is `waiter_lock → pthread_mutex_lock → futex_wait → schedule`. libc internals show as `[libc.so.6]`, or as real function names once `libc6-dbg` is installed |
| `leaf-oncpu.svg`<br>`leaf-offcpu.svg` | `leaf_demo` | the leaves `naked_spin` / `naked_nanosleep` have no frame records, yet the graph still shows the whole `main → *_outer → *_mid → naked_*` (`*_mid` restored from the LR) |
| `cpp.svg`<br>`cpp-full.svg` | `cpp_demo` | readable C++ names `ufg::Engine::run_a → ufg::Worker<2>::spin`; with `--demangle full` the parameters `(long)` too |
| `jit.svg` | `jit_demo` | JIT frames `jit_spin_a` / `jit_spin_b` (2:1) at the top, named from `/tmp/perf-<pid>.map` |
| `oncpu-stripped.svg`<br>`oncpu-stripped-nodebug.svg` | `oncpu_demo_stripped` | the first is identical to `oncpu.svg` (symbols from the debug file); the second, with the debug file moved away, is the control: every demo function becomes `[oncpu_demo_stripped]` |

**Two things easy to misread** (in `wakepair-offwake.svg`; neither is a bug):

- **There are towers other than the reader's**: recording by process (`-p`) shows the blocking of every thread in the process. For example, `pr-waker-a` is woken by a timer interrupt after each `sleep 60ms`, so its tower has the blocked side `waker_a_outer → nanosleep → schedule` and the hrtimer interrupt path on the waker side. The total is therefore about "threads × recording time" (3 threads × 5 seconds ≈ 14.8 seconds), not 5 seconds.
- **The waker comm is `swapper/N`**: the wakeup happened in interrupt context on an idle CPU, where the current task is that CPU's idle task, which the kernel names `swapper/N`; so the name is right.

---

## 5. Go modules

### 5.1 The Collector interface

```go
type Options struct {
    PID, TID       uint32
    Duration       time.Duration
    UserStacks     bool
    KernelStacks   bool
    IncludeIdle    bool
    Frequency      uint64        // oncpu
    Period         uint64        // pagefault
    Fault          string        // all|major|minor
    StateMask      uint32        // offcpu/wakeup/offwake
    MinBlock       time.Duration
    MaxBlock       time.Duration
}

type Collector interface {
    Type() profile.Type
    Start(opts Options) error                               // load and attach
    Collect(sym symbolize.Symbolizer) (*profile.Profile, error) // read maps, symbolize, assemble
    Close() error
}

func Register(name string, f func() Collector)
func New(name string) (Collector, error)
```

- `collector_linux.go`: the five implementations. `collector_other.go`: returns "only supported on Linux" on other platforms.
- Three shared helpers: `openPerfEvents(attr, cpus)`, `attachTracing(prog)`, `readStack(stacks, id)`.
- Maps are always read with `Map.Iterate()`; stacks come from `stacks.Lookup(id, &[127]uint64{})`, cut at the first 0.
- `errors` (a per-CPU array) is read, summed and stored in `Profile.Lost`. When it is non-zero, the user is told to enlarge the maps.

### 5.2 Loading and configuration

- bpf2go generates a `loadXxx()` per `.bpf.c`, giving a `CollectionSpec`.
- Filter parameters go into `.rodata`: `spec.Variables["targ_tgid"].Set(...)`. The verifier treats them as constants and prunes dead branches, so filtering costs almost nothing.
- `-p PID,PID,...`: the first pid is `targ_tgid`; the others go into the hash map `targ_tgids` (at most 1024), looked up only when `targ_more` is set and the task is not the first pid. A fixed list: processes started later (a child forked during the recording) are not added.
- Everything is accessed by name: `coll.Maps["counts"|"stacks"|"errors"]` and `coll.Programs[...]`.

### 5.3 Symbolization (`internal/symbolize`)

```go
type Symbolizer interface {
    Kernel(ip uint64) profile.Frame
    User(tgid uint32, ip uint64) profile.Frame
}
```

| Source | Approach |
|---|---|
| Kernel | parse `/proc/kallsyms`, sort, binary search; module symbols `[mod]` included |
| User ELF | find the mapping in `/proc/<pid>/maps`; open the ELF through `/proc/<pid>/root/<path>`, so binaries inside containers are readable; convert file offsets to vaddrs through PT_LOAD; binary search in `.symtab` and `.dynsym`; cache by build-id |
| Debug info | when a file has no `.symtab` (stripped), find the separate debug file and merge its `.symtab`, with GDB's rules: first by build-id at `<debug-dir>/.build-id/xx/yyyy.debug` (checking the build-id in the file), then by `.gnu_debuglink` at `<binary dir>/<name>`, `<binary dir>/.debug/<name>`, `<debug-dir>/<binary dir>/<name>` (checking the CRC32). Each path is tried under `/proc/<pid>/root` first, then on the host. `debug-dir` defaults to `/usr/lib/debug` and is set with `--debug-dir`. On Ubuntu, installing `libc6-dbg` and other `*-dbg`/`*-dbgsym` packages restores libc's internal function names. Only local files are used: no debuginfod, no package installs (see below). User instructions: README "Symbols and debug files" |
| Aliases at one address | One address often has several names (glibc's `read` / `__libc_read` / `__GI___libc_read`); one is chosen by fixed rules, independent of the order symbols are read: sized first → glibc internal aliases `__GI_`/`__EI_` excluded → fewer leading underscores → GLOBAL > WEAK > LOCAL → shorter names → lexical order. The underscore rule comes before the binding rule, so `read` is shown rather than `__libc_read` (perf compares binding first and often shows the latter) |
| JIT | when an address falls in an anonymous mapping (including `[anon:…]`) or a memfd mapping (`/memfd:…`, where .NET 7+ keeps its code for W^X double mapping), read the perf map (Java's perf-map-agent, Node's `--perf-basic-prof`, .NET's `DOTNET_PerfMapEnabled`, ...), with frame kind JIT (`_[j]` in folded). The file name uses the process's pid in its own PID namespace (NSpid in `/proc/<pid>/status`), looked up under `/proc/<pid>/root/tmp/` first, then in the host's `/tmp/`. As perf does, only files owned by the process's user or root are accepted (`/tmp` is world-writable, so others could forge them), with limits on file size and name length. When an address misses and the file has been updated it is read again, since JITs keep appending; prefetching reads it too |
| C++/Rust | `github.com/ianlancetaylor/demangle` restores Itanium C++ (`_Z…`) and Rust (legacy and v0) symbols, for both ELF and JIT names. `--demangle short` (the default) drops parameter lists and suffixes such as `[clone .cold]`: flame graph boxes rarely have room for parameters, and clones of one function should merge; `full` keeps whole signatures, to tell overloads apart; `none` keeps the raw symbols. The hash at the end of legacy Rust symbols is always removed |
| Failure | `[<file name>]` (e.g. `[nginx]`) when the address is in a known mapping but no symbol covers it; `[unknown]` when no mapping covers it. Both have frame kind Unknown and are drawn gray |

**Lua** (`bpf/lua.h`, `internal/lua`, `internal/collector/lua_linux.go`). PUC Lua 5.4 is a pure interpreter with no perf map: every Lua function runs inside `luaV_execute`, so native stacks show only that. The Lua call chain exists only in the interpreter's data, so it is read at sample time:
- **Finding the state.** The tracker scans `/proc` every 250ms (only the target with `-p`) and detects Lua 5.4 executables by `lua_ident`. The standalone interpreter keeps its `lua_State` in the static `globalL`, so the symbol table is needed (Ubuntu's `lua5.x` are stripped and have no debug packages; a Lua built from source keeps it). Struct offsets come from the file's DWARF, else the 5.4 LP64 defaults, which a test checks against a real build. User space reads `L` from `globalL` (set once at startup) and stores it with the offsets in `lua_procs`.
- **Walking in BPF.** For registered processes, `fill_current_key` walks `L->ci` back to `&L->base_ci`, one CallInfo per `bpf_loop` step (5.17+; an unrolled loop of 64 is over the verifier's limit), skipping C calls and keeping each Lua closure's `Proto` address, marked when the call is `CIST_FRESH` (it began a new `luaV_execute`). The chain goes into `lua_stacks` under a hash including the tgid; `stack_key.lua_hash` refers to it.
- **Unreadable memory.** BPF's reads cannot take page faults. After a fork, the child's pages are marked not yet accessed, and on arm64 CPUs that do not set the access flag in hardware (Apple silicon, so its VMs) the first access faults. The child never touches `globalL`, nor the CallInfos of calls from before the fork. So `L` comes from user space, and when a read fails, BPF records the CallInfo it stopped at (`lua_stack.cont`); user space reads the rest through `/proc/<pid>/mem`, which can fault, within the next poll. Those older calls stay put while the process runs below them.
- **Names.** User space reads each `Proto`'s `source` and `linedefined` while the process lives, and takes the function name from that source line (`function a.b:c(`, `local function f(`, `x = function(`): `lua::name:file:line`, `lua::main chunk:file`, `lua::?:file:line` when the line names none. Frame kind JIT.
- **Merging.** The chain is cut into runs at fresh calls and the runs are paired with the native `luaV_execute` frames from the leaf end; each run goes right after its `luaV_execute`, so C functions called from Lua (`luaD_precall → l_sleep_ms → nanosleep`) stay above the Lua frame that called them.
- **Not covered:** programs that embed Lua (no `globalL`; uprobes on `lua_pcallk`/`lua_resume` would find the state), coroutines (the main thread's chain stops at `coroutine.resume`), LuaJIT, Lua 5.1–5.3 (other layouts). Tail calls replace the caller's frame, as in Lua's own tracebacks.

**Processes that exit early**: while recording, the maps and ELF symbols of active processes are prefetched every 200ms, so long-running services (this tool's main targets) are unaffected, even if they exit during the recording. Three gaps remain: short-lived processes that don't live until a prefetch (builds, scripts, CI) get `[unknown]` user stacks; after a process execs in place, stacks from before the exec may be resolved against the new mappings; addresses reused after dlclose.

The plan on the roadmap (assessed 2026-12-07 and postponed, since the main targets are long-running services): like perf, open a non-sampling perf event (`PERF_COUNT_SW_DUMMY` with `mmap2`/`comm`/`task` on) so the kernel pushes MMAP2 / FORK / EXEC / EXIT records, and keep each process's mappings ourselves; load the ELF as soon as an executable mapping arrives (the process is still alive, so `/proc/<pid>/root` works), reusing the symbol cache by the device and inode in the event; fall back to 200ms polling when events are lost or the kernel lacks support. This needs our own parser for the perf ring buffer (cilium/ebpf's perf reader handles only BPF output), about 300–400 lines. Rejected approaches: hooking `sched_process_exit` (the mm is already released and maps is empty); only notifying the prefetcher on exec (still racy, and libraries are not loaded yet at exec).

**Debug files from debuginfod** (assessed 2026-12-08 and postponed). Today debug files must be installed locally. That is not always easy. Ubuntu's ddebs repository has no `-security` pocket, so after a security update it offers only an older `*-dbgsym`, whose build-id does not match. On the arm64 VM, nginx-core 1.18.0-6ubuntu14.24 had only 14.22 in ddebs, and the matching ddeb had to be downloaded from Launchpad. debuginfod servers (Ubuntu 22.04+, Debian, Fedora, Arch) serve debug files by build-id regardless of pocket. The plan: when the local lookup fails, ask the servers in `$DEBUGINFOD_URLS` for `/buildid/<id>/debuginfo` and cache the result in `~/.cache/debuginfod_client`, the cache elfutils uses. It is off unless `DEBUGINFOD_URLS` is set or `--debuginfod` is given, because a recording would otherwise reach the network and may download tens of MB.

### 5.4 Rendering (`internal/render`)

| Format | Notes |
|---|---|
| `folded` | see §3.4 |
| `svg` | our own implementation of flamegraph.pl's layout: children sorted alphabetically, widths proportional to Total, nodes narrower than 0.1px pruned; each rectangle has a `<title>` tooltip (name, value, percentage); a little embedded JS for click-to-zoom and search |
| `html` (roadmap) | an embedded JSON tree and a JS view with zoom, search, icicle/inverted switching and highlighting by Role and Kind; for huge graphs that strain SVG |
| `pprof` | gzipped profile.proto, chosen automatically when `-o` ends in `.pb.gz` / `.pprof` / `.pb`; see below |

**On-CPU values**: the data is always sample counts (so the folded output stays compatible with flamegraph.pl / BCC / perf); when the sampling frequency is known, titles and tooltips also show the estimated CPU time (samples ÷ frequency), e.g. `Total: 491 samples ≈ 4.96s CPU @ 99Hz`, `path_a_leaf (331 samples ≈ 3.34s CPU, 67.41%)`. Time is more intuitive than sample counts and comparable across sampling frequencies (sample counts are not); it is an estimate, rough when samples are few, and can exceed wall time on multiple cores. `ufg record` passes the frequency on automatically; when `ufg render` renders a folded file, give it with `--freq 99`, otherwise only sample counts are shown.

**pprof export** (`profile.WritePprof`). The protobuf encoding is hand-written (varints, length prefixes and packed repeated fields are enough), rather than pulling in `github.com/google/pprof/profile` and its dependencies. Mapping: each distinct frame (same name, kind and role) becomes one Function and one Location (one Line each, with no address or Mapping, since symbols are already resolved); function names are written as in folded (with the `_[k]` / `_[j]` / `_[w]` suffixes), so names correspond one to one between the two formats, and the process / thread names at the root are kept as frames, so pprof can `-focus` on a process. Identical stacks are merged first, location_ids running from leaf to root. Sample types: on-cpu is `samples/count`, plus a `cpu/nanoseconds` column (value = samples × 1e9 / frequency) and period_type / period when the sampling frequency is known, as in Go's own CPU profiles, so `-sample_index=cpu` sorts by estimated CPU time; duration types are `<type>/nanoseconds`; others are `<type>/<unit>`. The `duration` metadata goes into duration_nanos and the type title into comment. Verification: unit tests read the result back with `go tool pprof -raw` and check sample types, period, duration, every sample's value and location order; a real arm64 recording (oncpu_demo, 264:132 samples @99Hz) converted and shown with `pprof -top -sample_index=cpu` gives path_a_leaf 2.67s and path_b_leaf 1.33s, matching the flame graph.

Deterministic colors: the same function name keeps the same color across runs, derived as "name hash → offset within the palette", which helps when comparing graphs.

| Palette | User frames | Kernel frames | Wakers | Synthetic frames |
|---|---|---|---|---|
| hot | red→yellow | orange | — | gray |
| io | blue | dark blue | — | gray |
| wakeup | cyan | dark cyan | — | gray |
| offwake | blue | dark blue | cyan | gray |
| mem | green | dark green | — | gray |

**Differential flame graphs** (`ufg diff BEFORE AFTER`, `render.DiffSVG`). The same idea as flamegraph.pl's difffolded: the shape comes from one profile (after by default; `--shape before` takes before, to show paths that disappeared), the other is matched to each node along the same frame path (same name, kind and role), and nodes are colored by the difference of their totals (including descendants): red where after has more, blue where it has less, with the frame that changed most at full intensity (the virtual root all is excluded, since without scaling it would always be the largest); frames that did not change are near white. By default before is first scaled to the same total as after (`--normalize`), comparing shares rather than absolute values. Tooltips give both values and the percentage change, and frames present on one side only are marked new / gone. Profiles with different units are refused. Rendering reuses the SVG layout and interaction (zoom, search), swapping only the colors and tooltips through `Options.FrameColor` / `FrameInfo`. Verification: oncpu_demo (path_a:path_b = 2:1) and a version with three times the work in path_b (measured 175:221), 4 seconds each; in the differential graph the path_a side is blue (-33.7%), the path_b side red (+67.4%), and the shared frames below main white.

---

## 6. CLI

```
ufg list                                    # list the builtin flame graph types
ufg record <type> [flags] -o out.svg        # record and render
ufg render -i in.folded --type offcpu -o out.svg   # offline rendering (any platform)
ufg render --type oncpu --freq 99 in.folded        # on-cpu: also show estimated CPU time

Common flags:
  -p, --pid N          one process only        -t, --tid N        one thread only
  -d, --duration 10s   recording time (Ctrl-C ends early)
  -o, --output FILE    format from the extension (.svg/.folded), or set with --format
  --user-only / --kernel-only / --include-idle
  --comm both|process|thread   root frames: process name, thread name or both (default both, see §3.3)
  --demangle short|full|none   how C++/Rust symbols are shown (default short: no parameters)
  --debug-dir /usr/lib/debug   debug file roots, comma-separated (build-id and .gnu_debuglink lookup)
  --title, --width 1200, --min-width 0.1, --inverted

oncpu:      -F, --freq 99
pagefault:  --fault all|major|minor   --period 1
offcpu/wakeup/offwake:
            --state R,S,D   --min-block 1us   --max-block 0 (no limit)
```

Examples:

```bash
sudo ufg record oncpu   -p $(pgrep nginx) -d 30s -o nginx-cpu.svg
sudo ufg record offcpu  --state D -d 10s -o io-wait.svg
sudo ufg record offwake -p 1234 --min-block 1ms -o lock.svg
sudo ufg record pagefault -p 1234 -o mem.svg
ufg render -i offwaketime.folded --type offwake -o ow.svg     # render BCC's output
```

The commands for custom probes and planning are in §9.7.

---

## 7. Environment and constraints

### 7.1 Kernel requirements

| Feature | Minimum kernel |
|---|---|
| BTF (`/sys/kernel/btf/vmlinux`) + CO-RE | 5.2, with `CONFIG_DEBUG_INFO_BTF=y` |
| `tp_btf` | 5.5 |
| `sched_waking` tracepoint | 4.3 |
| CAP_BPF / CAP_PERFMON split | 5.8 |
| `bpf_task_pt_regs` (restores the callers of leaves without frame records; optional) | 5.15 |
| `bpf_loop` (`--unwind dwarf`; optional) | 5.17 |

**In short**: 5.5 at least, 5.8 or later recommended. Mainstream distributions (Ubuntu 20.10+, RHEL 8.2+, Debian 11+) all qualify.

**Fallback** (roadmap): kernels without BTF use `raw_tp/sched_switch` with external BTF (BTFHub).

### 7.2 Privileges

Needs root, or `CAP_BPF + CAP_PERFMON` (pagefault and oncpu also need perf_event permission). Checked at startup with a clear error.

### 7.3 User stacks and frame pointers

`bpf_get_stackid(BPF_F_USER_STACK)` relies on frame pointers. Programs without frame pointers get only one or two levels of user stack.

- Since Ubuntu 24.04 and Fedora 38, distributions build with `-fno-omit-frame-pointer` by default.
- Go keeps frame pointers by default.
- Java needs `-XX:+PreserveFramePointer`; Node needs `--perf-basic-prof` for its JIT map.
- When a leaf function has no frame record, its direct caller is only in the LR (arm64) or at the top of the stack, `[sp]` (x86_64). ufg records it and inserts the frame when needed (§2.5): on x86_64 only when a call instruction directly precedes `[sp]`; at a uprobe entry `[sp]` is always the return address, so the check is skipped there (§9.3).
- For programs without frame pointers, use `--unwind dwarf`; see below.

**Choosing between the two walks**. Frame-pointer walking is done by the kernel (`bpf_get_stackid`), costs almost nothing and works system-wide, but needs every function on the chain to keep its frame pointer; `.eh_frame` unwinding needs no rebuild, at the cost of parsing the target process's libraries at startup (about 25MB more memory in ufg and about 20MB of tables in the kernel), and works only for a given process, on 5.17+. Frame pointers are the default; `--unwind dwarf` is used only when asked for, neither made the default nor switched on automatically by conditions (decided): Go and the system libraries of Ubuntu 24.04 / Fedora 38 onward keep frame pointers, where `.eh_frame` unwinding gains nothing and only adds overhead; when it is needed, the shallow-stack hint (below) leads users to it.

**The hint for shallow stacks** (`profile.TruncatedUserStacks`). When a frame-pointer recording ends and more than half of the user stacks by weight are incomplete, it suggests `--unwind dwarf` (and `-p`, if it was missing). Only the first run of user frames of each stack is looked at, with two signals: the outermost frame is not an entry point (`_start`, `__libc_start_main`, `thread_start` / `start_thread` / `clone3`, `runtime.goexit`, ...) — on x86_64 without frame pointers the walk stops halfway; or the frame after `__libc_start_main` is not `main` / `__libc_start_call_main` — on arm64 a leaf jumps along x29 straight to the frame record saved by libc, so the outermost frame is still `_start` and looking only at it would miss it. Stacks whose outermost frame cannot be symbolized are left out, so stripped programs don't trigger false alarms. On the arm64 VM: the `-fomit-frame-pointer` demo gives the hint at 100%; the frame-pointer builds of the oncpu / offcpu / mutex demos and `--unwind dwarf` give no hint.

**Stacks cut by swapped-out memory** (`truncationHint`, 2026-12-08). BPF cannot fault pages in, so both walks stop at the first stack page that is not resident, and then `--unwind dwarf` is the wrong advice. On the 412MB x86 machine, the Node worker stacks of the TypeScript demos all stopped at the outermost `v8::internal::Invoke`. A ptrace walk found the frame-pointer chain intact down to `clone`, but once ufg ran, 40–50MB of Node was swapped out, including the stack pages under `Invoke` (`/proc/<pid>/pagemap`), which are written at thread start and never touched again. The hint now checks for this before suggesting `--unwind dwarf`. With frame pointers, the kernel gives no stop reason, so it uses the target's `VmSwap` at the end of the recording: with `-p`/`-t` and 1MB or more in swap, it says the stacks are probably cut by swapped-out memory, for either unwinder. With `--unwind dwarf`, when more than half of the walks stopped at `read_ra` / `read_fp` (`no_rule` counts frame-pointer steps, not stops, so it is left out), it says the same, with the swap figure when known. Otherwise dwarf recordings give no hint, since the stop counts already say why. A recording of the whole system cannot be checked this way and keeps the frame-pointer advice.

**`.eh_frame` unwinding (`--unwind dwarf`)**. The same idea as opentelemetry-ebpf-profiler and parca-agent: user space interprets call frame information into compact rules, BPF unwinds frame by frame in the kernel, and aggregation still happens in the kernel.

- **Rule generation** (`internal/unwind`): parse the CIEs/FDEs of `.eh_frame` and run the CFA instructions to get the full row table (identical row by row to `llvm-dwarfdump --eh-frame`: about 54,000 rows across the arm64 and x86_64 Ubuntu 22.04 libcs), then compress it per architecture into 16-byte rules: the CFA as SP or FP plus an offset, where the return address and saved FP sit relative to the CFA, plus two special rules, x86_64 PLT stubs (the CFA expression `RSP+8+((RIP&15)>=11?8:0)`) and the bottom of the stack (return address undefined). Rows that cannot be expressed (DWARF expressions, other base registers; about 0.03% in libc) are recorded as "no rule".
- **BPF side** (`bpf/unwind.h`): `unwind_entries` is an array of every file's rules end to end; `unwind_procs` holds per process the address ranges, load biases and rule segments of executable mappings. Each step binary searches the mapping, then the rule (frame 0 by PC, later frames by return address minus 1, so functions ending in a call don't find the next function), computes the CFA, and reads the return address and FP; on arm64 a return address still in x30 is usable only in the innermost frame, with pointer authentication bits stripped. With no rule it takes one frame-pointer step. The caller's CFA must be above the current SP (except for arm64 leaves that have not set up a frame yet), or it stops. Stepping uses `bpf_loop` (5.17+). The result is stored in `ustacks` under a 64-bit hash of the whole stack, with `stack_key.user_stack_id` set to -2 and `user_hash` to the hash; when the innermost frame has no rule, the LR / top of stack is recorded as well and handed to `insertLeafCaller` (JIT leaves).
- **User space**: rules are generated for each executable (deduplicated by device and inode) in `/proc/<pid>/maps`, opened through `/proc/<pid>/root` (so processes in containers work too); the load bias comes from the executable PT_LOAD segment that intersects the mapped file range (lld's code segment file offsets are not page aligned). The rule array reserves as much room as the initial rules take (at least 256K entries), and mappings are checked every second, adding rules for libraries newly `dlopen`ed.
- **Verification** (arm64 VM, 6.8): oncpu_demo built with `-fomit-frame-pointer` gives only `__libc_start_main → path_a_middle → path_a_leaf` with the frame-pointer walk (the middle level restored from the LR), and the whole `__libc_start_call_main → main → path_a_outer → path_a_middle → path_a_leaf` with `--unwind dwarf`, ratio 262:134. The whole C demo check suite (oncpu, offcpu, wakeup, offwake, pagefault, mutex, leaves without frame records, C++, JIT, uprobe, USDT) passes under `UFG_FLAGS="--unwind dwarf"`. For frame-pointer builds calling back through libc's `qsort`, both walks agree (Ubuntu's arm64 libc keeps frame records); BPF takes about 165ns per run on average, on par with the frame-pointer walk.
  x86_64 (AWS t3.nano, kernel 7.0, Ubuntu 24.04): the same demo gives only `path_a_middle → path_a_leaf` with the frame-pointer walk, and `_start → __libc_start_main → [libc] → main → path_a_outer → path_a_middle → path_a_leaf` (260:134) with `--unwind dwarf`; the whole C demo suite passes under dwarf except the timing ratios (perf's own ratio on this small 2-core machine is only 1.67). Ubuntu 24.04's libc has frame pointers on, and stacks through `qsort` callbacks agree between the two walks.
- **Verifier cost**: the binary search was first written with if/else, so the verifier explored both paths at every step, and the 24-step lookup inside the `bpf_loop` callback took the oncpu program to 379,420 verified instructions (218 for the frame-pointer version); on an x86 machine with 412MB of memory, the verifier itself exhausted kernel memory (about 270MB of unreclaimable slab) and ufg was OOM-killed. Rewritten as branchless arithmetic updates (`search_step`, with an empty asm to stop the compiler turning them back into conditional jumps), it dropped to 2,385.
- **Stop reasons**: at the end, `--unwind dwarf` prints how often each stop reason occurred (`Unwind (dwarf): end=…`): `end` is reaching the bottom of the stack normally; `read_ra` / `read_fp` mean stack contents could not be read (e.g. stack pages swapped out under memory pressure: BPF can only do reads that don't fault, and frame-pointer walks are truncated the same way); `no_rule` counts frame-pointer steps; `bad_cfa`, `fp_step` and `lr_not_leaf` mean the rules or stack contents were not trustworthy. On the small x86 machine with perf stat running at the same time, stacks of major faults were occasionally cut at `read_ra`, and frame-pointer walks under the same conditions were cut a little too.
- **Limits**: only the processes given by `-p` / `-t` are unwound; at most 256 executable mappings per process; there are no rules from `.debug_frame` (frame info only in debug files) or for the vdso, so that code is walked by frame pointer.

---

## 8. Overhead and correctness

| Risk | Mitigation |
|---|---|
| Stack table hash collisions (`-EEXIST`) | counted in `errors[ERR_STACK_COLLISION]`: only the stack is lost, the weight still counts; `--stack-storage` adjusts it, default 16384 |
| The counts map is full | counted in `ERR_COUNTS_FULL`: the whole sample is lost. Its size follows `--stack-storage` at 4× (default 65536) |
| Tracing machinery frames at the leaf of kernel stacks | kernel stacks taken by tp_btf programs end in the collector's own frames, such as `__bpf_trace_*`, `bpf_trace_run*` and `bpf_prog_*`. After symbolization, find the machinery frame nearest the root within 8 frames of the leaf and drop it and everything after (JIT addresses may resolve to other names, so stripping by name alone won't do) |
| The start map is full (many threads) | counted in `ERR_START_FULL`; `MAX_THREADS` defaults to 65536 |
| High sched_switch rates | filters in `.rodata` cost nothing; the docs give an estimate: about 1–2µs per switch |
| Edges of the recording window | threads already blocked before recording starts and woken inside the window are not counted, nor those still blocked when the window ends. A known bias, noted in Meta |
| PID namespaces | keys hold init-namespace pids, and `-p` is read in the init namespace too; `--cgroup` for containers later |
| Key reuse across runs | each record reloads the BPF object, so the maps are new |

---

## 9. Custom probes and planning

### 9.1 Motivation and layers

The five builtin graphs answer general questions. Real troubleshooting often needs "tie this specific event to stacks", e.g. "who triggers TCP retransmits", "which path has slow fsyncs", "who calls malloc for large blocks".

Such needs are handled in two layers:

| Layer | Responsibility | Needs a model? |
|---|---|---|
| **ProbeSpec + generic collector** | express and run any event → stack → value | no; this is the core |
| **Planner** | turn a natural-language description into a ProbeSpec | optional: the recipe library covers common cases, a model covers open-ended descriptions |

**Principle: the core never depends on a model.** A model is just one producer of ProbeSpecs, on the same footing as hand-written specs and the recipe library. Its output must pass the same checks as a hand-written spec.

```
description ──► RecipePlanner ──hit──┐
          └───► LLMPlanner (+tools) ──┴──► ProbeSpec ──► Validator ──► precheck ──► user confirms
                                          ▲                                         │
           ufg record -f spec.yaml ───────┘ (hand-written / reused)                 ▼
                                                              generic collector ──► Profile ──► render
```

### 9.2 ProbeSpec

```yaml
apiVersion: ufg/v1
name: fsync-latency
title: "fsync latency by stack"
probes:                                 # one or more; each probe gets its own synthetic root frame in the graph
  - name: fsync
    entry: kprobe:vfs_fsync_range       # single-point probes have only entry
    exit:  kretprobe:vfs_fsync_range    # latency mode needs an exit
    # match: [dev, sector]              # optional: pair entries and exits by value (tracepoint fields or argN); by thread by default
value:
  mode: latency                         # count | latency | arg | retval | field
  # arg: 2                              # mode=arg: weight by the Nth argument (from 1)
  # field: bytes                        # mode=field: a tracepoint field
unit: ns                                # inferred from mode when omitted
stack: user+kernel                      # user | kernel | user+kernel
filter:
  pid: 0
  comm: ""
  min: 1ms                              # smaller values are not counted
sampling:
  every: 1                              # record one in N events, raise for hot functions; the sampling period for perf probes
  # freq: 99                            # perf probes only: sample by frequency (Hz), instead of every
palette: io
```

**Probe types**

| Syntax | Example | Notes | Status |
|---|---|---|---|
| `kprobe:FUNC` / `kretprobe:FUNC` | `kprobe:tcp_retransmit_skb` | the function may be inlined; checked during validation | supported (M5) |
| `uprobe:PATH:SYM` / `uretprobe:PATH:SYM` | `uprobe:/lib/x86_64-linux-gnu/libc.so.6:malloc` | PATH may be an absolute path, a library name (e.g. `libc`) or `pid:1234` (that process's main program); see §9.3 | supported (M5) |
| `tracepoint:CAT:NAME` | `tracepoint:block:block_rq_issue` | stable ABI, preferred across kernel versions | supported (M5) |
| `perf:TYPE:EVENT` | `perf:sw:page-faults`, `perf:hw:cache-misses` | TYPE is sw / hw, events listed by `ufg probe ls perf`; count only, sampled by the kernel by period (`sampling.every`) or frequency (`sampling.freq`) | supported (M6) |
| `builtin:NAME` | — | not a probe: the five builtin graphs are used as builtin recipes (`ufg record --recipe offcpu`); their logic is special and does not mix with other probes in one spec | — |
| `usdt:PATH:PROVIDER:NAME` | `usdt:/usr/sbin/mysqld:mysql:query__start` | user static probes (`.note.stapsdt`), PATH as for uprobe | count / latency supported; arguments (arg) on the roadmap |

**Value modes**

| mode | Meaning | Probes |
|---|---|---|
| `count` | events × `sampling.every`; for perf probes × the period when sampling by period, samples when sampling by frequency | all |
| `latency` | time from entry to return, **with the stack taken at entry** | entry + exit pairs (see the table below) |
| `arg` | the value of the Nth argument (1–6, e.g. malloc's size) | kprobe / uprobe |
| `retval` | the return value (e.g. bytes read by read); negative values (`-errno`) are not counted | kretprobe / uretprobe |
| `field` | a tracepoint field (e.g. `bytes`); 1/2/4/8-byte integers only | tracepoint |

`sampling.every > 1` is for count only (other values can't be compensated for skipped events); `filter.min/max` don't apply to count, take durations for latency and integers otherwise.

**Pairing entries and exits for latency** (paired by thread; entry and exit may be of different types)

| Entry | Possible exits | Example |
|---|---|---|
| kprobe | kretprobe, kprobe, tracepoint | `vfs_fsync_range` → `kretprobe:vfs_fsync_range` |
| uprobe | uretprobe, uprobe, usdt | `uprobe:libc:fsync` → `uretprobe:libc:fsync` |
| usdt | usdt, uprobe, uretprobe | `usdt:mysqld:mysql:query__start` → `usdt:mysqld:mysql:query__done` |
| tracepoint | tracepoint, kprobe, kretprobe | `raw_syscalls:sys_enter` → `raw_syscalls:sys_exit` |

The entry cannot be a return probe. In the one-line form, a kprobe / uprobe without `--exit` is paired with the kretprobe / uretprobe of the same function; a usdt is a point in the middle of a function with no "matching return", so it needs `--exit`. When entry and exit are not on the same thread (as with block device requests: issued in the process, completed in an interrupt), `match` pairs them by value: one or two keys, each a tracepoint field name or `argN`, read by the same name at entry and exit, pairing the ones whose values are equal, e.g. `match: [dev, sector]`.

**Verified combinations** (Ubuntu 22.04 / kernel 6.8 / arm64, values matching theory; details in §2.5):

| Probe | count | latency | arg | retval | field |
|---|---|---|---|---|---|
| kprobe / kretprobe | ✓ | ✓ (kprobe → kretprobe) | ✓ | ✓ | — |
| uprobe / uretprobe | ✓ | ✓ (uprobe → uretprobe) | ✓ | not separately verified | — |
| tracepoint | ✓ | ✓ (tracepoint → tracepoint) | — | — | ✓ |
| usdt | ✓ (with / without semaphore, several locations) | ✓ (usdt → usdt) | not supported | — | — |

Latency pairs across types (e.g. tracepoint → kretprobe) are implemented by the same programs and verified separately in §2.5. The table above is verified on both arm64 (kernel 6.8) and x86_64 (kernel 7.0).

> **Syscall entry tracepoints**: on newer kernels (seen on 7.0), events with user buffer or string arguments such as `sys_enter_write` and `sys_enter_openat` record the user memory contents as well (`__data_loc` fields), and BPF programs attached to them see only a small part of the events. The environment check warns about such events; for complete counts use `sys_exit_*`, `raw_syscalls:sys_enter` or the matching kprobe.

### 9.3 The generic BPF programs (`bpf/probe.bpf.c`)

A set of **precompiled** generic programs covers every ProbeSpec, so nothing is compiled on the target machine and the single binary and CO-RE are preserved.

| Program | Section | Role |
|---|---|---|
| `kp_event` | `kprobe` | count / arg modes: take the stack and add |
| `kp_entry` / `kp_exit` | `kprobe` / `kretprobe` | latency / retval: the entry stores `{ts, stack_key}` in `start[tid]`, the return takes it and adds |
| `up_event` / `up_entry` / `up_exit` | `uprobe` / `uretprobe` | the same, for user space |
| `tp_event` | `tracepoint` | count / field modes |

Key points:

- **Attach points are decided at run time**: one kprobe program can be attached to any function with `link.Kprobe(sym, prog)`; uprobes use `link.OpenExecutable(path).Uprobe(sym, prog)`.
- **Several probes**: each probe loads its own copy of the object, with the probe index (`probe_id`) and value parameters in its own `.rodata`; the objects after the first share the first one's maps (stack table, aggregation table, entry table, loss counters) through cilium/ebpf's `MapReplacements`, so all results land in the same `counts`. At render time `probe_id` becomes the synthetic root frame `[probe:fsync]`. (The originally planned attach cookies were dropped during implementation: cookies need 5.15+, so older kernels would still need the one-object-per-probe path; using that path everywhere also lets probes have different tracepoint field offsets. The programs are small, so loading a few more copies costs next to nothing.)
- **Reading arguments**: `arg_index` lives in `.rodata`, and the program `switch`es to the nth argument register, read with `bpf_probe_read_kernel` (with a direct dereference clang merges the switch into "ctx + a computed offset", which the verifier rejects). Register locations depend on the architecture, so bpf2go generates per `-target amd64,arm64`; the repository's `vmlinux.h` comes from arm64, so x86_64's `struct pt_regs` is declared by hand following the kernel layout. On x86, `__x64_sys_*` takes a single argument (a pointer to the user registers), so values by argument should use the fields of `tracepoint:syscalls:sys_enter_*` instead; validation says so.
- **Tracepoint fields**: user space parses `/sys/kernel/tracing/events/CAT/NAME/format` for the field's offset and size and writes them into `.rodata`; the program reads with `bpf_probe_read_kernel(ctx + off)`, with widths limited to 1/2/4/8 bytes.
- **Sampling**: with `sampling.every > 1`, a per-CPU counter takes a stack only every N events, to keep the overhead of hot functions down.
- **Key**: `stack_key` plus a `__u32 probe_id`, so the Go side keeps the shared reading and symbolization path.
- **Latency pairing**: the entry table's key is `{k[2], probe_id}`: by default `k[0]` is the tid; with `match`, the values read at entry / exit (each side with its own set of rodata saying which argument or field to read). The entry table is an LRU: when pairing by value, some entries never see their exit (e.g. merged requests) and must not fill the table. Exits do no pid / comm filtering, since only entries that passed have records. The entry takes its timestamp after taking the stack, so the cost of the stack is not counted in the latency; exits are attached before entries. With recursive or nested calls to the same function on one thread, the inner entry overwrites the outer.
- **perf probes**: `pe_event` (of type perf_event) is attached to a perf event opened on each CPU, and each sample adds `event_weight` (the period when sampling by period, 1 when sampling by frequency); sampling happens in the kernel, without `sample_every`. As in the on-cpu graph, idle is not counted by default. When there is a single `perf:sw:cpu-clock` probe sampled by frequency, the frequency is recorded so rendering can convert samples to CPU time.
- **The caller at uprobe entry**: a uprobe fires on the first instruction of a function, before it sets up a frame record, so its caller is only in the return address. On arm64 that is the LR, which is already recorded; on x86_64 `[sp]` at entry is the return address, which BPF reads and likewise hands to `insertLeafCaller` (§7.3). uretprobes skip this.
- **Interrupt context and ufg itself**: events often fire in interrupt context, where the current task may be idle, so tid 0 is not dropped by default as in the scheduler graphs. System-wide recordings (no pid/tid) exclude ufg itself: while recording it walks maps and reads /proc to prefetch symbols, which hits common functions such as vfs_read and rcu a lot.
- **Value filters**: `filter.min/max` are compared in the kernel (inclusive); negative retvals and signed tracepoint fields (such as `-errno`) are not counted.

Migration: `pagefault` is equivalent to `perf:sw:page-faults` + count mode, and `oncpu` to `perf:sw:cpu-clock` sampled by frequency. They were once offered as the recipes `page-faults` and `cpu`, checked against the builtin graphs on the C demos with the same results; those two recipes were later changed to point at the builtin graphs directly (§9.4). The builtin graph commands (`ufg record oncpu|pagefault`) are unchanged.

**USDT**: each probe's location, semaphore and argument descriptions are read from the ELF's `.note.stapsdt` (as libbpf does: addresses adjusted by `.stapsdt.base`, locations converted to file offsets by the executable segment, semaphores by their section), and a uprobe is attached by file offset at each location, reusing the `kp_*` programs. A provider:name expanded in several places gets one link per place. For probes with semaphores the semaphore's file offset is handed to the kernel (`ref_ctr_offset`, 4.20+), which increments it while attached, so the program runs the code at the probe. USDT probes sit in the middle of functions, so the uprobe entry caller fix is not applied. Arguments (such as `-4@%edi`) need decoding of register and memory operands per architecture, not supported yet.

**uprobe targets (PATH)**: an absolute path; a library or program name (such as `libc`, looked up in the process's memory mappings when `-p` is given, otherwise in the system library directories and PATH, ignoring separate `.debug` files); or `pid:N` (that process's main program). uprobes only use the file's own symbol tables: stripped files can only be probed at exported symbols, and separate debug files don't help.

### 9.4 The recipe library (`internal/recipe/recipes/*.yaml`, embedded with go:embed)

A recipe is a ProbeSpec template with metadata and parameters. The spec is a text template, with parameters filled in before parsing, so integer, duration and other parameters can appear in numeric positions in the YAML:

```yaml
apiVersion: ufg/v1
kind: Recipe
name: fsync-latency
summary: which code paths have slow fsyncs
description: |                  # how to read the graph and its limits; shown by ufg recipes show
  Time from entering to returning from the fsync and fdatasync syscalls...
keywords: [fsync, fdatasync, flush, durability, 刷盘, 落盘, sync, 持久化, ...]
requires: {kernel: "5.5", note: "other conditions"}   # optional
params:
  min: {type: duration, default: "0", help: "count only calls at least this long, e.g. 1ms"}
spec: |
  probes:
    - name: fsync
      entry: tracepoint:syscalls:sys_enter_fsync
      exit:  tracepoint:syscalls:sys_exit_fsync
    # plus one probe for fdatasync
  value: {mode: latency}
  filter: {min: {{ .min }}}
  stack: user+kernel
  palette: io
```

Or `builtin: offcpu`, pointing at a builtin flame graph (no spec, no parameters).

- **Parameters**: of type int, duration or string, checked by type before being filled in; strings allow only letters, digits and `_ . / + @ : -`, so quotes, newlines and braces cannot change the spec's structure. The filled-in spec goes through exactly the same parsing, validation and environment checks as a hand-written one. pid / tid / comm, stack kinds and the like come from record's common flags, not recipe parameters.
- **requires**: `kernel` is the minimum kernel version, compared with `/proc/sys/kernel/osrelease` before recording, explaining the reason when it is not met; whether tracepoints and kernel functions exist is up to the spec's environment check; `note` describes other conditions (such as hardware counters) and is printed when recording.
- **Validation at load time**: every recipe is filled in once with its default parameters when loaded, so errors in a template or spec fail the unit tests.

Recipes (`ufg recipes`):

| Recipe | Probes | Value | Parameters |
|---|---|---|---|
| tcp-retransmit | `tracepoint:tcp:tcp_retransmit_skb` | count | — |
| syscall-latency | `raw_syscalls:sys_enter` → `sys_exit` | latency | min |
| fsync-latency | `syscalls:sys_enter_fsync` → `sys_exit_fsync`, `sys_enter_fdatasync` → `sys_exit_fdatasync` | latency | min |
| block-io-latency | `block:block_rq_issue` → `block_rq_complete`, `match: [dev, sector]` | latency | min |
| malloc-bytes | `uprobe:{{lib}}:malloc` | arg 1 (bytes) | lib (default libc) |
| mmap-growth | `syscalls:sys_enter_mmap` | field len (bytes) | — |
| futex-wait | `kprobe:futex_wait` → kretprobe (5.16+) | latency | min |
| direct-reclaim | `vmscan:mm_vmscan_direct_reclaim_begin` → `end` (direct), `mm_vmscan_memcg_reclaim_begin` → `end` (memcg, a cgroup at its memory limit) | latency | — |
| cache-misses | `perf:hw:cache-misses` (needs hardware counters) | count | period |
| context-switches | `perf:sw:context-switches` | count | every |
| cpu / page-faults | the builtin graphs oncpu / pagefault | — | the builtin graphs' flags (`-F`, `--include-idle`; `--fault`, `--period`) |
| offcpu / wakeup / offwake | builtin graphs | — | the builtin graphs' flags |

cpu and page-faults started as equivalent specs (`perf:sw:cpu-clock` sampled by frequency, `perf:sw:page-faults` counted, with params freq / every) and were later pointed at the builtin graphs: both record the same thing, the builtin graphs also have idle filtering and the major / minor split, and `ufg recipes` should show them as builtin graphs. The cost is that `--set freq=` / `--set every=` no longer work, and the error points at the builtin graphs' flags. The spec path for perf software events is still covered by `TestPerfSpecCPU` and `TestPerfSpecPageFaults` (the two former recipe specs).

> **Limits of block-io-latency**: the stack is the one at issue time (`block_rq_issue`). Synchronous I/O is mostly issued in the process that started it, so the stack points at application code; buffered writes, readahead and merged requests are often issued by kernel threads such as kworker and jbd2, with kernel-only stacks. The accurate submission stack is at `block_bio_queue`, but bios get merged into requests, and pairing by sector would miss some, so issue → complete comes first.
>
> **futex-wait** uses a kprobe on `futex_wait` rather than `syscalls:sys_enter_futex`: the latter mixes WAIT, WAKE and other operations, and telling them apart needs filtering on field equality (`op == FUTEX_WAIT`), which specs don't offer yet. `futex_wait` became a separate non-static function when the futex code was split up in 5.16.

**RecipePlanner** (`recipe.PlanFor`, no model): scores each recipe by keywords. Chinese keywords match as substrings and score their length in characters (longer is more specific); English keywords match whole words, words of 4+ letters allowing inflected endings (retransmits matches retransmit), 2 points per word; the words of the recipe name count as keywords too. Generic words (stall, slow, latency, ...) score half. When the top score clearly leads (at least 1.5× the second), it is picked; otherwise up to 3 candidates are listed; below 2 points counts as no match. The unit tests are a set of "description → expected recipe" cases, in Chinese and English, including descriptions that should give several candidates ("内存一直在涨", "memory keeps growing") and ones that should match nothing. `recipe.Search` (`ufg recipes search` and the model's `search_recipes` tool) uses the same scoring without the 2-point threshold: searching is deliberate lookup, so the single character 锁 ("lock") should still find futex-wait; the threshold only decides whether `ufg plan` picks a recipe for the user.

Negation (`recipe/negation.go`): the description is first split into clauses at punctuation and contrastive words (但, 但是, 却, but, ...); negated clauses take no part in matching, `Plan.Ignored` records them and `ufg plan` prints them. "CPU 不高，怀疑在等磁盘" ("CPU is not high, I suspect it waits for the disk") says the CPU is not the problem, yet used to pick the cpu recipe through the words cpu and 高 ("high"). Only common phrasings are covered: a negator (不, 没) directly followed (skipping degree words such as 太, 很, 是, 那么) by a judgement word (高 high, 慢 slow, 多 many, 严重 severe, ...), or 问题 / 瓶颈 ("problem" / "bottleneck") after a negator; in English, high, slow, problem, bottleneck and the like within three words after not / no / isn't and similar. A negator not followed by a judgement word (不动 "not moving", 不可中断 "uninterruptible", 上不去 "won't go up") and A-not-A questions (是不是锁的问题 "is it a lock problem", 慢不慢 "is it slow", 有没有瓶颈 "is there a bottleneck", with the same character on both sides of the negator) don't count. These are rules, not understanding: more roundabout phrasings (CPU 倒还好, "the CPU is actually fine") still mismatch, which `-i` can correct on the spot.

### 9.5 The model planner (`LLMPlanner`, optional)

**Where a model really helps**: mapping vague symptoms to concrete kernel or application functions, e.g. "writing a file sometimes stalls for 200ms" → `vfs_fsync_range` / `jbd2` / `blk_mq`; judging whether to measure counts, latency or arguments; knowing how function names change across kernel versions. This is domain knowledge that rules can't fully cover.

```go
type Planner interface {
    Plan(ctx context.Context, req PlanRequest) (*Plan, error)
}
type PlanRequest struct {
    Description string        // the user's natural-language description
    Target      TargetInfo    // pid, comm, main program path (optional)
    Env         EnvInfo       // kernel version, architecture, BTF availability, privileges
}
type Plan struct {
    Spec         spec.ProbeSpec
    Rationale    string        // why these probes
    Alternatives []spec.ProbeSpec
    Source       string        // "recipe:tcp-retransmit" | "llm:<model>"
}
```

**Four hard rules for the model**

1. **It outputs only ProbeSpecs**, constrained by a JSON Schema. **It never generates BPF C code**: what can run is decided entirely by the precompiled generic programs.
2. **It queries the real environment through tools instead of guessing symbols from memory:**

   | Tool | Data source |
   |---|---|
   | `list_kernel_functions(pattern)` | `available_filter_functions` ∩ BTF |
   | `list_tracepoints(pattern)` | `/sys/kernel/tracing/events` |
   | `get_tracepoint_format(cat, name)` | the format file |
   | `get_function_signature(func)` | BTF (kernel) or DWARF (user space) |
   | `list_binary_symbols(path or pid, pattern)` | ELF `.symtab` / `.dynsym` |
   | `list_process_libs(pid)` | `/proc/<pid>/maps` |
   | `search_recipes(query)` | the recipe library, to reuse existing recipes first |

   Every tool has a result limit and pattern matching, so tens of thousands of symbols don't flood the context.
3. **Its output is checked as usual**: by the same Validator as hand-written specs (§9.6). When validation fails, the errors go back to the model for another try, at most 3 rounds.
4. **A human in the loop**: by default the Plan (probes, value mode, rationale, estimated overhead) is shown, and probes are attached only after the user confirms. `--yes` skips the confirmation.

**Providers and privacy**

- Implementation (M7): OpenAI's Chat Completions API (tool calling), with plain `net/http` and no new dependencies; honors `https_proxy`.
- `--llm=off|cloud`, default `off`, so it must be turned on explicitly. Local model servers (Ollama, vLLM, llama.cpp, LM Studio) offer the same API, so there is no separate `local` mode: `cloud` connects to `OPENAI_BASE_URL` (default api.openai.com), and pointing it at a local server means using a local model, following the conventions of OpenAI's official SDKs (`planner.NewClientFromEnv`):
  - When the address is api.openai.com, `OPENAI_API_KEY` is required and the model defaults to `gpt-5`.
  - Other addresses: `OPENAI_API_KEY` is optional; if set it is sent as is (the user pointed the address at this service; unset it when a local server doesn't need it, as the README says), and if not there is no Authorization header (Ollama and local vLLM don't check by default). There is no general default model: when neither `--llm-model` nor `UFG_LLM_MODEL` is given, `GET /models`; exactly one is used, several are an error that lists them, and none or no connection are errors too.
  - Local models vary in how well they call tools, and their plans go through the same checks (§9.6), so a small model at worst retries a few more times or fails; it never attaches an invalid probe.
- The tools actually offered: `search_recipes`, `get_recipe`, `list_kernel_functions`, `list_tracepoints`, `get_tracepoint_format`, `get_function_signature` (kernel BTF), `list_binary_symbols`, `list_usdt_probes`, `list_process_libs`, and `submit_plan` to hand in a plan (the spec's YAML + rationale). List tools return 50 entries by default, at most 200, with the total. At most 25 model calls, at most 3 submissions that fail validation; when the model answers directly without submitting, it is reminded once.
- What is sent to the model (descriptions, symbol names, process names, kernel version) is redacted first: the host name becomes `<host>`, `/home/<user>/` and `/Users/<user>/` become `$USER`, and the spec the model submits is mapped back to real values; process command-line arguments are never sent (`list_process_libs` sends only file paths of executable mappings). `--show-prompt` prints every message actually sent.

***Interactive planning** (the review, on by default at a terminal; `-i=false` turns it off): the planning loop is a conversation that can continue (`planner.Session`): `Next` continues until the model hands in a plan that passes validation; `Revise` appends the user's requested changes as a new user message to the same conversation; `Check` validates YAML the user edited by hand, locally (no model call), and `Edited` records the edit so the next `Revise` tells the model about it. The one-shot `Plan()` is just `Start().Next()`; without `-i` the behavior is unchanged.

- Questions: in interactive mode an extra `ask_user` tool (a question + optional choices) is offered, and the system prompt adds "ask only when the description is ambiguous in a way that changes probe choice, at most two questions before the first plan, never anything the tools can look up; after a plan is accepted the user may ask for changes, and then submit a complete new spec". When the model asks in plain text (without the tool), the text is handed to the user to answer too, instead of reminding it to submit as in non-interactive mode. Placeholders in questions and choices are mapped back to real values before display, and the user's answers are redacted before sending.
- The conversation continues, so **every** tool call in a reply must have a matching tool message (otherwise the next request is rejected by the API). The old loop returned as soon as `submit_plan` passed; now all calls in the round are handled first: an accepted submission is answered accepted, extra submissions in the same round ignored.
- The terminal (`cmd/ufg/plan_interactive.go`): the plan is shown as a table (each probe's name, kind, entry, exit and pairing keys, followed by value, unit, stack and filters), with the rationale, warnings and cumulative tokens; `y` accepts (`--run` then asks no second time), `e` edits with `$VISUAL`/`$EDITOR`, `q` gives up, anything else is a requested change. When a revision fails (network, repeated validation failures), the previous plan is kept and can be retried. Ctrl-C saves the last plan that passed validation and exits (exit code 130); the signal handler is removed before recording starts, so it doesn't interfere with `record`'s own Ctrl-C. `-i` is refused when stdin is not a terminal.
- Tests: a fake OpenAI server covers "question by tool → question in text → submit → requested change → submit again" (checking that every tool call in the revision request is answered and the user message is redacted), hand edits (validated locally without a model call, with later requested changes carrying the edited spec), and that non-interactive mode doesn't offer `ask_user`. Live runs (gpt-5, arm64 VM, terminal driven with a Python pty): "opening files is slow..." got a raw_syscalls latency plan (4 calls); after a requested change it resubmitted in the same conversation (the 5th call), and `y` saved it, about 15k tokens in all. That requested change (switch to latency) matched the original plan, and the model kept the plan and said so. Follow-up: the same description again got raw_syscalls first (counting all syscalls, 3 calls); typing "only openat, not every syscall" at review made the model switch, in the same conversation, to the latency of `syscalls:sys_enter_openat` / `sys_exit_openat` (the 5th call), updating name, title and rationale, about 16.8k tokens in all; the saved plan, recorded with `record -f` (kernel 6.8): during a 9-second cat loop, 4 seconds took 49,778 events, all of cat's openat calls included (the stacks of short-lived processes can't be symbolized; see the snapshot before exit on the roadmap).

**Three forms of plan**: the plan the model hands in (the `kind` of `submit_plan`) can be a builtin flame graph (type + flags), a recipe (name + params) or custom probes (a ProbeSpec), and the prompt asks for the simplest form that answers the question, listing what each builtin flame graph answers and which flags it takes (`planner.builtinReference`). Before, the model could only hand in ProbeSpecs: builtin flame graphs use dedicated BPF programs and can't be written as ProbeSpecs, so the model couldn't choose them; and using a recipe meant expanding it into a spec, losing the recipe name and params.

- The flag table of builtin flame graphs (`planner.builtinFlags`) has only the record flags that relate to the type: oncpu's `-F` and `--include-idle`, offcpu / wakeup / offwake's `--state`, `--min-block` and `--max-block`, pagefault's `--fault` and `--period`, and the common `--kernel-only` / `--user-only`; values are checked per type. `-d`, `-o` and the like come from the user's command line and can't be set by the model. The process can (decided 2026-12-08): before that, a pid named in the description or a change request ("oncpu for pid 1") showed up in the model's rationale while the command recorded the whole system. `submit_plan` has an optional `pid`, for any kind of plan. Without `--pid`, ufg checks that `/proc/<pid>` exists and adds `-p N` to the command (`Plan.PID`, in `RecordArgs`, so the saved script and the "Record now" line carry it); the session's target then follows the last plan, and spec checks and the lookup tools (`list_process_libs`, library names in uprobe targets) use it; a later plan without `pid` records the whole system again. With `--pid`, a different pid goes back to the model as an error and the same pid adds nothing (the command line already has `-p`). The prompt says which case applies and that ufg cannot find a pid by program name. A pid in the description itself is taken before any of this, in `ufg plan` (`pidFromDescription`): without `--pid` and without `-p`/`-t` among the record flags, `pid N` / `pid=N` / `pid:N` (any case) becomes `--pid N`, so a recipe matched by keyword (where no model runs) records only that process too; a pid with no process, or two different pids, stops with an error rather than guessing. A `cmd/ufg` test calls `runRecord(... -h)` with every flag of every type (with valid values), checking the table against record's actual flags.
- Recipes: `recipe.Get`, the kernel version (`requires.kernel`), params (types, unknown params), and for probe-based recipes the environment check of the expanded spec; recipes that point at builtin flame graphs are handled as builtin flame graphs (no params).
- Saving: custom probes are still `plan-<time>.yaml` (`ufg record -f`); builtin flame graphs and recipes are reproduced by a single command, saved as `plan-<time>.sh` (`exec "${UFG:-ufg}" record … "$@"`, executable; set `UFG=` when ufg is not on PATH), with extra arguments passed on to record. With `--run`, `Plan.RecordArgs` builds record's arguments.
- In interactive mode, when keyword matching hits a recipe, the recipe is the first plan (`Session.CheckRecipe`, no model call) and can just be confirmed; only a requested change goes to the model, with `SeedRecipe` making the first requested change say "keyword matching chose recipe X". Without a configured model service, a Chatter that always fails stands in, and the recipe can still be confirmed. `e` on a recipe opens the expanded spec, which becomes custom probes once edited; builtin flame graphs have no YAML, so the user is told to request a change instead.
- Compatibility: a submission without `kind` but with `spec_yaml` is treated as custom probes; a Plan with an empty `Kind` is treated as custom probes too (`IsSpec`).
- Live runs (gpt-5, arm64 VM, pty driven): "进程经常处于 D 状态，想知道它在等什么" ("the process is often in D state; what is it waiting for", no recipe hit) → the model handed in `offcpu --state D` directly (2 calls, about 6.3k tokens), with a rationale explaining the trade-off of looking only at D state; the saved `.sh` ran on the VM, and the write wait of a `dd oflag=direct` spanning the whole recording (`vfs_write → ext4_file_write_iter → …`) showed in the graph. "服务偶尔很慢，CPU 不高，怀疑在等磁盘" ("the service is sometimes slow, CPU is not high, I suspect it waits for the disk") was matched by keywords to the cpu recipe (see below); `-i` showed it first (0 tokens), and after typing "CPU is not high, this recipe is wrong. Use the builtin offcpu, D state only" the model switched to `offcpu --state D` (1 call, about 3.3k tokens). The path without a model: "fsync 很慢" ("fsync is slow") → the fsync-latency recipe → `y` → the saved script recorded the fsync stacks of a Python process. The live run found that saved scripts hard-coded `ufg` and didn't run on a VM where ufg is not on PATH, hence `${UFG:-ufg}`.
- The live runs found that keyword matching didn't understand negation: "CPU 不高" hit the cpu recipe (matching cpu and 高). Fixed; see the negation rules in §9.4. After the fix this description no longer picks cpu but lists two candidates, block-io-latency / fsync-latency (handed to the model with `--llm cloud`).

**Reproducible**: every planning run saves its plan: custom probes as `plan-<time>.yaml` (reused with `ufg record -f`), builtin graphs and recipes as `plan-<time>.sh`. Later runs reuse them directly, without the model.

**Progress and reasoning effort**: a user reported that `ufg plan --llm cloud` printed nothing for a long time after "planning with gpt-5...", as if stuck. Timing each planning tool on the arm64 VM: `list_kernel_functions` about 0.1s (reading kallsyms), `get_function_signature` about 0.03s (BTF), the rest about 1ms, so the time is all spent in the model: gpt-5 is a reasoning model, each call often takes ten seconds to a minute, and planning takes several rounds. What was done:

- An `LLMPlanner.Progress` callback reports each round's stage (`waiting` / `reply` / `failed` / `tools`), the model's time, this call's tokens, and the tools the model called (names and truncated arguments, with redaction placeholders restored; `submit_plan` shows only the plan's form). On a terminal the command line refreshes "[n] waiting for MODEL… Ns" every second and replaces it after the reply with a line `[n] MODEL 14.2s, 2310+812 tokens → search_recipes(…), …`; tools taking more than 0.5s in total are reported separately. Off a terminal there is no refreshing, only each round's result line. `ufg explain` makes a single call, shows the seconds waited as well, and reports the time at the end.
- `--llm-effort` / `UFG_LLM_EFFORT` is sent as `reasoning_effort` (minimal, low, medium, high). It is not sent by default: for one, the effect of less reasoning on plan quality is unknown (it should be compared on the evaluation set, §12 item 7); for another, some self-hosted servers don't accept the field.

**After the plan: ask whether to record** (`offerRecord`). Without `--run`, it used to print the command and exit, and the user had to copy it, add sudo and run it; yet the point of planning is to record, and the natural next step after a plan is "record now?". The rules now (the same for builtin graphs, recipes, custom probes and recipes matched by keywords):

- stdin is a terminal and running as root: show `Record now: ufg record …` with a one-sentence scope (`recordScope`: which process or thread, the whole machine when there is no `-p` / `-t`; the duration, 10s by default, until Ctrl-C with `-d 0`; the output file), and ask `[y/N]`. When the command has no `-o`, record's default name (`Plan.OutputName`: TYPE.svg for builtin graphs, the spec's NAME.svg for probes) is written out as `-o` in the question, rather than "the default file name". Within one review, a recording to a name already recorded gets a numbered name (`offwake-2.svg`), so it does not overwrite the earlier graph (checked on the arm64 VM: offwake → fsync-latency → offwake gave `offwake.svg`, `fsync-latency.svg`, `offwake-2.svg`). The default is not to record: attaching probes has a cost, system-wide recording especially, which needs explicit consent. `y` calls `runRecord` with the same arguments; any other answer skips recording and prints the command.
- A terminal but not root: no question (it couldn't record anyway), a hint to run with sudo.
- stdin is not a terminal (scripts, pipes): no question, as before.
- The command always goes to stdout (questions and hints to stderr), so scripts can use it as before.
- `--run` is unchanged: recipes record directly, model plans ask `[y/N]` first, `--yes` skips it. In the review, `y` means "accept the plan", and recording is asked separately afterwards: an accepted plan is always saved; recording is another matter.

**Review first by default** (2026-12-07). Asking "record now?" right after a keyword match (`ufg plan --llm cloud "offwake"` → `Record now: ufg record --recipe offwake [y/N]`) skipped the chance to look at the plan or adjust it; adjusting needed `-i`, which few would know to add. Now, at a terminal, every plan, matched or made by the model, goes through the review (accept / change by typing over several rounds / edit / quit) before the record question; `-i=false` turns it off. With `--llm off` a matched recipe is still reviewed (accept, edit, quit), and typed text is matched against the recipes again; no model client is created then. Off a terminal nothing changes: the command is printed, or recorded with `--run`.

**The review goes on after accepting.** Accepting a plan saves it, asks whether to record (or records, with `--run`), and returns to the prompt: the user may change the plan further or describe another problem in the same conversation, and accept again, until `q`. `Session.Accepted` tells the model, with the next request, that the previous plan was accepted and what follows may change it or be a new problem (the interactive prompt says so too). Each accepted plan gets its own file: with `-o p.yaml`, `p.yaml`, `p-2.yaml`, ... (`numbered`), and Ctrl-C saves to the next free name rather than overwrite an accepted plan; the description in a file's header is the first description plus everything typed since ("…; then: …"). The review's Ctrl-C handler is off while recording, which has its own. All prompts read through one shared buffered stdin, so no reader swallows lines meant for another. Tested: `TestSessionAfterAccept` (a fake OpenAI server: the request after accepting carries the note, the model plans again in the same conversation), `TestNumbered`, and on the arm64 VM through a pty without a model: offwake → `y` → no recording → "memory keeps growing" (ambiguous, candidates listed) → "fsync is slow" → fsync-latency → `y` → `q`, saving `p.sh` and `p-2.sh`.

**Explaining flame graphs**: `ufg explain [--type T] [--freq HZ] [-q question] [--lang L] [--dry-run] FILE.folded|FILE.svg` (`internal/explain`). Lower risk than generating probes: the model only writes text and attaches nothing.

- What is sent is a summary, not raw stacks: the type and its meaning (`Types[].Description`), total / frequency / duration / lost events, shares split by the process / thread frames at the root, the distribution of leaf frame kinds, the top 20 functions by self and by total (a function counts once per stack, so recursion isn't double counted), the 12 hottest stacks (identical stacks merged, those under 0.5% left out, stacks over 19 frames keeping 4 root frames and 14 on the leaf side, with `…N…` in between), names over 160 characters truncated. The summary has a size limit (a few KB), independent of the profile's size.
- Data quality: when `TruncatedUserStacks` judges more than 20% of the weight incomplete, the summary says so, so the model mentions that callers near the root may be missing and suggests `--unwind dwarf`.
- Folded files don't record frame kinds, so the process / thread names at the root read back as ordinary frames, which would be taken for functions and would also throw off the completeness check entirely (in tests, oncpu_demo's folded file was judged 100% incomplete). `profile.InferProcessFrames` infers them: the one or two frames before an entry function (`_start`, `start_thread`, `runtime.goexit`, ...) are the process / thread names, and the names so recognized are treated the same when they appear at the root of incomplete stacks; profiles that already have process frames (from record) are left alone.
- The prompt: explains how to read each type's values (off-CPU is waiting, not work; with several threads it can exceed wall time; ...), asks for "conclusion / hot spots / likely causes (data apart from guesses, with a way to check) / next steps (code, or ufg commands and recipes) / caveats", no made-up functions or numbers absent from the summary, within about 400 words; the builtin recipes' names and summaries are attached. A single round, with no tools (and no `tool_choice` in the request: OpenAI rejects `tool_choice` without tools). The answer is in English by default; `--lang` picks another language.
- The input can also be an SVG made by ufg (`render.ReadSVG`, recognized by content). Every frame already carries `data-n/s/v/d` (name, start offset, value, depth, used for zooming); sorted by (depth, start offset), each frame's parent is the frame one level down whose interval covers it (binary search), a node's self = value − sum of children, and every node with self > 0 becomes a sample. For this the SVG got more data attributes: `data-type`, `data-unit` and `data-freq` on `<g id="frames">` (plus `data-diff` on differential graphs), and on frames `data-k` (non-user frames: k/j/p/s/u) and `data-r="w"` (wakers). Round-trip test: offwake (kernel frames, JIT frames, wakers, separator, process frames) SVG → ReadSVG → folded is identical to the original folded. Limits: the weight of frames pruned for being narrower than min-width goes into the parent's self (the total is unchanged); older SVGs without these attributes have their type recognized from the title and frequency read from the subtitle, but kernel / JIT frames can't be told apart (in a test on the VM, an offcpu SVG made by an older version restored sleep_a:sleep_b ≈ 2:1); differential graphs are refused.
- Redaction uses the planner's `Redactor`, and placeholders in the answer are mapped back to real values; `--dry-run` prints the messages to be sent and exits (no key needed), `--show-prompt` prints them and then calls as usual. When the output is cut off (finish_reason=length), a note is added at the end.
- Live runs (gpt-5, arm64 VM): oncpu_demo's folded file with the question "why does path_a take twice as much as path_b", about 1.2k+1.9k tokens; the answer gave the 2:1 sample counts (264/132) and kept data apart from guesses (different call counts or work per call; possibly path_b blocks, to be confirmed with offcpu); offcpu_demo's SVG (with no flags), about 1.5k+2.1k tokens, recognized that all the time is nanosleep's timed sleep (not locks or I/O) and mentioned that the data was restored from an SVG. All 8 recipes it suggested exist. The only mistake was a nonexistent `--duration 15s` the first time, so the prompt now includes `record`'s common flags (-p, -d, -F, --set, --unwind, -o) and the list of types; on rerun all suggested commands used valid flags.

### 9.6 Validator and precheck

| Check | Handling |
|---|---|
| Schema / valid combinations of mode and probes | reject, e.g. latency without exit |
| Do the symbols exist | kprobes against `available_filter_functions`; uprobes against the ELF; tracepoints against the events directory |
| Is probing forbidden | `/sys/kernel/debug/kprobes/blacklist`, `notrace` functions → reject |
| Possibly inlined | the symbol is in BTF but not in `available_filter_functions` → warn, and suggest the caller or a tracepoint instead |
| Stripped binaries | uprobe can't find the symbol → suggest installing debug symbols, or using an address |
| Argument types | `arg` mode checks from BTF/DWARF that the Nth argument is an integer |
| Kernel version | recipe `requires` and features such as cookies |
| **Precheck** | attach for 1 second first in count mode without stacks, to measure the event rate |
| **Overhead estimate** | rate × cost per event (kprobe about 0.1–1µs, stacks extra; uprobe about 1–5µs, since it traps into the kernel). Above a threshold (default 5% of one core), warn and suggest `sampling.every` automatically |

Status (M5): schema and combination rules (`ProbeSpec.Validate`, all errors reported at once; unknown fields are errors), whether symbols exist (kprobes against `/proc/kallsyms`, tracepoints against the events directory, uprobes against the ELF's `.symtab`/`.dynsym`; when not found, "did you mean" suggestions, with suffixed kernel functions such as `.isra.0` first), the kprobe blacklist, the warning for functions missing from `available_filter_functions`, tracepoint field types (1/2/4/8-byte integers only), the precheck and overhead estimate are all implemented (`spec.Env.Check`, `collector.Precheck`). `ufg record` checks first and stops on errors; then the precheck `--precheck` (default 1 second, 0 skips) prints each probe's event rate and estimated overhead, and when too high suggests `--every N` for count mode or narrowing the scope otherwise. M6 added checks of `match` (the field must exist on both the entry and exit side, and be an integer) and recipe `requires.kernel`. Not implemented yet: checking argument types from BTF/DWARF; whether hardware perf events are available (attaching fails, with a hint that VMs usually lack hardware counters).

### 9.7 CLI additions

```
ufg record -f spec.yaml [flags]                  # run a ProbeSpec
ufg record <probe point> [--value count|latency|argN|retval|field:NAME] [--exit <probe point>] [--name N]
                                                 # one-liner, turned into the same ProbeSpec (latency without --exit uses the matching return probe)
    shared by custom probes: --min/--max (value range) --every N (count sampling) --unit U --precheck 1s
    perf probes also take -F HZ (sample by frequency)
ufg record --recipe NAME [--set K=V[,K=V...]] [flags]   # record by recipe; -p/-t/-d/-o etc. as for other graphs
ufg recipes                                       # list recipes
ufg recipes search <description or keywords>      # list matching recipes by the RecipePlanner's scores
ufg recipes show NAME [--set K=V]                 # description, params, the filled-in spec (save it and edit, then use with -f)
ufg plan [--run] "<description>" [record flags...]   # description → recipe; prints the command, records with --run
ufg probe ls kernel|tracepoint|perf [GLOB]        # list probes (also tools for the model); each line is usable as a probe point
ufg probe ls user TARGET [GLOB] [-p PID]
ufg probe ls usdt TARGET [GLOB] [-p PID]          # USDT probes, matched by PROVIDER:NAME; location counts and semaphores to stderr
ufg plan --llm cloud [--pid N] [--llm-model M] [--show-prompt] [-o plan.yaml] [--run [--yes]] "<description>" [record flags...]
                                                 # M7: hand to a model (OpenAI) when no recipe matches
ufg explain [--type T] [-q question] out.folded|out.svg  # have a model explain a flame graph (summary redacted)
```

Examples:

```bash
# a recipe matches directly, no model call
sudo ufg plan --run "who is triggering TCP retransmits" -d 30s -o retrans.svg

# an open-ended description, planned by a model; runs after confirmation
sudo ufg plan --llm cloud --pid $(pgrep mysqld) -o binlog.yaml "mysqld sometimes stalls for hundreds of ms writing the binlog"
sudo ufg record -f binlog.yaml -p $(pgrep mysqld) -d 60s -o binlog.svg
```

---

## 10. Directory layout

```
universal-flame-graph/
├── DESIGN.md
├── Makefile                 # vmlinux.h generation, go generate, cross builds
├── go.mod
├── bpf/
│   ├── common.h             # stack_key, filter config, stacks/errors maps, helpers
│   ├── unwind.h             # .eh_frame unwinding in BPF (§7.3)
│   ├── sampler.bpf.c        # oncpu + pagefault
│   ├── offcpu.bpf.c
│   ├── wakeup.bpf.c
│   ├── offwake.bpf.c
│   ├── probe.bpf.c          # generic kprobe/uprobe/tracepoint/perf programs (§9.3)
│   └── vmlinux.h            # generated, not committed
├── scripts/fetch-sysroot.sh # downloads an Ubuntu 22.04 glibc sysroot (arm64 / amd64) to cross-compile the C demos on macOS
├── scripts/vm/              # one-step testing on a Linux machine (make vm-test); connection details read at run time from login.ex (or the file in UFG_VM_LOGIN)
├── test/cdemo/              # C demos + run.sh (record) + verify.py (check stacks one by one)
├── cmd/ufg/                 # CLI
└── internal/
    ├── profile/             # data model, call trees, folded I/O, pprof export (any platform)
    ├── collector/           # Collector interface, registry; *_linux.go are the BPF implementations
    ├── spec/                # ProbeSpec definition, parsing, validation, environment checks, probe listings (the precheck is in collector/probe_linux.go)
    ├── recipe/              # recipe loading, parameter filling, RecipePlanner; recipes/*.yaml are the builtin recipes (go:embed)
    ├── planner/             # M7: LLMPlanner (OpenAI Chat Completions), lookup tools, redaction, plan files
    ├── explain/             # ufg explain: flame graph summary and prompt
    ├── symbolize/           # kallsyms, ELF, debug files, perf-map, demangling
    ├── unwind/              # .eh_frame parsing into unwind rules (--unwind dwarf)
    └── render/              # svg, palettes, differential graphs, reading SVG back (any platform)
```

---

## 11. Milestones

| Stage | Content | Acceptance |
|---|---|---|
| **M1 skeleton** | data model, folded I/O, SVG rendering, `ufg render`, kernel symbolization | renders folded output of BCC/perf offline |
| **M2 on-cpu / off-cpu** | sampler, offcpu, user ELF symbolization | trends agree with `perf record -g` and BCC offcputime |
| **M3 wakeup / offwake / pagefault** | the remaining three types, the two-color offwake layout | verified with synthetic loads: pipe reads/writes, mutex contention, touching many pages with mmap |
| **M4 usability** (done) | C++/Rust demangling, JIT perf maps | `cpp_demo` and `jit_demo` stacks complete with correct names |
| **M5 ProbeSpec** (done) | `probe.bpf.c`, spec parsing and Validator, precheck, `ufg probe ls`, `ufg record -f` | hand-written specs run in count / latency / arg modes, over kprobe, uprobe and tracepoint |
| **M6 recipe library** (done) | `perf:` probes, pairing by value with `match`, 15 recipes, `ufg recipes`, `ufg plan`, RecipePlanner; the cpu and page-faults recipes point at the builtin oncpu and pagefault graphs | common descriptions hit without a model |
| **M7 model planner (optional)** (done; evaluation set not run yet) | LLMPlanner (OpenAI), tools, redaction, saving and confirming Plans | planning success rate (real symbols, passing validation) on a set of evaluation descriptions reaches its target |
| **Roadmap** | interactive HTML (huge graphs), snapshots before process exit (perf mmap events, see §5.3), chain graphs (multi-level wakeups), cgroup filtering, USDT arguments, filtering on field equality (such as `op == FUTEX_WAIT`) | — |

---

## 12. Open questions

1. ~~**Direction of the wakeup graph**~~: decided (2026-12-07). Keep "wakee → waker → waker stack (root → leaf)" without changing the data order; upside-down icicle views use the existing `--inverted`; to look by wakeup mechanism, use offwake. Reasons in §4.3.
2. ~~**Should oncpu values be converted to time**~~: decided (2026-12-07). The data still stores sample counts, displayed with the estimated CPU time; see §5.4. (The earlier view that "time is not comparable across freq" was backwards: sample counts are what can't be compared directly.)
3. ~~**Thread names or process names**~~: decided (2026-12-07). Two levels by default, "process name → thread name", omitting the thread level when they are equal; `--comm process|thread|both`; see §3.3.
4. **offwake without a waker**: keep the `--` separator frame, so the preempted part is visible in the graph? The current design keeps it.
5. ~~**ProbeSpec format**~~: decided (2026-12-07). Both are supported: YAML for multi-probe and reusable specs, one-liners (`ufg record 'uprobe:libc:malloc' --value arg1`) for ad hoc investigation; one-liners turn into the same ProbeSpec internally and go through the same checks.
6. **Should the model be allowed to combine probes**: e.g. one plan with an entry probe and "intermediate key point" probes, giving multi-rooted flame graphs. More powerful, but validation and overhead estimation get more complex.
7. **An evaluation set for the model planner's success rate**: a batch of real troubleshooting descriptions with expected probes, as M7's acceptance criterion.
