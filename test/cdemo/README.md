# C demos and their flame graphs

Each program here has fixed call chains and a known answer: work split 2:1, sleeps of 60ms vs 30ms,
exactly 4 small mallocs per large one, and so on. That makes them good for two things: learning what
each kind of ufg flame graph looks like, and checking that ufg's stacks and values are right
(`verify.py` checks every stack against the expected answer).

The SVGs in this directory were recorded on an arm64 VM (Ubuntu 22.04, kernel 6.8), 5 seconds per
recording, with ufg at commit `271f7c6`. Every check passed. The numbers below come from that run;
another run gives slightly different numbers.

## Making them

```bash
make cdemo build-linux                    # on the Mac: cross-compile the demos and ufg (arm64 by default)
# on Linux, as root: run every demo, record each graph into out/*.folded, check them all
./run.sh ../ufg-linux-arm64 5
# anywhere: render the folded files as SVG into this directory
./render.sh ../ufg-linux-arm64 out .
```

`make vm-test` does the build, push, recording and checks on a Linux VM in one step
(see `scripts/vm/vm.sh`); it does not render SVGs.

## Reading a flame graph

- Each box is a function, and the box above it is a function it called. The bottom is where execution
  starts (the process and thread names, then `_start`, `main`, ...); the top edge is the leaf, the
  function that was actually running, blocked or faulting.
- **Width is the share of the total**, not time order. Left to right is alphabetical, so boxes that
  sit side by side did not necessarily run one after the other.
- Colors tell kinds of frames apart. They do not encode values: red-yellow is user code and orange is
  the kernel (on-CPU); blue is the blocked side (off-CPU); cyan is wakers; green is memory; gray is
  synthetic frames such as `--` and `[probe:…]`.
- Click a box to zoom into it, and click `all` to reset. `Ctrl-F` (or Search at the top right)
  highlights matching functions and shows their share.
- Hover for the exact value. On-CPU graphs also show the estimated CPU time (samples ÷ 99 Hz).

Kernel frames are written with arm64 names here (`el0t_64_sync`, `__arm64_sys_nanosleep`, ...); on
x86_64 the same paths go through `entry_SYSCALL_64`, `__x64_sys_nanosleep`, and so on.

## The graphs

### On-CPU: where the CPU time goes

| File | Demo | What you see |
|---|---|---|
| `oncpu.svg` | `oncpu_demo` | Two towers, `main → path_a_outer → path_a_middle → path_a_leaf` and the same for `path_b`, at 330 : 165 samples (2.00). `perf record -g` on the same process over the same window got 1.98, with identical chains. |
| `leaf-oncpu.svg` | `leaf_demo` | `main → spin_outer → spin_mid → naked_spin`. `naked_spin` has no frame record, so a plain frame-pointer walk would skip `spin_mid`; ufg restores it from the link register. The other half of the time this demo sleeps, which is in `leaf-offcpu.svg`. |
| `cpp.svg` | `cpp_demo` | Readable C++ names, `main → ufg::Engine::run_a → ufg::Worker<2>::spin` (326 samples) and `run_b → Worker<1>` (169), with no mangled `_ZN…` names left. |
| `cpp-full.svg` | `cpp_demo` | The same with `--demangle full`: `ufg::Engine::run_a(long) → ufg::Worker<2>::spin(long)`. |
| `jit.svg` | `jit_demo` | The top frames `jit_spin_a` / `jit_spin_b` (331 : 164) are code generated at run time in an anonymous mapping. Their names come from `/tmp/perf-<pid>.map`, as Java, Node and .NET write it. The two functions are byte-for-byte identical, so only the map tells them apart. |
| `oncpu-stripped.svg` | `oncpu_demo_stripped` | A stripped copy of `oncpu_demo`, with the symbols only in `.debug/oncpu_demo_stripped.debug`. ufg finds the file through `.gnu_debuglink`, so the graph looks the same as `oncpu.svg`. |
| `oncpu-stripped-nodebug.svg` | `oncpu_demo_stripped` | The same recording with the debug file moved away: all 495 samples end in `[oncpu_demo_stripped]`. This is what a stripped binary looks like without debug info. |

Width is samples at 99 Hz. 495 samples in 5 seconds means one CPU kept busy the whole time.

### Off-CPU: what threads wait for

| File | Demo | What you see |
|---|---|---|
| `offcpu.svg` | `offcpu_demo` | `sleep_a_inner` (60ms sleeps) and `sleep_b_inner` (30ms), followed by the kernel path `__arm64_sys_nanosleep → hrtimer_nanosleep → do_nanosleep → schedule`: 3.29s : 1.66s (1.98), 4.95s blocked in a 5s window. |
| `leaf-offcpu.svg` | `leaf_demo` | `main → sleep_outer → sleep_mid → naked_nanosleep`, 3.10s, with `sleep_mid` restored as in `leaf-oncpu.svg`. |

Width is blocked time. Blocked time adds up across threads, so a graph of several threads can exceed
the recording time.

### Wakeup: who woke the thread, from which code

The bottom two frames are the **woken** thread (process, then thread); above them come the **waker**'s
process, thread and stack, ending in `try_to_wake_up`. Width is how long the woken thread had been
blocked.

| File | Demo | What you see |
|---|---|---|
| `wakeup.svg` | `wake_demo` | `ufg-reader` blocks reading a pipe and is woken by `ufg-writer` through `writer_outer → writer_notify → write → vfs_write → pipe_write → … → try_to_wake_up`: 4.93s, nearly all of the 5s. |
| `wakepair-wakeup.svg` | `wakepair_demo` | One reader woken in turn by two wakers: `pr-waker-a` (after 60ms) 3.29s and `pr-waker-b` (after 30ms) 1.70s, 1.94. The two wakers' stacks never mix. |
| `wakepair-wakeup-thread.svg` | `wakepair_demo` | The same with `--comm thread`: the roots are thread names only (`pr-reader;pr-waker-a`), as BCC and perf show them. |
| `wakepair-wakeup-process.svg` | `wakepair_demo` | With `--comm process`: process names only (`wakepair_demo;wakepair_demo`), which merges the threads. |
| `mutex-wakeup.svg` | `mutex_demo` | Lock contention through real glibc: `mx-waiter` is woken by `mx-holder` in `holder_unlock_a/b → pthread_mutex_unlock → … → futex_wake → wake_up_q → try_to_wake_up`, 3.09s : 1.59s (1.95), matching the 60ms vs 30ms holds. glibc internals show as `[libc.so.6]` unless `libc6-dbg` is installed. |

### Off-Wake: the blocked stack and its waker in one tower

The lower half (blue) is the **blocked** thread's stack, from its root up to `schedule`. The gray `--`
separates the two halves. Above it (cyan) is the **waker's** stack upside down: `try_to_wake_up` sits
right above `--`, and the waker's thread and process names are at the very top. So each tower reads
"this code waited there, and that code ended the wait".

| File | Demo | What you see |
|---|---|---|
| `offwake.svg` | `wake_demo` | `reader_outer → reader_inner → read → … → pipe_read → schedule`, then `--`, then the writer's `pipe_write → vfs_write → … → writer_notify → writer_outer → … ufg-writer`: 4.93s. |
| `wakepair-offwake.svg` | `wakepair_demo` | `reader_a_wait` pairs only with `waker_a_notify` (3.30s) and `reader_b_wait` only with `waker_b_notify` (1.67s); crossed pairs weigh 0. |
| `mutex-offwake.svg` | `mutex_demo` | Blocked side `waiter_loop → waiter_lock → pthread_mutex_lock → __lll_lock_wait → … → futex_wait → schedule`, waker side the holder's unlock: 4.69s. |

Two things in these graphs look odd but are correct:

- **Towers other than the reader's.** Recording by process (`-p`) includes the blocking of every
  thread in it. The wakers block too, in their own sleeps, and they are woken by timer interrupts, so
  they get towers of their own with an hrtimer path on the waker side. That is also why the total is
  more than 5 seconds: about threads × recording time.
- **A waker named `swapper/N`.** A wakeup from an interrupt on an idle CPU runs in that CPU's idle
  task, which the kernel names `swapper/N`. See the `mutex-offwake.svg` walkthrough below.

#### Walkthrough: `mutex-offwake.svg`

The graph has two kinds of towers, and only one of them is about the lock.

| Thread | Blocked in | Woken by | Time |
|---|---|---|---|
| `mx-waiter` | `pthread_mutex_lock` (waiting for the lock) | `mx-holder`, in `holder_unlock_a/b → pthread_mutex_unlock → futex_wake` | 4.69s (47.5%) |
| `mx-holder` | the sleep inside `hold_a` / `hold_b` | the timer interrupt, on `swapper/0` and `swapper/1` | 4.71s (47.8%) |
| `mx-holder` | the 2ms sleep between holds in `holder_loop` | the timer interrupt | 0.23s |
| `mx-waiter` | a short sleep in `waiter_loop` | the timer interrupt | 0.25s |

**The waiter's tower answers "who made me wait for the lock".** The blocked side ends in
`pthread_mutex_lock → __lll_lock_wait → futex_wait → schedule`. Above `--` is the holder's
`pthread_mutex_unlock` call, under `holder_unlock_a` (twice as wide) and `holder_unlock_b`. These
are the places that released the lock. `holder_unlock_a` is twice as wide because `hold_a` keeps the
lock twice as long.

**The holder's towers answer "what was the holder doing while it held the lock".** The holder is
blocked as well, but not on the lock:

```c
void hold_a(void) { pthread_mutex_lock(&mu); raw_sleep_ms(60); holder_unlock_a(); }
```

It holds the lock while sleeping 60ms (30ms in `hold_b`), standing in for work done under the lock.
So its blocked side ends in `nanosleep → hrtimer_nanosleep → do_nanosleep → schedule`.

The sleep is ended by the timer interrupt (`hrtimer_interrupt → hrtimer_wakeup → wake_up_process →
try_to_wake_up`), not by another thread. An interrupt runs in whatever task the CPU was running at
that moment. With the waiter waiting for the lock and the holder asleep, the CPU had nothing to do,
so it was running its idle task: `do_idle → cpuidle_idle_call → default_idle_call`, which started
from `start_kernel` (CPU 0) or `secondary_start_kernel` (the other CPUs). The kernel names that task
`swapper/N`, after the CPU number. **"Woken by swapper/1" therefore means "the timer fired while
CPU 1 was idle".** No thread called a wakeup function.

The waiter cannot be the one that woke the holder. While the holder sleeps, the waiter is itself
blocked in `pthread_mutex_lock`. Wakeups go one way: the holder wakes the waiter by unlocking, and a
timer wakes the holder. In this run the holder never blocked waiting for the lock, so the graph has
no "mx-holder woken by mx-waiter" tower.

The total is 9.87s rather than 5s because `-p` records every thread of the process, and both threads
were blocked for about 5 seconds.

In a real program, the holder's blocked side is where to look next. It might be I/O, another lock,
or a sleep, as here. If the holder computes while holding the lock instead, it never blocks, so it
does not show up here; look at the on-CPU graph of the same process. To see only the waiting side,
record the waiter's thread alone (`-t TID`), or click `mx-waiter` in the SVG to zoom in.

### Page faults: which code touches new memory

| File | Demo | What you see |
|---|---|---|
| `pagefault-minor.svg` | `pagefault_demo` | `minor_a_touch` 58880 and `minor_b_touch` 29440 faults (exactly 2.00); in total 88320, the same as `perf stat` over the same window. |
| `pagefault-major.svg` | `pagefault_demo` | A single tower, `main → major_outer → major_read`, with 92555 major faults (`perf stat`: 92048). The demo drops the file's page cache every round, so each read goes to disk. The anonymous-memory paths have no major faults. |

Width is the number of faults (every fault is recorded, `--period 1`). Minor faults are new memory
being touched for the first time; major faults had to wait for disk.

### Custom probes: any event tied to stacks

These are recorded with probes rather than a builtin graph type. Each probe adds a gray root frame,
`[probe:NAME]`.

| File | How it was recorded | What you see |
|---|---|---|
| `probe-malloc-count.svg` | `ufg record uprobe:libc:malloc` | `malloc` calls by stack: `alloc_small` 4 times per round and `alloc_big` once (0.250). The caller of `malloc` is restored from the return address, because the probe fires before `malloc` sets up its frame. |
| `probe-malloc-bytes.svg` | `ufg record --recipe malloc-bytes` (the first argument of `malloc`) | The same calls weighted by size: 65536 vs 4 × 4096 bytes per round, so `alloc_big` is 4.000× as wide; 12.9MB in all. |
| `probe-latency.svg` | `ufg record -f probe_latency.yaml` (uprobe + uretprobe pairs) | Time spent in `slow_op` (20ms once per round) vs `fast_op` (5ms twice): 3.28s : 1.75s (1.87; the fixed per-call overhead weighs more in the short calls), 5.02s in all. |
| `usdt-req-count.svg` | `ufg record usdt:usdt_demo:ufgdemo:req__start` | A USDT probe with a semaphore, compiled into two places: `handle_fast` fires twice as often as `handle_slow` (2.006). |
| `usdt-tick-count.svg` | `ufg record usdt:usdt_demo:ufgdemo_plain:tick` | A USDT probe without a semaphore: `emit_a` vs `emit_b` exactly 2.000. |
| `usdt-latency.svg` | `ufg record -f usdt_latency.yaml` (`req__start` → `req__done`) | Request latency by handler: `handle_slow` vs `handle_fast` 1.88, 4.99s in all. |

## When the numbers look off

- The 2:1 ratios are checked within a tolerance (about 1.6–2.5). Timing ratios on small or busy
  machines vary more. On a 2-core cloud VM the on-CPU ratio has come out as low as 1.6 during the full
  test suite, while separate runs there gave 1.9–2.1.
- Processes that exit before ufg reads their memory maps show `[unknown]` user frames. The demos run
  until they are killed, so this does not happen here.
- Under memory pressure, the stack of a thread can be paged out while it waits. Stack walking cannot
  fault pages in (neither can perf's), so those stacks are cut short. `major_read` writes to its stack
  on every iteration so that this cannot happen for a whole loop at once.
