# Go demos and their flame graphs

Small Go programs with fixed call chains and known answers, covering ufg's five builtin flame
graphs. They are the Go counterparts of the C demos in `../cdemo` and the Java demos in
`../javademo`. One binary, `godemo`, runs one demo per subcommand. `verify.py` checks every stack
against the expected answer.

| Subcommand | Graphs | Known answer |
|---|---|---|
| `oncpu` | on-CPU | two call chains, work 2:1 |
| `offcpu` | off-CPU | two chains sleeping 60ms vs 30ms (`nanosleep`) |
| `wake` | wakeup, off-wake | one reader woken in turn through two pipes, after 60ms vs 30ms |
| `lock` | wakeup, off-wake | file lock (`flock`) contention: the holder keeps the lock 60ms vs 30ms |
| `pagefault` | page faults | Go code touching 2N vs N fresh pages per round |
| `chan` | off-CPU | goroutines blocked on a channel: what the Go scheduler hides |

The SVGs here were recorded on the arm64 VM (Ubuntu 22.04, kernel 6.8), with `godemo` built by Go
1.27, 5 seconds each. All 41 checks passed. The numbers below come from that run.

## Running them

```bash
make build-linux godemo GOARCH_LINUX=arm64   # on any machine: cross-compile ufg and bin/godemo/ (arm64 or amd64)
# copy bin/ufg-linux-arm64 and bin/godemo/ to the Linux machine, then as root:
godemo/run.sh ./ufg-linux-arm64 5            # record all eight graphs into godemo/out/, check them
godemo/render.sh ./ufg-linux-arm64 godemo/out godemo/svg   # anywhere: render the folded files as SVG
```

No Go toolchain or other setup is needed on the Linux machine. The whole run takes about 45 seconds.

## What Go needs for readable stacks

Nothing. Go keeps frame pointers on amd64 and arm64, and its binaries carry a symbol table, so ufg
walks and names Go stacks like C stacks. Only two Go details show in the graphs:

- **Function names** are the full Go names: `main.pathALeaf`, `syscall.Nanosleep`, methods as
  `main.pipe.send`, closures as `main.start.func1` (the goroutine `start` launches for each demo thread,
  just above `runtime.goexit` in every demo stack). Assembly functions carry an ABI suffix,
  `runtime.goexit.abi0`.
- **Where stacks start.** A goroutine's stack starts at `runtime.goexit` (its return address points
  there), not at `_start` or a thread entry. The Go runtime also runs code on each thread's own
  scheduler stack (g0). Those stacks start at `runtime.mstart`, or at `runtime.mcall`,
  `runtime.systemstack` or `runtime.morestack`, where the runtime switches onto g0 and the
  frame-pointer chain ends. ufg treats all of these as complete stacks.

The demos mark their functions `//go:noinline` so that each stays a frame. Real code is often
inlined, and inlined functions do not show as frames.

## Blocking in Go: system calls vs the scheduler

This is the one thing to understand before reading Go off-CPU, wakeup or off-wake graphs.

The kernel only sees threads. A goroutine that blocks in a **system call** blocks its thread. Examples
are `read` on a plain file descriptor, `nanosleep` through `syscall.Nanosleep`, `flock`, or cgo
calls. The kernel records that thread's stack, which is the goroutine's own stack, so the graph shows
where in the Go code it waited. The `offcpu`, `wake` and `lock` demos block this way on purpose.

A goroutine that blocks in the **Go scheduler** does not block a thread. Examples are channels,
`sync.Mutex`, `sync.WaitGroup`, `time.Sleep`, and network I/O through the netpoller (which includes
`os.File` pipes and sockets). The goroutine is parked, and its thread goes on to run other goroutines,
or sleeps in the runtime (`runtime.stopm → futexsleep`, or `runtime.netpoll → epoll_wait`) when there
are none. The kernel sees only that sleep. So off-CPU time and wakeups land on runtime frames, not on
the code that waited. `chan-offcpu.svg` shows this: the consumer and the producer spend all their
time blocked, and none of it appears under `main.chanConsume` or `main.chanProduce`.

For goroutines that block in the scheduler, use Go's own block and mutex profiles
(`runtime.SetBlockProfileRate`, `runtime.SetMutexProfileFraction`, read with `go tool pprof`). Or put
a uprobe on the function of interest and measure its latency (see `../cdemo/README.md`, the
`probe-latency` graph). The on-CPU and page-fault graphs are not affected: running code is always on
its own stack.

## Reading the graphs

The general rules (width is the share, the bottom is the root, colors tell frame kinds apart,
click to zoom, `Ctrl-F` to search) are in `../cdemo/README.md`. Go-specific things you will see:

- **Thread names.** Each demo runs its goroutines locked to their own OS threads
  (`runtime.LockOSThread`) and names them, so `g-worker`, `gw-reader`, `gl-holder` and so on appear
  as threads. The Go runtime's own threads keep the process name, `godemo`, so their stacks sit
  directly on the process frame. A real Go program usually has only those: Go does not name threads,
  and goroutines move between threads. Then everything sits under the process frame, and the
  function names tell the work apart.
- **Runtime threads.** In the off-CPU, wakeup and off-wake graphs, Go's idle threads take a large
  share. Examples are `sysmon` (`runtime.sysmon → notetsleep`) and idle workers
  (`runtime.schedule → findRunnable → stopm`). In `offcpu.svg` they are 9.97s of the 14.95s total,
  and the demo's `g-sleeper` thread the other 4.98s. Click the demo's thread to zoom in on it.
- **Runtime wakeups.** When a goroutine comes back from a long system call, it may wake an idle
  thread to hand over its P (`runtime.exitsyscall → exitsyscallTryGetP → notewakeup → futex_wake`).
  A P is the runtime's slot for running Go code. `sysmon` wakes threads too (`retake → handoffp`).
  These show in the wakeup graphs as the demo threads waking `godemo`, next to the wakeups the
  demos are about.

## The graphs

### `oncpu.svg`

Two towers on `g-worker`: `runtime.goexit → main.start.func1 → main.workerLoop → pathAOuter → pathAMiddle → pathALeaf →
spin`, and the same for `pathB`. They have 326 : 169 samples (1.93). Every stack runs from
`runtime.goexit` down to the leaf, and all have names.

### `offcpu.svg`

`g-sleeper`: `main.sleeperLoop → sleepAOuter → sleepAInner → main.sleepMs → syscall.Nanosleep →
syscall.Syscall → … → __arm64_sys_nanosleep → do_nanosleep → schedule`. That is 3.30s, vs 1.68s for
`sleepB` (1.97), and the thread was blocked for 4.98s of the 5s window. The rest (9.97s) is runtime
threads.

### `wakeup.svg`

Find `gw-reader`. Above it are its two wakers:
- `gw-waker-a`, through `main.wakerALoop → wakerANotify → main.pipe.send → syscall.write → … →
  pipe_write → __wake_up_sync_key → … → try_to_wake_up`: 3.31s.
- `gw-waker-b`, through `wakerBNotify`: 1.66s.

That is 1.99. Each waker's wakeups of the reader come only through its own notify function.

The wakers have towers of their own as well. Each waits for a token the reader writes to another
pipe (`readerLoop → main.pipe.send`), and for its own `nanosleep`, which the timer interrupt ends
(`swapper/N`). The `godemo` towers are the runtime wakeups described above.

### `offwake.svg`

Each `gw-reader` tower has two parts:
- The blocked side: `main.readerLoop → readerAWait → main.pipe.recv → syscall.read → … → pipe_read →
  schedule`.
- Above `--`, the waker's stack upside down, from `try_to_wake_up` through `pipe_write` and
  `main.wakerANotify` to `gw-waker-a` at the top.

`readerAWait` pairs only with `wakerANotify` (3.26s) and `readerBWait` only with `wakerBNotify`
(1.68s). Crossed pairs weigh 0.

### `lock-wakeup.svg`

`gl-waiter` is woken by `gl-holder` in `main.holderLoop → holdA → holderUnlockA → main.flock →
syscall.Flock → … → __locks_wake_up_blocks → __wake_up → … → try_to_wake_up`. That is 3.07s, vs 1.60s
through `holdB` (1.92), matching the 60ms vs 30ms holds. The waker stack shows the line of the
holder's code that released the lock.

The holder's own towers come from its sleeps, which the timer interrupt ends (`swapper/N`), as in
the C mutex demo.

### `lock-offwake.svg`

The same two kinds of towers as in `../cdemo/README.md`'s mutex walkthrough:
- **`gl-waiter`** (4.75s): blocked in `main.waiterLoop → waiterLock → main.flock → syscall.Flock → … →
  locks_lock_inode_wait → schedule`. Above `--` is the holder's `holderUnlockA` / `holderUnlockB`,
  at 1.96. This answers "who made me wait for the lock".
- **`gl-holder`** (4.97s): blocked in `holdA → main.sleepMs → syscall.Nanosleep → … → schedule` while
  holding the lock, and woken by the timer. This answers "what the holder did with the lock".

Runtime threads take the remaining 19.6s of the 29.3s.

A `sync.Mutex` in place of `flock` would not show this. Its waiters park in the Go scheduler (see
above), so the graph would show only runtime frames.

### `pagefault.svg`

`g-toucher`: `main.toucherLoop → minorAOuter → minorATouch → main.touch` takes 1,611,776 faults, and
the `minorB` chain 805,632. That is exactly 2.00, with 100% of the faults under the two chains. Each
round maps fresh anonymous memory with `syscall.Mmap`, writes one byte per page in Go code, and
unmaps it, so every write is a fault in `main.touch`.

Ordinary Go allocations would show less: the Go heap reuses memory it has already touched. In a
real Go service, page faults mostly come from heap growth and from the GC, under `runtime.mallocgc`
and the GC workers (`runtime.gcBgMarkWorker`).

### `chan-offcpu.svg`

A consumer goroutine waits on a channel that a producer feeds every 60ms (`time.Sleep`). Both are
blocked nearly all the time, yet the graph's 14.79s are all in runtime threads:
- `runtime.mstart → schedule → findRunnable → stopm → notesleep → futexsleep → futex_wait`: idle
  threads.
- `runtime.mcall → park_m → schedule → findRunnable → netpoll → EpollWait`: a thread that parked a
  goroutine and waits in the netpoller, which also runs Go's timers.
- `runtime.sysmon`: the monitor thread.

`main.chanConsume` and `main.chanProduce` do not appear: 0s. This is the scheduler blocking
described above, recorded.

## Notes

- Also run on x86_64 (Ubuntu 24.04, kernel 7.0, `make godemo GOARCH_LINUX=amd64`): all 41 checks
  pass, with ratios between 1.96 and 2.01. The kernel frames have x86 names (`entry_SYSCALL_64`,
  `__x64_sys_nanosleep`). On x86 a preempted thread enters the scheduler through
  `exit_to_user_mode_loop` or `irqentry_exit`, where arm64 uses `do_notify_resume`. `verify.py`
  knows both, and leaves these few microseconds without a waker out of the pairing checks.
- The lock demo's file is created in `/dev/shm` and removed right away. The open descriptors keep
  it alive, so nothing is left behind.
