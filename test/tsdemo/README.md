# TypeScript demos and their flame graphs

Small TypeScript programs, run by Node.js, with fixed call chains and known answers, covering ufg's
five builtin flame graphs. They are the TypeScript counterparts of the C demos in `../cdemo`. One
file, `tsdemo.ts`, runs one demo per subcommand in named worker threads. `verify.py` checks every
stack against the expected answer.

| Subcommand | Graphs | Known answer |
|---|---|---|
| `oncpu` | on-CPU | two call chains, work 2:1 |
| `offcpu` | off-CPU | two chains sleeping 60ms vs 30ms (`Atomics.wait` with a timeout) |
| `wake` | wakeup, off-wake | one reader woken in turn by two wakers through `Atomics.notify`, after 60ms vs 30ms |
| `lock` | wakeup, off-wake | contention on a mutex built from `Atomics`: the holder keeps it 60ms vs 30ms |
| `pagefault` | page faults | TypeScript code touching 2N vs N fresh pages per round |

The SVGs here were recorded on the arm64 VM (Ubuntu 22.04, kernel 6.8), with Node.js v24.23.0 (the
official linux-arm64 build), 5 seconds each. All 37 checks passed. The numbers below come from that
run.

## Running them

On Linux, as root, with Node.js 23.6 or newer, which runs `.ts` files directly (type stripping), so
no `tsc` or other build step is needed:

```bash
./run.sh ../../bin/ufg-linux-arm64 5            # record all seven graphs into out/, check them
./render.sh ../../bin/ufg-linux-arm64 out .     # anywhere: render out/*.folded as SVG
```

`run.sh` uses `node` from PATH if it is new enough, or a Node unpacked under `~/.local/node-*`. Set
`NODE` to choose one. The whole run takes about 50 seconds.

## What Node needs for readable stacks

V8 compiles JavaScript to machine code at run time, so, like Java, it needs a perf map:

1. **`--perf-basic-prof`** writes `/tmp/perf-<pid>.map`, the address and name of every piece of code
   V8 generates, as it generates it. ufg reads it as it does for Java and Python. The file only ever
   grows, so a long-running process should use `--perf-basic-prof-only-functions`, which leaves out
   V8's stubs.
2. **`--interpreted-frames-native-stack`.** V8 first runs a function in its interpreter (Ignition),
   which is one piece of code shared by every function. Without this flag, all interpreted functions
   show as one `Builtins_InterpreterEntryTrampoline`. With it, each interpreted function gets its own
   copy of the trampoline and its own perf map entry.

V8 keeps frame pointers in the code it generates, and the walk also gets through the C++ code of
Node's official linux-arm64 build: from `thread_start` through Node's worker
startup and V8's entry code, through every JavaScript frame, to the system call.

The demos also run with `--no-turbo-inlining --no-maglev-inlining`, so that each demo function
stays a frame. Without those flags, V8's optimizing compilers would merge small functions into their
callers. Don't use them in production.

## Reading the graphs

The general rules (width is the share, the bottom is the root, colors tell frame kinds apart,
click to zoom, `Ctrl-F` to search) are in `../cdemo/README.md`. Node-specific things you will see:

- **JavaScript frames** are `JS:<tier><name> <file>:<line>:<column>`, for example
  `JS:*'spin file:///…/tsdemo.ts:67:14`. The line and column are those of the `.ts` file: type
  stripping replaces the types with spaces, so positions do not move. The tier mark is how V8 ran the
  code at that moment: `~` interpreted, `^` Sparkplug (baseline), `+` Maglev, `*` TurboFan, and some
  optimized code also carries a `'`. As a function warms up, V8 compiles it again, and the same
  function then appears as more than one box next to each other. In `oncpu.svg`, `pathALeaf` and
  `pathBLeaf` are `JS:+` for 445 samples and `JS:~` for 50. Search for the plain name (`pathALeaf`)
  to highlight all of its tiers at once.
- **V8 and Node frames** carry their C++ names: `Builtins_…` (V8's own generated builtins),
  `v8::internal::Builtin_AtomicsWait`, `node::worker::Worker::Run`, `uv_run`.
- **Thread names.** A worker thread is named after the worker's `name` option (`ts-reader`, at most
  15 characters). Node renames the main thread `MainThread`, which also becomes the process name, so
  every stack starts with `MainThread`. V8's background threads (`V8Worker`, for GC and compilation)
  appear too.
- **Blocking in a JavaScript thread.** Atomics.wait blocks the thread:
  `Builtin_AtomicsWait → FutexEmulation::WaitSync → absl::CondVar → … → futex_wait`, under the
  JavaScript frames that called it. So do the `…Sync` functions of `fs` and `child_process`. These
  show in off-CPU graphs with their JavaScript callers. Most Node code waits differently, though: an
  `await`, a timer or a callback does not block the thread. The async function is no longer on any
  stack, and the thread waits for the next event in libuv (`uv_run → uv__io_poll → epoll_pwait`). So
  an off-CPU graph of an ordinary Node server shows mostly `epoll_pwait` under `uv_run`, much like
  goroutines in Go (see `../godemo/README.md`). Find where an async function spends its time with
  `node --cpu-prof`, the inspector, or a uprobe on the function of interest.
- **V8's own lock.** `Atomics.wait` and `Atomics.notify` share one process-wide mutex
  (`FutexEmulation`, an `absl::Mutex`). Rarely, a thread in `Atomics.notify` waits a few microseconds
  for a thread in `Atomics.wait`, and is woken when that thread releases the mutex. `verify.py`
  reports these separately. In this run they amounted to less than a millisecond.

## The graphs

### `oncpu.svg`

Two towers on `ts-worker`: `… node::worker::Worker::Run → … → JS:runRole → JS:workerLoop →
JS:pathAOuter → JS:pathAMiddle → JS:pathALeaf → JS:spin`, and the same for `pathB`, at 328 : 167
samples (1.96). Each tower is split by tier near its start, as described above.

### `offcpu.svg`

`ts-sleeper`: `JS:sleeperLoop → JS:sleepAOuter → JS:sleepAInner → JS:sleepMs →
Builtin_AtomicsWait → FutexEmulation::WaitJs32 → FutexEmulation::WaitSync →
v8::base::ConditionVariable::WaitFor → absl::CondVar::WaitCommon → … → futex_wait → schedule`. That
is 3.28s, vs 1.66s for `sleepB` (1.97), and the thread was blocked for 4.95s of the 5s window. The
main thread waits in libuv's `epoll_pwait` for the whole recording without waking up, so it is not in
the graph.

### `wakeup.svg`

Find `ts-reader`. Above it are its two wakers:
- `ts-waker-a`, through `JS:wakerALoop → JS:wakerANotify → JS:semPost → Builtin_AtomicsNotify →
  FutexEmulation::Wake → absl::Mutex::UnlockSlow → FutexWaiter::Post → … → futex_wake →
  try_to_wake_up`: 3.28s.
- `ts-waker-b`, through `wakerBNotify`: 1.66s.

That is 1.97. V8 wakes a waiting thread by releasing a per-thread semaphore, which is why
`absl::Mutex::UnlockSlow` and `FutexWaiter::Post` show above `FutexEmulation::Wake`.

The wakers have towers of their own: each waits for a token the reader posts (`JS:readerLoop →
JS:semPost`), and for its own `Atomics.wait` timeout, which the timer interrupt ends (`swapper/N`).

### `offwake.svg`

Each `ts-reader` tower has two parts:
- The blocked side: `JS:readerLoop → JS:readerAWait → JS:semWait → Builtin_AtomicsWait → … →
  futex_wait → schedule`.
- Above `--`, the waker's stack upside down, from `try_to_wake_up` through `Builtin_AtomicsNotify`
  and `JS:wakerANotify` to `ts-waker-a` at the top.

`readerAWait` pairs only with `wakerANotify` (3.29s) and `readerBWait` only with `wakerBNotify`
(1.70s). Crossed pairs weigh 0.

### `lock-wakeup.svg`

`ts-waiter` is woken by `ts-holder` in `JS:holderLoop → JS:holdA → JS:holderUnlockA →
JS:mutexUnlock → Builtin_AtomicsNotify → … → futex_wake`. That is 3.10s, vs 1.60s through `holdB`
(1.94), matching the 60ms vs 30ms holds. The holder's own towers come from its timed waits, which the
timer interrupt ends (`swapper/N`).

### `lock-offwake.svg`

- **`ts-waiter`** (4.71s): blocked in `JS:waiterLoop → JS:waiterLock → JS:mutexLock →
  Builtin_AtomicsWait → … → futex_wait`. Above `--` is the holder's `JS:holderUnlockA` /
  `JS:holderUnlockB`, at 1.93. This answers "who made me wait for the lock".
- **`ts-holder`** (4.93s): blocked in `JS:holdA → JS:sleepMs → Builtin_AtomicsWait` while holding the
  lock, woken by the timer. This answers "what the holder did with the lock".

### `pagefault.svg`

`ts-toucher`: `JS:toucherLoop → JS:minorAOuter → JS:minorATouch → JS:touch` takes 1,473,080 faults,
and the `minorB` chain 736,512. That is exactly 2.00, with 100% of the faults under the two chains. The
demo uses a resizable `ArrayBuffer` (`new ArrayBuffer(0, { maxByteLength })`). V8 reserves the
address space once. Each round grows the buffer, writes one byte per page from optimized JavaScript,
and shrinks it to 0, which gives the pages back to the kernel. So every write is a fault directly in
`JS:touch`.

Ordinary allocations would show less. V8's heap and the allocator reuse memory they have already
touched. In a real Node service, page faults mostly come from heap growth, from V8's GC (on the
`V8Worker` threads), and from large `Buffer`s.

## Notes

- Also run on x86_64: a 412MB, 2-core machine with Ubuntu 24.04, kernel 7.0, and the official
  linux-x64 build of Node.js v24.23.0. The call chains, the ratios (1.94 to 2.06), the wake pairs and
  the page faults all pass. The checks that every worker stack reaches `thread_start` fail: each
  stack stops at the outermost `v8::internal::Invoke`. This is memory, not frame pointers.
  - A ptrace walk of the stopped worker follows the frame-pointer chain through all 38 frames, from
    JIT code through `Invoke`, `uv_run` and `Worker::Run` down to `clone`.
  - The worker spends its whole life inside one microtask, so the stack pages under that `Invoke`
    are written once at startup and never touched again.
  - Once ufg starts (about 75MB of memory, plus 43MB of locked BPF maps), the kernel swaps out about
    45MB of Node, including exactly those pages (`/proc/<pid>/pagemap`). A smaller `--stack-storage`
    does not change this.
  - BPF cannot fault pages in, so the frame-pointer walk and `--unwind dwarf` both stop at the
    first swapped-out page (dwarf reports it as `read_ra`).
  - The same memory pressure puts a few `do_swap_page` samples into `sleepA` / `sleepB`.

  On the arm64 VM, which has more memory, the stacks reach `thread_start`. The kernel frames have x86
  names (`entry_SYSCALL_64`, `__x64_sys_futex`), and the rest looks the same.
- `run.sh` deletes each demo's perf map when the demo stops.
