# C# demos and their flame graphs

A small C# program with fixed call chains and known answers, covering ufg's five builtin flame
graphs. It is the C# counterpart of the C demos in `../cdemo`. One program, `Program.cs`, runs one
demo per subcommand, and `verify.py` checks every stack against the expected answer.

| Subcommand | Graphs | Known answer |
|---|---|---|
| `oncpu` | on-CPU | two call chains, work 2:1 |
| `offcpu` | off-CPU | two chains sleeping 60ms vs 30ms (`Thread.Sleep`) |
| `wake` | wakeup, off-wake | one reader woken in turn by two wakers setting an `AutoResetEvent`, after 60ms vs 30ms |
| `lock` | wakeup, off-wake | `lock` (Monitor) contention: the holder keeps the lock 60ms vs 30ms |
| `pagefault` | page faults | C# code writing to 2N vs N fresh pages per round (`mmap`) |

The SVGs here were recorded on the arm64 VM (Ubuntu 22.04, kernel 6.8), with Ubuntu's .NET 8
(`dotnet-sdk-8.0` 8.0.134), 5 seconds each. All 41 checks passed. The numbers below come from that
run.

## Running them

On Linux, as root, with the .NET 8 SDK (`apt install dotnet-sdk-8.0` on Ubuntu 22.04 and later):

```bash
./run.sh ../../bin/ufg-linux-arm64 5            # build, record all seven graphs into out/, check them
./render.sh ../../bin/ufg-linux-arm64 out .     # anywhere: render out/*.folded as SVG
```

`run.sh` builds `build/csharpdemo.dll` the first time (as the directory's owner, so dotnet's caches
stay out of root's home). The whole run takes about 50 seconds.

## What .NET needs for readable stacks

- **`DOTNET_PerfMapEnabled=1`**. The runtime writes the code it compiles to `/tmp/perf-<pid>.map`,
  which ufg reads, as for Java. Without it, JIT code is `[unknown]` (or `[memfd:doublemapper]`, below).
- **`DOTNET_ReadyToRun=0`** (optional). Most framework code ships precompiled (ReadyToRun), and the
  perf map does not name it. With this setting the runtime compiles those methods too, so
  `Thread.Sleep` and `EventWaitHandle.Set` get names. It costs some start-up time.
- **Frame pointers** come for free: the JIT keeps them in every method it compiles.

`run.sh` sets both variables. Nothing else is needed; the demo methods are `NoInlining` only so each
one stays a frame.

.NET 7 and later run their JIT code from a memfd (`/memfd:doublemapper` in `/proc/<pid>/maps`), mapped
twice, writable and executable (W^X). ufg treats memfd mappings like anonymous ones and names them
from the perf map.

The runtime's native code (`libcoreclr.so`) is stripped on Ubuntu, so it shows as `[libcoreclr.so]`.
Ubuntu has the debug files (`dotnet-runtime-dbg-8.0`, or `dotnet-runtime-8.0-dbgsym` from the ddebs
repository); they were not installed for these graphs. `verify.py` therefore checks the C# frames and
the kernel frames by name.

## Reading the graphs

The general rules are in `../cdemo/README.md`. C#-specific things you will see:

- **C# frames** look like `uint64 [csharpdemo] CsDemo.Program::PathALeaf()[QuickJitted]`: return type,
  assembly, class and method, parameters, and the tier the code was compiled at. The runtime
  recompiles hot methods (`QuickJitted` → `OptimizedTier1`, or `OptimizedTier1OSR` for a running
  loop), and every version is its own perf map entry, so one method can split into neighbouring
  boxes of the same name. Search for `CsDemo` to highlight the demo's frames.
- **Thread names.** `Thread.Name` names the OS thread, so the demo threads are `cs-worker`,
  `cs-reader` and so on; the runtime's own threads are `.NET Finalizer`, `.NET SynchManag` and the like.
  Each stack starts at `thread_start → start_thread`, goes through the runtime (`[libcoreclr.so]`)
  and `Thread.StartCallback → StartHelper.Run`, then the demo's code.
- **Blocking keeps the C# frames.** `Thread.Sleep`, `WaitHandle.WaitOne` and contended `Monitor.Enter`
  all end in the runtime's `pthread_cond_wait` / `pthread_cond_timedwait` (a futex), under the C#
  frame that waited. Wakeups come from `pthread_cond_signal` under the C# frame that set the event or
  released the lock.

## The graphs

### `oncpu.svg`

`cs-worker`: `… → Thread.StartCallback → … → Program::WorkerLoop → Program::PathAOuter →
Program::PathAMiddle → Program::PathALeaf → Program::Spin` at 335 samples, and the same for `PathB`
at 160 (2.09).

### `offcpu.svg`

`cs-sleeper`: `Program::SleeperLoop → Program::SleepAOuter → Program::SleepAInner → Thread::Sleep →
[libcoreclr.so] → pthread_cond_timedwait → … → futex_wait → schedule`. That is 3.29s, vs 1.63s for
`SleepB` (2.02); the thread was blocked for 4.93s of the 5s window.

### `wakeup.svg`

Find `cs-reader`. Above it are its two wakers:
- `cs-waker-a`, through `Program::WakerALoop → Program::WakerANotify → EventWaitHandle::Set →
  Interop+Kernel32::SetEvent → [libcoreclr.so] → pthread_cond_signal → … → futex_wake →
  try_to_wake_up`: 3.28s.
- `cs-waker-b`, through `WakerBNotify`: 1.70s.

That is 1.94, and each waker's wakeups of the reader come only from its own notify method.

### `offwake.svg`

Each `cs-reader` tower has two parts:
- The blocked side: `Program::ReaderLoop → Program::ReaderAWait → WaitHandle::WaitOneNoCheck →
  [libcoreclr.so] → pthread_cond_wait → … → futex_wait → schedule`.
- Above `--`, the waker's stack upside down, from `try_to_wake_up` through `pthread_cond_signal` and
  `Program::WakerANotify` to `cs-waker-a` at the top.

`ReaderAWait` pairs only with `WakerANotify` (3.29s) and `ReaderBWait` only with `WakerBNotify`
(1.67s). Crossed pairs weigh 0.

### `lock-wakeup.svg`

`cs-waiter` is woken by `cs-holder` in `Program::HolderLoop → Program::HoldA → Program::HolderUnlockA
→ [libcoreclr.so] → pthread_cond_signal → futex_wake`. That is 3.16s, vs 1.57s through `HoldB` (2.02),
matching the 60ms vs 30ms holds. `Monitor.Exit` is inlined into `HolderUnlockA`, so it has no frame
of its own.

### `lock-offwake.svg`

`cs-waiter` (4.74s): blocked in `Program::WaiterLoop → Program::WaiterLock → [libcoreclr.so] →
pthread_cond_wait → … → futex_wait`. Above `--` is the holder's `Program::HolderUnlockA` /
`Program::HolderUnlockB`, at 2.01. A contended `Monitor.Enter` spins briefly before it blocks; the
spinning is on-CPU time and not in this graph.

### `pagefault.svg`

`cs-toucher`: `Program::ToucherLoop → Program::MinorAOuter → Program::MinorATouch → Program::Touch`
takes 1,680,384 faults, and the `MinorB` chain 840,192. That is exactly 2.00, with 100% of the faults
under the two chains. Each round maps fresh anonymous memory (`mmap` through P/Invoke), writes one
byte per page from C#, and unmaps it, so every write faults in `Program::Touch` itself.

## Notes

- `run.sh` deletes each demo's perf maps (`/tmp/perf-<pid>.map`, `/tmp/perfinfo-<pid>.map`) when the
  demo stops.
- The demos have not been run on x86_64 yet: the x86 test machine has 412MB of memory, too little for
  the .NET SDK.
