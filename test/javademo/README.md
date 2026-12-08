# Java demos and their flame graphs

Five small Java programs with fixed call chains and known answers, covering ufg's five builtin flame
graphs. They are the Java counterparts of the C demos in `../cdemo`. Each shows what the graph looks
like for a JVM, and `verify.py` checks every stack against the expected answer.

| Demo | Graphs | Known answer |
|---|---|---|
| `OnCpuDemo` | on-CPU | two call chains, work 2:1 |
| `OffCpuDemo` | off-CPU | two chains sleeping 60ms vs 30ms |
| `WakeDemo` | wakeup, off-wake | one reader woken in turn by two wakers, after 60ms vs 30ms |
| `LockDemo` | wakeup, off-wake | `ReentrantLock` contention: the holder keeps the lock 60ms vs 30ms |
| `PageFaultDemo` | page faults | Java code touching 2N vs N new pages per round |

The SVGs here were recorded on the arm64 VM (Ubuntu 22.04, kernel 6.8, OpenJDK 21.0.13), 5 seconds
each, with ufg at commit `c41ca46`. All 32 checks passed. The numbers below come from that run.

## Running them

On Linux, as root, with a JDK 17 or newer (`javac` and `jcmd` on PATH):

```bash
make build-linux                      # on the Mac: cross-compile ufg (GOARCH_LINUX=arm64 or amd64)
./run.sh ../../bin/ufg-linux-arm64 5   # compile, record all seven graphs into out/, check them
./render.sh ../../bin/ufg-linux-arm64 out .   # anywhere: render out/*.folded as SVG
```

`run.sh` starts each demo, waits for the JVM to warm up (`WARM=6` seconds), writes the JIT symbol map
with `jcmd`, records by pid with ufg, and stops the demo. The whole run takes about 1.5 minutes.

## What Java needs for readable stacks

Native code is easy for ufg: it walks frame pointers and reads symbols from the ELF files. Java code
needs two things from the JVM. Real services need them too, not only these demos:

1. **`-XX:+PreserveFramePointer`.** Without it, JIT-compiled code uses the frame pointer register for
   other things. The stack walk then stops at the first Java frame, and the graph shows only the JVM's
   native frames.
2. **A perf map, `/tmp/perf-<pid>.map`.** JIT code lives in anonymous memory with no symbol table, so
   ufg reads the method names from this file. Since JDK 17, `jcmd <pid> Compiler.perfmap` writes it.
   For older JDKs, use [perf-map-agent](https://github.com/jvm-profiling-tools/perf-map-agent). The
   map is a snapshot: methods compiled after it was written show as `[unknown]`. `run.sh` therefore
   rewrites it every second while recording, and ufg rereads the file when an address is missing and
   the file has changed.

Two more flags make the demo graphs tidy. They are not something to use in production:

- **`-Xcomp`** compiles every method before its first call. Normally a method that runs only once,
  such as a thread's endless loop, stays in the interpreter. The perf map then has one entry for the
  whole interpreter, so such frames show only as `Interpreter`. In a real service, expect a few
  `Interpreter` frames near the bottom of the stacks, and named frames for the hot code.
- **`-XX:CompileCommand=dontinline,*Demo*::*`** keeps each demo method as its own frame. Without it
  the JIT would merge `pathAOuter → pathAMiddle → pathALeaf` into one compiled method, and the graph
  would show only the outermost one. Inlining of JDK methods is left on, which is why
  `Semaphore.release` or `ReentrantLock.unlock` sometimes appear as frames and sometimes do not.

## Reading the graphs

The general rules (width is the share, the bottom is the root, colors tell frame kinds apart,
click to zoom, `Ctrl-F` to search) are in `../cdemo/README.md`. Java-specific things you will see:

- **The JVM's own frames.** At the bottom are the launcher and the thread entry (`JavaMain`,
  `thread_native_entry`, `JavaCalls::call_helper`, `StubRoutines`). At the top are the JVM's native
  code (`JVM_Sleep`, `Unsafe_Park`, `Parker::park`) and libc (`pthread_cond_wait`). The JVM on Ubuntu
  keeps frame pointers and symbols, so these frames have names.
- **Java frame names** have the form `RETURN Class.method(PARAMS)`, for example
  `void WakeDemo.readerAWait()`.
- **JVM housekeeping threads.** Recording a JVM by pid includes all of its threads: `VM Thread`,
  `VM Periodic Task`, `Monitor Deflation`, and `Attach Listener` (created when `jcmd` connects). They
  are idle and blocked almost all the time, so in the off-CPU, wakeup and off-wake graphs each takes
  about one recording's worth of time. In `offcpu.svg` the demo's main thread is only 22% of the
  22.0s total. Click the demo's thread (or `java` for the main thread) to zoom in on it.
- **Thread names** are the names given to `java.lang.Thread`, cut to 15 characters by the kernel
  (`VM Periodic Tas`). The main thread is named `java`, like the process, so it has no thread frame
  of its own.
- **Blocking goes through futexes.** `Thread.sleep`, `LockSupport.park`, `Object.wait` and
  `synchronized` all end in `futex_wait → schedule` in the kernel. Wakeups come from `futex_wake`
  (`Unsafe.unpark`), or from the timer interrupt when a timed wait expires (the waker then shows as
  `swapper/N`; see the `mutex-offwake.svg` walkthrough in `../cdemo/README.md`).

## The graphs

### `oncpu.svg`: OnCpuDemo

Two towers, `OnCpuDemo.main → pathAOuter → pathAMiddle → pathALeaf → spin` and the same for `pathB`,
at 330 : 165 samples (exactly 2.00). All 495 samples are named JIT frames; none are `[unknown]`.
`spin` is the hot loop and both chains call it, which is why it appears at the top of both towers.

### `offcpu.svg`: OffCpuDemo

`main → sleepAOuter → sleepAInner → Thread.sleep → Thread.sleep0 → JVM_Sleep →
JavaThread::sleep_nanos → PlatformEvent::park_nanos → pthread_cond_timedwait → … → futex_wait →
schedule`. That is 3.28s vs 1.66s for `sleepB` (1.98), and the main thread was blocked for 4.93s of
the 5s window. In JDK 21, `Thread.sleep` waits on a condition variable (a futex) rather than calling
`nanosleep`.

The rest of the graph (17.1s) is the JVM's housekeeping threads, waiting as described above.

### `wakeup.svg`: WakeDemo

Find `jw-reader` at the bottom. Above it are its two wakers:
- `jw-waker-a`, through `WakerA.run → wakerALoop → wakerANotify → Unsafe.unpark → Unsafe_Unpark →
  pthread_cond_signal → futex_wake → … → try_to_wake_up`: 3.28s.
- `jw-waker-b`, through `wakerBNotify`: 1.70s.

That is 1.94, and each waker's stacks contain only its own notify method.

The wakers have towers of their own as well. Each waits for a token that the reader hands it
(`readerLoop` releasing a `Semaphore`), and for its 60ms / 30ms sleep, which the timer interrupt ends.

### `offwake.svg`: WakeDemo

Each `jw-reader` tower has two parts:
- The blocked side: `readerLoop → readerAWait → AbstractQueuedSynchronizer.acquire →
  LockSupport.park → Unsafe.park → Parker::park → … → futex_wait → schedule`.
- Above `--`, the waker's stack upside down, from `try_to_wake_up` up through `wakerANotify` to
  `jw-waker-a` at the top.

`readerAWait` pairs only with `wakerANotify` (3.29s) and `readerBWait` only with `wakerBNotify`
(1.67s). Crossed pairs weigh 0.

### `lock-wakeup.svg`: LockDemo

`jl-waiter` is woken by `jl-holder` in `holderLoop → holdA → holderUnlockA → Unsafe.unpark → … →
futex_wake`: 3.16s vs 1.60s through `holdB` (1.98), matching the 60ms vs 30ms holds. `ReentrantLock`
parks a waiting thread and unparks it on `unlock`, so the waker stack is the place in the holder's
code that released the lock.

The holder's own towers come from its sleeps (`holdA` sleeps 60ms while holding the lock). Those are
woken by the timer interrupt, so their waker is `swapper/N`, exactly as in the C mutex demo.

### `lock-offwake.svg`: LockDemo

Two kinds of towers, as in `../cdemo/README.md`'s walkthrough:
- **`jl-waiter`** (4.71s): blocked in `waiterLoop → waiterLock → AbstractQueuedSynchronizer.acquire
  → LockSupport.park → … → schedule`. Above `--` is the holder's `holderUnlockA` / `holderUnlockB`,
  at 1.94. This answers "who made me wait for the lock".
- **`jl-holder`** (4.92s): blocked in `holdA → Thread.sleep → … → schedule` while holding the lock,
  and woken by the timer (`swapper/N`). This answers "what the holder was doing with the lock". If
  the holder computed instead of sleeping, it would not block, and you would look at its on-CPU
  graph instead.

### `pagefault.svg`: PageFaultDemo

`main → minorAOuter → minorATouch → touch → DirectByteBuffer.put → ScopedMemoryAccess.putByte`
takes 1,208,794 faults, and the `minorB` chain 604,313: exactly 2.00, 100% under the demo's chains.
Each round maps a region of a `/dev/shm` file, writes one byte per page, and unmaps it again
(`Unsafe.invokeCleaner`), so every write is a fresh fault in JIT-compiled Java code.

Ordinary Java allocations would not show this. The JVM reuses heap pages once they are touched, and
`ByteBuffer.allocateDirect` zeroes new memory itself, so those faults land in the JVM's native code
(still under the allocating Java frame, but less clear for a demo). A real service shows page faults
mostly in heap growth, GC, and direct or mapped buffers.

## Notes

- Also run on x86_64 (Ubuntu 24.04, kernel 7.0, 2 vCPUs and 412 MB of RAM, OpenJDK 21.0.13): all
  32 checks pass, with the same chains. All ratios are between 1.96 and 2.02 except on-CPU, which
  is 1.73: about 500 samples on a 2-vCPU machine vary more, as the C demos' on-CPU check did there. The kernel frames have x86
  names (`entry_SYSCALL_64`, `__x64_sys_futex`). Ubuntu 24.04's x86 libc has no names for its
  internal functions, so the thread entry shows as `[libc.so.6]`; install `libc6-dbg` to name it.
  On a machine that small, run with `STACK_STORAGE=16384`. The default stack maps (65536 entries,
  about 64 MB of locked kernel memory) pushed the JVM into swap, and recordings ran past their 5
  seconds.
- JIT code is not covered by `--unwind dwarf`: it has no `.eh_frame`, so its frames are walked by
  frame pointer either way. That is why `-XX:+PreserveFramePointer` is needed in any case.
- `run.sh` deletes each demo's perf map when the demo stops. PageFaultDemo deletes its `/dev/shm`
  file when it exits.
