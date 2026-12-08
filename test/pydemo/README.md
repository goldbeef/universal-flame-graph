# Python demos and their flame graphs

Small Python programs with fixed call chains and known answers, covering ufg's five builtin flame
graphs. They are the Python counterparts of the C demos in `../cdemo`. One script, `pydemo.py`,
runs one demo per subcommand, and `verify.py` checks every stack against the expected answer.

| Subcommand | Graphs | Known answer |
|---|---|---|
| `oncpu` | on-CPU | two call chains, work 2:1 |
| `offcpu` | off-CPU | two chains sleeping 60ms vs 30ms (`time.sleep`) |
| `wake` | wakeup, off-wake | one reader woken in turn by two wakers releasing locks, after 60ms vs 30ms |
| `lock` | wakeup, off-wake | `threading.Lock` contention: the holder keeps the lock 60ms vs 30ms |
| `pagefault` | page faults | Python code touching 2N vs N fresh pages per round (`mmap`) |

The SVGs here were recorded on the arm64 VM (Ubuntu 22.04, kernel 6.8), with CPython 3.13.18 (a
python-build-standalone build, as uv installs it), 5 seconds each. All 38 checks passed. The
numbers below come from that run.

## Running them

On Linux, as root, with Python 3.12 or newer:

```bash
./run.sh ../../bin/ufg-linux-arm64 5            # record all seven graphs into out/, check them
./render.sh ../../bin/ufg-linux-arm64 out .     # anywhere: render out/*.folded as SVG
```

`run.sh` uses the first `python3.14` / `python3.13` / `python3.12` on PATH, or a Python installed
by uv (`~/.local/share/uv/python`). Set `PY` to choose one. The whole run takes about 45 seconds.

## What Python needs for readable stacks

CPython is an interpreter: every Python function runs inside the same C function,
`_PyEval_EvalFrameDefault`. A native stack walk normally shows only that C function, repeated once
per Python call, with no Python names. Two things change that:

1. **`python -X perf`** (or `PYTHONPERFSUPPORT=1`, Python 3.12+). Every Python function is entered
   through a small trampoline of its own, and the trampolines' addresses are written to
   `/tmp/perf-<pid>.map`. ufg reads that map, the same one it reads for Java, and names each
   trampoline `py::<function>:<file>`. Python 3.12+ can also switch this on in a running process
   with `sys.activate_stack_trampoline("perf")`.
2. **An interpreter built with frame pointers.** The walk goes through the interpreter's C frames
   between the trampolines. python-build-standalone (uv's Pythons) is built with
   `-fno-omit-frame-pointer`, and so are Ubuntu 24.04's and Fedora's system Pythons. Check yours with
   `python3 -c "import sysconfig; print(sysconfig.get_config_var('CFLAGS'))"`. If an interpreter
   lacks them, try `--unwind dwarf`.

Ubuntu 22.04's own Python is 3.10, which has no `-X perf`. That is why the demos run on uv's 3.13.

## Reading the graphs

The general rules (width is the share, the bottom is the root, colors tell frame kinds apart,
click to zoom, `Ctrl-F` to search) are in `../cdemo/README.md`. Python-specific things you will see:

- **Python frames** are `py::worker_loop:/path/pydemo.py`, with the file after the colon, and
  methods carry their class (`py::Thread._bootstrap:…/threading.py`). Each one sits on a
  `_PyEval_EvalFrameDefault`, with the interpreter's C call helpers (`method_vectorcall`, …) in
  between. Search for `py::` to highlight all Python frames.
- **C code called from Python** shows by its C name above the Python frame that called it:
  `time_sleep → clock_nanosleep`, `lock_PyThread_acquire_lock → _PyMutex_LockTimed`,
  `mmap_ass_subscript` (`m[i] = 1` on an mmap), and `k_mul` / `long_and` (big-int arithmetic).
- **Thread names.** Each demo runs on its own thread and names it (`prctl`; Python 3.13 does not
  name OS threads by itself). In a real program, threads are usually all named `python3`, and the
  function names tell the work apart.
- **Blocking keeps the Python frames.** Python blocks in real system calls, with the GIL released:
  `time.sleep` in `clock_nanosleep`, lock waits in a futex (`_PySemaphore_Wait`), and I/O in
  `read`, `recv` and so on. So unlike goroutines (see `../godemo/README.md`), the off-CPU, wakeup and
  off-wake graphs show the Python code that waited and the Python code that woke it. asyncio is the
  exception: coroutines wait in the event loop's `epoll_wait`, not in their own frames.
- **The GIL.** A thread back from a blocking call must take the GIL again before it runs Python
  (`PyEval_RestoreThread → take_gil → pthread_cond_timedwait`). Threads waiting for the GIL, and
  threads waking the next GIL holder (`take_gil` / `_PyThreadState_Detach → pthread_cond_signal`),
  show in the off-CPU, wakeup and off-wake graphs next to the waits the code is about. A wide
  `take_gil` tower means threads are waiting for each other's Python code: GIL contention.

## The graphs

### `oncpu.svg`

Two towers on `py-worker`: `thread_start → … → py::Thread._bootstrap → … → py::worker_loop →
py::path_a_outer → py::path_a_middle → py::path_a_leaf → py::spin` and the same for `path_b`, at 330
: 165 samples (exactly 2.00). Above `py::spin`, the interpreter's own work shows: the bytecode loop
itself, `k_mul` (the 64-bit multiply overflows into big-int arithmetic) and `long_and` (the `&`
mask).

### `offcpu.svg`

`py-sleeper`: `py::sleeper_loop → py::sleep_a_outer → py::sleep_a_inner → time_sleep →
clock_nanosleep → … → do_nanosleep → schedule`. That is 3.24s, vs 1.58s for `sleep_b` (2.05), and the
thread was blocked for 4.82s of the 5s window. The main thread waits in `Event().wait()` without a
timeout, so it never wakes up and is not in the graph.

### `wakeup.svg`

Find `py-reader`. Above it are its two wakers:
- `py-waker-a`, through `py::waker_a_loop → py::waker_a_notify → lock_PyThread_release_lock →
  sem_post → futex_wake → … → try_to_wake_up`: 3.29s.
- `py-waker-b`, through `waker_b_notify`: 1.66s.

That is 1.99, and each waker's wakeups of the reader come only from its own notify function. The
wakers have towers of their own: each waits for a token the reader releases (`py::reader_loop →
lock_PyThread_release_lock`), and for its own sleep, which the timer interrupt ends (`swapper/N`).

### `offwake.svg`

Each `py-reader` tower has two parts:
- The blocked side: `py::reader_loop → py::reader_a_wait → lock_PyThread_acquire_lock →
  _PyMutex_LockTimed → _PyParkingLot_Park → _PySemaphore_Wait → … → futex_wait → schedule`.
- Above `--`, the waker's stack upside down, from `try_to_wake_up` through `sem_post` and
  `py::waker_a_notify` to `py-waker-a` at the top.

`reader_a_wait` pairs only with `waker_a_notify` (3.23s) and `reader_b_wait` only with
`waker_b_notify` (1.68s). Crossed pairs weigh 0.

### `lock-wakeup.svg`

`py-waiter` is woken by `py-holder` in `py::holder_loop → py::hold_a → py::holder_unlock_a →
lock_PyThread_release_lock → sem_post → futex_wake`. That is 2.62s, vs 1.35s through `hold_b` (1.94),
matching the 60ms vs 30ms holds. The holder's own towers come from its sleeps, which the timer
interrupt ends (`swapper/N`).

### `lock-offwake.svg`

- **`py-waiter`** (3.95s): blocked in `py::waiter_loop → py::waiter_lock →
  lock_PyThread_acquire_lock → … → futex_wait`. Above `--` is the holder's `py::holder_unlock_a` /
  `py::holder_unlock_b`, at 1.98. This answers "who made me wait for the lock".
- **`py-holder`** (4.93s): mostly blocked in `py::hold_a → time_sleep → clock_nanosleep` while
  holding the lock, woken by the timer. This answers "what the holder did with the lock". It also
  has a `take_gil` tower of 0.80s, under `py::holder_loop → time_sleep → PyEval_RestoreThread`. In
  its 2ms gaps between holds, the waiter loops through `acquire`/`release` on the CPU, holding the
  GIL. When the holder's sleep ends, it waits for the GIL before it can take the lock again.

That GIL wait is why the waiter is blocked for less of the window than in the C, Java and Go
versions (3.95s, against about 4.7s there). The waiter spends that extra time on the CPU. The lock
off-wake check therefore wants 70% of the window here, not 80%.

### `pagefault.svg`

`py-toucher`: `py::toucher_loop → py::minor_a_outer → py::minor_a_touch → py::touch →
mmap_ass_subscript` takes 1,418,134 faults, and the `minor_b` chain 709,113. That is exactly 2.00,
with 100% of the faults under the two chains. Each round maps fresh anonymous memory with
`mmap.mmap(-1, n)`, writes one byte per page (`m[i] = 1`), and closes it, so every write faults in
the C code behind the subscript assignment, under the Python line that did it.

## Notes

- Also run on x86_64 with Ubuntu 24.04's own `python3.12` (3.12.3, built with frame pointers): all
  38 checks pass, with ratios between 1.95 and 2.11 (the widest is on-CPU, from about 500 samples). Ubuntu's interpreter and libc carry no names for
  their internal C functions, so `time_sleep`, `lock_PyThread_acquire_lock`, `take_gil` and
  `mmap_ass_subscript` show as `[python3.12]`, and glibc's thread entry as `[libc.so.6]`. The Python
  frames and the kernel frames are named as usual, so the graphs still read well. Install the
  debug symbols to name the rest: `libc6-dbg`, and `python3.12-dbgsym` from Ubuntu's ddebs
  repository. ufg finds them in `/usr/lib/debug` by build-id. `verify.py` therefore checks only the
  Python frames and the kernel frames by name.
- `run.sh` deletes each demo's perf map when the demo stops.
- `verify.py` reports GIL handoffs and preemptions (a thread switched out by an interrupt while
  running) separately, because they occur in any threaded Python program, and checks the demos'
  own waits and wakeups exactly.
