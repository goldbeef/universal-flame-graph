# Lua demos and their flame graphs

Small Lua programs with fixed call chains and known answers, covering ufg's five builtin flame
graphs. They are the Lua counterparts of the C demos in `../cdemo`. One script, `luademo.lua`, runs
one demo per subcommand, and `verify.py` checks every stack against the expected answer.

| Subcommand | Graphs | Known answer |
|---|---|---|
| `oncpu` | on-CPU | two call chains, work 2:1 |
| `offcpu` | off-CPU | two chains sleeping 60ms vs 30ms |
| `wake` | wakeup, off-wake | one reader woken in turn by two wakers writing to its pipe, after 60ms vs 30ms |
| `lock` | wakeup, off-wake | `flock` contention: the holder keeps the lock 60ms vs 30ms |
| `pagefault` | page faults | Lua code touching 2N vs N fresh pages per round |

The SVGs here were recorded on the arm64 VM (Ubuntu 22.04, kernel 6.8), with Lua 5.4.7 built from
source, 5 seconds each. All 46 checks passed. The numbers below come from that run.

## Running them

On Linux, as root, with a Lua 5.4 that has its symbol table (below) and a C compiler:

```bash
./run.sh ../../bin/ufg-linux-arm64 5            # build ufgsys.so, record all seven graphs into out/, check them
./render.sh ../../bin/ufg-linux-arm64 out .     # anywhere: render out/*.folded as SVG
```

`run.sh` uses the first `~/.local/lua-5.4*/bin/lua` (also under `/home/*`), else `lua5.4` or `lua`
on PATH. Set `LUA` to choose one, and `LUA_INC` if its headers are not in `../include` next to its
`bin`. The whole run takes about 40 seconds.

`run.sh` records only the demo's processes: `-p` with the demo's pid, and for the wake and lock demos,
which fork, its children's too (`-p PID,PID,...`). `verify.py` checks that no other process shows up
in those graphs.

## What Lua needs for readable stacks

The PUC Lua interpreter runs every Lua function inside one C function, `luaV_execute`, and writes no
perf map. So ufg reads the interpreter's own call list (`L->ci`) at every sample, in BPF, and puts
the Lua functions into the native stack (DESIGN §5.3, "Lua"). That needs:

1. **Lua 5.4, the standalone interpreter `lua`.** Programs that embed Lua, LuaJIT, and Lua 5.1–5.3
   are not supported yet.
2. **Its symbol table**, to find the running `lua_State` (the static variable `globalL` in `lua.c`).
   Ubuntu's `lua5.4` package is stripped and has no debug package, so ufg warns and shows only C
   frames for it. Building from source keeps the symbols:

   ```bash
   curl -O https://www.lua.org/ftp/lua-5.4.7.tar.gz   # check the sha256 against https://www.lua.org/ftp/
   tar xzf lua-5.4.7.tar.gz && cd lua-5.4.7
   make linux MYCFLAGS="-g -fno-omit-frame-pointer"
   make install INSTALL_TOP=$HOME/.local/lua-5.4.7
   ```

   `-g` lets ufg read the struct offsets from DWARF (without it, it uses the Lua 5.4 defaults), and
   frame pointers let the native walk get through the interpreter's C frames.
3. **Linux 5.17 or newer** (the walk runs in `bpf_loop`).

Nothing has to be set in the Lua program or on its command line.

Lua has no threads, and plain Lua cannot sleep, wait on a pipe or lock a file. Real programs use C
modules for that (luaposix, LuaSocket, ...), and so do the demos: `ufgsys.c` is a small module with
`sleep_ms`, `fork`, `pipe`, `read1`/`write1`, `lock`/`unlock` (`flock`), `setname` (the process name)
and `touch` (map, write one byte per page, unmap). `run.sh` builds it against the interpreter's
headers. The wake and lock demos fork one named process per role.

## Reading the graphs

The general rules (width is the share, the bottom is the root, colors tell frame kinds apart, click
to zoom, `Ctrl-F` to search) are in `../cdemo/README.md`. Lua-specific things you will see:

- **Lua frames** are `lua::path_a_leaf:luademo.lua:39`: the function, the file, and the line it is
  defined on. The name comes from that source line (`function path_a_leaf()`, `local function f(`,
  `t.x = function(`); a function its line does not name is `lua::?:file:line`, and a file's top
  level is `lua::main chunk:file`. Search for `lua::` to highlight them.
- **Where they sit.** The Lua frames come right after the `luaV_execute` that runs them:
  `main → lua_pcallk → … → docall → … → luaV_execute → lua::main chunk → lua::oncpu → …`. A C function
  called from Lua shows above the Lua frame that called it, as its C name: `luaD_precall → l_sleep_ms
  → nanosleep`. A Lua function called back from C (through `pcall`, say) starts a new
  `luaV_execute`, and its frames go after that one.
- **Tail calls.** `return f(x)` replaces the caller's frame with `f`'s, so the caller is not in the
  stack (as in Lua's own tracebacks). The demo functions avoid them (`local r = f(x); return r`).
- **Process names.** Each demo process names itself (`prctl(PR_SET_NAME)` through `ufgsys.setname`);
  otherwise they would all be `lua`. A single-threaded process has one name frame at the root.

## The graphs

### `oncpu.svg`

`lua-worker`: `_start → … → luaV_execute → lua::main chunk → lua::oncpu → lua::worker_loop →
lua::path_a_outer → lua::path_a_middle → lua::path_a_leaf → lua::spin` at 331 samples, and the same for
`path_b` at 163 (2.03). The interpreter's own work (`luaV_execute` itself) is inside `lua::spin`.

### `offcpu.svg`

`lua-sleeper`: `lua::sleeper_loop → lua::sleep_a_outer → lua::sleep_a_inner → luaD_precall →
l_sleep_ms → nanosleep → … → do_nanosleep → schedule`. That is 3.32s, vs 1.66s for `sleep_b` (2.00);
the process was blocked for 4.98s of the 5s window.

### `wakeup.svg`

Find `lua-reader`. Above it are its two wakers:
- `lua-waker-a`, through `lua::main chunk → lua::wake → lua::start → lua::waker_a_loop →
  lua::waker_a_notify → l_write1 → write → … → pipe_write → __wake_up_sync_key → try_to_wake_up`:
  3.28s.
- `lua-waker-b`, through `waker_b_notify`: 1.66s.

That is 1.98, and each waker's wakeups of the reader come only from its own notify function. The
chain starts in the parent's code (`lua::wake → lua::start`): the waker was forked inside `start`,
and its calls go on from there.

### `offwake.svg`

Each `lua-reader` tower has two parts:
- The blocked side: `lua::reader_loop → lua::reader_a_wait → l_read1 → read → … → pipe_read →
  schedule`.
- Above `--`, the waker's stack upside down, from `try_to_wake_up` through `pipe_write`, `l_write1` and
  `lua::waker_a_notify` to `lua-waker-a` at the top.

`reader_a_wait` pairs only with `waker_a_notify` (3.25s) and `reader_b_wait` only with
`waker_b_notify` (1.67s). Crossed pairs weigh 0.

### `lock-wakeup.svg`

`lua-waiter` is woken by `lua-holder` in `lua::holder_loop → lua::hold_a → lua::holder_unlock_a →
l_unlock → flock → … → __locks_wake_up_blocks → try_to_wake_up`. That is 3.04s, vs 1.59s through
`hold_b` (1.92), matching the 60ms vs 30ms holds.

### `lock-offwake.svg`

`lua-waiter` (4.72s): blocked in `lua::waiter_loop → lua::waiter_lock → l_lock → flock → … →
locks_lock_inode_wait → schedule`. Above `--` is the holder's `lua::holder_unlock_a` /
`lua::holder_unlock_b`, at 1.94. `lua-holder` has its own towers: its sleeps while holding the lock,
ended by the timer.

### `pagefault.svg`

`lua-toucher`: `lua::toucher_loop → lua::minor_a_outer → lua::minor_a_touch → lua::touch → l_touch`
takes 715,776 faults, and the `minor_b` chain 357,888. That is exactly 2.00, with 100% of the
faults under the two chains. The faults are in the C code of `ufgsys.touch`, under the Lua line that
called it.

## Notes

- **Forked processes on this VM.** BPF reads user memory without taking page faults. After a fork,
  the child's pages are marked not yet accessed, and on arm64 CPUs that do not set the access flag in
  hardware (Apple silicon, as under this VM) the first access to each needs a fault. A forked child
  never touches the interpreter's start-up state or the call records from before the fork again. ufg
  reads those parts itself through `/proc/<pid>/mem` (DESIGN §5.3), so the Lua chains are whole. The
  kernel's frame-pointer walk of the native stack cannot be completed that way: in a forked process
  it stops at the first stack page the child has not touched since the fork. How deep that is varies
  from run to run, from `_start` down to `luaD_callnoyield` just below `luaV_execute`. In
  `lock-offwake.svg`, `lua-waiter`'s blocked stacks start at `luaD_rawrunprotected`. For forked processes
  `verify.py` therefore checks the whole Lua chain and only reports how many native stacks reach
  `_start`. x86_64 sets the access flag in hardware and is not affected (next note).
- **x86_64.** On an x86_64 machine (Ubuntu 24.04, kernel 7.0, 412MB of memory, `STACK_STORAGE=16384`)
  all 42 checks also passed, and every native stack of the forked processes reached `_start`. Since
  kernel 6.16 the pipe functions are `anon_pipe_write` / `anon_pipe_read`; `verify.py` accepts both.
