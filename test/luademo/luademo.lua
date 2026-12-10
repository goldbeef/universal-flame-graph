-- The Lua demos for ufg's builtin flame graphs (see README.md). Every demo has fixed call chains and a
-- known 2:1 answer, and runs until killed.
--
-- Usage: lua luademo.lua oncpu|offcpu|wake|lock|pagefault
--
-- Lua has no threads, so the demos that need two parties (wake, lock) fork named processes. Blocking
-- goes through the small C module ufgsys (nanosleep, pipes, flock), as real Lua programs block through
-- C modules. No call here is a tail call ("return f()"): Lua replaces the caller's frame in a tail
-- call, so the caller would not be in the stack.
package.cpath = (arg[0]:match("^(.*)/") or ".") .. "/?.so;" .. package.cpath
local sys = require("ufgsys")

-- start(name, loop): forks a process named name that runs loop.
local function start(name, loop)
  local pid = sys.fork()
  if pid == 0 then
    sys.setname(name)
    loop()
    os.exit(0)
  end
  return pid
end

-- --- on-CPU: path_a does 2 units of work and path_b 1, so path_a should take 2/3 of the samples.
-- A unit is about 40ms on the test VM, several times the 10ms between samples at 99Hz: with much
-- shorter rounds the samples can fall into step with the loop and the ratio drifts (2.84 once, with
-- 2.4ms rounds).

local UNIT = 10000000

function spin(n)
  local x = n
  for i = 1, n do
    x = (x * 1103515245 + i) % 2147483648
  end
  return x
end

function path_a_leaf()
  local r = spin(2 * UNIT)
  return r
end

function path_a_middle()
  local r = path_a_leaf()
  return r
end

function path_a_outer()
  local r = path_a_middle()
  return r
end

function path_b_leaf()
  local r = spin(UNIT)
  return r
end

function path_b_middle()
  local r = path_b_leaf()
  return r
end

function path_b_outer()
  local r = path_b_middle()
  return r
end

function worker_loop()
  local sink = 0
  while true do
    sink = sink ~ path_a_outer()
    sink = sink ~ path_b_outer()
  end
end

local function oncpu()
  sys.setname("lua-worker")
  worker_loop()
end

-- --- off-CPU: lua-sleeper sleeps 60ms under sleep_a and 30ms under sleep_b.

function sleep_a_inner()
  sys.sleep_ms(60)
end

function sleep_a_outer()
  sleep_a_inner()
end

function sleep_b_inner()
  sys.sleep_ms(30)
end

function sleep_b_outer()
  sleep_b_inner()
end

function sleeper_loop()
  while true do
    sleep_a_outer()
    sleep_b_outer()
  end
end

local function offcpu()
  sys.setname("lua-sleeper")
  sleeper_loop()
end

-- --- wakeup and off-wake: lua-reader waits in turn for two wakers. lua-waker-a writes to the
-- reader's pipe after sleeping 60ms, lua-waker-b after 30ms; each starts its sleep when the reader
-- hands it a token (a byte on the waker's own pipe).

local token_a_r, token_a_w = sys.pipe()
local token_b_r, token_b_w = sys.pipe()
local wake_a_r, wake_a_w = sys.pipe()
local wake_b_r, wake_b_w = sys.pipe()

function reader_a_wait()
  sys.read1(wake_a_r)
end

function reader_b_wait()
  sys.read1(wake_b_r)
end

function reader_loop()
  while true do
    sys.write1(token_a_w)
    reader_a_wait()
    sys.write1(token_b_w)
    reader_b_wait()
  end
end

function waker_a_notify()
  sys.write1(wake_a_w)
end

function waker_b_notify()
  sys.write1(wake_b_w)
end

function waker_a_loop()
  while true do
    sys.read1(token_a_r)
    sys.sleep_ms(60)
    waker_a_notify()
  end
end

function waker_b_loop()
  while true do
    sys.read1(token_b_r)
    sys.sleep_ms(30)
    waker_b_notify()
  end
end

local function wake()
  start("lua-waker-a", waker_a_loop)
  start("lua-waker-b", waker_b_loop)
  start("lua-reader", reader_loop)
end

-- --- lock contention: lua-holder holds an flock for 60ms under hold_a and 30ms under hold_b, with a
-- 2ms gap after each; lua-waiter takes and releases it in a loop. So the waiter should be woken by
-- holder_unlock_a for 2/3 of its waiting time. Each process opens the file itself: flock locks belong
-- to the open file, which a fork would share.

local LOCKFILE = os.getenv("LUADEMO_LOCK") or "/tmp/luademo.lock"

function holder_unlock_a(fd)
  sys.unlock(fd)
end

function holder_unlock_b(fd)
  sys.unlock(fd)
end

function hold_a(fd)
  sys.lock(fd)
  sys.sleep_ms(60)
  holder_unlock_a(fd)
end

function hold_b(fd)
  sys.lock(fd)
  sys.sleep_ms(30)
  holder_unlock_b(fd)
end

function holder_loop()
  local fd = sys.open(LOCKFILE)
  while true do
    hold_a(fd)
    sys.sleep_ms(2)
    hold_b(fd)
    sys.sleep_ms(2)
  end
end

function waiter_lock(fd)
  sys.lock(fd)
  sys.unlock(fd)
end

function waiter_loop()
  local fd = sys.open(LOCKFILE)
  sys.sleep_ms(5) -- let the holder take the lock first
  while true do
    waiter_lock(fd)
  end
end

local function lock()
  start("lua-holder", holder_loop)
  start("lua-waiter", waiter_loop)
end

-- --- page faults (minor): each round maps fresh anonymous memory, writes one byte per page and unmaps
-- it, so every write faults. minor_a touches 2N pages per round and minor_b N.

local PAGES = 256

function touch(n)
  sys.touch(n)
end

function minor_a_touch()
  touch(2 * PAGES)
end

function minor_a_outer()
  minor_a_touch()
end

function minor_b_touch()
  touch(PAGES)
end

function minor_b_outer()
  minor_b_touch()
end

function toucher_loop()
  while true do
    minor_a_outer()
    minor_b_outer()
    sys.sleep_ms(1)
  end
end

local function pagefault()
  sys.setname("lua-toucher")
  toucher_loop()
end

local DEMOS = { oncpu = oncpu, offcpu = offcpu, wake = wake, lock = lock, pagefault = pagefault }

local demo = DEMOS[arg[1] or ""]
if not demo then
  io.stderr:write("usage: lua luademo.lua oncpu|offcpu|wake|lock|pagefault\n")
  os.exit(2)
end
demo()
while sys.wait() do end -- the parent of forked demos waits for its children (they die with it)
