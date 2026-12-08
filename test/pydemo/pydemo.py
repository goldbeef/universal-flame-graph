"""The Python demos for ufg's builtin flame graphs (see README.md). Every demo has fixed call chains
and a known 2:1 answer, and runs until killed.

Usage: python3 -X perf pydemo.py oncpu|offcpu|wake|lock|pagefault

-X perf (Python 3.12+) runs every Python function through a small trampoline and writes the
trampolines' addresses to /tmp/perf-<pid>.map, so native stack walkers such as ufg can name Python
frames. Without it, a native stack shows only the interpreter (_PyEval_EvalFrameDefault).

Each demo's work runs on its own named thread. Blocking goes through the interpreter's C code with
the GIL released: time.sleep in clock_nanosleep, lock waits in a futex. So the blocked stacks keep
the Python frames that waited.
"""
import ctypes
import mmap
import sys
import threading
import time

_libc = ctypes.CDLL(None, use_errno=True)


def start(name, target):
    """Runs target on a new thread and names the OS thread (as shown in /proc/<pid>/task/<tid>/comm)."""

    def run():
        PR_SET_NAME = 15
        _libc.prctl(PR_SET_NAME, name.encode()[:15], 0, 0, 0)
        target()

    t = threading.Thread(target=run, name=name, daemon=True)
    t.start()
    return t


# --- on-CPU: pathA does 2 units of work and pathB 1, so pathA should take 2/3 of the samples.

UNIT = 200_000


def spin(n):
    x = n
    for i in range(n):
        x = (x * 6364136223846793005 + i) & 0xFFFFFFFFFFFFFFFF
    return x


def path_a_leaf():
    return spin(2 * UNIT)


def path_a_middle():
    return path_a_leaf()


def path_a_outer():
    return path_a_middle()


def path_b_leaf():
    return spin(UNIT)


def path_b_middle():
    return path_b_leaf()


def path_b_outer():
    return path_b_middle()


def worker_loop():
    sink = 0
    while True:
        sink ^= path_a_outer()
        sink ^= path_b_outer()


def oncpu():
    start("py-worker", worker_loop)


# --- off-CPU: py-sleeper sleeps 60ms under sleep_a and 30ms under sleep_b.


def sleep_a_inner():
    time.sleep(0.060)


def sleep_a_outer():
    sleep_a_inner()


def sleep_b_inner():
    time.sleep(0.030)


def sleep_b_outer():
    sleep_b_inner()


def sleeper_loop():
    while True:
        sleep_a_outer()
        sleep_b_outer()


def offcpu():
    start("py-sleeper", sleeper_loop)


# --- wakeup and off-wake: py-reader waits in turn for two wakers. py-waker-a releases its lock
# after sleeping 60ms, py-waker-b after 30ms; each starts its sleep when the reader hands it a token.
# The locks are plain threading.Lock objects used as binary semaphores: acquire blocks in the
# interpreter's lock (a futex), and release from another thread wakes the waiter directly.

token_a, token_b, wake_a, wake_b = (threading.Lock() for _ in range(4))
for _lock in (token_a, token_b, wake_a, wake_b):
    _lock.acquire()  # all start taken: the first acquire blocks until the other side releases


def reader_a_wait():
    wake_a.acquire()


def reader_b_wait():
    wake_b.acquire()


def reader_loop():
    while True:
        token_a.release()
        reader_a_wait()
        token_b.release()
        reader_b_wait()


def waker_a_notify():
    wake_a.release()


def waker_b_notify():
    wake_b.release()


def waker_a_loop():
    while True:
        token_a.acquire()
        time.sleep(0.060)
        waker_a_notify()


def waker_b_loop():
    while True:
        token_b.acquire()
        time.sleep(0.030)
        waker_b_notify()


def wake():
    start("py-waker-a", waker_a_loop)
    start("py-waker-b", waker_b_loop)
    start("py-reader", reader_loop)


# --- lock contention: py-holder holds a threading.Lock for 60ms under hold_a and 30ms under hold_b,
# with a 2ms gap after each; py-waiter takes and releases it in a loop. So the waiter should be woken
# by holder_unlock_a for 2/3 of its waiting time.

the_lock = threading.Lock()


def holder_unlock_a():
    the_lock.release()


def holder_unlock_b():
    the_lock.release()


def hold_a():
    the_lock.acquire()
    time.sleep(0.060)
    holder_unlock_a()


def hold_b():
    the_lock.acquire()
    time.sleep(0.030)
    holder_unlock_b()


def holder_loop():
    while True:
        hold_a()
        time.sleep(0.002)
        hold_b()
        time.sleep(0.002)


def waiter_lock():
    the_lock.acquire()
    the_lock.release()


def waiter_loop():
    while True:
        waiter_lock()


def lock():
    start("py-holder", holder_loop)
    time.sleep(0.005)  # let the holder take the lock first
    start("py-waiter", waiter_loop)


# --- page faults (minor): each round maps fresh anonymous memory, writes one byte per page, and
# unmaps it, so every write faults. minor_a touches 2N pages per round and minor_b N.

PAGES = 256


def touch(n):
    m = mmap.mmap(-1, n * mmap.PAGESIZE)
    for i in range(0, n * mmap.PAGESIZE, mmap.PAGESIZE):
        m[i] = 1
    m.close()


def minor_a_touch():
    touch(2 * PAGES)


def minor_a_outer():
    minor_a_touch()


def minor_b_touch():
    touch(PAGES)


def minor_b_outer():
    minor_b_touch()


def toucher_loop():
    while True:
        minor_a_outer()
        minor_b_outer()
        time.sleep(0.001)


def pagefault():
    start("py-toucher", toucher_loop)


DEMOS = {"oncpu": oncpu, "offcpu": offcpu, "wake": wake, "lock": lock, "pagefault": pagefault}

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in DEMOS:
        sys.exit("usage: python3 -X perf pydemo.py " + "|".join(DEMOS))
    DEMOS[sys.argv[1]]()
    threading.Event().wait()  # the main thread idles; the demo runs on its own threads
