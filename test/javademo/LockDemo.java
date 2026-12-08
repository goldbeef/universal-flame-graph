import java.util.concurrent.locks.ReentrantLock;

/*
 * Lock contention demo (like cdemo's mutex_demo), with java.util.concurrent's ReentrantLock.
 *
 *   thread jl-holder : holderLoop → holdA (holds the lock 60ms) → holderUnlockA → ReentrantLock.unlock
 *                      holderLoop → holdB (holds the lock 30ms) → holderUnlockB → ReentrantLock.unlock
 *   thread jl-waiter : waiterLoop → waiterLock → ReentrantLock.lock (parks until the holder unlocks)
 *
 * Between holds the holder sleeps 2ms, so the waiter gets and releases the lock.
 * Expected:
 *   wakeup  graph: jl-waiter ← jl-holder, waker stacks holderUnlockA / holderUnlockB → … → futex wake, about 2:1;
 *   offwake graph: blocked side waiterLoop → waiterLock → ReentrantLock.lock → … → LockSupport.park → futex wait,
 *                  then -- and the holder's unlock stack. The holder's own towers are its sleeps while
 *                  holding the lock, woken by the timer (swapper/N), as in cdemo/README.md.
 */
public class LockDemo {
    static final ReentrantLock lock = new ReentrantLock();
    static volatile long acquired;

    static void holderUnlockA() { lock.unlock(); }
    static void holderUnlockB() { lock.unlock(); }

    static void holdA() throws InterruptedException {
        lock.lock();
        Thread.sleep(60);
        holderUnlockA();
    }

    static void holdB() throws InterruptedException {
        lock.lock();
        Thread.sleep(30);
        holderUnlockB();
    }

    static void holderLoop() throws InterruptedException {
        while (true) {
            holdA();
            Thread.sleep(2);
            holdB();
            Thread.sleep(2);
        }
    }

    static void waiterLock() {
        lock.lock();
        acquired++;
        lock.unlock();
    }

    static void waiterLoop() {
        while (true) {
            waiterLock();
        }
    }

    // Named thread classes rather than lambdas, whose frames carry a different address every run.
    static final class Holder extends Thread {
        Holder() { super("jl-holder"); }
        @Override public void run() {
            try { holderLoop(); } catch (InterruptedException e) { interrupt(); }
        }
    }

    static final class Waiter extends Thread {
        Waiter() { super("jl-waiter"); }
        @Override public void run() { waiterLoop(); }
    }

    public static void main(String[] args) throws InterruptedException {
        new Holder().start();
        Thread.sleep(5); // let the holder take the lock first
        Thread waiter = new Waiter();
        waiter.start();
        waiter.join();
    }
}
