import java.util.concurrent.Semaphore;

/*
 * Wakeup / off-wake demo: one reader thread woken in turn by two waker threads (like cdemo's wakepair_demo).
 *
 *   thread jw-reader  : readerLoop → readerAWait → Semaphore.acquire (blocks)   woken by jw-waker-a after ~60ms
 *                       readerLoop → readerBWait → Semaphore.acquire (blocks)   woken by jw-waker-b after ~30ms
 *   thread jw-waker-a : wakerALoop → (waits for a token) → sleep 60ms → wakerANotify → Semaphore.release
 *   thread jw-waker-b : wakerBLoop → (waits for a token) → sleep 30ms → wakerBNotify → Semaphore.release
 *
 * Before waiting, the reader hands a token to the matching waker, so only the "right" waker wakes it.
 * Semaphore.acquire parks the thread (LockSupport.park → the JVM's Parker → futex wait), and release
 * unparks it (LockSupport.unpark → futex wake).
 * Expected:
 *   wakeup  graph: jw-reader ← jw-waker-a stacks contain only wakerANotify, jw-reader ← jw-waker-b only
 *                  wakerBNotify, weights about 2:1;
 *   offwake graph: readerAWait pairs only with wakerANotify, readerBWait only with wakerBNotify.
 */
public class WakeDemo {
    static final Semaphore tokenA = new Semaphore(0), tokenB = new Semaphore(0);
    static final Semaphore wakeA = new Semaphore(0), wakeB = new Semaphore(0);

    static void readerAWait() throws InterruptedException { wakeA.acquire(); }
    static void readerBWait() throws InterruptedException { wakeB.acquire(); }

    static void readerLoop() throws InterruptedException {
        while (true) {
            tokenA.release();
            readerAWait();
            tokenB.release();
            readerBWait();
        }
    }

    static void wakerANotify() { wakeA.release(); }
    static void wakerBNotify() { wakeB.release(); }

    static void wakerALoop() throws InterruptedException {
        while (true) {
            tokenA.acquire();
            Thread.sleep(60);
            wakerANotify();
        }
    }

    static void wakerBLoop() throws InterruptedException {
        while (true) {
            tokenB.acquire();
            Thread.sleep(30);
            wakerBNotify();
        }
    }

    // Named thread classes rather than lambdas, whose frames carry a different address every run.
    static final class Reader extends Thread {
        Reader() { super("jw-reader"); }
        @Override public void run() {
            try { readerLoop(); } catch (InterruptedException e) { interrupt(); }
        }
    }

    static final class WakerA extends Thread {
        WakerA() { super("jw-waker-a"); }
        @Override public void run() {
            try { wakerALoop(); } catch (InterruptedException e) { interrupt(); }
        }
    }

    static final class WakerB extends Thread {
        WakerB() { super("jw-waker-b"); }
        @Override public void run() {
            try { wakerBLoop(); } catch (InterruptedException e) { interrupt(); }
        }
    }

    public static void main(String[] args) throws InterruptedException {
        new WakerA().start();
        new WakerB().start();
        Thread reader = new Reader();
        reader.start();
        reader.join();
    }
}
