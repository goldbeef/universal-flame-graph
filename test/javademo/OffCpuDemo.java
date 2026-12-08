/*
 * Off-CPU demo: two fixed call chains sleep in turn, durations 2:1.
 *
 *   main → sleepAOuter → sleepAInner → Thread.sleep(60ms)
 *   main → sleepBOuter → sleepBInner → Thread.sleep(30ms)
 *
 * Expected: in the off-cpu graph the Java chains appear above the JVM's sleep (JVM_Sleep … in libjvm),
 * libc and the kernel's futex / nanosleep path; blocked time about 2:1, adding up to about the
 * recording time.
 */
public class OffCpuDemo {
    static void sleepAInner() throws InterruptedException { Thread.sleep(60); }
    static void sleepAOuter() throws InterruptedException { sleepAInner(); }

    static void sleepBInner() throws InterruptedException { Thread.sleep(30); }
    static void sleepBOuter() throws InterruptedException { sleepBInner(); }

    public static void main(String[] args) throws InterruptedException {
        while (true) {
            sleepAOuter();
            sleepBOuter();
        }
    }
}
