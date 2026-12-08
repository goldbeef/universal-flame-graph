/*
 * On-CPU demo: two fixed call chains run in turn, work 2:1.
 *
 *   main → pathAOuter → pathAMiddle → pathALeaf   (2 units of work)
 *   main → pathBOuter → pathBMiddle → pathBLeaf   (1 unit of work)
 *
 * Expected: in the on-cpu graph both chains appear whole, as JIT-compiled Java frames, samples about 2:1.
 * run.sh keeps these methods from being inlined (-XX:CompileCommand=dontinline), so each one stays a frame.
 */
public class OnCpuDemo {
    static final int UNIT = 2_000_000;
    static volatile long sink;

    static long spin(int n) {
        long x = 1;
        for (int i = 0; i < n; i++) {
            x = x * 6364136223846793005L + i;
        }
        return x;
    }

    static long pathALeaf() { return spin(2 * UNIT); }
    static long pathAMiddle() { return pathALeaf(); }
    static long pathAOuter() { return pathAMiddle(); }

    static long pathBLeaf() { return spin(UNIT); }
    static long pathBMiddle() { return pathBLeaf(); }
    static long pathBOuter() { return pathBMiddle(); }

    public static void main(String[] args) {
        while (true) {
            sink += pathAOuter();
            sink += pathBOuter();
        }
    }
}
