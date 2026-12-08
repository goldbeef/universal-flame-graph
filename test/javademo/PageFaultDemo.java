import java.io.RandomAccessFile;
import java.lang.reflect.Field;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;

/*
 * Page fault demo: Java code touching memory that is new to the process.
 *
 *   main → minorAOuter → minorATouch   maps a fresh 2N-page region each round and writes one byte per page
 *   main → minorBOuter → minorBTouch   the same with N pages
 *
 * The regions are shared mappings of a file in /dev/shm, unmapped again after each round (with
 * sun.misc.Unsafe.invokeCleaner), so every write of every round is a page fault in the JIT-compiled
 * touch method itself. (Heap or direct buffers would not do: the JVM reuses heap pages, and
 * ByteBuffer.allocateDirect zeroes new memory itself, so the faults would land in the JVM.)
 * Expected (--fault minor): faults in minorATouch : minorBTouch = 2 : 1, under the whole Java chain.
 */
public class PageFaultDemo {
    static final int PAGE = 4096, N = 256;
    static final sun.misc.Unsafe UNSAFE = unsafe();
    static FileChannel file;
    static volatile long sink;

    static sun.misc.Unsafe unsafe() {
        try {
            Field f = sun.misc.Unsafe.class.getDeclaredField("theUnsafe");
            f.setAccessible(true);
            return (sun.misc.Unsafe) f.get(null);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }

    static void touch(int pages) throws java.io.IOException {
        MappedByteBuffer m = file.map(FileChannel.MapMode.READ_WRITE, 0, (long) pages * PAGE);
        for (int i = 0; i < pages; i++) {
            m.put(i * PAGE, (byte) i); // a write fault per page (no fault-around for writes)
        }
        sink += m.get(PAGE);
        UNSAFE.invokeCleaner(m); // munmap now, not at some later GC
    }

    static void minorATouch() throws java.io.IOException { touch(2 * N); }
    static void minorAOuter() throws java.io.IOException { minorATouch(); }

    static void minorBTouch() throws java.io.IOException { touch(N); }
    static void minorBOuter() throws java.io.IOException { minorBTouch(); }

    public static void main(String[] args) throws Exception {
        String path = "/dev/shm/ufg-javademo-" + ProcessHandle.current().pid();
        try (RandomAccessFile f = new RandomAccessFile(path, "rw")) {
            f.setLength(2L * N * PAGE);
            file = f.getChannel();
            Runtime.getRuntime().addShutdownHook(new Thread(() -> new java.io.File(path).delete()));
            while (true) {
                minorAOuter();
                minorBOuter();
                Thread.sleep(1);
            }
        }
    }
}
