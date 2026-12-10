// The C# demos for ufg's builtin flame graphs (see README.md). Every demo has fixed call chains and a
// known 2:1 answer, and runs until killed.
//
// Usage: DOTNET_PerfMapEnabled=1 dotnet csharpdemo.dll oncpu|offcpu|wake|lock|pagefault
//
// DOTNET_PerfMapEnabled=1 makes the runtime write the names of the code it compiles to
// /tmp/perf-<pid>.map, which ufg reads (as for Java). The demo methods are NoInlining so each one
// stays a frame. Each demo runs on its own named threads (.NET names the OS thread after Thread.Name).
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading;

namespace CsDemo;

static class Program
{
    const MethodImplOptions NoInline = MethodImplOptions.NoInlining;

    static Thread Start(string name, ThreadStart body)
    {
        var t = new Thread(body) { Name = name, IsBackground = true };
        t.Start();
        return t;
    }

    // --- on-CPU: PathA does 2 units of work and PathB 1, so PathA should take 2/3 of the samples.

    const int Unit = 2_000_000;

    [MethodImpl(NoInline)]
    static ulong Spin(int n)
    {
        ulong x = (ulong)n;
        for (int i = 0; i < n; i++)
            x = x * 6364136223846793005UL + (ulong)i;
        return x;
    }

    [MethodImpl(NoInline)] static ulong PathALeaf() => Spin(2 * Unit);
    [MethodImpl(NoInline)] static ulong PathAMiddle() => PathALeaf() + 1;
    [MethodImpl(NoInline)] static ulong PathAOuter() => PathAMiddle() + 1;
    [MethodImpl(NoInline)] static ulong PathBLeaf() => Spin(Unit);
    [MethodImpl(NoInline)] static ulong PathBMiddle() => PathBLeaf() + 1;
    [MethodImpl(NoInline)] static ulong PathBOuter() => PathBMiddle() + 1;

    static ulong sink;

    [MethodImpl(NoInline)]
    static void WorkerLoop()
    {
        while (true)
        {
            sink ^= PathAOuter();
            sink ^= PathBOuter();
        }
    }

    static void OnCpu() => Start("cs-worker", WorkerLoop);

    // --- off-CPU: cs-sleeper sleeps 60ms under SleepA and 30ms under SleepB.

    [MethodImpl(NoInline)] static void SleepAInner() => Thread.Sleep(60);
    [MethodImpl(NoInline)] static void SleepAOuter() { SleepAInner(); }
    [MethodImpl(NoInline)] static void SleepBInner() => Thread.Sleep(30);
    [MethodImpl(NoInline)] static void SleepBOuter() { SleepBInner(); }

    [MethodImpl(NoInline)]
    static void SleeperLoop()
    {
        while (true)
        {
            SleepAOuter();
            SleepBOuter();
        }
    }

    static void OffCpu() => Start("cs-sleeper", SleeperLoop);

    // --- wakeup and off-wake: cs-reader waits in turn for two wakers. cs-waker-a sets the reader's
    // event after sleeping 60ms, cs-waker-b after 30ms; each starts its sleep when the reader hands it
    // a token. AutoResetEvent is a wait handle: waiting blocks in the runtime (a futex), with no
    // spinning, and Set wakes the waiter directly.

    static readonly AutoResetEvent tokenA = new(false), tokenB = new(false), wakeA = new(false), wakeB = new(false);

    [MethodImpl(NoInline)] static void ReaderAWait() => wakeA.WaitOne();
    [MethodImpl(NoInline)] static void ReaderBWait() => wakeB.WaitOne();

    [MethodImpl(NoInline)]
    static void ReaderLoop()
    {
        while (true)
        {
            tokenA.Set();
            ReaderAWait();
            tokenB.Set();
            ReaderBWait();
        }
    }

    [MethodImpl(NoInline)] static void WakerANotify() => wakeA.Set();
    [MethodImpl(NoInline)] static void WakerBNotify() => wakeB.Set();

    [MethodImpl(NoInline)]
    static void WakerALoop()
    {
        while (true)
        {
            tokenA.WaitOne();
            Thread.Sleep(60);
            WakerANotify();
        }
    }

    [MethodImpl(NoInline)]
    static void WakerBLoop()
    {
        while (true)
        {
            tokenB.WaitOne();
            Thread.Sleep(30);
            WakerBNotify();
        }
    }

    static void Wake()
    {
        Start("cs-waker-a", WakerALoop);
        Start("cs-waker-b", WakerBLoop);
        Start("cs-reader", ReaderLoop);
    }

    // --- lock contention: cs-holder holds a C# lock (Monitor) for 60ms under HoldA and 30ms under
    // HoldB, with a 2ms gap after each; cs-waiter takes and releases it in a loop. So the waiter should
    // be woken by HolderUnlockA for 2/3 of its waiting time.

    static readonly object theLock = new();

    [MethodImpl(NoInline)] static void HolderUnlockA() => Monitor.Exit(theLock);
    [MethodImpl(NoInline)] static void HolderUnlockB() => Monitor.Exit(theLock);

    [MethodImpl(NoInline)]
    static void HoldA()
    {
        Monitor.Enter(theLock);
        Thread.Sleep(60);
        HolderUnlockA();
    }

    [MethodImpl(NoInline)]
    static void HoldB()
    {
        Monitor.Enter(theLock);
        Thread.Sleep(30);
        HolderUnlockB();
    }

    [MethodImpl(NoInline)]
    static void HolderLoop()
    {
        while (true)
        {
            HoldA();
            Thread.Sleep(2);
            HoldB();
            Thread.Sleep(2);
        }
    }

    [MethodImpl(NoInline)]
    static void WaiterLock()
    {
        lock (theLock) { }
    }

    [MethodImpl(NoInline)]
    static void WaiterLoop()
    {
        while (true)
            WaiterLock();
    }

    static void Lock()
    {
        Start("cs-holder", HolderLoop);
        Thread.Sleep(5); // let the holder take the lock first
        Start("cs-waiter", WaiterLoop);
    }

    // --- page faults (minor): each round maps fresh anonymous memory, writes one byte per page from C#
    // and unmaps it, so every write faults in the C# method that wrote. MinorA touches 2N pages per
    // round and MinorB N.

    const int Pages = 256;
    const int PROT_READ = 1, PROT_WRITE = 2, MAP_PRIVATE = 2, MAP_ANONYMOUS = 0x20;

    [DllImport("libc", SetLastError = true)] static extern IntPtr mmap(IntPtr addr, nuint len, int prot, int flags, int fd, nint off);
    [DllImport("libc")] static extern int munmap(IntPtr addr, nuint len);

    [MethodImpl(NoInline)]
    static unsafe void Touch(int n)
    {
        int page = Environment.SystemPageSize;
        nuint len = (nuint)(n * page);
        byte* m = (byte*)mmap(IntPtr.Zero, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == (byte*)-1)
            throw new InvalidOperationException("mmap failed: " + Marshal.GetLastPInvokeError());
        for (int i = 0; i < n; i++)
            m[i * page] = 1;
        munmap((IntPtr)m, len);
    }

    [MethodImpl(NoInline)] static void MinorATouch() => Touch(2 * Pages);
    [MethodImpl(NoInline)] static void MinorAOuter() { MinorATouch(); }
    [MethodImpl(NoInline)] static void MinorBTouch() => Touch(Pages);
    [MethodImpl(NoInline)] static void MinorBOuter() { MinorBTouch(); }

    [MethodImpl(NoInline)]
    static void ToucherLoop()
    {
        while (true)
        {
            MinorAOuter();
            MinorBOuter();
            Thread.Sleep(1);
        }
    }

    static void PageFault() => Start("cs-toucher", ToucherLoop);

    static int Main(string[] args)
    {
        Action demo = args.Length == 1 ? args[0] switch
        {
            "oncpu" => OnCpu,
            "offcpu" => OffCpu,
            "wake" => Wake,
            "lock" => Lock,
            "pagefault" => PageFault,
            _ => null,
        } : null;
        if (demo == null)
        {
            Console.Error.WriteLine("usage: dotnet csharpdemo.dll oncpu|offcpu|wake|lock|pagefault");
            return 2;
        }
        demo();
        Thread.Sleep(Timeout.Infinite); // the main thread idles; the demo runs on its own threads
        return 0;
    }
}
