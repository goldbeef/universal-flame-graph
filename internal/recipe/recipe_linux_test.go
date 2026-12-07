//go:build linux

package recipe

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"ufg/internal/collector"
	"ufg/internal/profile"
	"ufg/internal/spec"
	"ufg/internal/symbolize"
)

// Recipe integration tests (need root): run a known workload on a locked thread, record that thread
// with the recipe, and check the values.

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		return
	}
	if os.Getenv("UFG_REQUIRE_ROOT_TESTS") != "" {
		t.Fatal("requires root (UFG_REQUIRE_ROOT_TESTS=1)")
	}
	t.Skip("requires root")
}

type started struct {
	collector.Collector
	ch chan struct{}
}

func (s *started) Start(o collector.Options) error {
	err := s.Collector.Start(o)
	close(s.ch)
	return err
}

// runRecipe records the thread running work with a recipe; work starts once the probes are attached.
func runRecipe(t *testing.T, name string, set map[string]string, work func()) (*profile.Profile, *spec.ProbeSpec) {
	t.Helper()
	r, err := Get(name)
	if err != nil {
		t.Fatal(err)
	}
	ps, err := r.Instantiate(set)
	if err != nil {
		t.Fatal(err)
	}
	return runSpec(t, name, ps, work)
}

// runSpec records the thread running work with a ProbeSpec.
func runSpec(t *testing.T, name string, ps *spec.ProbeSpec, work func()) (*profile.Profile, *spec.ProbeSpec) {
	t.Helper()
	pc, err := collector.NewProbe(ps)
	if err != nil {
		t.Fatal(err)
	}
	c := &started{pc, make(chan struct{})}
	tids, done := make(chan uint32), make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		tids <- uint32(unix.Gettid())
		<-c.ch
		time.Sleep(50 * time.Millisecond)
		work()
		close(done)
	}()
	opts := collector.DefaultOptions()
	opts.PID, opts.TID = uint32(os.Getpid()), <-tids
	opts.UserStacks, opts.KernelStacks = ps.Stack != spec.StackKernel, ps.Stack != spec.StackUser
	sym, _ := symbolize.NewDefault()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-done; time.Sleep(100 * time.Millisecond); cancel() }()
	go func() { time.Sleep(10 * time.Second); cancel() }()
	p, err := collector.Record(ctx, c, opts, sym, 200*time.Millisecond, 0)
	if err != nil {
		t.Fatalf("recipe %s: %v", name, err)
	}
	<-done
	return p, ps
}

// under returns the total weight of samples whose stacks contain fn (a user frame, by name substring).
func under(p *profile.Profile, fn string) uint64 {
	var w uint64
	for _, s := range p.Samples {
		for _, f := range s.Stack {
			if f.Kind == profile.KindUser && strings.Contains(f.Name, fn) {
				w += s.Value
				break
			}
		}
	}
	return w
}

func between(t *testing.T, what string, got, lo, hi uint64) {
	t.Helper()
	if got < lo || got > hi {
		t.Errorf("%s = %d, want [%d, %d]", what, got, lo, hi)
	}
}

// nanosleep sleeps out the rest when interrupted by a signal (the Go runtime's preemption signal).
func nanosleep(d time.Duration) {
	ts := unix.NsecToTimespec(int64(d))
	for unix.Nanosleep(&ts, &ts) == unix.EINTR {
	}
}

//go:noinline
func sleeper(n int, d time.Duration) {
	for i := 0; i < n; i++ {
		nanosleep(d)
	}
}

func TestRecipeSyscallLatency(t *testing.T) {
	requireRoot(t)
	const n, d = 10, 20 * time.Millisecond
	p, _ := runRecipe(t, "syscall-latency", map[string]string{"min": "10ms"}, func() { sleeper(n, d) })
	got := under(p, "recipe.sleeper")
	t.Logf("syscall-latency: %s under sleeper, total %s", time.Duration(got), time.Duration(p.Total()))
	between(t, "nanosleep latency (ns)", got, uint64(n*d), uint64(n*d)*13/10)
}

func TestRecipeContextSwitches(t *testing.T) {
	requireRoot(t)
	const n = 50
	p, _ := runRecipe(t, "context-switches", nil, func() { sleeper(n, time.Millisecond) })
	got := under(p, "recipe.sleeper")
	t.Logf("context-switches: %d under sleeper (unit %s)", got, p.Unit)
	between(t, "switches", got, n, n+5) // one switch per sleep
}

//go:noinline
func futexWaiter(n int, d time.Duration) {
	var word uint32
	for i := 0; i < n; i++ {
		// FUTEX_WAIT_PRIVATE with an equal value waits until the timeout. Interrupted by a signal (the Go
		// runtime's preemption signal), wait the rest, so the calls still add up to d.
		for end := time.Now().Add(d); ; {
			left := time.Until(end)
			if left <= 0 {
				break
			}
			ts := unix.NsecToTimespec(int64(left))
			_, _, e := unix.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(&word)), 0|128, 0, uintptr(unsafe.Pointer(&ts)), 0, 0)
			if e != unix.EINTR {
				break
			}
		}
	}
}

func TestRecipeFutexWait(t *testing.T) {
	requireRoot(t)
	const n, d = 10, 20 * time.Millisecond
	p, _ := runRecipe(t, "futex-wait", nil, func() { futexWaiter(n, d) })
	got := under(p, "recipe.futexWaiter")
	t.Logf("futex-wait: %s under futexWaiter", time.Duration(got))
	between(t, "futex wait (ns)", got, uint64(n*d), uint64(n*d)*13/10)
}

//go:noinline
func mapper(n, size int) {
	for i := 0; i < n; i++ {
		if m, err := unix.Mmap(-1, 0, size, unix.PROT_READ, unix.MAP_PRIVATE|unix.MAP_ANON); err == nil {
			unix.Munmap(m)
		}
	}
}

func TestRecipeMmapGrowth(t *testing.T) {
	requireRoot(t)
	const n, size = 20, 3 << 20
	p, _ := runRecipe(t, "mmap-growth", nil, func() { mapper(n, size) })
	got := under(p, "recipe.mapper")
	t.Logf("mmap-growth: %d bytes under mapper (unit %s)", got, p.Unit)
	between(t, "mmap bytes", got, n*size, n*size+(1<<20))
}

//go:noinline
func touchPages(n int) {
	const page = 4096
	mem, err := unix.Mmap(-1, 0, n*page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		return
	}
	for i := 0; i < n; i++ {
		mem[i*page] = 1
	}
	unix.Munmap(mem)
}

// Custom probes on perf software events (the specs of the cpu and page-faults recipes before they
// became builtin graphs): sampled by period, results scale by the period; by frequency, the frequency
// is recorded.
func perfSpec(t *testing.T, yaml string) *spec.ProbeSpec {
	t.Helper()
	ps, err := spec.Parse([]byte("apiVersion: ufg/v1\n" + yaml))
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

func TestPerfSpecPageFaults(t *testing.T) {
	requireRoot(t)
	const pages = 5000
	for _, every := range []string{"1", "10"} {
		ps := perfSpec(t, "probes: [{name: page-faults, entry: 'perf:sw:page-faults'}]\nvalue: {mode: count}\nsampling: {every: "+every+"}\nstack: user+kernel\n")
		p, _ := runSpec(t, "page-faults", ps, func() { touchPages(pages) })
		got := under(p, "recipe.touchPages")
		t.Logf("page-faults every %s: %d under touchPages", every, got)
		between(t, "faults (every "+every+")", got, pages*9/10, pages*11/10)
	}
}

var spinSink uint64

// spin keeps the CPU busy for d. The clock is read only every 65536 iterations: time.Now goes
// through the vDSO on the system stack, and the vDSO has no frame pointers, so samples in it break off
// at runtime.walltime without spin. Reading the clock every iteration, those samples may be most of
// them (depending on the cost of the vDSO clock on the machine).
//
//go:noinline
func spin(d time.Duration) {
	x := spinSink
	for end := time.Now().Add(d); time.Now().Before(end); {
		for i := 0; i < 1<<16; i++ {
			x = x*6364136223846793005 + 1442695040888963407
		}
	}
	spinSink = x
}

func TestPerfSpecCPU(t *testing.T) {
	requireRoot(t)
	ps := perfSpec(t, "probes: [{name: cpu, entry: 'perf:sw:cpu-clock'}]\nvalue: {mode: count}\nsampling: {freq: 199}\nstack: user+kernel\n")
	p, _ := runSpec(t, "cpu", ps, func() { spin(600 * time.Millisecond) })
	got := under(p, "recipe.spin")
	t.Logf("cpu: %d of %d samples under spin, meta %v", got, p.Total(), p.Meta)
	if testing.Verbose() {
		for _, s := range p.Samples {
			names := make([]string, len(s.Stack))
			for i, f := range s.Stack {
				names[i] = f.Name
			}
			t.Logf("  %d %s", s.Value, strings.Join(names, ";"))
		}
	}
	between(t, "samples at 199 Hz over 600ms", got, 100, 140)
	if p.Meta[profile.MetaFrequency] == "" {
		t.Error("a perf:sw:cpu-clock spec sampled by frequency should record the frequency (to show CPU time)")
	}
}

//go:noinline
func syncer(path string, n int) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	buf := make([]byte, 64<<10)
	for i := 0; i < n; i++ {
		f.Write(buf)
		f.Sync()
	}
	return nil
}

// diskDir returns a directory on a real block device (not tmpfs), for fsync / direct I/O.
func diskDir(t *testing.T) string {
	for _, d := range []string{"/var/tmp", os.TempDir()} {
		var st unix.Statfs_t
		if unix.Statfs(d, &st) == nil && st.Type != unix.TMPFS_MAGIC {
			return d
		}
	}
	t.Skip("no disk-backed directory")
	return ""
}

func TestRecipeFsyncLatency(t *testing.T) {
	requireRoot(t)
	path := filepath.Join(diskDir(t), "ufg-recipe-fsync.dat")
	defer os.Remove(path)
	start := time.Now()
	var werr error
	p, _ := runRecipe(t, "fsync-latency", nil, func() { start = time.Now(); werr = syncer(path, 20) })
	if werr != nil {
		t.Fatal(werr)
	}
	got := under(p, "recipe.syncer")
	t.Logf("fsync-latency: %s under syncer (total %s)", time.Duration(got), time.Duration(p.Total()))
	if got == 0 || time.Duration(got) > time.Since(start) {
		t.Errorf("fsync latency %s, want > 0 and within the run", time.Duration(got))
	}
	// with min far above the real time, nothing is counted
	p, _ = runRecipe(t, "fsync-latency", map[string]string{"min": "10s"}, func() { syncer(path, 5) })
	if w := under(p, "recipe.syncer"); w != 0 {
		t.Errorf("min=10s still recorded %s", time.Duration(w))
	}
}

//go:noinline
func directWriter(path string, n int) error {
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_WRONLY|unix.O_TRUNC|unix.O_DIRECT|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	// O_DIRECT needs block-aligned buffers: take one from page-aligned mmap memory
	buf, err := unix.Mmap(-1, 0, 64<<10, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		return err
	}
	defer unix.Munmap(buf)
	for i := 0; i < n; i++ {
		if _, err := unix.Write(fd, buf); err != nil {
			return err
		}
	}
	return unix.Fdatasync(fd)
}

func TestRecipeBlockIOLatency(t *testing.T) {
	requireRoot(t)
	path := filepath.Join(diskDir(t), "ufg-recipe-blk.dat")
	defer os.Remove(path)
	var werr error
	start := time.Now()
	p, _ := runRecipe(t, "block-io-latency", nil, func() { start = time.Now(); werr = directWriter(path, 100) })
	if errors.Is(werr, unix.EINVAL) {
		t.Skip("filesystem does not support O_DIRECT")
	}
	if werr != nil {
		t.Fatal(werr)
	}
	got := under(p, "recipe.directWriter")
	t.Logf("block-io-latency: %s under directWriter (total %s, %d stacks)", time.Duration(got), time.Duration(p.Total()), len(p.Samples))
	// direct I/O is issued on this thread: paired requests all land under directWriter; at least one
	// request per 64KB write
	if got == 0 || time.Duration(got) > time.Since(start) {
		t.Errorf("block I/O latency %s, want > 0 and within the run", time.Duration(got))
	}
}

// TestRecipeCacheMisses: VMs usually lack hardware counters, and then there must be an explanation,
// not a vague error.
func TestRecipeCacheMisses(t *testing.T) {
	requireRoot(t)
	r, _ := Get("cache-misses")
	ps, _ := r.Instantiate(nil)
	c, _ := collector.NewProbe(ps)
	defer c.Close()
	opts := collector.DefaultOptions()
	opts.PID = uint32(os.Getpid())
	if err := c.Start(opts); err != nil {
		t.Logf("cache-misses unavailable: %v", err)
		if !strings.Contains(err.Error(), "hardware counters") {
			t.Errorf("error should explain hardware counters: %v", err)
		}
		return
	}
	t.Log("hardware counters available")
}
