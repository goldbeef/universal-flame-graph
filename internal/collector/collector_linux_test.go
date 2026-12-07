//go:build linux

package collector

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ufg/internal/profile"
	"ufg/internal/spec"
	"ufg/internal/symbolize"
)

// These tests really load and attach BPF programs and need root; recording is limited to the test process.

// requireRoot skips the test when not root; with UFG_REQUIRE_ROOT_TESTS=1 it fails instead, so tests
// are not silently skipped (and shown as passing) when sudo did not take effect in CI.
func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		return
	}
	if os.Getenv("UFG_REQUIRE_ROOT_TESTS") == "1" {
		t.Fatal("requires root (UFG_REQUIRE_ROOT_TESTS=1)")
	}
	t.Skip("requires root")
}

func record(t *testing.T, c Collector, opts Options, d time.Duration) *profile.Profile {
	t.Helper()
	sym, err := symbolize.NewDefault()
	if err != nil {
		t.Logf("warning: %v", err)
	}
	p, err := Record(context.Background(), c, opts, sym, 200*time.Millisecond, d)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	return p
}

// afterStart closes the returned channel 50ms after c's Start returns (probes attached). Workloads
// should wait for it: loading and attaching BPF can take over a second on slow machines, so a fixed
// few hundred milliseconds is not enough.
func afterStart(c Collector) (Collector, <-chan struct{}) {
	n := notifyStart(c)
	ready := make(chan struct{})
	go func() {
		select {
		case <-n.started:
		case <-time.After(10 * time.Second):
		}
		time.Sleep(50 * time.Millisecond)
		close(ready)
	}()
	return n, ready
}

// weightOf returns the total weight of samples containing the frame (matched by name substring).
func weightOf(p *profile.Profile, substr string, kind profile.FrameKind) uint64 {
	var total uint64
	for _, s := range p.Samples {
		for _, f := range s.Stack {
			if f.Kind == kind && strings.Contains(f.Name, substr) {
				total += s.Value
				break
			}
		}
	}
	return total
}

//go:noinline
func spin(d time.Duration) uint64 {
	var x uint64
	for end := time.Now().Add(d); time.Now().Before(end); {
		for i := uint64(0); i < 10000; i++ {
			x = x*31 + i
		}
	}
	return x
}

func TestOnCPU(t *testing.T) {
	requireRoot(t)
	opts := DefaultOptions()
	opts.PID = uint32(os.Getpid())
	done := make(chan uint64)
	go func() { done <- spin(1500 * time.Millisecond) }()
	p := record(t, &onCPU{}, opts, 1500*time.Millisecond)
	<-done

	got := weightOf(p, "collector.spin", profile.KindUser)
	t.Logf("total %d samples, spin %d, lost %d", p.Total(), got, p.Lost)
	// 99Hz × 1.5s ≈ 148 samples, with plenty of margin.
	if got < 75 {
		t.Errorf("spin has %d samples, want >= 75", got)
	}
	for _, s := range p.Samples {
		if s.Stack[0].Kind != profile.KindProcess {
			t.Fatalf("first frame should be the comm, got %+v", s.Stack[0])
		}
	}
}

func TestOffCPU(t *testing.T) {
	requireRoot(t)
	opts := DefaultOptions()
	opts.PID = uint32(os.Getpid())
	done := make(chan struct{})
	c, ready := afterStart(&offCPU{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		<-ready // start once the probes are attached; sleeps before that are not recorded
		for i := 0; i < 10; i++ {
			ts := unix.NsecToTimespec(int64(100 * time.Millisecond))
			unix.Nanosleep(&ts, nil)
		}
		close(done)
	}()
	p := record(t, c, opts, 2*time.Second)
	<-done

	user := weightOf(p, "unix.Nanosleep", profile.KindUser)
	kern := weightOf(p, "nanosleep", profile.KindKernel)
	t.Logf("total %s, Nanosleep (user) %s, *nanosleep* (kernel) %s, lost %d",
		p.Unit.Format(p.Total()), p.Unit.Format(user), p.Unit.Format(kern), p.Lost)
	// 10 × 100ms of sleep should almost all be counted.
	if user < uint64(800*time.Millisecond) {
		t.Errorf("Nanosleep blocked time %s, want >= 800ms", time.Duration(user))
	}
	if kern < uint64(800*time.Millisecond) {
		t.Errorf("kernel nanosleep frames %s, want >= 800ms", time.Duration(kern))
	}
}

func TestOffCPUStateFilter(t *testing.T) {
	requireRoot(t)
	opts := DefaultOptions()
	opts.PID = uint32(os.Getpid())
	opts.StateMask = StateD // nanosleep is state S and must be filtered out
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		ts := unix.NsecToTimespec(int64(300 * time.Millisecond))
		unix.Nanosleep(&ts, nil)
	}()
	p := record(t, &offCPU{}, opts, 600*time.Millisecond)
	if got := weightOf(p, "unix.Nanosleep", profile.KindUser); got != 0 {
		t.Errorf("state D filter still recorded %s of nanosleep", time.Duration(got))
	}
}

//go:noinline
func touchPages(n int) error {
	const page = 4096
	mem, err := unix.Mmap(-1, 0, n*page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		return err
	}
	for i := 0; i < n; i++ {
		mem[i*page] = 1 // the first write to each page is one minor fault
	}
	return unix.Munmap(mem)
}

func TestPageFault(t *testing.T) {
	requireRoot(t)
	const pages = 5000
	for _, tc := range []struct {
		fault   string
		minWant uint64
		maxWant uint64
	}{
		{"all", pages * 9 / 10, pages * 2},
		{"minor", pages * 9 / 10, pages * 2},
		{"major", 0, pages / 100}, // anonymous memory only takes minor faults
	} {
		t.Run(tc.fault, func(t *testing.T) {
			opts := DefaultOptions()
			opts.PID = uint32(os.Getpid())
			opts.Fault = tc.fault
			errc := make(chan error)
			c, ready := afterStart(&pageFault{})
			go func() {
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
				<-ready
				errc <- touchPages(pages)
			}()
			p := record(t, c, opts, 800*time.Millisecond)
			if err := <-errc; err != nil {
				t.Fatal(err)
			}
			got := weightOf(p, "collector.touchPages", profile.KindUser)
			t.Logf("%s: total %d faults, touchPages %d, lost %d", tc.fault, p.Total(), got, p.Lost)
			if got < tc.minWant || got > tc.maxWant {
				t.Errorf("touchPages faults = %d, want [%d, %d]", got, tc.minWant, tc.maxWant)
			}
		})
	}
}

func TestPageFaultPeriod(t *testing.T) {
	requireRoot(t)
	const pages = 5000
	opts := DefaultOptions()
	opts.PID = uint32(os.Getpid())
	opts.Period = 10
	errc := make(chan error)
	c, ready := afterStart(&pageFault{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		<-ready
		errc <- touchPages(pages)
	}()
	p := record(t, c, opts, 800*time.Millisecond)
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	got := weightOf(p, "collector.touchPages", profile.KindUser)
	t.Logf("period 10: touchPages %d faults (scaled)", got)
	if got < pages*8/10 || got > pages*2 {
		t.Errorf("scaled faults = %d, want about %d", got, pages)
	}
}

// pipePingPong has a reader thread wait on a blocking pipe again and again, and a writer thread wake
// it with a byte every gap.
func pipePingPong(t *testing.T, ready <-chan struct{}, rounds int, gap time.Duration) {
	t.Helper()
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil { // blocking mode
		t.Fatal(err)
	}
	done := make(chan struct{})
	go pipeReader(fds[0], rounds, done)
	go func() {
		<-ready // start waking once the probes are attached
		pipeWriter(fds[1], rounds, gap)
	}()
	t.Cleanup(func() {
		<-done
		unix.Close(fds[0])
		unix.Close(fds[1])
	})
}

//go:noinline
func pipeReader(fd, rounds int, done chan struct{}) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	buf := make([]byte, 1)
	for i := 0; i < rounds; i++ {
		unix.Read(fd, buf)
	}
	close(done)
}

//go:noinline
func pipeWriter(fd, rounds int, gap time.Duration) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for i := 0; i < rounds; i++ {
		time.Sleep(gap)
		unix.Write(fd, []byte{1})
	}
}

func TestWakeup(t *testing.T) {
	requireRoot(t)
	opts := DefaultOptions()
	opts.PID = uint32(os.Getpid()) // the filter applies to the wakee: this process
	c, ready := afterStart(&wakeUp{})
	pipePingPong(t, ready, 10, 50*time.Millisecond)
	p := record(t, c, opts, 1500*time.Millisecond)

	user := weightOf(p, "collector.pipeWriter", profile.KindUser)
	kern := weightOf(p, "pipe_write", profile.KindKernel)
	t.Logf("total %s, waker pipeWriter %s, kernel pipe_write %s, lost %d",
		p.Unit.Format(p.Total()), time.Duration(user), time.Duration(kern), p.Lost)
	// the reader blocks ~50ms per round, 10 rounds; the first also includes waiting for the probes
	if user < uint64(400*time.Millisecond) {
		t.Errorf("waker pipeWriter weight %s, want >= 400ms", time.Duration(user))
	}
	if kern < uint64(400*time.Millisecond) {
		t.Errorf("kernel pipe_write weight %s, want >= 400ms", time.Duration(kern))
	}
	for _, s := range p.Samples {
		if s.Stack[0].Kind != profile.KindProcess || s.Stack[1].Kind != profile.KindProcess {
			t.Fatalf("stack should start with wakee comm then waker comm: %+v", s.Stack[:2])
		}
	}
}

func TestOffWake(t *testing.T) {
	requireRoot(t)
	opts := DefaultOptions()
	opts.PID = uint32(os.Getpid())
	c, ready := afterStart(&offWake{})
	pipePingPong(t, ready, 10, 50*time.Millisecond)
	p := record(t, c, opts, 1500*time.Millisecond)

	var paired uint64
	for _, s := range p.Samples {
		sep := -1
		for i, f := range s.Stack {
			if f.Kind == profile.KindSeparator {
				sep = i
				break
			}
		}
		if sep < 0 {
			t.Fatalf("offwake stack without separator: %+v", s.Stack)
		}
		var reader, writer bool
		for i, f := range s.Stack {
			switch {
			case i < sep && f.Role != profile.RolePrimary, i > sep && f.Role != profile.RoleWaker:
				t.Fatalf("frame %d %q has wrong role %d (separator at %d)", i, f.Name, f.Role, sep)
			case i < sep && strings.Contains(f.Name, "collector.pipeReader"):
				reader = true
			case i > sep && strings.Contains(f.Name, "collector.pipeWriter"):
				writer = true
			}
		}
		if reader && writer {
			paired += s.Value
		}
	}
	t.Logf("total %s, pipeReader -- pipeWriter %s, lost %d", p.Unit.Format(p.Total()), time.Duration(paired), p.Lost)
	if paired < uint64(400*time.Millisecond) {
		t.Errorf("reader/writer pair weight %s, want >= 400ms", time.Duration(paired))
	}
}

// startNotify closes started once Start returns (probes attached).
type startNotify struct {
	Collector
	started chan struct{}
}

func notifyStart(c Collector) *startNotify { return &startNotify{c, make(chan struct{})} }

func (c *startNotify) Start(o Options) error {
	err := c.Collector.Start(o)
	close(c.started)
	return err
}

// probeWorkload runs work on a locked thread and returns its tid. With ready set, it waits for it to
// close (probes attached) plus 50ms; without it, a fixed 300ms. A fixed wait alone is not enough:
// on a busy machine loading and attaching BPF can take over 300ms, and the work would run before
// the probes are attached.
func probeWorkload(t *testing.T, ready <-chan struct{}, work func()) (tid uint32, wait func()) {
	t.Helper()
	tids := make(chan uint32)
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		tids <- uint32(unix.Gettid())
		if ready != nil {
			select {
			case <-ready:
			case <-time.After(5 * time.Second):
			}
			time.Sleep(50 * time.Millisecond)
		} else {
			time.Sleep(300 * time.Millisecond)
		}
		work()
		close(done)
	}()
	return <-tids, func() { <-done }
}

// recordProbe parses a YAML spec and records only the thread running work.
func recordProbe(t *testing.T, yaml string, work func()) *profile.Profile {
	t.Helper()
	s, err := spec.Parse([]byte("apiVersion: ufg/v1\n" + yaml))
	if err != nil {
		t.Fatal(err)
	}
	pc, err := NewProbe(s)
	if err != nil {
		t.Fatal(err)
	}
	c := notifyStart(pc)
	opts := DefaultOptions()
	opts.PID = uint32(os.Getpid())
	tid, wait := probeWorkload(t, c.started, work)
	opts.TID = tid
	// the duration starts once the probes are attached; the work (600ms at most) also starts then
	p := record(t, c, opts, 1200*time.Millisecond)
	wait()
	return p
}

// byProbe sums weights by root frame [probe:NAME], checking that every stack starts with one.
func byProbe(t *testing.T, p *profile.Profile) map[string]uint64 {
	t.Helper()
	out := map[string]uint64{}
	for _, s := range p.Samples {
		root := s.Stack[0].Name
		if !strings.HasPrefix(root, "[probe:") || s.Stack[1].Kind != profile.KindProcess {
			t.Fatalf("stack should start with [probe:NAME] and the comm: %+v", s.Stack[:2])
		}
		out[strings.TrimSuffix(strings.TrimPrefix(root, "[probe:"), "]")] += s.Value
	}
	return out
}

const probeWrites, probeWriteSize = 20, 1000

//go:noinline
func probeWrite() {
	f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	buf := make([]byte, probeWriteSize)
	for i := 0; i < probeWrites; i++ {
		unix.Write(int(f.Fd()), buf)
	}
}

// TestProbeModes covers the four single-point values count / arg / retval / field, and kprobe,
// kretprobe and tracepoint.
func TestProbeModes(t *testing.T) {
	requireRoot(t)
	for _, c := range []struct {
		name, yaml string
		want       uint64
	}{
		// sys_exit_write rather than sys_enter_write: on newer kernels (such as 7.0) the latter also copies
		// the user buffer and BPF sees only some of the events (see spec.copiesUserData).
		{"count tracepoint", "probes: [{name: w, entry: 'tracepoint:syscalls:sys_exit_write'}]\n", probeWrites},
		{"count kprobe", "probes: [{name: w, entry: 'kprobe:vfs_write'}]\n", probeWrites},
		{"arg", "probes: [{name: w, entry: 'kprobe:vfs_write'}]\nvalue: {mode: arg, arg: 3}\n", probeWrites * probeWriteSize},
		{"retval", "probes: [{name: w, entry: 'kretprobe:vfs_write'}]\nvalue: {mode: retval}\n", probeWrites * probeWriteSize},
		{"field", "probes: [{name: w, entry: 'tracepoint:syscalls:sys_exit_write'}]\nvalue: {mode: field, field: ret}\n", probeWrites * probeWriteSize},
		{"every", "probes: [{name: w, entry: 'kprobe:vfs_write'}]\nsampling: {every: 5}\n", probeWrites},
		// bounds are inclusive: each write is 1000 bytes; min 1000 / max 1000 keep all, min 1001 / max 999 drop all
		{"min keeps", "probes: [{name: w, entry: 'kprobe:vfs_write'}]\nvalue: {mode: arg, arg: 3}\nfilter: {min: 1000}\n", probeWrites * probeWriteSize},
		{"min drops", "probes: [{name: w, entry: 'kprobe:vfs_write'}]\nvalue: {mode: arg, arg: 3}\nfilter: {min: 1001}\n", 0},
		{"max keeps", "probes: [{name: w, entry: 'kprobe:vfs_write'}]\nvalue: {mode: arg, arg: 3}\nfilter: {min: 100, max: 1000}\n", probeWrites * probeWriteSize},
		{"max drops", "probes: [{name: w, entry: 'kprobe:vfs_write'}]\nvalue: {mode: arg, arg: 3}\nfilter: {min: 100, max: 999}\n", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := recordProbe(t, c.yaml, probeWrite)
			got := byProbe(t, p)
			w := weightOf(p, "collector.probeWrite", profile.KindUser)
			t.Logf("total %d, by probe %v, under probeWrite %d, lost %d", p.Total(), got, w, p.Lost)
			// exact under probeWrite; the Go runtime sometimes writes on the same thread too (waking netpoll, say), so the total may be a bit more
			if w != c.want {
				t.Errorf("under probeWrite %d, want exactly %d", w, c.want)
			}
			if extra := got["w"] - w; got["w"] < w || extra > 3*c.want/probeWrites {
				t.Errorf("probe w = %d, want %d plus at most a few runtime writes", got["w"], c.want)
			}
		})
	}
}

// TestProbeLatency: entry / exit pairs, kprobe + kretprobe and tracepoint + tracepoint, two probes in
// one spec.
func TestProbeLatency(t *testing.T) {
	requireRoot(t)
	const n, d = 5, 50 * time.Millisecond
	p := recordProbe(t, `probes:
  - {name: kp, entry: 'kprobe:hrtimer_nanosleep', exit: 'kretprobe:hrtimer_nanosleep'}
  - {name: tp, entry: 'tracepoint:syscalls:sys_enter_nanosleep', exit: 'tracepoint:syscalls:sys_exit_nanosleep'}
value: {mode: latency}
filter: {min: 10ms}
`, func() {
		for i := 0; i < n; i++ {
			ts := unix.NsecToTimespec(int64(d))
			unix.Nanosleep(&ts, nil)
		}
	})
	got := byProbe(t, p)
	t.Logf("unit %s, by probe kp %s, tp %s, lost %d", p.Unit, time.Duration(got["kp"]), time.Duration(got["tp"]), p.Lost)
	if p.Unit != profile.UnitNanoseconds {
		t.Errorf("unit %q", p.Unit)
	}
	for _, name := range []string{"kp", "tp"} {
		if v := time.Duration(got[name]); v < n*d || v > n*d+100*time.Millisecond {
			t.Errorf("%s: total latency %s, want about %s", name, v, n*d)
		}
	}
	if w := weightOf(p, "unix.Nanosleep", profile.KindUser); w != got["kp"]+got["tp"] {
		t.Errorf("latency under unix.Nanosleep %d, want all of it (%d)", w, got["kp"]+got["tp"])
	}
}

// TestProbePrecheck: the rate the precheck measures should be close to the workload's (about one
// write per millisecond).
func TestProbePrecheck(t *testing.T) {
	requireRoot(t)
	s, err := spec.Parse([]byte("apiVersion: ufg/v1\nprobes: [{name: w, entry: 'kprobe:vfs_write', exit: 'kretprobe:vfs_write'}]\nvalue: {mode: latency}\n"))
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	tid, wait := probeWorkload(t, nil, func() {
		f, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		defer f.Close()
		for {
			select {
			case <-stop:
				return
			default:
				unix.Write(int(f.Fd()), []byte{1})
				// nanosleep directly: when time.Sleep wakes, the runtime writes an eventfd, also through vfs_write
				ts := unix.NsecToTimespec(int64(time.Millisecond))
				unix.Nanosleep(&ts, nil)
			}
		}
	})
	opts := DefaultOptions()
	opts.PID, opts.TID = uint32(os.Getpid()), tid
	time.Sleep(300 * time.Millisecond) // let the workload get going
	sym, _ := symbolize.NewDefault()
	rates, err := Precheck(s, opts, sym, time.Second)
	close(stop)
	wait()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("rates %v", rates)
	// each round is 1ms of sleep plus scheduling delay, about 1.05-1.2ms
	if r := rates["w"]; r < 500 || r > 1100 {
		t.Errorf("precheck rate %.0f/s, want 500–1100/s (one write per ~1.2ms round)", r)
	}
}

// TestProbeExcludesSelf: system-wide recording (no pid) does not record ufg's own events.
func TestProbeExcludesSelf(t *testing.T) {
	requireRoot(t)
	s, err := spec.Parse([]byte("apiVersion: ufg/v1\nprobes: [{name: w, entry: 'kprobe:vfs_write'}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	pc, _ := NewProbe(s)
	c := notifyStart(pc)
	_, wait := probeWorkload(t, c.started, probeWrite)
	p := record(t, c, DefaultOptions(), 1200*time.Millisecond)
	wait()
	if w := weightOf(p, "collector.probeWrite", profile.KindUser); w != 0 {
		t.Errorf("recorded %d writes of ufg itself in a system-wide probe, want 0", w)
	}
	t.Logf("system-wide vfs_write: %d events from other processes", p.Total())
}

// TestProbePerf: a perf:sw:page-faults probe counts touchPages' faults like the builtin pagefault
// graph (every fault / every 10th scaled back), and perf:sw:cpu-clock by frequency catches a busy loop.
func TestProbePerf(t *testing.T) {
	requireRoot(t)
	const pages = 5000
	for _, c := range []struct {
		name, yaml string
		lo, hi     uint64
	}{
		{"page-faults", "probes: [{name: pf, entry: 'perf:sw:page-faults'}]\n", pages * 9 / 10, pages * 2},
		{"page-faults every 10", "probes: [{name: pf, entry: 'perf:sw:page-faults'}]\nsampling: {every: 10}\n", pages * 8 / 10, pages * 2},
		{"minor-faults", "probes: [{name: pf, entry: 'perf:sw:minor-faults'}]\n", pages * 9 / 10, pages * 2},
		{"major-faults", "probes: [{name: pf, entry: 'perf:sw:major-faults'}]\n", 0, pages / 100},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := recordProbe(t, c.yaml, func() {
				if err := touchPages(pages); err != nil {
					t.Error(err)
				}
			})
			got := weightOf(p, "collector.touchPages", profile.KindUser)
			t.Logf("%s: total %d, touchPages %d (unit %s)", c.name, p.Total(), got, p.Unit)
			if got < c.lo || got > c.hi {
				t.Errorf("touchPages faults = %d, want [%d, %d]", got, c.lo, c.hi)
			}
			if p.Unit != "faults" {
				t.Errorf("unit %s, want faults", p.Unit)
			}
		})
	}
	t.Run("cpu-clock", func(t *testing.T) {
		p := recordProbe(t, "probes: [{name: cpu, entry: 'perf:sw:cpu-clock'}]\nsampling: {freq: 199}\n", func() { spin(600 * time.Millisecond) })
		got := weightOf(p, "collector.spin", profile.KindUser)
		t.Logf("cpu-clock: total %d samples, spin %d", p.Total(), got)
		// 600ms × 199 Hz ≈ 119 samples.
		if got < 80 || got > 160 {
			t.Errorf("spin samples = %d, want about 119", got)
		}
	})
}

const matchRounds, matchGap = 10, 20 * time.Millisecond

// matchWriter calls flock(fd, LOCK_SH) on the i-th fd on this thread (entry); matchReader, on another
// thread (exit), calls fcntl(fd, F_GETFD) on the same fd matchGap later. Both tracepoints have fd and
// cmd fields (cmd is 1 for both) and copy no user memory; each round has a different fd, so pairing
// by value puts about matchGap between each entry and exit.
//
//go:noinline
func matchWriter(fds []int, next chan<- int, done <-chan struct{}) {
	for _, fd := range fds {
		unix.Flock(fd, unix.LOCK_SH)
		next <- fd
		<-done
	}
	close(next)
}

func matchReader(next <-chan int, done chan<- struct{}) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for fd := range next {
		ts := unix.NsecToTimespec(int64(matchGap))
		unix.Nanosleep(&ts, nil)
		unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		done <- struct{}{}
	}
}

// TestProbeMatch: entries and exits on different threads pair by value (match); by thread, none pair.
func TestProbeMatch(t *testing.T) {
	requireRoot(t)
	if unix.LOCK_SH != unix.F_GETFD {
		t.Fatalf("test assumes LOCK_SH == F_GETFD (both 1)")
	}
	work := func() {
		var fds []int
		for i := 0; i < matchRounds; i++ {
			fd, err := unix.Open(os.DevNull, unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Error(err)
				return
			}
			defer unix.Close(fd)
			fds = append(fds, fd)
		}
		next, done := make(chan int), make(chan struct{})
		go matchReader(next, done)
		matchWriter(fds, next, done)
	}
	const pair = "entry: 'tracepoint:syscalls:sys_enter_flock', exit: 'tracepoint:syscalls:sys_enter_fcntl'"
	for _, c := range []struct {
		name, match string
		pairs       bool
	}{
		{"fd and cmd", "match: [fd, cmd]", true},
		{"fd", "match: fd", true},
		{"by thread", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			y := "probes: [{name: m, " + pair
			if c.match != "" {
				y += ", " + c.match
			}
			p := recordProbe(t, y+"}]\nvalue: {mode: latency}\n", work)
			got := time.Duration(weightOf(p, "collector.matchWriter", profile.KindUser))
			t.Logf("%s: matched %s under matchWriter, total %s", c.name, got, time.Duration(p.Total()))
			want := matchRounds * matchGap
			if !c.pairs {
				if got != 0 {
					t.Errorf("pairing by thread matched %s across threads", got)
				}
				return
			}
			if got < want || got > want*13/10 {
				t.Errorf("matched latency %s, want %s–%s (%d rounds of %s)", got, want, want*13/10, matchRounds, matchGap)
			}
		})
	}
}
