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

// 这些测试真正加载并挂载 BPF 程序，需要 root；采集范围限定为测试进程自身。

// requireRoot 在非 root 下跳过测试；设置 UFG_REQUIRE_ROOT_TESTS=1 时改为失败，
// 以免 CI 中 sudo 没有生效时这些测试被悄悄跳过、却显示为通过。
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
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	p, err := Record(ctx, c, opts, sym, 200*time.Millisecond)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	return p
}

// weightOf 返回包含指定帧（按名称子串匹配）的样本权重之和。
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
	// 99Hz × 1.5s ≈ 148 个样本，留足余量。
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
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		// 等探针挂好再开始：加载 BPF 程序要一两百毫秒，之前的睡眠不会被记到。
		time.Sleep(300 * time.Millisecond)
		for i := 0; i < 10; i++ {
			ts := unix.NsecToTimespec(int64(100 * time.Millisecond))
			unix.Nanosleep(&ts, nil)
		}
		close(done)
	}()
	p := record(t, &offCPU{}, opts, 2*time.Second)
	<-done

	user := weightOf(p, "unix.Nanosleep", profile.KindUser)
	kern := weightOf(p, "nanosleep", profile.KindKernel)
	t.Logf("total %s, Nanosleep (user) %s, *nanosleep* (kernel) %s, lost %d",
		p.Unit.Format(p.Total()), p.Unit.Format(user), p.Unit.Format(kern), p.Lost)
	// 10 × 100ms 的睡眠应当几乎全部被计入。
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
	opts.StateMask = StateD // nanosleep 是 S 状态，应被过滤掉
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
		mem[i*page] = 1 // 每页首次写入触发一次 minor fault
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
		{"major", 0, pages / 100}, // 匿名内存只产生 minor fault
	} {
		t.Run(tc.fault, func(t *testing.T) {
			opts := DefaultOptions()
			opts.PID = uint32(os.Getpid())
			opts.Fault = tc.fault
			errc := make(chan error)
			go func() {
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
				time.Sleep(200 * time.Millisecond) // 等待探针挂好
				errc <- touchPages(pages)
			}()
			p := record(t, &pageFault{}, opts, 800*time.Millisecond)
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
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		time.Sleep(200 * time.Millisecond)
		errc <- touchPages(pages)
	}()
	p := record(t, &pageFault{}, opts, 800*time.Millisecond)
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	got := weightOf(p, "collector.touchPages", profile.KindUser)
	t.Logf("period 10: touchPages %d faults (scaled)", got)
	if got < pages*8/10 || got > pages*2 {
		t.Errorf("scaled faults = %d, want about %d", got, pages)
	}
}

// pipePingPong 让 reader 线程在阻塞管道上反复等待，writer 线程每隔 gap 写一个字节唤醒它。
func pipePingPong(t *testing.T, rounds int, gap time.Duration) {
	t.Helper()
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil { // 阻塞模式
		t.Fatal(err)
	}
	done := make(chan struct{})
	go pipeReader(fds[0], rounds, done)
	go func() {
		time.Sleep(300 * time.Millisecond) // 等待探针挂好再开始唤醒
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
	opts.PID = uint32(os.Getpid()) // 过滤作用于被唤醒者：本进程
	pipePingPong(t, 10, 50*time.Millisecond)
	p := record(t, &wakeUp{}, opts, 1500*time.Millisecond)

	user := weightOf(p, "collector.pipeWriter", profile.KindUser)
	kern := weightOf(p, "pipe_write", profile.KindKernel)
	t.Logf("total %s, waker pipeWriter %s, kernel pipe_write %s, lost %d",
		p.Unit.Format(p.Total()), time.Duration(user), time.Duration(kern), p.Lost)
	// reader 每轮阻塞约 50ms，10 轮；第一轮还包含 300ms 的启动等待。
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
	pipePingPong(t, 10, 50*time.Millisecond)
	p := record(t, &offWake{}, opts, 1500*time.Millisecond)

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

// probeWorkload 在一个锁定的线程上运行 work（先等 300ms 让探针挂好），返回该线程的 tid。
func probeWorkload(t *testing.T, work func()) (tid uint32, wait func()) {
	t.Helper()
	tids := make(chan uint32)
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		tids <- uint32(unix.Gettid())
		time.Sleep(300 * time.Millisecond)
		work()
		close(done)
	}()
	return <-tids, func() { <-done }
}

// recordProbe 解析 YAML spec，只采集 work 所在的线程。
func recordProbe(t *testing.T, yaml string, work func()) *profile.Profile {
	t.Helper()
	s, err := spec.Parse([]byte("apiVersion: ufg/v1\n" + yaml))
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewProbe(s)
	if err != nil {
		t.Fatal(err)
	}
	opts := DefaultOptions()
	opts.PID = uint32(os.Getpid())
	tid, wait := probeWorkload(t, work)
	opts.TID = tid
	p := record(t, c, opts, 1200*time.Millisecond)
	wait()
	return p
}

// byProbe 按根帧 [probe:NAME] 汇总权重，并检查每条栈都以它开头。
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

// TestProbeModes 覆盖 count / arg / retval / field 四种单点取值，以及 kprobe、kretprobe、tracepoint。
func TestProbeModes(t *testing.T) {
	requireRoot(t)
	for _, c := range []struct {
		name, yaml string
		want       uint64
	}{
		{"count tracepoint", "probes: [{name: w, entry: 'tracepoint:syscalls:sys_enter_write'}]\n", probeWrites},
		{"count kprobe", "probes: [{name: w, entry: 'kprobe:vfs_write'}]\n", probeWrites},
		{"arg", "probes: [{name: w, entry: 'kprobe:vfs_write'}]\nvalue: {mode: arg, arg: 3}\n", probeWrites * probeWriteSize},
		{"retval", "probes: [{name: w, entry: 'kretprobe:vfs_write'}]\nvalue: {mode: retval}\n", probeWrites * probeWriteSize},
		{"field", "probes: [{name: w, entry: 'tracepoint:syscalls:sys_enter_write'}]\nvalue: {mode: field, field: count}\n", probeWrites * probeWriteSize},
		{"every", "probes: [{name: w, entry: 'kprobe:vfs_write'}]\nsampling: {every: 5}\n", probeWrites},
		// 边界含在内：每次写 1000 字节，min 1000 / max 1000 全部保留，min 1001 / max 999 全部滤掉。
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
			// probeWrite 之下必须精确相等；同一线程上 Go 运行时偶尔也有自己的 write（如唤醒 netpoll），总数允许多出一点。
			if w != c.want {
				t.Errorf("under probeWrite %d, want exactly %d", w, c.want)
			}
			if extra := got["w"] - w; got["w"] < w || extra > 3*c.want/probeWrites {
				t.Errorf("probe w = %d, want %d plus at most a few runtime writes", got["w"], c.want)
			}
		})
	}
}

// TestProbeLatency：入口 / 出口成对，kprobe + kretprobe 与 tracepoint + tracepoint 两种组合，同一 spec 中两个探针。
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

// TestProbePrecheck：预探测测出的频率应接近负载的实际频率（约每毫秒一次 write）。
func TestProbePrecheck(t *testing.T) {
	requireRoot(t)
	s, err := spec.Parse([]byte("apiVersion: ufg/v1\nprobes: [{name: w, entry: 'kprobe:vfs_write', exit: 'kretprobe:vfs_write'}]\nvalue: {mode: latency}\n"))
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	tid, wait := probeWorkload(t, func() {
		f, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		defer f.Close()
		for {
			select {
			case <-stop:
				return
			default:
				unix.Write(int(f.Fd()), []byte{1})
				// 直接 nanosleep：time.Sleep 唤醒时运行时会写 eventfd，同样经过 vfs_write。
				ts := unix.NsecToTimespec(int64(time.Millisecond))
				unix.Nanosleep(&ts, nil)
			}
		}
	})
	opts := DefaultOptions()
	opts.PID, opts.TID = uint32(os.Getpid()), tid
	time.Sleep(300 * time.Millisecond) // 负载先跑起来
	sym, _ := symbolize.NewDefault()
	rates, err := Precheck(s, opts, sym, time.Second)
	close(stop)
	wait()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("rates %v", rates)
	// 每轮 1ms 睡眠加上调度延迟，约 1.05–1.2ms。
	if r := rates["w"]; r < 500 || r > 1100 {
		t.Errorf("precheck rate %.0f/s, want 500–1100/s (one write per ~1.2ms round)", r)
	}
}

// TestProbeExcludesSelf：全系统采集（不指定 pid）时不记录 ufg 自己的事件。
func TestProbeExcludesSelf(t *testing.T) {
	requireRoot(t)
	s, err := spec.Parse([]byte("apiVersion: ufg/v1\nprobes: [{name: w, entry: 'kprobe:vfs_write'}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	c, _ := NewProbe(s)
	_, wait := probeWorkload(t, probeWrite)
	p := record(t, c, DefaultOptions(), 1200*time.Millisecond)
	wait()
	if w := weightOf(p, "collector.probeWrite", profile.KindUser); w != 0 {
		t.Errorf("recorded %d writes of ufg itself in a system-wide probe, want 0", w)
	}
	t.Logf("system-wide vfs_write: %d events from other processes", p.Total())
}
