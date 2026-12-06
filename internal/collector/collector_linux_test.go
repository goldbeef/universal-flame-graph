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
	"ufg/internal/symbolize"
)

// 这些测试真正加载并挂载 BPF 程序，需要 root；采集范围限定为测试进程自身。

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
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
		for i := 0; i < 10; i++ {
			ts := unix.NsecToTimespec(int64(100 * time.Millisecond))
			unix.Nanosleep(&ts, nil)
		}
		close(done)
	}()
	p := record(t, &offCPU{}, opts, 1500*time.Millisecond)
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
