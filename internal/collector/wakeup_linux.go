//go:build linux

package collector

import (
	"ufg/internal/profile"
	"ufg/internal/symbolize"
)

func init() { register("wakeup", func() Collector { return &wakeUp{} }) }

// wakeUp 记录唤醒者的栈，以被唤醒线程（wakee）的阻塞时长加权（bpf/wakeup.bpf.c）。
// 帧序列：wakee 的 comm → 唤醒者 comm → 唤醒者栈（根 → 叶）。
type wakeUp struct {
	s *bpfSession
}

// wakeupKey 与 bpf/wakeup.bpf.c 中的 struct wakeup_key 布局一致。
type wakeupKey struct {
	Waker       stackKey
	TargetComm  [16]byte // 被唤醒线程的线程名
	TargetPComm [16]byte // 被唤醒线程的进程名
}

func (c *wakeUp) Start(opts Options) error {
	spec, err := loadWakeup()
	if err != nil {
		return err
	}
	if c.s, err = load(spec, schedVars(opts), opts); err != nil {
		return err
	}
	if err := c.s.attachTracing("sched_switch"); err != nil {
		return err
	}
	return c.s.attachTracing("sched_waking")
}

func (c *wakeUp) ActivePIDs() ([]uint32, error) {
	m, err := c.s.bpfMap("counts")
	if err != nil {
		return nil, err
	}
	var (
		k    wakeupKey
		v    uint64
		pids []uint32
	)
	it := m.Iterate()
	for it.Next(&k, &v) {
		pids = append(pids, k.Waker.TGID)
	}
	return pids, it.Err()
}

func (c *wakeUp) Stop() error  { return c.s.stop() }
func (c *wakeUp) Close() error { return c.s.close() }

func (c *wakeUp) Collect(sym symbolize.Symbolizer) (*profile.Profile, error) {
	m, err := c.s.bpfMap("counts")
	if err != nil {
		return nil, err
	}
	var (
		k       wakeupKey
		v       uint64
		samples []profile.Sample
	)
	it := m.Iterate()
	for it.Next(&k, &v) {
		stack := commFrames(c.s.comm, cString(k.TargetPComm[:]), cString(k.TargetComm[:]))
		stack = append(stack, c.s.frames(sym, &k.Waker)...)
		samples = append(samples, profile.Sample{Stack: stack, Value: v})
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	meta := map[string]string{}
	return &profile.Profile{
		Type:    "wakeup",
		Unit:    profile.UnitNanoseconds,
		Samples: samples,
		Lost:    c.s.lost(meta),
		Meta:    meta,
	}, nil
}
