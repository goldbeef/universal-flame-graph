//go:build linux

package collector

import (
	"ufg/internal/profile"
	"ufg/internal/symbolize"
)

func init() { register("wakeup", func() Collector { return &wakeUp{} }) }

// wakeUp records the waker's stack, weighted by how long the woken thread (the wakee) was blocked
// (bpf/wakeup.bpf.c).
// Frames: the wakee's comm → the waker's comm → the waker's stack (root → leaf).
type wakeUp struct {
	s *bpfSession
}

// wakeupKey has the layout of struct wakeup_key in bpf/wakeup.bpf.c.
type wakeupKey struct {
	Waker       stackKey
	TargetComm  [16]byte // thread name of the woken thread
	TargetPComm [16]byte // process name of the woken thread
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
