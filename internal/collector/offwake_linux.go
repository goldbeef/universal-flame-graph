//go:build linux

package collector

import (
	"ufg/internal/profile"
	"ufg/internal/symbolize"
)

func init() { register("offwake", func() Collector { return &offWake{} }) }

// offWake joins the blocked stack and the waker's stack, weighted by the blocked time (bpf/offwake.bpf.c).
// Frames: blocked stack (root → leaf) → "--" → waker stack (leaf → root) → waker comm, the layout of
// BCC offwaketime: the two leaves meet at the separator.
type offWake struct {
	s *bpfSession
}

// offwakeKey has the layout of struct offwake_key in bpf/offwake.bpf.c.
type offwakeKey struct {
	Target stackKey
	Waker  stackKey
}

func (c *offWake) Start(opts Options) error {
	spec, err := loadOffwake()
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

func (c *offWake) ActivePIDs() ([]uint32, error) {
	var pids []uint32
	counts, err := c.s.bpfMap("counts")
	if err != nil {
		return nil, err
	}
	var (
		k  offwakeKey
		v  uint64
		it = counts.Iterate()
	)
	for it.Next(&k, &v) {
		pids = append(pids, k.Target.TGID, k.Waker.TGID)
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	// threads blocked right now and the wakers recorded may also exit before recording ends
	if m, err := c.s.bpfMap("start"); err == nil {
		var (
			tid uint32
			sv  offcpuStart // the layout of struct start_val in offwake.bpf.c
		)
		it := m.Iterate()
		for it.Next(&tid, &sv) {
			pids = append(pids, sv.Key.TGID)
		}
	}
	if m, err := c.s.bpfMap("wakers"); err == nil {
		var (
			tid uint32
			wk  stackKey
		)
		it := m.Iterate()
		for it.Next(&tid, &wk) {
			pids = append(pids, wk.TGID)
		}
	}
	return pids, nil
}

func (c *offWake) Stop() error  { return c.s.stop() }
func (c *offWake) Close() error { return c.s.close() }

func (c *offWake) Collect(sym symbolize.Symbolizer) (*profile.Profile, error) {
	m, err := c.s.bpfMap("counts")
	if err != nil {
		return nil, err
	}
	var (
		k       offwakeKey
		v       uint64
		samples []profile.Sample
	)
	it := m.Iterate()
	for it.Next(&k, &v) {
		stack := c.s.frames(sym, &k.Target)
		stack = append(stack, profile.Frame{Name: profile.Separator, Kind: profile.KindSeparator})
		if k.Waker.UserStackID >= 0 || k.Waker.KernStackID >= 0 || k.Waker.Comm[0] != 0 {
			waker := c.s.frames(sym, &k.Waker)
			for i := len(waker) - 1; i >= 0; i-- {
				f := waker[i]
				f.Role = profile.RoleWaker
				stack = append(stack, f)
			}
		}
		samples = append(samples, profile.Sample{Stack: stack, Value: v})
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	meta := map[string]string{}
	return &profile.Profile{
		Type:    "offwake",
		Unit:    profile.UnitNanoseconds,
		Samples: samples,
		Lost:    c.s.lost(meta),
		Meta:    meta,
	}, nil
}
