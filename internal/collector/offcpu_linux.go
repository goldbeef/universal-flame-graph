//go:build linux

package collector

import (
	"ufg/internal/profile"
	"ufg/internal/symbolize"
)

func init() { register("offcpu", func() Collector { return &offCPU{} }) }

// offCPU records a thread's stack at sched_switch when it leaves the CPU, and adds up the blocked time
// when it runs again (bpf/offcpu.bpf.c).
type offCPU struct {
	s *bpfSession
}

// offcpuStart has the layout of struct start_val in bpf/offcpu.bpf.c.
type offcpuStart struct {
	TS  uint64
	Key stackKey
}

func (c *offCPU) Start(opts Options) error {
	spec, err := loadOffcpu()
	if err != nil {
		return err
	}
	if c.s, err = load(spec, schedVars(opts), opts); err != nil {
		return err
	}
	return c.s.attachTracing("sched_switch")
}

// ActivePIDs includes both the aggregated processes and those blocked right now, which may exit before
// recording ends.
func (c *offCPU) ActivePIDs() ([]uint32, error) {
	pids, err := c.s.countsPIDs()
	if err != nil {
		return nil, err
	}
	m, err := c.s.bpfMap("start")
	if err != nil {
		return pids, nil
	}
	var (
		tid uint32
		sv  offcpuStart
	)
	it := m.Iterate()
	for it.Next(&tid, &sv) {
		pids = append(pids, sv.Key.TGID)
	}
	return pids, it.Err()
}

func (c *offCPU) Stop() error  { return c.s.stop() }
func (c *offCPU) Close() error { return c.s.close() }

func (c *offCPU) Collect(sym symbolize.Symbolizer) (*profile.Profile, error) {
	samples, err := c.s.stackCounts(sym, 1)
	if err != nil {
		return nil, err
	}
	meta := map[string]string{}
	return &profile.Profile{
		Type:    "offcpu",
		Unit:    profile.UnitNanoseconds,
		Samples: samples,
		Lost:    c.s.lost(meta),
		Meta:    meta,
	}, nil
}
