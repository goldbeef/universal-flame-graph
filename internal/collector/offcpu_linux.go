//go:build linux

package collector

import (
	"ufg/internal/profile"
	"ufg/internal/symbolize"
)

func init() { register("offcpu", func() Collector { return &offCPU{} }) }

// offCPU 在 sched_switch 上记录线程被换下时的栈，并在它重新上 CPU 时累加阻塞时长（bpf/offcpu.bpf.c）。
type offCPU struct {
	s *bpfSession
}

// offcpuStart 与 bpf/offcpu.bpf.c 中的 struct start_val 布局一致。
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

// ActivePIDs 同时包含已聚合的进程和正在阻塞中的进程：后者可能在采集结束前退出。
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
