//go:build linux

package collector

import (
	"errors"

	"golang.org/x/sys/unix"

	"ufg/internal/profile"
	"ufg/internal/symbolize"
)

func init() { register("oncpu", func() Collector { return &onCPU{} }) }

// onCPU fires a software clock event on every CPU at a fixed frequency and samples the stack of the
// running thread (bpf/sampler.bpf.c).
type onCPU struct {
	s    *bpfSession
	opts Options
}

func (c *onCPU) Start(opts Options) error {
	if opts.Frequency == 0 {
		return errors.New("sampling frequency must be > 0")
	}
	c.opts = opts
	spec, err := loadSampler()
	if err != nil {
		return err
	}
	if c.s, err = load(spec, commonVars(opts), opts); err != nil {
		return err
	}
	return c.s.openPerfEvents("sample", unix.PerfEventAttr{
		Type:   unix.PERF_TYPE_SOFTWARE,
		Config: unix.PERF_COUNT_SW_CPU_CLOCK,
		Sample: opts.Frequency,
		Bits:   unix.PerfBitFreq,
	})
}

func (c *onCPU) ActivePIDs() ([]uint32, error) { return c.s.countsPIDs() }
func (c *onCPU) Stop() error                   { return c.s.stop() }
func (c *onCPU) Close() error                  { return c.s.close() }

func (c *onCPU) Collect(sym symbolize.Symbolizer) (*profile.Profile, error) {
	samples, err := c.s.stackCounts(sym, 1)
	if err != nil {
		return nil, err
	}
	meta := map[string]string{profile.MetaFrequency: profile.FormatFrequency(c.opts.Frequency)}
	return &profile.Profile{
		Type:    "oncpu",
		Unit:    profile.UnitSamples,
		Samples: samples,
		Lost:    c.s.lost(meta),
		Meta:    meta,
	}, nil
}
