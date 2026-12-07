//go:build linux

package collector

import (
	"fmt"
	"strconv"

	"golang.org/x/sys/unix"

	"ufg/internal/profile"
	"ufg/internal/symbolize"
)

func init() { register("pagefault", func() Collector { return &pageFault{} }) }

// pageFault reuses bpf/sampler.bpf.c on the page-fault software event, taking a stack every Period faults.
// It uses the software perf event rather than the exceptions:page_fault_user tracepoint, which only
// exists on x86.
type pageFault struct {
	s    *bpfSession
	opts Options
}

var faultEvents = map[string]uint64{
	"all":   unix.PERF_COUNT_SW_PAGE_FAULTS,
	"major": unix.PERF_COUNT_SW_PAGE_FAULTS_MAJ,
	"minor": unix.PERF_COUNT_SW_PAGE_FAULTS_MIN,
}

func (c *pageFault) Start(opts Options) error {
	event, ok := faultEvents[opts.Fault]
	if !ok {
		return fmt.Errorf("unknown fault kind %q (want all, major or minor)", opts.Fault)
	}
	if opts.Period == 0 {
		return fmt.Errorf("fault sampling period must be > 0")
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
		Config: event,
		Sample: opts.Period,
	})
}

func (c *pageFault) ActivePIDs() ([]uint32, error) { return c.s.countsPIDs() }
func (c *pageFault) Stop() error                   { return c.s.stop() }
func (c *pageFault) Close() error                  { return c.s.close() }

func (c *pageFault) Collect(sym symbolize.Symbolizer) (*profile.Profile, error) {
	// each hit stands for Period faults
	samples, err := c.s.stackCounts(sym, c.opts.Period)
	if err != nil {
		return nil, err
	}
	meta := map[string]string{"fault": c.opts.Fault, "period": strconv.FormatUint(c.opts.Period, 10)}
	return &profile.Profile{
		Type:    "pagefault",
		Unit:    profile.UnitFaults,
		Samples: samples,
		Lost:    c.s.lost(meta),
		Meta:    meta,
	}, nil
}
