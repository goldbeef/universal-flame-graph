//go:build linux

package collector

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"ufg/internal/profile"
	"ufg/internal/spec"
	"ufg/internal/symbolize"
)

// Value sources, as VAL_* in bpf/probe.bpf.c.
const (
	valCount  uint32 = 0
	valArg    uint32 = 1
	valRetval uint32 = 2
	valField  uint32 = 3
)

// probeKey has the layout of struct probe_key in bpf/probe.bpf.c.
type probeKey struct {
	Key     stackKey
	ProbeID uint32
	_       uint32
}

// probeCollector runs a ProbeSpec (DESIGN §9): one copy of bpf/probe.bpf.c per probe, sharing one set
// of maps.
type probeCollector struct {
	spec *spec.ProbeSpec
	env  spec.Env
	s    *bpfSession
}

// NewProbe returns a collector that runs a ProbeSpec. The spec must have passed Validate.
// Filters and values other than pid / tid / comm come from the spec; pid, tid and which stacks to
// take come from Options.
func NewProbe(s *spec.ProbeSpec) (Collector, error) {
	return &probeCollector{spec: s, env: spec.DefaultEnv()}, nil
}

func (c *probeCollector) Start(o Options) error {
	base, err := loadProbe()
	if err != nil {
		return err
	}
	for i := range c.spec.Probes {
		if err := c.startProbe(base, uint32(i), o); err != nil {
			return fmt.Errorf("probe %s: %w", c.spec.Probes[i].Name, err)
		}
	}
	return nil
}

// startProbe loads and attaches probe number id.
func (c *probeCollector) startProbe(base *ebpf.CollectionSpec, id uint32, o Options) error {
	p := c.spec.Probes[id]
	vars, err := c.probeVars(id, p, o)
	if err != nil {
		return err
	}

	// pick the programs for the value mode and point kinds; the others are not loaded
	type use struct {
		prog  string
		point spec.Point
	}
	var uses []use
	if c.spec.Value.Mode == spec.ModeLatency {
		uses = []use{{progFor(p.EntryPoint, "entry"), p.EntryPoint}, {progFor(p.ExitPoint, "exit"), p.ExitPoint}}
	} else {
		uses = []use{{progFor(p.EntryPoint, "event"), p.EntryPoint}}
	}
	cs := base.Copy()
	for name := range cs.Programs {
		keep := false
		for _, u := range uses {
			keep = keep || u.prog == name
		}
		if !keep {
			delete(cs.Programs, name)
		}
	}

	var coll *ebpf.Collection
	if c.s == nil {
		if c.s, err = load(cs, vars, o); err != nil {
			return err
		}
		coll = c.s.coll
	} else if coll, err = c.s.loadShared(cs, vars, o); err != nil {
		return err
	}

	// attach the exit before the entry, or entries recorded first might never see their exit
	for i := len(uses) - 1; i >= 0; i-- {
		ls, err := c.attach(coll.Programs[uses[i].prog], uses[i].point, o)
		c.s.links = append(c.s.links, ls...)
		if err != nil {
			return err
		}
	}
	return nil
}

// progFor returns the program that plays role (event / entry / exit) at pt.
func progFor(pt spec.Point, role string) string {
	switch pt.Kind {
	case spec.KindTracepoint:
		return "tp_" + role
	case spec.KindPerf:
		return "pe_" + role // only pe_event: perf probes are count-only
	}
	return "kp_" + role
}

func (c *probeCollector) probeVars(id uint32, p spec.Probe, o Options) (map[string]any, error) {
	v := commonVars(o)
	// events often happen in interrupt context, where the current task may be idle (tid 0), so idle is
	// not dropped by default as in the scheduler graphs
	// perf events (such as cpu-clock) follow the on-CPU graph: idle is not counted by default
	v["include_idle"] = p.EntryPoint.Kind != spec.KindPerf || o.IncludeIdle
	v["probe_id"] = id
	v["min_value"] = c.spec.Filter.MinValue
	v["max_value"] = c.spec.Filter.MaxValue
	v["sample_every"] = c.spec.Sampling.Every
	if p.EntryPoint.Kind == spec.KindPerf {
		v["sample_every"] = uint32(1) // the kernel already samples by period / frequency
		v["event_weight"] = c.spec.Weight(p)
	}
	var comm [16]byte
	copy(comm[:], c.spec.Filter.Comm)
	v["targ_comm"] = comm
	// at a uprobe entry, BPF reads the return address at function entry to restore the caller (x86_64;
	// arm64 has the LR anyway)
	v["uprobe_entry"] = p.EntryPoint.Kind == spec.KindUprobe
	if o.PID == 0 && o.TID == 0 {
		v["self_tgid"] = uint32(os.Getpid())
	}

	if err := c.matchVars(v, p); err != nil {
		return nil, err
	}

	switch c.spec.Value.Mode {
	case spec.ModeCount, spec.ModeLatency:
		v["value_src"] = valCount
	case spec.ModeArg:
		v["value_src"] = valArg
		v["arg_index"] = uint32(c.spec.Value.Arg)
	case spec.ModeRetval:
		v["value_src"] = valRetval
		v["value_signed"] = true // calls returning -errno are not counted
	case spec.ModeField:
		fld, err := c.env.TracepointField(p.EntryPoint, c.spec.Value.Field)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.EntryPoint, err)
		}
		v["value_src"] = valField
		v["field_offset"] = fld.Offset
		v["field_size"] = fld.Size
		v["value_signed"] = fld.Signed
	}
	return v, nil
}

// matchVars sets the parameters of pairing by value: how each key is read at entry and at exit (an
// argument number or a tracepoint field).
func (c *probeCollector) matchVars(v map[string]any, p spec.Probe) error {
	v["match_n"] = uint32(len(p.MatchKeys))
	for _, side := range []struct {
		prefix string
		pt     spec.Point
	}{{"entry_", p.EntryPoint}, {"exit_", p.ExitPoint}} {
		var src, off, size [spec.MaxMatch]uint32
		for i, k := range p.MatchKeys {
			if k.Arg > 0 {
				src[i], off[i], size[i] = valArg, uint32(k.Arg), 8
				continue
			}
			fld, err := c.env.TracepointField(side.pt, k.Field)
			if err != nil {
				return fmt.Errorf("match: %s: %w", side.pt, err)
			}
			src[i], off[i], size[i] = valField, fld.Offset, fld.Size
		}
		v[side.prefix+"match_src"] = src
		v[side.prefix+"match_off"] = off
		v[side.prefix+"match_size"] = size
	}
	return nil
}

// attach attaches prog at pt. USDT probes may have several locations, one link each; on error it
// returns what was attached.
func (c *probeCollector) attach(prog *ebpf.Program, pt spec.Point, o Options) ([]link.Link, error) {
	if prog == nil {
		return nil, errors.New("BPF program not loaded")
	}
	switch pt.Kind {
	case spec.KindUSDT:
		return c.attachUSDT(prog, pt, o)
	case spec.KindPerf:
		return nil, c.attachPerf(prog, pt)
	}
	var (
		l   link.Link
		err error
	)
	switch pt.Kind {
	case spec.KindKprobe:
		l, err = link.Kprobe(pt.Symbol, prog, nil)
	case spec.KindKretprobe:
		l, err = link.Kretprobe(pt.Symbol, prog, nil)
	case spec.KindUprobe, spec.KindUretprobe:
		path, rerr := c.env.ResolveUprobeTarget(pt.Target, o.PID)
		if rerr != nil {
			return nil, rerr
		}
		ex, oerr := link.OpenExecutable(path)
		if oerr != nil {
			return nil, oerr
		}
		// with a process given, fire only in it; otherwise every process that maps the file fires
		uo := &link.UprobeOptions{PID: int(o.PID)}
		if pt.Kind == spec.KindUprobe {
			l, err = ex.Uprobe(pt.Symbol, prog, uo)
		} else {
			l, err = ex.Uretprobe(pt.Symbol, prog, uo)
		}
		if err != nil {
			err = fmt.Errorf("%w (in %s)", err, path)
		}
	case spec.KindTracepoint:
		l, err = link.Tracepoint(pt.Target, pt.Symbol, prog, nil)
	default:
		err = fmt.Errorf("unsupported probe type %s", pt.Kind)
	}
	if err != nil {
		return nil, fmt.Errorf("attach %s: %w", pt, err)
	}
	return []link.Link{l}, nil
}

// attachPerf opens a perf event on every CPU and attaches prog; the fds are kept in the session and
// closed on stop.
func (c *probeCollector) attachPerf(prog *ebpf.Program, pt spec.Point) error {
	e, ok := spec.LookupPerf(pt)
	if !ok {
		return fmt.Errorf("unknown perf event %s", pt)
	}
	freq, period := c.spec.PerfSampling(spec.Probe{EntryPoint: pt})
	attr := unix.PerfEventAttr{Type: e.Type, Config: e.Config, Sample: period}
	if freq > 0 {
		attr.Sample, attr.Bits = freq, unix.PerfBitFreq
	}
	if err := c.s.openPerfEventsProg(prog, attr); err != nil {
		if e.Type == 0 && (errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EOPNOTSUPP)) {
			return fmt.Errorf("attach %s: %w (hardware counters are often unavailable in VMs)", pt, err)
		}
		return fmt.Errorf("attach %s: %w", pt, err)
	}
	return nil
}

// attachUSDT attaches a uprobe at every location of the probe (by file offset). For probes with a
// semaphore, its file offset goes to the kernel (ref_ctr_offset), which increments it while attached
// so the program runs the probe site code.
func (c *probeCollector) attachUSDT(prog *ebpf.Program, pt spec.Point, o Options) ([]link.Link, error) {
	path, err := c.env.ResolveUprobeTarget(pt.Target, o.PID)
	if err != nil {
		return nil, err
	}
	sites, err := spec.FindUSDT(path, pt.Provider, pt.Symbol)
	if err != nil {
		return nil, err
	}
	ex, err := link.OpenExecutable(path)
	if err != nil {
		return nil, err
	}
	var links []link.Link
	for _, site := range sites {
		l, err := ex.Uprobe(pt.Provider+"_"+pt.Symbol, prog, &link.UprobeOptions{
			Address:      site.Offset,
			RefCtrOffset: site.SemaphoreOffset,
			PID:          int(o.PID),
		})
		if err != nil {
			return links, fmt.Errorf("attach %s at %#x in %s: %w", pt, site.Addr, path, err)
		}
		links = append(links, l)
	}
	return links, nil
}

func (c *probeCollector) ActivePIDs() ([]uint32, error) {
	m, err := c.s.bpfMap("counts")
	if err != nil {
		return nil, err
	}
	seen := map[uint32]bool{}
	var (
		k probeKey
		v uint64
	)
	it := m.Iterate()
	for it.Next(&k, &v) {
		seen[k.Key.TGID] = true
	}
	pids := make([]uint32, 0, len(seen))
	for p := range seen {
		pids = append(pids, p)
	}
	return pids, it.Err()
}

func (c *probeCollector) Stop() error {
	if c.s == nil {
		return nil
	}
	return c.s.stop()
}

func (c *probeCollector) Close() error { return c.s.close() }

// Collect reads the results: each stack has [probe:<name>] as root, then process, thread and frames.
func (c *probeCollector) Collect(sym symbolize.Symbolizer) (*profile.Profile, error) {
	m, err := c.s.bpfMap("counts")
	if err != nil {
		return nil, err
	}
	var (
		k       probeKey
		v       uint64
		samples []profile.Sample
	)
	it := m.Iterate()
	for it.Next(&k, &v) {
		if int(k.ProbeID) >= len(c.spec.Probes) {
			continue
		}
		root := profile.Frame{Name: spec.RootFrame(c.spec.Probes[k.ProbeID].Name), Kind: profile.KindProcess}
		stack := append([]profile.Frame{root}, c.s.frames(sym, &k.Key)...)
		samples = append(samples, profile.Sample{Stack: stack, Value: v})
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	meta := map[string]string{
		"spec":  c.spec.Name,
		"mode":  c.spec.Value.Mode,
		"title": c.spec.DisplayTitle(),
	}
	// with a single cpu-clock probe sampled by frequency, samples convert to CPU time (as in the on-CPU graph)
	if ps := c.spec.Probes; len(ps) == 1 && ps[0].EntryPoint == (spec.Point{Kind: spec.KindPerf, Target: "sw", Symbol: "cpu-clock"}) {
		if freq, _ := c.spec.PerfSampling(ps[0]); freq > 0 {
			meta[profile.MetaFrequency] = profile.FormatFrequency(freq)
		}
	}
	if c.spec.Sampling.Every > 1 && !c.spec.HasPerf() {
		meta["every"] = strconv.FormatUint(uint64(c.spec.Sampling.Every), 10)
	}
	return &profile.Profile{
		Type:    "probe",
		Unit:    profile.Unit(c.spec.Unit),
		Samples: samples,
		Lost:    c.s.lost(meta),
		Meta:    meta,
	}, nil
}

// Precheck is the precheck (DESIGN §9.6): the spec in count mode, without exits, value filters or
// stacks, attached for d; it returns the event rate (per second) at each probe's entry, to estimate
// the overhead before recording.
func Precheck(s *spec.ProbeSpec, o Options, sym symbolize.Symbolizer, d time.Duration) (map[string]float64, error) {
	cp := *s
	cp.Probes = make([]spec.Probe, len(s.Probes))
	for i, p := range s.Probes {
		cp.Probes[i] = spec.Probe{Name: p.Name, Entry: p.Entry}
	}
	cp.Value = spec.Value{Mode: spec.ModeCount}
	cp.Unit = ""
	cp.Filter.Min, cp.Filter.Max = "", ""
	if !s.HasPerf() {
		cp.Sampling.Every = 1
	}
	if err := cp.Validate(); err != nil {
		return nil, err
	}
	o.UserStacks, o.KernelStacks = false, false
	c, err := NewProbe(&cp)
	if err != nil {
		return nil, err
	}
	// not Record: timing must start once the probes are attached, and loading BPF alone may take a few
	// hundred milliseconds
	defer c.Close()
	if err := c.Start(o); err != nil {
		return nil, err
	}
	begin := time.Now()
	time.Sleep(d)
	if err := c.Stop(); err != nil {
		return nil, err
	}
	secs := time.Since(begin).Seconds()
	p, err := c.Collect(sym)
	if err != nil {
		return nil, err
	}
	rates := make(map[string]float64, len(s.Probes))
	for _, pr := range s.Probes {
		rates[pr.Name] = 0
	}
	for _, sm := range p.Samples {
		name := strings.TrimSuffix(strings.TrimPrefix(sm.Stack[0].Name, "[probe:"), "]")
		rates[name] += float64(sm.Value) / secs
	}
	return rates, nil
}
