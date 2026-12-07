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

// 取值来源，与 bpf/probe.bpf.c 中的 VAL_* 一致。
const (
	valCount  uint32 = 0
	valArg    uint32 = 1
	valRetval uint32 = 2
	valField  uint32 = 3
)

// probeKey 与 bpf/probe.bpf.c 中的 struct probe_key 布局一致。
type probeKey struct {
	Key     stackKey
	ProbeID uint32
	_       uint32
}

// probeCollector 执行一个 ProbeSpec（DESIGN §9）：每个探针加载一份 bpf/probe.bpf.c，共用同一组 map。
type probeCollector struct {
	spec *spec.ProbeSpec
	env  spec.Env
	s    *bpfSession
}

// NewProbe 返回执行 ProbeSpec 的采集器。spec 须已通过 Validate。
// pid / tid / comm 以外的过滤与取值参数取自 spec；pid、tid 与是否抓用户栈 / 内核栈取自 Options。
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

// startProbe 加载并挂载第 id 个探针。
func (c *probeCollector) startProbe(base *ebpf.CollectionSpec, id uint32, o Options) error {
	p := c.spec.Probes[id]
	vars, err := c.probeVars(id, p, o)
	if err != nil {
		return err
	}

	// 按取值模式和挂载点类型选出要用的程序，其余的不加载。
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

	// 先挂出口再挂入口：否则入口记下的条目可能等不到出口。
	for i := len(uses) - 1; i >= 0; i-- {
		ls, err := c.attach(coll.Programs[uses[i].prog], uses[i].point, o)
		c.s.links = append(c.s.links, ls...)
		if err != nil {
			return err
		}
	}
	return nil
}

// progFor 返回挂在 pt 上、承担 role（event / entry / exit）的程序名。
func progFor(pt spec.Point, role string) string {
	switch pt.Kind {
	case spec.KindTracepoint:
		return "tp_" + role
	case spec.KindPerf:
		return "pe_" + role // 只有 pe_event：perf 探针只用于 count
	}
	return "kp_" + role
}

func (c *probeCollector) probeVars(id uint32, p spec.Probe, o Options) (map[string]any, error) {
	v := commonVars(o)
	// 事件常发生在中断上下文中，此时的当前任务可能是 idle（tid 0），不能像调度类图那样默认丢弃。
	// perf 事件（如 cpu-clock）与 on-cpu 图一致：idle 默认不计入。
	v["include_idle"] = p.EntryPoint.Kind != spec.KindPerf || o.IncludeIdle
	v["probe_id"] = id
	v["min_value"] = c.spec.Filter.MinValue
	v["max_value"] = c.spec.Filter.MaxValue
	v["sample_every"] = c.spec.Sampling.Every
	if p.EntryPoint.Kind == spec.KindPerf {
		v["sample_every"] = uint32(1) // 内核已按周期 / 频率采样
		v["event_weight"] = c.spec.Weight(p)
	}
	var comm [16]byte
	copy(comm[:], c.spec.Filter.Comm)
	v["targ_comm"] = comm
	// 入口探针挂在 uprobe 上时，由 BPF 取函数入口处的返回地址补回调用者（x86_64；arm64 本来就有 LR）。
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
		v["value_signed"] = true // 返回 -errno 的调用不计入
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

// matchVars 写入按值配对的参数：每个键在入口、出口上分别怎么读（参数序号或 tracepoint 字段）。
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

// attach 把 prog 挂到 pt 上。USDT 探针可能有多个位置，每处一个 link；出错时返回已挂上的部分。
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
		// 指定了进程时只在该进程中触发；否则所有映射了该文件的进程都会触发。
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

// attachPerf 在每个 CPU 上打开 perf 事件并挂上 prog；fd 记在 session 中，stop 时关闭。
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

// attachUSDT 在探针的每个位置上挂 uprobe（按文件偏移）。有信号量的探针把信号量的文件偏移
// 交给内核（ref_ctr_offset），由内核在挂载期间把它加一，程序才会执行探针处的代码。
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

// Collect 读取结果：每条栈以 [probe:<名字>] 为根，其后是进程、线程与栈帧。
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
	// 只有 cpu-clock 一个探针、按频率采样时，样本数可以换算成 CPU 时间（与 on-cpu 图一致）。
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

// Precheck 是预探测（DESIGN §9.6）：把 spec 改成 count 模式、去掉出口与取值过滤、不抓栈，
// 挂 d 时长，返回每个探针入口的事件频率（次/秒）。用于在正式采集前估算开销。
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
	// 不用 Record：计时要从探针挂好之后开始，加载 BPF 本身就可能用掉几百毫秒。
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
