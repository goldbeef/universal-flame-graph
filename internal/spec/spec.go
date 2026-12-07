// Package spec 定义 ProbeSpec：把任意 kprobe、uprobe、tracepoint 关联到栈的声明式描述（DESIGN §9.2），
// 以及它的解析（YAML 与一行式）和与运行环境无关的静态校验。
//
// 与运行环境相关的检查（符号是否存在、黑名单、预探测等，DESIGN §9.6）在 Linux 上进行，不在本包中。
package spec

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// APIVersion 是当前支持的 ProbeSpec 版本。
const APIVersion = "ufg/v1"

// 取值模式。
const (
	ModeCount   = "count"   // 事件次数 × sampling.every
	ModeLatency = "latency" // 入口到返回（或 exit 事件）的耗时，栈在入口抓取
	ModeArg     = "arg"     // 第 N 个参数的值
	ModeRetval  = "retval"  // 返回值
	ModeField   = "field"   // tracepoint 字段
)

// 抓取哪些栈。
const (
	StackUser   = "user"
	StackKernel = "kernel"
	StackBoth   = "user+kernel"
)

// MaxArg 是 arg 模式能读取的最大参数序号：x86_64 用寄存器传递前 6 个整数参数。
const MaxArg = 6

// MaxProbes 是一个 spec 中探针的上限（BPF 侧的 probe_id 表大小）。
const MaxProbes = 16

// ProbeSpec 描述一次自定义探针采集。
type ProbeSpec struct {
	APIVersion  string   `yaml:"apiVersion"`
	Name        string   `yaml:"name"`
	Title       string   `yaml:"title,omitempty"`
	Probes      []Probe  `yaml:"probes"`
	Value       Value    `yaml:"value"`
	Unit        string   `yaml:"unit,omitempty"`
	unitDerived bool     // Unit 由 Validate 推导，而不是 spec 或命令行给出
	Stack       string   `yaml:"stack,omitempty"`
	Filter      Filter   `yaml:"filter,omitempty"`
	Sampling    Sampling `yaml:"sampling,omitempty"`
	Palette     string   `yaml:"palette,omitempty"`
}

// Probe 是一个探针：单点（只有 entry），或入口与出口成对（latency 模式）。
type Probe struct {
	Name  string `yaml:"name"`
	Entry string `yaml:"entry"`
	Exit  string `yaml:"exit,omitempty"`
	// Match 让 latency 的入口与出口按值配对，而不是按线程（DESIGN §9.4）：一到两个键，每个是
	// tracepoint 字段名或 argN，入口和出口各自按同名读出，值相等的配成一对。
	// 例如块设备请求 match: [dev, sector]。YAML 中可写成列表或逗号分隔的字符串。
	Match MatchList `yaml:"match,omitempty"`

	EntryPoint Point      `yaml:"-"` // Validate 填写
	ExitPoint  Point      `yaml:"-"` // Validate 填写；没有 exit 时为零值
	MatchKeys  []MatchKey `yaml:"-"` // Validate 填写
}

// MaxMatch 是 match 最多的键数，与 bpf/probe.bpf.c 的 MAX_MATCH 一致。
const MaxMatch = 2

// MatchList 是 match 的写法：YAML 列表，或逗号分隔的字符串。
type MatchList []string

func (m *MatchList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*m = nil
		for _, k := range strings.Split(n.Value, ",") {
			if k = strings.TrimSpace(k); k != "" {
				*m = append(*m, k)
			}
		}
		return nil
	}
	var l []string
	if err := n.Decode(&l); err != nil {
		return err
	}
	*m = l
	return nil
}

// MatchKey 是 match 的一个键：参数序号（Arg > 0）或 tracepoint 字段名。
type MatchKey struct {
	Arg   int
	Field string
}

func (k MatchKey) String() string {
	if k.Arg > 0 {
		return "arg" + strconv.Itoa(k.Arg)
	}
	return k.Field
}

func parseMatchKey(s string) (MatchKey, error) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "field:")
	if rest, ok := strings.CutPrefix(s, "arg"); ok && isDigits(rest) {
		n, _ := strconv.Atoi(rest)
		if n < 1 || n > 6 {
			return MatchKey{}, fmt.Errorf("match key %q: arguments are arg1..arg6", s)
		}
		return MatchKey{Arg: n}, nil
	}
	if !validSymbol(s) || strings.ContainsAny(s, ".$@") {
		return MatchKey{}, fmt.Errorf("match key %q: want a tracepoint field name or argN", s)
	}
	return MatchKey{Field: s}, nil
}

// matchReadable 检查键能否在探针点 pt 上读出。
func matchReadable(k MatchKey, pt Point) error {
	if k.Arg > 0 {
		if !pt.HasArgs() {
			return fmt.Errorf("match key %s: %s has no arguments (use a kprobe or uprobe)", k, pt)
		}
		return nil
	}
	if pt.Kind != KindTracepoint {
		return fmt.Errorf("match key %s: %s has no fields (fields belong to tracepoints; use argN on kprobes)", k, pt)
	}
	return nil
}

// Value 描述样本的取值。
type Value struct {
	Mode  string `yaml:"mode"`
	Arg   int    `yaml:"arg,omitempty"`   // mode=arg：参数序号，从 1 开始
	Field string `yaml:"field,omitempty"` // mode=field：tracepoint 字段名
}

// Filter 限定采集范围与取值区间。
type Filter struct {
	PID  uint32 `yaml:"pid,omitempty"`
	TID  uint32 `yaml:"tid,omitempty"`
	Comm string `yaml:"comm,omitempty"` // 线程名，精确匹配
	// Min / Max：取值下限 / 上限（含）。latency 模式写时长（如 1ms），其他模式写整数。
	Min string `yaml:"min,omitempty"`
	Max string `yaml:"max,omitempty"`

	MinValue uint64 `yaml:"-"` // Validate 填写
	MaxValue uint64 `yaml:"-"` // Validate 填写；0 表示不限
}

// Sampling 控制采样。
type Sampling struct {
	// Every：每 N 次事件记录一次，0 或 1 表示每次都记录。perf 探针由内核按此周期采样，
	// 0 或 1 表示用该事件的默认采样（见 PerfEvents）。
	Every uint32 `yaml:"every,omitempty"`
	// Freq：perf 探针按频率采样（Hz），与 Every 二选一，只用于全部是 perf 探针的 spec。
	Freq uint64 `yaml:"freq,omitempty"`
}

// Load 读取并校验 YAML 格式的 ProbeSpec 文件。
func Load(path string) (*ProbeSpec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// Parse 解析并校验 YAML 格式的 ProbeSpec。未知字段视为错误，以免拼错的字段被悄悄忽略。
func Parse(data []byte) (*ProbeSpec, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var s ProbeSpec
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("parse spec: %w", err)
	}
	if s.APIVersion == "" {
		return nil, fmt.Errorf("apiVersion is required (want %s)", APIVersion)
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

// OneLiner 是一行式写法的参数，例如
//
//	ufg record 'uprobe:libc:malloc' --value arg1
//	ufg record kprobe:vfs_fsync_range --exit kretprobe:vfs_fsync_range --value latency
type OneLiner struct {
	Entry string // 探针点
	Exit  string // 可选：出口探针点
	Value string // count（默认）| latency | argN | retval | field:NAME
	Name  string // 可选：探针名，默认取符号名
}

// FromOneLiner 把一行式写法转换为 ProbeSpec 并校验。
// latency 模式省略 exit 时，对 kprobe / uprobe 自动补上对应的返回探针。
func FromOneLiner(o OneLiner) (*ProbeSpec, error) {
	v, err := ParseValue(o.Value)
	if err != nil {
		return nil, err
	}
	exit := o.Exit
	if v.Mode == ModeLatency && exit == "" {
		p, err := ParsePoint(o.Entry)
		if err != nil {
			return nil, err
		}
		switch p.Kind {
		case KindKprobe:
			exit = "kretprobe:" + p.Symbol
		case KindUprobe:
			exit = "uretprobe:" + p.Target + ":" + p.Symbol
		default:
			// usdt 是函数中间的一个点，没有「对应的返回」，必须显式给出出口（例如 *__done）。
			return nil, fmt.Errorf("--value latency needs --exit for %s probes", p.Kind)
		}
	}
	s := &ProbeSpec{
		APIVersion: APIVersion,
		Probes:     []Probe{{Name: o.Name, Entry: o.Entry, Exit: exit}},
		Value:      v,
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return s, nil
}

// ParseValue 解析一行式的 --value：count | latency | argN | retval | field:NAME。
func ParseValue(s string) (Value, error) {
	switch s = strings.TrimSpace(s); {
	case s == "" || s == ModeCount:
		return Value{Mode: ModeCount}, nil
	case s == ModeLatency || s == ModeRetval:
		return Value{Mode: s}, nil
	case strings.HasPrefix(s, "arg"):
		n, err := strconv.Atoi(s[3:])
		if err != nil {
			return Value{}, fmt.Errorf("--value %q: want argN, e.g. arg1", s)
		}
		return Value{Mode: ModeArg, Arg: n}, nil
	case strings.HasPrefix(s, "field:"):
		return Value{Mode: ModeField, Field: s[len("field:"):]}, nil
	}
	return Value{}, fmt.Errorf("--value %q: want count, latency, argN, retval or field:NAME", s)
}

// Validate 检查 spec 自身是否合法（不涉及运行环境），补全默认值，并填写解析结果
// （Probe.EntryPoint / ExitPoint、Filter.MinValue / MaxValue）。
func (s *ProbeSpec) Validate() error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if s.APIVersion != "" && s.APIVersion != APIVersion {
		fail("apiVersion %q is not supported (want %s)", s.APIVersion, APIVersion)
	}
	s.APIVersion = APIVersion

	switch s.Value.Mode {
	case "":
		s.Value.Mode = ModeCount
	case ModeCount, ModeLatency, ModeRetval, ModeArg, ModeField:
	default:
		fail("value.mode %q: want count, latency, arg, retval or field", s.Value.Mode)
	}
	if s.Value.Mode == ModeArg {
		if s.Value.Arg < 1 || s.Value.Arg > MaxArg {
			fail("value.arg %d: want 1..%d", s.Value.Arg, MaxArg)
		}
	} else if s.Value.Arg != 0 {
		fail("value.arg is only used with mode arg")
	}
	if s.Value.Mode == ModeField {
		if !validSymbol(s.Value.Field) || strings.ContainsAny(s.Value.Field, ".$@") {
			fail("value.field %q: want a tracepoint field name", s.Value.Field)
		}
	} else if s.Value.Field != "" {
		fail("value.field is only used with mode field")
	}

	if len(s.Probes) == 0 {
		fail("probes: at least one probe is required")
	}
	if len(s.Probes) > MaxProbes {
		fail("probes: at most %d probes", MaxProbes)
	}
	names := map[string]bool{}
	for i := range s.Probes {
		p := &s.Probes[i]
		if err := s.validateProbe(p); err != nil {
			fail("probes[%d]: %w", i, err)
			continue
		}
		if names[p.Name] {
			fail("probes[%d]: duplicate name %q", i, p.Name)
		}
		names[p.Name] = true
	}

	if s.Name == "" && len(s.Probes) > 0 {
		s.Name = s.Probes[0].Name
	}
	if s.Name != "" && !validName(s.Name) {
		fail("name %q: use letters, digits, '-', '_' and '.'", s.Name)
	}
	// 单位没写时按取值模式推导；推导出的单位在每次校验时重算（命令行参数可能改了采样方式）。
	if s.Unit == "" || s.unitDerived {
		s.Unit, s.unitDerived = s.defaultUnit(), true
	} else if strings.ContainsAny(s.Unit, " \t\n;") {
		fail("unit %q must be a single word", s.Unit)
	}

	switch s.Stack {
	case "":
		s.Stack = StackBoth
	case StackUser, StackKernel, StackBoth:
	default:
		fail("stack %q: want user, kernel or user+kernel", s.Stack)
	}

	if len(s.Filter.Comm) > 15 {
		fail("filter.comm %q: thread names are at most 15 bytes", s.Filter.Comm)
	}
	var err error
	if s.Filter.MinValue, err = s.threshold("filter.min", s.Filter.Min); err != nil {
		errs = append(errs, err)
	}
	if s.Filter.MaxValue, err = s.threshold("filter.max", s.Filter.Max); err != nil {
		errs = append(errs, err)
	}
	if s.Filter.MaxValue != 0 && s.Filter.MaxValue < s.Filter.MinValue {
		fail("filter.max is below filter.min")
	}

	if s.Sampling.Every == 0 {
		s.Sampling.Every = 1
	}
	if s.Sampling.Every > 1 && s.Value.Mode != ModeCount {
		// 跳过的事件无法按取值补偿，只有计数可以乘回去。
		fail("sampling.every only works with mode count (other values cannot be scaled back)")
	}
	if s.Sampling.Freq > 0 {
		if !s.allPerf() {
			fail("sampling.freq only works when every probe is a perf probe")
		}
		if s.Sampling.Every > 1 {
			fail("sampling.freq and sampling.every are mutually exclusive")
		}
	}
	return errors.Join(errs...)
}

func (s *ProbeSpec) validateProbe(p *Probe) error {
	if p.Entry == "" {
		return errors.New("entry is required")
	}
	entry, err := ParsePoint(p.Entry)
	if err != nil {
		return err
	}
	p.EntryPoint = entry
	if p.Exit != "" {
		if p.ExitPoint, err = ParsePoint(p.Exit); err != nil {
			return err
		}
	}
	p.MatchKeys = nil
	if len(p.Match) > 0 {
		if s.Value.Mode != ModeLatency || p.Exit == "" {
			return errors.New("match pairs an entry with an exit: it needs mode latency and an exit probe")
		}
		if len(p.Match) > MaxMatch {
			return fmt.Errorf("match takes at most %d keys, got %d", MaxMatch, len(p.Match))
		}
		for _, m := range p.Match {
			k, err := parseMatchKey(m)
			if err != nil {
				return err
			}
			for _, pt := range []Point{entry, p.ExitPoint} {
				if err := matchReadable(k, pt); err != nil {
					return err
				}
			}
			p.MatchKeys = append(p.MatchKeys, k)
		}
	}
	if p.Name == "" {
		p.Name = entry.Symbol
	}
	if !validName(p.Name) {
		return fmt.Errorf("name %q: use letters, digits, '-', '_' and '.'", p.Name)
	}

	mode := s.Value.Mode
	if entry.Kind == KindPerf || p.ExitPoint.Kind == KindPerf {
		if mode != ModeCount {
			return fmt.Errorf("perf probes only work with mode count (mode is %s)", mode)
		}
	}
	if mode != ModeLatency && p.Exit != "" {
		return fmt.Errorf("exit is only used with mode latency (mode is %s)", mode)
	}
	switch mode {
	case ModeLatency:
		if p.Exit == "" {
			return errors.New("mode latency needs an exit probe")
		}
		if entry.IsReturn() {
			return fmt.Errorf("mode latency: entry %s is a return probe", entry)
		}
		x := p.ExitPoint
		switch entry.Kind {
		case KindKprobe:
			// 入口和出口按线程配对，出口通常是同一函数的 kretprobe，也可以是另一个内核点。
			if x.Kind != KindKretprobe && x.Kind != KindKprobe && x.Kind != KindTracepoint {
				return fmt.Errorf("mode latency: exit %s cannot pair with a kernel entry", x)
			}
		case KindUprobe, KindUSDT:
			// 例如 usdt query__start → usdt query__done，或 uprobe 入口 → usdt 出口。
			if x.Kind != KindUretprobe && x.Kind != KindUprobe && x.Kind != KindUSDT {
				return fmt.Errorf("mode latency: exit %s cannot pair with a user entry", x)
			}
		case KindTracepoint:
			if x.Kind != KindTracepoint && x.Kind != KindKprobe && x.Kind != KindKretprobe {
				return fmt.Errorf("mode latency: exit %s cannot pair with a tracepoint entry", x)
			}
		}
	case ModeArg:
		if entry.Kind == KindUSDT {
			return errors.New("mode arg with usdt probes is not supported yet (USDT arguments need their own decoding)")
		}
		if !entry.HasArgs() {
			return fmt.Errorf("mode arg needs a kprobe or uprobe entry, not %s", entry.Kind)
		}
	case ModeRetval:
		if !entry.IsReturn() {
			return fmt.Errorf("mode retval needs a kretprobe or uretprobe entry, not %s", entry.Kind)
		}
	case ModeField:
		if entry.Kind != KindTracepoint {
			return fmt.Errorf("mode field needs a tracepoint entry, not %s", entry.Kind)
		}
	}
	return nil
}

// threshold 解析 filter.min / max：latency 模式为时长，其他模式为非负整数。
func (s *ProbeSpec) threshold(field, v string) (uint64, error) {
	if v == "" {
		return 0, nil
	}
	switch s.Value.Mode {
	case ModeCount:
		return 0, fmt.Errorf("%s does not apply to mode count", field)
	case ModeLatency:
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			return 0, fmt.Errorf("%s %q: want a duration such as 1ms", field, v)
		}
		return uint64(d), nil
	}
	n, err := strconv.ParseUint(v, 0, 64)
	if err != nil {
		return 0, fmt.Errorf("%s %q: want a non-negative integer", field, v)
	}
	return n, nil
}

func (s *ProbeSpec) defaultUnit() string {
	switch s.Value.Mode {
	case ModeLatency:
		return "ns"
	case ModeCount:
		// 全部是同一单位的 perf 探针时用它的单位；按频率采样时是样本数。
		if s.allPerf() {
			if s.Sampling.Freq > 0 {
				return "samples"
			}
			unit := ""
			for _, p := range s.Probes {
				e, _ := LookupPerf(p.EntryPoint)
				if f, _ := s.PerfSampling(p); f > 0 {
					return "samples"
				}
				if unit != "" && unit != e.Unit {
					return "events"
				}
				unit = e.Unit
			}
			return unit
		}
		return "events"
	}
	return "value"
}

func (s *ProbeSpec) allPerf() bool {
	if len(s.Probes) == 0 {
		return false
	}
	for _, p := range s.Probes {
		if k, err := ParsePoint(p.Entry); err != nil || k.Kind != KindPerf {
			return false
		}
	}
	return true
}

// PerfSampling 返回 perf 探针的采样方式：按频率（freq，Hz）或按周期（period，每 N 个事件一次），
// 两者恰有一个非零。spec 未指定时用事件的默认值。
func (s *ProbeSpec) PerfSampling(p Probe) (freq, period uint64) {
	e, _ := LookupPerf(p.EntryPoint)
	switch {
	case s.Sampling.Freq > 0:
		return s.Sampling.Freq, 0
	case s.Sampling.Every > 1:
		return 0, uint64(s.Sampling.Every)
	case e.DefaultFreq > 0:
		return e.DefaultFreq, 0
	}
	return 0, e.DefaultPeriod
}

// Weight 返回探针每记录一次代表的数值（count 模式）：kprobe 等为 sampling.every，
// perf 按周期采样时为周期，按频率采样时为 1（一个样本）。
func (s *ProbeSpec) Weight(p Probe) uint64 {
	if p.EntryPoint.Kind == KindPerf {
		if _, period := s.PerfSampling(p); period > 0 {
			return period
		}
		return 1
	}
	if s.Sampling.Every > 1 {
		return uint64(s.Sampling.Every)
	}
	return 1
}

// validName：探针名与 spec 名会出现在帧名和文件名中，限制为安全字符。
func validName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		switch {
		case c == '-' || c == '_' || c == '.',
			'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		default:
			return false
		}
	}
	return true
}

// DisplayTitle 返回图的标题：spec 中给出的，或由 spec 推断。
func (s *ProbeSpec) DisplayTitle() string {
	if s.Title != "" {
		return s.Title
	}
	what := map[string]string{
		ModeCount:   "count",
		ModeLatency: "latency",
		ModeArg:     fmt.Sprintf("arg%d", s.Value.Arg),
		ModeRetval:  "return value",
		ModeField:   s.Value.Field,
	}[s.Value.Mode]
	return fmt.Sprintf("Probe %s: %s by stack", s.Name, what)
}

// RootFrame 返回探针在图中的合成根帧名。
func RootFrame(probe string) string { return "[probe:" + probe + "]" }

// HasPerf 报告 spec 中是否有 perf 探针。
func (s *ProbeSpec) HasPerf() bool {
	for _, p := range s.Probes {
		if p.EntryPoint.Kind == KindPerf {
			return true
		}
	}
	return false
}

// SetUnit 显式设置单位（不再按取值模式推导）。
func (s *ProbeSpec) SetUnit(u string) { s.Unit, s.unitDerived = u, false }
