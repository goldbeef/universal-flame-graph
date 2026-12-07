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
	APIVersion string   `yaml:"apiVersion"`
	Name       string   `yaml:"name"`
	Title      string   `yaml:"title,omitempty"`
	Probes     []Probe  `yaml:"probes"`
	Value      Value    `yaml:"value"`
	Unit       string   `yaml:"unit,omitempty"`
	Stack      string   `yaml:"stack,omitempty"`
	Filter     Filter   `yaml:"filter,omitempty"`
	Sampling   Sampling `yaml:"sampling,omitempty"`
	Palette    string   `yaml:"palette,omitempty"`
}

// Probe 是一个探针：单点（只有 entry），或入口与出口成对（latency 模式）。
type Probe struct {
	Name  string `yaml:"name"`
	Entry string `yaml:"entry"`
	Exit  string `yaml:"exit,omitempty"`
	Match string `yaml:"match,omitempty"` // 按字段配对入口与出口（DESIGN §9.4），尚未支持

	EntryPoint Point `yaml:"-"` // Validate 填写
	ExitPoint  Point `yaml:"-"` // Validate 填写；没有 exit 时为零值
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
	Every uint32 `yaml:"every,omitempty"` // 每 N 次事件记录一次，0 或 1 表示每次都记录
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
	if s.Unit == "" {
		s.Unit = defaultUnit(s.Value.Mode)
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
	if p.Match != "" {
		return errors.New("match (pairing entry and exit by a field) is not supported yet")
	}
	if p.Name == "" {
		p.Name = entry.Symbol
	}
	if !validName(p.Name) {
		return fmt.Errorf("name %q: use letters, digits, '-', '_' and '.'", p.Name)
	}

	mode := s.Value.Mode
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

func defaultUnit(mode string) string {
	switch mode {
	case ModeLatency:
		return "ns"
	case ModeCount:
		return "events"
	}
	return "value"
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
