// Package spec defines ProbeSpec, a declarative description that ties any kprobe, uprobe or
// tracepoint to stacks (DESIGN §9.2), with its parsing (YAML and one-liners) and the static checks
// that do not depend on the system.
//
// Checks that depend on the system (do symbols exist, the blacklist, the precheck..., DESIGN §9.6)
// run on Linux and are not in this file.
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

// APIVersion is the supported ProbeSpec version.
const APIVersion = "ufg/v1"

// Value modes.
const (
	ModeCount   = "count"   // number of events × sampling.every
	ModeLatency = "latency" // time from entry to return (or the exit event), stack taken at entry
	ModeArg     = "arg"     // value of argument N
	ModeRetval  = "retval"  // the return value
	ModeField   = "field"   // a tracepoint field
)

// Which stacks to take.
const (
	StackUser   = "user"
	StackKernel = "kernel"
	StackBoth   = "user+kernel"
)

// MaxArg is the highest argument arg mode can read: x86_64 passes the first 6 integer arguments in registers.
const MaxArg = 6

// MaxProbes caps the probes of one spec (the size of the probe_id table in BPF).
const MaxProbes = 16

// ProbeSpec describes a custom-probe recording.
type ProbeSpec struct {
	APIVersion  string   `yaml:"apiVersion"`
	Name        string   `yaml:"name"`
	Title       string   `yaml:"title,omitempty"`
	Probes      []Probe  `yaml:"probes"`
	Value       Value    `yaml:"value"`
	Unit        string   `yaml:"unit,omitempty"`
	unitDerived bool     // Unit was derived by Validate, not given by the spec or command line
	Stack       string   `yaml:"stack,omitempty"`
	Filter      Filter   `yaml:"filter,omitempty"`
	Sampling    Sampling `yaml:"sampling,omitempty"`
	Palette     string   `yaml:"palette,omitempty"`
}

// Probe is one probe: a single point (entry only), or an entry/exit pair (latency mode).
type Probe struct {
	Name  string `yaml:"name"`
	Entry string `yaml:"entry"`
	Exit  string `yaml:"exit,omitempty"`
	// Match pairs latency entries and exits by value instead of by thread (DESIGN §9.4): one or two
	// keys, each a tracepoint field name or argN, read by the same name at entry and exit; equal values pair.
	// For block requests, match: [dev, sector]. In YAML, a list or a comma-separated string.
	Match MatchList `yaml:"match,omitempty"`

	EntryPoint Point      `yaml:"-"` // set by Validate
	ExitPoint  Point      `yaml:"-"` // set by Validate; zero without exit
	MatchKeys  []MatchKey `yaml:"-"` // set by Validate
}

// MaxMatch is the most keys match may have, as MAX_MATCH in bpf/probe.bpf.c.
const MaxMatch = 2

// MatchList is how match is written: a YAML list or a comma-separated string.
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

// MatchKey is one key of match: an argument number (Arg > 0) or a tracepoint field name.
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

// matchReadable checks that the key can be read at probe point pt.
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

// Value describes what a sample's value is.
type Value struct {
	Mode  string `yaml:"mode"`
	Arg   int    `yaml:"arg,omitempty"`   // mode=arg: the argument number, from 1
	Field string `yaml:"field,omitempty"` // mode=field: the tracepoint field
}

// Filter limits what is recorded and the range of values.
type Filter struct {
	PID  uint32 `yaml:"pid,omitempty"`
	TID  uint32 `yaml:"tid,omitempty"`
	Comm string `yaml:"comm,omitempty"` // thread name, exact match
	// Min / Max: lower / upper bound of values (inclusive). Durations (such as 1ms) in latency mode,
	// integers otherwise.
	Min string `yaml:"min,omitempty"`
	Max string `yaml:"max,omitempty"`

	MinValue uint64 `yaml:"-"` // set by Validate
	MaxValue uint64 `yaml:"-"` // set by Validate; 0 means no limit
}

// Sampling controls sampling.
type Sampling struct {
	// Every: record one event in N; 0 or 1 records every event. Perf probes are sampled by the kernel
	// with this period, 0 or 1 meaning the event's default sampling (see PerfEvents).
	Every uint32 `yaml:"every,omitempty"`
	// Freq: sample perf probes by frequency (Hz); exclusive with Every, only for specs of perf probes only.
	Freq uint64 `yaml:"freq,omitempty"`
}

// Load reads and validates a ProbeSpec YAML file.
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

// Parse parses and validates a ProbeSpec in YAML. Unknown fields are errors, so misspelled fields are
// not silently ignored.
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

// OneLiner holds the arguments of the one-line form, e.g.
//
//	ufg record 'uprobe:libc:malloc' --value arg1
//	ufg record kprobe:vfs_fsync_range --exit kretprobe:vfs_fsync_range --value latency
type OneLiner struct {
	Entry string // probe point
	Exit  string // optional: exit probe point
	Value string // count (default) | latency | argN | retval | field:NAME
	Name  string // optional: probe name, the symbol by default
}

// FromOneLiner turns the one-line form into a ProbeSpec and validates it.
// In latency mode without exit, kprobes / uprobes get the matching return probe.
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
			// usdt is a point inside a function with no "matching return"; the exit must be given (e.g. *__done)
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

// ParseValue parses the one-liner's --value: count | latency | argN | retval | field:NAME.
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

// Validate checks the spec itself (not against the system), fills in defaults, and sets the parsed results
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
	// Without a unit, derive it from the value mode; a derived unit is recomputed on every validation
	// (command-line flags may have changed the sampling).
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
		// Skipped events cannot be compensated for by value; only counts can be multiplied back.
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
			// entry and exit pair by thread; the exit is usually the same function's kretprobe, but may be
			// another kernel point
			if x.Kind != KindKretprobe && x.Kind != KindKprobe && x.Kind != KindTracepoint {
				return fmt.Errorf("mode latency: exit %s cannot pair with a kernel entry", x)
			}
		case KindUprobe, KindUSDT:
			// e.g. usdt query__start → usdt query__done, or a uprobe entry → a usdt exit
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

// threshold parses filter.min / max: durations in latency mode, non-negative integers otherwise.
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
		// perf probes that all share a unit use it; sampled by frequency, the unit is samples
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

// PerfSampling returns how perf probes are sampled: by frequency (freq, Hz) or by period (once every
// N events); exactly one is non-zero. Without a spec setting, the event's default.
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

// Weight returns the value one record of the probe stands for (count mode): sampling.every for
// kprobes and the like, the period for perf by period, 1 (one sample) for perf by frequency.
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

// validName: probe and spec names appear in frame and file names, so only safe characters.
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

// DisplayTitle returns the graph title: the spec's, or one inferred from the spec.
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

// RootFrame returns the name of the probe's synthetic root frame in the graph.
func RootFrame(probe string) string { return "[probe:" + probe + "]" }

// HasPerf reports whether the spec has perf probes.
func (s *ProbeSpec) HasPerf() bool {
	for _, p := range s.Probes {
		if p.EntryPoint.Kind == KindPerf {
			return true
		}
	}
	return false
}

// SetUnit sets the unit explicitly (no longer derived from the value mode).
func (s *ProbeSpec) SetUnit(u string) { s.Unit, s.unitDerived = u, false }
