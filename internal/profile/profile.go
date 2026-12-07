// Package profile defines the data model shared by all flame graphs.
//
// Whether the data comes from on-CPU sampling, off-CPU blocked time, wakeups or page faults, it is
// reduced to one shape: stacks of frames from root to leaf, each with a value. Collectors produce
// Samples and renderers consume Profiles; this package decouples the two.
package profile

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// FrameKind says where a frame comes from; renderers color by it and folded output annotates it.
type FrameKind uint8

const (
	KindUser      FrameKind = iota // user-space function
	KindKernel                     // kernel function
	KindJIT                        // JIT code (perf-PID.map)
	KindProcess                    // synthetic frame: process / thread name
	KindSeparator                  // synthetic frame: a separator, such as "--" in off-wake graphs
	KindUnknown                    // an address that could not be symbolized
)

// Role is the part a frame plays in a composite stack. In off-wake graphs a stack is the blocked
// thread's stack joined to the waker's, and the two parts get different colors.
type Role uint8

const (
	RolePrimary Role = iota // the subject: the sampled / blocked / faulting thread
	RoleWaker               // the waker
)

// Frame is one box in a flame graph.
type Frame struct {
	Name string
	Kind FrameKind
	Role Role
}

// Sample is a stack and its weight. Stack runs from root to leaf.
type Sample struct {
	Stack []Frame
	Value uint64
}

// Unit is the unit of Sample.Value.
type Unit string

const (
	UnitSamples     Unit = "samples"
	UnitNanoseconds Unit = "ns"
	UnitFaults      Unit = "faults"
)

// Format formats a value for people to read.
func (u Unit) Format(v uint64) string {
	switch u {
	case UnitNanoseconds:
		d := time.Duration(v)
		if d >= time.Second {
			return d.Round(time.Millisecond).String()
		}
		return d.Round(time.Microsecond).String()
	case UnitSamples:
		return fmt.Sprintf("%d samples", v)
	case UnitFaults:
		return fmt.Sprintf("%d faults", v)
	default:
		return fmt.Sprintf("%d %s", v, u)
	}
}

// Profile is the result of one recording (or of reading a folded file).
type Profile struct {
	Type    string            // flame graph type, see Types
	Unit    Unit              // unit of the values
	Samples []Sample          // aggregated or not
	Meta    map[string]string // recording parameters, host name, kernel version and so on
	Lost    uint64            // events dropped in the kernel (stack ID collisions, full maps)
}

// MetaFrequency is the Meta key of the sampling frequency, e.g. "99Hz" (set by the on-CPU collector,
// or by ufg render --freq).
const MetaFrequency = "frequency"

// FormatFrequency formats a value for Meta[MetaFrequency].
func FormatFrequency(hz uint64) string { return strconv.FormatUint(hz, 10) + "Hz" }

// Frequency returns the sampling frequency in Hz: only for sample-count profiles that recorded it,
// otherwise 0.
func (p *Profile) Frequency() uint64 {
	if p.Unit != UnitSamples {
		return 0
	}
	hz, err := strconv.ParseUint(strings.TrimSuffix(p.Meta[MetaFrequency], "Hz"), 10, 64)
	if err != nil {
		return 0
	}
	return hz
}

// FormatValue formats a value. With a known sampling frequency, sample counts are followed by the
// estimated CPU time (samples ÷ frequency):
//
//	331 samples ≈ 3.34s CPU
//
// The data stays in samples (folded output is compatible with flamegraph.pl / BCC / perf); the time is
// for display only: it is easier to read than sample counts, and comparable across sampling
// frequencies. On several cores CPU time can exceed wall-clock time.
func (p *Profile) FormatValue(v uint64) string {
	s := p.Unit.Format(v)
	if hz := p.Frequency(); hz > 0 {
		s += " ≈ " + UnitNanoseconds.Format(v*uint64(time.Second)/hz) + " CPU"
	}
	return s
}

// Total returns the sum of all sample weights.
func (p *Profile) Total() uint64 {
	var t uint64
	for _, s := range p.Samples {
		t += s.Value
	}
	return t
}

// Type describes a builtin flame graph.
type Type struct {
	Name        string
	Title       string
	Unit        Unit
	Palette     string // see render.Palettes
	Description string
}

// Types is the registry of builtin flame graph types, shared by collectors and renderers.
var Types = map[string]Type{
	"oncpu": {
		Name: "oncpu", Title: "On-CPU Flame Graph", Unit: UnitSamples, Palette: "hot",
		Description: "samples the stacks of threads running on CPU at a fixed frequency: where does the CPU time go",
	},
	"offcpu": {
		Name: "offcpu", Title: "Off-CPU Time Flame Graph", Unit: UnitNanoseconds, Palette: "io",
		Description: "records the stack and blocked time whenever a thread leaves the CPU: what are threads waiting for",
	},
	"wakeup": {
		Name: "wakeup", Title: "Wakeup Time Flame Graph", Unit: UnitNanoseconds, Palette: "wakeup",
		Description: "records the waker's stack, weighted by how long the woken thread was blocked: who woke it up, from which code path",
	},
	"offwake": {
		Name: "offwake", Title: "Off-Wake Time Flame Graph", Unit: UnitNanoseconds, Palette: "offwake",
		Description: "joins the blocked stack to the waker's stack: what a thread waited for, and who ended the wait",
	},
	"pagefault": {
		Name: "pagefault", Title: "Page Fault Flame Graph", Unit: UnitFaults, Palette: "mem",
		Description: "records the stacks that trigger page faults: which code paths touch new memory / make memory grow",
	},
}

// TypeNames returns the type names in sorted order.
func TypeNames() []string {
	names := make([]string, 0, len(Types))
	for n := range Types {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
