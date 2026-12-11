// Package collector records flame graph data with eBPF and produces profile.Profile.
//
// Each flame graph type has a Collector implementation (*_linux.go), registered in init.
// The BPF programs live in bpf/ at the repository root; bpf2go compiles them and embeds them in this
// package (see generate.go).
package collector

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"time"

	"ufg/internal/profile"
	"ufg/internal/symbolize"
)

// Blocked-state filter bits, as STATE_* in bpf/common.h.
const (
	StateR   uint32 = 1 << iota // preempted (runnable)
	StateS                      // interruptible sleep
	StateD                      // uninterruptible sleep
	StateAll = StateR | StateS | StateD
)

// Options are shared by all collectors; fields that do not apply to a type are ignored.
type Options struct {
	PID          uint32   // only this process (tgid); 0 for all
	MorePIDs     []uint32 // with PID: these processes too (-p PID,PID,...; at most MaxPIDs in all)
	TID          uint32   // only this thread; 0 for all
	UserStacks   bool
	KernelStacks bool
	IncludeIdle  bool   // include idle (tid 0)
	StackStorage uint32 // stack table entries (~1KB of kernel memory each); the aggregation map gets 4x; more means fewer collisions and losses

	Frequency uint64 // oncpu: sampling frequency (Hz)

	Fault  string // pagefault：all | major | minor
	Period uint64 // pagefault: record one fault in N

	StateMask uint32        // offcpu etc.: a combination of StateR|StateS|StateD
	MinBlock  time.Duration // offcpu etc.: ignore shorter blocks
	MaxBlock  time.Duration // offcpu etc.: ignore longer blocks; 0 for no limit

	Comm string // names at the root of stacks: CommBoth | CommProcess | CommThread, see commFrames

	// Unwind is how user stacks are walked: UnwindFP (frame pointers, the default) or UnwindDWARF
	// (.eh_frame; needs PID or TID, kernel 5.17+), see DESIGN §7.3.
	Unwind string
}

// MaxPIDs is how many processes -p takes (MAX_TARGETS in bpf/common.h).
const MaxPIDs = 1024

// PIDs returns PID and MorePIDs, or nil when recording every process.
func (o Options) PIDs() []uint32 {
	if o.PID == 0 {
		return nil
	}
	return append([]uint32{o.PID}, o.MorePIDs...)
}

// How user stacks are walked
const (
	UnwindFP    = "fp"
	UnwindDWARF = "dwarf"
)

// DefaultOptions returns the default options.
func DefaultOptions() Options {
	return Options{
		UserStacks:   true,
		KernelStacks: true,
		StackStorage: 16384,
		Unwind:       UnwindFP,
		Frequency:    99,
		Fault:        "all",
		Period:       1,
		StateMask:    StateAll,
		MinBlock:     time.Microsecond,
		Comm:         CommBoth,
	}
}

// ParseStates parses a state list such as "R,S,D".
func ParseStates(s string) (uint32, error) {
	var mask uint32
	for _, part := range strings.Split(s, ",") {
		switch strings.ToUpper(strings.TrimSpace(part)) {
		case "R":
			mask |= StateR
		case "S":
			mask |= StateS
		case "D":
			mask |= StateD
		case "":
		default:
			return 0, fmt.Errorf("unknown thread state %q (want R, S or D)", part)
		}
	}
	if mask == 0 {
		return 0, errors.New("state list is empty")
	}
	return mask, nil
}

// Collector records one kind of flame graph. Call order: Start → (ActivePIDs)* → Stop → Collect → Close.
type Collector interface {
	// Start loads the BPF programs and starts recording.
	Start(opts Options) error
	// ActivePIDs returns the processes seen in the data so far, so the symbolizer can prefetch them
	// before they exit.
	ActivePIDs() ([]uint32, error)
	// Stop detaches the probes so no new data arrives; the maps stay for Collect.
	Stop() error
	// Collect reads the aggregated results and symbolizes them.
	Collect(sym symbolize.Symbolizer) (*profile.Profile, error)
	// Close releases all resources. It may be called more than once.
	Close() error
}

var registry = map[string]func() Collector{}

func register(name string, f func() Collector) { registry[name] = f }

// New creates a collector for the given type.
func New(name string) (Collector, error) {
	if f, ok := registry[name]; ok {
		return f(), nil
	}
	if _, ok := profile.Types[name]; !ok {
		return nil, fmt.Errorf("unknown type %q (known: %s)", name, strings.Join(profile.TypeNames(), ", "))
	}
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("recording requires Linux (this is %s); use 'ufg render' to render folded files", runtime.GOOS)
	}
	return nil, fmt.Errorf("type %q is not implemented yet", name)
}

// Implemented returns the types implemented on this platform.
func Implemented() []string {
	names := make([]string, 0, len(registry))
	for n := range registry {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Prefetcher is implemented by symbolizers that can cache a process's symbol information in advance.
type Prefetcher interface {
	Prefetch(tgid uint32)
}

// Record drives a whole recording: start, record for d (until ctx ends if d is 0), stop, read.
// d starts once the probes are attached: loading BPF can take from a few hundred milliseconds to over
// a second (longer on small machines), which must not eat into the duration the user asked for. It
// stops early when ctx ends (e.g. Ctrl-C).
// Every poll, new processes go to the symbolizer to prefetch, so fewer short-lived processes end up
// unsymbolized.
func Record(ctx context.Context, c Collector, opts Options, sym symbolize.Symbolizer, poll, d time.Duration) (*profile.Profile, error) {
	if err := c.Start(opts); err != nil {
		c.Close()
		return nil, err
	}
	defer c.Close()

	begin := time.Now()
	pf, _ := sym.(Prefetcher)
	seen := map[uint32]bool{}
	prefetch := func() {
		if pf == nil {
			return
		}
		pids, err := c.ActivePIDs()
		if err != nil {
			return
		}
		for _, pid := range pids {
			if pid != 0 && !seen[pid] {
				seen[pid] = true
				pf.Prefetch(pid)
			}
		}
	}

	if poll <= 0 {
		poll = time.Second
	}
	tick := time.NewTicker(poll)
	defer tick.Stop()
	var timeout <-chan time.Time
	if d > 0 {
		timer := time.NewTimer(d)
		defer timer.Stop()
		timeout = timer.C
	}
wait:
	for {
		select {
		case <-ctx.Done():
			break wait
		case <-timeout:
			break wait
		case <-tick.C:
			prefetch()
		}
	}
	elapsed := time.Since(begin)
	if err := c.Stop(); err != nil {
		return nil, err
	}
	prefetch()

	p, err := c.Collect(sym)
	if err != nil {
		return nil, err
	}
	if p.Meta == nil {
		p.Meta = map[string]string{}
	}
	p.Meta["duration"] = elapsed.Round(time.Millisecond).String()
	return p, nil
}
