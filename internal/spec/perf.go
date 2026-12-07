package spec

import (
	"sort"
	"strings"
)

// PerfEvent describes a perf event usable as a perf:TYPE:EVENT probe (type / config of perf_event_open).
type PerfEvent struct {
	Type   uint32 // PERF_TYPE_HARDWARE = 0，PERF_TYPE_SOFTWARE = 1
	Config uint64
	// Unit is the unit of each event count: cpu-clock counts nanoseconds, so sampled by period the
	// value is CPU time.
	Unit string
	// Default sampling without a sampling section: by frequency (Hz) if DefaultFreq is set, otherwise
	// once every DefaultPeriod events.
	DefaultFreq   uint64
	DefaultPeriod uint64
}

const (
	perfTypeHardware = 0
	perfTypeSoftware = 1
)

// PerfEvents are the supported perf events, by TYPE and EVENT. Configs from include/uapi/linux/perf_event.h.
// task-clock only counts per task, and ufg opens events system-wide on every CPU, so it is not offered.
var PerfEvents = map[string]map[string]PerfEvent{
	"sw": {
		"cpu-clock":        {Type: perfTypeSoftware, Config: 0, Unit: "ns", DefaultFreq: 99},
		"page-faults":      {Type: perfTypeSoftware, Config: 2, Unit: "faults", DefaultPeriod: 1},
		"context-switches": {Type: perfTypeSoftware, Config: 3, Unit: "switches", DefaultPeriod: 1},
		"cpu-migrations":   {Type: perfTypeSoftware, Config: 4, Unit: "migrations", DefaultPeriod: 1},
		"minor-faults":     {Type: perfTypeSoftware, Config: 5, Unit: "faults", DefaultPeriod: 1},
		"major-faults":     {Type: perfTypeSoftware, Config: 6, Unit: "faults", DefaultPeriod: 1},
	},
	"hw": {
		"cpu-cycles":       {Type: perfTypeHardware, Config: 0, Unit: "cycles", DefaultPeriod: 1_000_000},
		"instructions":     {Type: perfTypeHardware, Config: 1, Unit: "instructions", DefaultPeriod: 1_000_000},
		"cache-references": {Type: perfTypeHardware, Config: 2, Unit: "references", DefaultPeriod: 10_000},
		"cache-misses":     {Type: perfTypeHardware, Config: 3, Unit: "misses", DefaultPeriod: 10_000},
		"branches":         {Type: perfTypeHardware, Config: 4, Unit: "branches", DefaultPeriod: 1_000_000},
		"branch-misses":    {Type: perfTypeHardware, Config: 5, Unit: "misses", DefaultPeriod: 10_000},
	},
}

// PerfEventNames returns all event names of TYPE, sorted, for hints.
func PerfEventNames(typ string) []string {
	var out []string
	for n := range PerfEvents[typ] {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// LookupPerf returns the event of a perf probe point.
func LookupPerf(p Point) (PerfEvent, bool) {
	e, ok := PerfEvents[p.Target][p.Symbol]
	return e, ok
}

// perfAliases are the common aliases of the perf tool.
var perfAliases = map[string]string{"cycles": "cpu-cycles", "faults": "page-faults", "cs": "context-switches",
	"migrations": "cpu-migrations", "branch-instructions": "branches"}

func canonicalPerf(name string) string {
	if a, ok := perfAliases[strings.ToLower(name)]; ok {
		return a
	}
	return strings.ToLower(name)
}
