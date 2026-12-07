package spec

import (
	"sort"
	"strings"
)

// PerfEvent 描述一个可用作 perf:TYPE:EVENT 探针的 perf 事件（perf_event_open 的 type / config）。
type PerfEvent struct {
	Type   uint32 // PERF_TYPE_HARDWARE = 0，PERF_TYPE_SOFTWARE = 1
	Config uint64
	// Unit 是每个事件计数的单位：cpu-clock 以纳秒计数，因此按周期采样时数值就是 CPU 时间。
	Unit string
	// 未指定 sampling 时的默认采样：DefaultFreq 非零时按频率（Hz），否则每 DefaultPeriod 个事件一次。
	DefaultFreq   uint64
	DefaultPeriod uint64
}

const (
	perfTypeHardware = 0
	perfTypeSoftware = 1
)

// PerfEvents 是支持的 perf 事件，按 TYPE、EVENT 索引。config 取自 include/uapi/linux/perf_event.h。
// task-clock 只能按任务计数，ufg 在每个 CPU 上全局打开事件，因此不提供。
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

// PerfEventNames 返回 TYPE 下的全部事件名，排序后用于提示。
func PerfEventNames(typ string) []string {
	var out []string
	for n := range PerfEvents[typ] {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// LookupPerf 返回 perf 探针点对应的事件。
func LookupPerf(p Point) (PerfEvent, bool) {
	e, ok := PerfEvents[p.Target][p.Symbol]
	return e, ok
}

// perfAliases 是 perf 工具的常用别名。
var perfAliases = map[string]string{"cycles": "cpu-cycles", "faults": "page-faults", "cs": "context-switches",
	"migrations": "cpu-migrations", "branch-instructions": "branches"}

func canonicalPerf(name string) string {
	if a, ok := perfAliases[strings.ToLower(name)]; ok {
		return a
	}
	return strings.ToLower(name)
}
