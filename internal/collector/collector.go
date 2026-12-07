// Package collector 用 eBPF 采集各类火焰图数据，产出 profile.Profile。
//
// 每种火焰图类型对应一个 Collector 实现（*_linux.go），在 init 中注册。
// BPF 程序位于仓库根目录 bpf/，由 bpf2go 编译并嵌入本包（见 generate.go）。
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

// 阻塞状态过滤位，与 bpf/common.h 中的 STATE_* 一致。
const (
	StateR   uint32 = 1 << iota // 被抢占（可运行）
	StateS                      // 可中断睡眠
	StateD                      // 不可中断睡眠
	StateAll = StateR | StateS | StateD
)

// Options 是所有采集器共用的参数；与某类型无关的字段会被忽略。
type Options struct {
	PID          uint32 // 只采集该进程（tgid），0 表示全部
	TID          uint32 // 只采集该线程，0 表示全部
	UserStacks   bool
	KernelStacks bool
	IncludeIdle  bool   // 是否包含 idle（tid 0）
	StackStorage uint32 // 栈表容量（条目数，每条约 1KB 内核内存），聚合 map 容量为其 4 倍；越大冲突与丢失越少

	Frequency uint64 // oncpu：采样频率（Hz）

	Fault  string // pagefault：all | major | minor
	Period uint64 // pagefault：每 N 次缺页记录一次

	StateMask uint32        // offcpu 等：StateR|StateS|StateD 的组合
	MinBlock  time.Duration // offcpu 等：短于此的阻塞不计
	MaxBlock  time.Duration // offcpu 等：长于此的阻塞不计，0 表示不限

	Comm string // 栈根部的名字：CommBoth | CommProcess | CommThread，见 commFrames

	// Unwind 是用户栈的回溯方式：UnwindFP（帧指针，默认）或 UnwindDWARF（按 .eh_frame，
	// 需要 PID 或 TID，内核 5.17+），见 DESIGN §7.3。
	Unwind string
}

// 用户栈回溯方式
const (
	UnwindFP    = "fp"
	UnwindDWARF = "dwarf"
)

// DefaultOptions 返回默认参数。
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

// ParseStates 解析 "R,S,D" 形式的状态列表。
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

// Collector 采集一种火焰图。调用顺序：Start → (ActivePIDs)* → Stop → Collect → Close。
type Collector interface {
	// Start 加载 BPF 程序并开始采集。
	Start(opts Options) error
	// ActivePIDs 返回目前已出现在采集数据中的进程，供符号化器在进程退出前预取。
	ActivePIDs() ([]uint32, error)
	// Stop 卸载探针，停止产生新数据；map 保留以供 Collect 读取。
	Stop() error
	// Collect 读取聚合结果并符号化。
	Collect(sym symbolize.Symbolizer) (*profile.Profile, error)
	// Close 释放所有资源。可重复调用。
	Close() error
}

var registry = map[string]func() Collector{}

func register(name string, f func() Collector) { registry[name] = f }

// New 创建指定类型的采集器。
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

// Implemented 返回已实现的类型名（当前平台）。
func Implemented() []string {
	names := make([]string, 0, len(registry))
	for n := range registry {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Prefetcher 由能够提前缓存进程符号信息的符号化器实现。
type Prefetcher interface {
	Prefetch(tgid uint32)
}

// Record 驱动一次完整采集：启动、采集 d 时长（d 为 0 时直到 ctx 结束）、停止、读取。
// d 从探针挂好之后才开始计时：加载 BPF 可能要几百毫秒到一秒多（小内存机器上更久），
// 不能把它算进用户要求的时长里。ctx 结束（如 Ctrl-C）时提前停止。
// 采集期间每隔 poll 把新出现的进程交给符号化器预取，减少短命进程无法符号化的情况。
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
