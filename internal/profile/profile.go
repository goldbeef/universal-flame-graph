// Package profile 定义所有火焰图共享的统一数据模型。
//
// 无论数据来自 on-cpu 采样、off-cpu 阻塞时间、唤醒关系还是缺页事件，
// 最终都被规约为同一种形态：若干条「从根到叶的帧序列 + 一个数值」。
// 采集器只负责产出 Sample，渲染器只消费 Profile，两者通过本包解耦。
package profile

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// FrameKind 标识帧的来源，渲染器据此选择配色、导出 folded 时据此加注解。
type FrameKind uint8

const (
	KindUser      FrameKind = iota // 用户态函数
	KindKernel                     // 内核函数
	KindJIT                        // JIT 代码（perf-PID.map）
	KindProcess                    // 合成帧：进程/线程名
	KindSeparator                  // 合成帧：分隔符，例如 off-wake 中的 "--"
	KindUnknown                    // 无法符号化的地址
)

// Role 标识帧在复合栈中扮演的角色。off-wake 图里同一条栈由
// 「被阻塞线程的栈」和「唤醒者的栈」拼接而成，两段用不同色系区分。
type Role uint8

const (
	RolePrimary Role = iota // 主体：被采样 / 被阻塞 / 缺页的线程
	RoleWaker               // 唤醒者
)

// Frame 是火焰图中的一个方块。
type Frame struct {
	Name string
	Kind FrameKind
	Role Role
}

// Sample 是一条栈及其权重。Stack 顺序为根 → 叶。
type Sample struct {
	Stack []Frame
	Value uint64
}

// Unit 描述 Sample.Value 的单位。
type Unit string

const (
	UnitSamples     Unit = "samples"
	UnitNanoseconds Unit = "ns"
	UnitFaults      Unit = "faults"
)

// Format 把一个数值格式化为便于人读的字符串。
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

// Profile 是一次采集（或一次 folded 文件导入）的结果。
type Profile struct {
	Type    string            // 火焰图类型名，见 Types
	Unit    Unit              // Value 的单位
	Samples []Sample          // 已聚合或未聚合均可
	Meta    map[string]string // 采集参数、主机名、内核版本等
	Lost    uint64            // 内核侧丢弃的事件数（栈 ID 冲突、map 已满）
}

// MetaFrequency 是 Meta 中采样频率的键，值形如 "99Hz"（on-cpu 采集器写入，或 ufg render --freq）。
const MetaFrequency = "frequency"

// FormatFrequency 生成 Meta[MetaFrequency] 的值。
func FormatFrequency(hz uint64) string { return strconv.FormatUint(hz, 10) + "Hz" }

// Frequency 返回采样频率（Hz）。只有以样本计数且记录了频率的 profile 才有，否则为 0。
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

// FormatValue 格式化一个数值。已知采样频率时，样本数后附上估算的 CPU 时间（样本数 ÷ 频率）：
//
//	331 samples ≈ 3.34s CPU
//
// 数据本身仍是样本数（folded 输出与 flamegraph.pl / BCC / perf 兼容），时间只用于显示：
// 它比样本数直观，而且不同采样频率下的结果可以直接比较。多核上 CPU 时间可以超过墙钟时间。
func (p *Profile) FormatValue(v uint64) string {
	s := p.Unit.Format(v)
	if hz := p.Frequency(); hz > 0 {
		s += " ≈ " + UnitNanoseconds.Format(v*uint64(time.Second)/hz) + " CPU"
	}
	return s
}

// Total 返回所有样本的权重之和。
func (p *Profile) Total() uint64 {
	var t uint64
	for _, s := range p.Samples {
		t += s.Value
	}
	return t
}

// Type 描述一种内置火焰图。
type Type struct {
	Name        string
	Title       string
	Unit        Unit
	Palette     string // 见 render.Palettes
	Description string
}

// Types 是所有内置火焰图类型的注册表；采集器与渲染器共享它。
var Types = map[string]Type{
	"oncpu": {
		Name: "oncpu", Title: "On-CPU Flame Graph", Unit: UnitSamples, Palette: "hot",
		Description: "按固定频率采样正在 CPU 上运行的线程栈，回答「CPU 时间花在哪」",
	},
	"offcpu": {
		Name: "offcpu", Title: "Off-CPU Time Flame Graph", Unit: UnitNanoseconds, Palette: "io",
		Description: "记录线程被换下 CPU 时的栈及阻塞时长，回答「线程在等什么」",
	},
	"wakeup": {
		Name: "wakeup", Title: "Wakeup Time Flame Graph", Unit: UnitNanoseconds, Palette: "wakeup",
		Description: "记录唤醒者的栈，以被唤醒线程的阻塞时长加权，回答「谁、从哪条路径唤醒了它」",
	},
	"offwake": {
		Name: "offwake", Title: "Off-Wake Time Flame Graph", Unit: UnitNanoseconds, Palette: "offwake",
		Description: "把阻塞栈与唤醒者栈拼接在一起，同时看到「在等什么」和「被谁解除等待」",
	},
	"pagefault": {
		Name: "pagefault", Title: "Page Fault Flame Graph", Unit: UnitFaults, Palette: "mem",
		Description: "记录触发缺页异常的栈，回答「哪条代码路径在触碰新内存 / 导致内存增长」",
	},
}

// TypeNames 返回按名称排序的类型列表。
func TypeNames() []string {
	names := make([]string, 0, len(Types))
	for n := range Types {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
