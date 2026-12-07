package spec

import (
	"fmt"
	"strings"
)

// Kind 是探针点的类型。
type Kind string

const (
	KindKprobe     Kind = "kprobe"
	KindKretprobe  Kind = "kretprobe"
	KindUprobe     Kind = "uprobe"
	KindUretprobe  Kind = "uretprobe"
	KindTracepoint Kind = "tracepoint"
	KindUSDT       Kind = "usdt" // 用户态静态探针（.note.stapsdt），挂在探针所在的地址上
	KindPerf       Kind = "perf" // perf 事件（软件 / 硬件计数器），按周期或频率采样
)

// Point 是解析后的探针点，例如 kprobe:vfs_fsync_range、uprobe:/usr/lib/libc.so.6:malloc、
// tracepoint:block:block_rq_issue、usdt:/usr/sbin/mysqld:mysql:query__start。
type Point struct {
	Kind Kind
	// kprobe / kretprobe：内核函数名。
	// uprobe / uretprobe：符号名。
	// tracepoint：事件名（NAME）。
	// usdt：探针名（NAME）。
	Symbol string
	// uprobe / uretprobe / usdt：可执行文件或库。可以是绝对路径、库名（如 libc，按目标进程的映射或
	// 系统库目录解析），或 pid:N（该进程的主程序）。
	// tracepoint：类别（CAT）。
	// perf：sw 或 hw。
	Target string
	// usdt：provider。
	Provider string
}

// ParsePoint 解析探针点。
func ParsePoint(s string) (Point, error) {
	s = strings.TrimSpace(s)
	kind, rest, ok := strings.Cut(s, ":")
	if !ok || rest == "" {
		return Point{}, fmt.Errorf("probe point %q: want TYPE:..., e.g. kprobe:vfs_read", s)
	}
	p := Point{Kind: Kind(kind)}
	switch p.Kind {
	case KindKprobe, KindKretprobe:
		if strings.Contains(rest, ":") {
			return Point{}, fmt.Errorf("probe point %q: want %s:FUNC", s, kind)
		}
		p.Symbol = rest
	case KindUprobe, KindUretprobe:
		// 符号在最后一个冒号之后；路径可以是 pid:N，自身含一个冒号。
		i := strings.LastIndex(rest, ":")
		if i <= 0 || i == len(rest)-1 {
			return Point{}, fmt.Errorf("probe point %q: want %s:PATH:SYMBOL (PATH may be a library name or pid:N)", s, kind)
		}
		p.Target, p.Symbol = rest[:i], rest[i+1:]
		if pid, ok := strings.CutPrefix(p.Target, "pid:"); ok && !isDigits(pid) {
			return Point{}, fmt.Errorf("probe point %q: bad pid %q", s, pid)
		}
	case KindTracepoint:
		cat, name, ok := strings.Cut(rest, ":")
		if !ok || cat == "" || name == "" || strings.Contains(name, ":") {
			return Point{}, fmt.Errorf("probe point %q: want tracepoint:CATEGORY:NAME", s)
		}
		p.Target, p.Symbol = cat, name
	case KindUSDT:
		// 最后两段是 provider 和名字；路径可以是 pid:N，自身含一个冒号。
		parts := strings.Split(rest, ":")
		n := len(parts)
		if n < 3 || parts[n-1] == "" || parts[n-2] == "" || strings.Join(parts[:n-2], ":") == "" {
			return Point{}, fmt.Errorf("probe point %q: want usdt:PATH:PROVIDER:NAME (PATH may be a library name or pid:N)", s)
		}
		p.Target, p.Provider, p.Symbol = strings.Join(parts[:n-2], ":"), parts[n-2], parts[n-1]
		if pid, ok := strings.CutPrefix(p.Target, "pid:"); ok && !isDigits(pid) {
			return Point{}, fmt.Errorf("probe point %q: bad pid %q", s, pid)
		}
		if !validSymbol(p.Provider) {
			return Point{}, fmt.Errorf("probe point %q: bad provider", s)
		}
	case KindPerf:
		typ, name, ok := strings.Cut(rest, ":")
		if !ok || strings.Contains(name, ":") {
			return Point{}, fmt.Errorf("probe point %q: want perf:sw:EVENT or perf:hw:EVENT", s)
		}
		if _, ok := PerfEvents[typ]; !ok {
			return Point{}, fmt.Errorf("probe point %q: perf type %q: want sw or hw", s, typ)
		}
		name = canonicalPerf(name)
		if _, ok := PerfEvents[typ][name]; !ok {
			return Point{}, fmt.Errorf("probe point %q: unknown %s event (known: %s)", s, typ, strings.Join(PerfEventNames(typ), ", "))
		}
		// 事件名含 '-'，不走下面的符号名检查。
		return Point{Kind: KindPerf, Target: typ, Symbol: name}, nil
	case "builtin":
		return Point{}, fmt.Errorf("probe point %q: builtin graphs are used as recipes (ufg record --recipe NAME), not as probes", s)
	default:
		return Point{}, fmt.Errorf("probe point %q: unknown type %q (want kprobe, kretprobe, uprobe, uretprobe, tracepoint, usdt or perf)", s, kind)
	}
	if !validSymbol(p.Symbol) || (p.Target != "" && strings.ContainsAny(p.Target, " \t;")) {
		return Point{}, fmt.Errorf("probe point %q: bad name", s)
	}
	return p, nil
}

func (p Point) String() string {
	if p.Kind == KindUSDT {
		return string(p.Kind) + ":" + p.Target + ":" + p.Provider + ":" + p.Symbol
	}
	if p.Target != "" {
		return string(p.Kind) + ":" + p.Target + ":" + p.Symbol
	}
	return string(p.Kind) + ":" + p.Symbol
}

// IsReturn 报告探针点是否在函数返回时触发。
func (p Point) IsReturn() bool { return p.Kind == KindKretprobe || p.Kind == KindUretprobe }

// IsUser 报告探针点是否在用户态。
func (p Point) IsUser() bool {
	return p.Kind == KindUprobe || p.Kind == KindUretprobe || p.Kind == KindUSDT
}

// HasArgs 报告探针点能否读取函数参数。
func (p Point) HasArgs() bool { return p.Kind == KindKprobe || p.Kind == KindUprobe }

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// validSymbol 接受 C 标识符以及 .（如 foo.isra.0）、$、@（如 malloc@GLIBC_2.17）。
func validSymbol(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		switch {
		case c == '_' || c == '.' || c == '$' || c == '@',
			'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		default:
			return false
		}
	}
	return true
}
