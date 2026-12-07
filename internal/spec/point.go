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
)

// Point 是解析后的探针点，例如 kprobe:vfs_fsync_range、uprobe:/usr/lib/libc.so.6:malloc、
// tracepoint:block:block_rq_issue。
type Point struct {
	Kind Kind
	// kprobe / kretprobe：内核函数名。
	// uprobe / uretprobe：符号名。
	// tracepoint：事件名（NAME）。
	Symbol string
	// uprobe / uretprobe：可执行文件或库。可以是绝对路径、库名（如 libc，按目标进程的映射或
	// 系统库目录解析），或 pid:N（该进程的主程序）。
	// tracepoint：类别（CAT）。
	Target string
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
	case "perf", "builtin", "usdt":
		return Point{}, fmt.Errorf("probe point %q: %s probes are not supported yet", s, kind)
	default:
		return Point{}, fmt.Errorf("probe point %q: unknown type %q (want kprobe, kretprobe, uprobe, uretprobe or tracepoint)", s, kind)
	}
	if !validSymbol(p.Symbol) || (p.Target != "" && strings.ContainsAny(p.Target, " \t;")) {
		return Point{}, fmt.Errorf("probe point %q: bad name", s)
	}
	return p, nil
}

func (p Point) String() string {
	if p.Target != "" {
		return string(p.Kind) + ":" + p.Target + ":" + p.Symbol
	}
	return string(p.Kind) + ":" + p.Symbol
}

// IsReturn 报告探针点是否在函数返回时触发。
func (p Point) IsReturn() bool { return p.Kind == KindKretprobe || p.Kind == KindUretprobe }

// IsUser 报告探针点是否在用户态。
func (p Point) IsUser() bool { return p.Kind == KindUprobe || p.Kind == KindUretprobe }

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
