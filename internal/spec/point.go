package spec

import (
	"fmt"
	"strings"
)

// Kind is the kind of a probe point.
type Kind string

const (
	KindKprobe     Kind = "kprobe"
	KindKretprobe  Kind = "kretprobe"
	KindUprobe     Kind = "uprobe"
	KindUretprobe  Kind = "uretprobe"
	KindTracepoint Kind = "tracepoint"
	KindUSDT       Kind = "usdt" // user-space static probe (.note.stapsdt), attached at the probe's address
	KindPerf       Kind = "perf" // perf event (software / hardware counter), sampled by period or frequency
)

// Point is a parsed probe point, e.g. kprobe:vfs_fsync_range, uprobe:/usr/lib/libc.so.6:malloc,
// tracepoint:block:block_rq_issue、usdt:/usr/sbin/mysqld:mysql:query__start。
type Point struct {
	Kind Kind
	// kprobe / kretprobe: the kernel function.
	// uprobe / uretprobe: the symbol.
	// tracepoint: the event name (NAME).
	// usdt: the probe name (NAME).
	Symbol string
	// uprobe / uretprobe / usdt: the executable or library: an absolute path, a library name (such as
	// libc, resolved in the target process's mappings or the system library dirs), or pid:N (that
	// process's main program).
	// tracepoint: the category (CAT).
	// perf: sw or hw.
	Target string
	// usdt：provider。
	Provider string
}

// ParsePoint parses a probe point.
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
		// the symbol follows the last colon; the path may be pid:N, which has a colon of its own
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
		// the last two parts are provider and name; the path may be pid:N, which has a colon of its own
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
		// event names contain '-', so skip the symbol name check below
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

// IsReturn reports whether the probe point fires on function return.
func (p Point) IsReturn() bool { return p.Kind == KindKretprobe || p.Kind == KindUretprobe }

// IsUser reports whether the probe point is in user space.
func (p Point) IsUser() bool {
	return p.Kind == KindUprobe || p.Kind == KindUretprobe || p.Kind == KindUSDT
}

// HasArgs reports whether the probe point can read function arguments.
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

// validSymbol accepts C identifiers plus . (foo.isra.0), $ and @ (malloc@GLIBC_2.17).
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
