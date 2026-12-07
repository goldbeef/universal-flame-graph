package spec

import (
	"bufio"
	"debug/elf"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Checks that depend on the system (DESIGN §9.6): whether probe points exist, can be attached, and
// whether their values can be read. The static rules are in ProbeSpec.Validate; the precheck that
// attaches probes to measure event rates is collector.Precheck.

// Severity is the level of a finding.
type Severity int

const (
	Warning Severity = iota // can be attached, but results may be incomplete or overhead high
	Error                   // cannot be attached or read; the spec must change
)

// Finding is one result of the checks.
type Finding struct {
	Severity Severity
	Probe    string // probe name
	Point    string // probe point
	Message  string
}

func (f Finding) String() string {
	level := "warning"
	if f.Severity == Error {
		level = "error"
	}
	return fmt.Sprintf("%s: probe %s: %s: %s", level, f.Probe, f.Point, f.Message)
}

// HasErrors reports whether findings contain an Error.
func HasErrors(findings []Finding) bool {
	for _, f := range findings {
		if f.Severity == Error {
			return true
		}
	}
	return false
}

// DebugFS is where debugfs is mounted (the kprobe blacklist is kprobes/blacklist).
var DebugFS = "/sys/kernel/debug"

// Check checks every probe point of the spec on this machine. The spec must have passed Validate;
// pid resolves uprobe library names.
func (e Env) Check(s *ProbeSpec, pid uint32) []Finding {
	c := checker{env: e, pid: pid}
	var out []Finding
	for _, p := range s.Probes {
		points := []Point{p.EntryPoint}
		if p.Exit != "" {
			points = append(points, p.ExitPoint)
		}
		for i, pt := range points {
			for _, f := range c.point(s, p, pt, i == 0) {
				f.Probe, f.Point = p.Name, pt.String()
				out = append(out, f)
			}
		}
	}
	return out
}

type checker struct {
	env       Env
	pid       uint32          // process for resolving uprobe library names; 0: the system library dirs
	ksyms     map[string]bool // functions in /proc/kallsyms
	ftrace    map[string]bool // available_filter_functions
	blacklist map[string]bool
	kerr      error
}

func errorf(format string, args ...any) Finding {
	return Finding{Severity: Error, Message: fmt.Sprintf(format, args...)}
}

func warnf(format string, args ...any) Finding {
	return Finding{Severity: Warning, Message: fmt.Sprintf(format, args...)}
}

func (c *checker) point(s *ProbeSpec, p Probe, pt Point, entry bool) []Finding {
	switch pt.Kind {
	case KindKprobe, KindKretprobe:
		return c.kernel(s, pt, entry)
	case KindTracepoint:
		path, err := c.env.TracepointFormat(pt.Target, pt.Symbol)
		if err != nil {
			names, _ := c.env.Tracepoints()
			return []Finding{errorf("tracepoint not found%s", suggest(names, pt.Target+":"+pt.Symbol, pt.Symbol))}
		}
		var out []Finding
		if copiesUserData(pt, path) {
			out = append(out, warnf("on this kernel %s:%s also copies user memory (a __data_loc field), and BPF programs miss "+
				"most of its events (seen on Linux 7.0); use syscalls:sys_exit_%s, raw_syscalls:sys_enter, or a kprobe such as vfs_write",
				pt.Target, pt.Symbol, strings.TrimPrefix(pt.Symbol, "sys_enter_")))
		}
		if entry && s.Value.Mode == ModeField {
			if _, err := c.env.TracepointField(pt, s.Value.Field); err != nil {
				out = append(out, errorf("%v", err))
			}
		}
		for _, k := range p.MatchKeys {
			if k.Field == "" {
				continue
			}
			if _, err := c.env.TracepointField(pt, k.Field); err != nil {
				out = append(out, errorf("match: %v", err))
			}
		}
		return out
	case KindUprobe, KindUretprobe:
		return c.user(pt)
	case KindUSDT:
		path, err := c.env.ResolveUprobeTarget(pt.Target, c.pid)
		if err != nil {
			return []Finding{errorf("%v", err)}
		}
		if _, err := FindUSDT(path, pt.Provider, pt.Symbol); err != nil {
			return []Finding{errorf("%v", err)}
		}
	}
	return nil
}

// copiesUserData reports whether a syscall entry tracepoint has fields copied from user memory
// (__data_loc, such as __buf_val of sys_enter_write in kernel 7.0). Such events are dropped when the
// copy cannot be done, so a BPF program on them sees only part of them (measured on 7.0: 2-177 of
// every 200 writes, while lseek in the same loop missed none).
func copiesUserData(pt Point, formatPath string) bool {
	if pt.Target != "syscalls" || !strings.HasPrefix(pt.Symbol, "sys_enter_") {
		return false
	}
	data, err := os.ReadFile(formatPath)
	return err == nil && strings.Contains(string(data), "__data_loc")
}

func (c *checker) kernel(s *ProbeSpec, pt Point, entry bool) []Finding {
	if c.ksyms == nil && c.kerr == nil {
		c.loadKernel()
	}
	if c.kerr != nil {
		return []Finding{warnf("cannot check kernel symbols: %v", c.kerr)}
	}
	sym := pt.Symbol
	if !c.ksyms[sym] {
		names := make([]string, 0, len(c.ksyms))
		for n := range c.ksyms {
			names = append(names, n)
		}
		return []Finding{errorf("kernel function not found (it may be inlined everywhere, or renamed in this kernel)%s", suggest(names, sym, sym))}
	}
	if c.blacklist[sym] {
		return []Finding{errorf("function is on the kprobe blacklist and cannot be probed")}
	}
	var out []Finding
	if c.ftrace != nil && !c.ftrace[sym] {
		out = append(out, warnf("not in available_filter_functions (notrace, or inlined into some callers): calls inlined elsewhere are not seen; a tracepoint or a caller may be more reliable"))
	}
	if entry && s.Value.Mode == ModeArg && isSyscallWrapper(sym) {
		out = append(out, warnf("syscall wrappers take one argument, a pointer to the user registers; use tracepoint:syscalls:sys_enter_* with mode field instead"))
	}
	return out
}

// isSyscallWrapper reports whether name is an architecture-specific syscall entry wrapper.
func isSyscallWrapper(sym string) bool {
	for _, p := range []string{"__x64_sys_", "__ia32_sys_", "__arm64_sys_", "__se_sys_"} {
		if strings.HasPrefix(sym, p) {
			return true
		}
	}
	return false
}

func (c *checker) loadKernel() {
	c.ksyms, c.kerr = readKallsyms(filepath.Join(c.env.ProcRoot, "kallsyms"))
	if c.kerr != nil {
		return
	}
	// When these two files cannot be read (not root, tracefs/debugfs not mounted), skip their checks.
	for _, d := range c.env.TracingDirs {
		if m, err := readFuncList(filepath.Join(d, "available_filter_functions")); err == nil {
			c.ftrace = m
			break
		}
	}
	c.blacklist, _ = readBlacklist(filepath.Join(DebugFS, "kprobes", "blacklist"))
}

// readKallsyms reads the function names in /proc/kallsyms (types t / T).
func readKallsyms(path string) (map[string]bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) >= 3 && (fs[1] == "t" || fs[1] == "T") {
			out[fs[2]] = true
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New(path + " lists no functions")
	}
	return out, nil
}

// readFuncList reads available_filter_functions: one function per line, module functions followed by [module].
func readFuncList(path string) (map[string]bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if fs := strings.Fields(sc.Text()); len(fs) > 0 {
			out[fs[0]] = true
		}
	}
	return out, sc.Err()
}

// readBlacklist reads kprobes/blacklist: "start-end function" per line.
func readBlacklist(path string) (map[string]bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if fs := strings.Fields(sc.Text()); len(fs) >= 2 {
			out[fs[1]] = true
		}
	}
	return out, sc.Err()
}

func (c *checker) user(pt Point) []Finding {
	path, err := c.env.ResolveUprobeTarget(pt.Target, c.pid)
	if err != nil {
		return []Finding{errorf("%v", err)}
	}
	syms, stripped, err := UserFunctions(path)
	if err != nil {
		return []Finding{errorf("%s: %v", path, err)}
	}
	for _, s := range syms {
		if s == pt.Symbol {
			return nil
		}
	}
	hint := ""
	if stripped {
		hint = " (the file is stripped and the symbol is not exported; uprobes need it in the file's own symbol table)"
	}
	return []Finding{errorf("symbol not found in %s%s%s", path, hint, suggest(syms, pt.Symbol, pt.Symbol))}
}

// UserFunctions returns the functions defined in an ELF file (.symtab and .dynsym), and whether the
// file is stripped of .symtab.
func UserFunctions(path string) (names []string, stripped bool, err error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	seen := map[string]bool{}
	add := func(syms []elf.Symbol) {
		for _, s := range syms {
			t := elf.ST_TYPE(s.Info)
			if (t == elf.STT_FUNC || t == elf.STT_GNU_IFUNC) && s.Value != 0 && s.Section != elf.SHN_UNDEF && s.Name != "" {
				// debug/elf splits versioned names in .dynsym (malloc@@GLIBC_2.17); only the name is here.
				seen[s.Name] = true
			}
		}
	}
	syms, err := f.Symbols()
	stripped = errors.Is(err, elf.ErrNoSymbols)
	add(syms)
	dyn, _ := f.DynamicSymbols()
	add(dyn)
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, stripped, nil
}

// Tracepoints returns all tracepoints as CAT:NAME.
func (e Env) Tracepoints() ([]string, error) {
	var lastErr error
	for _, d := range e.TracingDirs {
		cats, err := os.ReadDir(filepath.Join(d, "events"))
		if err != nil {
			lastErr = err
			continue
		}
		var out []string
		for _, c := range cats {
			if !c.IsDir() {
				continue
			}
			evs, err := os.ReadDir(filepath.Join(d, "events", c.Name()))
			if err != nil {
				continue
			}
			for _, ev := range evs {
				if ev.IsDir() {
					out = append(out, c.Name()+":"+ev.Name())
				}
			}
		}
		sort.Strings(out)
		return out, nil
	}
	return nil, fmt.Errorf("no tracefs events directory (looked in %s): %w", strings.Join(e.TracingDirs, ", "), lastErr)
}

// KernelFunctions returns the kernel functions kprobes can attach to: available_filter_functions, or
// kallsyms when that cannot be read.
func (e Env) KernelFunctions() ([]string, error) {
	var m map[string]bool
	var err error
	for _, d := range e.TracingDirs {
		if m, err = readFuncList(filepath.Join(d, "available_filter_functions")); err == nil {
			break
		}
	}
	if m == nil {
		if m, err = readKallsyms(filepath.Join(e.ProcRoot, "kallsyms")); err != nil {
			return nil, err
		}
	}
	out := make([]string, 0, len(m))
	for n := range m {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

// suggest returns "did you mean" hints: candidates containing key, shortest first, at most 5.
// Kernel functions often carry compiler suffixes such as .isra.0 / .constprop.0; such exact prefixes come first.
func suggest(names []string, want, key string) string {
	if key == "" {
		return ""
	}
	var exact, other []string
	for _, n := range names {
		switch {
		case n == want:
		case strings.HasPrefix(n, want+"."):
			exact = append(exact, n)
		case strings.Contains(n, key):
			other = append(other, n)
		}
	}
	byLen := func(s []string) {
		sort.Slice(s, func(i, j int) bool {
			if len(s[i]) != len(s[j]) {
				return len(s[i]) < len(s[j])
			}
			return s[i] < s[j]
		})
	}
	byLen(exact)
	byLen(other)
	all := append(exact, other...)
	if len(all) == 0 {
		return ""
	}
	if len(all) > 5 {
		all = all[:5]
	}
	return "; did you mean: " + strings.Join(all, ", ")
}

// Rough cost of one event (microseconds), for the overhead estimate after the precheck (DESIGN §9.6).
const (
	costKernelEvent = 0.5 // a kprobe / tracepoint entering a BPF program
	costUserEvent   = 3.0 // a uprobe traps into the kernel
	costStack       = 1.5 // taking one stack (user + kernel)
	// OverheadLimit is the overhead warning threshold, as a share of one core.
	OverheadLimit = 0.05
)

// Overhead estimates the share of one CPU core a probe uses at the given event rate (per second, entries).
func Overhead(p Probe, rate float64, stacks bool) float64 {
	cost := costKernelEvent
	if p.EntryPoint.IsUser() {
		cost = costUserEvent
	}
	if stacks {
		cost += costStack
	}
	if p.Exit != "" { // the exit probe fires every time too, without a stack
		if p.ExitPoint.IsUser() {
			cost += costUserEvent
		} else {
			cost += costKernelEvent
		}
	}
	return rate * cost / 1e6
}

// SuggestEvery returns the sampling.every that brings count-mode overhead under the threshold.
func SuggestEvery(overhead float64) uint32 {
	if overhead <= OverheadLimit {
		return 1
	}
	return uint32(math.Ceil(overhead / OverheadLimit))
}
