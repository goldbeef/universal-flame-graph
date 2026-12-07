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

// 与运行环境相关的校验（DESIGN §9.6）：探针点是否存在、能否挂载、取值是否可行。
// 静态规则见 ProbeSpec.Validate；挂上去测事件频率的预探测在 collector.Precheck。

// Severity 是检查结果的级别。
type Severity int

const (
	Warning Severity = iota // 能挂载，但结果可能不完整或开销偏高
	Error                   // 无法挂载或取值，必须修改 spec
)

// Finding 是一条检查结果。
type Finding struct {
	Severity Severity
	Probe    string // 探针名
	Point    string // 探针点
	Message  string
}

func (f Finding) String() string {
	level := "warning"
	if f.Severity == Error {
		level = "error"
	}
	return fmt.Sprintf("%s: probe %s: %s: %s", level, f.Probe, f.Point, f.Message)
}

// HasErrors 报告 findings 中是否有 Error。
func HasErrors(findings []Finding) bool {
	for _, f := range findings {
		if f.Severity == Error {
			return true
		}
	}
	return false
}

// DebugFS 是 debugfs 的挂载位置（kprobe 黑名单在 kprobes/blacklist）。
var DebugFS = "/sys/kernel/debug"

// Check 在本机环境中检查 spec 的每个探针点。spec 须已通过 Validate；pid 用于解析 uprobe 的库名。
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
	pid       uint32          // 解析 uprobe 库名用的进程，0 表示按系统库目录解析
	ksyms     map[string]bool // /proc/kallsyms 中的函数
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

// copiesUserData 报告系统调用入口 tracepoint 是否带有拷贝用户内存的字段（__data_loc，如
// 内核 7.0 中 sys_enter_write 的 __buf_val）。这类事件在拷贝做不到时被丢弃，挂在上面的
// BPF 程序只能看到一小部分（在 7.0 上实测：每 200 次 write 只看到 2–177 次，同一循环里的
// lseek 一次不漏）。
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

// isSyscallWrapper 判断是否为架构相关的系统调用入口包装函数。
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
	// 下面两个文件读不到时（非 root、未挂载 tracefs/debugfs）跳过对应检查。
	for _, d := range c.env.TracingDirs {
		if m, err := readFuncList(filepath.Join(d, "available_filter_functions")); err == nil {
			c.ftrace = m
			break
		}
	}
	c.blacklist, _ = readBlacklist(filepath.Join(DebugFS, "kprobes", "blacklist"))
}

// readKallsyms 读取 /proc/kallsyms 中的函数名（类型 t / T）。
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

// readFuncList 读取 available_filter_functions：每行一个函数名，模块函数后跟 [模块]。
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

// readBlacklist 读取 kprobes/blacklist：每行「起始-结束地址 函数名」。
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

// UserFunctions 返回 ELF 文件中定义的函数名（.symtab 与 .dynsym），以及文件是否去掉了 .symtab。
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
				// .dynsym 中带版本的名字（malloc@@GLIBC_2.17）debug/elf 已拆开，这里只有名字本身。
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

// Tracepoints 返回所有 tracepoint，形如 CAT:NAME。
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

// KernelFunctions 返回可挂 kprobe 的内核函数：优先取 available_filter_functions，读不到时取 kallsyms。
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

// suggest 返回「did you mean」提示：名字中含有 key 的候选，最短的优先，最多 5 个。
// 内核函数常带有 .isra.0 / .constprop.0 等编译器后缀，这类精确前缀排在最前。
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

// 单次事件的大致开销（微秒），用于预探测后的开销估算（DESIGN §9.6）。
const (
	costKernelEvent = 0.5 // kprobe / tracepoint 进入 BPF 程序
	costUserEvent   = 3.0 // uprobe 需要陷入内核
	costStack       = 1.5 // 抓一次栈（用户栈 + 内核栈）
	// OverheadLimit 是开销告警阈值：占单核的比例。
	OverheadLimit = 0.05
)

// Overhead 估算一个探针在给定事件频率（次/秒，按入口计）下占用单核 CPU 的比例。
func Overhead(p Probe, rate float64, stacks bool) float64 {
	cost := costKernelEvent
	if p.EntryPoint.IsUser() {
		cost = costUserEvent
	}
	if stacks {
		cost += costStack
	}
	if p.Exit != "" { // 出口探针每次也要触发，不抓栈
		if p.ExitPoint.IsUser() {
			cost += costUserEvent
		} else {
			cost += costKernelEvent
		}
	}
	return rate * cost / 1e6
}

// SuggestEvery 返回让 count 模式的开销降到阈值以下所需的 sampling.every。
func SuggestEvery(overhead float64) uint32 {
	if overhead <= OverheadLimit {
		return 1
	}
	return uint32(math.Ceil(overhead / OverheadLimit))
}
