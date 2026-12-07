//go:build linux

package collector

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"strconv"
	"strings"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"ufg/internal/profile"
	"ufg/internal/symbolize"
)

const maxStackDepth = 127 // 与 bpf/common.h 的 MAX_STACK_DEPTH 一致

// countsPerStack 是聚合 map 容量与栈表容量之比。
const countsPerStack = 4

// stackKey 与 bpf/common.h 中的 struct stack_key 布局一致。
type stackKey struct {
	TGID        uint32
	TID         uint32
	UserStackID int32
	KernStackID int32
	Comm        [16]byte // 线程名
	PComm       [16]byte // 进程名
	UserLR      uint64   // 用户态链接寄存器，见 insertLeafCaller
	UserHash    uint64   // UserStackID 为 ustackDWARF 时：栈在 ustacks 中的键
}

func (k *stackKey) comm() string  { return cString(k.Comm[:]) }
func (k *stackKey) pcomm() string { return cString(k.PComm[:]) }

// cString 截取到第一个 NUL 为止。
func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// bpfSession 持有一次采集用到的 BPF 对象、挂载点和读取时的缓存。
type bpfSession struct {
	coll    *ebpf.Collection
	links   []link.Link
	perfFDs []int
	stacks  map[int32][]uint64
	ustacks map[uint64][]uint64 // .eh_frame 展开的用户栈（键为整条栈的哈希）
	unw     *unwinder           // --unwind dwarf：目标进程的展开规则
	comm    string              // --comm，见 commFrames
	// extra 是共用 coll 的 map、另行加载的 object（probe 采集器每个探针一份，见 bpf/probe.bpf.c）。
	extra []*ebpf.Collection
}

// commonVars 返回 bpf/common.h 中所有程序共享的 .rodata 参数。
func commonVars(o Options) map[string]any {
	return map[string]any{
		"targ_tgid":     o.PID,
		"targ_tid":      o.TID,
		"user_stacks":   o.UserStacks,
		"kernel_stacks": o.KernelStacks,
		"include_idle":  o.IncludeIdle,
	}
}

// schedVars 在 commonVars 基础上加入调度类程序的阻塞过滤参数。
func schedVars(o Options) map[string]any {
	v := commonVars(o)
	maxNS := uint64(math.MaxUint64)
	if o.MaxBlock > 0 {
		maxNS = uint64(o.MaxBlock)
	}
	v["state_mask"] = o.StateMask
	v["min_block_ns"] = uint64(o.MinBlock)
	v["max_block_ns"] = maxNS
	return v
}

// load 写入 .rodata 参数、调整栈表容量并加载 BPF 对象。
func load(spec *ebpf.CollectionSpec, vars map[string]any, o Options) (*bpfSession, error) {
	if err := ValidComm(o.Comm); err != nil {
		return nil, err
	}
	unw, err := setupUnwinder(o)
	if err != nil {
		return nil, err
	}
	coll, err := loadCollection(spec, vars, o, nil, unw)
	if err != nil {
		return nil, err
	}
	s := &bpfSession{coll: coll, stacks: map[int32][]uint64{}, ustacks: map[uint64][]uint64{}, comm: o.Comm, unw: unw}
	if unw != nil {
		if err := unw.start(coll); err != nil {
			s.close()
			return nil, err
		}
	}
	return s, nil
}

// loadShared 再加载一份 object，其中与 s.coll 同名的 map 换成 s.coll 的，结果汇总到同一处。
func (s *bpfSession) loadShared(spec *ebpf.CollectionSpec, vars map[string]any, o Options) (*ebpf.Collection, error) {
	repl := map[string]*ebpf.Map{}
	for name := range spec.Maps {
		if m, ok := s.coll.Maps[name]; ok && !strings.HasPrefix(name, ".") { // .rodata 等各自保留
			repl[name] = m
		}
	}
	coll, err := loadCollection(spec, vars, o, repl, s.unw)
	if err != nil {
		return nil, err
	}
	s.extra = append(s.extra, coll)
	return coll, nil
}

func loadCollection(spec *ebpf.CollectionSpec, vars map[string]any, o Options, repl map[string]*ebpf.Map, unw *unwinder) (*ebpf.Collection, error) {
	if unw != nil {
		vars = maps.Clone(vars)
		unw.sizeSpec(spec, vars)
	}
	if o.StackStorage > 0 {
		for _, name := range []string{"stacks", "ustacks"} {
			if ms, ok := spec.Maps[name]; ok {
				ms.MaxEntries = o.StackStorage
			}
		}
		// 聚合 map 的 key 引用栈 id，不同的 key 通常多于不同的栈（同一栈对应多个线程或唤醒者）。
		if ms, ok := spec.Maps["counts"]; ok {
			ms.MaxEntries = countsPerStack * o.StackStorage
		}
	}
	// 5.11 以前的内核用 RLIMIT_MEMLOCK 计算 BPF 内存，新内核上这是空操作。
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock limit: %w", err)
	}
	for name, val := range vars {
		vs, ok := spec.Variables[name]
		if !ok {
			continue // 未被该程序使用的变量会被编译器丢弃
		}
		if err := vs.Set(val); err != nil {
			return nil, fmt.Errorf("set %s: %w", name, err)
		}
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{MapReplacements: repl})
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("BPF verifier rejected the program: %+v", ve)
		}
		if errors.Is(err, os.ErrPermission) || errors.Is(err, unix.EPERM) {
			return nil, fmt.Errorf("%w (run as root, or grant CAP_BPF and CAP_PERFMON)", err)
		}
		return nil, err
	}
	return coll, nil
}

func (s *bpfSession) program(name string) (*ebpf.Program, error) {
	p, ok := s.coll.Programs[name]
	if !ok {
		return nil, fmt.Errorf("BPF program %q not found", name)
	}
	return p, nil
}

func (s *bpfSession) bpfMap(name string) (*ebpf.Map, error) {
	m, ok := s.coll.Maps[name]
	if !ok {
		return nil, fmt.Errorf("BPF map %q not found", name)
	}
	return m, nil
}

// attachTracing 挂载 tp_btf / fentry 类程序。
func (s *bpfSession) attachTracing(name string) error {
	prog, err := s.program(name)
	if err != nil {
		return err
	}
	l, err := link.AttachTracing(link.TracingOptions{Program: prog})
	if err != nil {
		return fmt.Errorf("attach %s: %w", name, err)
	}
	s.links = append(s.links, l)
	return nil
}

// openPerfEvents 在每个在线 CPU 上打开 perf 事件并挂上 BPF 程序。
func (s *bpfSession) openPerfEvents(name string, attr unix.PerfEventAttr) error {
	prog, err := s.program(name)
	if err != nil {
		return err
	}
	return s.openPerfEventsProg(prog, attr)
}

// openPerfEventsProg 同 openPerfEvents，程序可以来自 loadShared 加载的集合。
func (s *bpfSession) openPerfEventsProg(prog *ebpf.Program, attr unix.PerfEventAttr) error {
	data, err := os.ReadFile("/sys/devices/system/cpu/online")
	if err != nil {
		return err
	}
	cpus, err := parseCPUList(string(data))
	if err != nil {
		return err
	}
	attr.Size = uint32(unsafe.Sizeof(attr))
	attr.Bits |= unix.PerfBitDisabled
	for _, cpu := range cpus {
		fd, err := unix.PerfEventOpen(&attr, -1, cpu, -1, unix.PERF_FLAG_FD_CLOEXEC)
		if err != nil {
			return fmt.Errorf("perf_event_open on cpu %d: %w", cpu, err)
		}
		s.perfFDs = append(s.perfFDs, fd)
		if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_SET_BPF, prog.FD()); err != nil {
			return fmt.Errorf("attach BPF to perf event on cpu %d: %w", cpu, err)
		}
		if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_ENABLE, 0); err != nil {
			return fmt.Errorf("enable perf event on cpu %d: %w", cpu, err)
		}
	}
	return nil
}

// stop 卸载所有挂载点，map 保持可读。
func (s *bpfSession) stop() error {
	var errs []error
	for _, fd := range s.perfFDs {
		unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_DISABLE, 0)
		if err := unix.Close(fd); err != nil {
			errs = append(errs, err)
		}
	}
	s.perfFDs = nil
	for _, l := range s.links {
		if err := l.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	s.links = nil
	return errors.Join(errs...)
}

func (s *bpfSession) close() error {
	if s == nil {
		return nil
	}
	err := s.stop()
	s.unw.close()
	for _, c := range s.extra {
		c.Close()
	}
	s.extra = nil
	if s.coll != nil {
		s.coll.Close()
		s.coll = nil
	}
	return err
}

// stack 读取栈表中的一条栈，结果以叶子为首；id < 0 或读取失败返回 nil。
func (s *bpfSession) stack(id int32) []uint64 {
	if id < 0 {
		return nil
	}
	if st, ok := s.stacks[id]; ok {
		return st
	}
	var buf [maxStackDepth]uint64
	var st []uint64
	if m, err := s.bpfMap("stacks"); err == nil && m.Lookup(uint32(id), &buf) == nil {
		n := 0
		for n < len(buf) && buf[n] != 0 {
			n++
		}
		st = append([]uint64(nil), buf[:n]...)
	}
	s.stacks[id] = st
	return st
}

// lostReasons 与 bpf/common.h 中 enum ufg_err 的顺序一致。
var lostReasons = []string{"stack_collision", "counts_full", "start_full"}

// unwindStopReasons 与 bpf/unwind.h 中 UNW_* 的顺序一致。
var unwindStopReasons = []string{"end", "max_depth", "no_rule", "lr_not_leaf", "read_ra", "read_fp", "fp_step", "bad_cfa"}

// unwindStats 把 --unwind dwarf 的停止原因写进 meta（键为 unwind.<原因>）。
func (s *bpfSession) unwindStats(meta map[string]string) {
	if s.unw == nil {
		return
	}
	m, err := s.bpfMap("unwind_stats")
	if err != nil {
		return
	}
	for i := uint32(0); i < uint32(len(unwindStopReasons)); i++ {
		var perCPU []uint64
		if m.Lookup(i, &perCPU) != nil {
			continue
		}
		var n uint64
		for _, v := range perCPU {
			n += v
		}
		if n > 0 {
			meta["unwind."+unwindStopReasons[i]] = strconv.FormatUint(n, 10)
		}
	}
}

// lost 汇总 errors（per-CPU 数组）中的丢失计数，并把非零的分类写入 meta（键为 lost.<原因>）。
func (s *bpfSession) lost(meta map[string]string) uint64 {
	s.unwindStats(meta) // 不是丢失，但同样在采集结束时读出
	m, err := s.bpfMap("errors")
	if err != nil {
		return 0
	}
	var total uint64
	for i := uint32(0); i < m.MaxEntries(); i++ {
		var perCPU []uint64
		if m.Lookup(i, &perCPU) != nil {
			continue
		}
		var n uint64
		for _, v := range perCPU {
			n += v
		}
		if n > 0 && int(i) < len(lostReasons) {
			meta["lost."+lostReasons[i]] = strconv.FormatUint(n, 10)
		}
		total += n
	}
	return total
}

// frames 把一段「线程 + 栈」展开为根 → 叶的帧序列：
// 进程名 ; 线程名 ; user[n-1] … user[0] ; kern[m-1] … kern[0]（根部按 --comm，见 commFrames）
func (s *bpfSession) frames(sym symbolize.Symbolizer, k *stackKey) []profile.Frame {
	raw := s.stack(k.UserStackID)
	if k.UserStackID == ustackDWARF {
		// 按 .eh_frame 展开；只有最内层帧没有规则（JIT 代码等）时 BPF 才记下 UserLR
		raw = s.ustack(k.UserHash)
	}
	user := insertLeafCaller(raw, k.UserLR, func(ip uint64) profile.Frame { return sym.User(k.TGID, ip) })
	kern := dropRepeatedLeaf(s.stack(k.KernStackID))
	out := make([]profile.Frame, 0, 2+len(user)+len(kern))
	out = append(out, commFrames(s.comm, k.pcomm(), k.comm())...)
	for i := len(user) - 1; i >= 0; i-- {
		out = append(out, sym.User(k.TGID, user[i]))
	}
	start := len(out)
	for i := len(kern) - 1; i >= 0; i-- {
		out = append(out, sym.Kernel(kern[i]))
	}
	return append(out[:start], trimTracingLeaf(out[start:])...)
}

// stackCounts 读取以 stack_key 为键的 counts map，value 乘以 scale。
func (s *bpfSession) stackCounts(sym symbolize.Symbolizer, scale uint64) ([]profile.Sample, error) {
	m, err := s.bpfMap("counts")
	if err != nil {
		return nil, err
	}
	var (
		k       stackKey
		v       uint64
		samples []profile.Sample
	)
	it := m.Iterate()
	for it.Next(&k, &v) {
		samples = append(samples, profile.Sample{Stack: s.frames(sym, &k), Value: v * scale})
	}
	return samples, it.Err()
}

// countsPIDs 返回 counts map（stack_key 为键）中出现过的 tgid。
func (s *bpfSession) countsPIDs() ([]uint32, error) {
	m, err := s.bpfMap("counts")
	if err != nil {
		return nil, err
	}
	seen := map[uint32]bool{}
	var k stackKey
	var v uint64
	it := m.Iterate()
	for it.Next(&k, &v) {
		seen[k.TGID] = true
	}
	pids := make([]uint32, 0, len(seen))
	for p := range seen {
		pids = append(pids, p)
	}
	return pids, it.Err()
}
