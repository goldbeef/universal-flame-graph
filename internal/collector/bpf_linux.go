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

	"ufg/internal/lua"
	"ufg/internal/profile"
	"ufg/internal/symbolize"
)

const maxStackDepth = 127 // MAX_STACK_DEPTH in bpf/common.h

// countsPerStack is the ratio of the aggregation map size to the stack table size.
const countsPerStack = 4

// stackKey has the layout of struct stack_key in bpf/common.h.
type stackKey struct {
	TGID        uint32
	TID         uint32
	UserStackID int32
	KernStackID int32
	Comm        [16]byte // thread name
	PComm       [16]byte // process name
	UserLR      uint64   // user-space link register, see insertLeafCaller
	UserHash    uint64   // when UserStackID is ustackDWARF: the key of the stack in ustacks
	LuaHash     uint64   // the Lua call chain in lua_stacks (see bpf/lua.h); 0: none
}

func (k *stackKey) comm() string  { return cString(k.Comm[:]) }
func (k *stackKey) pcomm() string { return cString(k.PComm[:]) }

// cString cuts at the first NUL.
func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// bpfSession holds the BPF objects, links and read caches of one recording.
type bpfSession struct {
	coll    *ebpf.Collection
	links   []link.Link
	perfFDs []int
	stacks  map[int32][]uint64
	ustacks map[uint64][]uint64 // user stacks unwound by .eh_frame (keyed by the hash of the whole stack)
	unw     *unwinder           // --unwind dwarf: the unwind rules of the target process
	comm    string              // --comm, see commFrames
	lua     *luaTracker         // Lua interpreters (nil without user stacks)
	// extra are objects loaded separately that share coll's maps (one per probe in the probe collector,
	// see bpf/probe.bpf.c).
	extra []*ebpf.Collection
}

// commonVars returns the .rodata parameters shared by all programs in bpf/common.h.
func commonVars(o Options) map[string]any {
	return map[string]any{
		"targ_tgid":     o.PID,
		"targ_more":     len(o.MorePIDs) > 0,
		"targ_tid":      o.TID,
		"user_stacks":   o.UserStacks,
		"kernel_stacks": o.KernelStacks,
		"include_idle":  o.IncludeIdle,
		"lua_enabled":   o.UserStacks,
	}
}

// schedVars adds the blocking filters of the scheduler programs to commonVars.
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

// load sets the .rodata parameters, sizes the stack table and loads the BPF objects.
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
	if err := fillTargets(coll, o); err != nil {
		s.close()
		return nil, err
	}
	if unw != nil {
		if err := unw.start(coll); err != nil {
			s.close()
			return nil, err
		}
	}
	s.lua = startLua(coll, o)
	return s, nil
}

// fillTargets puts the processes of -p after the first (targ_tgid) into targ_tgids.
func fillTargets(coll *ebpf.Collection, o Options) error {
	if len(o.MorePIDs) == 0 {
		return nil
	}
	m := coll.Maps["targ_tgids"]
	if m == nil {
		return errors.New("BPF object has no targ_tgids map")
	}
	for _, pid := range o.MorePIDs {
		if err := m.Put(pid, uint8(1)); err != nil {
			return fmt.Errorf("targ_tgids: %w", err)
		}
	}
	return nil
}

// loadShared loads another object, replacing its maps with s.coll's maps of the same name, so the
// results land in one place.
func (s *bpfSession) loadShared(spec *ebpf.CollectionSpec, vars map[string]any, o Options) (*ebpf.Collection, error) {
	repl := map[string]*ebpf.Map{}
	for name := range spec.Maps {
		if m, ok := s.coll.Maps[name]; ok && !strings.HasPrefix(name, ".") { // .rodata and the like stay separate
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
		// aggregation keys refer to stack ids, and there are usually more keys than stacks (one stack for
		// several threads or wakers)
		if ms, ok := spec.Maps["counts"]; ok {
			ms.MaxEntries = countsPerStack * o.StackStorage
		}
	}
	// Kernels before 5.11 charge BPF memory to RLIMIT_MEMLOCK; on newer kernels this is a no-op.
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock limit: %w", err)
	}
	for name, val := range vars {
		vs, ok := spec.Variables[name]
		if !ok {
			continue // variables the program does not use are dropped by the compiler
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

// attachTracing attaches tp_btf / fentry programs.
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

// openPerfEvents opens a perf event on every online CPU and attaches the BPF program.
func (s *bpfSession) openPerfEvents(name string, attr unix.PerfEventAttr) error {
	prog, err := s.program(name)
	if err != nil {
		return err
	}
	return s.openPerfEventsProg(prog, attr)
}

// openPerfEventsProg is openPerfEvents for a program that may come from a collection loadShared loaded.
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

// stop detaches everything; the maps stay readable.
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
	s.lua.close() // a last pass names the Lua functions of the final samples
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

// stack reads a stack from the stack table, leaf first; nil for id < 0 or a failed read.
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

// lostReasons follow the order of enum ufg_err in bpf/common.h.
var lostReasons = []string{"stack_collision", "counts_full", "start_full"}

// unwindStopReasons follow the order of UNW_* in bpf/unwind.h.
var unwindStopReasons = []string{"end", "max_depth", "no_rule", "lr_not_leaf", "read_ra", "read_fp", "fp_step", "bad_cfa"}

// unwindStats records why --unwind dwarf stopped in meta (keys unwind.<reason>).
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

// lost sums the loss counters in errors (a per-CPU array) and records non-zero ones in meta (keys
// lost.<reason>).
func (s *bpfSession) lost(meta map[string]string) uint64 {
	s.unwindStats(meta) // not losses, but also read at the end of recording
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

// frames expands a thread and its stacks into frames from root to leaf:
// process ; thread ; user[n-1] … user[0] ; kern[m-1] … kern[0] (the root per --comm, see commFrames)
func (s *bpfSession) frames(sym symbolize.Symbolizer, k *stackKey) []profile.Frame {
	raw := s.stack(k.UserStackID)
	if k.UserStackID == ustackDWARF {
		// unwound by .eh_frame; BPF records UserLR only when the innermost frame has no rule (JIT code etc.)
		raw = s.ustack(k.UserHash)
	}
	user := insertLeafCaller(raw, k.UserLR, func(ip uint64) profile.Frame { return sym.User(k.TGID, ip) })
	kern := dropRepeatedLeaf(s.stack(k.KernStackID))
	out := make([]profile.Frame, 0, 2+len(user)+len(kern))
	out = append(out, commFrames(s.comm, k.pcomm(), k.comm())...)
	for i := len(user) - 1; i >= 0; i-- {
		out = append(out, sym.User(k.TGID, user[i]))
	}
	if groups := s.lua.groups(k.LuaHash); groups != nil {
		n := len(commFrames(s.comm, k.pcomm(), k.comm()))
		out = append(out[:n:n], lua.Splice(out[n:], isLuaExecute, groups)...)
	}
	start := len(out)
	for i := len(kern) - 1; i >= 0; i-- {
		out = append(out, sym.Kernel(kern[i]))
	}
	return append(out[:start], trimTracingLeaf(out[start:])...)
}

// stackCounts reads a counts map keyed by stack_key, multiplying values by scale.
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

// countsPIDs returns the tgids seen in a counts map (keyed by stack_key).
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
