package collector

import (
	"bufio"
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"

	"ufg/internal/unwind"
)

// Keep in sync with bpf/unwind.h.
const (
	unwindMaxMappings = 256
	ustackDWARF       = -2 // stack_key.user_stack_id: the stack is in ustacks
	unwindRefresh     = time.Second
)

// unwindEntry has the layout of struct ufg_unwind_entry in bpf/unwind.h (16 bytes).
type unwindEntry struct {
	PC      uint32
	CFAOff  int32
	FPOff   int16
	RAOff   int16
	CFAType uint8
	PLT     uint8
	Pad     uint16
}

// unwindMapping has the layout of struct ufg_unwind_mapping (32 bytes).
type unwindMapping struct {
	Start, End, Bias uint64
	TabStart, TabLen uint32
}

// unwindProc has the layout of struct ufg_unwind_proc.
type unwindProc struct {
	N   uint32
	Pad uint32
	M   [unwindMaxMappings]unwindMapping
}

// fileTable is where an ELF file's rules are in unwind_entries.
type fileTable struct {
	start, n uint32
	err      error // no .eh_frame or the like: walk this file by frame pointer
}

// unwinder keeps the BPF-side unwind rules of one target process: rules for all executable mappings
// at start, then regular checks for new mappings (dlopen) to add.
type unwinder struct {
	pid      uint32
	capacity uint32 // capacity of unwind_entries
	pending  []unwindEntry

	mu      sync.Mutex
	files   map[string]*fileTable // key: device:inode (each file is generated once)
	used    uint32                // entries used in unwind_entries
	mapsRaw []byte
	entries *ebpf.Map
	procs   *ebpf.Map
	stop    chan struct{}
	done    chan struct{}
	warn    func(string)
}

// execMapping is a file mapping in /proc/<pid>/maps.
type execMapping struct {
	start, end, offset uint64
	dev, inode         string
	path               string
}

func readExecMappings(raw []byte) []execMapping {
	var out []execMapping
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 6 || len(f[1]) < 3 || f[1][2] != 'x' || !strings.HasPrefix(f[5], "/") {
			continue
		}
		lo, hi, ok := strings.Cut(f[0], "-")
		if !ok {
			continue
		}
		start, err1 := strconv.ParseUint(lo, 16, 64)
		end, err2 := strconv.ParseUint(hi, 16, 64)
		off, err3 := strconv.ParseUint(f[2], 16, 64)
		if err1 != nil || err2 != nil || err3 != nil || f[4] == "0" {
			continue
		}
		out = append(out, execMapping{start: start, end: end, offset: off, dev: f[3], inode: f[4],
			path: strings.TrimSuffix(strings.Join(f[5:], " "), " (deleted)")})
	}
	slices.SortFunc(out, func(a, b execMapping) int {
		switch {
		case a.start < b.start:
			return -1
		case a.start > b.start:
			return 1
		}
		return 0
	})
	return out
}

// newUnwinder reads the target process's mappings and generates rules (not yet written to BPF). The
// capacity follows: the initial rules plus as many again (at least 256K) for libraries dlopened later.
func newUnwinder(pid uint32, warn func(string)) (*unwinder, error) {
	u := &unwinder{pid: pid, files: map[string]*fileTable{}, warn: warn}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, err
	}
	u.mapsRaw = raw
	for _, m := range readExecMappings(raw) {
		u.tableFor(m)
	}
	extra := max(uint32(len(u.pending)), 256<<10)
	u.capacity = uint32(len(u.pending)) + extra
	return u, nil
}

// tableFor returns the rules of the mapping's file, generating them into pending the first time.
func (u *unwinder) tableFor(m execMapping) *fileTable {
	key := m.dev + ":" + m.inode
	if t, ok := u.files[key]; ok {
		return t
	}
	t := &fileTable{}
	u.files[key] = t
	f, err := elf.Open(fmt.Sprintf("/proc/%d/root%s", u.pid, m.path))
	if err != nil {
		t.err = err
		return t
	}
	defer f.Close()
	fdes, arch, err := unwind.ReadFDEs(f)
	if len(fdes) == 0 {
		if err == nil {
			err = errors.New("no FDEs")
		}
		t.err = err
		return t
	}
	tab, _ := unwind.Compact(fdes, arch)
	if len(tab) == 0 || tab[len(tab)-1].PC > 0xffffffff {
		t.err = errors.New("addresses above 4GiB")
		return t
	}
	t.start = u.used + uint32(len(u.pending))
	t.n = uint32(len(tab))
	for _, e := range tab {
		u.pending = append(u.pending, unwindEntry{PC: uint32(e.PC), CFAOff: e.CFAOff, FPOff: e.FPOff, RAOff: e.RAOff,
			CFAType: uint8(e.CFA), PLT: e.PLT})
	}
	return t
}

// biasOf returns the load bias of a mapping: ELF virtual address = runtime address - bias.
func biasOf(pid uint32, m execMapping) (uint64, bool) {
	f, err := elf.Open(fmt.Sprintf("/proc/%d/root%s", pid, m.path))
	if err != nil {
		return 0, false
	}
	defer f.Close()
	for _, p := range f.Progs {
		// the mapping covers file offsets [offset, offset+length); segment file offsets need not be page
		// aligned (lld often puts code at 0x800 and the like, and the kernel maps from the rounded-down
		// offset); as long as the two file ranges overlap, the conversion is the same
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && p.Off < m.offset+(m.end-m.start) && m.offset < p.Off+p.Filesz {
			return m.start - m.offset + p.Off - p.Vaddr, true
		}
	}
	return 0, false
}

// sizeSpec sizes the unwind maps in the spec by capacity and turns on dwarf_unwind.
func (u *unwinder) sizeSpec(spec *ebpf.CollectionSpec, vars map[string]any) {
	if ms, ok := spec.Maps["unwind_entries"]; ok {
		ms.MaxEntries = u.capacity
	}
	vars["dwarf_unwind"] = true
}

// start writes the rules into the loaded maps and starts checking for new mappings regularly.
func (u *unwinder) start(coll *ebpf.Collection) error {
	u.entries, u.procs = coll.Maps["unwind_entries"], coll.Maps["unwind_procs"]
	if u.entries == nil || u.procs == nil {
		return errors.New("BPF object has no unwind maps")
	}
	u.mu.Lock()
	err := u.flush()
	u.mu.Unlock()
	if err != nil {
		return err
	}
	u.stop, u.done = make(chan struct{}), make(chan struct{})
	go u.loop()
	return nil
}

// flush writes the pending rules and the current mapping table. The caller holds u.mu.
func (u *unwinder) flush() error {
	if n := uint32(len(u.pending)); n > 0 {
		if u.used+n > u.capacity {
			u.pending = nil
			return fmt.Errorf("unwind table full (%d entries)", u.capacity)
		}
		keys := make([]uint32, n)
		for i := range keys {
			keys[i] = u.used + uint32(i)
		}
		if _, err := u.entries.BatchUpdate(keys, u.pending, nil); err != nil {
			// older kernels have no batch API: write one by one
			for i, k := range keys {
				if err := u.entries.Update(k, u.pending[i], ebpf.UpdateAny); err != nil {
					return fmt.Errorf("write unwind entries: %w", err)
				}
			}
		}
		u.used += n
		u.pending = nil
	}
	var p unwindProc
	for _, m := range readExecMappings(u.mapsRaw) {
		if p.N == unwindMaxMappings {
			if u.warn != nil {
				u.warn(fmt.Sprintf("process %d has more than %d executable mappings; the rest are unwound with frame pointers", u.pid, unwindMaxMappings))
			}
			break
		}
		t := u.files[m.dev+":"+m.inode]
		um := unwindMapping{Start: m.start, End: m.end}
		if t != nil && t.err == nil {
			if bias, ok := biasOf(u.pid, m); ok {
				um.Bias, um.TabStart, um.TabLen = bias, t.start, t.n
			}
		}
		p.M[p.N] = um
		p.N++
	}
	return u.procs.Update(u.pid, &p, ebpf.UpdateAny)
}

func (u *unwinder) loop() {
	defer close(u.done)
	t := time.NewTicker(unwindRefresh)
	defer t.Stop()
	for {
		select {
		case <-u.stop:
			return
		case <-t.C:
		}
		raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", u.pid))
		if err != nil {
			return // the process has exited
		}
		u.mu.Lock()
		if !bytes.Equal(raw, u.mapsRaw) {
			u.mapsRaw = raw
			for _, m := range readExecMappings(raw) {
				u.tableFor(m)
			}
			if err := u.flush(); err != nil && u.warn != nil {
				u.warn("unwind: " + err.Error())
			}
		}
		u.mu.Unlock()
	}
}

func (u *unwinder) close() {
	if u != nil && u.stop != nil {
		close(u.stop)
		<-u.done
		u.stop = nil
	}
}

// ustack reads a stack unwound by .eh_frame from ustacks (leaf first).
func (s *bpfSession) ustack(hash uint64) []uint64 {
	if st, ok := s.ustacks[hash]; ok {
		return st
	}
	var buf [maxStackDepth]uint64
	var st []uint64
	if m, err := s.bpfMap("ustacks"); err == nil && m.Lookup(hash, &buf) == nil {
		n := 0
		for n < len(buf) && buf[n] != 0 {
			n++
		}
		st = append([]uint64(nil), buf[:n]...)
	}
	s.ustacks[hash] = st
	return st
}

// setupUnwinder generates unwind rules for the target process with --unwind dwarf; nil otherwise.
func setupUnwinder(o Options) (*unwinder, error) {
	switch o.Unwind {
	case "", UnwindFP:
		return nil, nil
	case UnwindDWARF:
	default:
		return nil, fmt.Errorf("unknown unwind mode %q (want %s or %s)", o.Unwind, UnwindFP, UnwindDWARF)
	}
	if !o.UserStacks {
		return nil, nil
	}
	pid := o.PID
	if pid == 0 && o.TID != 0 {
		pid = tgidOf(o.TID)
	}
	if pid == 0 {
		return nil, errors.New("--unwind dwarf needs a target process (-p or -t)")
	}
	if err := features.HaveProgramHelper(ebpf.Kprobe, asm.FnLoop); err != nil {
		return nil, fmt.Errorf("--unwind dwarf needs bpf_loop (Linux 5.17+): %w", err)
	}
	return newUnwinder(pid, func(msg string) { fmt.Fprintln(os.Stderr, "ufg: warning:", msg) })
}

// tgidOf returns the process id of a thread, or 0 if it cannot be read.
func tgidOf(tid uint32) uint32 {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", tid))
	if err != nil {
		return 0
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "Tgid:"); ok {
			n, _ := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
			return uint32(n)
		}
	}
	return 0
}
