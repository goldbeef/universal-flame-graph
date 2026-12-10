// Package symbolize turns instruction addresses into function names.
//
// Kernel addresses use /proc/kallsyms; user addresses find their ELF file through /proc/<pid>/maps,
// then .symtab / .dynsym; stripped files get debug files by build-id / .gnu_debuglink; C++ / Rust
// symbols are demangled per Demangle. JIT code in anonymous mappings uses /tmp/perf-<pid>.map
// (perfmap.go).
package symbolize

import (
	"fmt"
	"os"
	"path"
	"strings"
	"sync"

	"ufg/internal/profile"
)

// Symbolizer turns stack addresses into frames. Implementations must handle unresolvable addresses safely.
type Symbolizer interface {
	Kernel(ip uint64) profile.Frame
	User(tgid uint32, ip uint64) profile.Frame
}

// Default is a symbolizer based on /proc. The zero value works (without kernel symbols). Safe for
// concurrent use.
type Default struct {
	Kallsyms  *Kallsyms
	ProcRoot  string   // "/proc" by default; tests can replace it
	DebugDirs []string // debug file roots, DefaultDebugDirs by default; see debuginfo.go
	Demangle  string   // DemangleShort (the default, also when empty) | DemangleFull | DemangleNone; see demangle.go

	mu    sync.Mutex
	procs map[uint32]*procInfo
	files map[string]*elfFile
	cache map[userKey]profile.Frame
}

type procInfo struct {
	maps     []mapping
	err      error
	reloaded bool // reread maps at most once on a miss (for dlopen)
	jit      *perfMap
}

type userKey struct {
	tgid uint32
	ip   uint64
}

// NewDefault creates a symbolizer and loads /proc/kallsyms. Without kallsyms the symbolizer still
// works, printing kernel addresses in hex, and the error is returned for the caller to report.
func NewDefault() (*Default, error) {
	d := &Default{}
	k, err := LoadKallsyms()
	if err != nil {
		return d, fmt.Errorf("kernel symbols unavailable: %w", err)
	}
	d.Kallsyms = k
	return d, nil
}

// Kernel implements Symbolizer.
func (d *Default) Kernel(ip uint64) profile.Frame {
	if d.Kallsyms != nil {
		if name, ok := d.Kallsyms.Lookup(ip); ok {
			return profile.Frame{Name: name, Kind: profile.KindKernel}
		}
	}
	return profile.Frame{Name: fmt.Sprintf("0x%x", ip), Kind: profile.KindKernel}
}

// User implements Symbolizer.
func (d *Default) User(tgid uint32, ip uint64) profile.Frame {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := userKey{tgid, ip}
	if f, ok := d.cache[key]; ok {
		return f
	}
	f := d.resolve(tgid, ip)
	if d.cache == nil {
		d.cache = map[userKey]profile.Frame{}
	}
	d.cache[key] = f
	return f
}

// Prefetch reads a process's mappings and loads its ELF symbol tables, so it can still be symbolized
// after it exits.
func (d *Default) Prefetch(tgid uint32) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.proc(tgid)
}

var unknown = profile.Frame{Name: "[unknown]", Kind: profile.KindUnknown}

func (d *Default) resolve(tgid uint32, ip uint64) profile.Frame {
	p := d.proc(tgid)
	m := findMapping(p.maps, ip)
	if m == nil && !p.reloaded {
		p.reloaded = true
		if fresh := d.loadProc(tgid); fresh.err == nil {
			p.maps = fresh.maps
			m = findMapping(p.maps, ip)
		}
	}
	switch {
	case m == nil || m.path == "" || strings.HasPrefix(m.path, "[anon") || m.memfd():
		// anonymous mappings (including [anon:name]) usually hold JIT code, and so do memfd mappings:
		// .NET 7+ maps its code twice from a memfd (/memfd:doublemapper), writable and executable
		if name, ok := d.jitLookup(tgid, p, ip); ok {
			return profile.Frame{Name: d.demangle(name), Kind: profile.KindJIT}
		}
		if m != nil && m.special() {
			return profile.Frame{Name: m.path, Kind: profile.KindUser}
		}
		return unknown
	case m.special():
		return profile.Frame{Name: m.path, Kind: profile.KindUser}
	}
	module := "[" + path.Base(m.path) + "]"
	if m.file == nil || m.file.err != nil {
		return profile.Frame{Name: module, Kind: profile.KindUnknown}
	}
	addr := m.file.fileOffsetToAddr(ip - m.start + m.offset)
	if name, ok := m.file.lookup(addr); ok {
		return profile.Frame{Name: d.demangle(name), Kind: profile.KindUser}
	}
	return profile.Frame{Name: module, Kind: profile.KindUnknown}
}

func (d *Default) demangle(name string) string {
	mode := d.Demangle
	if mode == "" {
		mode = DemangleShort
	}
	return demangleName(name, mode)
}

// jitLookup looks up ip in the process's perf map, rereading it on a miss when the file has grown (or
// did not exist before): JIT runtimes keep appending new code. Results are cached by (tgid, ip), so
// each address triggers at most one check.
func (d *Default) jitLookup(tgid uint32, p *procInfo, ip uint64) (string, bool) {
	if p.jit != nil {
		if name, ok := p.jit.lookup(ip); ok {
			return name, true
		}
		if !p.jit.stale() {
			return "", false
		}
	}
	if pm := loadPerfMap(d.procRoot(), tgid); pm != nil {
		p.jit = pm
		return pm.lookup(ip)
	}
	return "", false
}

func (d *Default) procRoot() string {
	if d.ProcRoot != "" {
		return d.ProcRoot
	}
	return "/proc"
}

// proc returns a process's info, loading it on first use. The caller holds d.mu.
func (d *Default) proc(tgid uint32) *procInfo {
	if p, ok := d.procs[tgid]; ok {
		return p
	}
	p := d.loadProc(tgid)
	if p.err == nil {
		p.jit = loadPerfMap(d.procRoot(), tgid) // read it while prefetching: after exit a container's file is gone
	}
	if d.procs == nil {
		d.procs = map[uint32]*procInfo{}
	}
	d.procs[tgid] = p
	return p
}

func (d *Default) loadProc(tgid uint32) *procInfo {
	root := d.procRoot()
	data, err := os.ReadFile(fmt.Sprintf("%s/%d/maps", root, tgid))
	if err != nil {
		return &procInfo{err: err}
	}
	p := &procInfo{maps: parseMaps(data)}
	for i := range p.maps {
		m := &p.maps[i]
		if m.path != "" && !m.special() {
			m.file = d.openFile(tgid, m)
		}
	}
	return p
}

// openFile finds and loads the ELF file of a mapping, cached by (device, inode). It tries in turn:
//  1. /proc/<pid>/map_files/<start>-<end>: works for deleted files and files in containers (needs root)
//  2. /proc/<pid>/root/<path>: through the process's mount namespace
//  3. <path>: the file of that name on the host
func (d *Default) openFile(tgid uint32, m *mapping) *elfFile {
	root := d.procRoot()
	candidates := []string{
		fmt.Sprintf("%s/%d/map_files/%x-%x", root, tgid, m.start, m.end),
		fmt.Sprintf("%s/%d/root%s", root, tgid, m.path),
	}
	if !m.deleted {
		candidates = append(candidates, m.path)
	}
	for _, c := range candidates {
		fi, err := os.Stat(c)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		id := fileID(c, fi)
		if f, ok := d.files[id]; ok {
			return f
		}
		f := loadELF(c)
		if f.err != nil {
			continue
		}
		if !f.hasSymtab {
			d.attachDebug(tgid, m, c, f)
		}
		if d.files == nil {
			d.files = map[string]*elfFile{}
		}
		d.files[id] = f
		return f
	}
	return nil
}

// attachDebug finds the debug file of a stripped file and merges its symbol table.
func (d *Default) attachDebug(tgid uint32, m *mapping, self string, f *elfFile) {
	if len(f.buildID) == 0 && f.debugLink == nil {
		return
	}
	dirs := d.DebugDirs
	if dirs == nil {
		dirs = DefaultDebugDirs
	}
	prefixes := []string{fmt.Sprintf("%s/%d/root", d.procRoot(), tgid), ""}
	if p := findDebugFile(m.path, self, f.buildID, f.debugLink, dirs, prefixes); p != "" {
		f.mergeDebug(p)
	}
}
