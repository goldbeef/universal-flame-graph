// Package symbolize 把指令地址翻译为函数名。
//
// 内核地址用 /proc/kallsyms；用户态地址通过 /proc/<pid>/maps 找到所属 ELF，
// 再查 .symtab / .dynsym；被 strip 的文件按 build-id / .gnu_debuglink 查找调试文件；
// C++ / Rust 符号按 Demangle 还原。匿名映射中的 JIT 代码查 /tmp/perf-<pid>.map（perfmap.go）。
package symbolize

import (
	"fmt"
	"os"
	"path"
	"strings"
	"sync"

	"ufg/internal/profile"
)

// Symbolizer 把栈中的地址转换为帧。实现必须能安全地处理无法解析的地址。
type Symbolizer interface {
	Kernel(ip uint64) profile.Frame
	User(tgid uint32, ip uint64) profile.Frame
}

// Default 是基于 /proc 的符号化器。零值可用（此时不解析内核符号）。并发安全。
type Default struct {
	Kallsyms  *Kallsyms
	ProcRoot  string   // 默认 "/proc"，测试时可替换
	DebugDirs []string // 调试文件根目录，默认 DefaultDebugDirs；见 debuginfo.go
	Demangle  string   // DemangleShort（默认，空值等同）| DemangleFull | DemangleNone；见 demangle.go

	mu    sync.Mutex
	procs map[uint32]*procInfo
	files map[string]*elfFile
	cache map[userKey]profile.Frame
}

type procInfo struct {
	maps     []mapping
	err      error
	reloaded bool // 地址未命中时最多重新读取一次 maps（应对 dlopen）
	jit      *perfMap
}

type userKey struct {
	tgid uint32
	ip   uint64
}

// NewDefault 创建符号化器并加载 /proc/kallsyms。kallsyms 不可用时返回的符号化器仍然可用，
// 内核地址以十六进制输出，错误一并返回供调用方提示。
func NewDefault() (*Default, error) {
	d := &Default{}
	k, err := LoadKallsyms()
	if err != nil {
		return d, fmt.Errorf("kernel symbols unavailable: %w", err)
	}
	d.Kallsyms = k
	return d, nil
}

// Kernel 实现 Symbolizer。
func (d *Default) Kernel(ip uint64) profile.Frame {
	if d.Kallsyms != nil {
		if name, ok := d.Kallsyms.Lookup(ip); ok {
			return profile.Frame{Name: name, Kind: profile.KindKernel}
		}
	}
	return profile.Frame{Name: fmt.Sprintf("0x%x", ip), Kind: profile.KindKernel}
}

// User 实现 Symbolizer。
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

// Prefetch 读取进程的映射并加载其 ELF 符号表，使进程退出后仍能符号化。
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
	case m == nil || m.path == "" || strings.HasPrefix(m.path, "[anon"):
		// 匿名映射（含 [anon:名字]）里通常是 JIT 代码。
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

// jitLookup 在进程的 perf map 中查找 ip。未命中且文件已更新（或此前不存在）时重新读取：
// JIT 运行时会持续追加新编译的代码。结果按 (tgid, ip) 缓存，因此每个地址最多触发一次检查。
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

// proc 返回进程信息，首次访问时加载。调用方须持有 d.mu。
func (d *Default) proc(tgid uint32) *procInfo {
	if p, ok := d.procs[tgid]; ok {
		return p
	}
	p := d.loadProc(tgid)
	if p.err == nil {
		p.jit = loadPerfMap(d.procRoot(), tgid) // 预取时一并读取，进程退出后容器内的文件就读不到了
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

// openFile 定位并加载映射对应的 ELF，按 (设备, inode) 缓存。依次尝试：
//  1. /proc/<pid>/map_files/<start>-<end>：对已删除的文件、容器内文件都有效（需 root）
//  2. /proc/<pid>/root/<path>：进入进程的挂载命名空间
//  3. <path>：宿主机上的同名文件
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

// attachDebug 为被 strip 的文件查找调试文件并合并其符号表。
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
