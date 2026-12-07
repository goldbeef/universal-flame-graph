package symbolize

import (
	"debug/elf"
	"sort"
	"strings"
)

// usym is a function symbol in an ELF file.
type usym struct {
	addr, size uint64
	name       string
	bind       elf.SymBind
}

// elfFile is the symbol table and loadable segments of a loaded ELF file.
type elfFile struct {
	syms  []usym
	loads []elf.ProgHeader // PT_LOAD segments, to convert file offsets to symbol addresses
	err   error

	hasSymtab bool       // the file has its own .symtab; otherwise look for a separate debug file
	buildID   []byte     // .note.gnu.build-id
	debugLink *debugLink // .gnu_debuglink
	debugFile string     // path of the debug file merged in, if any
}

const sttGNUIFunc = elf.SymType(10) // STT_GNU_IFUNC: how glibc exports memcpy and the like

// loadELF reads the function symbols in .symtab and .dynsym. Stripped files usually only have .dynsym.
func loadELF(path string) *elfFile {
	f, err := elf.Open(path)
	if err != nil {
		return &elfFile{err: err}
	}
	defer f.Close()

	ef := &elfFile{buildID: readBuildID(f), debugLink: readDebugLink(f)}
	if syms, err := f.Symbols(); err == nil && len(syms) > 0 {
		ef.hasSymtab = true
		ef.add(syms)
	}
	if syms, err := f.DynamicSymbols(); err == nil {
		ef.add(syms)
	}
	ef.finish()
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD {
			ef.loads = append(ef.loads, p.ProgHeader)
		}
	}
	return ef
}

func (ef *elfFile) add(syms []elf.Symbol) {
	for _, s := range syms {
		t := elf.ST_TYPE(s.Info)
		if (t != elf.STT_FUNC && t != sttGNUIFunc) || s.Value == 0 || s.Section == elf.SHN_UNDEF || s.Name == "" {
			continue
		}
		ef.syms = append(ef.syms, usym{addr: s.Value, size: s.Size, name: s.Name, bind: elf.ST_BIND(s.Info)})
	}
}

// mergeDebug merges a debug file's .symtab into the symbol table. The debug file has the same virtual
// addresses as the original; loadable segments still come from the original (code is NOBITS in the
// debug file).
func (ef *elfFile) mergeDebug(p string) bool {
	f, err := elf.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	syms, err := f.Symbols()
	if err != nil || len(syms) == 0 {
		return false
	}
	ef.add(syms)
	ef.finish()
	ef.debugFile = p
	return true
}

// finish sorts by address and keeps one of several aliases at the same address (see betterAlias).
func (ef *elfFile) finish() {
	sort.Slice(ef.syms, func(i, j int) bool {
		a, b := &ef.syms[i], &ef.syms[j]
		if a.addr != b.addr {
			return a.addr < b.addr
		}
		return betterAlias(a, b)
	})
	out := ef.syms[:0]
	for i, s := range ef.syms {
		if i > 0 && s.addr == ef.syms[i-1].addr {
			continue
		}
		out = append(out, s)
	}
	ef.syms = out
}

// internalAliasPrefixes are the prefixes of glibc's local aliases for calls inside the library
// (__GI_ = glibc internal, __EI_ = exported internal). Symbols with them always have a proper name too.
var internalAliasPrefixes = []string{"__GI_", "__EI_"}

func isInternalAlias(name string) bool {
	for _, p := range internalAliasPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func bindRank(b elf.SymBind) int {
	switch b {
	case elf.STB_GLOBAL:
		return 0
	case elf.STB_WEAK:
		return 1
	}
	return 2
}

// betterAlias reports whether a is a better display name than b at the same address, preferring the
// name users write in code and search for.
// In order:
//  1. with a size (it matters for accurate address lookup);
//  2. not a glibc internal alias (__GI_ / __EI_);
//  3. fewer leading underscores: read over __libc_read, pthread_mutex_lock over __pthread_mutex_lock;
//  4. binding GLOBAL > WEAK > LOCAL;
//  5. shorter names, then lexical order, so the result does not depend on reading order.
//
// Rule 3 comes before 4: glibc's read is WEAK and __libc_read GLOBAL, and users know the former.
func betterAlias(a, b *usym) bool {
	if (a.size > 0) != (b.size > 0) {
		return a.size > 0
	}
	if ia, ib := isInternalAlias(a.name), isInternalAlias(b.name); ia != ib {
		return !ia
	}
	if ua, ub := leadingUnderscores(a.name), leadingUnderscores(b.name); ua != ub {
		return ua < ub
	}
	if ra, rb := bindRank(a.bind), bindRank(b.bind); ra != rb {
		return ra < rb
	}
	if len(a.name) != len(b.name) {
		return len(a.name) < len(b.name)
	}
	return a.name < b.name
}

func leadingUnderscores(name string) int {
	return len(name) - len(strings.TrimLeft(name, "_"))
}

// fileOffsetToAddr converts a file offset to an ELF virtual address (as used by the symbol table).
// For PIE and shared libraries, runtime address = load base + this address; for non-PIE they are equal.
func (ef *elfFile) fileOffsetToAddr(off uint64) uint64 {
	for _, p := range ef.loads {
		if off >= p.Off && off < p.Off+p.Filesz {
			return off - p.Off + p.Vaddr
		}
	}
	return off
}

// lookup returns the function containing addr.
func (ef *elfFile) lookup(addr uint64) (string, bool) {
	i := sort.Search(len(ef.syms), func(i int) bool { return ef.syms[i].addr > addr })
	if i == 0 {
		return "", false
	}
	s := ef.syms[i-1]
	if s.size > 0 && addr >= s.addr+s.size {
		return "", false
	}
	return s.name, true
}
