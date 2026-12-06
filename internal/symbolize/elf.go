package symbolize

import (
	"debug/elf"
	"sort"
)

// usym 是 ELF 中的一个函数符号。
type usym struct {
	addr, size uint64
	name       string
}

// elfFile 是一个已加载的 ELF 文件的符号表与可加载段。
type elfFile struct {
	syms  []usym
	loads []elf.ProgHeader // PT_LOAD 段，用于把文件偏移换算成符号地址
	err   error
}

const sttGNUIFunc = elf.SymType(10) // STT_GNU_IFUNC：glibc 中 memcpy 等由此导出

// loadELF 读取 .symtab 与 .dynsym 中的函数符号。被 strip 的文件通常只剩 .dynsym。
func loadELF(path string) *elfFile {
	f, err := elf.Open(path)
	if err != nil {
		return &elfFile{err: err}
	}
	defer f.Close()

	ef := &elfFile{}
	add := func(syms []elf.Symbol) {
		for _, s := range syms {
			t := elf.ST_TYPE(s.Info)
			if (t != elf.STT_FUNC && t != sttGNUIFunc) || s.Value == 0 || s.Section == elf.SHN_UNDEF || s.Name == "" {
				continue
			}
			ef.syms = append(ef.syms, usym{addr: s.Value, size: s.Size, name: s.Name})
		}
	}
	if syms, err := f.Symbols(); err == nil {
		add(syms)
	}
	if syms, err := f.DynamicSymbols(); err == nil {
		add(syms)
	}
	ef.finish()
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD {
			ef.loads = append(ef.loads, p.ProgHeader)
		}
	}
	return ef
}

// finish 排序并去重：同一地址的多个别名只保留一个（优先保留带大小的）。
func (ef *elfFile) finish() {
	sort.SliceStable(ef.syms, func(i, j int) bool {
		if ef.syms[i].addr != ef.syms[j].addr {
			return ef.syms[i].addr < ef.syms[j].addr
		}
		return ef.syms[i].size > ef.syms[j].size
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

// fileOffsetToAddr 把文件偏移换算为 ELF 中的虚拟地址（符号表使用的地址）。
// 对 PIE 和共享库，运行时地址 = 加载基址 + 该地址；对非 PIE 程序两者相同。
func (ef *elfFile) fileOffsetToAddr(off uint64) uint64 {
	for _, p := range ef.loads {
		if off >= p.Off && off < p.Off+p.Filesz {
			return off - p.Off + p.Vaddr
		}
	}
	return off
}

// lookup 返回包含 addr 的函数名。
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
