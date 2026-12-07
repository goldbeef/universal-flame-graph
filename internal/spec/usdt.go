package spec

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
)

// USDTProbe 是 ELF 文件中的一个 USDT 探针位置（systemtap 的 .note.stapsdt 格式）。
// 同一个 provider:name 可以出现在多个位置（宏被展开或内联到多处），每处一条。
type USDTProbe struct {
	Provider string
	Name     string
	Addr     uint64 // 探针所在指令的虚拟地址（已按 .stapsdt.base 校正）
	Offset   uint64 // Addr 在文件中的偏移，uprobe 挂在这里
	// Semaphore 是信号量的虚拟地址，0 表示没有。有信号量的探针，程序只在它非零时才执行
	// 探针处的代码；挂载时由内核把它加一（uprobe 的 ref_ctr_offset）。
	Semaphore       uint64
	SemaphoreOffset uint64 // 信号量在文件中的偏移
	Args            string // 参数描述，例如 "-4@%edi 8@-16(%rbp)"；arg 模式尚未支持
}

// ID 返回 provider:name。
func (p USDTProbe) ID() string { return p.Provider + ":" + p.Name }

const (
	stapsdtNoteType  = 3
	stapsdtNoteOwner = "stapsdt"
)

// USDTProbes 读取 ELF 文件中的全部 USDT 探针，按 provider、name、地址排序。没有探针时返回空。
func USDTProbes(path string) ([]USDTProbe, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sec := f.Section(".note.stapsdt")
	if sec == nil {
		return nil, nil
	}
	data, err := sec.Data()
	if err != nil {
		return nil, err
	}
	// 被 prelink 等工具移动过时，探针地址要按 .stapsdt.base 的实际位置校正（与 libbpf 一致）。
	var baseAddr uint64
	haveBase := false
	if b := f.Section(".stapsdt.base"); b != nil {
		baseAddr, haveBase = b.Addr, true
	}
	word := 8
	if f.Class == elf.ELFCLASS32 {
		word = 4
	}
	bo := f.ByteOrder

	var probes []USDTProbe
	for len(data) >= 12 {
		namesz, descsz, typ := bo.Uint32(data), bo.Uint32(data[4:]), bo.Uint32(data[8:])
		data = data[12:]
		nameEnd, descEnd := align4(namesz), align4(namesz)+align4(descsz)
		if uint64(len(data)) < uint64(descEnd) {
			return nil, errors.New(".note.stapsdt: truncated note")
		}
		name := string(bytes.TrimRight(data[:namesz], "\x00"))
		desc := data[nameEnd : nameEnd+descsz]
		data = data[descEnd:]
		if typ != stapsdtNoteType || name != stapsdtNoteOwner {
			continue
		}
		p, err := parseStapsdtDesc(desc, word, bo)
		if err != nil {
			return nil, fmt.Errorf(".note.stapsdt: %w", err)
		}
		if haveBase {
			p.Addr += baseAddr - p.base
		}
		if p.Offset, err = segmentOffset(f, p.Addr); err != nil {
			return nil, fmt.Errorf("probe %s: %w", p.ID(), err)
		}
		if p.Semaphore != 0 {
			if p.SemaphoreOffset, err = sectionOffset(f, p.Semaphore); err != nil {
				return nil, fmt.Errorf("probe %s semaphore: %w", p.ID(), err)
			}
		}
		probes = append(probes, p.USDTProbe)
	}
	sort.Slice(probes, func(i, j int) bool {
		a, b := probes[i], probes[j]
		if a.Provider != b.Provider {
			return a.Provider < b.Provider
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Addr < b.Addr
	})
	return probes, nil
}

type stapsdtNote struct {
	USDTProbe
	base uint64 // 链接时 .stapsdt.base 的地址
}

// parseStapsdtDesc 解析 note 的描述部分：pc、base、semaphore 三个地址，随后是
// provider、name、args 三个以 NUL 结尾的字符串。
func parseStapsdtDesc(desc []byte, word int, bo binary.ByteOrder) (stapsdtNote, error) {
	if len(desc) < 3*word {
		return stapsdtNote{}, errors.New("short descriptor")
	}
	addr := func(i int) uint64 {
		if word == 4 {
			return uint64(bo.Uint32(desc[i*4:]))
		}
		return bo.Uint64(desc[i*8:])
	}
	var n stapsdtNote
	n.Addr, n.base, n.Semaphore = addr(0), addr(1), addr(2)
	strs := bytes.SplitN(desc[3*word:], []byte{0}, 4)
	if len(strs) < 3 || len(strs[0]) == 0 || len(strs[1]) == 0 {
		return stapsdtNote{}, errors.New("missing provider or name")
	}
	n.Provider, n.Name, n.Args = string(strs[0]), string(strs[1]), string(strs[2])
	return n, nil
}

func align4(n uint32) uint32 { return (n + 3) &^ 3 }

// segmentOffset 把可执行段中的虚拟地址换算成文件偏移。
func segmentOffset(f *elf.File, addr uint64) (uint64, error) {
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && p.Vaddr <= addr && addr < p.Vaddr+p.Filesz {
			return addr - p.Vaddr + p.Off, nil
		}
	}
	return 0, fmt.Errorf("address %#x is not in an executable segment", addr)
}

// sectionOffset 把虚拟地址换算成所在节的文件偏移（信号量位于 .probes 节，与 libbpf 一致）。
func sectionOffset(f *elf.File, addr uint64) (uint64, error) {
	for _, s := range f.Sections {
		if s.Type != elf.SHT_NOBITS && s.Addr != 0 && s.Addr <= addr && addr < s.Addr+s.Size {
			return addr - s.Addr + s.Offset, nil
		}
	}
	return 0, fmt.Errorf("address %#x is not in a section with file contents", addr)
}

// FindUSDT 返回 path 中 provider:name 的全部位置；找不到时的错误附带相近的探针名。
func FindUSDT(path, provider, name string) ([]USDTProbe, error) {
	all, err := USDTProbes(path)
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, fmt.Errorf("%s has no USDT probes (no .note.stapsdt section)", path)
	}
	var sites []USDTProbe
	ids := map[string]bool{}
	for _, p := range all {
		ids[p.ID()] = true
		if p.Provider == provider && p.Name == name {
			sites = append(sites, p)
		}
	}
	if len(sites) == 0 {
		names := make([]string, 0, len(ids))
		for id := range ids {
			names = append(names, id)
		}
		sort.Strings(names)
		hint := suggest(names, provider+":"+name, name)
		if hint == "" { // 名字对不上时，列出同一 provider 的探针
			hint = suggest(names, provider+":"+name, provider+":")
		}
		return nil, fmt.Errorf("no USDT probe %s:%s in %s%s", provider, name, path, hint)
	}
	return sites, nil
}
