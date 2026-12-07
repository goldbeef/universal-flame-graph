package spec

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
)

// USDTProbe is one USDT probe location in an ELF file (systemtap's .note.stapsdt format).
// One provider:name may appear at several locations (the macro expanded or inlined in several
// places), one entry each.
type USDTProbe struct {
	Provider string
	Name     string
	Addr     uint64 // virtual address of the probe instruction (adjusted by .stapsdt.base)
	Offset   uint64 // file offset of Addr, where the uprobe attaches
	// Semaphore is the virtual address of the semaphore, 0 if none. With a semaphore, the program runs
	// the probe site code only while it is non-zero; the kernel increments it while attached (the
	// uprobe's ref_ctr_offset).
	Semaphore       uint64
	SemaphoreOffset uint64 // file offset of the semaphore
	Args            string // argument descriptions, e.g. "-4@%edi 8@-16(%rbp)"; arg mode is not supported yet
}

// ID returns provider:name.
func (p USDTProbe) ID() string { return p.Provider + ":" + p.Name }

const (
	stapsdtNoteType  = 3
	stapsdtNoteOwner = "stapsdt"
)

// USDTProbes reads all USDT probes of an ELF file, sorted by provider, name and address. Empty if none.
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
	// If prelink or the like moved the file, adjust probe addresses by where .stapsdt.base really is
	// (as libbpf does).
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
	base uint64 // address of .stapsdt.base at link time
}

// parseStapsdtDesc parses the descriptor of a note: three addresses (pc, base, semaphore), then
// three NUL-terminated strings (provider, name, args).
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

// segmentOffset converts a virtual address in an executable segment to a file offset.
func segmentOffset(f *elf.File, addr uint64) (uint64, error) {
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && p.Vaddr <= addr && addr < p.Vaddr+p.Filesz {
			return addr - p.Vaddr + p.Off, nil
		}
	}
	return 0, fmt.Errorf("address %#x is not in an executable segment", addr)
}

// sectionOffset converts a virtual address to a file offset by its section (semaphores live in
// .probes, as in libbpf).
func sectionOffset(f *elf.File, addr uint64) (uint64, error) {
	for _, s := range f.Sections {
		if s.Type != elf.SHT_NOBITS && s.Addr != 0 && s.Addr <= addr && addr < s.Addr+s.Size {
			return addr - s.Addr + s.Offset, nil
		}
	}
	return 0, fmt.Errorf("address %#x is not in a section with file contents", addr)
}

// FindUSDT returns all locations of provider:name in path; the error for no match suggests similar names.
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
		if hint == "" { // no similar name: list the probes of the same provider
			hint = suggest(names, provider+":"+name, provider+":")
		}
		return nil, fmt.Errorf("no USDT probe %s:%s in %s%s", provider, name, path, hint)
	}
	return sites, nil
}
