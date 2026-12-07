package unwind

import (
	"debug/elf"
	"errors"
	"fmt"
)

// Arch is the architecture unwind rules are for.
type Arch uint8

const (
	ArchUnknown Arch = iota
	ArchX86_64
	ArchARM64
)

func (a Arch) String() string {
	switch a {
	case ArchX86_64:
		return "x86_64"
	case ArchARM64:
		return "arm64"
	}
	return "unknown"
}

// ErrNoEHFrame means the ELF file has no .eh_frame section.
var ErrNoEHFrame = errors.New("no .eh_frame section")

// ReadFDEs reads the .eh_frame of an ELF file. When some entries fail to parse, it returns the rest
// along with the error.
func ReadFDEs(f *elf.File) ([]FDE, Arch, error) {
	var arch Arch
	switch f.Machine {
	case elf.EM_X86_64:
		arch = ArchX86_64
	case elf.EM_AARCH64:
		arch = ArchARM64
	default:
		return nil, ArchUnknown, fmt.Errorf("unsupported machine %v", f.Machine)
	}
	sec := f.Section(".eh_frame")
	if sec == nil || sec.Type == elf.SHT_NOBITS {
		return nil, arch, ErrNoEHFrame
	}
	data, err := sec.Data()
	if err != nil {
		return nil, arch, err
	}
	ptrSize := 8
	if f.Class == elf.ELFCLASS32 {
		ptrSize = 4
	}
	fdes, err := ParseEHFrame(data, sec.Addr, f.ByteOrder, ptrSize)
	return fdes, arch, err
}
