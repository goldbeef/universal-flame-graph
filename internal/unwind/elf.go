package unwind

import (
	"debug/elf"
	"errors"
	"fmt"
)

// Arch 是展开规则适用的架构。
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

// ErrNoEHFrame 表示 ELF 中没有 .eh_frame 节。
var ErrNoEHFrame = errors.New("no .eh_frame section")

// ReadFDEs 读出 ELF 的 .eh_frame。部分条目解析失败时仍返回其余条目，同时返回错误。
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
