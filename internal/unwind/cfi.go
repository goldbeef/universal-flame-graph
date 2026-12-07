// Package unwind parses the call frame information (.eh_frame) of ELF files into compact rule tables
// for stack unwinding in BPF.
//
// For programs without frame pointers, a frame-pointer walk gets only one or two user frames (DESIGN
// §7.3). C++ exception handling needs .eh_frame, so almost every ELF file has it even without frame
// pointers. For each range of code it says how to compute the CFA (the stack pointer before the call)
// and where the return address and registers are saved. This package interprets it into full DWARF
// CFI rows (Row), then compresses them per architecture into rules BPF can use directly (table.go).
package unwind

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// RuleKind is how a register is recovered in a row (DWARF 5 §6.4.1).
type RuleKind uint8

const (
	RuleUnset         RuleKind = iota // not in the CFI: the architecture default (usually same value)
	RuleUndefined                     // not recoverable; an undefined return address marks the stack bottom
	RuleSameValue                     // same as in the inner frame
	RuleOffset                        // saved at [CFA+Off]
	RuleValOffset                     // the value is CFA+Off
	RuleRegister                      // saved in register Reg
	RuleExpression                    // saved at [the result of Expr]
	RuleValExpression                 // the value is the result of Expr
)

// Rule is how a register is recovered.
type Rule struct {
	Kind RuleKind
	Off  int64
	Reg  uint64
	Expr []byte
}

// CFARule says how to compute the CFA: Reg+Off when Expr is empty, otherwise a DWARF expression.
type CFARule struct {
	Reg  uint64
	Off  int64
	Expr []byte
}

// Row is a row of the CFI table: the rules from PC on (until the next row or the end of the FDE).
type Row struct {
	PC   uint64
	CFA  CFARule
	Regs map[uint64]Rule
}

// FDE is the CFI table of a contiguous range of code [Start, End).
type FDE struct {
	Start, End uint64
	RAReg      uint64 // the column of the return address (16 on x86_64, 30 on arm64)
	Signal     bool   // a signal frame (S in the CIE augmentation string)
	Rows       []Row
}

type cie struct {
	codeAlign uint64
	dataAlign int64
	raReg     uint64
	fdeEnc    byte
	signal    bool
	zAug      bool // the augmentation string starts with 'z': FDEs carry an augmentation data length
	initial   []byte
}

// Pointer encodings (DW_EH_PE_*)
const (
	peAbsptr  = 0x00
	peUleb128 = 0x01
	peUdata2  = 0x02
	peUdata4  = 0x03
	peUdata8  = 0x04
	peSleb128 = 0x09
	peSdata2  = 0x0a
	peSdata4  = 0x0b
	peSdata8  = 0x0c
	pePcrel   = 0x10
	peDatarel = 0x30
	peIndir   = 0x80
	peOmit    = 0xff
)

type reader struct {
	b     []byte
	off   int
	order binary.ByteOrder
	err   error
}

func (r *reader) fail(format string, a ...any) {
	if r.err == nil {
		r.err = fmt.Errorf(format, a...)
	}
}

func (r *reader) need(n int) bool {
	if r.err != nil {
		return false
	}
	if n < 0 || r.off+n > len(r.b) {
		r.fail("truncated at offset %#x", r.off)
		return false
	}
	return true
}

func (r *reader) u8() byte {
	if !r.need(1) {
		return 0
	}
	v := r.b[r.off]
	r.off++
	return v
}

func (r *reader) u16() uint16 {
	if !r.need(2) {
		return 0
	}
	v := r.order.Uint16(r.b[r.off:])
	r.off += 2
	return v
}

func (r *reader) u32() uint32 {
	if !r.need(4) {
		return 0
	}
	v := r.order.Uint32(r.b[r.off:])
	r.off += 4
	return v
}

func (r *reader) u64() uint64 {
	if !r.need(8) {
		return 0
	}
	v := r.order.Uint64(r.b[r.off:])
	r.off += 8
	return v
}

func (r *reader) uleb() uint64 {
	var v uint64
	var shift uint
	for {
		b := r.u8()
		if r.err != nil {
			return 0
		}
		if shift < 64 {
			v |= uint64(b&0x7f) << shift
		}
		shift += 7
		if b&0x80 == 0 {
			return v
		}
	}
}

func (r *reader) sleb() int64 {
	var v int64
	var shift uint
	var b byte
	for {
		b = r.u8()
		if r.err != nil {
			return 0
		}
		if shift < 64 {
			v |= int64(b&0x7f) << shift
		}
		shift += 7
		if b&0x80 == 0 {
			break
		}
	}
	if shift < 64 && b&0x40 != 0 {
		v |= -1 << shift
	}
	return v
}

func (r *reader) bytes(n uint64) []byte {
	if n > uint64(len(r.b)) || !r.need(int(n)) {
		r.fail("block of %d bytes runs past the end", n)
		return nil
	}
	v := r.b[r.off : r.off+int(n)]
	r.off += int(n)
	return v
}

// ptr reads a pointer encoded per enc; secAddr is the load address of .eh_frame (pcrel is relative to
// the field's own address).
func (r *reader) ptr(enc byte, secAddr uint64, ptrSize int) uint64 {
	if enc == peOmit {
		return 0
	}
	fieldAddr := secAddr + uint64(r.off)
	var v uint64
	switch enc & 0x0f {
	case peAbsptr:
		if ptrSize == 4 {
			v = uint64(r.u32())
		} else {
			v = r.u64()
		}
	case peUleb128:
		v = r.uleb()
	case peUdata2:
		v = uint64(r.u16())
	case peUdata4:
		v = uint64(r.u32())
	case peUdata8:
		v = r.u64()
	case peSleb128:
		v = uint64(r.sleb())
	case peSdata2:
		v = uint64(int64(int16(r.u16())))
	case peSdata4:
		v = uint64(int64(int32(r.u32())))
	case peSdata8:
		v = r.u64()
	default:
		r.fail("unsupported pointer encoding %#x", enc)
		return 0
	}
	switch enc & 0x70 {
	case 0:
	case pePcrel:
		v += fieldAddr
	default:
		// datarel / textrel / funcrel do not occur in .eh_frame on x86_64 and arm64
		r.fail("unsupported pointer application %#x", enc&0x70)
	}
	if enc&peIndir != 0 {
		r.fail("indirect pointer encoding is not supported")
	}
	return v
}

// ParseEHFrame parses the content of an .eh_frame section. secAddr is the section's ELF virtual
// address; returned addresses are ELF virtual addresses (without the load bias). ptrSize is 4 or 8.
func ParseEHFrame(data []byte, secAddr uint64, order binary.ByteOrder, ptrSize int) ([]FDE, error) {
	cies := map[int]*cie{}
	var fdes []FDE
	var errs []error
	for off := 0; off+4 <= len(data); {
		r := &reader{b: data, off: off, order: order}
		length := uint64(r.u32())
		if length == 0 { // terminator
			break
		}
		hdr := 4
		if length == 0xffffffff {
			length = r.u64()
			hdr = 12
		}
		start := off + hdr
		end := start + int(length)
		if length > uint64(len(data)) || end > len(data) {
			return fdes, fmt.Errorf("entry at %#x: length %#x runs past the section", off, length)
		}
		idPos := r.off
		var id uint64
		if hdr == 12 {
			id = r.u64()
		} else {
			id = uint64(r.u32())
		}
		er := &reader{b: data[:end], off: r.off, order: order}
		if id == 0 {
			c, err := parseCIE(er, secAddr, ptrSize)
			if err != nil {
				errs = append(errs, fmt.Errorf("CIE at %#x: %w", off, err))
			} else {
				cies[off] = c
			}
		} else {
			ciePos := idPos - int(id)
			c, ok := cies[ciePos]
			if !ok {
				errs = append(errs, fmt.Errorf("FDE at %#x: no CIE at %#x", off, ciePos))
			} else if f, err := parseFDE(er, c, secAddr, ptrSize); err != nil {
				errs = append(errs, fmt.Errorf("FDE at %#x: %w", off, err))
			} else if f.End > f.Start {
				fdes = append(fdes, f)
			}
		}
		off = end
	}
	return fdes, errors.Join(errs...)
}

func parseCIE(r *reader, secAddr uint64, ptrSize int) (*cie, error) {
	c := &cie{fdeEnc: peAbsptr}
	version := r.u8()
	if version != 1 && version != 3 && version != 4 {
		return nil, fmt.Errorf("unsupported CIE version %d", version)
	}
	var aug []byte
	for {
		b := r.u8()
		if b == 0 || r.err != nil {
			break
		}
		aug = append(aug, b)
	}
	if len(aug) >= 2 && aug[0] == 'e' && aug[1] == 'h' {
		r.ptr(peAbsptr, secAddr, ptrSize)
		aug = aug[2:]
	}
	if version == 4 {
		r.u8() // address_size
		r.u8() // segment_selector_size
	}
	c.codeAlign = r.uleb()
	c.dataAlign = r.sleb()
	if version == 1 {
		c.raReg = uint64(r.u8())
	} else {
		c.raReg = r.uleb()
	}
	if len(aug) > 0 && aug[0] == 'z' {
		c.zAug = true
		n := r.uleb()
		augEnd := r.off + int(n)
		for _, a := range aug[1:] {
			switch a {
			case 'R':
				c.fdeEnc = r.u8()
			case 'P':
				enc := r.u8()
				r.ptr(enc&^peIndir, secAddr, ptrSize) // personality routine: not needed, skip it (the indirect bit does not change the length)
			case 'L':
				r.u8()
			case 'S':
				c.signal = true
			case 'B', 'G':
				// AArch64 BTI / MTE markers, no data
			default:
				// unknown augmentation: the length is known, skip it all
				r.off = augEnd
			}
		}
		if r.err == nil {
			r.off = augEnd
		}
	} else if len(aug) > 0 {
		return nil, fmt.Errorf("unsupported augmentation %q", aug)
	}
	if r.err != nil {
		return nil, r.err
	}
	c.initial = r.b[r.off:]
	return c, nil
}

func parseFDE(r *reader, c *cie, secAddr uint64, ptrSize int) (FDE, error) {
	start := r.ptr(c.fdeEnc, secAddr, ptrSize)
	n := r.ptr(c.fdeEnc&0x0f, secAddr, ptrSize)
	f := FDE{Start: start, End: start + n, RAReg: c.raReg, Signal: c.signal}
	if c.zAug { // a 'z' CIE: the FDE carries augmentation data (LSDA pointer etc.); skip it
		l := r.uleb()
		r.bytes(l)
	}
	if r.err != nil {
		return f, r.err
	}
	rows, err := execute(c, f.Start, f.End, r.b[r.off:], r.order, secAddr+uint64(r.off), ptrSize)
	f.Rows = rows
	return f, err
}
