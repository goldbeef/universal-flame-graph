// Package unwind 解析 ELF 中的调用帧信息（.eh_frame），生成 BPF 侧栈展开用的紧凑规则表。
//
// 没有帧指针的程序，仅靠帧指针回溯只能拿到一两层用户栈（DESIGN §7.3）。.eh_frame 是 C++ 异常
// 处理所需，几乎所有 ELF 都带着它，即使编译时去掉了帧指针。它为每段代码说明「当前帧的 CFA
// （调用前的栈指针）怎么算、返回地址与各寄存器保存在哪」。本包先把它解释成完整的 DWARF CFI
// 行表（Row），再按架构压缩成 BPF 能直接使用的规则（见 table.go）。
package unwind

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// RuleKind 是一个寄存器在某一行上的恢复规则（DWARF 5 §6.4.1）。
type RuleKind uint8

const (
	RuleUnset         RuleKind = iota // 未出现在 CFI 中：按架构默认（通常等同 same value）
	RuleUndefined                     // 值不可恢复；返回地址为 undefined 表示栈底
	RuleSameValue                     // 与内层帧相同
	RuleOffset                        // 保存在 [CFA+Off]
	RuleValOffset                     // 值就是 CFA+Off
	RuleRegister                      // 保存在寄存器 Reg 中
	RuleExpression                    // 保存在 [Expr 的结果]
	RuleValExpression                 // 值是 Expr 的结果
)

// Rule 是一个寄存器的恢复规则。
type Rule struct {
	Kind RuleKind
	Off  int64
	Reg  uint64
	Expr []byte
}

// CFARule 说明 CFA 怎么算：Expr 为空时是 Reg+Off，否则是 DWARF 表达式。
type CFARule struct {
	Reg  uint64
	Off  int64
	Expr []byte
}

// Row 是 CFI 表的一行：从 PC 起（直到下一行或 FDE 结束）适用的规则。
type Row struct {
	PC   uint64
	CFA  CFARule
	Regs map[uint64]Rule
}

// FDE 是一段连续代码 [Start, End) 的 CFI 表。
type FDE struct {
	Start, End uint64
	RAReg      uint64 // 返回地址所在的列（x86_64 为 16，arm64 为 30）
	Signal     bool   // 信号帧（CIE 增强串中的 S）
	Rows       []Row
}

type cie struct {
	codeAlign uint64
	dataAlign int64
	raReg     uint64
	fdeEnc    byte
	signal    bool
	zAug      bool // 增强串以 'z' 开头：FDE 带增强数据长度
	initial   []byte
}

// 指针编码（DW_EH_PE_*）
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

// ptr 读出一个按 enc 编码的指针；secAddr 是 .eh_frame 的装载地址（pcrel 相对于字段自身的地址）。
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
		// datarel / textrel / funcrel 在 x86_64 与 arm64 的 .eh_frame 中不会出现
		r.fail("unsupported pointer application %#x", enc&0x70)
	}
	if enc&peIndir != 0 {
		r.fail("indirect pointer encoding is not supported")
	}
	return v
}

// ParseEHFrame 解析 .eh_frame 节的内容。secAddr 是该节在 ELF 中的虚拟地址，
// 返回的地址都是 ELF 虚拟地址（未加装载偏移）。ptrSize 为 4 或 8。
func ParseEHFrame(data []byte, secAddr uint64, order binary.ByteOrder, ptrSize int) ([]FDE, error) {
	cies := map[int]*cie{}
	var fdes []FDE
	var errs []error
	for off := 0; off+4 <= len(data); {
		r := &reader{b: data, off: off, order: order}
		length := uint64(r.u32())
		if length == 0 { // 终止项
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
				r.ptr(enc&^peIndir, secAddr, ptrSize) // 个人例程地址：不需要，只跳过（间接位不影响长度）
			case 'L':
				r.u8()
			case 'S':
				c.signal = true
			case 'B', 'G':
				// AArch64 BTI / MTE 标记，没有数据
			default:
				// 不认识的增强：长度已知，整体跳过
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
	if c.zAug { // 'z' 增强的 CIE：FDE 带增强数据（LSDA 指针等），只跳过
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
