package unwind

import (
	"bytes"
	"encoding/binary"
	"slices"
)

// CFAType 是紧凑规则中 CFA 的算法。BPF 侧只认这几种；其余（DWARF 表达式、以别的寄存器为基准）
// 记为 CFAUnknown，展开到这里就停下。
type CFAType uint8

const (
	CFAUnknown CFAType = iota // 无规则：不在任何 FDE 内，或规则无法表达
	CFASP                     // CFA = SP + Off
	CFAFP                     // CFA = FP + Off（x86_64 的 RBP，arm64 的 x29）
	CFAPLT                    // x86_64 PLT 桩：CFA = SP + Off + ((IP & 15) >= PLT ? 8 : 0)
	CFAEnd                    // 最外层帧（返回地址为 undefined，如 _start、线程入口）
)

// RAInLR 是 arm64 上 RAOff 的特殊值：返回地址仍在链接寄存器 x30 中，只在最内层帧可用。
const RAInLR = 0

// Entry 是从 PC 起适用的一条紧凑规则，地址为 ELF 虚拟地址。
type Entry struct {
	PC     uint64
	CFA    CFAType
	PLT    uint8 // CFAPLT 的阈值（glibc 的 .plt 为 11，.plt.sec 等为 10）
	CFAOff int32
	FPOff  int16 // 0：帧指针寄存器未保存（值不变）；否则保存在 [CFA+FPOff]
	RAOff  int16 // 返回地址保存在 [CFA+RAOff]；arm64 上 RAInLR 表示仍在 x30。x86_64 恒为 -8
}

// Stats 统计生成紧凑表时各类行的数量。
type Stats struct {
	Rows        int // CFI 行数
	Unsupported int // 无法表达、记为 CFAUnknown 的行
}

// 各架构的 DWARF 寄存器号
const (
	x86RBP = 6
	x86RSP = 7
	x86RIP = 16

	arm64FP = 29
	arm64LR = 30
	arm64SP = 31
)

// Compact 把 FDE 行表转换成按 PC 排序的紧凑规则。FDE 之间的空隙记为 CFAUnknown，
// 相邻且相同的规则合并成一条。
func Compact(fdes []FDE, arch Arch) ([]Entry, Stats) {
	fdes = slices.Clone(fdes)
	slices.SortFunc(fdes, func(a, b FDE) int {
		switch {
		case a.Start < b.Start:
			return -1
		case a.Start > b.Start:
			return 1
		}
		return 0
	})
	var st Stats
	var out []Entry
	add := func(e Entry) {
		if n := len(out); n > 0 {
			last := &out[n-1]
			if last.PC == e.PC {
				*last = e
				return
			}
			if sameRule(*last, e) {
				return
			}
		}
		out = append(out, e)
	}
	var prevEnd uint64
	for i, f := range fdes {
		if i > 0 && f.Start > prevEnd {
			add(Entry{PC: prevEnd, CFA: CFAUnknown})
		}
		for _, r := range f.Rows {
			st.Rows++
			e := convert(r, f, arch)
			e.PC = r.PC
			if e.CFA == CFAUnknown {
				st.Unsupported++
			}
			add(e)
		}
		if f.End > prevEnd {
			prevEnd = f.End
		}
	}
	if len(fdes) > 0 {
		add(Entry{PC: prevEnd, CFA: CFAUnknown})
	}
	return out, st
}

func sameRule(a, b Entry) bool {
	a.PC, b.PC = 0, 0
	return a == b
}

func convert(r Row, f FDE, arch Arch) Entry {
	var sp, fp, ra uint64
	switch arch {
	case ArchX86_64:
		sp, fp, ra = x86RSP, x86RBP, x86RIP
	case ArchARM64:
		sp, fp, ra = arm64SP, arm64FP, arm64LR
	default:
		return Entry{}
	}
	if f.RAReg != ra {
		return Entry{}
	}
	var e Entry
	raRule := r.Regs[ra]
	if raRule.Kind == RuleUndefined {
		return Entry{CFA: CFAEnd}
	}
	switch {
	case r.CFA.Expr != nil:
		if arch != ArchX86_64 {
			return Entry{}
		}
		off, plt, ok := matchPLT(r.CFA.Expr)
		if !ok {
			return Entry{}
		}
		e.CFA, e.CFAOff, e.PLT = CFAPLT, off, plt
	case r.CFA.Reg == sp:
		e.CFA = CFASP
	case r.CFA.Reg == fp:
		e.CFA = CFAFP
	default:
		return Entry{}
	}
	if e.CFA != CFAPLT {
		if r.CFA.Off != int64(int32(r.CFA.Off)) {
			return Entry{}
		}
		e.CFAOff = int32(r.CFA.Off)
	}
	switch raRule.Kind {
	case RuleOffset:
		if !fits16(raRule.Off) {
			return Entry{}
		}
		e.RAOff = int16(raRule.Off)
		if arch == ArchX86_64 && e.RAOff != -8 {
			return Entry{} // x86_64 的返回地址总在 CFA-8；别的写法 BPF 侧不处理
		}
	case RuleUnset, RuleSameValue:
		if arch != ArchARM64 {
			return Entry{}
		}
		e.RAOff = RAInLR
	default:
		return Entry{}
	}
	switch fpRule := r.Regs[fp]; fpRule.Kind {
	case RuleUnset, RuleSameValue:
	case RuleOffset:
		if !fits16(fpRule.Off) || fpRule.Off == 0 {
			return Entry{}
		}
		e.FPOff = int16(fpRule.Off)
	default:
		return Entry{}
	}
	return e
}

func fits16(v int64) bool { return v == int64(int16(v)) }

// matchPLT 识别 x86_64 PLT 桩的 CFA 表达式：
//
//	DW_OP_breg7 (rsp) OFF; DW_OP_breg16 (rip) 0; DW_OP_lit15; DW_OP_and;
//	DW_OP_litN; DW_OP_ge; DW_OP_lit3; DW_OP_shl; DW_OP_plus
//
// 含义是 CFA = RSP + OFF + ((RIP & 15) >= N ? 8 : 0)：桩的后半段已经压入了一个参数。
func matchPLT(expr []byte) (off int32, plt uint8, ok bool) {
	const (
		opBreg7  = 0x77
		opBreg16 = 0x80
		opLit0   = 0x30
		opAnd    = 0x1a
		opGe     = 0x2a
		opShl    = 0x24
		opPlus   = 0x22
	)
	r := &reader{b: expr, order: binary.LittleEndian}
	if r.u8() != opBreg7 {
		return 0, 0, false
	}
	o := r.sleb()
	if r.u8() != opBreg16 || r.sleb() != 0 || r.u8() != opLit0+15 || r.u8() != opAnd {
		return 0, 0, false
	}
	n := r.u8()
	if n < opLit0 || n > opLit0+31 {
		return 0, 0, false
	}
	rest := r.bytes(4)
	if r.err != nil || !bytes.Equal(rest, []byte{opGe, opLit0 + 3, opShl, opPlus}) || r.off != len(expr) {
		return 0, 0, false
	}
	if o != int64(int32(o)) {
		return 0, 0, false
	}
	return int32(o), n - opLit0, true
}

// Lookup 返回覆盖 pc 的规则（表须按 PC 升序）；pc 落在第一条之前时返回 false。
func Lookup(table []Entry, pc uint64) (Entry, bool) {
	i, found := slices.BinarySearchFunc(table, pc, func(e Entry, pc uint64) int {
		switch {
		case e.PC < pc:
			return -1
		case e.PC > pc:
			return 1
		}
		return 0
	})
	if found {
		return table[i], true
	}
	if i == 0 {
		return Entry{}, false
	}
	return table[i-1], true
}
