package unwind

import (
	"bytes"
	"encoding/binary"
	"slices"
)

// CFAType is how a compact rule computes the CFA. BPF knows only these; anything else (DWARF
// expressions, other base registers) becomes CFAUnknown, where unwinding stops.
type CFAType uint8

const (
	CFAUnknown CFAType = iota // no rule: outside every FDE, or not expressible
	CFASP                     // CFA = SP + Off
	CFAFP                     // CFA = FP + Off (RBP on x86_64, x29 on arm64)
	CFAPLT                    // x86_64 PLT stubs: CFA = SP + Off + ((IP & 15) >= PLT ? 8 : 0)
	CFAEnd                    // the outermost frame (undefined return address, as in _start or thread entry)
)

// RAInLR is a special RAOff on arm64: the return address is still in the link register x30, usable
// only in the innermost frame.
const RAInLR = 0

// Entry is a compact rule that applies from PC on; addresses are ELF virtual addresses.
type Entry struct {
	PC     uint64
	CFA    CFAType
	PLT    uint8 // the CFAPLT threshold (11 for glibc's .plt, 10 for .plt.sec and the like)
	CFAOff int32
	FPOff  int16 // 0: the frame pointer is not saved (unchanged); otherwise saved at [CFA+FPOff]
	RAOff  int16 // the return address is saved at [CFA+RAOff]; RAInLR on arm64 means still in x30. Always -8 on x86_64
}

// Stats counts the kinds of rows seen while building a compact table.
type Stats struct {
	Rows        int // CFI rows
	Unsupported int // rows not expressible, recorded as CFAUnknown
}

// DWARF register numbers per architecture
const (
	x86RBP = 6
	x86RSP = 7
	x86RIP = 16

	arm64FP = 29
	arm64LR = 30
	arm64SP = 31
)

// Compact turns FDE rows into compact rules sorted by PC. Gaps between FDEs become CFAUnknown, and
// adjacent identical rules merge into one.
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
			return Entry{} // the x86_64 return address is always at CFA-8; BPF handles nothing else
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

// matchPLT recognizes the CFA expression of x86_64 PLT stubs:
//
//	DW_OP_breg7 (rsp) OFF; DW_OP_breg16 (rip) 0; DW_OP_lit15; DW_OP_and;
//	DW_OP_litN; DW_OP_ge; DW_OP_lit3; DW_OP_shl; DW_OP_plus
//
// meaning CFA = RSP + OFF + ((RIP & 15) >= N ? 8 : 0): the second half of a stub has pushed an argument.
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

// Lookup returns the rule covering pc (the table must be sorted by PC); false when pc precedes the first.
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
