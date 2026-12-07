package unwind

import (
	"encoding/binary"
	"fmt"
	"maps"
)

// CFA 指令（DWARF 5 §6.4.2，以及 GNU / AArch64 扩展）
const (
	cfaAdvanceLoc       = 0x40 // 高两位
	cfaOffset           = 0x80
	cfaRestore          = 0xc0
	cfaNop              = 0x00
	cfaSetLoc           = 0x01
	cfaAdvanceLoc1      = 0x02
	cfaAdvanceLoc2      = 0x03
	cfaAdvanceLoc4      = 0x04
	cfaOffsetExt        = 0x05
	cfaRestoreExt       = 0x06
	cfaUndefined        = 0x07
	cfaSameValue        = 0x08
	cfaRegister         = 0x09
	cfaRememberState    = 0x0a
	cfaRestoreState     = 0x0b
	cfaDefCFA           = 0x0c
	cfaDefCFARegister   = 0x0d
	cfaDefCFAOffset     = 0x0e
	cfaDefCFAExpression = 0x0f
	cfaExpression       = 0x10
	cfaOffsetExtSf      = 0x11
	cfaDefCFASf         = 0x12
	cfaDefCFAOffsetSf   = 0x13
	cfaValOffset        = 0x14
	cfaValOffsetSf      = 0x15
	cfaValExpression    = 0x16
	cfaNegateRAState    = 0x2d // AArch64：返回地址的指针认证状态翻转（与 GNU_window_save 同号）
	cfaGNUArgsSize      = 0x2e
	cfaGNUNegOffsetExt  = 0x2f
)

type state struct {
	cfa  CFARule
	regs map[uint64]Rule
}

func (s state) clone() state {
	return state{cfa: s.cfa, regs: maps.Clone(s.regs)}
}

// execute 先执行 CIE 的初始指令，再执行 FDE 的指令，返回 [start, end) 上的行表。
func execute(c *cie, start, end uint64, insns []byte, order binary.ByteOrder, insnsAddr uint64, ptrSize int) ([]Row, error) {
	cur := state{regs: map[uint64]Rule{}}
	// CIE 初始指令中的 advance 没有意义，忽略产生的行
	if _, err := run(c, &cur, nil, 0, c.initial, order, 0, ptrSize, nil); err != nil {
		return nil, fmt.Errorf("CIE instructions: %w", err)
	}
	initial := cur.clone()
	rows, err := run(c, &cur, &initial, start, insns, order, insnsAddr, ptrSize, []Row{})
	if err != nil {
		return rows, err
	}
	// 去掉落在 FDE 之外的行（advance 越界属于编译器的问题，这里只防御）
	out := rows[:0]
	for _, r := range rows {
		if r.PC < end {
			out = append(out, r)
		}
	}
	return out, nil
}

// run 执行一段 CFA 指令。rows 为 nil 时不产生行（CIE 初始指令）。
func run(c *cie, cur *state, initial *state, loc uint64, insns []byte, order binary.ByteOrder, insnsAddr uint64, ptrSize int, rows []Row) ([]Row, error) {
	r := &reader{b: insns, order: order}
	var stack []state
	emit := func() {
		if rows == nil {
			return
		}
		row := Row{PC: loc, CFA: cur.cfa, Regs: maps.Clone(cur.regs)}
		if n := len(rows); n > 0 && rows[n-1].PC == loc {
			rows[n-1] = row
		} else {
			rows = append(rows, row)
		}
	}
	advance := func(delta uint64) {
		emit()
		loc += delta * c.codeAlign
	}
	restore := func(reg uint64) {
		if initial == nil {
			delete(cur.regs, reg)
			return
		}
		if rule, ok := initial.regs[reg]; ok {
			cur.regs[reg] = rule
		} else {
			delete(cur.regs, reg)
		}
	}
	for r.off < len(r.b) && r.err == nil {
		op := r.u8()
		switch op & 0xc0 {
		case cfaAdvanceLoc:
			advance(uint64(op & 0x3f))
			continue
		case cfaOffset:
			cur.regs[uint64(op&0x3f)] = Rule{Kind: RuleOffset, Off: int64(r.uleb()) * c.dataAlign}
			continue
		case cfaRestore:
			restore(uint64(op & 0x3f))
			continue
		}
		switch op {
		case cfaNop:
		case cfaSetLoc:
			emit()
			loc = r.ptr(c.fdeEnc, insnsAddr, ptrSize)
		case cfaAdvanceLoc1:
			advance(uint64(r.u8()))
		case cfaAdvanceLoc2:
			advance(uint64(r.u16()))
		case cfaAdvanceLoc4:
			advance(uint64(r.u32()))
		case cfaOffsetExt:
			reg := r.uleb()
			cur.regs[reg] = Rule{Kind: RuleOffset, Off: int64(r.uleb()) * c.dataAlign}
		case cfaOffsetExtSf:
			reg := r.uleb()
			cur.regs[reg] = Rule{Kind: RuleOffset, Off: r.sleb() * c.dataAlign}
		case cfaGNUNegOffsetExt:
			reg := r.uleb()
			cur.regs[reg] = Rule{Kind: RuleOffset, Off: -int64(r.uleb()) * c.dataAlign}
		case cfaValOffset:
			reg := r.uleb()
			cur.regs[reg] = Rule{Kind: RuleValOffset, Off: int64(r.uleb()) * c.dataAlign}
		case cfaValOffsetSf:
			reg := r.uleb()
			cur.regs[reg] = Rule{Kind: RuleValOffset, Off: r.sleb() * c.dataAlign}
		case cfaRestoreExt:
			restore(r.uleb())
		case cfaUndefined:
			cur.regs[r.uleb()] = Rule{Kind: RuleUndefined}
		case cfaSameValue:
			cur.regs[r.uleb()] = Rule{Kind: RuleSameValue}
		case cfaRegister:
			reg := r.uleb()
			cur.regs[reg] = Rule{Kind: RuleRegister, Reg: r.uleb()}
		case cfaRememberState:
			stack = append(stack, cur.clone())
		case cfaRestoreState:
			if len(stack) == 0 {
				return rows, fmt.Errorf("restore_state without remember_state")
			}
			// 恢复整个状态，包括 CFA 规则（GCC 与 LLVM 都如此实现）
			*cur = stack[len(stack)-1]
			stack = stack[:len(stack)-1]
		case cfaDefCFA:
			cur.cfa = CFARule{Reg: r.uleb(), Off: int64(r.uleb())}
		case cfaDefCFASf:
			reg := r.uleb()
			cur.cfa = CFARule{Reg: reg, Off: r.sleb() * c.dataAlign}
		case cfaDefCFARegister:
			cur.cfa.Reg = r.uleb()
			cur.cfa.Expr = nil
		case cfaDefCFAOffset:
			cur.cfa.Off = int64(r.uleb())
		case cfaDefCFAOffsetSf:
			cur.cfa.Off = r.sleb() * c.dataAlign
		case cfaDefCFAExpression:
			cur.cfa = CFARule{Expr: r.bytes(r.uleb())}
		case cfaExpression:
			reg := r.uleb()
			cur.regs[reg] = Rule{Kind: RuleExpression, Expr: r.bytes(r.uleb())}
		case cfaValExpression:
			reg := r.uleb()
			cur.regs[reg] = Rule{Kind: RuleValExpression, Expr: r.bytes(r.uleb())}
		case cfaNegateRAState:
			// 只影响返回地址是否带指针认证码；BPF 侧总是按虚拟地址位宽去掉高位，这里不必跟踪
		case cfaGNUArgsSize:
			r.uleb()
		default:
			return rows, fmt.Errorf("unknown CFA instruction %#x at %#x", op, r.off-1)
		}
	}
	if r.err != nil {
		return rows, r.err
	}
	emit()
	return rows, nil
}
