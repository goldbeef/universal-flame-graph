package unwind

import (
	"fmt"
	"slices"
	"strings"
)

var x86RegNames = []string{"RAX", "RDX", "RCX", "RBX", "RSI", "RDI", "RBP", "RSP",
	"R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15", "RIP"}

// RegName returns the name of a DWARF register number, spelled as llvm-dwarfdump does (for comparison).
func RegName(a Arch, r uint64) string {
	switch a {
	case ArchX86_64:
		if r < uint64(len(x86RegNames)) {
			return x86RegNames[r]
		}
	case ArchARM64:
		switch {
		case r <= 30:
			return fmt.Sprintf("W%d", r)
		case r == 31:
			return "WSP"
		case r >= 64 && r <= 95:
			return fmt.Sprintf("B%d", r-64)
		}
	}
	return fmt.Sprintf("reg%d", r)
}

func signed(n int64) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("%+d", n)
}

// String writes a row's rules (without the PC) in the format of llvm-dwarfdump --eh-frame, with
// expressions as <expr>.
func (r Row) Format(a Arch) string {
	var b strings.Builder
	b.WriteString("CFA=")
	if r.CFA.Expr != nil {
		b.WriteString("<expr>")
	} else {
		b.WriteString(RegName(a, r.CFA.Reg) + signed(r.CFA.Off))
	}
	regs := slices.Sorted(func(yield func(uint64) bool) {
		for k := range r.Regs {
			if !yield(k) {
				return
			}
		}
	})
	for i, reg := range regs {
		if i == 0 {
			b.WriteString(": ")
		} else {
			b.WriteString(", ")
		}
		rule := r.Regs[reg]
		b.WriteString(RegName(a, reg) + "=")
		switch rule.Kind {
		case RuleUndefined:
			b.WriteString("undefined")
		case RuleSameValue:
			b.WriteString("same")
		case RuleOffset:
			b.WriteString("[CFA" + signed(rule.Off) + "]")
		case RuleValOffset:
			b.WriteString("CFA" + signed(rule.Off))
		case RuleRegister:
			b.WriteString(RegName(a, rule.Reg))
		default:
			b.WriteString("<expr>")
		}
	}
	return b.String()
}
