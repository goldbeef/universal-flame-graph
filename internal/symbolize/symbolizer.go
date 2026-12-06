// Package symbolize 把指令地址翻译为函数名。
//
// M1 实现内核符号化（/proc/kallsyms）；用户态 ELF、perf-PID.map 与 demangle 在 M2/M4 加入。
package symbolize

import (
	"fmt"

	"ufg/internal/profile"
)

// Symbolizer 把栈中的地址转换为帧。实现必须能安全地处理无法解析的地址。
type Symbolizer interface {
	Kernel(ip uint64) profile.Frame
	User(tgid uint32, ip uint64) profile.Frame
}

// Default 组合内核与用户态符号化。Kernel 为 nil 时内核地址以十六进制输出。
type Default struct {
	Kallsyms *Kallsyms
}

// Kernel 实现 Symbolizer。
func (d *Default) Kernel(ip uint64) profile.Frame {
	if d.Kallsyms != nil {
		if name, ok := d.Kallsyms.Lookup(ip); ok {
			return profile.Frame{Name: name, Kind: profile.KindKernel}
		}
	}
	return profile.Frame{Name: fmt.Sprintf("0x%x", ip), Kind: profile.KindKernel}
}

// User 实现 Symbolizer。M2 前用户态地址一律以十六进制输出。
func (d *Default) User(tgid uint32, ip uint64) profile.Frame {
	return profile.Frame{Name: fmt.Sprintf("0x%x", ip), Kind: profile.KindUnknown}
}
