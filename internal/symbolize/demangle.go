package symbolize

import (
	"fmt"
	"strings"

	"github.com/ianlancetaylor/demangle"
)

// demangle 模式（--demangle）。
const (
	DemangleShort = "short" // 去掉参数列表和 [clone .cold] 等克隆后缀：foo::bar
	DemangleFull  = "full"  // 完整签名：foo::bar(int) [clone .cold]
	DemangleNone  = "none"  // 保留原始符号：_ZN3foo3barEi
)

// DemangleModes 是 --demangle 的可选值。
var DemangleModes = []string{DemangleShort, DemangleFull, DemangleNone}

// ValidDemangle 检查 --demangle 的取值。
func ValidDemangle(mode string) error {
	for _, m := range DemangleModes {
		if m == mode {
			return nil
		}
	}
	return fmt.Errorf("invalid --demangle %q (want %s)", mode, strings.Join(DemangleModes, "|"))
}

// demangleName 还原 C++（Itanium ABI，_Z…）与 Rust（旧式 _ZN…17h<hash>E 与 v0 _R…）符号；
// 其他名字原样返回。默认的 short 模式适合火焰图：方块通常放不下参数列表，
// 同一函数的 .cold / .constprop 等克隆体也应合并成一个方块。需要区分重载时用 full。
func demangleName(name, mode string) string {
	if mode == DemangleNone || !(strings.HasPrefix(name, "_Z") || strings.HasPrefix(name, "_R")) {
		return name
	}
	if mode == DemangleFull {
		return demangle.Filter(name)
	}
	return demangle.Filter(name, demangle.NoParams, demangle.NoClones)
}
