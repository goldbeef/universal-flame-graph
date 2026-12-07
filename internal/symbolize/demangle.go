package symbolize

import (
	"fmt"
	"strings"

	"github.com/ianlancetaylor/demangle"
)

// Demangle modes (--demangle).
const (
	DemangleShort = "short" // without parameter lists and clone suffixes such as [clone .cold]: foo::bar
	DemangleFull  = "full"  // the full signature: foo::bar(int) [clone .cold]
	DemangleNone  = "none"  // the raw symbol: _ZN3foo3barEi
)

// DemangleModes are the values of --demangle.
var DemangleModes = []string{DemangleShort, DemangleFull, DemangleNone}

// ValidDemangle checks a --demangle value.
func ValidDemangle(mode string) error {
	for _, m := range DemangleModes {
		if m == mode {
			return nil
		}
	}
	return fmt.Errorf("invalid --demangle %q (want %s)", mode, strings.Join(DemangleModes, "|"))
}

// demangleName demangles C++ (Itanium ABI, _Z…) and Rust (legacy _ZN…17h<hash>E and v0 _R…) symbols;
// other names come back unchanged. The default short mode suits flame graphs: boxes rarely fit
// parameter lists, and clones of one function (.cold, .constprop) should merge into one box. Use
// full to tell overloads apart.
func demangleName(name, mode string) string {
	if mode == DemangleNone || !(strings.HasPrefix(name, "_Z") || strings.HasPrefix(name, "_R")) {
		return name
	}
	if mode == DemangleFull {
		return demangle.Filter(name)
	}
	return demangle.Filter(name, demangle.NoParams, demangle.NoClones)
}
