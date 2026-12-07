package unwind

import (
	"bufio"
	"bytes"
	"debug/elf"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestAgainstDwarfdump compares the parse with llvm-dwarfdump: every row of every FDE must match.
// It needs llvm-dwarfdump and the ELF files to test (by default libc from the Ubuntu sysroot used for
// cross builds, or UFG_UNWIND_ELFS, colon-separated); it skips without them.
func TestAgainstDwarfdump(t *testing.T) {
	dd := findDwarfdump()
	if dd == "" {
		t.Skip("llvm-dwarfdump not found")
	}
	files := filepath.SplitList(os.Getenv("UFG_UNWIND_ELFS"))
	if len(files) == 0 {
		root := "../../bin"
		for _, g := range []string{"sysroot-*/lib/*/libc.so.6", "sysroot-*/lib/*/libstdc++.so.6", "cdemo/oncpu_demo"} {
			m, _ := filepath.Glob(filepath.Join(root, g))
			files = append(files, m...)
		}
	}
	if len(files) == 0 {
		t.Skip("no ELF files to compare (build the sysroots or set UFG_UNWIND_ELFS)")
	}
	for _, path := range files {
		t.Run(filepath.Base(filepath.Dir(filepath.Dir(path)))+"/"+filepath.Base(path), func(t *testing.T) {
			compareFile(t, dd, path)
		})
	}
}

func findDwarfdump() string {
	if p, err := exec.LookPath("llvm-dwarfdump"); err == nil {
		return p
	}
	if out, err := exec.Command("brew", "--prefix", "llvm").Output(); err == nil {
		p := filepath.Join(strings.TrimSpace(string(out)), "bin", "llvm-dwarfdump")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

var (
	fdeLine = regexp.MustCompile(`FDE cie=[0-9a-f]+ pc=([0-9a-f]+)\.\.\.([0-9a-f]+)`)
	rowLine = regexp.MustCompile(`^  0x([0-9a-f]+): (CFA=.*)$`)
	exprCFA = regexp.MustCompile(`^CFA=DW_OP[^:]*`)
)

func compareFile(t *testing.T, dd, path string) {
	f, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fdes, arch, err := ReadFDEs(f)
	if err != nil {
		t.Fatalf("ReadFDEs: %v", err)
	}
	var ours bytes.Buffer
	for _, fde := range fdes {
		fmt.Fprintf(&ours, "FDE %x %x\n", fde.Start, fde.End)
		for _, r := range fde.Rows {
			fmt.Fprintf(&ours, "%x %s\n", r.PC, r.Format(arch))
		}
	}
	out, err := exec.Command(dd, "--eh-frame", path).Output()
	if err != nil {
		t.Fatalf("llvm-dwarfdump: %v", err)
	}
	var want bytes.Buffer
	inFDE := false
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if m := fdeLine.FindStringSubmatch(line); m != nil {
			fmt.Fprintf(&want, "FDE %s %s\n", strings.TrimLeft(m[1], "0"), strings.TrimLeft(m[2], "0"))
			inFDE = true
			continue
		}
		if strings.HasSuffix(line, " CIE") {
			inFDE = false
		}
		if m := rowLine.FindStringSubmatch(line); m != nil && inFDE {
			rule := exprCFA.ReplaceAllString(m[2], "CFA=<expr>")
			rule = normalizeExprRules(rule)
			fmt.Fprintf(&want, "%s %s\n", m[1], rule)
		}
	}
	got := strings.Split(ours.String(), "\n")
	exp := strings.Split(want.String(), "\n")
	if len(got) != len(exp) {
		t.Errorf("%d lines, llvm-dwarfdump has %d", len(got), len(exp))
	}
	bad := 0
	for i := 0; i < len(got) && i < len(exp); i++ {
		if got[i] != exp[i] {
			if bad < 5 {
				t.Errorf("line %d:\n got  %s\n want %s", i, got[i], exp[i])
			}
			bad++
		}
	}
	if bad > 0 {
		t.Errorf("%d of %d lines differ", bad, len(exp))
	}
	t.Logf("%d FDEs, %d lines match", len(fdes), len(exp)-bad)
}

// normalizeExprRules writes DWARF expressions in register rules as <expr> (only CFA and location rules
// are compared).
func normalizeExprRules(s string) string {
	parts := strings.Split(s, ", ")
	for i, p := range parts {
		if j := strings.Index(p, "=DW_OP"); j >= 0 {
			parts[i] = p[:j] + "=<expr>"
		} else if j := strings.Index(p, "=[DW_OP"); j >= 0 {
			parts[i] = p[:j] + "=<expr>"
		}
	}
	return strings.Join(parts, ", ")
}

// TestCompactCoverage checks the share of rows in a real libc that compact rules can express.
func TestCompactCoverage(t *testing.T) {
	m, _ := filepath.Glob("../../bin/sysroot-*/lib/*/libc.so.6")
	if len(m) == 0 {
		t.Skip("no sysroot libc")
	}
	for _, path := range m {
		f, err := elf.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		fdes, arch, err := ReadFDEs(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		tab, st := Compact(fdes, arch)
		kinds := map[CFAType]int{}
		for _, e := range tab {
			kinds[e.CFA]++
		}
		t.Logf("%s: %d rows → %d entries, %d unsupported (%.2f%%), by type %v", arch, st.Rows, len(tab), st.Unsupported,
			100*float64(st.Unsupported)/float64(st.Rows), kinds)
		if float64(st.Unsupported) > 0.01*float64(st.Rows) {
			t.Errorf("%s: too many unsupported rows", arch)
		}
		if arch == ArchX86_64 && kinds[CFAPLT] == 0 {
			t.Errorf("x86_64: no PLT rules recognised")
		}
	}
}
