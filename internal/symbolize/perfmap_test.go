package symbolize

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"ufg/internal/profile"
)

func TestParsePerfMap(t *testing.T) {
	data := "7f0000001000 40 jit_a\n" +
		"0x7f0000002000 0x20 LInterpreter; with spaces\n" +
		"garbage\n" +
		"7f0000003000 0 zero_size\n" +
		"7f0000001000 40 jit_a_recompiled\n" // later entries at the same address win
	pm := &perfMap{syms: parsePerfMap([]byte(data))}
	cases := map[uint64]string{
		0x7f0000001000: "jit_a_recompiled",
		0x7f000000103f: "jit_a_recompiled",
		0x7f0000002010: "LInterpreter; with spaces",
		0x7f0000001040: "",
		0x7f0000003000: "",
	}
	for addr, want := range cases {
		got, ok := pm.lookup(addr)
		if got != want || ok != (want != "") {
			t.Errorf("lookup(%#x) = %q, %v; want %q", addr, got, ok, want)
		}
	}
}

// fakeJITProc fakes /proc/<pid>: an anonymous executable mapping, status (NSpid and Uid), and
// /tmp/perf-<nspid>.map inside the process's mount namespace.
func fakeJITProc(t *testing.T, uid int, perfMap string) (procRoot string) {
	t.Helper()
	procRoot = t.TempDir()
	dir := filepath.Join(procRoot, "4242")
	if err := os.MkdirAll(filepath.Join(dir, "root", "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, data string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("maps", "7f0000000000-7f0000010000 rwxp 00000000 00:00 0\n")
	write("status", fmt.Sprintf("Name:\tjava\nUid:\t%d\t%d\t%d\t%d\nNSpid:\t4242\t7\n", uid, uid, uid, uid))
	write("root/tmp/perf-7.map", perfMap) // the pid in the container is 7
	return procRoot
}

func TestJITResolve(t *testing.T) {
	root := fakeJITProc(t, os.Getuid(), "7f0000001000 100 Interpreter\n7f0000002000 80 _ZN2v88internal7Builtin4CallEv\n")
	d := &Default{ProcRoot: root}
	d.Prefetch(4242)
	if f := d.User(4242, 0x7f0000001010); f != (profile.Frame{Name: "Interpreter", Kind: profile.KindJIT}) {
		t.Errorf("JIT frame = %+v", f)
	}
	if f := d.User(4242, 0x7f0000002010); f.Name != "v8::internal::Builtin::Call" || f.Kind != profile.KindJIT {
		t.Errorf("demangled JIT frame = %+v", f)
	}
	if f := d.User(4242, 0x7f0000009000); f != unknown {
		t.Errorf("address outside perf map = %+v", f)
	}

	// The JIT runtime appended new methods: a miss triggers a reread.
	mapPath := filepath.Join(root, "4242", "root", "tmp", "perf-7.map")
	f, err := os.OpenFile(mapPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(f, "7f0000003000 40 LateCompiled")
	f.Close()
	if f := d.User(4242, 0x7f0000003008); f.Name != "LateCompiled" {
		t.Errorf("appended JIT method = %+v", f)
	}
}

// .NET 7+ runs its JIT code from a memfd mapping (W^X double mapping); the perf map names it.
func TestJITResolveMemfd(t *testing.T) {
	root := fakeJITProc(t, os.Getuid(), "7f0000001000 100 void [demo] Demo.Program::Spin()[Optimized]\n")
	maps := "7f0000000000-7f0000010000 r-xp 00001000 00:01 1234                     /memfd:doublemapper (deleted)\n"
	if err := os.WriteFile(filepath.Join(root, "4242", "maps"), []byte(maps), 0o644); err != nil {
		t.Fatal(err)
	}
	d := &Default{ProcRoot: root}
	if f := d.User(4242, 0x7f0000001010); f.Name != "void [demo] Demo.Program::Spin()[Optimized]" || f.Kind != profile.KindJIT {
		t.Errorf("memfd JIT frame = %+v", f)
	}
}

// TestJITRejectsForeignOwner: /tmp is world-writable, so a perf map owned by neither the process's user
// nor root is not trusted.
func TestJITRejectsForeignOwner(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("as root every file passes the owner check")
	}
	root := fakeJITProc(t, os.Getuid()+1, "7f0000001000 100 Forged\n")
	d := &Default{ProcRoot: root}
	if f := d.User(4242, 0x7f0000001010); f.Name == "Forged" {
		t.Errorf("perf map owned by another user was trusted: %+v", f)
	}
}

func TestDemangleModes(t *testing.T) {
	cases := []struct{ in, short, full string }{
		{"_ZN3foo3barEi", "foo::bar", "foo::bar(int)"},
		{"_ZN3foo3barEi.constprop.0", "foo::bar", "foo::bar(int) [clone .constprop.0]"},
		{"_ZN4core3fmt5write17h0123456789abcdefE", "core::fmt::write", "core::fmt::write"}, // legacy Rust, hash removed
		{"_RNvCs1234_7mycrate4main", "mycrate::main", "mycrate::main"},                     // Rust v0
		{"main", "main", "main"},
		{"_Zfoo_not_mangled", "_Zfoo_not_mangled", "_Zfoo_not_mangled"},
	}
	for _, c := range cases {
		if got := demangleName(c.in, DemangleShort); got != c.short {
			t.Errorf("short %q = %q, want %q", c.in, got, c.short)
		}
		if got := demangleName(c.in, DemangleFull); got != c.full {
			t.Errorf("full %q = %q, want %q", c.in, got, c.full)
		}
		if got := demangleName(c.in, DemangleNone); got != c.in {
			t.Errorf("none %q = %q", c.in, got)
		}
	}
	if ValidDemangle("short") != nil || ValidDemangle("yes") == nil {
		t.Error("ValidDemangle")
	}
}
