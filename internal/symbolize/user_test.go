package symbolize

import (
	"debug/elf"
	"os"
	"path/filepath"
	"testing"

	"ufg/internal/profile"
)

const mapsSample = `55d0c7800000-55d0c7a00000 r--p 00000000 08:01 1835014                    /usr/bin/my app
55d0c7a00000-55d0c7a2e000 r-xp 00002000 08:01 1835014                    /usr/bin/my app
7f0000000000-7f0000100000 r-xp 00028000 08:01 42                         /lib/libc.so.6 (deleted)
7f0000200000-7f0000201000 rwxp 00000000 00:00 0
7ffd00000000-7ffd00002000 r-xp 00000000 00:00 0                          [vdso]
garbage line
`

func TestParseMaps(t *testing.T) {
	maps := parseMaps([]byte(mapsSample))
	if len(maps) != 4 {
		t.Fatalf("got %d executable mappings, want 4: %+v", len(maps), maps)
	}
	if m := maps[0]; m.path != "/usr/bin/my app" || m.offset != 0x2000 || m.start != 0x55d0c7a00000 {
		t.Errorf("mapping 0 = %+v", m)
	}
	if m := maps[1]; m.path != "/lib/libc.so.6" || !m.deleted {
		t.Errorf("deleted mapping = %+v", m)
	}
	if m := maps[2]; m.path != "" {
		t.Errorf("anonymous mapping = %+v", m)
	}
	if m := maps[3]; !m.special() {
		t.Errorf("vdso mapping = %+v", m)
	}
	if m := findMapping(maps, 0x7f0000000010); m == nil || m.path != "/lib/libc.so.6" {
		t.Errorf("findMapping = %+v", m)
	}
	for _, ip := range []uint64{0x1000, 0x7f0000100000, 0x55d0c7a2e000} {
		if m := findMapping(maps, ip); m != nil {
			t.Errorf("findMapping(%#x) = %+v, want nil", ip, m)
		}
	}
}

func TestELFLookup(t *testing.T) {
	ef := &elfFile{
		syms: []usym{
			{addr: 0x2000, size: 0x10, name: "small"},
			{addr: 0x1000, size: 0x100, name: "first"},
			{addr: 0x1000, size: 0, name: "first_alias"},
			{addr: 0x3000, size: 0, name: "unsized"},
		},
		loads: []elf.ProgHeader{
			{Type: elf.PT_LOAD, Off: 0, Vaddr: 0, Filesz: 0x1000},
			{Type: elf.PT_LOAD, Off: 0x1000, Vaddr: 0x401000, Filesz: 0x3000},
		},
	}
	ef.finish()
	cases := []struct {
		addr uint64
		want string
		ok   bool
	}{
		{0x0fff, "", false},
		{0x1000, "first", true},
		{0x10ff, "first", true},
		{0x1100, "", false}, // first 的范围之外、small 之前
		{0x200f, "small", true},
		{0x9999, "unsized", true},
	}
	for _, c := range cases {
		got, ok := ef.lookup(c.addr)
		if got != c.want || ok != c.ok {
			t.Errorf("lookup(%#x) = %q, %v; want %q, %v", c.addr, got, ok, c.want, c.ok)
		}
	}
	if a := ef.fileOffsetToAddr(0x1234); a != 0x401234 {
		t.Errorf("fileOffsetToAddr = %#x", a)
	}
	if a := ef.fileOffsetToAddr(0x9000); a != 0x9000 {
		t.Errorf("fileOffsetToAddr outside loads = %#x", a)
	}
}

// TestResolveSpecialAndMissing 用伪造的 /proc 验证不依赖 ELF 的分支。
func TestResolveSpecialAndMissing(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "42")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "maps"), []byte(mapsSample), 0o644); err != nil {
		t.Fatal(err)
	}
	d := &Default{ProcRoot: root}
	d.Prefetch(42)
	cases := map[uint64]profile.Frame{
		0x7ffd00000010: {Name: "[vdso]", Kind: profile.KindUser},
		0x7f0000200010: unknown,
		0x55d0c7a00010: {Name: "[my app]", Kind: profile.KindUnknown}, // 文件不存在
		0x10:           unknown,
	}
	for ip, want := range cases {
		if got := d.User(42, ip); got != want {
			t.Errorf("User(%#x) = %+v, want %+v", ip, got, want)
		}
	}
	if got := d.User(43, 0x10); got != unknown {
		t.Errorf("missing pid = %+v", got)
	}
}
