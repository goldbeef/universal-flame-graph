package symbolize

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// testdata/debuginfo 由 gen.sh 生成：lib.so 已 strip，hidden_fn 只存在于 lib.so.debug 的 .symtab 中。
const (
	hiddenAddr   = 0x10334
	exportedAddr = 0x10340
)

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func fixture(name string) string { return filepath.Join("testdata", "debuginfo", name) }

func TestStrippedFileMetadata(t *testing.T) {
	ef := loadELF(fixture("lib.so"))
	if ef.err != nil {
		t.Fatal(ef.err)
	}
	if ef.hasSymtab {
		t.Error("stripped file reports a .symtab")
	}
	if got := hex.EncodeToString(ef.buildID); len(got) != 40 {
		t.Errorf("build-id = %q, want 20 bytes", got)
	}
	if ef.debugLink == nil || ef.debugLink.name != "lib.so.debug" {
		t.Fatalf("debuglink = %+v", ef.debugLink)
	}
	crc, err := fileCRC(fixture("lib.so.debug"))
	if err != nil || crc != ef.debugLink.crc {
		t.Errorf("debuglink crc %08x, file crc %08x (%v)", ef.debugLink.crc, crc, err)
	}
	if name, ok := ef.lookup(exportedAddr); !ok || name != "exported_fn" {
		t.Errorf("exported_fn from .dynsym = %q, %v", name, ok)
	}
	if name, ok := ef.lookup(hiddenAddr + 4); ok {
		t.Errorf("hidden_fn resolved without debug file: %q", name)
	}
	if full := loadELF(fixture("lib.so.debug")); !full.hasSymtab {
		t.Error("debug file has no .symtab")
	}
}

// TestFindDebugFile 覆盖所有查找位置以及 CRC / build-id 不匹配时的拒绝。
func TestFindDebugFile(t *testing.T) {
	ef := loadELF(fixture("lib.so"))
	if ef.err != nil || len(ef.buildID) == 0 || ef.debugLink == nil {
		t.Fatalf("fixture lib.so unusable (err %v, build-id %x, debuglink %+v)", ef.err, ef.buildID, ef.debugLink)
	}
	id := hex.EncodeToString(ef.buildID)
	buildIDPath := func(id string) string { return fmt.Sprintf("/dbg/.build-id/%s/%s.debug", id[:2], id[2:]) }
	cases := []struct {
		name  string
		place func(root string)        // 在 root 下放置文件（二进制固定在 root/bin/lib.so）
		want  func(root string) string // 期望找到的路径，空表示找不到
	}{
		{"same dir",
			func(r string) { copyFile(t, fixture("lib.so.debug"), r+"/bin/lib.so.debug") },
			func(r string) string { return r + "/bin/lib.so.debug" }},
		{".debug subdir",
			func(r string) { copyFile(t, fixture("lib.so.debug"), r+"/bin/.debug/lib.so.debug") },
			func(r string) string { return r + "/bin/.debug/lib.so.debug" }},
		{"debug dir mirror",
			func(r string) { copyFile(t, fixture("lib.so.debug"), r+"/dbg"+r+"/bin/lib.so.debug") },
			func(r string) string { return r + "/dbg" + r + "/bin/lib.so.debug" }},
		{"build-id",
			func(r string) { copyFile(t, fixture("lib.so.debug"), r+buildIDPath(id)) },
			func(r string) string { return r + buildIDPath(id) }},
		{"crc mismatch",
			func(r string) {
				copyFile(t, fixture("lib.so.debug"), r+"/bin/lib.so.debug")
				f, err := os.OpenFile(r+"/bin/lib.so.debug", os.O_APPEND|os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				f.Write([]byte{0})
				f.Close()
			},
			func(string) string { return "" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			bin := root + "/bin/lib.so"
			copyFile(t, fixture("lib.so"), bin)
			c.place(root)
			got := findDebugFile(bin, bin, ef.buildID, ef.debugLink, []string{root + "/dbg"}, []string{""})
			if want := c.want(root); got != want {
				t.Errorf("findDebugFile = %q, want %q", got, want)
			}
		})
	}

	// build-id 路径上的文件，其自身 build-id 必须与二进制一致：把二进制的 build-id 改掉一个字节，
	// 再把 lib.so.debug 放到新 build-id 对应的路径上，应当被拒绝。
	t.Run("build-id mismatch", func(t *testing.T) {
		root := t.TempDir()
		other := append([]byte(nil), ef.buildID...)
		other[len(other)-1] ^= 0xff
		copyFile(t, fixture("lib.so.debug"), root+buildIDPath(hex.EncodeToString(other)))
		if got := findDebugFile(root+"/bin/lib.so", "", other, nil, []string{root + "/dbg"}, []string{""}); got != "" {
			t.Errorf("findDebugFile accepted a file with a different build-id: %q", got)
		}
	})
}

// TestResolveWithDebugFile 通过伪造的 /proc 端到端验证：被 strip 的库经调试文件还原出静态函数名。
func TestResolveWithDebugFile(t *testing.T) {
	root := t.TempDir()
	bin := root + "/lib/lib.so"
	copyFile(t, fixture("lib.so"), bin)
	copyFile(t, fixture("lib.so.debug"), root+"/lib/.debug/lib.so.debug")

	// 按 PT_LOAD 构造一个映射：把包含 hidden_fn 的段（按页对齐）映射到 base。
	ef := loadELF(bin)
	var mapOff, segOff, segVaddr uint64
	for _, p := range ef.loads {
		if p.Vaddr <= hiddenAddr && hiddenAddr < p.Vaddr+p.Filesz {
			segOff, segVaddr, mapOff = p.Off, p.Vaddr, p.Off&^0xfff
		}
	}
	const base = 0x7f0000000000
	proc := root + "/proc"
	maps := fmt.Sprintf("%x-%x r-xp %08x 08:01 7 %s\n", base, base+0x20000, mapOff, bin)
	copyFile(t, fixture("lib.so"), proc+"/7/maps") // 先建目录
	if err := os.WriteFile(proc+"/7/maps", []byte(maps), 0o644); err != nil {
		t.Fatal(err)
	}
	ipOf := func(addr uint64) uint64 { return base + (addr - segVaddr + segOff - mapOff) }

	d := &Default{ProcRoot: proc, DebugDirs: []string{}}
	if got := d.User(7, ipOf(hiddenAddr+4)).Name; got != "hidden_fn" {
		t.Errorf("hidden_fn resolved as %q", got)
	}
	if got := d.User(7, ipOf(exportedAddr)).Name; got != "exported_fn" {
		t.Errorf("exported_fn resolved as %q", got)
	}
}
