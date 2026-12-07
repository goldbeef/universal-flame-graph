package symbolize

import (
	"errors"
	"strings"
	"testing"

	"ufg/internal/profile"
)

const sample = `ffffffff81000000 T _stext
ffffffff81001000 t do_one_initcall
ffffffff81200000 D some_data
ffffffff81002000 T vfs_read
ffffffffc0a01000 t ext4_fill_super	[ext4]
bad line
`

func TestKallsymsLookup(t *testing.T) {
	k, err := ParseKallsyms(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if k.Len() != 4 {
		t.Fatalf("Len = %d, want 4 (data symbols skipped)", k.Len())
	}
	cases := []struct {
		ip   uint64
		want string
		ok   bool
	}{
		{0xffffffff80000000, "", false},
		{0xffffffff81000000, "_stext", true},
		{0xffffffff81001abc, "do_one_initcall", true},
		{0xffffffff81200010, "vfs_read", true}, // some_data is not code: falls to the previous code symbol
		{0xffffffffc0a01010, "ext4_fill_super", true},
	}
	for _, c := range cases {
		got, ok := k.Lookup(c.ip)
		if got != c.want || ok != c.ok {
			t.Errorf("Lookup(%#x) = %q, %v; want %q, %v", c.ip, got, ok, c.want, c.ok)
		}
	}
}

func TestKallsymsHidden(t *testing.T) {
	_, err := ParseKallsyms(strings.NewReader("0000000000000000 T _stext\n0000000000000000 t foo\n"))
	if !errors.Is(err, ErrKallsymsHidden) {
		t.Errorf("err = %v, want ErrKallsymsHidden", err)
	}
}

func TestDefaultSymbolizer(t *testing.T) {
	k, _ := ParseKallsyms(strings.NewReader(sample))
	d := &Default{Kallsyms: k}
	if f := d.Kernel(0xffffffff81002010); f.Name != "vfs_read" || f.Kind != profile.KindKernel {
		t.Errorf("Kernel = %+v", f)
	}
	if f := (&Default{}).Kernel(0x10); f.Name != "0x10" {
		t.Errorf("Kernel without kallsyms = %+v", f)
	}
	d.ProcRoot = t.TempDir() // processes that do not exist
	if f := d.User(1, 0x400000); f != unknown {
		t.Errorf("User of missing process = %+v", f)
	}
}
