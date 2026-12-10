package lua

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"os"
	"reflect"
	"testing"

	"ufg/internal/profile"
)

func TestGroups(t *testing.T) {
	const fresh = FreshBit
	// leaf first, as BPF records: main chunk (fresh) → a → b, then pcall (C) → c (fresh) → d
	leafFirst := []uint64{0xd0, fresh | 0xc0, 0xb0, 0xa0, fresh | 0x10}
	want := [][]uint64{{0x10, 0xa0, 0xb0}, {0xc0, 0xd0}}
	if got := Groups(leafFirst); !reflect.DeepEqual(got, want) {
		t.Errorf("Groups = %x, want %x", got, want)
	}
	// a chain whose root call is not marked fresh still forms a group
	if got := Groups([]uint64{0x2, 0x1}); !reflect.DeepEqual(got, [][]uint64{{0x1, 0x2}}) {
		t.Errorf("Groups without a fresh root = %x", got)
	}
	if got := Groups(nil); got != nil {
		t.Errorf("Groups(nil) = %x", got)
	}
}

func TestSplice(t *testing.T) {
	u := func(n string) profile.Frame { return profile.Frame{Name: n, Kind: profile.KindUser} }
	l := func(n string) profile.Frame { return profile.Frame{Name: "lua::" + n, Kind: profile.KindJIT} }
	isExec := func(f profile.Frame) bool { return f.Name == "luaV_execute" }
	names := func(fs []profile.Frame) []string {
		var out []string
		for _, f := range fs {
			out = append(out, f.Name)
		}
		return out
	}
	native := []profile.Frame{u("main"), u("lua_pcallk"), u("luaV_execute"), u("luaD_precall"), u("luaB_pcall"),
		u("luaV_execute"), u("luaH_get")}
	groups := [][]profile.Frame{{l("main chunk"), l("a")}, {l("c"), l("d")}}
	want := []string{"main", "lua_pcallk", "luaV_execute", "lua::main chunk", "lua::a", "luaD_precall", "luaB_pcall",
		"luaV_execute", "lua::c", "lua::d", "luaH_get"}
	if got := names(Splice(native, isExec, groups)); !reflect.DeepEqual(got, want) {
		t.Errorf("Splice =\n %q\nwant\n %q", got, want)
	}
	// a native stack cut at the root: only the leaf luaV_execute is left, and it gets the leaf group
	cut := []profile.Frame{u("luaV_execute"), u("luaH_get")}
	if got := names(Splice(cut, isExec, groups)); !reflect.DeepEqual(got, []string{"luaV_execute", "lua::c", "lua::d", "luaH_get"}) {
		t.Errorf("Splice on a cut stack = %q", got)
	}
	// no luaV_execute: unchanged
	plain := []profile.Frame{u("main"), u("work")}
	if got := names(Splice(plain, isExec, groups)); !reflect.DeepEqual(got, []string{"main", "work"}) {
		t.Errorf("Splice without luaV_execute = %q", got)
	}
}

// memory is a sparse fake process memory.
type memory map[int64][]byte

func (m memory) ReadAt(p []byte, off int64) (int, error) {
	for base, b := range m {
		if off >= base && off+int64(len(p)) <= base+int64(len(b)) {
			return copy(p, b[off-base:]), nil
		}
	}
	return 0, errors.New("unmapped")
}

func TestReadProto(t *testing.T) {
	o := Defaults54
	mk := func(source string, long bool) memory {
		proto := make([]byte, 128)
		binary.LittleEndian.PutUint32(proto[o.ProtoLineDefined:], 42)
		binary.LittleEndian.PutUint64(proto[o.ProtoSource:], 0x2000)
		ts := make([]byte, 24+len(source))
		if long {
			ts[o.StringShrLen] = 0xFF
			binary.LittleEndian.PutUint64(ts[o.StringLngLen:], uint64(len(source)))
		} else {
			ts[o.StringShrLen] = byte(len(source))
		}
		copy(ts[o.StringContents:], source)
		return memory{0x1000: proto, 0x2000: ts}
	}
	for _, long := range []bool{false, true} {
		src, line, err := ReadProto(mk("@/home/u/demo.lua", long), 0x1000, o)
		if err != nil || src != "@/home/u/demo.lua" || line != 42 {
			t.Errorf("long=%v: ReadProto = %q, %d, %v", long, src, line, err)
		}
	}
	if _, _, err := ReadProto(memory{}, 0x1000, o); err == nil {
		t.Error("unreadable memory should fail")
	}
}

func TestNames(t *testing.T) {
	for line, want := range map[string]string{
		"function path_a_leaf(n)":          "path_a_leaf",
		"local function spin(n)":           "spin",
		"  function M.worker:run(self, x)": "M.worker:run",
		"local handler = function(req)":    "handler",
		"handlers.read = function (fd)":    "handlers.read",
		`t["x"] = function()`:              `t["x"]`,
		"return function() end":            "",
		"-- function in a comment(":        "",
		"setmetatable(t, {__index = f})":   "",
	} {
		if got := FuncName(line); got != want {
			t.Errorf("FuncName(%q) = %q, want %q", line, got, want)
		}
	}
	for _, c := range []struct {
		name, source string
		line         int
		want         string
	}{
		{"path_a_leaf", "@luademo.lua", 12, "lua::path_a_leaf:luademo.lua:12"},
		{"", "@/x/luademo.lua", 0, "lua::main chunk:/x/luademo.lua"},
		{"", "=stdin", 3, "lua::?:stdin:3"},
		{"f", "return 1", 1, "lua::f:[string]:1"},
	} {
		if got := FrameName(c.name, c.source, c.line); got != c.want {
			t.Errorf("FrameName(%q, %q, %d) = %q, want %q", c.name, c.source, c.line, got, c.want)
		}
	}
	text := []byte("a\nb\nfunction c()\n")
	if SourceLine(text, 3) != "function c()" || SourceLine(text, 1) != "a" || SourceLine(text, 9) != "" {
		t.Error("SourceLine")
	}
}

// A file that is not Lua is not detected.
func TestDetectNotLua(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	f, err := elf.Open(exe)
	if err != nil {
		t.Skip("not ELF (macOS):", err)
	}
	defer f.Close()
	if r, err := Detect(f); r != nil || err != nil {
		t.Errorf("Detect(test binary) = %+v, %v", r, err)
	}
}

// With UFG_LUA_BIN set to a Lua 5.4 interpreter built with debug information (as on the test VM),
// the offsets read from DWARF must equal Defaults54, which BPF uses for Luas without DWARF.
func TestDetectLuaBinary(t *testing.T) {
	path := os.Getenv("UFG_LUA_BIN")
	if path == "" {
		t.Skip("set UFG_LUA_BIN to a Lua 5.4 interpreter built with -g")
	}
	f, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := Detect(f)
	if err != nil || r == nil {
		t.Fatalf("Detect = %+v, %v", r, err)
	}
	if !r.FromDWARF || r.GlobalL == 0 || r.Version[:3] != "5.4" {
		t.Errorf("runtime %+v", r)
	}
	if r.Offsets != Defaults54 {
		t.Errorf("DWARF offsets %+v differ from Defaults54 %+v", r.Offsets, Defaults54)
	}
	t.Logf("Lua %s, globalL at %#x", r.Version, r.GlobalL)
}

func TestWalk(t *testing.T) {
	o := Defaults54
	const L, base = 0x1000, 0x1000 + 96
	le := binary.LittleEndian
	state := make([]byte, 200)
	m := memory{L: state}
	// ci list, leaf first: a C call, a Lua call (proto 0xa0), a fresh Lua call (proto 0x10), then base_ci
	type call struct {
		status uint16
		tag    byte
		proto  uint64
	}
	calls := []call{{2, 0x16, 0}, {0, TagLuaClosure, 0xa0}, {4, TagLuaClosure, 0x10}}
	for i, c := range calls {
		ci := int64(0x2000 + 0x100*i)
		slot := uint64(0x5000 + 0x100*i)
		cl := uint64(0x6000 + 0x100*i)
		b := make([]byte, 64)
		le.PutUint64(b[o.CIFunc:], slot)
		prev := uint64(base)
		if i+1 < len(calls) {
			prev = uint64(0x2000 + 0x100*(i+1))
		}
		le.PutUint64(b[o.CIPrevious:], prev)
		le.PutUint16(b[o.CICallStatus:], c.status)
		m[ci] = b
		s := make([]byte, 16)
		le.PutUint64(s, cl)
		s[8] = c.tag
		m[int64(slot)] = s
		cb := make([]byte, 32)
		le.PutUint64(cb[o.ClosureProto:], c.proto)
		m[int64(cl)] = cb
	}
	le.PutUint64(state[o.StateCI:], 0x2000)
	got, err := Walk(m, L, o)
	if want := []uint64{0xa0, FreshBit | 0x10}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Walk = %x, %v; want %x", got, err, want)
	}
}
