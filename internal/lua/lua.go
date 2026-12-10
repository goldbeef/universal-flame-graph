// Package lua finds the Lua 5.4 interpreter in a program and turns the Lua call chains recorded in
// BPF into named frames (DESIGN §5.3, "Lua").
//
// A PUC Lua interpreter runs every Lua function inside one C function, luaV_execute, so a native
// stack walk shows only that. The Lua call chain lives in the interpreter's own data: the running
// lua_State's CallInfo list (L->ci, then ci->previous back to &L->base_ci). For each Lua call, the
// function's Proto has the source file and the line the function is defined on. BPF walks that list
// at every sample (bpf/lua.h) and records the Proto addresses; this package supplies the struct
// offsets it needs, names the Protos afterwards, and splices the Lua frames into the native stack.
//
// Finding the running lua_State: the standalone interpreter (lua.c) keeps it in the static variable
// globalL, so the program needs its symbol table (Ubuntu's lua5.x packages are stripped and have no
// debug packages; a Lua built from source keeps it). Programs that embed Lua are not covered yet,
// nor coroutines (the chain of the main thread stops at coroutine.resume).
package lua

import (
	"bytes"
	"debug/dwarf"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"ufg/internal/profile"
)

// Offsets are the byte offsets BPF and the frame reader need, plus two CallInfo status bits.
// Keep the order and sizes of the first block in step with struct lua_offsets in bpf/lua.h.
type Offsets struct {
	StateCI      uint32 // lua_State.ci
	StateBaseCI  uint32 // lua_State.base_ci (the list ends at its address)
	CIFunc       uint32 // CallInfo.func (a StkIdRel: the pointer to the function's stack slot)
	CIPrevious   uint32 // CallInfo.previous
	CICallStatus uint32 // CallInfo.callstatus (unsigned short)
	ClosureProto uint32 // LClosure.p
	StatusC      uint32 // CIST_C: the call runs a C function
	StatusFresh  uint32 // CIST_FRESH: the call started a new luaV_execute (called from C)

	ProtoLineDefined uint32 // Proto.linedefined (int)
	ProtoSource      uint32 // Proto.source (TString *)
	StringShrLen     uint32 // TString.shrlen (lu_byte; 0xFF for long strings)
	StringLngLen     uint32 // TString.u.lnglen (size_t, long strings)
	StringContents   uint32 // TString.contents
}

// Defaults54 are the offsets of Lua 5.4 on 64-bit Linux (LP64), used when the program has no DWARF.
// They match Lua 5.4.0 to 5.4.7 built with GCC or Clang.
var Defaults54 = Offsets{
	StateCI: 32, StateBaseCI: 96,
	CIFunc: 0, CIPrevious: 16, CICallStatus: 62,
	ClosureProto: 24,
	StatusC:      1 << 1, StatusFresh: 1 << 2,
	ProtoLineDefined: 44, ProtoSource: 112,
	StringShrLen: 11, StringLngLen: 16, StringContents: 24,
}

// TagLuaClosure is the type tag of a Lua closure in a TValue: LUA_VLCL (LUA_TFUNCTION | 0<<4) with the
// collectable bit (1<<6).
const TagLuaClosure = 6 | 1<<6

// Runtime is a Lua interpreter found in an ELF file.
type Runtime struct {
	Version   string  // e.g. "5.4.7", from lua_ident
	GlobalL   uint64  // ELF virtual address of the static variable globalL (a lua_State *)
	Offsets   Offsets // from DWARF when FromDWARF, else Defaults54
	FromDWARF bool
}

// ErrNoSymbols means the file is a Lua interpreter (it exports the Lua API) but has no symbol table,
// so the running lua_State cannot be found.
var ErrNoSymbols = errors.New("Lua interpreter without a symbol table (globalL not found); use a Lua built with symbols, or install its debug file")

// Detect looks for a Lua 5.4 standalone interpreter in f. It returns nil, nil for files that are
// not Lua; ErrNoSymbols for a stripped Lua; an error for other Lua versions.
func Detect(f *elf.File) (*Runtime, error) {
	find := func(list []elf.Symbol, name string) (elf.Symbol, bool) {
		for _, s := range list {
			if s.Name == name {
				return s, true
			}
		}
		return elf.Symbol{}, false
	}
	// the standalone interpreter exports the Lua API (linked with -Wl,-E), so the small dynamic table
	// decides for most files; a whole symbol table is read only for Lua or files without one
	dyn, _ := f.DynamicSymbols()
	ident, ok := find(dyn, "lua_ident")
	var syms []elf.Symbol
	if !ok {
		if len(dyn) > 0 {
			return nil, nil
		}
		syms, _ = f.Symbols()
		if ident, ok = find(syms, "lua_ident"); !ok {
			return nil, nil
		}
	} else {
		syms, _ = f.Symbols()
	}
	version := readVersion(f, ident)
	if !strings.HasPrefix(version, "5.4") {
		return nil, fmt.Errorf("Lua %s: only Lua 5.4 is supported", version)
	}
	g, ok := find(syms, "globalL")
	if !ok {
		return nil, ErrNoSymbols
	}
	r := &Runtime{Version: version, GlobalL: g.Value, Offsets: Defaults54}
	if d, err := f.DWARF(); err == nil {
		if o, err := offsetsFromDWARF(d); err == nil {
			r.Offsets, r.FromDWARF = o, true
		}
	}
	return r, nil
}

var versionRE = regexp.MustCompile(`Lua (\d+\.\d+(?:\.\d+)?)`)

// readVersion reads the "$LuaVersion: Lua 5.4.7 ..." string lua_ident points into.
func readVersion(f *elf.File, ident elf.Symbol) string {
	read := func(addr uint64, n int) []byte {
		for _, s := range f.Sections {
			if s.Type == elf.SHT_NOBITS || addr < s.Addr || addr+uint64(n) > s.Addr+s.Size {
				continue
			}
			b := make([]byte, n)
			if _, err := s.ReadAt(b, int64(addr-s.Addr)); err != nil {
				return nil
			}
			return b
		}
		return nil
	}
	// lua_ident is a const char array in 5.4 (the string itself); older versions used a pointer
	b := read(ident.Value, 128)
	if m := versionRE.FindSubmatch(b); m != nil {
		return string(m[1])
	}
	if p := read(ident.Value, 8); p != nil {
		if m := versionRE.FindSubmatch(read(f.ByteOrder.Uint64(p), 128)); m != nil {
			return string(m[1])
		}
	}
	return "unknown"
}

// offsetsFromDWARF reads the member offsets from the program's debug information.
func offsetsFromDWARF(d *dwarf.Data) (Offsets, error) {
	want := map[string][]string{
		"lua_State": {"ci", "base_ci"},
		"CallInfo":  {"func", "previous", "callstatus"},
		"LClosure":  {"p"},
		"Proto":     {"linedefined", "source"},
		"TString":   {"shrlen", "u", "contents"},
	}
	got := map[string]map[string]int64{}
	r := d.Reader()
	for len(got) < len(want) {
		e, err := r.Next()
		if err != nil || e == nil {
			break
		}
		if e.Tag != dwarf.TagStructType || !e.Children {
			continue
		}
		name, _ := e.Val(dwarf.AttrName).(string)
		fields, ok := want[name]
		if !ok || got[name] != nil {
			r.SkipChildren()
			continue
		}
		m := map[string]int64{}
		for {
			c, err := r.Next()
			if err != nil || c == nil || c.Tag == 0 {
				break
			}
			if c.Tag == dwarf.TagMember {
				n, _ := c.Val(dwarf.AttrName).(string)
				if off, ok := c.Val(dwarf.AttrDataMemberLoc).(int64); ok {
					m[n] = off
				}
			}
			if c.Children {
				r.SkipChildren()
			}
		}
		for _, f := range fields {
			if _, ok := m[f]; !ok {
				return Offsets{}, fmt.Errorf("DWARF: %s has no member %s", name, f)
			}
		}
		got[name] = m
	}
	if len(got) < len(want) {
		return Offsets{}, errors.New("DWARF: Lua structs not found")
	}
	o := Defaults54 // the status bits are macros, not in DWARF
	u := func(s, f string) uint32 { return uint32(got[s][f]) }
	o.StateCI, o.StateBaseCI = u("lua_State", "ci"), u("lua_State", "base_ci")
	o.CIFunc, o.CIPrevious, o.CICallStatus = u("CallInfo", "func"), u("CallInfo", "previous"), u("CallInfo", "callstatus")
	o.ClosureProto = u("LClosure", "p")
	o.ProtoLineDefined, o.ProtoSource = u("Proto", "linedefined"), u("Proto", "source")
	o.StringShrLen, o.StringLngLen, o.StringContents = u("TString", "shrlen"), u("TString", "u"), u("TString", "contents")
	return o, nil
}

// FreshBit marks, in a recorded frame, a Lua call that started a new luaV_execute (CIST_FRESH): BPF
// sets it on the Proto address, which is a user address below 2^48.
const FreshBit = uint64(1) << 63

// Groups splits a recorded Lua chain (leaf first, as BPF records it) into runs that each ran in one
// luaV_execute, root first: a run starts at every fresh call.
func Groups(leafFirst []uint64) [][]uint64 {
	var groups [][]uint64
	for i := len(leafFirst) - 1; i >= 0; i-- {
		f := leafFirst[i]
		if f&FreshBit != 0 || len(groups) == 0 {
			groups = append(groups, nil)
		}
		groups[len(groups)-1] = append(groups[len(groups)-1], f&^FreshBit)
	}
	return groups
}

// Splice inserts each group of Lua frames right after its luaV_execute frame in native (root first).
// Groups and luaV_execute frames are paired from the leaf end, since native walks lose frames at the
// root rather than at the leaf; extra groups at the root are dropped.
func Splice(native []profile.Frame, isExecute func(profile.Frame) bool, groups [][]profile.Frame) []profile.Frame {
	var execs []int
	for i, f := range native {
		if isExecute(f) {
			execs = append(execs, i)
		}
	}
	at := map[int][]profile.Frame{}
	for g, e := len(groups)-1, len(execs)-1; g >= 0 && e >= 0; g, e = g-1, e-1 {
		at[execs[e]] = groups[g]
	}
	if len(at) == 0 {
		return native
	}
	out := make([]profile.Frame, 0, len(native)+8)
	for i, f := range native {
		out = append(out, f)
		out = append(out, at[i]...)
	}
	return out
}

// Walk reads the call chain of the lua_State at L from process memory, as BPF does (bpf/lua.h): the
// Proto addresses of the Lua calls, leaf first, with FreshBit on calls that started a luaV_execute.
func Walk(mem io.ReaderAt, L uint64, o Offsets) ([]uint64, error) {
	var b [8]byte
	if _, err := mem.ReadAt(b[:], int64(L)+int64(o.StateCI)); err != nil {
		return nil, err
	}
	return WalkFrom(mem, binary.LittleEndian.Uint64(b[:]), L, o, MaxFrames)
}

// MaxFrames is the most Lua calls of one chain (LUA_MAX_FRAMES in bpf/lua.h).
const MaxFrames = 64

// WalkFrom reads at most max calls of the chain of the lua_State at L, starting at the CallInfo ci.
// BPF hands over the CallInfos it cannot read (lua_stack.cont): after a fork, on arm64 CPUs that do
// not set the access flag in hardware, the child's untouched pages need a fault to be read, which BPF
// cannot take and /proc/PID/mem can.
func WalkFrom(mem io.ReaderAt, ci, L uint64, o Offsets, max int) ([]uint64, error) {
	var b [8]byte
	ptr := func(addr uint64) (uint64, error) {
		if _, err := mem.ReadAt(b[:], int64(addr)); err != nil {
			return 0, err
		}
		return binary.LittleEndian.Uint64(b[:]), nil
	}
	base := L + uint64(o.StateBaseCI)
	var out []uint64
	for i := 0; i < max && ci != 0 && ci != base; i++ {
		if _, err := mem.ReadAt(b[:2], int64(ci)+int64(o.CICallStatus)); err != nil {
			return out, err
		}
		status := uint32(binary.LittleEndian.Uint16(b[:2]))
		next, err := ptr(ci + uint64(o.CIPrevious))
		if err != nil {
			return out, err
		}
		if status&o.StatusC == 0 {
			func_, err := ptr(ci + uint64(o.CIFunc))
			if err != nil {
				return out, err
			}
			if _, err := mem.ReadAt(b[:1], int64(func_)+8); err == nil && b[0] == TagLuaClosure {
				if cl, err := ptr(func_); err == nil && cl != 0 {
					if proto, err := ptr(cl + uint64(o.ClosureProto)); err == nil && proto != 0 {
						if status&o.StatusFresh != 0 {
							proto |= FreshBit
						}
						out = append(out, proto)
					}
				}
			}
		}
		ci = next
	}
	return out, nil
}

// ReadProto reads a function's source and first line from process memory.
func ReadProto(mem io.ReaderAt, proto uint64, o Offsets) (source string, line int, err error) {
	var b [8]byte
	if _, err = mem.ReadAt(b[:4], int64(proto)+int64(o.ProtoLineDefined)); err != nil {
		return "", 0, err
	}
	line = int(int32(binary.LittleEndian.Uint32(b[:4])))
	if _, err = mem.ReadAt(b[:8], int64(proto)+int64(o.ProtoSource)); err != nil {
		return "", 0, err
	}
	ts := binary.LittleEndian.Uint64(b[:8])
	if ts == 0 {
		return "?", line, nil
	}
	if _, err = mem.ReadAt(b[:1], int64(ts)+int64(o.StringShrLen)); err != nil {
		return "", 0, err
	}
	n := uint64(b[0])
	if n == 0xFF {
		if _, err = mem.ReadAt(b[:8], int64(ts)+int64(o.StringLngLen)); err != nil {
			return "", 0, err
		}
		n = binary.LittleEndian.Uint64(b[:8])
	}
	n = min(n, 4096)
	s := make([]byte, n)
	if _, err = mem.ReadAt(s, int64(ts)+int64(o.StringContents)); err != nil {
		return "", 0, err
	}
	return string(s), line, nil
}

var (
	funcStmt  = regexp.MustCompile(`^\s*(?:local\s+)?function\s+([A-Za-z_][\w.:]*)\s*\(`)
	funcValue = regexp.MustCompile(`([A-Za-z_][\w.]*(?:\[[^\]]+\])?)\s*=\s*function\s*\(`)
)

// FuncName guesses a function's name from the line it is defined on: "function a.b:c(", "local
// function f(", "x = function(", "t.x = function(". "" when the line names none.
func FuncName(line string) string {
	if m := funcStmt.FindStringSubmatch(line); m != nil {
		return m[1]
	}
	if m := funcValue.FindStringSubmatch(line); m != nil {
		return m[1]
	}
	return ""
}

// FrameName names a Lua frame: lua::NAME:FILE:LINE, with "main chunk" for a file's top level and
// "?" when the defining line names no function. source is the Proto's source ("@file" for files,
// "=name" for named chunks, else the code itself).
func FrameName(name, source string, line int) string {
	switch {
	case strings.HasPrefix(source, "@") || strings.HasPrefix(source, "="):
		source = source[1:]
	default:
		source = "[string]"
	}
	if line == 0 {
		return "lua::main chunk:" + source
	}
	if name == "" {
		name = "?"
	}
	return fmt.Sprintf("lua::%s:%s:%d", name, source, line)
}

// SourceLine returns line n (1-based) of text, without its newline.
func SourceLine(text []byte, n int) string {
	for i := 1; i < n; i++ {
		j := bytes.IndexByte(text, '\n')
		if j < 0 {
			return ""
		}
		text = text[j+1:]
	}
	if j := bytes.IndexByte(text, '\n'); j >= 0 {
		text = text[:j]
	}
	return string(text)
}
