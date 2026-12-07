package unwind

import (
	"encoding/binary"
	"testing"
)

// A hand-written x86_64 .eh_frame: a CIE (CFA=RSP+8, RIP=[CFA-8]) and one function's FDE:
//
//	0x1000: push rbp            → CFA=RSP+16, RBP=[CFA-16]
//	0x1001: mov rbp, rsp        → CFA=RBP+16
//	0x1011: (after pop rbp)      → CFA=RSP+8
//	0x1012: end of function
func x86Frame() []byte {
	cie := []byte{
		0x14, 0, 0, 0, // length
		0, 0, 0, 0, // CIE id
		1,           // version
		'z', 'R', 0, // augmentation
		1,          // code align
		0x78,       // data align -8
		16,         // RA = RIP
		1,          // aug data length
		0x1b,       // FDE encoding: pcrel | sdata4
		0x0c, 7, 8, // def_cfa rsp+8
		0x90, 1, // offset rip, 1*-8
		0, 0, // nop padding
	}
	fde := []byte{
		0x1c, 0, 0, 0, // length
		0x1c, 0, 0, 0, // CIE pointer: back to offset 0
		0, 0, 0, 0, // pc_begin (filled below)
		0x12, 0, 0, 0, // pc_range
		0,        // aug data length
		0x41,     // advance_loc 1
		0x0e, 16, // def_cfa_offset 16
		0x86, 2, // offset rbp, 2*-8
		0x41,    // advance_loc 1
		0x0d, 6, // def_cfa_register rbp
		0x4f,       // advance_loc 15 → 0x1011
		0x0c, 7, 8, // def_cfa rsp+8
		0, 0, // nop
	}
	data := append(cie, fde...)
	data = append(data, 0, 0, 0, 0) // terminator
	// pc_begin is relative to the field itself; the section loads at 0x2000, the field is at len(cie)+8
	field := 0x2000 + len(cie) + 8
	binary.LittleEndian.PutUint32(data[len(cie)+8:], uint32(int32(0x1000-field)))
	return data
}

func TestParseAndCompact(t *testing.T) {
	fdes, err := ParseEHFrame(x86Frame(), 0x2000, binary.LittleEndian, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(fdes) != 1 || fdes[0].Start != 0x1000 || fdes[0].End != 0x1012 {
		t.Fatalf("FDEs = %+v", fdes)
	}
	want := []string{"CFA=RSP+8: RIP=[CFA-8]", "CFA=RSP+16: RBP=[CFA-16], RIP=[CFA-8]",
		"CFA=RBP+16: RBP=[CFA-16], RIP=[CFA-8]", "CFA=RSP+8: RBP=[CFA-16], RIP=[CFA-8]"}
	if len(fdes[0].Rows) != len(want) {
		t.Fatalf("%d rows, want %d", len(fdes[0].Rows), len(want))
	}
	for i, r := range fdes[0].Rows {
		if got := r.Format(ArchX86_64); got != want[i] {
			t.Errorf("row %d: %s, want %s", i, got, want[i])
		}
	}
	tab, st := Compact(fdes, ArchX86_64)
	if st.Unsupported != 0 {
		t.Errorf("unsupported rows: %d", st.Unsupported)
	}
	cases := []struct {
		pc   uint64
		want Entry
		ok   bool
	}{
		{0xfff, Entry{}, false},
		{0x1000, Entry{PC: 0x1000, CFA: CFASP, CFAOff: 8, RAOff: -8}, true},
		{0x1001, Entry{PC: 0x1001, CFA: CFASP, CFAOff: 16, FPOff: -16, RAOff: -8}, true},
		{0x1005, Entry{PC: 0x1002, CFA: CFAFP, CFAOff: 16, FPOff: -16, RAOff: -8}, true},
		{0x1011, Entry{PC: 0x1011, CFA: CFASP, CFAOff: 8, FPOff: -16, RAOff: -8}, true},
		{0x1012, Entry{PC: 0x1012, CFA: CFAUnknown}, true}, // past the FDE
	}
	for _, c := range cases {
		got, ok := Lookup(tab, c.pc)
		if ok != c.ok || got != c.want {
			t.Errorf("Lookup(%#x) = %+v, %v; want %+v, %v", c.pc, got, ok, c.want, c.ok)
		}
	}
}

func TestMatchPLT(t *testing.T) {
	// glibc .plt：DW_OP_breg7 8; DW_OP_breg16 0; lit15; and; lit11; ge; lit3; shl; plus
	expr := []byte{0x77, 8, 0x80, 0, 0x3f, 0x1a, 0x3b, 0x2a, 0x33, 0x24, 0x22}
	off, n, ok := matchPLT(expr)
	if !ok || off != 8 || n != 11 {
		t.Errorf("matchPLT = %d, %d, %v; want 8, 11, true", off, n, ok)
	}
	if _, _, ok := matchPLT(expr[:len(expr)-1]); ok {
		t.Error("truncated expression matched")
	}
	if _, _, ok := matchPLT(append(append([]byte{}, expr...), 0x22)); ok {
		t.Error("expression with trailing ops matched")
	}
}
