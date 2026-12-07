package spec

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

const usdtFixture = "testdata/usdt/fixture" // made by testdata/usdt/gen.sh

func TestUSDTProbes(t *testing.T) {
	probes, err := USDTProbes(usdtFixture)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, p := range probes {
		ids = append(ids, p.ID())
	}
	if strings.Join(ids, ",") != "fix:start,fix:start,fix:tick" {
		t.Fatalf("probes %v", ids)
	}
	start1, start2, tick := probes[0], probes[1], probes[2]

	// Check the addresses independently: each location is a nop inserted by sdt.h, inside the function that uses it.
	raw, err := os.ReadFile(usdtFixture)
	if err != nil {
		t.Fatal(err)
	}
	f, err := elf.Open(usdtFixture)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	syms, _ := f.Symbols()
	funcOf := func(addr uint64) string {
		for _, s := range syms {
			if elf.ST_TYPE(s.Info) == elf.STT_FUNC && s.Value <= addr && addr < s.Value+s.Size {
				return s.Name
			}
		}
		return "?"
	}
	const arm64Nop = 0xd503201f
	for _, c := range []struct {
		p  USDTProbe
		fn string
	}{{start1, "a"}, {start2, "b"}, {tick, "c"}} {
		if got := binary.LittleEndian.Uint32(raw[c.p.Offset:]); got != arm64Nop {
			t.Errorf("%s at offset %#x: instruction %#x, want nop", c.p.ID(), c.p.Offset, got)
		}
		if got := funcOf(c.p.Addr); got != c.fn {
			t.Errorf("%s at %#x is in %s, want %s", c.p.ID(), c.p.Addr, got, c.fn)
		}
	}

	// Semaphores: both fix:start locations share one, in .probes, initially 0 in the file; fix:tick has none.
	if start1.Semaphore == 0 || start1.Semaphore != start2.Semaphore || start1.SemaphoreOffset != start2.SemaphoreOffset {
		t.Errorf("fix:start semaphores %#x/%#x", start1.Semaphore, start2.Semaphore)
	}
	var semSym uint64
	for _, s := range syms {
		if s.Name == "fix_start_semaphore" {
			semSym = s.Value
		}
	}
	if start1.Semaphore != semSym {
		t.Errorf("semaphore %#x, symbol fix_start_semaphore at %#x", start1.Semaphore, semSym)
	}
	probesSec := f.Section(".probes")
	if probesSec == nil || start1.SemaphoreOffset != probesSec.Offset+(semSym-probesSec.Addr) {
		t.Errorf("semaphore file offset %#x does not point into .probes", start1.SemaphoreOffset)
	}
	if binary.LittleEndian.Uint16(raw[start1.SemaphoreOffset:]) != 0 {
		t.Error("semaphore should be 0 in the file")
	}
	if tick.Semaphore != 0 || tick.SemaphoreOffset != 0 {
		t.Errorf("fix:tick should have no semaphore: %+v", tick)
	}
	if start1.Args != "" || tick.Args == "" {
		t.Errorf("args: start %q, tick %q", start1.Args, tick.Args)
	}
}

func TestFindUSDT(t *testing.T) {
	sites, err := FindUSDT(usdtFixture, "fix", "start")
	if err != nil || len(sites) != 2 {
		t.Errorf("fix:start: %d sites, %v", len(sites), err)
	}
	if _, err := FindUSDT(usdtFixture, "fix", "tic"); err == nil || !strings.Contains(err.Error(), "did you mean: fix:tick") {
		t.Errorf("typo: %v", err)
	}
	// A file without .note.stapsdt.
	if _, err := FindUSDT("testdata/debuginfo-less", "a", "b"); err == nil {
		t.Error("missing file should fail")
	}
	if _, err := FindUSDT("../symbolize/testdata/debuginfo/lib.so", "a", "b"); err == nil || !strings.Contains(err.Error(), "has no USDT probes") {
		t.Errorf("file without probes: %v", err)
	}
}
