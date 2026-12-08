package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ufg/internal/collector"
	"ufg/internal/profile"
)

func TestTruncationHint(t *testing.T) {
	proc := profile.Frame{Name: "node", Kind: profile.KindProcess}
	u := func(n string) profile.Frame { return profile.Frame{Name: n, Kind: profile.KindUser} }
	cut := &profile.Profile{Samples: []profile.Sample{ // stops at Invoke, as on the 412MB x86 machine
		{Stack: []profile.Frame{proc, u("v8::internal::Invoke"), u("Builtins_JSEntry"), u("spin")}, Value: 480},
	}, Meta: map[string]string{}}
	whole := &profile.Profile{Samples: []profile.Sample{
		{Stack: []profile.Frame{proc, u("thread_start"), u("node::worker::Worker::Run"), u("spin")}, Value: 480},
	}, Meta: map[string]string{}}
	fp := collector.Options{Unwind: collector.UnwindFP, PID: 7}
	dwarf := collector.Options{Unwind: collector.UnwindDWARF, PID: 7}
	withMeta := func(m map[string]string) *profile.Profile { c := *cut; c.Meta = m; return &c }

	for _, c := range []struct {
		name   string
		p      *profile.Profile
		opts   collector.Options
		swapKB uint64
		want   []string // all must appear; none means no hint
		not    []string
	}{
		{"complete stacks", whole, fp, 50000, nil, nil},
		{"fp, no swap", cut, fp, 0, []string{"100% of user stacks", "without frame pointers. Try --unwind dwarf."}, []string{"swap"}},
		{"fp, whole system", cut, collector.Options{Unwind: collector.UnwindFP}, 0, []string{"--unwind dwarf together with -p PID"}, nil},
		{"fp, small swap is noise", cut, fp, 512, []string{"Try --unwind dwarf."}, []string{"in swap"}},
		{"fp, swapped out", cut, fp, 50032, []string{"process 7 has 48 MB in swap", "frame pointers and --unwind dwarf alike", "Free memory"},
			[]string{"Try --unwind dwarf."}},
		{"dwarf, unreadable", withMeta(map[string]string{"unwind.read_ra": "496", "unwind.no_rule": "7936"}), dwarf, 42020,
			[]string{"(496 of 496)", "read_ra/read_fp", "swapped out (process 7 has 41 MB in swap)."}, []string{"Try --unwind dwarf"}},
		{"dwarf, unreadable, swap unknown", withMeta(map[string]string{"unwind.read_ra": "300", "unwind.read_fp": "10", "unwind.end": "100"}), dwarf, 0,
			[]string{"(310 of 410)", "most likely swapped out.\n"}, nil},
		{"dwarf, other stops", withMeta(map[string]string{"unwind.read_ra": "10", "unwind.bad_cfa": "400"}), dwarf, 0, nil, nil},
	} {
		got := truncationHint(c.p, c.opts, c.opts.PID, c.swapKB)
		if len(c.want) == 0 && got != "" {
			t.Errorf("%s: want no hint, got:\n%s", c.name, got)
		}
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: want %q in:\n%s", c.name, w, got)
			}
		}
		for _, w := range c.not {
			if strings.Contains(got, w) {
				t.Errorf("%s: do not want %q in:\n%s", c.name, w, got)
			}
		}
	}
}

func TestVMSwapKB(t *testing.T) {
	proc := t.TempDir()
	os.MkdirAll(filepath.Join(proc, "7"), 0o755)
	os.WriteFile(filepath.Join(proc, "7", "status"), []byte("Name:\tnode\nVmRSS:\t  108968 kB\nVmSwap:\t   42904 kB\nThreads:\t11\n"), 0o644)
	if got := vmSwapKB(proc, 7); got != 42904 {
		t.Errorf("vmSwapKB = %d, want 42904", got)
	}
	if got := vmSwapKB(proc, 8); got != 0 {
		t.Errorf("no such process: %d, want 0", got)
	}
}
