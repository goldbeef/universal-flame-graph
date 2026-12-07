package spec

import (
	"path/filepath"
	"strings"
	"testing"
)

// fakeEnv builds a fake /proc, tracefs and debugfs.
func fakeEnv(t *testing.T) Env {
	t.Helper()
	root := t.TempDir()
	proc, tracing, debug := filepath.Join(root, "proc"), filepath.Join(root, "tracing"), filepath.Join(root, "debug")
	write(t, filepath.Join(proc, "kallsyms"), `ffff800080010000 T _text
ffff800080300000 T vfs_read
ffff800080300100 T vfs_write
ffff800080300200 t do_sys_openat2.isra.0
ffff800080300300 t vfs_notrace_fn
ffff800080300400 T __arm64_sys_write
ffff800080300500 T do_int3
ffff800080300600 D some_data
ffff800080400000 t mod_fn	[ext4]
`)
	write(t, filepath.Join(tracing, "available_filter_functions"), "vfs_read\nvfs_write\ndo_sys_openat2.isra.0\n__arm64_sys_write\nmod_fn [ext4]\n")
	write(t, filepath.Join(debug, "kprobes/blacklist"), "0xffff800080300500-0xffff800080300540\tdo_int3\n")
	write(t, filepath.Join(tracing, "events/block/block_rq_issue/format"), blockRqIssueFormat)
	write(t, filepath.Join(tracing, "events/syscalls/sys_exit_read/format"), sysExitReadFormat)
	write(t, filepath.Join(tracing, "events/block/block_rq_complete/format"), blockRqCompleteFormat)
	write(t, filepath.Join(tracing, "events/syscalls/sys_enter_write/format"), sysEnterWrite70Format)
	old := DebugFS
	DebugFS = debug
	t.Cleanup(func() { DebugFS = old })
	return Env{ProcRoot: proc, TracingDirs: []string{tracing}, LibDirs: []string{"../symbolize/testdata/debuginfo"}}
}

func mustParse(t *testing.T, y string) *ProbeSpec {
	t.Helper()
	s, err := Parse([]byte("apiVersion: ufg/v1\n" + y))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCheck(t *testing.T) {
	env := fakeEnv(t)
	cases := []struct {
		yaml string
		want []string // each expected finding (a substring), in order; empty means no findings
	}{
		{"probes: [{entry: 'kprobe:vfs_read'}]\n", nil},
		{"probes: [{entry: 'kprobe:mod_fn'}]\n", nil},
		{"probes: [{entry: 'kprobe:vfs_read', exit: 'kretprobe:vfs_read'}]\nvalue: {mode: latency}\n", nil},
		{"probes: [{entry: 'kprobe:vfs_reed'}]\n", []string{"error: probe vfs_reed: kprobe:vfs_reed: kernel function not found"}},
		{"probes: [{entry: 'kprobe:do_sys_openat2'}]\n", []string{"did you mean: do_sys_openat2.isra.0"}},
		{"probes: [{entry: 'kprobe:some_data'}]\n", []string{"kernel function not found"}},
		{"probes: [{entry: 'kprobe:do_int3'}]\n", []string{"error: probe do_int3: kprobe:do_int3: function is on the kprobe blacklist"}},
		{"probes: [{entry: 'kprobe:vfs_notrace_fn'}]\n", []string{"warning: probe vfs_notrace_fn: kprobe:vfs_notrace_fn: not in available_filter_functions"}},
		{"probes: [{entry: 'kprobe:__arm64_sys_write'}]\nvalue: {mode: arg, arg: 3}\n", []string{"warning:", "syscall wrappers take one argument"}},
		{"probes: [{entry: 'kprobe:vfs_read', exit: 'kretprobe:vfs_raed'}]\nvalue: {mode: latency}\n", []string{"kretprobe:vfs_raed: kernel function not found"}},
		{"probes: [{entry: 'tracepoint:block:block_rq_issue'}]\n", nil},
		{"probes: [{entry: 'tracepoint:block:block_rq_issue'}]\nvalue: {mode: field, field: bytes}\n", nil},
		{"probes: [{entry: 'tracepoint:block:block_rq_issue'}]\nvalue: {mode: field, field: rwbs}\n", []string{"not an integer"}},
		{"probes: [{entry: 'tracepoint:block:rq_issue'}]\n", []string{"tracepoint not found; did you mean: block:block_rq_issue"}},
		{"probes: [{entry: 'uprobe:lib:exported_fn'}]\n", nil},
		// hidden_fn is only in the separate debug file: uprobes only see the file's own symbol table.
		{"probes: [{entry: 'uprobe:lib:hidden_fn'}]\n", []string{"symbol not found", "the file is stripped"}},
		{"probes: [{entry: 'uprobe:lib:exported'}]\n", []string{"did you mean: exported_fn"}},
		{"probes: [{entry: 'uprobe:nolib:f'}]\n", []string{"uprobe target nolib"}},
		{"probes: [{entry: 'usdt:" + abs(t, usdtFixture) + ":fix:start'}]\n", nil},
		{"probes: [{entry: 'usdt:" + abs(t, usdtFixture) + ":fix:tock'}]\n", []string{"no USDT probe fix:tock", "did you mean: fix:tick"}},
		{"probes: [{entry: 'usdt:lib:fix:start'}]\n", []string{"has no USDT probes"}},
		// match fields must exist at both entry and exit, and be integers.
		{"probes: [{entry: 'tracepoint:block:block_rq_issue', exit: 'tracepoint:block:block_rq_complete', match: [dev, sector]}]\nvalue: {mode: latency}\n", nil},
		{"probes: [{entry: 'tracepoint:block:block_rq_issue', exit: 'tracepoint:block:block_rq_complete', match: [dev, bytes]}]\nvalue: {mode: latency}\n", []string{"block_rq_complete", "match:", "bytes"}},
		{"probes: [{entry: 'tracepoint:block:block_rq_issue', exit: 'tracepoint:block:block_rq_complete', match: rwbs}]\nvalue: {mode: latency}\n", []string{"block_rq_issue", "not an integer", "block_rq_complete", "not an integer"}},
		// a syscall entry event with __data_loc: warn about missed events and suggest an alternative.
		{"probes: [{entry: 'tracepoint:syscalls:sys_enter_write'}]\n", []string{"warning:", "miss", "syscalls:sys_exit_write"}},
		{"probes: [{entry: 'tracepoint:syscalls:sys_exit_read'}]\n", nil},
		// two probes report separately.
		{"probes: [{name: a, entry: 'kprobe:nope1'}, {name: b, entry: 'kprobe:nope2'}]\n", []string{"probe a:", "probe b:"}},
	}
	for _, c := range cases {
		got := env.Check(mustParse(t, c.yaml), 0)
		var lines []string
		for _, f := range got {
			lines = append(lines, f.String())
		}
		all := strings.Join(lines, "\n")
		if len(c.want) == 0 && len(got) != 0 {
			t.Errorf("spec:\n%sunexpected findings:\n%s", c.yaml, all)
		}
		at := 0
		for _, w := range c.want {
			i := strings.Index(all[at:], w)
			if i < 0 {
				t.Errorf("spec:\n%sfindings:\n%s\nwant %q (in order)", c.yaml, all, w)
				break
			}
			at += i + len(w)
		}
	}
}

func TestCheckSeverity(t *testing.T) {
	env := fakeEnv(t)
	if f := env.Check(mustParse(t, "probes: [{entry: 'kprobe:vfs_notrace_fn'}]\n"), 0); HasErrors(f) || len(f) != 1 {
		t.Errorf("notrace should be a single warning: %v", f)
	}
	if f := env.Check(mustParse(t, "probes: [{entry: 'kprobe:nope'}]\n"), 0); !HasErrors(f) {
		t.Errorf("missing function should be an error: %v", f)
	}
	// Without readable kallsyms there is only a warning; recording is not blocked.
	env.ProcRoot = t.TempDir()
	if f := env.Check(mustParse(t, "probes: [{entry: 'kprobe:vfs_read'}]\n"), 0); HasErrors(f) || len(f) != 1 || !strings.Contains(f[0].Message, "cannot check kernel symbols") {
		t.Errorf("unreadable kallsyms: %v", f)
	}
}

func TestLists(t *testing.T) {
	env := fakeEnv(t)
	fns, err := env.KernelFunctions()
	if err != nil || strings.Join(fns, ",") != "__arm64_sys_write,do_sys_openat2.isra.0,mod_fn,vfs_read,vfs_write" {
		t.Errorf("kernel functions %v, %v", fns, err)
	}
	tps, err := env.Tracepoints()
	if err != nil || strings.Join(tps, ",") != "block:block_rq_complete,block:block_rq_issue,syscalls:sys_enter_write,syscalls:sys_exit_read" {
		t.Errorf("tracepoints %v, %v", tps, err)
	}
	syms, stripped, err := UserFunctions("../symbolize/testdata/debuginfo/lib.so")
	if err != nil || !stripped || !contains(syms, "exported_fn") || contains(syms, "hidden_fn") {
		t.Errorf("stripped lib: %v stripped=%v %v", syms, stripped, err)
	}
	syms, stripped, err = UserFunctions("../symbolize/testdata/debuginfo/lib.so.debug")
	if err != nil || stripped || !contains(syms, "hidden_fn") {
		t.Errorf("debug file: %v stripped=%v %v", syms, stripped, err)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestOverhead(t *testing.T) {
	kp := mustParse(t, "probes: [{entry: 'kprobe:f'}]\n").Probes[0]
	up := mustParse(t, "probes: [{entry: 'uprobe:/bin/x:f'}]\n").Probes[0]
	lat := mustParse(t, "probes: [{entry: 'uprobe:/bin/x:f', exit: 'uretprobe:/bin/x:f'}]\nvalue: {mode: latency}\n").Probes[0]
	for _, c := range []struct {
		p      Probe
		rate   float64
		stacks bool
		want   float64
	}{
		{kp, 10000, true, 0.02},   // 10k/s × 2µs
		{kp, 10000, false, 0.005}, // no stacks (precheck)
		{up, 10000, true, 0.045},  // 10k/s × 4.5µs
		{lat, 10000, true, 0.075}, // plus 3µs for the exit
	} {
		if got := Overhead(c.p, c.rate, c.stacks); got < c.want*0.999 || got > c.want*1.001 {
			t.Errorf("Overhead(%s, %.0f/s, stacks=%v) = %.4f, want %.4f", c.p.Entry, c.rate, c.stacks, got, c.want)
		}
	}
	for over, want := range map[float64]uint32{0.01: 1, 0.05: 1, 0.051: 2, 0.5: 10, 1.23: 25} {
		if got := SuggestEvery(over); got != want {
			t.Errorf("SuggestEvery(%.3f) = %d, want %d", over, got, want)
		}
	}
}

func abs(t *testing.T, p string) string {
	t.Helper()
	a, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
