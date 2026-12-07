package spec

import (
	"strings"
	"testing"
	"time"
)

func TestParsePoint(t *testing.T) {
	good := map[string]Point{
		"kprobe:vfs_fsync_range":                             {Kind: KindKprobe, Symbol: "vfs_fsync_range"},
		"kretprobe:tcp_sendmsg":                              {Kind: KindKretprobe, Symbol: "tcp_sendmsg"},
		"kprobe:do_sys_openat2.isra.0":                       {Kind: KindKprobe, Symbol: "do_sys_openat2.isra.0"},
		"uprobe:/usr/lib/aarch64-linux-gnu/libc.so.6:malloc": {Kind: KindUprobe, Target: "/usr/lib/aarch64-linux-gnu/libc.so.6", Symbol: "malloc"},
		"uprobe:libc:malloc":                                 {Kind: KindUprobe, Target: "libc", Symbol: "malloc"},
		"uretprobe:pid:1234:handle_request":                  {Kind: KindUretprobe, Target: "pid:1234", Symbol: "handle_request"},
		"tracepoint:block:block_rq_issue":                    {Kind: KindTracepoint, Target: "block", Symbol: "block_rq_issue"},
		"usdt:/usr/sbin/mysqld:mysql:query__start":           {Kind: KindUSDT, Target: "/usr/sbin/mysqld", Provider: "mysql", Symbol: "query__start"},
		"usdt:pid:42:python:function__entry":                 {Kind: KindUSDT, Target: "pid:42", Provider: "python", Symbol: "function__entry"},
		"usdt:libpthread:libpthread:mutex_acquired":          {Kind: KindUSDT, Target: "libpthread", Provider: "libpthread", Symbol: "mutex_acquired"},
		"perf:sw:page-faults":                                {Kind: KindPerf, Target: "sw", Symbol: "page-faults"},
		"perf:hw:cache-misses":                               {Kind: KindPerf, Target: "hw", Symbol: "cache-misses"},
	}
	for in, want := range good {
		got, err := ParsePoint(in)
		if err != nil || got != want {
			t.Errorf("ParsePoint(%q) = %+v, %v; want %+v", in, got, err, want)
		}
		if err == nil && got.String() != in {
			t.Errorf("%q round-trips as %q", in, got.String())
		}
	}
	bad := map[string]string{
		"vfs_read":                  "want TYPE:",
		"kprobe:":                   "want TYPE:",
		"kprobe:a:b":                "want kprobe:FUNC",
		"uprobe:malloc":             "PATH:SYMBOL",
		"uprobe:/bin/x:":            "PATH:SYMBOL",
		"uprobe:pid:12a:f":          "bad pid",
		"tracepoint:block":          "CATEGORY:NAME",
		"tracepoint:a:b:c":          "CATEGORY:NAME",
		"perf:sw":                   "perf:sw:EVENT",
		"perf:xx:cycles":            "want sw or hw",
		"perf:sw:cycles":            "unknown sw event",
		"perf:hw:cache-misss":       "known: branch-misses",
		"perf:sw:a:b":               "perf:sw:EVENT",
		"builtin:offcpu":            "used as recipes",
		"usdt:/bin/x:n":             "usdt:PATH:PROVIDER:NAME",
		"usdt:/bin/x::n":            "usdt:PATH:PROVIDER:NAME",
		"usdt:pid:4x:p:n":           "bad pid",
		"usdt:/bin/x:p-q:n":         "bad provider",
		"fentry:vfs_read":           "unknown type",
		"kprobe:foo;bar":            "bad name",
		"uprobe:/a b/lib.so:malloc": "bad name",
	}
	for in, want := range bad {
		if _, err := ParsePoint(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParsePoint(%q) error = %v, want it to mention %q", in, err, want)
		}
	}
}

func TestParseFull(t *testing.T) {
	s, err := Parse([]byte(`
apiVersion: ufg/v1
name: fsync-latency
title: "fsync latency by stack"
probes:
  - name: fsync
    entry: kprobe:vfs_fsync_range
    exit:  kretprobe:vfs_fsync_range
value:
  mode: latency
stack: user+kernel
filter:
  pid: 42
  comm: postgres
  min: 1ms
  max: 2s
palette: io
`))
	if err != nil {
		t.Fatal(err)
	}
	p := s.Probes[0]
	if p.EntryPoint.Kind != KindKprobe || p.ExitPoint.Kind != KindKretprobe || p.ExitPoint.Symbol != "vfs_fsync_range" {
		t.Errorf("points not filled in: %+v", p)
	}
	if s.Filter.MinValue != uint64(time.Millisecond) || s.Filter.MaxValue != uint64(2*time.Second) {
		t.Errorf("thresholds = %d, %d", s.Filter.MinValue, s.Filter.MaxValue)
	}
	if s.Unit != "ns" || s.Sampling.Every != 1 || s.Filter.PID != 42 || s.DisplayTitle() != "fsync latency by stack" {
		t.Errorf("defaults/fields wrong: %+v", s)
	}
}

func TestDefaults(t *testing.T) {
	s, err := Parse([]byte("apiVersion: ufg/v1\nprobes: [{entry: 'tracepoint:tcp:tcp_retransmit_skb'}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if s.Value.Mode != ModeCount || s.Unit != "events" || s.Stack != StackBoth || s.Sampling.Every != 1 {
		t.Errorf("defaults: %+v", s)
	}
	if s.Probes[0].Name != "tcp_retransmit_skb" || s.Name != "tcp_retransmit_skb" {
		t.Errorf("names default to the symbol: probe %q, spec %q", s.Probes[0].Name, s.Name)
	}
	if got := s.DisplayTitle(); got != "Probe tcp_retransmit_skb: count by stack" {
		t.Errorf("title %q", got)
	}
	if RootFrame("fsync") != "[probe:fsync]" {
		t.Error(RootFrame("fsync"))
	}
}

// TestInvalid covers every static rule: each spec breaks one rule, and the error must name it.
func TestInvalid(t *testing.T) {
	const head = "apiVersion: ufg/v1\n"
	cases := []struct{ yaml, want string }{
		{"probes: [{entry: 'kprobe:f'}]\n", "apiVersion is required"},
		{"apiVersion: ufg/v2\nprobes: [{entry: 'kprobe:f'}]\n", "not supported"},
		{head + "probes: [{entry: 'kprobe:f'}]\nvalu: {mode: count}\n", "field valu not found"},
		{head + "probes: []\n", "at least one probe"},
		{head + "probes: [{name: x}]\n", "entry is required"},
		{head + "probes: [{entry: 'kprobe:f'}, {entry: 'kprobe:f'}]\n", "duplicate name"},
		{head + "probes: [{name: 'a b', entry: 'kprobe:f'}]\n", "name \"a b\""},
		{head + "name: 'x;y'\nprobes: [{entry: 'kprobe:f'}]\n", "name \"x;y\""},
		{head + "probes: [{entry: 'kprobe:f'}]\nvalue: {mode: sum}\n", "value.mode \"sum\""},
		// latency
		{head + "probes: [{entry: 'kprobe:f'}]\nvalue: {mode: latency}\n", "needs an exit"},
		{head + "probes: [{entry: 'kretprobe:f', exit: 'kretprobe:f'}]\nvalue: {mode: latency}\n", "is a return probe"},
		{head + "probes: [{entry: 'kprobe:f', exit: 'uretprobe:/bin/x:f'}]\nvalue: {mode: latency}\n", "cannot pair with a kernel entry"},
		{head + "probes: [{entry: 'uprobe:/bin/x:f', exit: 'kretprobe:f'}]\nvalue: {mode: latency}\n", "cannot pair with a user entry"},
		{head + "probes: [{entry: 'kprobe:f', exit: 'kretprobe:f'}]\n", "exit is only used with mode latency"},
		{head + "probes: [{entry: 'tracepoint:a:b', match: dev}]\n", "needs mode latency"},
		{head + "probes: [{entry: 'tracepoint:a:b', exit: 'tracepoint:a:c', match: [a, b, c]}]\nvalue: {mode: latency}\n", "at most 2 keys"},
		{head + "probes: [{entry: 'kprobe:f', exit: 'kretprobe:f', match: arg1}]\nvalue: {mode: latency}\n", "kretprobe:f has no arguments"},
		{head + "probes: [{entry: 'kprobe:f', exit: 'tracepoint:a:c', match: dev}]\nvalue: {mode: latency}\n", "kprobe:f has no fields"},
		{head + "probes: [{entry: 'kprobe:f', exit: 'kprobe:g', match: arg9}]\nvalue: {mode: latency}\n", "arg1..arg6"},
		{head + "probes: [{entry: 'tracepoint:a:b', exit: 'tracepoint:a:c', match: 'a-b'}]\nvalue: {mode: latency}\n", "field name or argN"},
		// arg / retval / field
		{head + "probes: [{entry: 'kprobe:f'}]\nvalue: {mode: arg}\n", "value.arg 0"},
		{head + "probes: [{entry: 'kprobe:f'}]\nvalue: {mode: arg, arg: 7}\n", "value.arg 7"},
		{head + "probes: [{entry: 'tracepoint:a:b'}]\nvalue: {mode: arg, arg: 1}\n", "kprobe or uprobe entry"},
		{head + "probes: [{entry: 'kprobe:f'}]\nvalue: {mode: count, arg: 1}\n", "only used with mode arg"},
		{head + "probes: [{entry: 'kprobe:f'}]\nvalue: {mode: retval}\n", "kretprobe or uretprobe"},
		{head + "probes: [{entry: 'kprobe:f'}]\nvalue: {mode: field, field: bytes}\n", "tracepoint entry"},
		{head + "probes: [{entry: 'tracepoint:a:b'}]\nvalue: {mode: field}\n", "value.field \"\""},
		{head + "probes: [{entry: 'tracepoint:a:b'}]\nvalue: {mode: count, field: x}\n", "only used with mode field"},
		// other fields
		{head + "probes: [{entry: 'kprobe:f'}]\nstack: both\n", "stack \"both\""},
		{head + "probes: [{entry: 'kprobe:f'}]\nunit: 'k b'\n", "single word"},
		{head + "probes: [{entry: 'kprobe:f'}]\nfilter: {comm: abcdefghijklmnop}\n", "at most 15 bytes"},
		{head + "probes: [{entry: 'kprobe:f'}]\nfilter: {min: 1}\n", "does not apply to mode count"},
		{head + "probes: [{entry: 'kprobe:f', exit: 'kretprobe:f'}]\nvalue: {mode: latency}\nfilter: {min: 5}\n", "want a duration"},
		{head + "probes: [{entry: 'kprobe:f'}]\nvalue: {mode: arg, arg: 1}\nfilter: {min: 1ms}\n", "non-negative integer"},
		{head + "probes: [{entry: 'kprobe:f'}]\nvalue: {mode: arg, arg: 1}\nfilter: {min: 10, max: 5}\n", "below filter.min"},
		{head + "probes: [{entry: 'kprobe:f'}]\nvalue: {mode: arg, arg: 1}\nsampling: {every: 10}\n", "only works with mode count"},
		// usdt
		{head + "probes: [{entry: 'usdt:/bin/x:p:n'}]\nvalue: {mode: arg, arg: 1}\n", "usdt probes is not supported yet"},
		{head + "probes: [{entry: 'usdt:/bin/x:p:start', exit: 'kretprobe:f'}]\nvalue: {mode: latency}\n", "cannot pair with a user entry"},
		{head + "probes: [{entry: 'kprobe:f', exit: 'usdt:/bin/x:p:done'}]\nvalue: {mode: latency}\n", "cannot pair with a kernel entry"},
		{head + "probes: [{entry: 'usdt:/bin/x:p:n'}]\nvalue: {mode: retval}\n", "kretprobe or uretprobe"},
	}
	for _, c := range cases {
		_, err := Parse([]byte(c.yaml))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("spec:\n%s\nerror = %v\nwant it to mention %q", c.yaml, err, c.want)
		}
	}
	// Several errors are reported at once, so they need not be fixed one by one.
	_, err := Parse([]byte(head + "probes: [{entry: 'kprobe:f'}]\nstack: x\nunit: 'a b'\n"))
	if err == nil || !strings.Contains(err.Error(), "stack") || !strings.Contains(err.Error(), "unit") {
		t.Errorf("want both errors reported, got %v", err)
	}
}

func TestModesAccepted(t *testing.T) {
	const head = "apiVersion: ufg/v1\n"
	for _, y := range []string{
		head + "probes: [{entry: 'uprobe:libc:malloc'}]\nvalue: {mode: arg, arg: 1}\nunit: bytes\nfilter: {min: 4096}\n",
		head + "probes: [{entry: 'uretprobe:libc:read'}]\nvalue: {mode: retval}\n",
		head + "probes: [{entry: 'tracepoint:syscalls:sys_enter_write'}]\nvalue: {mode: field, field: count}\n",
		head + "probes: [{entry: 'tracepoint:raw_syscalls:sys_enter', exit: 'tracepoint:raw_syscalls:sys_exit'}]\nvalue: {mode: latency}\n",
		head + "probes: [{entry: 'uprobe:pid:7:work', exit: 'uretprobe:pid:7:work'}]\nvalue: {mode: latency}\n",
		head + "probes: [{name: a, entry: 'kprobe:f'}, {name: b, entry: 'tracepoint:x:y'}]\nsampling: {every: 100}\n",
		head + "probes: [{entry: 'usdt:/bin/x:p:n'}]\n",
		head + "probes: [{entry: 'usdt:/bin/x:p:start', exit: 'usdt:/bin/x:p:done'}]\nvalue: {mode: latency}\n",
		head + "probes: [{entry: 'uprobe:/bin/x:f', exit: 'usdt:/bin/x:p:done'}]\nvalue: {mode: latency}\n",
	} {
		if _, err := Parse([]byte(y)); err != nil {
			t.Errorf("spec:\n%s\nrejected: %v", y, err)
		}
	}
}

func TestOneLiner(t *testing.T) {
	s, err := FromOneLiner(OneLiner{Entry: "uprobe:libc:malloc", Value: "arg1"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Value != (Value{Mode: ModeArg, Arg: 1}) || s.Probes[0].Name != "malloc" || s.APIVersion != APIVersion {
		t.Errorf("arg1: %+v", s)
	}
	// latency without exit gets the return probe.
	for entry, exit := range map[string]string{
		"kprobe:vfs_fsync_range": "kretprobe:vfs_fsync_range",
		"uprobe:libc:fsync":      "uretprobe:libc:fsync",
	} {
		s, err := FromOneLiner(OneLiner{Entry: entry, Value: "latency"})
		if err != nil || s.Probes[0].Exit != exit {
			t.Errorf("latency %s: exit %q, %v; want %q", entry, s.Probes[0].Exit, err, exit)
		}
	}
	if s, err := FromOneLiner(OneLiner{Entry: "kprobe:f", Name: "custom"}); err != nil || s.Value.Mode != ModeCount || s.Name != "custom" {
		t.Errorf("default count: %+v %v", s, err)
	}
	if s, err := FromOneLiner(OneLiner{Entry: "tracepoint:syscalls:sys_enter_write", Value: "field:count"}); err != nil || s.Value.Field != "count" {
		t.Errorf("field: %+v %v", s, err)
	}
	for _, c := range []struct {
		o    OneLiner
		want string
	}{
		{OneLiner{Entry: "tracepoint:a:b", Value: "latency"}, "needs --exit"},
		{OneLiner{Entry: "usdt:/bin/x:p:start", Value: "latency"}, "needs --exit for usdt"},
		{OneLiner{Entry: "kprobe:f", Value: "argx"}, "want argN"},
		{OneLiner{Entry: "kprobe:f", Value: "bytes"}, "want count, latency"},
		{OneLiner{Entry: "kprobe:f", Value: "arg9"}, "value.arg 9"},
	} {
		if _, err := FromOneLiner(c.o); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: error %v, want %q", c.o, err, c.want)
		}
	}
}

func TestPerfSpec(t *testing.T) {
	// Aliases normalize to the standard name.
	if p, err := ParsePoint("perf:hw:cycles"); err != nil || p.Symbol != "cpu-cycles" {
		t.Errorf("alias: %+v %v", p, err)
	}
	parse := func(y string) (*ProbeSpec, error) { return Parse([]byte("apiVersion: ufg/v1\n" + y)) }

	// Default sampling: cpu-clock at 99 Hz (samples), page-faults one event each.
	s, err := parse("probes: [{entry: 'perf:sw:cpu-clock'}]\n")
	if err != nil {
		t.Fatal(err)
	}
	if f, per := s.PerfSampling(s.Probes[0]); f != 99 || per != 0 || s.Weight(s.Probes[0]) != 1 || s.Unit != "samples" {
		t.Errorf("cpu-clock: freq %d period %d weight %d unit %s", f, per, s.Weight(s.Probes[0]), s.Unit)
	}
	s, err = parse("probes: [{entry: 'perf:sw:page-faults'}]\nsampling: {every: 10}\n")
	if err != nil {
		t.Fatal(err)
	}
	if f, per := s.PerfSampling(s.Probes[0]); f != 0 || per != 10 || s.Weight(s.Probes[0]) != 10 || s.Unit != "faults" {
		t.Errorf("page-faults every 10: freq %d period %d unit %s", f, per, s.Unit)
	}
	s, err = parse("probes: [{entry: 'perf:hw:cache-misses'}]\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, per := s.PerfSampling(s.Probes[0]); per != 10000 || s.Weight(s.Probes[0]) != 10000 || s.Unit != "misses" {
		t.Errorf("cache-misses default period %d unit %s", per, s.Unit)
	}
	s, err = parse("probes: [{entry: 'perf:sw:page-faults'}]\nsampling: {freq: 49}\n")
	if err != nil || s.Unit != "samples" || s.Weight(s.Probes[0]) != 1 {
		t.Errorf("freq: %v %+v", err, s)
	}
	// Derived units are recomputed on revalidation; explicit ones stay.
	s, _ = parse("probes: [{entry: 'perf:sw:page-faults'}]\n")
	s.Sampling.Freq = 49
	if err := s.Validate(); err != nil || s.Unit != "samples" {
		t.Errorf("revalidate with freq: %v unit %s", err, s.Unit)
	}
	s.SetUnit("hits")
	if err := s.Validate(); err != nil || s.Unit != "hits" {
		t.Errorf("explicit unit: %v unit %s", err, s.Unit)
	}
	// Mixed units fall back to events.
	s, err = parse("probes: [{name: a, entry: 'perf:sw:page-faults'}, {name: b, entry: 'perf:sw:context-switches'}]\n")
	if err != nil || s.Unit != "events" {
		t.Errorf("mixed units: %v %s", err, s.Unit)
	}

	for y, want := range map[string]string{
		"probes: [{entry: 'perf:sw:page-faults'}]\nvalue: {mode: latency}\n":                   "only work with mode count",
		"probes: [{entry: 'kprobe:f', exit: 'perf:sw:page-faults'}]\nvalue: {mode: latency}\n": "only work with mode count",
		"probes: [{entry: 'kprobe:f'}]\nsampling: {freq: 99}\n":                                "every probe is a perf probe",
		"probes: [{entry: 'perf:sw:page-faults'}]\nsampling: {freq: 99, every: 3}\n":           "mutually exclusive",
	} {
		if _, err := parse(y); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", y, err, want)
		}
	}
}

func TestPerfOneLiner(t *testing.T) {
	s, err := FromOneLiner(OneLiner{Entry: "perf:sw:faults"})
	if err != nil || s.Probes[0].Name != "page-faults" || s.Unit != "faults" {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := FromOneLiner(OneLiner{Entry: "perf:sw:page-faults", Value: "latency"}); err == nil {
		t.Error("perf latency should fail")
	}
}

func TestMatch(t *testing.T) {
	for y, want := range map[string]string{
		"match: [dev, sector]": "dev,sector",
		"match: 'dev, sector'": "dev,sector",
		"match: field:sector":  "sector",
	} {
		s, err := Parse([]byte("apiVersion: ufg/v1\nprobes: [{entry: 'tracepoint:block:block_rq_issue', exit: 'tracepoint:block:block_rq_complete', " + strings.TrimSuffix(y, "") + "}]\nvalue: {mode: latency}\n"))
		if err != nil {
			t.Fatalf("%s: %v", y, err)
		}
		var got []string
		for _, k := range s.Probes[0].MatchKeys {
			got = append(got, k.String())
		}
		if strings.Join(got, ",") != want {
			t.Errorf("%s: keys %v, want %s", y, got, want)
		}
	}
	s, err := Parse([]byte("apiVersion: ufg/v1\nprobes: [{entry: 'kprobe:blk_mq_start_request', exit: 'kprobe:blk_mq_end_request', match: arg1}]\nvalue: {mode: latency}\n"))
	if err != nil || s.Probes[0].MatchKeys[0] != (MatchKey{Arg: 1}) {
		t.Errorf("arg match: %v", err)
	}
}
