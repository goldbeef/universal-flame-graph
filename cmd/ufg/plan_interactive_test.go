package main

import (
	"errors"
	"flag"
	"strings"
	"testing"

	"ufg/internal/planner"
	"ufg/internal/profile"
	"ufg/internal/recipe"
	"ufg/internal/spec"
)

func TestPlanTable(t *testing.T) {
	sp, err := spec.Parse([]byte(`apiVersion: ufg/v1
name: io
probes:
  - name: blk
    entry: tracepoint:block:block_rq_issue
    exit:  tracepoint:block:block_rq_complete
    match: [dev, sector]
  - name: fsync
    entry: kprobe:vfs_fsync_range
    exit: kretprobe:vfs_fsync_range
value: {mode: latency}
stack: user+kernel
filter: {min: 1ms, comm: mysqld}
`))
	if err != nil {
		t.Fatal(err)
	}
	got := probeTable(sp)
	for _, want := range []string{
		"#  NAME   TYPE", "1  blk    tracepoint  tracepoint:block:block_rq_issue  tracepoint:block:block_rq_complete  dev,sector",
		"2  fsync  kprobe", "kretprobe:vfs_fsync_range           -",
		"value: latency, unit ns, stack user+kernel; filter comm=mysqld min=1ms\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("table lacks %q:\n%s", want, got)
		}
	}
}

// The builtin graph flags the planner lets the model set must all be real ufg record flags (with
// parseable values).
func TestBuiltinFlagsExistInRecord(t *testing.T) {
	for _, typ := range profile.TypeNames() {
		args := append(planner.BuiltinSampleArgs(typ), "-h")
		if err := runRecord(args); !errors.Is(err, flag.ErrHelp) {
			t.Errorf("ufg record %s: %v (want only the help request)", strings.Join(args, " "), err)
		}
	}
}

func TestDescribePlan(t *testing.T) {
	b := &planner.Plan{Kind: planner.KindBuiltin, Builtin: "offcpu", Args: []string{"offcpu", "--state", "D"}}
	if got := describePlan(b); !strings.Contains(got, "builtin flame graph: offcpu") || !strings.Contains(got, "command: ufg record offcpu --state D") {
		t.Errorf("builtin:\n%s", got)
	}
	r, err := recipe.Get("block-io-latency")
	if err != nil {
		t.Fatal(err)
	}
	p, err := planner.RecipePlan(r, map[string]string{"min": "5ms"}, "")
	if err != nil {
		t.Fatal(err)
	}
	got := describePlan(p)
	for _, want := range []string{"recipe: block-io-latency — ", "params: min=5ms", "tracepoint:block:block_rq_issue", "command: ufg record --recipe block-io-latency --set min=5ms"} {
		if !strings.Contains(got, want) {
			t.Errorf("recipe description lacks %q:\n%s", want, got)
		}
	}
	p, _ = planner.RecipePlan(r, nil, "")
	if got := describePlan(p); !strings.Contains(got, "min=0 (default)") {
		t.Errorf("default params should be marked:\n%s", got)
	}
}
