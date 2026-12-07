package main

import (
	"strings"
	"testing"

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
	got := planTable(sp)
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
