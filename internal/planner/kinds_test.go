package planner

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ufg/internal/spec"
)

func submitJSON(t *testing.T, v map[string]any) [2]string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return [2]string{submitTool, string(b)}
}

func TestBuiltinArgs(t *testing.T) {
	args, err := builtinArgs("offcpu", map[string]string{"state": "D", "--min-block": "1ms", "kernel-only": "false"})
	if err != nil || !slices.Equal(args, []string{"offcpu", "--min-block", "1ms", "--state", "D"}) {
		t.Errorf("args %q, err %v", args, err)
	}
	for _, bad := range []struct {
		typ   string
		flags map[string]string
	}{
		{"offcpu", map[string]string{"F": "199"}},   // an oncpu flag
		{"oncpu", map[string]string{"p": "1"}},      // the process comes from the command line
		{"offcpu", map[string]string{"state": "X"}}, // not R/S/D
		{"pagefault", map[string]string{"fault": "huge"}},
		{"oncpu", map[string]string{"F": "0"}},
		{"cpu", nil}, // not a type (a recipe name)
	} {
		if _, err := builtinArgs(bad.typ, bad.flags); err == nil {
			t.Errorf("%s %v should be rejected", bad.typ, bad.flags)
		}
	}
}

// The model submits a builtin graph and a recipe plan; invalid plans are returned and corrected.
func TestSubmitKinds(t *testing.T) {
	api := &fakeAPI{replies: []string{
		toolCalls(submitJSON(t, map[string]any{"kind": "builtin", "builtin": "offcpu", "flags": map[string]string{"F": "199"}, "rationale": "x"})),
		toolCalls(submitJSON(t, map[string]any{"kind": "builtin", "builtin": "offcpu", "flags": map[string]string{"state": "D"}, "rationale": "disk waits"})),
	}}
	pl, _ := newPlanner(t, api)
	plan, err := pl.Plan(context.Background(), Request{Description: "x", PID: 4242})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Kind != KindBuiltin || !slices.Equal(plan.RecordArgs(""), []string{"offcpu", "--state", "D"}) || plan.Rationale != "disk waits" {
		t.Errorf("builtin plan %+v", plan)
	}
	if m := api.reqs[1].Messages; !strings.Contains(m[len(m)-1].Content, "offcpu takes no flag --F") {
		t.Errorf("the bad flag should be explained to the model: %q", m[len(m)-1].Content)
	}
	at := time.Date(2026, 12, 7, 1, 2, 3, 0, time.UTC)
	if f := plan.FileContent("waiting on disk", at); !strings.HasPrefix(f, "#!/bin/sh\n") || !strings.Contains(f, "exec \"${UFG:-ufg}\" record offcpu --state D \"$@\"\n") || plan.FileName(at) != "plan-20261207-010203.sh" {
		t.Errorf("saved builtin plan %q as %s", f, plan.FileName(at))
	}

	api = &fakeAPI{replies: []string{
		toolCalls(submitJSON(t, map[string]any{"kind": "recipe", "recipe": "block-io-latency", "params": map[string]string{"min": "lots"}, "rationale": "x"})),
		toolCalls(submitJSON(t, map[string]any{"kind": "recipe", "recipe": "block-io-latency", "params": map[string]string{"min": "5ms"}, "rationale": "slow disk"})),
	}}
	pl, _ = newPlanner(t, api)
	plan, err = pl.Plan(context.Background(), Request{Description: "x", PID: 4242})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Kind != KindRecipe || plan.Spec == nil || plan.Spec.Filter.Min != "5ms" ||
		!slices.Equal(plan.RecordArgs(""), []string{"--recipe", "block-io-latency", "--set", "min=5ms"}) {
		t.Errorf("recipe plan %+v args %q", plan, plan.RecordArgs(""))
	}
	if m := api.reqs[1].Messages; !strings.Contains(m[len(m)-1].Content, "not a duration") {
		t.Errorf("the bad param should be explained: %q", m[len(m)-1].Content)
	}

	// a recipe that is a builtin graph; a recipe that does not exist
	api = &fakeAPI{replies: []string{
		toolCalls(submitJSON(t, map[string]any{"kind": "recipe", "recipe": "no-such", "rationale": "x"})),
		toolCalls(submitJSON(t, map[string]any{"kind": "recipe", "recipe": "offcpu", "rationale": "x"})),
	}}
	pl, _ = newPlanner(t, api)
	if plan, err = pl.Plan(context.Background(), Request{Description: "x"}); err != nil {
		t.Fatal(err)
	}
	if plan.Builtin != "offcpu" || !slices.Equal(plan.RecordArgs(""), []string{"offcpu"}) {
		t.Errorf("builtin recipe plan %+v", plan)
	}
}

// Interaction starting from a keyword-matched recipe: no model call; the next change request tells the
// model which recipe it started from.
func TestSeedRecipe(t *testing.T) {
	api := &fakeAPI{replies: []string{
		toolCalls(submitJSON(t, map[string]any{"kind": "builtin", "builtin": "offcpu", "flags": map[string]string{"state": "D"}, "rationale": "x"})),
	}}
	pl, _ := newPlanner(t, api)
	pl.Ask = func(string, []string) (string, error) { return "", nil }
	s := pl.Start(Request{Description: "the disk is slow", PID: 4242})
	seed, err := s.CheckRecipe("block-io-latency", nil, "matched")
	if err != nil || seed.Source != "recipe" || len(api.reqs) != 0 {
		t.Fatalf("seed %+v err %v (requests %d)", seed, err, len(api.reqs))
	}
	if _, err := s.CheckRecipe("block-io-latency", map[string]string{"nope": "1"}, ""); err == nil {
		t.Error("an unknown param should fail")
	}
	s.SeedRecipe(seed, "block request latency")
	s.Revise("show how long threads wait in state D")
	plan, err := s.Next(context.Background())
	if err != nil || plan.Kind != KindBuiltin {
		t.Fatalf("revised %+v %v", plan, err)
	}
	m := api.reqs[0].Messages
	if fb := m[len(m)-1].Content; !strings.Contains(fb, "keyword matcher picked recipe block-io-latency") || !strings.Contains(fb, "state D") {
		t.Errorf("first model request should carry the seed and the feedback: %q", fb)
	}
	if !strings.Contains(m[0].Content, "- offcpu: ") || !strings.Contains(m[0].Content, "state: blocked-thread states") {
		t.Error("the system prompt should list the builtin graphs and their flags")
	}
}

// Progress: each round reports waiting, then the reply (time, tokens, tools called), then once more
// when the tools are done.
func TestProgress(t *testing.T) {
	api := &fakeAPI{replies: []string{
		toolCalls([2]string{"list_tracepoints", `{"pattern":"syscalls:*write*"}`}),
		toolCalls(submitJSON(t, map[string]any{"kind": "builtin", "builtin": "offcpu", "rationale": "x"})),
	}}
	pl, _ := newPlanner(t, api)
	var events []ProgressEvent
	pl.Progress = func(e ProgressEvent) { events = append(events, e) }
	pl.Chat.(*Client).Effort = "low"
	if _, err := pl.Plan(context.Background(), Request{Description: "x"}); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range events {
		s := fmt.Sprintf("%d %s", e.Round, e.Phase)
		if e.Phase == PhaseReply {
			s += " " + strings.Join(e.Calls, ",")
		}
		got = append(got, s)
	}
	want := []string{"1 waiting", "1 reply list_tracepoints(syscalls:*write*)", "1 tools", "2 waiting", "2 reply submit_plan(builtin offcpu)"}
	if !slices.Equal(got, want) {
		t.Errorf("progress\n got %q\nwant %q", got, want)
	}
	if api.reqs[0].ReasoningEffort != "low" {
		t.Errorf("reasoning_effort %q, want low", api.reqs[0].ReasoningEffort)
	}
	if b, _ := json.Marshal(chatRequest{Model: "m"}); strings.Contains(string(b), "reasoning_effort") {
		t.Errorf("reasoning_effort must not be sent when unset (self-hosted servers may reject it): %s", b)
	}
}

func TestOutputName(t *testing.T) {
	for _, c := range []struct {
		p    Plan
		want string
	}{
		{Plan{Kind: KindBuiltin, Builtin: "offwake"}, "offwake.svg"},
		{Plan{Kind: KindRecipe, Recipe: "cpu", Builtin: "oncpu"}, "oncpu.svg"},
		{Plan{Kind: KindRecipe, Recipe: "malloc-bytes", Spec: &spec.ProbeSpec{Name: "malloc-bytes"}}, "malloc-bytes.svg"},
		{Plan{Kind: KindSpec}, ""},
	} {
		if got := c.p.OutputName(); got != c.want {
			t.Errorf("%+v: OutputName = %q, want %q", c.p, got, c.want)
		}
	}
}

// The model may set the process to record when --pid was not given: it must exist, it becomes -p in
// the command, and a later plan without it records the whole system again. With --pid, another pid
// is sent back to the model, and the same pid adds no second -p.
func TestSubmitPID(t *testing.T) {
	api := &fakeAPI{replies: []string{
		toolCalls(submitJSON(t, map[string]any{"kind": "builtin", "builtin": "oncpu", "pid": 99999, "rationale": "x"})),
		toolCalls(submitJSON(t, map[string]any{"kind": "builtin", "builtin": "oncpu", "pid": 4242, "rationale": "process 4242"})),
		toolCalls(submitJSON(t, map[string]any{"kind": "builtin", "builtin": "offcpu", "rationale": "the whole system"})),
	}}
	pl, _ := newPlanner(t, api)
	s := pl.Start(Request{Description: "x"})
	plan, err := s.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if plan.PID != 4242 || !slices.Equal(plan.RecordArgs(""), []string{"oncpu", "-p", "4242"}) {
		t.Errorf("plan for pid 4242: PID %d args %q", plan.PID, plan.RecordArgs(""))
	}
	if f := plan.FileContent("oncpu for pid 4242", time.Now()); !strings.Contains(f, "record oncpu -p 4242 \"$@\"") {
		t.Errorf("saved plan should record only the process:\n%s", f)
	}
	if m := api.reqs[1].Messages; !strings.Contains(m[len(m)-1].Content, "no process 99999") {
		t.Errorf("a pid that does not exist should be explained: %q", m[len(m)-1].Content)
	}
	if u := api.reqs[0].Messages[1].Content; !strings.Contains(u, "set pid in submit_plan") {
		t.Errorf("without --pid the model should be told it can set one: %q", u)
	}
	s.Revise("whole system, off-CPU")
	if plan, err = s.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	if plan.PID != 0 || !slices.Equal(plan.RecordArgs(""), []string{"offcpu"}) {
		t.Errorf("a plan without pid records the whole system: PID %d args %q", plan.PID, plan.RecordArgs(""))
	}

	api = &fakeAPI{replies: []string{
		toolCalls(submitJSON(t, map[string]any{"kind": "builtin", "builtin": "oncpu", "pid": 7, "rationale": "x"})),
		toolCalls(submitJSON(t, map[string]any{"kind": "builtin", "builtin": "oncpu", "pid": "4242", "rationale": "x"})),
	}}
	pl, _ = newPlanner(t, api)
	if plan, err = pl.Plan(context.Background(), Request{Description: "x", PID: 4242}); err != nil {
		t.Fatal(err)
	}
	if plan.PID != 0 || !slices.Equal(plan.RecordArgs(""), []string{"oncpu"}) {
		t.Errorf("with --pid, -p comes from the command line: PID %d args %q", plan.PID, plan.RecordArgs(""))
	}
	if m := api.reqs[1].Messages; !strings.Contains(m[len(m)-1].Content, "fixed the target with --pid 4242") {
		t.Errorf("a pid other than --pid should be sent back: %q", m[len(m)-1].Content)
	}
}
