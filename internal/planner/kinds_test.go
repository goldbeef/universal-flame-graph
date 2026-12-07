package planner

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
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
		{"offcpu", map[string]string{"F": "199"}},   // oncpu 的参数
		{"oncpu", map[string]string{"p": "1"}},      // 进程由命令行给出
		{"offcpu", map[string]string{"state": "X"}}, // 不是 R/S/D
		{"pagefault", map[string]string{"fault": "huge"}},
		{"oncpu", map[string]string{"F": "0"}},
		{"cpu", nil}, // 不是类型（是配方名）
	} {
		if _, err := builtinArgs(bad.typ, bad.flags); err == nil {
			t.Errorf("%s %v should be rejected", bad.typ, bad.flags)
		}
	}
}

// 模型交出内置火焰图与配方两种方案；错误的方案退回后改正。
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
	if f := plan.FileContent("磁盘等待", at); !strings.HasPrefix(f, "#!/bin/sh\n") || !strings.Contains(f, "exec \"${UFG:-ufg}\" record offcpu --state D \"$@\"\n") || plan.FileName(at) != "plan-20261207-010203.sh" {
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

	// 指向内置火焰图的配方；不存在的配方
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

// 交互从关键词匹配到的配方开始：不调用模型；之后的修改意见告诉模型起点是哪个配方。
func TestSeedRecipe(t *testing.T) {
	api := &fakeAPI{replies: []string{
		toolCalls(submitJSON(t, map[string]any{"kind": "builtin", "builtin": "offcpu", "flags": map[string]string{"state": "D"}, "rationale": "x"})),
	}}
	pl, _ := newPlanner(t, api)
	pl.Ask = func(string, []string) (string, error) { return "", nil }
	s := pl.Start(Request{Description: "磁盘慢", PID: 4242})
	seed, err := s.CheckRecipe("block-io-latency", nil, "matched")
	if err != nil || seed.Source != "recipe" || len(api.reqs) != 0 {
		t.Fatalf("seed %+v err %v (requests %d)", seed, err, len(api.reqs))
	}
	if _, err := s.CheckRecipe("block-io-latency", map[string]string{"nope": "1"}, ""); err == nil {
		t.Error("an unknown param should fail")
	}
	s.SeedRecipe(seed, "块设备请求延迟")
	s.Revise("看线程在 D 状态等多久")
	plan, err := s.Next(context.Background())
	if err != nil || plan.Kind != KindBuiltin {
		t.Fatalf("revised %+v %v", plan, err)
	}
	m := api.reqs[0].Messages
	if fb := m[len(m)-1].Content; !strings.Contains(fb, "keyword matcher picked recipe block-io-latency") || !strings.Contains(fb, "D 状态") {
		t.Errorf("first model request should carry the seed and the feedback: %q", fb)
	}
	if !strings.Contains(m[0].Content, "- offcpu: ") || !strings.Contains(m[0].Content, "state: blocked-thread states") {
		t.Error("the system prompt should list the builtin graphs and their flags")
	}
}

// 进度：每一轮先报「等模型」，再报回复（耗时、token、调用的工具），工具执行完再报一次。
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
