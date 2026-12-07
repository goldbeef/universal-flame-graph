package planner

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const fsyncSpec = `apiVersion: ufg/v1
name: fsync
probes:
  - name: fsync
    entry: kprobe:vfs_fsync_range
    exit:  kretprobe:vfs_fsync_range
value: {mode: latency}
`

func askArgs(q string, opts ...string) string {
	b, _ := json.Marshal(map[string]any{"question": q, "options": opts})
	return string(b)
}

func hasTool(req chatRequest, name string) bool {
	for _, d := range req.Tools {
		if d.Function.Name == name {
			return true
		}
	}
	return false
}

// 交互：模型先提问（工具调用与文字两种），交出方案；用户提修改意见，模型在同一对话中改方案。
func TestSessionInteractive(t *testing.T) {
	api := &fakeAPI{replies: []string{
		toolCalls([2]string{askUserTool, askArgs("哪种卡顿？", "fsync 写盘", "块设备 I/O")}),
		textReply("是 /home/alice/app/server 这个进程吗？"),
		toolCalls(submit(fsyncSpec, "fsync latency")),
		toolCalls(submit(blkSpec, "block I/O latency instead")),
	}}
	pl, _ := newPlanner(t, api)
	var asked []string
	pl.Ask = func(q string, opts []string) (string, error) {
		asked = append(asked, q+" "+strings.Join(opts, "|"))
		return []string{"fsync 写盘", "是的，/home/alice/app/server"}[len(asked)-1], nil
	}
	s := pl.Start(Request{Description: "写盘偶尔卡顿", PID: 4242})
	plan, err := s.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if plan.Spec.Probes[0].Entry != "kprobe:vfs_fsync_range" || plan.Rounds != 3 {
		t.Errorf("first plan %+v", plan)
	}
	if len(asked) != 2 || asked[0] != "哪种卡顿？ fsync 写盘|块设备 I/O" || !strings.Contains(asked[1], "/home/alice/app/server") {
		t.Errorf("questions shown to the user: %q (placeholders should be restored)", asked)
	}

	s.Revise("改成块设备层的延迟，/home/alice/ 下的那个程序")
	plan, err = s.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if plan.Spec.Probes[0].Entry != "tracepoint:block:block_rq_issue" || plan.Rounds != 4 {
		t.Errorf("revised plan %+v", plan)
	}

	r0, last := api.reqs[0], api.reqs[len(api.reqs)-1]
	if !hasTool(r0, askUserTool) || !strings.Contains(r0.Messages[0].Content, "interactive session") {
		t.Error("interactive mode should offer ask_user and say so in the system prompt")
	}
	// 修改请求：之前的每个工具调用都有回复，最后一条是用户的修改意见（已脱敏）
	var toolMsgs int
	for _, m := range last.Messages {
		if m.Role == "tool" {
			toolMsgs++
		}
	}
	if toolMsgs != 2 {
		t.Errorf("tool replies in the revision request: %d, want 2 (ask_user and the accepted submit_plan)", toolMsgs)
	}
	fb := last.Messages[len(last.Messages)-1]
	if fb.Role != "user" || !strings.Contains(fb.Content, "改成块设备层的延迟") || strings.Contains(fb.Content, "alice") {
		t.Errorf("feedback message %+v: want the user's words, redacted", fb)
	}
	for _, m := range last.Messages {
		if m.Role == "user" && strings.Contains(m.Content, "alice") {
			t.Errorf("unredacted user message sent: %q", m.Content)
		}
	}
}

// 手工编辑：本地校验，不调用模型；之后的修改意见带上编辑后的 spec。
func TestSessionEdited(t *testing.T) {
	api := &fakeAPI{replies: []string{
		toolCalls(submit(blkSpec, "block")),
		toolCalls(submit(fsyncSpec, "fsync")),
	}}
	pl, _ := newPlanner(t, api)
	pl.Ask = func(string, []string) (string, error) { return "", nil }
	s := pl.Start(Request{Description: "disk", PID: 4242})
	if _, err := s.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Check("apiVersion: ufg/v1\nname: x\nprobes: [{name: a, entry: kprobe:no_such_fn}]\nvalue: {mode: count}\n", ""); err == nil {
		t.Error("a probe on a missing kernel function should fail the local check")
	}
	edited, err := s.Check(fsyncSpec, "edited")
	if err != nil || edited.Spec.Probes[0].Entry != "kprobe:vfs_fsync_range" || !strings.Contains(edited.Source, "edited by hand") {
		t.Fatalf("Check: %+v %v", edited, err)
	}
	if len(api.reqs) != 1 {
		t.Errorf("Check should not call the model (requests: %d)", len(api.reqs))
	}
	s.Edited(fsyncSpec)
	s.Revise("只看大于 10ms 的")
	if _, err := s.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	fb := api.reqs[1].Messages[len(api.reqs[1].Messages)-1].Content
	if !strings.Contains(fb, "edited the plan by hand") || !strings.Contains(fb, "kprobe:vfs_fsync_range") || !strings.Contains(fb, "大于 10ms") {
		t.Errorf("feedback after a hand edit: %q", fb)
	}
}

// 非交互模式：不提供 ask_user，文字回答仍按原来的方式提醒一次。
func TestSessionNonInteractive(t *testing.T) {
	api := &fakeAPI{replies: []string{
		textReply("which process?"),
		toolCalls(submit(blkSpec, "block")),
	}}
	pl, _ := newPlanner(t, api)
	plan, err := pl.Plan(context.Background(), Request{Description: "disk", PID: 4242})
	if err != nil || plan == nil {
		t.Fatal(err)
	}
	if hasTool(api.reqs[0], askUserTool) || strings.Contains(api.reqs[0].Messages[0].Content, "interactive session") {
		t.Error("ask_user must not be offered without Ask")
	}
	if m := api.reqs[1].Messages[len(api.reqs[1].Messages)-1]; !strings.Contains(m.Content, "Please call submit_plan") {
		t.Errorf("expected the nudge, got %q", m.Content)
	}
}
