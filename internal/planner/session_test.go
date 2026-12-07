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

// Interaction: the model asks first (by tool call and in text), submits a plan; the user asks for
// changes, and the model revises the plan in the same conversation.
func TestSessionInteractive(t *testing.T) {
	api := &fakeAPI{replies: []string{
		toolCalls([2]string{askUserTool, askArgs("which stall?", "fsync writes", "block I/O")}),
		textReply("is it the process /home/alice/app/server?"),
		toolCalls(submit(fsyncSpec, "fsync latency")),
		toolCalls(submit(blkSpec, "block I/O latency instead")),
	}}
	pl, _ := newPlanner(t, api)
	var asked []string
	pl.Ask = func(q string, opts []string) (string, error) {
		asked = append(asked, q+" "+strings.Join(opts, "|"))
		return []string{"fsync writes", "yes, /home/alice/app/server"}[len(asked)-1], nil
	}
	s := pl.Start(Request{Description: "disk writes sometimes stall", PID: 4242})
	plan, err := s.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if plan.Spec.Probes[0].Entry != "kprobe:vfs_fsync_range" || plan.Rounds != 3 {
		t.Errorf("first plan %+v", plan)
	}
	if len(asked) != 2 || asked[0] != "which stall? fsync writes|block I/O" || !strings.Contains(asked[1], "/home/alice/app/server") {
		t.Errorf("questions shown to the user: %q (placeholders should be restored)", asked)
	}

	s.Revise("switch to block layer latency, the program under /home/alice/")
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
	// the change request: every earlier tool call has a reply, and the last message is the user's request (redacted)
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
	if fb.Role != "user" || !strings.Contains(fb.Content, "switch to block layer latency") || strings.Contains(fb.Content, "alice") {
		t.Errorf("feedback message %+v: want the user's words, redacted", fb)
	}
	for _, m := range last.Messages {
		if m.Role == "user" && strings.Contains(m.Content, "alice") {
			t.Errorf("unredacted user message sent: %q", m.Content)
		}
	}
}

// Editing by hand: checked locally without the model; the next change request carries the edited spec.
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
	s.Revise("only those over 10ms")
	if _, err := s.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	fb := api.reqs[1].Messages[len(api.reqs[1].Messages)-1].Content
	if !strings.Contains(fb, "edited the plan by hand") || !strings.Contains(fb, "kprobe:vfs_fsync_range") || !strings.Contains(fb, "over 10ms") {
		t.Errorf("feedback after a hand edit: %q", fb)
	}
}

// Non-interactive: no ask_user, and text answers still get one reminder as before.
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

// After the user accepts a plan the conversation goes on: the next request tells the model the plan
// was accepted, and the model plans again in the same context.
func TestSessionAfterAccept(t *testing.T) {
	api := &fakeAPI{replies: []string{
		toolCalls(submit(fsyncSpec, "fsync")),
		toolCalls(submit(blkSpec, "block")),
	}}
	pl, _ := newPlanner(t, api)
	pl.Ask = func(string, []string) (string, error) { return "", nil }
	s := pl.Start(Request{Description: "slow writes"})
	if _, err := s.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.Accepted()
	s.Revise("now the block layer latency too")
	p, err := s.Next(context.Background())
	if err != nil || p.Spec == nil || p.Spec.Probes[0].Entry == "kprobe:vfs_fsync_range" {
		t.Fatalf("second plan: %+v %v", p, err)
	}
	msgs := api.reqs[1].Messages
	fb := msgs[len(msgs)-1].Content
	if !strings.Contains(fb, "accepted that plan") || !strings.Contains(fb, "block layer latency") {
		t.Errorf("request after accepting: %q", fb)
	}
	if !strings.Contains(msgs[0].Content, "accept a plan and go on") {
		t.Error("the interactive prompt should say the user may go on after accepting")
	}
}
