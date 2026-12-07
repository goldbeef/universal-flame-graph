package planner

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf/btf"

	"ufg/internal/spec"
)

// fakeEnv builds a fake /proc and tracefs: two kernel functions, two block tracepoints, and one
// process's mappings.
func fakeEnv(t *testing.T) spec.Env {
	t.Helper()
	root := t.TempDir()
	write := func(p, s string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	proc, tracing := filepath.Join(root, "proc"), filepath.Join(root, "tracing")
	write(filepath.Join(proc, "kallsyms"), "ffff800080300000 T vfs_fsync_range\nffff800080300100 T vfs_read\nffff800080300200 T do_fsync\n")
	write(filepath.Join(tracing, "available_filter_functions"), "vfs_fsync_range\nvfs_read\ndo_fsync\n")
	rq := "name: X\nformat:\n\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n\n\tfield:dev_t dev;\toffset:8;\tsize:4;\tsigned:0;\n\tfield:sector_t sector;\toffset:16;\tsize:8;\tsigned:0;\n\tfield:char rwbs[8];\toffset:32;\tsize:8;\tsigned:0;\n"
	write(filepath.Join(tracing, "events/block/block_rq_issue/format"), rq)
	write(filepath.Join(tracing, "events/block/block_rq_complete/format"), rq)
	write(filepath.Join(proc, "4242/maps"), "55d0-55e0 r-xp 00000000 08:02 1 /home/alice/app/server\n7f00-7f10 r-xp 00000000 08:02 2 /usr/lib/libc.so.6\n7f10-7f20 rw-p 00000000 00:00 0 [heap]\n")
	return spec.Env{ProcRoot: proc, TracingDirs: []string{tracing}}
}

// fakeAPI returns canned replies in order and records the requests it gets.
type fakeAPI struct {
	mu      sync.Mutex
	replies []string // chatResponse JSON
	reqs    []chatRequest
	auth    []string
	status  int
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var req chatRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || r.URL.Path != "/v1/chat/completions" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	f.reqs = append(f.reqs, req)
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	if f.status != 0 {
		w.WriteHeader(f.status)
		w.Write([]byte(`{"error":{"message":"Incorrect API key provided","type":"invalid_request_error"}}`))
		return
	}
	if len(f.replies) == 0 {
		http.Error(w, "no more scripted replies", http.StatusInternalServerError)
		return
	}
	reply := f.replies[0]
	f.replies = f.replies[1:]
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(reply))
}

// toolCalls makes a reply with tool calls.
func toolCalls(calls ...[2]string) string {
	type fn struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	}
	type call struct {
		ID       string `json:"id"`
		Type     string `json:"type"`
		Function fn     `json:"function"`
	}
	var cs []call
	for i, c := range calls {
		cs = append(cs, call{ID: "call_" + c[0] + "_" + string(rune('a'+i)), Type: "function", Function: fn{c[0], c[1]}})
	}
	b, _ := json.Marshal(map[string]any{
		"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": "", "tool_calls": cs}, "finish_reason": "tool_calls"}},
		"usage":   map[string]int{"prompt_tokens": 100, "completion_tokens": 20},
	})
	return string(b)
}

func textReply(s string) string {
	b, _ := json.Marshal(map[string]any{
		"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": s}, "finish_reason": "stop"}},
		"usage":   map[string]int{"prompt_tokens": 50, "completion_tokens": 10},
	})
	return string(b)
}

func submit(specYAML, rationale string) [2]string {
	b, _ := json.Marshal(map[string]string{"spec_yaml": specYAML, "rationale": rationale})
	return [2]string{submitTool, string(b)}
}

const blkSpec = `apiVersion: ufg/v1
name: blk
probes:
  - name: blk
    entry: tracepoint:block:block_rq_issue
    exit:  tracepoint:block:block_rq_complete
    match: [dev, sector]
value: {mode: latency}
`

func newPlanner(t *testing.T, api *fakeAPI) (*LLMPlanner, *[]Message) {
	t.Helper()
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	client := &Client{BaseURL: srv.URL + "/v1", APIKey: "sk-test", Model: "test-model", HTTP: srv.Client()}
	var traced []Message
	red := &Redactor{}
	red.Add("/home/alice/", "/home/$USER/")
	red.Add("myhost.example", "<host>")
	return &LLMPlanner{
		Chat: client, Model: client.Model, Tools: &Tools{Env: fakeEnv(t), PID: 4242}, Redactor: red,
		Trace: func(m Message) { traced = append(traced, m) },
	}, &traced
}

func TestPlanHappyPath(t *testing.T) {
	api := &fakeAPI{replies: []string{
		toolCalls([2]string{"search_recipes", `{"query":"disk latency"}`}, [2]string{"list_tracepoints", `{"pattern":"block:*"}`}),
		toolCalls([2]string{"get_tracepoint_format", `{"category":"block","name":"block_rq_issue"}`}),
		toolCalls(submit(blkSpec, "Block request latency, paired by device and sector because completion runs in an interrupt.")),
	}}
	p, traced := newPlanner(t, api)
	plan, err := p.Plan(context.Background(), Request{Description: "disk latency is high on myhost.example", PID: 4242, Kernel: "6.8.0", Arch: "arm64", BTF: true, Root: true})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Spec == nil || plan.Spec.Name != "blk" || len(plan.Spec.Probes[0].MatchKeys) != 2 {
		t.Fatalf("plan spec %+v", plan.Spec)
	}
	if plan.Rounds != 3 || plan.Usage.Prompt != 300 || plan.Source != "llm:test-model" {
		t.Errorf("rounds %d usage %+v source %s", plan.Rounds, plan.Usage, plan.Source)
	}
	// the request: auth header, model, tool definitions; system first, host name redacted in the description
	r0 := api.reqs[0]
	if api.auth[0] != "Bearer sk-test" || r0.Model != "test-model" || len(r0.Tools) != len(p.Tools.Defs()) || r0.Messages[0].Role != "system" {
		t.Errorf("first request: auth %q model %q tools %d", api.auth[0], r0.Model, len(r0.Tools))
	}
	if u := r0.Messages[1].Content; !strings.Contains(u, "<host>") || strings.Contains(u, "myhost.example") || !strings.Contains(u, "process 4242") {
		t.Errorf("user prompt not redacted or missing target: %q", u)
	}
	// the second request carries the two tool results by tool_call_id; the tracepoint list is from the fake env
	r1 := api.reqs[1].Messages
	last2 := r1[len(r1)-2:]
	if last2[0].Role != "tool" || !strings.HasPrefix(last2[0].ToolCallID, "call_search_recipes") || !strings.Contains(last2[0].Content, "block-io-latency") {
		t.Errorf("search_recipes result: %+v", last2[0])
	}
	if !strings.Contains(last2[1].Content, "tracepoint:block:block_rq_issue") || !strings.Contains(last2[1].Content, `"total":2`) {
		t.Errorf("list_tracepoints result: %+v", last2[1])
	}
	if r2 := api.reqs[2].Messages; !strings.Contains(r2[len(r2)-1].Content, "field:sector_t sector") || strings.Contains(r2[len(r2)-1].Content, "common_type") {
		t.Errorf("format result: %q", r2[len(r2)-1].Content)
	}
	// --show-prompt sees the messages sent (system, user, both tool results), not the model's own replies
	roles := ""
	for _, m := range *traced {
		roles += m.Role[:1]
	}
	if roles != "suttt" {
		t.Errorf("traced roles %q, want s u t t t", roles)
	}
}

func TestPlanRetriesInvalidSpec(t *testing.T) {
	bad := strings.Replace(blkSpec, "match: [dev, sector]", "match: [dev, rwbs]", 1)
	api := &fakeAPI{replies: []string{
		toolCalls(submit(bad, "first try")),
		toolCalls(submit("apiVersion: ufg/v1\nprobes: [{entry: 'kprobe:vfs_fsync'}]\n", "second try")),
		toolCalls(submit(blkSpec, "fixed")),
	}}
	p, _ := newPlanner(t, api)
	plan, err := p.Plan(context.Background(), Request{Description: "disk latency"})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Rationale != "fixed" {
		t.Errorf("rationale %q", plan.Rationale)
	}
	// both rejections went back to the model: the field is not an integer; the function does not exist, with similar names
	errs := []string{lastContent(api.reqs[1]), lastContent(api.reqs[2])}
	if !strings.Contains(errs[0], "submit again") || !strings.Contains(errs[0], "not an integer") {
		t.Errorf("first rejection: %q", errs[0])
	}
	if !strings.Contains(errs[1], "did you mean: vfs_fsync_range") {
		t.Errorf("second rejection: %q", errs[1])
	}
}

func lastContent(r chatRequest) string { return r.Messages[len(r.Messages)-1].Content }

func TestPlanGivesUp(t *testing.T) {
	bad := toolCalls(submit("apiVersion: ufg/v1\nprobes: []\n", "x"))
	api := &fakeAPI{replies: []string{bad, bad, bad, bad}}
	p, _ := newPlanner(t, api)
	_, err := p.Plan(context.Background(), Request{Description: "x"})
	if err == nil || !strings.Contains(err.Error(), "failed validation 3 times") || len(api.reqs) != 3 {
		t.Errorf("err %v after %d requests", err, len(api.reqs))
	}

	// the model calls no tool: remind it once, then hand its explanation to the user
	api = &fakeAPI{replies: []string{textReply("Which process?"), textReply("I need the process name to plan this.")}}
	p, _ = newPlanner(t, api)
	_, err = p.Plan(context.Background(), Request{Description: "it is slow"})
	if !errors.Is(err, ErrNoPlan) || !strings.Contains(err.Error(), "I need the process name") {
		t.Errorf("no plan: %v", err)
	}
	if !strings.Contains(lastContent(api.reqs[1]), "Please call submit_plan") {
		t.Errorf("nudge: %q", lastContent(api.reqs[1]))
	}

	// the call limit
	loop := toolCalls([2]string{"list_tracepoints", `{}`})
	api = &fakeAPI{replies: []string{loop, loop, loop}}
	p, _ = newPlanner(t, api)
	p.MaxRounds = 3
	if _, err := p.Plan(context.Background(), Request{Description: "x"}); err == nil || !strings.Contains(err.Error(), "after 3 model calls") {
		t.Errorf("max rounds: %v", err)
	}
}

func TestPlanHTTPError(t *testing.T) {
	api := &fakeAPI{status: http.StatusUnauthorized}
	p, _ := newPlanner(t, api)
	_, err := p.Plan(context.Background(), Request{Description: "x"})
	if err == nil || !strings.Contains(err.Error(), "HTTP 401: Incorrect API key") {
		t.Errorf("err %v", err)
	}
}

// TestRedaction: user directories in tool results go out as placeholders, and uprobe paths the model
// writes with placeholders are restored.
func TestRedaction(t *testing.T) {
	api := &fakeAPI{replies: []string{
		toolCalls([2]string{"list_process_libs", `{}`}),
	}}
	p, _ := newPlanner(t, api)
	// the second round submits a spec with a placeholder path; the file does not exist, so the check fails,
	// which shows the path was restored
	api.replies = append(api.replies, toolCalls(submit("apiVersion: ufg/v1\nprobes: [{entry: 'uprobe:/home/$USER/app/server:handle'}]\n", "r")))
	api.replies = append(api.replies, textReply("giving up"), textReply("giving up"))
	_, _ = p.Plan(context.Background(), Request{Description: "x", PID: 4242})
	libs := lastContent(api.reqs[1])
	if !strings.Contains(libs, "/home/$USER/app/server") || strings.Contains(libs, "alice") || strings.Contains(libs, "[heap]") || !strings.Contains(libs, "/usr/lib/libc.so.6") {
		t.Errorf("process libs sent: %q", libs)
	}
	// the returned error has no real user name either, yet shows the check used the real path (it
	// reports /home/alice/... as not found)
	rej := lastContent(api.reqs[2])
	if strings.Contains(rej, "alice") || !strings.Contains(rej, "/home/$USER/app/server") {
		t.Errorf("rejection: %q", rej)
	}

	r := &Redactor{}
	r.Add("ab", "X") // too short, not replaced
	r.Add("/home/bob/", "/home/$USER/")
	r.Add("bobhost", "<host>")
	in := "ab /home/bob/x on bobhost"
	if out := r.Redact(in); out != "ab /home/$USER/x on <host>" || r.Restore(out) != in {
		t.Errorf("redact %q restore %q", out, r.Restore(out))
	}
}

func TestListResult(t *testing.T) {
	names := []string{"vfs_read", "vfs_write", "do_fsync", "vfs_fsync_range"}
	var got struct {
		Total int
		Items []string
		Note  string
	}
	json.Unmarshal([]byte(listResult(names, "vfs_*", 2, "kprobe:")), &got)
	if got.Total != 3 || len(got.Items) != 2 || got.Items[0] != "kprobe:vfs_fsync_range" || !strings.Contains(got.Note, "narrow the pattern") {
		t.Errorf("glob: %+v", got)
	}
	got.Note = ""
	json.Unmarshal([]byte(listResult(names, "fsync", 0, "")), &got)
	if got.Total != 2 || got.Note != "" {
		t.Errorf("substring: %+v", got)
	}
}

func TestTools(t *testing.T) {
	tools := &Tools{Env: fakeEnv(t), PID: 4242, KernelBTF: func() (*btf.Spec, error) { return nil, errors.New("no BTF here") }}
	for _, c := range []struct{ name, args, want string }{
		{"list_kernel_functions", `{"pattern":"fsync"}`, `"kprobe:do_fsync","kprobe:vfs_fsync_range"`},
		{"get_recipe", `{"name":"fsync-latency"}`, "sys_enter_fsync"},
		{"get_recipe", `{"name":"offcpu"}`, "builtin flame graph"},
		{"get_recipe", `{"name":"nope"}`, "error: no recipe"},
		{"get_function_signature", `{"function":"vfs_read"}`, "error: kernel BTF unavailable"},
		{"get_tracepoint_format", `{"category":"block","name":"nope"}`, "error: tracepoint block:nope not found"},
		{"list_binary_symbols", `{"target":"nolib"}`, "error:"},
		{"bogus", `{}`, `error: unknown tool "bogus"`},
		{"list_tracepoints", `{not json`, "invalid JSON"},
	} {
		out, _ := tools.Run(c.name, c.args)
		if !strings.Contains(out, c.want) {
			t.Errorf("%s %s: %q, want %q", c.name, c.args, out, c.want)
		}
	}
	if out, isErr := (&Tools{Env: fakeEnv(t)}).Run("list_process_libs", `{}`); !isErr || !strings.Contains(out, "--pid") {
		t.Errorf("libs without pid: %q", out)
	}
	// all tool definitions are valid JSON Schema objects with unique names
	seen := map[string]bool{}
	for _, d := range tools.Defs() {
		if seen[d.Function.Name] || d.Function.Parameters["type"] != "object" || d.Function.Description == "" {
			t.Errorf("tool def %+v", d.Function.Name)
		}
		seen[d.Function.Name] = true
	}
}

func TestTypeName(t *testing.T) {
	file := &btf.Struct{Name: "file"}
	for _, c := range []struct {
		t    btf.Type
		want string
	}{
		{&btf.Pointer{Target: file}, "struct file *"},
		{&btf.Pointer{Target: &btf.Const{Type: &btf.Int{Name: "char"}}}, "const char *"},
		{&btf.Typedef{Name: "size_t"}, "size_t"},
		{nil, "void"},
	} {
		if got := typeName(c.t); got != c.want {
			t.Errorf("typeName = %q, want %q", got, c.want)
		}
	}
}

func TestFileContent(t *testing.T) {
	plan := &Plan{SpecYAML: blkSpec, Rationale: "line one\nline two", Source: "llm:test-model"}
	at := time.Date(2026, 12, 7, 15, 4, 5, 0, time.UTC)
	text := plan.FileContent("disk latency\nis high", at)
	s, err := spec.Parse([]byte(text))
	if err != nil || s.Name != "blk" {
		t.Fatalf("saved plan does not parse: %v\n%s", err, text)
	}
	for _, want := range []string{"# Planned by ufg plan (llm:test-model)", "# Description: disk latency\n#   is high", "# Rationale: line one\n#   line two", "ufg record -f"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	if FileName(at) != "plan-20261207-150405.yaml" {
		t.Errorf("file name %s", FileName(at))
	}
}
