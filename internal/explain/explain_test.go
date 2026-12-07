package explain

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"ufg/internal/planner"
	"ufg/internal/profile"
)

func readFolded(t *testing.T, s, typ string) *profile.Profile {
	t.Helper()
	p, err := profile.ReadFolded(strings.NewReader(s), typ)
	if err != nil {
		t.Fatal(err)
	}
	profile.InferProcessFrames(p)
	return p
}

func TestSummarize(t *testing.T) {
	deep := []string{"app", "_start", "main"}
	for i := 0; i < 30; i++ {
		deep = append(deep, fmt.Sprintf("f%02d", i))
	}
	long := strings.Repeat("std::vector<int>::", 20) + "push_back"
	p := readFolded(t, strings.Join([]string{
		"app;_start;main;parse;" + long + " 60",
		"app;_start;main;read;vfs_read_[k];ext4_read_[k] 30",
		strings.Join(deep, ";") + " 9",
		"app;_start;main;tiny 1",
	}, "\n")+"\n", "oncpu")
	p.Meta[profile.MetaFrequency] = "100Hz"
	p.Meta["duration"] = "1s"
	sum := Summarize(p, Options{})
	for _, want := range []string{
		"oncpu (On-CPU Flame Graph)",
		"Total: 100 samples ≈ 1s CPU, sampled at 100Hz, recorded over 1s.",
		"100.0%  app  (100 samples",     // process frame inferred from folded
		"user 70.0%, kernel 30.0%",      // kinds of leaves
		"30.0%  ext4_read_[k]",          // kernel frames have the suffix
		"100.0%  main",                  // the total list
		"app;_start;main;f00;…15…;f16;", // a 33-frame stack: 4 root frames, 14 leaf-side frames, 15 elided
	} {
		if !strings.Contains(sum, want) {
			t.Errorf("summary lacks %q:\n%s", want, sum)
		}
	}
	if strings.Contains(sum, "% app\n") || strings.Contains(sum, "  app\n") {
		t.Errorf("the process frame should not be listed as a function:\n%s", sum)
	}
	if strings.Contains(sum, long) || !strings.Contains(sum, "…") {
		t.Error("long names should be shortened")
	}
	if strings.Contains(sum, "Data quality") {
		t.Error("complete stacks should not trigger the data-quality note")
	}

	// stacks under 0.5% are not listed
	if s := Summarize(readFolded(t, "app;_start;main;big 999\napp;_start;main;tiny 1\n", "oncpu"), Options{}); strings.Contains(s, "main;tiny") {
		t.Errorf("stacks under 0.5%% should not be listed:\n%s", s)
	}

	// incomplete stacks: a data quality note
	q := readFolded(t, "app;_start;main;work 1\napp;middle;leaf 9\n", "oncpu")
	if s := Summarize(q, Options{}); !strings.Contains(s, "Data quality: 90% of the user stacks look incomplete") {
		t.Errorf("summary of truncated stacks:\n%s", s)
	}
}

type fakeChat struct {
	got    []planner.Message
	reply  string
	finish string
}

func (f *fakeChat) Chat(_ context.Context, msgs []planner.Message, tools []planner.ToolDef) (planner.Message, string, planner.Usage, error) {
	f.got = msgs
	if tools != nil {
		return planner.Message{}, "", planner.Usage{}, fmt.Errorf("explain should not offer tools")
	}
	return planner.Message{Role: "assistant", Content: f.reply}, f.finish, planner.Usage{Prompt: 100, Completion: 20}, nil
}

func TestExplainRedacts(t *testing.T) {
	host, err := os.Hostname()
	if err != nil || len(host) < 3 {
		t.Skip("no usable hostname")
	}
	p := readFolded(t, "app;_start;main;load_/home/alice/"+host+"/x.so 5\n", "oncpu")
	red := &planner.Redactor{}
	red.Add(host, "<host>")
	red.Add("/home/alice/", "/home/$USER/")
	msgs := Messages(Request{Summary: Summarize(p, Options{}), Question: "why?", Language: "English", Unit: p.Unit}, red)
	if len(msgs) != 2 || msgs[0].Role != "system" || msgs[1].Role != "user" {
		t.Fatalf("messages %+v", msgs)
	}
	if strings.Contains(msgs[1].Content, host) || strings.Contains(msgs[1].Content, "alice") {
		t.Errorf("user message not redacted:\n%s", msgs[1].Content)
	}
	if !strings.Contains(msgs[1].Content, "The user asks: why?") || !strings.Contains(msgs[0].Content, "Write in English") ||
		!strings.Contains(msgs[0].Content, "where the CPU time goes") || !strings.Contains(msgs[0].Content, "- oncpu-") && !strings.Contains(msgs[0].Content, "ufg recipes you may suggest") {
		t.Errorf("prompt missing pieces:\n%s\n%s", msgs[0].Content, msgs[1].Content)
	}

	f := &fakeChat{reply: "  load_/home/$USER/<host>/x.so takes all the time  ", finish: "length"}
	res, err := Explain(context.Background(), f, msgs, red)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(res.Text, "load_/home/alice/"+host+"/x.so") || !strings.Contains(res.Text, "[truncated") || res.Usage.Prompt != 100 {
		t.Errorf("result %+v: want placeholders restored and a truncation note", res)
	}
	if _, err := Explain(context.Background(), &fakeChat{reply: " "}, msgs, red); err == nil {
		t.Error("an empty reply should be an error")
	}
}
