package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecipesCommand(t *testing.T) {
	for _, args := range [][]string{{"-h"}, {"--help"}, {"help"}, {"show", "-h"}, {"search", "--help"}} {
		var b bytes.Buffer
		if err := runRecipes(args, &b); err != nil || !strings.Contains(b.String(), "ufg recipes search WORDS") {
			t.Errorf("recipes %v: err %v, output %q", args, err, b.String())
		}
	}
	var b bytes.Buffer
	if err := runRecipes([]string{"show", "offcpu", "--set", "x=1"}, &b); err == nil || !strings.Contains(err.Error(), "takes no --set") {
		t.Errorf("show of a builtin recipe with --set: %v", err)
	}
	b.Reset()
	if err := runRecipes([]string{"search", "锁"}, &b); err != nil || !strings.Contains(b.String(), "futex-wait") {
		t.Errorf("search 锁: %v %q", err, b.String())
	}
}

func TestReadDescription(t *testing.T) {
	var prompt bytes.Buffer
	got, err := readDescription(strings.NewReader("  写日志偶尔卡几百毫秒\nleft for the next reader\n"), true, &prompt)
	if err != nil || got != "写日志偶尔卡几百毫秒" || !strings.Contains(prompt.String(), "Describe the problem") {
		t.Errorf("terminal: %q %v (prompt %q)", got, err, prompt.String())
	}
	got, err = readDescription(strings.NewReader("告警：p99 升高\n同时磁盘 util 100%\n"), false, &prompt)
	if err != nil || got != "告警：p99 升高\n同时磁盘 util 100%" {
		t.Errorf("stdin: %q %v", got, err)
	}
	for _, in := range []string{"", "  \n", "\n\n"} {
		if _, err := readDescription(strings.NewReader(in), true, &prompt); err == nil || !strings.Contains(err.Error(), "empty description") {
			t.Errorf("%q should be rejected: %v", in, err)
		}
	}
	if _, err := readDescription(strings.NewReader(strings.Repeat("x", maxDescription+1)), false, &prompt); err == nil || !strings.Contains(err.Error(), "over 8 KiB") {
		t.Errorf("an over-long description should be rejected: %v", err)
	}
}

func TestRecordScope(t *testing.T) {
	for _, c := range []struct {
		cmd  []string
		want string
	}{
		{[]string{"oncpu"}, "the whole system, 10s, output the default file name (TYPE.svg)"},
		{[]string{"-f", "plan.yaml", "-p", "1234", "-d", "30s", "-o", "x.svg"}, "process 1234, 30s, output x.svg"},
		{[]string{"--recipe", "cpu", "-t=77", "-d", "0"}, "thread 77, until Ctrl-C, output the default file name (TYPE.svg)"},
	} {
		if got := recordScope(c.cmd); got != c.want {
			t.Errorf("recordScope(%q) = %q, want %q", c.cmd, got, c.want)
		}
	}
}

func TestNumbered(t *testing.T) {
	for _, c := range [][3]any{{"", 3, ""}, {"p.yaml", 1, "p.yaml"}, {"p.yaml", 2, "p-2.yaml"}, {"dir/p.sh", 3, "dir/p-3.sh"}, {"p", 2, "p-2"}} {
		if got := numbered(c[0].(string), c[1].(int)); got != c[2] {
			t.Errorf("numbered(%q, %d) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

func TestOutputArgs(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"offwake"}, ""},
		{[]string{"offwake", "-o", "a.svg"}, "a.svg"},
		{[]string{"--recipe", "cpu", "--o=b.svg", "-d", "5s"}, "b.svg"},
	} {
		if got := outputValue(c.args); got != c.want {
			t.Errorf("outputValue(%q) = %q, want %q", c.args, got, c.want)
		}
	}
	got := withOutput([]string{"--recipe", "cpu", "-o", "a.svg", "-d", "5s", "-o=b.svg"}, "c.svg")
	if want := []string{"--recipe", "cpu", "-d", "5s", "-o", "c.svg"}; strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("withOutput = %q, want %q", got, want)
	}
}

func TestPIDFromDescription(t *testing.T) {
	proc := t.TempDir()
	for _, p := range []string{"1", "1234"} {
		if err := os.Mkdir(filepath.Join(proc, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		text string
		want uint32
		err  string
	}{
		{"oncpu for pid 1", 1, ""},
		{"nginx (PID=1234) is slow; the same pid:1234 again", 1234, ""},
		{"进程 pid 1234 很慢", 1234, ""},
		{"rapid 12 requests, pids unknown", 0, ""},
		{"which code opens files", 0, ""},
		{"pid 99", 0, "no such process"},
		{"pid 1 and pid 1234", 0, "more than one process"},
	} {
		got, err := pidFromDescription(c.text, proc)
		if got != c.want || (err == nil) != (c.err == "") || (err != nil && !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%q: got %d, %v; want %d, %q", c.text, got, err, c.want, c.err)
		}
	}
	if !hasTargetFlag([]string{"-d", "5s", "-p", "7"}) || !hasTargetFlag([]string{"--tid=9"}) || hasTargetFlag([]string{"-o", "p"}) {
		t.Error("hasTargetFlag")
	}
}
