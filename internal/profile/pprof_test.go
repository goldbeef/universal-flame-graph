package profile

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestWritePprof reads the written file back with go tool pprof: sample types, values and frame names
// must all match.
func TestWritePprof(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not found")
	}
	p, err := ReadFolded(strings.NewReader(
		"app;main;path_a 200\napp;main;path_b 100\napp;main;read;vfs_read_[k] 3\n"), "oncpu")
	if err != nil {
		t.Fatal(err)
	}
	p.Meta[MetaFrequency] = "100Hz"
	p.Meta["duration"] = "3s"
	path := filepath.Join(t.TempDir(), "cpu.pb.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := WritePprof(f, p); err != nil {
		t.Fatal(err)
	}
	f.Close()

	out, err := exec.Command(gobin, "tool", "pprof", "-raw", path).CombinedOutput()
	if err != nil {
		t.Fatalf("go tool pprof: %v\n%s", err, out)
	}
	raw := string(out)
	for _, want := range []string{
		`samples/count cpu/nanoseconds`,
		`PeriodType: cpu nanoseconds`, `Period: 10000000\b`, `Duration: 3s`,
		`\b200\s+2000000000: 3 2 1\b`, // path_a: 200 samples = 2s (100Hz), locations leaf to root
		`\b100\s+1000000000: 4 2 1\b`,
		`\b3\s+30000000: 6 5 2 1\b`,
	} {
		if !regexp.MustCompile(want).MatchString(raw) {
			t.Errorf("pprof -raw lacks %q:\n%s", want, raw)
		}
	}
	for _, fn := range []string{"path_a", "path_b", "vfs_read_[k]", "main", "app"} {
		if !strings.Contains(raw, " "+fn) {
			t.Errorf("function %s missing:\n%s", fn, raw)
		}
	}

	top, err := exec.Command(gobin, "tool", "pprof", "-top", "-sample_index=cpu", path).CombinedOutput()
	if err != nil {
		t.Fatalf("go tool pprof -top: %v\n%s", err, top)
	}
	if !strings.Contains(string(top), "path_a") || !strings.Contains(string(top), "2s") {
		t.Errorf("pprof -top:\n%s", top)
	}
}

func TestWritePprofUnits(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not found")
	}
	p, err := ReadFolded(strings.NewReader("app;main;sleep 1500000\n"), "offcpu")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "off.pb.gz")
	f, _ := os.Create(path)
	if err := WritePprof(f, p); err != nil {
		t.Fatal(err)
	}
	f.Close()
	out, err := exec.Command(gobin, "tool", "pprof", "-raw", path).CombinedOutput()
	if err != nil {
		t.Fatalf("go tool pprof: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "offcpu/nanoseconds") || !regexp.MustCompile(`\b1500000: 3 2 1\b`).Match(out) {
		t.Errorf("pprof -raw:\n%s", out)
	}
}
