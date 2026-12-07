package recipe

import (
	"strings"
	"testing"
	"testing/fstest"

	"ufg/internal/profile"
	"ufg/internal/render"
	"ufg/internal/spec"
)

// TestAllRecipes: every recipe fills in with default params and passes the spec checks, its palette
// exists, and builtin names a real graph type.
func TestAllRecipes(t *testing.T) {
	if len(All()) < 12 {
		t.Fatalf("only %d recipes", len(All()))
	}
	types := map[string]bool{}
	for _, n := range profile.TypeNames() {
		types[n] = true
	}
	for _, r := range All() {
		if r.Builtin != "" {
			if !types[r.Builtin] {
				t.Errorf("%s: builtin %q is not a flame graph type", r.Name, r.Builtin)
			}
			continue
		}
		s, err := r.Instantiate(nil)
		if err != nil {
			t.Errorf("%s: %v", r.Name, err)
			continue
		}
		if s.Name != r.Name || s.Title == "" {
			t.Errorf("%s: spec name %q title %q", r.Name, s.Name, s.Title)
		}
		if s.Palette != "" && !render.ValidPalette(s.Palette) {
			t.Errorf("%s: palette %q", r.Name, s.Palette)
		}
		for _, n := range r.ParamNames() {
			if r.Params[n].Help == "" {
				t.Errorf("%s: param %s has no help", r.Name, n)
			}
		}
	}
}

func TestInstantiate(t *testing.T) {
	r, err := Get("fsync-latency")
	if err != nil {
		t.Fatal(err)
	}
	s, err := r.Instantiate(map[string]string{"min": "5ms"})
	if err != nil || s.Filter.MinValue != 5_000_000 || s.Probes[0].ExitPoint.Kind != spec.KindTracepoint || len(s.Probes) != 2 {
		t.Fatalf("%+v %v", s, err)
	}
	if s, _ := r.Instantiate(nil); s.Filter.MinValue != 0 {
		t.Errorf("default min %d", s.Filter.MinValue)
	}

	r, _ = Get("malloc-bytes")
	s, err = r.Instantiate(map[string]string{"lib": "/usr/lib/libjemalloc.so.2"})
	if err != nil || s.Probes[0].EntryPoint.Target != "/usr/lib/libjemalloc.so.2" {
		t.Errorf("lib: %+v %v", s, err)
	}
	// recipes that equal a builtin graph point at it (frequency and fault kind are the builtin's flags)
	for name, typ := range map[string]string{"cpu": "oncpu", "page-faults": "pagefault", "offcpu": "offcpu"} {
		if r, err := Get(name); err != nil || r.Builtin != typ || r.Spec != "" || len(r.Params) != 0 {
			t.Errorf("recipe %s should be the builtin graph %s: %+v %v", name, typ, r, err)
		}
	}
	r, _ = Get("block-io-latency")
	if s, _ = r.Instantiate(nil); len(s.Probes[0].MatchKeys) != 2 {
		t.Errorf("block-io match keys %v", s.Probes[0].MatchKeys)
	}

	for _, c := range []struct {
		recipe string
		set    map[string]string
		want   string
	}{
		{"fsync-latency", map[string]string{"min": "soon"}, "not a duration"},
		{"fsync-latency", map[string]string{"mni": "1ms"}, "no param \"mni\" (params: min)"},
		{"mmap-growth", map[string]string{"x": "1"}, "it takes none"},
		{"context-switches", map[string]string{"every": "-1"}, "non-negative integer"},
		// string params cannot change the spec's structure with quotes, newlines, commas or braces
		{"malloc-bytes", map[string]string{"lib": "libc:malloc'}]\nvalue: {mode: count}"}, "only letters"},
		{"malloc-bytes", map[string]string{"lib": "a b"}, "only letters"},
		{"malloc-bytes", map[string]string{"lib": "{{.lib}}"}, "only letters"},
	} {
		r, _ := Get(c.recipe)
		if _, err := r.Instantiate(c.set); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %v: %v, want %q", c.recipe, c.set, err, c.want)
		}
	}
	if _, err := Get("fsync"); err == nil || !strings.Contains(err.Error(), "did you mean: fsync-latency") {
		t.Errorf("Get typo: %v", err)
	}
	r, _ = Get("offcpu")
	if _, err := r.SpecYAML(nil); err == nil {
		t.Error("builtin recipe has no spec")
	}
}

func TestParseSet(t *testing.T) {
	m, err := ParseSet([]string{"min=5ms,lib=libc", " every = 10 "})
	if err != nil || m["min"] != "5ms" || m["lib"] != "libc" || m["every"] != "10" {
		t.Errorf("%v %v", m, err)
	}
	if _, err := ParseSet([]string{"min"}); err == nil {
		t.Error("missing = should fail")
	}
}

func TestKernel(t *testing.T) {
	r := &Recipe{Name: "x", Requires: Requires{Kernel: "5.16"}}
	for rel, ok := range map[string]bool{
		"6.8.0-149-generic": true, "5.16.0": true, "5.16": true, "5.15.0-91-generic": false,
		"4.19.0": false, "5.16-rc1": true, "weird": true,
	} {
		if err := r.CheckKernel(rel); (err == nil) != ok {
			t.Errorf("%s: %v", rel, err)
		}
	}
}

func TestParseErrors(t *testing.T) {
	head := "apiVersion: ufg/v1\nkind: Recipe\nname: x\nsummary: s\nkeywords: [k]\n"
	for y, want := range map[string]string{
		"apiVersion: ufg/v1\nkind: Spec\nname: x\n": "kind Recipe",
		head: "needs a spec or builtin",
		head + "builtin: offcpu\nparams: {a: {type: int, default: '1'}}\n":                            "no spec or params",
		head + "spec: |\n  probes: [{entry: 'kprobe:f'}]\n  filter: {min: {{ .nope }}}\n":             "nope",
		head + "params: {a: {type: float, default: '1'}}\nspec: |\n  probes: [{entry: 'kprobe:f'}]\n": "unknown param type",
		head + "spec: |\n  probes: [{entry: 'kprobe:f'}]\n  value: {mode: bogus}\n":                   "bogus",
		head + "requires: {kernel: x}\nbuiltin: offcpu\n":                                             "bad version",
		head + "builtin: offcpu\nextra: 1\n":                                                          "extra",
	} {
		if _, err := Parse([]byte(y)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", y, err, want)
		}
	}
	_, err := load(fstest.MapFS{
		"recipes/a.yaml": {Data: []byte(head + "builtin: offcpu\n")},
		"recipes/b.yaml": {Data: []byte(head + "builtin: oncpu\n")},
	})
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate: %v", err)
	}
}
