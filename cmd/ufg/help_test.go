package main

import (
	"errors"
	"flag"
	"strings"
	"testing"
)

func TestHelpCommand(t *testing.T) {
	for _, c := range []struct {
		name, cmd, args string
		ok, err         bool
	}{
		{"record", "record", "-h", true, false},
		{"probe", "probe", "ls -h", true, false},
		{"recipes", "recipes", "-h", true, false},
		{"list", "", "", false, false},
		{"version", "", "", false, false},
		{"nosuch", "", "", false, true},
	} {
		cmd, args, ok, err := helpCommand(c.name)
		if cmd != c.cmd || strings.Join(args, " ") != c.args || ok != c.ok || (err != nil) != c.err {
			t.Errorf("helpCommand(%q) = %q %q %v %v", c.name, cmd, args, ok, err)
		}
	}
}

// Every command in helpArgs must actually print its help for those arguments.
func TestHelpArgsReachHelp(t *testing.T) {
	run := map[string]func([]string) error{
		"record": runRecord, "render": runRender, "diff": runDiff, "explain": runExplain,
		"plan": runPlan, "probe": runProbe,
	}
	for name, args := range helpArgs {
		f, ok := run[name]
		if name == "recipes" {
			var b strings.Builder
			if err := runRecipes(args, &b); err != nil || !strings.Contains(b.String(), "recipes") {
				t.Errorf("recipes %v: err %v, output %q", args, err, b.String())
			}
			continue
		}
		if !ok {
			t.Errorf("no runner for %q in this test", name)
			continue
		}
		if err := f(args); !errors.Is(err, flag.ErrHelp) {
			t.Errorf("%s %v: want flag.ErrHelp, got %v", name, args, err)
		}
	}
}
