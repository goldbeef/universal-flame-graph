package main

import (
	"bytes"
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
