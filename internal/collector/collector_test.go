package collector

import (
	"reflect"
	"testing"
)

func TestParseStates(t *testing.T) {
	cases := map[string]uint32{"R,S,D": StateAll, "d": StateD, " S , R ": StateS | StateR}
	for in, want := range cases {
		got, err := ParseStates(in)
		if err != nil || got != want {
			t.Errorf("ParseStates(%q) = %b, %v; want %b", in, got, err, want)
		}
	}
	for _, in := range []string{"", "X", ","} {
		if _, err := ParseStates(in); err == nil {
			t.Errorf("ParseStates(%q) succeeded", in)
		}
	}
}

func TestParseCPUList(t *testing.T) {
	got, err := parseCPUList("0-2,5,7-8\n")
	if err != nil || !reflect.DeepEqual(got, []int{0, 1, 2, 5, 7, 8}) {
		t.Errorf("got %v, %v", got, err)
	}
	for _, in := range []string{"", "a", "3-1", "1-x"} {
		if _, err := parseCPUList(in); err == nil {
			t.Errorf("parseCPUList(%q) succeeded", in)
		}
	}
}

func TestNewUnknownType(t *testing.T) {
	if _, err := New("nope"); err == nil {
		t.Error("New(nope) succeeded")
	}
}
