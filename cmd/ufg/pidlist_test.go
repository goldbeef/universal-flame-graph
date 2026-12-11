package main

import (
	"reflect"
	"testing"
)

func TestPidList(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want pidList
		bad  bool
	}{
		{in: "42", want: pidList{42}},
		{in: "1,2, 3", want: pidList{1, 2, 3}},
		{in: "7,7,8", want: pidList{7, 8}},
		{in: "", bad: true},
		{in: "0", bad: true},
		{in: "1,,2", bad: true},
		{in: "x", bad: true},
		{in: "-1", bad: true},
	} {
		var l pidList
		err := l.Set(tc.in)
		if tc.bad {
			if err == nil {
				t.Errorf("Set(%q) = %v, want an error", tc.in, l)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(l, tc.want) {
			t.Errorf("Set(%q) = %v, %v; want %v", tc.in, l, err, tc.want)
		}
		if got := l.String(); got != tc.want.String() {
			t.Errorf("String() = %q", got)
		}
	}
}
