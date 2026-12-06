//go:build linux

package symbolize

import (
	"os"
	"reflect"
	"testing"
)

//go:noinline
func symbolizeTarget(x int) int { return x*3 + 1 }

// TestUserSelf 用真实的 /proc/self 与本测试二进制验证整条用户态符号化路径。
func TestUserSelf(t *testing.T) {
	pc := uint64(reflect.ValueOf(symbolizeTarget).Pointer())
	d := &Default{}
	f := d.User(uint32(os.Getpid()), pc+4)
	if want := "ufg/internal/symbolize.symbolizeTarget"; f.Name != want {
		t.Fatalf("User(%#x) = %+v, want %q", pc, f, want)
	}
}

func TestKallsymsReal(t *testing.T) {
	k, err := LoadKallsyms()
	if err != nil {
		t.Skipf("kallsyms unavailable: %v", err)
	}
	if k.Len() < 1000 {
		t.Errorf("only %d kernel symbols", k.Len())
	}
}
