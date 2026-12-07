package spec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// From block:block_rq_issue and syscalls:sys_exit_read on Linux 6.8.
const blockRqIssueFormat = `name: block_rq_issue
ID: 1337
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
	field:int common_pid;	offset:4;	size:4;	signed:1;

	field:dev_t dev;	offset:8;	size:4;	signed:0;
	field:sector_t sector;	offset:16;	size:8;	signed:0;
	field:unsigned int nr_sector;	offset:24;	size:4;	signed:0;
	field:unsigned int bytes;	offset:28;	size:4;	signed:0;
	field:unsigned short ioprio;	offset:32;	size:2;	signed:0;
	field:char rwbs[8];	offset:34;	size:8;	signed:1;
	field:char comm[16];	offset:42;	size:16;	signed:1;
	field:__data_loc char[] cmd;	offset:60;	size:4;	signed:1;

print fmt: "%d,%d %s %u (%s) %llu + %u %s,%u,%u [%s]"
`

// From Ubuntu 24.04 (6.8) arm64.
const blockRqCompleteFormat = `name: block_rq_complete
ID: 1120
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
	field:int common_pid;	offset:4;	size:4;	signed:1;

	field:dev_t dev;	offset:8;	size:4;	signed:0;
	field:sector_t sector;	offset:16;	size:8;	signed:0;
	field:unsigned int nr_sector;	offset:24;	size:4;	signed:0;
	field:int error;	offset:28;	size:4;	signed:1;
	field:char rwbs[8];	offset:32;	size:8;	signed:0;
	field:__data_loc char[] cmd;	offset:40;	size:4;	signed:0;

print fmt: "%d,%d %s (%s) %llu + %u [%d]"
`

// From the 7.0 kernel on Ubuntu 24.04 (x86_64): adds __buf_val, a copy of the user buffer.
const sysEnterWrite70Format = `name: sys_enter_write
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
	field:unsigned int fd;	offset:16;	size:8;	signed:0;
	field:const char * buf;	offset:24;	size:8;	signed:0;
	field:size_t count;	offset:32;	size:8;	signed:0;
	field:__data_loc char[] __buf_val;	offset:40;	size:4;	signed:0;
`

const sysExitReadFormat = `name: sys_exit_read
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
	field:long ret;	offset:16;	size:8;	signed:1;
`

func TestParseTracepointField(t *testing.T) {
	for _, c := range []struct {
		format, field string
		want          TPField
	}{
		{blockRqIssueFormat, "bytes", TPField{Offset: 28, Size: 4}},
		{blockRqIssueFormat, "sector", TPField{Offset: 16, Size: 8}},
		{blockRqIssueFormat, "ioprio", TPField{Offset: 32, Size: 2}},
		{sysExitReadFormat, "ret", TPField{Offset: 16, Size: 8, Signed: true}},
		{sysExitReadFormat, "__syscall_nr", TPField{Offset: 8, Size: 4, Signed: true}},
	} {
		got, _, err := ParseTracepointField(strings.NewReader(c.format), c.field)
		if err != nil || got != c.want {
			t.Errorf("%s: %+v, %v; want %+v", c.field, got, err, c.want)
		}
	}
	for field, want := range map[string]string{
		"rwbs":        "not an integer",
		"comm":        "not an integer",
		"cmd":         "not an integer",
		"common_pid":  "no field", // common_* are not offered to users
		"nonexistent": "fields: dev, sector, nr_sector, bytes, ioprio, rwbs, comm, cmd",
	} {
		if _, _, err := ParseTracepointField(strings.NewReader(blockRqIssueFormat), field); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", field, err, want)
		}
	}
}

func TestTracepointFormatPath(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	write(t, filepath.Join(b, "events/block/block_rq_issue/format"), blockRqIssueFormat)
	got, err := Env{TracingDirs: []string{a, b}}.TracepointFormat("block", "block_rq_issue")
	if err != nil || got != filepath.Join(b, "events/block/block_rq_issue/format") {
		t.Errorf("got %q, %v", got, err)
	}
	if _, err := (Env{TracingDirs: []string{a, b}}).TracepointFormat("block", "nope"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("missing tracepoint: %v", err)
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLibMatches(t *testing.T) {
	for _, c := range []struct {
		base, name string
		want       bool
	}{
		{"libc.so.6", "libc", true},
		{"libc.so.6", "c", true},
		{"libc.so.6", "libc.so.6", true},
		{"libc-2.31.so", "libc", true},
		{"libpthread.so.0", "pthread", true},
		{"libcrypt.so.1", "libc", false},
		{"libc++.so.1", "libc", false},
		{"libcap.so.2", "c", false},
		{"bash", "bash", true},
		{"libssl.so.3", "ssl", true},
		{"libc.so.6.debug", "libc", false},
		{"lib.so.debug", "lib", false},
	} {
		if got := libMatches(c.base, c.name); got != c.want {
			t.Errorf("libMatches(%q, %q) = %v", c.base, c.name, got)
		}
	}
}

func TestResolveUprobeTarget(t *testing.T) {
	root := t.TempDir()
	proc := filepath.Join(root, "proc")
	lib := filepath.Join(root, "lib")
	write(t, filepath.Join(lib, "libc.so"), "/* linker script */")
	write(t, filepath.Join(lib, "libc.so.6"), "elf")
	write(t, filepath.Join(lib, "libcrypt.so.1"), "elf")
	write(t, filepath.Join(proc, "7/exe"), "elf")
	write(t, filepath.Join(proc, "7/maps"), `55d0c0000000-55d0c0001000 r-xp 00000000 08:01 1 /usr/bin/server
7f0000000000-7f0000100000 r-xp 00000000 08:01 2 /usr/lib/aarch64-linux-gnu/libc.so.6
7f0000100000-7f0000110000 r--p 00100000 08:01 2 /usr/lib/aarch64-linux-gnu/libc.so.6
7f0000200000-7f0000210000 r-xp 00000000 08:01 3 /opt/app/lib/libssl.so.3
7f0000300000-7f0000310000 r-xp 00000000 08:01 4 /opt/app/lib/libssl.so.1.1
7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0 [stack]
`)
	host := filepath.Join(root, "host-only")
	write(t, host, "elf")

	ok := []struct {
		target string
		pid    uint32
		want   string
	}{
		{"pid:7", 0, filepath.Join(proc, "7/exe")},
		{host, 0, host},
		{host, 7, host},
		{"/not/on/host", 0, "/not/on/host"}, // without a process, passed to the kernel as is; attaching reports it
		{"libc", 0, filepath.Join(lib, "libc.so.6")},
		{"c", 0, filepath.Join(lib, "libc.so.6")},
		{"libc", 7, filepath.Join(proc, "7/root/usr/lib/aarch64-linux-gnu/libc.so.6")},
		{"server", 7, filepath.Join(proc, "7/root/usr/bin/server")},
	}
	for _, c := range ok {
		got, err := Env{ProcRoot: proc, LibDirs: []string{lib}}.ResolveUprobeTarget(c.target, c.pid)
		if err != nil || got != c.want {
			t.Errorf("resolve(%q, pid %d) = %q, %v; want %q", c.target, c.pid, got, err, c.want)
		}
	}
	write(t, filepath.Join(proc, "7/root/in/container"), "elf")
	if got, err := (Env{ProcRoot: proc}).ResolveUprobeTarget("/in/container", 7); err != nil || got != filepath.Join(proc, "7/root/in/container") {
		t.Errorf("container path: %q, %v", got, err)
	}

	bad := []struct {
		target string
		pid    uint32
		want   string
	}{
		{"pid:8", 0, "pid:8"},
		{"ssl", 7, "ambiguous"},
		{"libz", 7, "no mapping"},
		{"/nowhere", 7, "not found on the host or in process 7"},
		{"no-such-lib-or-program-xyz", 0, "not found in"},
	}
	for _, c := range bad {
		if _, err := (Env{ProcRoot: proc, LibDirs: []string{lib}}).ResolveUprobeTarget(c.target, c.pid); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("resolve(%q, pid %d) error %v, want %q", c.target, c.pid, err, c.want)
		}
	}
}
