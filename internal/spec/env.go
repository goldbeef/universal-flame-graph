package spec

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// Env describes where probes run: the locations of /proc, tracefs and the system library dirs.
// Checks (Check), probe listings (List*) and the probe collector reach the system through it; tests
// can point it at temporary directories.
type Env struct {
	ProcRoot    string   // usually /proc
	TracingDirs []string // tracefs, tried in order
	LibDirs     []string // where to look up library names when no process is given
}

// DefaultEnv returns this machine's environment.
func DefaultEnv() Env {
	return Env{ProcRoot: "/proc", TracingDirs: TracingDirs, LibDirs: DefaultLibDirs()}
}

// TPField is the location of a field in a tracepoint record.
type TPField struct {
	Offset uint32
	Size   uint32
	Signed bool
}

// TracingDirs are where tracefs may be mounted, tried in order.
var TracingDirs = []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"}

// TracepointFormat returns the path of a tracepoint's format file, or an error if it does not exist.
func (e Env) TracepointFormat(category, name string) (string, error) {
	dirs := e.TracingDirs
	for _, d := range dirs {
		p := filepath.Join(d, "events", category, name, "format")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("tracepoint %s:%s not found (looked in %s)", category, name, strings.Join(dirs, ", "))
}

// TracepointField reads a tracepoint's format file and returns the location of a field.
func (e Env) TracepointField(p Point, field string) (TPField, error) {
	path, err := e.TracepointFormat(p.Target, p.Symbol)
	if err != nil {
		return TPField{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return TPField{}, err
	}
	defer f.Close()
	fld, _, err := ParseTracepointField(f, field)
	return fld, err
}

// ParseTracepointField finds a field in a tracepoint format file, e.g.
//
//	field:unsigned int nr_sector;	offset:24;	size:4;	signed:0;
//
// Only scalars of 1/2/4/8 bytes are accepted; arrays, strings and the like are errors.
func ParseTracepointField(r io.Reader, field string) (TPField, []string, error) {
	var names []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "field:") {
			continue
		}
		attrs := map[string]string{}
		for _, part := range strings.Split(line, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(part), ":")
			if ok {
				attrs[k] = strings.TrimSpace(v)
			}
		}
		decl := attrs["field"]
		// The last word of the declaration is the field name; arrays are written name[16].
		fs := strings.Fields(decl)
		if len(fs) == 0 {
			continue
		}
		last := fs[len(fs)-1]
		name, array, _ := strings.Cut(last, "[")
		if strings.HasPrefix(name, "common_") {
			continue
		}
		names = append(names, name)
		if name != field {
			continue
		}
		off, err1 := strconv.ParseUint(attrs["offset"], 10, 32)
		size, err2 := strconv.ParseUint(attrs["size"], 10, 32)
		if err1 != nil || err2 != nil {
			return TPField{}, nil, fmt.Errorf("field %s: cannot parse %q", field, line)
		}
		if array != "" || strings.Contains(decl, "__data_loc") || strings.Contains(decl, "*") && strings.Contains(decl, "char") {
			return TPField{}, nil, fmt.Errorf("field %s (%s) is not an integer", field, decl)
		}
		switch size {
		case 1, 2, 4, 8:
		default:
			return TPField{}, nil, fmt.Errorf("field %s (%s) has size %d; only 1, 2, 4 or 8 bytes can be used as a value", field, decl, size)
		}
		return TPField{Offset: uint32(off), Size: uint32(size), Signed: attrs["signed"] == "1"}, nil, nil
	}
	if err := sc.Err(); err != nil {
		return TPField{}, nil, err
	}
	return TPField{}, names, fmt.Errorf("no field %q (fields: %s)", field, strings.Join(names, ", "))
}

// DefaultLibDirs are where library names are looked up when no process is given.
func DefaultLibDirs() []string {
	triple := map[string]string{"amd64": "x86_64-linux-gnu", "arm64": "aarch64-linux-gnu"}[runtime.GOARCH]
	var dirs []string
	if triple != "" {
		dirs = append(dirs, "/lib/"+triple, "/usr/lib/"+triple)
	}
	return append(dirs, "/lib64", "/usr/lib64", "/lib", "/usr/lib", "/usr/local/lib")
}

// libMatches reports whether file name base is library name: name may be libc, c, libc.so.6, libpthread...
func libMatches(base, name string) bool {
	if base == name {
		return true
	}
	if strings.HasSuffix(base, ".debug") { // separate debug files (lib.so.6.debug) are not executable code
		return false
	}
	for _, n := range []string{name, "lib" + name} {
		if strings.HasPrefix(base, n+".so") || strings.HasPrefix(base, n+"-") && strings.Contains(base, ".so") {
			return true
		}
	}
	return false
}

// ResolveUprobeTarget resolves a uprobe PATH to the file to open:
//
//	pid:N        the main program of that process (<procRoot>/N/exe)
//	/abs/path    used as is; with a pid and no such file on the host, looked up under the process's
//	             root (a container)
//	name         a library or program name: looked up in the process's memory map with a pid,
//	             otherwise in libDirs and PATH
func (e Env) ResolveUprobeTarget(target string, pid uint32) (string, error) {
	procRoot, libDirs := e.ProcRoot, e.LibDirs
	if n, ok := strings.CutPrefix(target, "pid:"); ok {
		p := filepath.Join(procRoot, n, "exe")
		if _, err := os.Stat(p); err != nil {
			return "", fmt.Errorf("uprobe target %s: %w", target, err)
		}
		return p, nil
	}
	if filepath.IsAbs(target) {
		if _, err := os.Stat(target); err == nil || pid == 0 {
			return target, nil
		}
		p := filepath.Join(procRoot, strconv.FormatUint(uint64(pid), 10), "root", target)
		if _, err := os.Stat(p); err != nil {
			return "", fmt.Errorf("uprobe target %s: not found on the host or in process %d", target, pid)
		}
		return p, nil
	}
	if pid != 0 {
		maps, err := os.ReadFile(filepath.Join(procRoot, strconv.FormatUint(uint64(pid), 10), "maps"))
		if err != nil {
			return "", fmt.Errorf("uprobe target %s: %w", target, err)
		}
		seen := map[string]bool{}
		var found []string
		for _, line := range strings.Split(string(maps), "\n") {
			fs := strings.Fields(line)
			if len(fs) < 6 || !strings.HasPrefix(fs[5], "/") {
				continue
			}
			path := strings.Join(fs[5:], " ")
			if libMatches(filepath.Base(path), target) && !seen[path] {
				seen[path] = true
				found = append(found, path)
			}
		}
		switch len(found) {
		case 0:
			return "", fmt.Errorf("uprobe target %s: no mapping of process %d matches", target, pid)
		case 1:
			return filepath.Join(procRoot, strconv.FormatUint(uint64(pid), 10), "root", found[0]), nil
		}
		return "", fmt.Errorf("uprobe target %s is ambiguous in process %d: %s", target, pid, strings.Join(found, ", "))
	}
	for _, d := range libDirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		var names []string
		for _, e := range entries {
			if !e.IsDir() && libMatches(e.Name(), target) {
				names = append(names, e.Name())
			}
		}
		if len(names) > 0 {
			// prefer libc.so.6 to libc.so (often a linker script): take the longest name
			sort.Slice(names, func(i, j int) bool {
				if len(names[i]) != len(names[j]) {
					return len(names[i]) > len(names[j])
				}
				return names[i] < names[j]
			})
			return filepath.Join(d, names[0]), nil
		}
	}
	if p, err := exec.LookPath(target); err == nil {
		return filepath.Abs(p)
	}
	return "", fmt.Errorf("uprobe target %s: not found in %s or PATH (use an absolute path, or pid:N)", target, strings.Join(libDirs, ", "))
}
