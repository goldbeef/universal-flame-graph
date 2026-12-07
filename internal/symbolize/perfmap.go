package symbolize

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// JIT runtimes (Java's perf-map-agent / -XX:+DumpPerfMapAtExit, Node's --perf-basic-prof,
// .NET's DOTNET_PerfMapEnabled, LuaJIT, ...) write their generated code to /tmp/perf-<pid>.map, one
// line each:
//
//	<start, hex> <length, hex> <name>
//
// Names may contain spaces. JIT code lives in anonymous mappings, not in any ELF symbol table.

// perfMapMaxSize limits how much is read: the observed process writes the file, so its size is untrusted.
const perfMapMaxSize = 256 << 20

// perfMapMaxName limits the length of one name.
const perfMapMaxName = 512

type perfMap struct {
	syms    []usym
	modTime time.Time
	size    int64
	path    string
}

// lookup returns the JIT symbol containing addr.
func (pm *perfMap) lookup(addr uint64) (string, bool) {
	i := sort.Search(len(pm.syms), func(i int) bool { return pm.syms[i].addr > addr })
	if i == 0 {
		return "", false
	}
	s := pm.syms[i-1]
	if addr >= s.addr+s.size {
		return "", false
	}
	return s.name, true
}

// parsePerfMap parses perf map content, skipping malformed lines. Later entries replace earlier ones
// at the same address (JITs recompile into the same memory).
func parsePerfMap(data []byte) []usym {
	var syms []usym
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		fields := strings.SplitN(strings.TrimSpace(sc.Text()), " ", 3)
		if len(fields) != 3 {
			continue
		}
		start, err1 := strconv.ParseUint(strings.TrimPrefix(fields[0], "0x"), 16, 64)
		size, err2 := strconv.ParseUint(strings.TrimPrefix(fields[1], "0x"), 16, 64)
		name := strings.TrimSpace(fields[2])
		if err1 != nil || err2 != nil || size == 0 || name == "" || start+size < start {
			continue
		}
		if len(name) > perfMapMaxName {
			name = name[:perfMapMaxName]
		}
		syms = append(syms, usym{addr: start, size: size, name: name})
	}
	// keep only the last entry at each address (the stable sort keeps file order)
	sort.SliceStable(syms, func(i, j int) bool { return syms[i].addr < syms[j].addr })
	out := syms[:0]
	for i, s := range syms {
		if i+1 < len(syms) && syms[i+1].addr == s.addr {
			continue
		}
		out = append(out, s)
	}
	return out
}

// nsPID returns the process's pid in its own PID namespace (the last NSpid item in /proc/<pid>/status):
// JIT runtimes in containers name the perf map by it. On failure, the host pid.
func nsPID(procRoot string, tgid uint32) uint32 {
	data, err := os.ReadFile(fmt.Sprintf("%s/%d/status", procRoot, tgid))
	if err != nil {
		return tgid
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "NSpid:"); ok {
			f := strings.Fields(rest)
			if len(f) > 0 {
				if v, err := strconv.ParseUint(f[len(f)-1], 10, 32); err == nil {
					return uint32(v)
				}
			}
		}
	}
	return tgid
}

// procUID returns the real uid of the process, or -1 on failure.
func procUID(procRoot string, tgid uint32) int64 {
	data, err := os.ReadFile(fmt.Sprintf("%s/%d/status", procRoot, tgid))
	if err != nil {
		return -1
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			if f := strings.Fields(rest); len(f) > 0 {
				if v, err := strconv.ParseInt(f[0], 10, 64); err == nil {
					return v
				}
			}
		}
	}
	return -1
}

// perfMapCandidates lists where the perf map may be: the process's mount namespace first (/tmp in a
// container), then the host.
func perfMapCandidates(procRoot string, tgid uint32) []string {
	ns := nsPID(procRoot, tgid)
	return []string{
		fmt.Sprintf("%s/%d/root/tmp/perf-%d.map", procRoot, tgid, ns),
		fmt.Sprintf("/tmp/perf-%d.map", tgid),
	}
}

// loadPerfMap reads a process's perf map. Like perf, it only accepts files owned by the process's user
// or root: /tmp is world-writable, and another user could create perf-<pid>.map first to fake names.
// nil when there is no file.
func loadPerfMap(procRoot string, tgid uint32) *perfMap {
	uid := procUID(procRoot, tgid)
	for _, p := range perfMapCandidates(procRoot, tgid) {
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > perfMapMaxSize {
			continue
		}
		if owner, ok := fileOwner(fi); ok && owner != 0 && int64(owner) != uid {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		return &perfMap{syms: parsePerfMap(data), modTime: fi.ModTime(), size: fi.Size(), path: p}
	}
	return nil
}

// stale reports whether the perf map grew since it was read (JITs keep appending newly compiled methods).
func (pm *perfMap) stale() bool {
	fi, err := os.Stat(pm.path)
	return err == nil && (fi.Size() != pm.size || !fi.ModTime().Equal(pm.modTime))
}
