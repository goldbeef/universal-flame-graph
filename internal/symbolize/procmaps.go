package symbolize

import (
	"bufio"
	"bytes"
	"sort"
	"strconv"
	"strings"
)

// mapping is an executable mapping in /proc/<pid>/maps.
type mapping struct {
	start, end uint64
	offset     uint64 // offset in the file
	path       string // empty for anonymous mappings (JIT code etc.); starting with '[' for special ones ([vdso] etc.)
	deleted    bool   // the mapped file was deleted (an upgraded binary, say)
	file       *elfFile
}

func (m *mapping) special() bool { return strings.HasPrefix(m.path, "[") }

// memfd reports a mapping of a memfd_create file: memory with a name, no file to read symbols from.
func (m *mapping) memfd() bool { return strings.HasPrefix(m.path, "/memfd:") }

// parseMaps parses /proc/<pid>/maps, keeping executable mappings sorted by start address.
//
//	55d0c7a00000-55d0c7a2e000 r-xp 00002000 08:01 1835014    /usr/bin/bash
func parseMaps(data []byte) []mapping {
	var out []mapping
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 || len(fields[1]) < 3 || fields[1][2] != 'x' {
			continue
		}
		lo, hi, ok := strings.Cut(fields[0], "-")
		if !ok {
			continue
		}
		start, err1 := strconv.ParseUint(lo, 16, 64)
		end, err2 := strconv.ParseUint(hi, 16, 64)
		off, err3 := strconv.ParseUint(fields[2], 16, 64)
		if err1 != nil || err2 != nil || err3 != nil || end <= start {
			continue
		}
		m := mapping{start: start, end: end, offset: off}
		if len(fields) >= 6 {
			// paths may contain spaces: take everything from the 6th column on
			m.path = strings.Join(fields[5:], " ")
			if p, ok := strings.CutSuffix(m.path, " (deleted)"); ok {
				m.path, m.deleted = p, true
			}
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].start < out[j].start })
	return out
}

// findMapping returns the mapping containing ip.
func findMapping(maps []mapping, ip uint64) *mapping {
	i := sort.Search(len(maps), func(i int) bool { return maps[i].end > ip })
	if i < len(maps) && maps[i].start <= ip {
		return &maps[i]
	}
	return nil
}
