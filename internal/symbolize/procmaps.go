package symbolize

import (
	"bufio"
	"bytes"
	"sort"
	"strconv"
	"strings"
)

// mapping 是 /proc/<pid>/maps 中的一个可执行映射。
type mapping struct {
	start, end uint64
	offset     uint64 // 文件内偏移
	path       string // 为空表示匿名映射（如 JIT 代码）；以 '[' 开头表示特殊映射（[vdso] 等）
	deleted    bool   // 映射的文件已被删除（升级后的二进制等）
	file       *elfFile
}

func (m *mapping) special() bool { return strings.HasPrefix(m.path, "[") }

// parseMaps 解析 /proc/<pid>/maps，只保留可执行映射，按起始地址排序。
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
			// 路径可能包含空格，取第 6 列起的全部内容。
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

// findMapping 返回包含 ip 的映射。
func findMapping(maps []mapping, ip uint64) *mapping {
	i := sort.Search(len(maps), func(i int) bool { return maps[i].end > ip })
	if i < len(maps) && maps[i].start <= ip {
		return &maps[i]
	}
	return nil
}
