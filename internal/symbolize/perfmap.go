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

// JIT 运行时（Java 的 perf-map-agent / -XX:+DumpPerfMapAtExit、Node 的 --perf-basic-prof、
// .NET 的 DOTNET_PerfMapEnabled、LuaJIT 等）把生成的代码写进 /tmp/perf-<pid>.map，每行：
//
//	<起始地址, 十六进制> <长度, 十六进制> <名字>
//
// 名字可以含空格。JIT 代码位于匿名映射中，ELF 符号表里找不到。

// perfMapMaxSize 限制读取的文件大小：文件由被观测进程写入，不能信任其大小。
const perfMapMaxSize = 256 << 20

// perfMapMaxName 限制单个名字的长度。
const perfMapMaxName = 512

type perfMap struct {
	syms    []usym
	modTime time.Time
	size    int64
	path    string
}

// lookup 返回包含 addr 的 JIT 符号。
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

// parsePerfMap 解析 perf map 内容；格式错误的行被跳过。后写入的条目覆盖先写入的同址条目
// （JIT 会重新编译同一段内存）。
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
	// 同址条目只保留最后写入的一个（稳定排序保持文件中的先后顺序）。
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

// nsPID 返回进程在自己 PID 命名空间里的 pid（/proc/<pid>/status 中 NSpid 的最后一项）：
// 容器里的 JIT 运行时用这个 pid 命名 perf map。读取失败时返回宿主机 pid。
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

// procUID 返回进程的真实 uid；失败时返回 -1。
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

// perfMapCandidates 列出 perf map 的可能位置：先进入进程的挂载命名空间（容器内的 /tmp），再看宿主机。
func perfMapCandidates(procRoot string, tgid uint32) []string {
	ns := nsPID(procRoot, tgid)
	return []string{
		fmt.Sprintf("%s/%d/root/tmp/perf-%d.map", procRoot, tgid, ns),
		fmt.Sprintf("/tmp/perf-%d.map", tgid),
	}
}

// loadPerfMap 读取进程的 perf map。与 perf 一样，只接受属于该进程用户或 root 的文件：
// /tmp 人人可写，别的用户可以抢先创建 perf-<pid>.map 来伪造符号名。
// 文件不存在时返回 nil。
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

// stale 判断 perf map 文件自读取后是否被追加过（JIT 不断写入新编译的方法）。
func (pm *perfMap) stale() bool {
	fi, err := os.Stat(pm.path)
	return err == nil && (fi.Size() != pm.size || !fi.ModTime().Equal(pm.modTime))
}
