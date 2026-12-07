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

// Env 描述探针所在的运行环境：/proc、tracefs 和系统库目录的位置。
// 校验（Check）、探针列表（List*）和 probe 采集器都通过它访问系统，测试中可以换成临时目录。
type Env struct {
	ProcRoot    string   // 通常是 /proc
	TracingDirs []string // tracefs，依次尝试
	LibDirs     []string // 不指定进程时查找库名的目录
}

// DefaultEnv 返回本机的运行环境。
func DefaultEnv() Env {
	return Env{ProcRoot: "/proc", TracingDirs: TracingDirs, LibDirs: DefaultLibDirs()}
}

// TPField 是 tracepoint 记录中一个字段的位置。
type TPField struct {
	Offset uint32
	Size   uint32
	Signed bool
}

// TracingDirs 是 tracefs 的挂载位置，依次尝试。
var TracingDirs = []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"}

// TracepointFormat 返回 tracepoint 的 format 文件路径；不存在时返回错误。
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

// TracepointField 读取 tracepoint 的 format 文件，返回字段的位置。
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

// ParseTracepointField 从 tracepoint 的 format 文件中找出字段，例如
//
//	field:unsigned int nr_sector;	offset:24;	size:4;	signed:0;
//
// 只接受宽度为 1/2/4/8 字节的标量；数组、字符串等返回错误。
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
		// 声明的最后一个词是字段名，数组写作 name[16]。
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

// DefaultLibDirs 是不指定进程时查找库名的目录。
func DefaultLibDirs() []string {
	triple := map[string]string{"amd64": "x86_64-linux-gnu", "arm64": "aarch64-linux-gnu"}[runtime.GOARCH]
	var dirs []string
	if triple != "" {
		dirs = append(dirs, "/lib/"+triple, "/usr/lib/"+triple)
	}
	return append(dirs, "/lib64", "/usr/lib64", "/lib", "/usr/lib", "/usr/local/lib")
}

// libMatches 判断文件名 base 是否是库 name：name 可以写成 libc、c、libc.so.6、libpthread 等。
func libMatches(base, name string) bool {
	if base == name {
		return true
	}
	if strings.HasSuffix(base, ".debug") { // 单独的调试文件（lib.so.6.debug）不是可执行代码
		return false
	}
	for _, n := range []string{name, "lib" + name} {
		if strings.HasPrefix(base, n+".so") || strings.HasPrefix(base, n+"-") && strings.Contains(base, ".so") {
			return true
		}
	}
	return false
}

// ResolveUprobeTarget 把 uprobe 的 PATH 解析为要打开的文件：
//
//	pid:N        该进程的主程序（<procRoot>/N/exe）
//	/abs/path    原样使用；指定了 pid 且本机没有该文件时，在该进程的根目录（容器）下找
//	name         库名或程序名：指定了 pid 时在它的内存映射中找，否则在 libDirs 与 PATH 中找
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
			// libc.so.6 优先于 libc.so（后者常是链接脚本）：取名字最长的那个。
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
