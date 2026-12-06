package symbolize

import (
	"bytes"
	"debug/elf"
	"encoding/hex"
	"hash/crc32"
	"io"
	"os"
	"path"
)

// 发行版的二进制通常被 strip，只剩 .dynsym（导出函数）。完整的 .symtab 放在单独的调试文件中
// （Debian/Ubuntu 的 *-dbg / *-dbgsym 包、Fedora 的 debuginfo 包），由以下两种方式关联，
// 查找规则与 GDB 一致：
//
//  1. build-id：<debug-dir>/.build-id/<前 1 字节>/<其余>.debug，按 build-id 精确匹配；
//  2. .gnu_debuglink：记录调试文件名与 CRC32，依次查找
//     <二进制所在目录>/<名字>、<二进制所在目录>/.debug/<名字>、<debug-dir>/<二进制所在目录>/<名字>。
//
// 每个路径先在进程的挂载命名空间（/proc/<pid>/root）中找，再在宿主机上找。

// DefaultDebugDirs 是未设置 Default.DebugDirs 时使用的调试文件根目录。
var DefaultDebugDirs = []string{"/usr/lib/debug"}

// debugLink 是 .gnu_debuglink 节的内容。
type debugLink struct {
	name string
	crc  uint32
}

// readBuildID 读取 .note.gnu.build-id 中的 build-id。
func readBuildID(f *elf.File) []byte {
	for _, s := range f.Sections {
		if s.Type != elf.SHT_NOTE {
			continue
		}
		data, err := s.Data()
		if err != nil {
			continue
		}
		for len(data) >= 12 {
			namesz := f.ByteOrder.Uint32(data[0:4])
			descsz := f.ByteOrder.Uint32(data[4:8])
			typ := f.ByteOrder.Uint32(data[8:12])
			nameEnd := 12 + align4(namesz)
			descEnd := nameEnd + align4(descsz)
			if uint64(descEnd) > uint64(len(data)) {
				break
			}
			if typ == 3 /* NT_GNU_BUILD_ID */ && namesz == 4 && string(data[12:15]) == "GNU" {
				return append([]byte(nil), data[nameEnd:nameEnd+descsz]...)
			}
			data = data[descEnd:]
		}
	}
	return nil
}

func align4(n uint32) uint32 { return (n + 3) &^ 3 }

// readDebugLink 解析 .gnu_debuglink：以 NUL 结尾的文件名，补齐到 4 字节，随后是 4 字节 CRC32。
func readDebugLink(f *elf.File) *debugLink {
	s := f.Section(".gnu_debuglink")
	if s == nil {
		return nil
	}
	data, err := s.Data()
	if err != nil {
		return nil
	}
	n := bytes.IndexByte(data, 0)
	if n <= 0 {
		return nil
	}
	off := align4(uint32(n + 1))
	if int(off)+4 > len(data) {
		return nil
	}
	return &debugLink{name: string(data[:n]), crc: f.ByteOrder.Uint32(data[off : off+4])}
}

// fileCRC 计算 .gnu_debuglink 使用的 CRC32（与 zlib 的 crc32 相同）。
func fileCRC(p string) (uint32, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	h := crc32.NewIEEE()
	if _, err := io.Copy(h, f); err != nil {
		return 0, err
	}
	return h.Sum32(), nil
}

// debugCandidates 列出调试文件的候选路径，按优先级排序；第二个返回值标记该候选是否需要校验 CRC
// （build-id 路径本身就是精确匹配，命中后再比较文件内的 build-id）。
func debugCandidates(binPath string, buildID []byte, link *debugLink, dirs []string) (paths []string, byLink []bool) {
	if len(buildID) >= 2 {
		id := hex.EncodeToString(buildID)
		for _, d := range dirs {
			paths = append(paths, path.Join(d, ".build-id", id[:2], id[2:]+".debug"))
			byLink = append(byLink, false)
		}
	}
	if link != nil && path.Base(link.name) == link.name { // 拒绝带目录的名字，防止越界
		dir := path.Dir(binPath)
		for _, p := range []string{path.Join(dir, link.name), path.Join(dir, ".debug", link.name)} {
			paths = append(paths, p)
			byLink = append(byLink, true)
		}
		for _, d := range dirs {
			paths = append(paths, path.Join(d, dir, link.name))
			byLink = append(byLink, true)
		}
	}
	return paths, byLink
}

// findDebugFile 为 binPath 找到匹配的调试文件。prefixes 是路径前缀（如 /proc/<pid>/root 和 ""），
// self 是二进制本身实际打开的路径，用于避免把它自己当作调试文件。
func findDebugFile(binPath, self string, buildID []byte, link *debugLink, dirs, prefixes []string) string {
	paths, byLink := debugCandidates(binPath, buildID, link, dirs)
	selfFI, _ := os.Stat(self)
	for i, p := range paths {
		for _, pre := range prefixes {
			c := pre + p
			fi, err := os.Stat(c)
			if err != nil || !fi.Mode().IsRegular() || (selfFI != nil && os.SameFile(fi, selfFI)) {
				continue
			}
			if byLink[i] {
				if crc, err := fileCRC(c); err != nil || crc != link.crc {
					continue
				}
			} else if !sameBuildID(c, buildID) {
				continue
			}
			return c
		}
	}
	return ""
}

func sameBuildID(p string, want []byte) bool {
	f, err := elf.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	return bytes.Equal(readBuildID(f), want)
}
