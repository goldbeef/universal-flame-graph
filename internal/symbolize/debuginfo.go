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

// Distribution binaries are usually stripped down to .dynsym (exported functions). The full .symtab
// lives in separate debug files (Debian/Ubuntu *-dbg / *-dbgsym packages, Fedora debuginfo packages),
// linked in two ways, looked up as GDB does:
//
//  1. build-id: <debug-dir>/.build-id/<first byte>/<rest>.debug, an exact match by build-id;
//  2. .gnu_debuglink: the debug file name and CRC32, looked up in turn at
//     <binary dir>/<name>, <binary dir>/.debug/<name>, <debug-dir>/<binary dir>/<name>.
//
// Each path is tried in the process's mount namespace (/proc/<pid>/root) first, then on the host.

// DefaultDebugDirs are the debug file roots used when Default.DebugDirs is not set.
var DefaultDebugDirs = []string{"/usr/lib/debug"}

// debugLink is the content of the .gnu_debuglink section.
type debugLink struct {
	name string
	crc  uint32
}

// readBuildID reads the build-id from .note.gnu.build-id.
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

// readDebugLink parses .gnu_debuglink: a NUL-terminated file name padded to 4 bytes, then a 4-byte CRC32.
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

// fileCRC computes the CRC32 used by .gnu_debuglink (zlib's crc32).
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

// debugCandidates lists candidate debug file paths by priority; the second result marks candidates
// whose CRC must be checked (build-id paths are exact matches; the build-id inside is compared on a hit).
func debugCandidates(binPath string, buildID []byte, link *debugLink, dirs []string) (paths []string, byLink []bool) {
	if len(buildID) >= 2 {
		id := hex.EncodeToString(buildID)
		for _, d := range dirs {
			paths = append(paths, path.Join(d, ".build-id", id[:2], id[2:]+".debug"))
			byLink = append(byLink, false)
		}
	}
	if link != nil && path.Base(link.name) == link.name { // reject names with directories, so lookups stay inside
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

// findDebugFile finds the matching debug file for binPath. prefixes are path prefixes (such as
// /proc/<pid>/root and ""); self is the path the binary itself was opened at, so it is never taken
// as its own debug file.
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
