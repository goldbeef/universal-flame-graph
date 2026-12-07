//go:build unix

package symbolize

import (
	"fmt"
	"os"
	"syscall"
)

// fileID identifies a file by (device, inode): a library reached by different paths (containers,
// map_files) loads once.
func fileID(path string, fi os.FileInfo) string {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d", uint64(st.Dev), uint64(st.Ino))
	}
	return path
}

// fileOwner returns the uid of the file's owner.
func fileOwner(fi os.FileInfo) (uint32, bool) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Uid, true
	}
	return 0, false
}
