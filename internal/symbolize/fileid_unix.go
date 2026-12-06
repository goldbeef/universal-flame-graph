//go:build unix

package symbolize

import (
	"fmt"
	"os"
	"syscall"
)

// fileID 用 (设备, inode) 标识文件：同一个库经由不同路径（容器、map_files）访问时只加载一次。
func fileID(path string, fi os.FileInfo) string {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d", uint64(st.Dev), uint64(st.Ino))
	}
	return path
}
