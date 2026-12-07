//go:build linux || darwin

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

// isTerminal 报告 f 是否是终端。只看「字符设备」会把 /dev/null 也当成终端（cron 等场景的标准输入），
// 所以用 termios：只有终端才能取到。
func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), termiosRequest)
	return err == nil
}
