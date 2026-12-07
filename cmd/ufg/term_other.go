//go:build !linux && !darwin

package main

import "os"

// isTerminal：没有 termios 的平台上退回到「字符设备」的判断。
func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
