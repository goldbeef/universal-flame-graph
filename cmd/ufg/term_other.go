//go:build !linux && !darwin

package main

import "os"

// isTerminal: without termios, fall back to checking for a character device.
func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
