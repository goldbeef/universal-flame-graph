//go:build !unix

package symbolize

import "os"

func fileID(path string, _ os.FileInfo) string { return path }
