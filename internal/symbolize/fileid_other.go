//go:build !unix

package symbolize

import "os"

func fileID(path string, _ os.FileInfo) string { return path }

func fileOwner(fi os.FileInfo) (uint32, bool) { return 0, false }
