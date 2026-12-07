// Package render renders a profile.Profile as folded, SVG and other formats.
package render

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"ufg/internal/profile"
)

// Formats lists the supported output formats (interactive HTML is on the roadmap, see DESIGN.md §11).
var Formats = []string{"svg", "folded", "pprof"}

// FormatFromPath infers the output format from the extension, svg when it cannot tell.
func FormatFromPath(path string) string {
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ".pb.gz") {
		return "pprof"
	}
	switch filepath.Ext(lower) {
	case ".folded", ".txt", ".collapsed":
		return "folded"
	case ".pprof", ".pb":
		return "pprof"
	default:
		return "svg"
	}
}

// Write writes the profile in the given format.
func Write(w io.Writer, p *profile.Profile, format string, opt Options) error {
	switch format {
	case "svg":
		return SVG(w, p, opt)
	case "folded":
		return profile.WriteFolded(w, p)
	case "pprof":
		return profile.WritePprof(w, p)
	default:
		return fmt.Errorf("unknown output format %q (supported: %s)", format, strings.Join(Formats, ", "))
	}
}
