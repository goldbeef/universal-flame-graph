// Package render 把 profile.Profile 渲染为 folded、SVG 等格式。
package render

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"ufg/internal/profile"
)

// Formats 列出支持的输出格式（交互式 HTML 在路线图中，见 DESIGN.md §11）。
var Formats = []string{"svg", "folded", "pprof"}

// FormatFromPath 按扩展名推断输出格式，无法推断时返回 svg。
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

// Write 以指定格式输出 profile。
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
