// Command ufg 是通用火焰图生成器。设计见 DESIGN.md。
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"ufg/internal/profile"
	"ufg/internal/render"
)

var version = "0.1.0-dev"

const usage = `ufg — universal flame graph generator

Usage:
  ufg list                              列出内置火焰图类型
  ufg render [flags] [input.folded]     把 folded 文件渲染为火焰图（跨平台）
  ufg record <type> [flags]             采集并渲染（Linux，M2 起可用）
  ufg version

Run 'ufg <command> -h' for command flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "list":
		err = runList(os.Stdout)
	case "render":
		err = runRender(args)
	case "record":
		err = errors.New("record is not implemented yet (milestone M2); use 'ufg render' for folded input")
	case "version", "--version":
		fmt.Println("ufg", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "ufg: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, "ufg:", err)
		os.Exit(1)
	}
}

func runList(w io.Writer) error {
	for _, name := range profile.TypeNames() {
		t := profile.Types[name]
		fmt.Fprintf(w, "%-10s %-8s %s\n", t.Name, t.Unit, t.Description)
	}
	return nil
}

func runRender(args []string) error {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	var (
		input    = fs.String("i", "-", "input folded file (- for stdin)")
		output   = fs.String("o", "-", "output file (- for stdout)")
		typ      = fs.String("type", "", "flame graph type, sets title/unit/palette: "+strings.Join(profile.TypeNames(), "|"))
		format   = fs.String("format", "", "output format: "+strings.Join(render.Formats, "|")+" (default: from -o extension, else svg)")
		title    = fs.String("title", "", "title (default: from --type)")
		palette  = fs.String("palette", "", "color palette: "+strings.Join(render.Palettes, "|")+" (default: from --type)")
		width    = fs.Int("width", 1200, "image width in pixels")
		minWidth = fs.Float64("min-width", 0.1, "omit frames narrower than this many pixels (negative: keep all)")
		inverted = fs.Bool("inverted", false, "icicle graph: root at the top")
	)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: ufg render [flags] [input.folded]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch fs.NArg() {
	case 0:
	case 1:
		*input = fs.Arg(0)
	default:
		return fmt.Errorf("render takes at most one input file, got %d", fs.NArg())
	}
	if *typ != "" {
		if _, ok := profile.Types[*typ]; !ok {
			return fmt.Errorf("unknown type %q (known: %s)", *typ, strings.Join(profile.TypeNames(), ", "))
		}
	}
	if *palette != "" && !render.ValidPalette(*palette) {
		return fmt.Errorf("unknown palette %q (known: %s)", *palette, strings.Join(render.Palettes, ", "))
	}
	if *format == "" {
		*format = "svg"
		if *output != "-" {
			*format = render.FormatFromPath(*output)
		}
	}

	in := io.Reader(os.Stdin)
	if *input != "-" {
		f, err := os.Open(*input)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	p, err := profile.ReadFolded(in, *typ)
	if err != nil {
		return err
	}

	out := io.Writer(os.Stdout)
	var outFile *os.File
	if *output != "-" {
		outFile, err = os.Create(*output)
		if err != nil {
			return err
		}
		out = outFile
	}
	opt := render.Options{Title: *title, Palette: *palette, Width: *width, MinWidth: *minWidth, Inverted: *inverted}
	if err := render.Write(out, p, *format, opt); err != nil {
		if outFile != nil {
			outFile.Close()
		}
		return err
	}
	if outFile != nil {
		return outFile.Close()
	}
	return nil
}
