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

// runDiff draws a differential flame graph: ufg diff [flags] BEFORE.folded AFTER.folded
func runDiff(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	output := fs.String("o", "diff.svg", "output SVG file (- for stdout)")
	typ := fs.String("type", "", "flame graph type of both inputs, sets unit and title: "+strings.Join(profile.TypeNames(), "|"))
	shape := fs.String("shape", "after", "whose shape to draw: after (shows what is new) or before (shows what disappeared)")
	normalize := fs.Bool("normalize", true, "scale before to after's total first, so recordings of different length compare by share")
	title := fs.String("title", "", "title (default: Differential Flame Graph)")
	width := fs.Int("width", 1200, "image width in pixels")
	minWidth := fs.Float64("min-width", 0.1, "omit frames narrower than this many pixels (negative: keep all)")
	inverted := fs.Bool("inverted", false, "icicle graph: root at the top")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: ufg diff [flags] BEFORE.folded AFTER.folded")
		fmt.Fprintln(fs.Output(), "Colors each frame by how its weight changed: red = more in AFTER, blue = less.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		fs.Usage()
		return errors.New("diff needs two folded files: BEFORE and AFTER")
	}
	if *shape != "after" && *shape != "before" {
		return fmt.Errorf("--shape must be after or before, not %q", *shape)
	}
	if *typ != "" {
		if _, ok := profile.Types[*typ]; !ok {
			return fmt.Errorf("unknown type %q (known: %s)", *typ, strings.Join(profile.TypeNames(), ", "))
		}
	}
	before, err := readFoldedFile(fs.Arg(0), *typ)
	if err != nil {
		return err
	}
	after, err := readFoldedFile(fs.Arg(1), *typ)
	if err != nil {
		return err
	}
	if before.Unit != after.Unit {
		return fmt.Errorf("%s is in %s but %s is in %s; compare recordings of the same kind", fs.Arg(0), before.Unit, fs.Arg(1), after.Unit)
	}
	opt := render.DiffOptions{
		Options:     render.Options{Title: *title, Width: *width, MinWidth: *minWidth, Inverted: *inverted},
		ShapeBefore: *shape == "before",
		Normalize:   *normalize,
	}
	var w io.Writer = os.Stdout
	var f *os.File
	if *output != "-" {
		if f, err = os.Create(*output); err != nil {
			return err
		}
		w = f
	}
	if err := render.DiffSVG(w, before, after, opt); err != nil {
		if f != nil {
			f.Close()
		}
		return err
	}
	if f != nil {
		if err := f.Close(); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "before %s, after %s → %s\n", before.FormatValue(before.Total()), after.FormatValue(after.Total()), *output)
	}
	return nil
}

func readFoldedFile(path, typ string) (*profile.Profile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	p, err := profile.ReadFolded(f, typ)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}
