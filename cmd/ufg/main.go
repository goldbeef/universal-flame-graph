// Command ufg 是通用火焰图生成器。设计见 DESIGN.md。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"ufg/internal/collector"
	"ufg/internal/profile"
	"ufg/internal/render"
	"ufg/internal/symbolize"
)

var version = "0.2.0-dev"

const usage = `ufg — universal flame graph generator

Usage:
  ufg list                              列出内置火焰图类型
  ufg record <type> [flags]             采集并渲染（Linux，需要 root 或 CAP_BPF+CAP_PERFMON）
  ufg render [flags] [input.folded]     把 folded 文件渲染为火焰图（跨平台）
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
		err = runRecord(args)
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
	impl := map[string]bool{}
	for _, n := range collector.Implemented() {
		impl[n] = true
	}
	for _, name := range profile.TypeNames() {
		t := profile.Types[name]
		mark := " "
		if impl[name] {
			mark = "*"
		}
		fmt.Fprintf(w, "%s %-10s %-8s %s\n", mark, t.Name, t.Unit, t.Description)
	}
	fmt.Fprintln(w, "\n* = recordable on this platform")
	return nil
}

// outputFlags 是 render 与 record 共用的输出参数。
type outputFlags struct {
	output, format, title, palette string
	width                          int
	minWidth                       float64
	inverted                       bool
}

func (o *outputFlags) register(fs *flag.FlagSet, defaultOutput string) {
	fs.StringVar(&o.output, "o", defaultOutput, "output file (- for stdout)")
	fs.StringVar(&o.format, "format", "", "output format: "+strings.Join(render.Formats, "|")+" (default: from -o extension, else svg)")
	fs.StringVar(&o.title, "title", "", "title (default: from the type)")
	fs.StringVar(&o.palette, "palette", "", "color palette: "+strings.Join(render.Palettes, "|")+" (default: from the type)")
	fs.IntVar(&o.width, "width", 1200, "image width in pixels")
	fs.Float64Var(&o.minWidth, "min-width", 0.1, "omit frames narrower than this many pixels (negative: keep all)")
	fs.BoolVar(&o.inverted, "inverted", false, "icicle graph: root at the top")
}

func (o *outputFlags) validate() error {
	if o.palette != "" && !render.ValidPalette(o.palette) {
		return fmt.Errorf("unknown palette %q (known: %s)", o.palette, strings.Join(render.Palettes, ", "))
	}
	if o.format == "" {
		o.format = "svg"
		if o.output != "-" {
			o.format = render.FormatFromPath(o.output)
		}
	}
	return nil
}

func (o *outputFlags) write(p *profile.Profile) error {
	opt := render.Options{Title: o.title, Palette: o.palette, Width: o.width, MinWidth: o.minWidth, Inverted: o.inverted}
	if o.output == "-" {
		return render.Write(os.Stdout, p, o.format, opt)
	}
	f, err := os.Create(o.output)
	if err != nil {
		return err
	}
	if err := render.Write(f, p, o.format, opt); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func runRender(args []string) error {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	var out outputFlags
	input := fs.String("i", "-", "input folded file (- for stdin)")
	typ := fs.String("type", "", "flame graph type, sets title/unit/palette: "+strings.Join(profile.TypeNames(), "|"))
	freq := fs.Uint64("freq", 0, "sampling frequency in Hz of a sample-count profile (e.g. 99), to also show estimated CPU time")
	out.register(fs, "-")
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
	if err := out.validate(); err != nil {
		return err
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
	if *freq > 0 {
		if p.Unit != profile.UnitSamples {
			return fmt.Errorf("--freq applies to sample-count profiles, not %s", p.Unit)
		}
		p.Meta[profile.MetaFrequency] = profile.FormatFrequency(*freq)
	}
	return out.write(p)
}

func runRecord(args []string) error {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	var out outputFlags
	def := collector.DefaultOptions()
	var (
		pid         = fs.Uint("p", 0, "only this process (pid)")
		tid         = fs.Uint("t", 0, "only this thread (tid)")
		duration    = fs.Duration("d", 10*time.Second, "how long to record (0: until Ctrl-C)")
		freq        = fs.Uint64("F", def.Frequency, "oncpu: sampling frequency in Hz")
		states      = fs.String("state", "R,S,D", "offcpu/wakeup/offwake: blocked-thread states to count: R (preempted), S (sleep), D (uninterruptible)")
		minBlock    = fs.Duration("min-block", def.MinBlock, "offcpu/wakeup/offwake: ignore blocks shorter than this")
		maxBlock    = fs.Duration("max-block", 0, "offcpu/wakeup/offwake: ignore blocks longer than this (0: no limit)")
		userOnly    = fs.Bool("user-only", false, "user-space stacks only")
		kernelOnly  = fs.Bool("kernel-only", false, "kernel stacks only")
		includeIdle = fs.Bool("include-idle", false, "include the idle task (tid 0)")
		fault       = fs.String("fault", def.Fault, "pagefault: all|major|minor")
		period      = fs.Uint64("period", def.Period, "pagefault: record one stack every N faults")
		stackStore  = fs.Uint("stack-storage", uint(def.StackStorage), "stack table entries (~1KB kernel memory each); the aggregation map gets 4x as many keys. Raise it if events are lost")
		comm        = fs.String("comm", def.Comm, "names at the root of each stack: both (process, then thread when it differs), process, or thread")
		demangle    = fs.String("demangle", symbolize.DemangleShort, "C++/Rust symbols: short (no parameters or clone suffixes), full, or none")
		debugDirs   = fs.String("debug-dir", strings.Join(symbolize.DefaultDebugDirs, ","), "comma-separated roots searched for separate debug files of stripped binaries (by build-id and .gnu_debuglink)")
	)
	out.register(fs, "")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: ufg record <%s> [flags]\n", strings.Join(profile.TypeNames(), "|"))
		fs.PrintDefaults()
	}

	// 类型名可以出现在 flag 前或后。
	var typ string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		typ, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if typ == "" && len(rest) > 0 {
		typ = rest[0]
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		rest = fs.Args()
	}
	if typ == "" {
		fs.Usage()
		return errors.New("missing flame graph type")
	}
	if len(rest) > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(rest, " "))
	}
	if *userOnly && *kernelOnly {
		return errors.New("--user-only and --kernel-only are mutually exclusive")
	}
	if out.output == "" {
		out.output = typ + ".svg"
	}
	if err := out.validate(); err != nil {
		return err
	}

	opts := def
	opts.PID, opts.TID = uint32(*pid), uint32(*tid)
	opts.Frequency = *freq
	opts.Fault, opts.Period = *fault, *period
	opts.MinBlock, opts.MaxBlock = *minBlock, *maxBlock
	opts.UserStacks, opts.KernelStacks = !*kernelOnly, !*userOnly
	opts.IncludeIdle = *includeIdle
	opts.StackStorage = uint32(*stackStore)
	if err := collector.ValidComm(*comm); err != nil {
		return err
	}
	opts.Comm = *comm
	mask, err := collector.ParseStates(*states)
	if err != nil {
		return err
	}
	opts.StateMask = mask

	c, err := collector.New(typ)
	if err != nil {
		return err
	}
	sym, err := symbolize.NewDefault()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ufg: warning:", err)
	}
	if err := symbolize.ValidDemangle(*demangle); err != nil {
		return err
	}
	sym.Demangle = *demangle
	sym.DebugDirs = []string{}
	for _, d := range strings.Split(*debugDirs, ",") {
		if d = strings.TrimSpace(d); d != "" {
			sym.DebugDirs = append(sym.DebugDirs, d)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
		fmt.Fprintf(os.Stderr, "Recording %s for %s (Ctrl-C to stop early)...\n", typ, *duration)
	} else {
		fmt.Fprintf(os.Stderr, "Recording %s until Ctrl-C...\n", typ)
	}

	p, err := collector.Record(ctx, c, opts, sym, 200*time.Millisecond)
	if err != nil {
		return err
	}
	if err := out.write(p); err != nil {
		return err
	}

	dest := out.output
	if dest == "-" {
		dest = "stdout"
	}
	fmt.Fprintf(os.Stderr, "Recorded %d stacks, total %s in %s → %s\n", len(p.Samples), p.FormatValue(p.Total()), p.Meta["duration"], dest)
	if p.Lost > 0 {
		var reasons []string
		for k, v := range p.Meta {
			if r, ok := strings.CutPrefix(k, "lost."); ok {
				reasons = append(reasons, r+"="+v)
			}
		}
		sort.Strings(reasons)
		fmt.Fprintf(os.Stderr, "Warning: %d events lost (%s)\n", p.Lost, strings.Join(reasons, ", "))
		_, collision := p.Meta["lost.stack_collision"]
		_, full := p.Meta["lost.counts_full"]
		switch {
		case full:
			fmt.Fprintf(os.Stderr, "  The aggregation map filled up and samples were dropped; try --stack-storage %d\n", 4*opts.StackStorage)
		case collision:
			fmt.Fprintf(os.Stderr, "  Collisions dropped some stacks but kept their weight; try --stack-storage %d\n", 4*opts.StackStorage)
		}
	}
	return nil
}
