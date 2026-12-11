// Command ufg is a universal flame graph generator. See DESIGN.md for the design.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ufg/internal/collector"
	"ufg/internal/profile"
	"ufg/internal/render"
	"ufg/internal/spec"
	"ufg/internal/symbolize"
)

var version = "0.2.0-dev"

const usage = `ufg — universal flame graph generator

Usage:
  ufg list                                 list the builtin flame graph types
  ufg record <type> [flags]                record and render (Linux; needs root or CAP_BPF+CAP_PERFMON)
  ufg record -f spec.yaml [flags]          record custom probes from a ProbeSpec
  ufg record <probe> [--value V] [flags]   a one-line custom probe, e.g. 'uprobe:libc:malloc' --value arg1
  ufg record --recipe NAME [--set K=V,...] [flags]
                                           record with a recipe (common troubleshooting scenarios)
  ufg recipes [search WORDS... | show NAME]
                                           list, search or show recipes
  ufg plan [--run] [--llm cloud] ["DESCRIPTION"] [record flags]
                                           turn a description into a recording plan: match a recipe
                                           first; with --llm cloud, let a model plan when none fits
                                           (OpenAI; OPENAI_BASE_URL may point at a local model server)
  ufg probe ls kernel|tracepoint [GLOB]    list kernel functions / tracepoints
  ufg probe ls perf [GLOB]                 list perf events (perf:sw:* / perf:hw:*)
  ufg probe ls user TARGET [GLOB] [-p PID] list the functions of an executable or library
  ufg probe ls usdt TARGET [GLOB] [-p PID] list the USDT probes of an executable or library
  ufg render [flags] [input.folded]        render a folded file as a flame graph (any OS)
  ufg explain [flags] FILE.folded|.svg     let a model explain a flame graph (folded, or an SVG made by ufg;
                                           a redacted summary goes to the model at OPENAI_BASE_URL)
  ufg diff [flags] BEFORE AFTER            differential flame graph of two folded files: red grew,
                                           blue shrank (any OS)
  ufg version

Run 'ufg <command> -h' or 'ufg help <command>' for command flags.
`

// helpArgs are the arguments that make each command print its own usage and
// flags, so that 'ufg help COMMAND' works like 'ufg COMMAND -h'.
var helpArgs = map[string][]string{
	"record": {"-h"}, "render": {"-h"}, "diff": {"-h"}, "explain": {"-h"},
	"plan": {"-h"}, "recipes": {"-h"}, "probe": {"ls", "-h"},
}

// helpCommand turns 'ufg help COMMAND' into the command and arguments that
// print COMMAND's help. ok is false for commands without flags (list,
// version), which the general usage covers; err is set for unknown ones.
func helpCommand(name string) (cmd string, args []string, ok bool, err error) {
	if a, found := helpArgs[name]; found {
		return name, a, true, nil
	}
	switch name {
	case "list", "version", "help":
		return "", nil, false, nil
	}
	return "", nil, false, fmt.Errorf("unknown command %q", name)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	cmd, args := os.Args[1], os.Args[2:]
	if (cmd == "help" || cmd == "-h" || cmd == "--help") && len(args) > 0 {
		c, a, ok, herr := helpCommand(args[0])
		if herr != nil {
			fmt.Fprintf(os.Stderr, "ufg: %v\n\n%s", herr, usage)
			os.Exit(2)
		}
		if !ok {
			fmt.Print(usage)
			return
		}
		cmd, args = c, a
	}
	switch cmd {
	case "list":
		err = runList(os.Stdout)
	case "render":
		err = runRender(args)
	case "diff":
		err = runDiff(args)
	case "explain":
		err = runExplain(args)
	case "record":
		err = runRecord(args)
	case "probe":
		err = runProbe(args)
	case "recipes":
		err = runRecipes(args, os.Stdout)
	case "plan":
		err = runPlan(args)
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

// outputFlags are the output flags shared by render and record.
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
	unit := fs.String("unit", "", "unit of the values, e.g. ns or bytes (default: from --type, else samples); for custom-probe graphs")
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
	if *unit != "" {
		if strings.ContainsAny(*unit, " \t;") {
			return fmt.Errorf("--unit %q must be a single word", *unit)
		}
		p.Unit = profile.Unit(*unit)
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
		pids        pidList
		tid         = fs.Uint("t", 0, "only this thread (tid)")
		duration    = fs.Duration("d", 10*time.Second, "how long to record (0: until Ctrl-C)")
		freq        = fs.Uint64("F", def.Frequency, "oncpu, perf probes: sampling frequency in Hz")
		states      = fs.String("state", "R,S,D", "offcpu/wakeup/offwake: blocked-thread states to count: R (preempted), S (sleep), D (uninterruptible)")
		minBlock    = fs.Duration("min-block", def.MinBlock, "offcpu/wakeup/offwake: ignore blocks shorter than this")
		maxBlock    = fs.Duration("max-block", 0, "offcpu/wakeup/offwake: ignore blocks longer than this (0: no limit)")
		userOnly    = fs.Bool("user-only", false, "user-space stacks only")
		kernelOnly  = fs.Bool("kernel-only", false, "kernel stacks only")
		unwindMode  = fs.String("unwind", def.Unwind, "user stacks: fp (frame pointers) or dwarf (.eh_frame rules, for programs built without frame pointers; needs -p or -t and Linux 5.17+)")
		includeIdle = fs.Bool("include-idle", false, "include the idle task (tid 0)")
		fault       = fs.String("fault", def.Fault, "pagefault: all|major|minor")
		period      = fs.Uint64("period", def.Period, "pagefault: record one stack every N faults")
		stackStore  = fs.Uint("stack-storage", uint(def.StackStorage), "stack table entries (~1KB kernel memory each); the aggregation map gets 4x as many keys. Raise it if events are lost")
		comm        = fs.String("comm", def.Comm, "names at the root of each stack: both (process, then thread when it differs), process, or thread")
		demangle    = fs.String("demangle", symbolize.DemangleShort, "C++/Rust symbols: short (no parameters or clone suffixes), full, or none")
		debugDirs   = fs.String("debug-dir", strings.Join(symbolize.DefaultDebugDirs, ","), "comma-separated roots searched for separate debug files of stripped binaries (by build-id and .gnu_debuglink)")

		specFile   = fs.String("f", "", "custom probes: run this ProbeSpec (YAML)")
		recipeName = fs.String("recipe", "", "run this recipe (see 'ufg recipes')")
		sets       setFlag
		probeValue = fs.String("value", "", "one-line probe: count (default), latency, argN, retval or field:NAME")
		probeExit  = fs.String("exit", "", "one-line probe: exit probe for --value latency (default: the matching kretprobe/uretprobe)")
		probeName  = fs.String("name", "", "one-line probe: name shown at the root (default: the symbol)")
		probeMin   = fs.String("min", "", "custom probes: ignore values below this (a duration for latency, else an integer)")
		probeMax   = fs.String("max", "", "custom probes: ignore values above this")
		probeEvery = fs.Uint("every", 0, "custom probes, count mode: record one event in N")
		probeUnit  = fs.String("unit", "", "custom probes: unit of the values, e.g. bytes")
		precheck   = fs.Duration("precheck", time.Second, "custom probes: first attach for this long without stacks to measure event rates and estimate overhead (0: skip)")
	)
	fs.Var(&sets, "set", "recipe parameters NAME=VALUE[,NAME=VALUE...] (repeatable)")
	fs.Var(&pids, "p", "only these processes: a pid, or several as PID,PID,... (one for custom probes and --unwind dwarf)")
	out.register(fs, "")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: ufg record <%s> [flags]\n", strings.Join(profile.TypeNames(), "|"))
		fmt.Fprintln(fs.Output(), "       ufg record -f spec.yaml [flags]")
		fmt.Fprintln(fs.Output(), "       ufg record --recipe NAME [--set NAME=VALUE,...] [flags]")
		fmt.Fprintln(fs.Output(), "       ufg record <kprobe:FUNC|kretprobe:FUNC|uprobe:PATH:SYM|uretprobe:PATH:SYM|tracepoint:CAT:NAME> [--value V] [flags]")
		fs.PrintDefaults()
	}

	// The type may come before or after the flags.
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
	if len(rest) > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(rest, " "))
	}
	if *userOnly && *kernelOnly {
		return errors.New("--user-only and --kernel-only are mutually exclusive")
	}

	// Custom probes: -f spec.yaml, or a probe point (with a colon) where the type would go.
	var ps *spec.ProbeSpec
	if len(sets) > 0 && *recipeName == "" {
		return errors.New("--set is for --recipe")
	}
	if *recipeName != "" {
		if *specFile != "" || typ != "" {
			return errors.New("give one of --recipe, -f, or a type/probe")
		}
		var err error
		if typ, ps, err = loadRecipe(*recipeName, sets); err != nil {
			return err
		}
		if ps != nil && (*probeValue != "" || *probeExit != "" || *probeName != "") {
			return errors.New("--value, --exit and --name are for one-line probes; see 'ufg recipes show " + *recipeName + "' for the recipe's params")
		}
	}
	switch {
	case ps != nil:
		// a recipe
	case *specFile != "" && typ != "":
		return fmt.Errorf("give either -f or a type/probe, not both (got %q)", typ)
	case *specFile != "":
		var err error
		if ps, err = spec.Load(*specFile); err != nil {
			return err
		}
		if *probeValue != "" || *probeExit != "" || *probeName != "" {
			return errors.New("--value, --exit and --name are for one-line probes; with -f, set them in the spec")
		}
	case strings.Contains(typ, ":"):
		var err error
		if ps, err = spec.FromOneLiner(spec.OneLiner{Entry: typ, Exit: *probeExit, Value: *probeValue, Name: *probeName}); err != nil {
			return err
		}
	case typ == "":
		fs.Usage()
		return errors.New("missing flame graph type, -f spec.yaml, or a probe")
	default:
		if *probeValue != "" || *probeExit != "" || *probeName != "" || *probeMin != "" || *probeMax != "" || *probeEvery != 0 || *probeUnit != "" {
			return fmt.Errorf("--value, --exit, --name, --min, --max, --every and --unit are for custom probes, not %s", typ)
		}
	}
	if ps != nil {
		if err := applyProbeFlags(ps, fs, probeFlags{*probeMin, *probeMax, *probeEvery, *probeUnit, *freq}); err != nil {
			return err
		}
		typ = ps.Name
		if out.title == "" {
			out.title = ps.DisplayTitle()
		}
		if out.palette == "" && ps.Palette != "" {
			out.palette = ps.Palette
		}
		// pid / tid / stack in the spec are defaults; the command line overrides them.
		if !flagSet(fs, "p") && ps.Filter.PID != 0 {
			pids = pidList{uint32(ps.Filter.PID)}
		}
		if len(pids) > 1 {
			return errors.New("custom probes and recipes take one process (-p PID)")
		}
		if !flagSet(fs, "t") {
			*tid = uint(ps.Filter.TID)
		}
		if !*userOnly && !*kernelOnly {
			*userOnly, *kernelOnly = ps.Stack == spec.StackUser, ps.Stack == spec.StackKernel
		}
	}
	if out.output == "" {
		out.output = typ + ".svg"
	}
	if err := out.validate(); err != nil {
		return err
	}

	opts := def
	if len(pids) > 0 {
		opts.PID, opts.MorePIDs = pids[0], pids[1:]
	}
	opts.TID = uint32(*tid)
	opts.Frequency = *freq
	opts.Fault, opts.Period = *fault, *period
	opts.MinBlock, opts.MaxBlock = *minBlock, *maxBlock
	opts.UserStacks, opts.KernelStacks = !*kernelOnly, !*userOnly
	opts.Unwind = *unwindMode
	if opts.Unwind != collector.UnwindFP && opts.Unwind != collector.UnwindDWARF {
		return fmt.Errorf("--unwind must be %s or %s", collector.UnwindFP, collector.UnwindDWARF)
	}
	if opts.Unwind == collector.UnwindDWARF && opts.PID == 0 && opts.TID == 0 {
		return errors.New("--unwind dwarf needs a target process (-p or -t)")
	}
	if opts.Unwind == collector.UnwindDWARF && len(opts.MorePIDs) > 0 {
		return errors.New("--unwind dwarf takes one process (-p PID)")
	}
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

	var c collector.Collector
	if ps != nil {
		c, err = collector.NewProbe(ps)
	} else {
		c, err = collector.New(typ)
	}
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

	if ps != nil {
		if err := checkProbes(ps, opts, sym, *precheck); err != nil {
			return err
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *duration > 0 {
		fmt.Fprintf(os.Stderr, "Recording %s for %s (Ctrl-C to stop early)...\n", typ, *duration)
	} else {
		fmt.Fprintf(os.Stderr, "Recording %s until Ctrl-C...\n", typ)
	}

	p, err := collector.Record(ctx, c, opts, sym, 200*time.Millisecond, *duration)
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
	if opts.Unwind == collector.UnwindDWARF {
		// where unwinding stopped: end means it reached the bottom of the stack; the others mean a missing
		// rule or an unreadable stack (see bpf/unwind.h)
		var stops []string
		for k, v := range p.Meta {
			if r, ok := strings.CutPrefix(k, "unwind."); ok {
				stops = append(stops, r+"="+v)
			}
		}
		sort.Strings(stops)
		if len(stops) > 0 {
			fmt.Fprintf(os.Stderr, "Unwind (dwarf): %s\n", strings.Join(stops, ", "))
		}
	}
	if opts.UserStacks {
		target := opts.PID
		if target == 0 {
			target = opts.TID
		}
		var swapKB uint64
		if target != 0 {
			swapKB = vmSwapKB("/proc", target)
		}
		fmt.Fprint(os.Stderr, truncationHint(p, opts, target, swapKB))
	}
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

// truncationHint explains why most user stacks are incomplete, when they are ("" otherwise). The
// usual reason is code without frame pointers: it suggests --unwind dwarf. But BPF cannot fault pages
// in, so a walk also stops at the first stack page that is swapped out, with either unwinder; then
// --unwind dwarf does not help. That is told by dwarf's stop reasons (read_ra / read_fp: the stack
// could not be read) or, for frame pointers, which give no reasons, by the target's swap (VmSwap of
// pid, in KiB; 0 when unknown or recording the whole system).
func truncationHint(p *profile.Profile, opts collector.Options, pid uint32, swapKB uint64) string {
	bad, share := profile.MostlyTruncated(p, 0.5)
	if !bad {
		return ""
	}
	head := fmt.Sprintf("Hint: %.0f%% of user stacks look incomplete (they stop before _start or a thread start, or skip main);\n", 100*share)
	swap := ""
	if swapKB >= 1024 {
		swap = fmt.Sprintf("process %d has %d MB in swap", pid, swapKB/1024)
	}
	if opts.Unwind == collector.UnwindDWARF {
		count := func(r string) uint64 { n, _ := strconv.ParseUint(p.Meta["unwind."+r], 10, 64); return n }
		var walks uint64
		for k := range p.Meta {
			// no_rule counts frame-pointer steps inside walks, not where walks stopped
			if r, ok := strings.CutPrefix(k, "unwind."); ok && r != "no_rule" {
				walks += count(r)
			}
		}
		unread := count("read_ra") + count("read_fp")
		if walks == 0 || 2*unread <= walks {
			return "" // stopped for other reasons; the stop counts above tell which
		}
		if swap != "" {
			swap = " (" + swap + ")"
		}
		return head + fmt.Sprintf("  most walks (%d of %d) stopped at stack memory that could not be read (read_ra/read_fp).\n"+
			"  BPF cannot fault pages in; the stack pages were most likely swapped out%s.\n"+
			"  Free memory, then record again.\n", unread, walks, swap)
	}
	if swap != "" {
		return head + "  " + swap + ". BPF cannot read swapped-out memory, so a walk stops at the first swapped-out\n" +
			"  stack page, with frame pointers and --unwind dwarf alike. Free memory, then record again; if stacks\n" +
			"  are still incomplete, the program may lack frame pointers: try --unwind dwarf.\n"
	}
	how := "--unwind dwarf"
	if opts.PID == 0 && opts.TID == 0 {
		how += " together with -p PID"
	}
	return head + fmt.Sprintf("  the program or its libraries may be built without frame pointers. Try %s.\n", how)
}

// vmSwapKB returns how much of process (or thread) id is in swap (VmSwap in /proc/<id>/status, KiB);
// 0 when it cannot be read.
func vmSwapKB(procRoot string, id uint32) uint64 {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.FormatUint(uint64(id), 10), "status"))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "VmSwap:"); ok {
			n, _ := strconv.ParseUint(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
			return n
		}
	}
	return 0
}

// probeFlags are the command-line flags that override the matching ProbeSpec fields.
type probeFlags struct {
	min, max string
	every    uint
	unit     string
	freq     uint64 // -F: sample perf probes by frequency
}

// applyProbeFlags overrides spec fields with command-line flags and validates the spec again.
func applyProbeFlags(ps *spec.ProbeSpec, fs *flag.FlagSet, f probeFlags) error {
	if flagSet(fs, "min") {
		ps.Filter.Min = f.min
	}
	if flagSet(fs, "max") {
		ps.Filter.Max = f.max
	}
	if flagSet(fs, "every") {
		ps.Sampling.Every = uint32(f.every)
	}
	if flagSet(fs, "F") {
		ps.Sampling.Freq = f.freq
	}
	if flagSet(fs, "unit") {
		ps.SetUnit(f.unit)
	}
	if ps.Palette != "" && !render.ValidPalette(ps.Palette) {
		return fmt.Errorf("spec palette %q is unknown (known: %s)", ps.Palette, strings.Join(render.Palettes, ", "))
	}
	return ps.Validate()
}

// flagSet reports whether name was given on the command line.
// pidList is -p: one pid, or several separated by commas.
type pidList []uint32

func (l *pidList) String() string {
	var b strings.Builder
	for i, p := range *l {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatUint(uint64(p), 10))
	}
	return b.String()
}

func (l *pidList) Set(v string) error {
	var out pidList
	seen := map[uint32]bool{}
	for _, f := range strings.Split(v, ",") {
		n, err := strconv.ParseUint(strings.TrimSpace(f), 10, 32)
		if err != nil || n == 0 {
			return fmt.Errorf("bad pid %q (want PID or PID,PID,...)", f)
		}
		if !seen[uint32(n)] {
			seen[uint32(n)] = true
			out = append(out, uint32(n))
		}
	}
	if len(out) > collector.MaxPIDs {
		return fmt.Errorf("at most %d processes", collector.MaxPIDs)
	}
	*l = out
	return nil
}

func flagSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

// checkProbes checks the probes before recording (DESIGN §9.6): symbols, the blacklist, tracepoint
// fields and so on, stopping on errors; then a precheck measures event rates and estimates the
// overhead, with advice when it is too high.
func checkProbes(ps *spec.ProbeSpec, opts collector.Options, sym symbolize.Symbolizer, precheck time.Duration) error {
	findings := spec.DefaultEnv().Check(ps, opts.PID)
	for _, f := range findings {
		fmt.Fprintln(os.Stderr, "ufg:", f)
	}
	if spec.HasErrors(findings) {
		return errors.New("the probe spec cannot be used as is (see the errors above)")
	}
	if precheck <= 0 {
		return nil
	}
	fmt.Fprintf(os.Stderr, "Measuring event rates for %s (--precheck 0 to skip)...\n", precheck)
	rates, err := collector.Precheck(ps, opts, sym, precheck)
	if err != nil {
		return err
	}
	stacks := opts.UserStacks || opts.KernelStacks
	for _, p := range ps.Probes {
		rate := rates[p.Name] / float64(ps.Weight(p)) // stacks actually taken per second, after sampling
		over := spec.Overhead(p, rate, stacks)
		what := "events/s"
		if freq, _ := ps.PerfSampling(p); p.EntryPoint.Kind == spec.KindPerf && freq > 0 {
			what = "samples/s"
		}
		fmt.Fprintf(os.Stderr, "  probe %s: %.0f %s, estimated overhead %.1f%% of one CPU\n", p.Name, rates[p.Name], what, 100*over)
		if over <= spec.OverheadLimit {
			continue
		}
		if what == "samples/s" {
			fmt.Fprintf(os.Stderr, "ufg: warning: probe %s is sampled too often; lower sampling.freq\n", p.Name)
		} else if ps.Value.Mode == spec.ModeCount {
			every := spec.SuggestEvery(spec.Overhead(p, rates[p.Name], stacks))
			fmt.Fprintf(os.Stderr, "ufg: warning: probe %s is hot; consider --every %d (or sampling.every) to stay under %.0f%%\n", p.Name, every, 100*spec.OverheadLimit)
		} else {
			fmt.Fprintf(os.Stderr, "ufg: warning: probe %s is hot; narrow it with -p/-t or filter.comm, or probe a less frequent point\n", p.Name)
		}
	}
	return nil
}

func runProbe(args []string) error {
	if len(args) > 0 && (args[0] == "-h" || args[0] == "-help" || args[0] == "--help" || args[0] == "help") {
		args = []string{"ls", "-h"} // the only subcommand: show its usage
	}
	if len(args) == 0 || args[0] != "ls" {
		return errors.New("usage: ufg probe ls kernel|tracepoint|perf [GLOB] | ufg probe ls user|usdt TARGET [GLOB] [-p PID]")
	}
	fs := flag.NewFlagSet("probe ls", flag.ContinueOnError)
	pid := fs.Uint("p", 0, "user: resolve TARGET (a library name) in this process's mappings")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: ufg probe ls kernel [GLOB]        kernel functions (kprobe / kretprobe)")
		fmt.Fprintln(fs.Output(), "       ufg probe ls tracepoint [GLOB]    tracepoints, matched as CATEGORY:NAME")
		fmt.Fprintln(fs.Output(), "       ufg probe ls perf [GLOB]          perf events, matched as sw:NAME / hw:NAME (count only)")
		fmt.Fprintln(fs.Output(), "       ufg probe ls user TARGET [GLOB]   functions in a binary or library (uprobe / uretprobe);")
		fmt.Fprintln(fs.Output(), "       ufg probe ls usdt TARGET [GLOB]   USDT probes (.note.stapsdt), matched as PROVIDER:NAME")
		fmt.Fprintln(fs.Output(), "                                         TARGET is a path, a library name such as libc, or pid:N")
		fs.PrintDefaults()
	}
	// Flags may appear between positional arguments.
	var pos []string
	rest := args[1:]
	for {
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if len(pos) == 0 {
		fs.Usage()
		return errors.New("missing kind: kernel, tracepoint, perf, user or usdt")
	}
	env := spec.DefaultEnv()
	var (
		names  []string
		prefix string
		err    error
	)
	glob := "*"
	switch kind := pos[0]; kind {
	case "kernel", "tracepoint", "perf":
		if len(pos) > 2 {
			return fmt.Errorf("probe ls %s takes at most one pattern", kind)
		}
		if len(pos) == 2 {
			glob = pos[1]
		}
		switch kind {
		case "perf":
			// A fixed table of events: sw:NAME and hw:NAME. Hardware events are often unavailable in VMs.
			for _, typ := range []string{"sw", "hw"} {
				for _, n := range spec.PerfEventNames(typ) {
					names = append(names, typ+":"+n)
				}
			}
			prefix = "perf:"
		case "kernel":
			names, err = env.KernelFunctions()
			prefix = "kprobe:"
		default:
			names, err = env.Tracepoints()
			prefix = "tracepoint:"
		}
	case "user", "usdt":
		if len(pos) < 2 || len(pos) > 3 {
			return fmt.Errorf("usage: ufg probe ls %s TARGET [GLOB] [-p PID]", kind)
		}
		if len(pos) == 3 {
			glob = pos[2]
		}
		file, rerr := env.ResolveUprobeTarget(pos[1], uint32(*pid))
		if rerr != nil {
			return rerr
		}
		if kind == "usdt" {
			names, err = usdtNames(file)
			prefix = "usdt:" + hostPath(file) + ":"
			break
		}
		var stripped bool
		names, stripped, err = spec.UserFunctions(file)
		if stripped {
			fmt.Fprintf(os.Stderr, "ufg: note: %s is stripped; only exported functions are listed\n", file)
		}
		prefix = "uprobe:" + hostPath(file) + ":"
	default:
		return fmt.Errorf("unknown kind %q: want kernel, tracepoint, perf, user or usdt", kind)
	}
	if err != nil {
		return err
	}
	if _, err := path.Match(glob, ""); err != nil {
		return fmt.Errorf("bad pattern %q: %w", glob, err)
	}
	n := 0
	for _, name := range names {
		if ok, _ := path.Match(glob, name); ok {
			fmt.Println(prefix + name)
			n++
		}
	}
	if n == 0 {
		return fmt.Errorf("nothing matches %q", glob)
	}
	return nil
}

// hostPath turns /proc/<pid>/root/<path> into <path> when the same path on the host is the same
// file, so the listed probe points do not depend on that process staying alive. Files inside
// containers are kept as they are.
func hostPath(p string) string {
	rest, ok := strings.CutPrefix(p, "/proc/")
	if !ok {
		return p
	}
	_, inRoot, ok := strings.Cut(rest, "/root/")
	if !ok {
		return p
	}
	host := "/" + inRoot
	a, err1 := os.Stat(p)
	b, err2 := os.Stat(host)
	if err1 != nil || err2 != nil || !os.SameFile(a, b) {
		return p
	}
	return host
}

// usdtNames returns the USDT probes in a file (PROVIDER:NAME, deduplicated); location counts and
// semaphores go to stderr, so stdout keeps one usable probe point per line.
func usdtNames(file string) ([]string, error) {
	probes, err := spec.USDTProbes(file)
	if err != nil {
		return nil, err
	}
	if len(probes) == 0 {
		return nil, fmt.Errorf("%s has no USDT probes", file)
	}
	sites := map[string]int{}
	sema := map[string]bool{}
	var names []string
	for _, p := range probes {
		if sites[p.ID()] == 0 {
			names = append(names, p.ID())
		}
		sites[p.ID()]++
		sema[p.ID()] = sema[p.ID()] || p.Semaphore != 0
	}
	for _, n := range names {
		if sites[n] > 1 || sema[n] {
			note := fmt.Sprintf("%d sites", sites[n])
			if sema[n] {
				note += ", semaphore (enabled automatically while attached)"
			}
			fmt.Fprintf(os.Stderr, "ufg: note: %s: %s\n", n, note)
		}
	}
	return names, nil
}
