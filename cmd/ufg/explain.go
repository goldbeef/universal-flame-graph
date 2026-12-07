package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"ufg/internal/explain"
	"ufg/internal/planner"
	"ufg/internal/profile"
	"ufg/internal/render"
)

// isSVG tells SVG input from folded by content (every folded line is "stack value" and never starts with <).
func isSVG(data []byte) bool {
	head := bytes.TrimSpace(data[:min(len(data), 512)])
	return bytes.HasPrefix(head, []byte("<?xml")) || bytes.HasPrefix(head, []byte("<svg"))
}

// runExplain implements ufg explain [flags] FILE (folded, or an SVG made by ufg; - for stdin): it condenses
// the flame graph into a summary and asks a model to interpret it.
func runExplain(args []string) error {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	typ := fs.String("type", "", "flame graph type of the input: "+strings.Join(profile.TypeNames(), "|")+" (tells the model what the values mean)")
	freq := fs.Uint64("freq", 0, "sampling frequency in Hz of a sample-count profile (e.g. 99), to report estimated CPU time")
	unit := fs.String("unit", "", "unit of the values, e.g. ns or bytes, for custom-probe graphs")
	question := fs.String("q", "", "a specific question about the graph, e.g. \"why is there so much GC\"")
	lang := fs.String("lang", "English", "language of the answer, e.g. Chinese")
	effort := fs.String("llm-effort", "", effortHelp)
	model := fs.String("llm-model", "", "model name (default: $UFG_LLM_MODEL; else "+planner.DefaultModel+" on OpenAI, or the only model of a self-hosted server)")
	dryRun := fs.Bool("dry-run", false, "print what would be sent to the model and stop (no network, no key needed)")
	showPrompt := fs.Bool("show-prompt", false, "also print what is sent to the model")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: ufg explain [flags] FILE   (a folded file or an SVG made by ufg; - for stdin)")
		fmt.Fprintln(fs.Output(), "Sends a summary of the flame graph (top functions, hottest stacks; host and user names redacted)")
		fmt.Fprintln(fs.Output(), "to the model at OPENAI_BASE_URL (default: OpenAI, needs OPENAI_API_KEY) and prints its reading.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errors.New("explain needs one file: folded, or an SVG made by ufg")
	}
	if *typ != "" {
		if _, ok := profile.Types[*typ]; !ok {
			return fmt.Errorf("unknown type %q (known: %s)", *typ, strings.Join(profile.TypeNames(), ", "))
		}
	}
	var in io.Reader = os.Stdin
	if path := fs.Arg(0); path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	data, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	var p *profile.Profile
	var notes []string
	kindsKnown := false
	if isSVG(data) {
		var info render.SVGInfo
		if p, info, err = render.ReadSVG(bytes.NewReader(data)); err != nil {
			return err
		}
		kindsKnown = info.KindsKnown
		if *typ != "" { // the command line wins
			p.Type, p.Unit = *typ, profile.Types[*typ].Unit
		}
		notes = append(notes, "read back from an SVG flame graph; frames too narrow to draw were dropped there, so their weight counts as the parent's self.")
		if !kindsKnown {
			notes = append(notes, "the SVG predates frame-kind data, so kernel and JIT frames are not marked.")
		}
	} else if p, err = profile.ReadFolded(bytes.NewReader(data), *typ); err != nil {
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
	if p.Total() == 0 {
		return errors.New("the profile is empty; nothing to explain")
	}
	// folded files do not record which frames are process / thread names (nor do SVGs rendered from them);
	// profiles that already have process frames are left alone
	profile.InferProcessFrames(p)

	red := planner.DefaultRedactor()
	msgs := explain.Messages(explain.Request{
		Summary: explain.Summarize(p, explain.Options{Notes: notes}), Question: *question, Language: *lang, Unit: p.Unit,
	}, red)
	if *dryRun || *showPrompt {
		for _, m := range msgs {
			fmt.Fprintf(os.Stderr, "--- %s ---\n%s\n", m.Role, m.Content)
		}
		if *dryRun {
			return nil
		}
	}
	client, err := planner.NewClientFromEnv(context.Background(), *model)
	if err != nil {
		return err
	}
	if err := applyEffort(client, *effort); err != nil {
		return err
	}
	size := 0
	for _, m := range msgs {
		size += len(m.Content)
	}
	fmt.Fprintf(os.Stderr, "Asking %s (%s) about %s (%d KB summary; --dry-run shows it)...\n\n",
		client.Model, client.Server(), fs.Arg(0), (size+1023)/1024)
	wt := newWaiter(os.Stderr)
	wt.start("waiting for " + client.Model)
	start := time.Now()
	res, err := explain.Explain(context.Background(), client, msgs, red)
	wt.end()
	if err != nil {
		return err
	}
	fmt.Println(res.Text)
	fmt.Fprintf(os.Stderr, "\n(%s, %.1fs, %d+%d tokens; the model only saw the summary, check its claims against the graph)\n",
		client.Model, time.Since(start).Seconds(), res.Usage.Prompt, res.Usage.Completion)
	return nil
}
