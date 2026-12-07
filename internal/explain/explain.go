// Package explain lets a model interpret a flame graph: the profile is condensed into a text summary
// (hot functions, the hottest stacks, data quality), and the model says where the time / events go,
// the likely causes, and what to look at next.
//
// Only the summary is sent, not the raw data: its size is bounded (a few thousand tokens), and it is
// redacted the same way as the planner's messages.
package explain

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"ufg/internal/planner"
	"ufg/internal/profile"
	"ufg/internal/recipe"
)

// Options control the size of the summary.
type Options struct {
	TopFunctions int      // entries per function list, default 20
	TopStacks    int      // number of hottest stacks, default 12
	Notes        []string // notes on where the data came from, copied into the summary (e.g. "reconstructed from an SVG")
}

func (o *Options) defaults() {
	if o.TopFunctions <= 0 {
		o.TopFunctions = 20
	}
	if o.TopStacks <= 0 {
		o.TopStacks = 12
	}
}

const (
	maxNameLen    = 160 // longer names (C++ templates etc.) are truncated
	stackHead     = 4   // frames kept at the root of long stacks
	stackTail     = 14  // and at the leaf end
	minStackShare = 0.5 // only stacks with at least 0.5% are listed
)

// Summarize writes the profile as a text summary for the model.
func Summarize(p *profile.Profile, opt Options) string {
	opt.defaults()
	var b strings.Builder
	pf := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }

	total := p.Total()
	t, known := profile.Types[p.Type]
	switch {
	case known:
		pf("Flame graph type: %s (%s): %s\n", t.Name, t.Title, t.Description)
	case p.Type != "":
		pf("Flame graph type: %s (custom probe)\n", p.Type)
	default:
		pf("Flame graph type: unknown (custom probe or external folded file)\n")
	}
	pf("Value unit: %s. Total: %s", p.Unit, p.FormatValue(total))
	if hz := p.Frequency(); hz > 0 {
		pf(", sampled at %s", profile.FormatFrequency(hz))
	}
	if d := p.Meta["duration"]; d != "" {
		pf(", recorded over %s", d)
	}
	pf(".\n")
	if p.Lost > 0 {
		pf("Lost events (dropped by the kernel buffer): %d.\n", p.Lost)
	}
	if total == 0 {
		pf("The profile is empty.\n")
		return b.String()
	}
	pct := func(v uint64) string { return fmt.Sprintf("%.1f%%", 100*float64(v)/float64(total)) }

	// split by the process / thread frames at the root
	byProc := map[string]uint64{}
	selfKind := map[string]uint64{}
	for _, s := range p.Samples {
		var procs []string
		for _, f := range s.Stack {
			if f.Kind != profile.KindProcess {
				break
			}
			procs = append(procs, f.Name)
		}
		if len(procs) > 0 {
			byProc[strings.Join(procs, " / ")] += s.Value
		}
		if n := len(s.Stack); n > 0 {
			selfKind[kindName(s.Stack[n-1])] += s.Value
		}
	}
	pf("Distinct stacks: %d.\n", len(p.Samples))
	for _, n := range opt.Notes {
		pf("Note: %s\n", n)
	}
	if len(byProc) > 0 {
		pf("\nBy process / thread (root frames):\n")
		for _, kv := range topN(byProc, 10) {
			pf("  %s  %s  (%s)\n", pct(kv.v), short(kv.k), p.FormatValue(kv.v))
		}
	}
	pf("\nWhere the leaf (self) weight lands, by frame kind: ")
	var kinds []string
	for _, kv := range topN(selfKind, 10) {
		kinds = append(kinds, fmt.Sprintf("%s %s", kv.k, pct(kv.v)))
	}
	pf("%s.\n", strings.Join(kinds, ", "))

	if trunc, judged := profile.TruncatedUserStacks(p); judged > 0 && trunc*5 > judged {
		pf("Data quality: %.0f%% of the user stacks look incomplete (they do not reach _start or a thread entry, or skip main); callers near the root may be missing, often because the program was built without frame pointers.\n",
			100*float64(trunc)/float64(judged))
	}

	// functions: self (weight landing on the leaf) and total (weight of the stacks it is on, counted once
	// per stack)
	self, incl := map[string]uint64{}, map[string]uint64{}
	for _, s := range p.Samples {
		seen := map[string]bool{}
		for i, f := range s.Stack {
			if f.Kind == profile.KindProcess || f.Kind == profile.KindSeparator {
				continue
			}
			name := f.FoldedName()
			if i == len(s.Stack)-1 {
				self[name] += s.Value
			}
			if !seen[name] {
				seen[name] = true
				incl[name] += s.Value
			}
		}
	}
	pf("\nTop functions by self weight (the leaf, where the cost lands):\n")
	for _, kv := range topN(self, opt.TopFunctions) {
		pf("  %6s  %s  (%s)\n", pct(kv.v), short(kv.k), p.FormatValue(kv.v))
	}
	pf("\nTop functions by total weight (on the stack, including callees):\n")
	for _, kv := range topN(incl, opt.TopFunctions) {
		pf("  %6s  %s\n", pct(kv.v), short(kv.k))
	}

	// the hottest stacks (identical stacks merged)
	stacks := map[string]uint64{}
	for _, s := range p.Samples {
		stacks[stackLine(s.Stack)] += s.Value
	}
	pf("\nHottest stacks (root -> leaf, ';'-separated; '…N…' = N frames omitted):\n")
	shown := 0
	for _, kv := range topN(stacks, opt.TopStacks) {
		if 100*float64(kv.v)/float64(total) < minStackShare {
			break
		}
		pf("  %6s  %s\n", pct(kv.v), kv.k)
		shown++
	}
	if shown == 0 {
		pf("  (no single stack holds %.1f%% or more; the weight is spread thin)\n", minStackShare)
	}
	pf("\nSuffixes: _[k] kernel function, _[j] JIT code, _[w] waker side (off-wake graphs; '--' separates the blocked stack from the waker's).\n")
	return b.String()
}

func kindName(f profile.Frame) string {
	switch f.Kind {
	case profile.KindKernel:
		return "kernel"
	case profile.KindJIT:
		return "JIT"
	case profile.KindUnknown:
		return "unsymbolized"
	case profile.KindProcess:
		return "no frames (process only)"
	case profile.KindSeparator:
		return "separator"
	}
	return "user"
}

// stackLine writes a stack on one line, eliding middle frames of deep stacks.
func stackLine(stack []profile.Frame) string {
	names := make([]string, len(stack))
	for i, f := range stack {
		names[i] = short(f.FoldedName())
	}
	if len(names) > stackHead+stackTail+1 {
		omitted := len(names) - stackHead - stackTail
		names = append(append(names[:stackHead:stackHead], fmt.Sprintf("…%d…", omitted)), names[len(names)-stackTail:]...)
	}
	return strings.Join(names, ";")
}

func short(s string) string {
	if r := []rune(s); len(r) > maxNameLen {
		return string(r[:maxNameLen-1]) + "…"
	}
	return s
}

type kv struct {
	k string
	v uint64
}

func topN(m map[string]uint64, n int) []kv {
	out := make([]kv, 0, len(m))
	for k, v := range m {
		out = append(out, kv{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].v != out[j].v {
			return out[i].v > out[j].v
		}
		return out[i].k < out[j].k
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

const systemPrompt = `You explain flame graphs recorded by ufg, an eBPF profiler, to the engineer who recorded them. You get a text summary of one profile: its type, totals, the top functions by self and total weight, and the hottest stacks.

How to read the data:
- The width of a frame is its weight in the given unit. Self weight is where the cost lands (the leaf); total weight includes everything it calls.
- oncpu: samples taken at a fixed frequency while threads run; the CPU-time estimate is samples / frequency and can exceed wall time on several cores.
- offcpu / wakeup / offwake: time threads spent blocked (summed over threads, so it can exceed the recording time). A big off-CPU frame is waiting, not work: say what it waits on (lock, I/O, sleep, poll) when the stack shows it.
- pagefault: counts of page faults; they show which code touches new memory.
- Custom probes: the value is whatever the probe recorded (count, bytes, latency); go by the unit.

Write in %s, as plain text with short headed sections:
1. Conclusion: one or two sentences on where the %s goes.
2. Hotspots: the few paths that matter, with their share, naming functions exactly as in the data.
3. Likely causes: what the stacks suggest. Separate what the data shows from your inference, and say how to confirm an inference.
4. Next steps: concrete actions — code to look at, or a ufg command to record next (a different type, a recipe, -p to narrow to one process, --unwind dwarf for incomplete stacks).
5. Caveats, only if they matter: few samples, lost events, incomplete stacks, weight spread too thin to conclude.

Rules: never invent functions or numbers that are not in the summary; if the data cannot answer something, say so. Stay under 400 words unless the user asks a specific question that needs more.

When you suggest a ufg command, use only these flags of ufg record (do not invent others):
  ufg record TYPE|--recipe NAME [-p PID | -t TID] [-d DURATION, e.g. -d 30s] [-F HZ] [--set KEY=VALUE,...] [--unwind dwarf] -o OUT.svg|OUT.folded
  TYPE is one of: oncpu, offcpu, wakeup, offwake, pagefault. 'ufg recipes show NAME' lists a recipe's --set parameters.
  ufg diff BEFORE.folded AFTER.folded -o diff.svg compares two recordings.

ufg recipes you may suggest (ufg record --recipe NAME):
%s`

// Request is one explain request.
type Request struct {
	Summary  string // the output of Summarize
	Question string // a specific question from the user; may be empty
	Language string // language of the answer, English by default
	Unit     profile.Unit
}

// Messages builds the (redacted) messages for the model.
func Messages(req Request, red *planner.Redactor) []planner.Message {
	lang := req.Language
	if lang == "" {
		lang = "English"
	}
	what := "time"
	switch req.Unit {
	case profile.UnitSamples:
		what = "CPU time"
	case profile.UnitFaults:
		what = "page faults"
	case profile.UnitNanoseconds:
		what = "time"
	default:
		what = string(req.Unit)
	}
	var recipes []string
	for _, r := range recipe.All() {
		recipes = append(recipes, fmt.Sprintf("- %s: %s", r.Name, r.Summary))
	}
	user := "Profile summary:\n\n" + req.Summary
	if q := strings.TrimSpace(req.Question); q != "" {
		user += "\nThe user asks: " + q + "\n"
	}
	return []planner.Message{
		{Role: "system", Content: fmt.Sprintf(systemPrompt, lang, what, strings.Join(recipes, "\n"))},
		{Role: "user", Content: red.Redact(user)},
	}
}

// Result is the model's interpretation.
type Result struct {
	Text  string
	Usage planner.Usage
}

// Explain sends one round (no tools) and returns the interpretation, with placeholders in the model's
// output restored to the real values.
func Explain(ctx context.Context, chat planner.Chatter, msgs []planner.Message, red *planner.Redactor) (*Result, error) {
	m, finish, usage, err := chat.Chat(ctx, msgs, nil)
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(m.Content)
	if text == "" {
		return nil, fmt.Errorf("the model returned no text (finish reason %q)", finish)
	}
	if finish == "length" {
		text += "\n\n[truncated: the model hit its output limit]"
	}
	return &Result{Text: red.Restore(text), Usage: usage}, nil
}
