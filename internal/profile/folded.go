package profile

import (
	"bufio"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// The folded format (the output of Brendan Gregg's stackcollapse scripts):
//
//	frame1;frame2;...;frameN <value>
//
// To keep frame kinds in folded files, ufg uses flamegraph.pl's annotation suffixes:
//
//	_[k] kernel frame   _[j] JIT frame   _[w] waker-side frame (an ufg extension)
//
// so the output can be read by flamegraph.pl / speedscope / inferno directly, and read back by ufg
// without loss.
const (
	suffixKernel = "_[k]"
	suffixJIT    = "_[j]"
	suffixWaker  = "_[w]"
	// Separator is the frame between the blocked stack and the waker stack in off-wake graphs.
	Separator = "--"
)

// WriteFolded writes samples in the folded format, merging identical stacks; lines are sorted by stack.
func WriteFolded(w io.Writer, p *Profile) error {
	agg := make(map[string]uint64)
	for _, s := range p.Samples {
		agg[encodeStack(s.Stack)] += s.Value
	}
	keys := make([]string, 0, len(agg))
	for k := range agg {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	bw := bufio.NewWriter(w)
	for _, k := range keys {
		if _, err := fmt.Fprintf(bw, "%s %d\n", k, agg[k]); err != nil {
			return err
		}
	}
	return bw.Flush()
}

func encodeStack(stack []Frame) string {
	var b strings.Builder
	for i, f := range stack {
		if i > 0 {
			b.WriteByte(';')
		}
		// ';' is the separator, so it is replaced inside frame names (C++ templates may contain it).
		b.WriteString(strings.ReplaceAll(f.Name, ";", ":"))
		switch f.Kind {
		case KindKernel:
			b.WriteString(suffixKernel)
		case KindJIT:
			b.WriteString(suffixJIT)
		}
		if f.Role == RoleWaker && f.Kind != KindSeparator {
			b.WriteString(suffixWaker)
		}
	}
	return b.String()
}

// ReadFolded reads the folded format. typ sets Profile.Type and the unit; it may be empty.
func ReadFolded(r io.Reader, typ string) (*Profile, error) {
	p := &Profile{Type: typ, Unit: UnitSamples, Meta: map[string]string{}}
	if t, ok := Types[typ]; ok {
		p.Unit = t.Unit
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		sp := strings.LastIndexByte(text, ' ')
		if sp < 0 {
			return nil, fmt.Errorf("folded line %d: missing value", line)
		}
		// Accept fractional values (some tools write milliseconds as floats).
		valStr := text[sp+1:]
		v, err := strconv.ParseUint(valStr, 10, 64)
		if err != nil {
			f, ferr := strconv.ParseFloat(valStr, 64)
			if ferr != nil || f < 0 {
				return nil, fmt.Errorf("folded line %d: bad value %q", line, valStr)
			}
			v = uint64(f + 0.5)
		}
		p.Samples = append(p.Samples, Sample{Stack: decodeStack(text[:sp]), Value: v})
	}
	return p, sc.Err()
}

func decodeStack(s string) []Frame {
	parts := strings.Split(s, ";")
	frames := make([]Frame, 0, len(parts))
	for _, name := range parts {
		f := Frame{Name: name, Kind: KindUser}
		if n, ok := strings.CutSuffix(f.Name, suffixWaker); ok {
			f.Name, f.Role = n, RoleWaker
		}
		if n, ok := strings.CutSuffix(f.Name, suffixKernel); ok {
			f.Name, f.Kind = n, KindKernel
		} else if n, ok := strings.CutSuffix(f.Name, suffixJIT); ok {
			f.Name, f.Kind = n, KindJIT
		} else if f.Name == Separator {
			f.Kind = KindSeparator
		}
		frames = append(frames, f)
	}
	// off-wake convention: frames after the separator belong to the waker, even without _[w]
	// annotations (as in the output of BCC offwaketime).
	for i, f := range frames {
		if f.Kind == KindSeparator {
			for j := i + 1; j < len(frames); j++ {
				frames[j].Role = RoleWaker
			}
			break
		}
	}
	return frames
}

// FoldedName returns how the frame is written in folded files (kernel frames get _[k] and so on).
func (f Frame) FoldedName() string { return encodeStack([]Frame{f}) }
