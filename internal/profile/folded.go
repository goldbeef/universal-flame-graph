package profile

import (
	"bufio"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// folded 格式（Brendan Gregg 的 stackcollapse 输出）：
//
//	frame1;frame2;...;frameN <value>
//
// 为了在 folded 里保留帧类型，沿用 flamegraph.pl 的注解后缀：
//
//	_[k] 内核帧   _[j] JIT 帧   _[w] 唤醒者一侧的帧（本项目扩展）
//
// 这样输出既能被 flamegraph.pl / speedscope / inferno 直接读取，
// 又能被本项目无损地读回。
const (
	suffixKernel = "_[k]"
	suffixJIT    = "_[j]"
	suffixWaker  = "_[w]"
	// Separator 是 off-wake 图中阻塞栈与唤醒栈之间的分隔帧。
	Separator = "--"
)

// WriteFolded 以 folded 格式写出样本，相同的栈会先合并，输出按栈字典序排序。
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
		// ';' 是分隔符，帧名中出现时替换掉（C++ 模板等可能含有）。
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

// ReadFolded 读取 folded 格式。typ 用于标注 Profile.Type 和单位，可为空。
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
		// 兼容带小数的 value（部分工具输出毫秒浮点数）。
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
	// off-wake 约定：分隔符之后的帧属于唤醒者，即使输入没有 _[w] 注解（如 BCC offwaketime 的输出）。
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

// FoldedName 返回帧在 folded 中的写法（内核帧带 _[k] 等后缀）。
func (f Frame) FoldedName() string { return encodeStack([]Frame{f}) }
