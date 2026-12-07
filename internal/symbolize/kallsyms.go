package symbolize

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
)

// ErrKallsymsHidden means all addresses in /proc/kallsyms are 0: this process may not read them
// (kptr_restrict); it needs root or CAP_SYSLOG.
var ErrKallsymsHidden = errors.New("kallsyms addresses are hidden (run as root or set kernel.kptr_restrict=0)")

type ksym struct {
	addr uint64
	name string
}

// Kallsyms is the kernel text symbol table sorted by address.
type Kallsyms struct {
	syms []ksym
}

// LoadKallsyms reads /proc/kallsyms.
func LoadKallsyms() (*Kallsyms, error) {
	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseKallsyms(f)
}

// ParseKallsyms parses the kallsyms format:
//
//	ffffffff81000000 T _stext
//	ffffffffc0a01000 t ext4_fill_super	[ext4]
//
// Only text symbols (t/T/w/W) are kept; data symbols mean nothing in stacks.
func ParseKallsyms(r io.Reader) (*Kallsyms, error) {
	k := &Kallsyms{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	sawNonZero := false
	line := 0
	for sc.Scan() {
		line++
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		switch fields[1] {
		case "t", "T", "w", "W":
		default:
			continue
		}
		addr, err := strconv.ParseUint(fields[0], 16, 64)
		if err != nil {
			return nil, fmt.Errorf("kallsyms line %d: bad address %q", line, fields[0])
		}
		if addr != 0 {
			sawNonZero = true
		}
		k.syms = append(k.syms, ksym{addr: addr, name: fields[2]})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(k.syms) > 0 && !sawNonZero {
		return nil, ErrKallsymsHidden
	}
	sort.SliceStable(k.syms, func(i, j int) bool { return k.syms[i].addr < k.syms[j].addr })
	return k, nil
}

// Len returns the number of symbols.
func (k *Kallsyms) Len() int { return len(k.syms) }

// Lookup returns the symbol containing ip: the last symbol whose address is not above ip.
func (k *Kallsyms) Lookup(ip uint64) (string, bool) {
	i := sort.Search(len(k.syms), func(i int) bool { return k.syms[i].addr > ip })
	if i == 0 {
		return "", false
	}
	return k.syms[i-1].name, true
}
