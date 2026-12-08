package profile

import "strings"

// entryPoints are the normal outermost frames of user stacks: the main thread starts at _start, other
// threads at the clone entry. A stack that reaches one is complete; in programs without frame
// pointers the walk often stops halfway, and the outermost frame is some ordinary function.
var entryPoints = map[string]bool{
	"_start":                 true,
	"__libc_start_main":      true,
	"__libc_start_call_main": true,
	"_dl_start_user":         true,
	"start_thread":           true,
	"thread_start":           true, // glibc's clone3 entry (arm64)
	"clone":                  true,
	"clone3":                 true,
	"__clone":                true,
	"__clone3":               true,
	"__GI___clone":           true,
	"__GI___clone3":          true,
	"runtime.goexit":         true, // Go: the root of every goroutine's stack
	"runtime.rt0_go":         true,
	"runtime.mstart":         true, // Go: a thread's g0 stack (the scheduler's own stack)
	"runtime.main":           true,
	// Go switches stacks here, onto g0, and the frame pointer chain ends: runtime code that runs on
	// g0 (the scheduler parking a goroutine, exitsyscall waiting for a P, growing a goroutine's
	// stack) starts at these frames.
	"runtime.mcall":       true,
	"runtime.systemstack": true,
	"runtime.morestack":   true,
}

// isEntry reports whether name is an entry point. Go's assembly functions carry an ABI suffix in
// the symbol table (runtime.goexit.abi0).
func isEntry(name string) bool {
	return entryPoints[strings.TrimSuffix(name, ".abi0")]
}

// TruncatedUserStacks estimates how many user stacks are incomplete (by weight). Two cases:
//
//   - the walk did not reach an entry: the outermost frame is an ordinary function (common for
//     programs without frame pointers on x86_64);
//   - frames in the middle were skipped: the main thread's stack goes through __libc_start_main,
//     but the next frame is not main or __libc_start_call_main. On arm64, walking x29 from a leaf
//     can jump straight to a frame record saved by libc: the outermost frame is still _start, but
//     main and the frames around it are gone.
//
// Only the first run of user frames in each stack is looked at (after the process name, before kernel
// frames); samples whose outermost frame cannot be symbolized (stripped programs, JIT code, a libc
// without local symbols) cannot be judged and are not counted. truncated <= judged <= users, where
// users is the weight of all samples with user frames. Callers should draw conclusions only when
// judged is a fair share of users: otherwise the verdict rests on a few odd stacks.
func TruncatedUserStacks(p *Profile) (truncated, judged, users uint64) {
	for _, s := range p.Samples {
		root := -1
		for i, f := range s.Stack {
			if f.Kind == KindProcess {
				continue
			}
			if f.Kind == KindUser || f.Kind == KindJIT || f.Kind == KindUnknown {
				root = i
			}
			break
		}
		if root < 0 {
			continue
		}
		users += s.Value
		if s.Stack[root].Kind != KindUser {
			continue
		}
		judged += s.Value
		if !isEntry(s.Stack[root].Name) || skipsMain(s.Stack[root:]) {
			truncated += s.Value
		}
	}
	return truncated, judged, users
}

// MostlyTruncated reports whether the user stacks look incomplete: at least a tenth of their weight
// can be judged, and more than frac of that is truncated.
func MostlyTruncated(p *Profile, frac float64) (bool, float64) {
	tr, judged, users := TruncatedUserStacks(p)
	if judged == 0 || judged*10 < users {
		return false, 0
	}
	share := float64(tr) / float64(judged)
	return share > frac, share
}

// skipsMain reports whether, going inward from the entry, __libc_start_main is followed by a function
// other than main. user starts at the outermost user frame.
func skipsMain(user []Frame) bool {
	for i, f := range user {
		if f.Kind != KindUser && f.Kind != KindUnknown && f.Kind != KindJIT {
			return false
		}
		if f.Name != "__libc_start_main" {
			continue
		}
		if i+1 >= len(user) {
			return false
		}
		next := user[i+1]
		if next.Kind != KindUser {
			return false // the next frame is not symbolized (a stripped libc): cannot tell
		}
		return next.Name != "__libc_start_call_main" && next.Name != "main"
	}
	return false
}

// InferProcessFrames marks the process / thread frames of a profile read from a folded file. Folded
// files do not record frame kinds, so the process and thread names at the root come back as user
// frames and look like functions (which also misleads TruncatedUserStacks).
// Inference: in complete stacks, the one or two frames before the entry function (_start,
// start_thread, ...) are the process / thread names; names found this way are treated as process /
// thread frames at the root of other (incomplete) stacks too.
// It returns the number of samples changed; profiles that already have process frames (from ufg
// record) are left alone.
func InferProcessFrames(p *Profile) int {
	roots := map[string]bool{}
	for _, s := range p.Samples {
		if len(s.Stack) > 0 && s.Stack[0].Kind == KindProcess {
			return 0
		}
		for i := 1; i <= 2 && i < len(s.Stack); i++ {
			if s.Stack[i].Kind == KindUser && isEntry(s.Stack[i].Name) {
				for _, f := range s.Stack[:i] {
					roots[f.Name] = true
				}
				break
			}
		}
	}
	changed := 0
	for _, s := range p.Samples {
		marked := false
		for i := 0; i < 2 && i < len(s.Stack)-1; i++ {
			f := &s.Stack[i]
			if f.Kind != KindUser || !roots[f.Name] || isEntry(f.Name) {
				break
			}
			f.Kind = KindProcess
			marked = true
		}
		if marked {
			changed++
		}
	}
	return changed
}
