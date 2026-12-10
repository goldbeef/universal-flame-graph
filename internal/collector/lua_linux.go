//go:build linux

package collector

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"

	"ufg/internal/lua"
	"ufg/internal/profile"
)

// luaProc has the layout of struct lua_proc in bpf/lua.h.
type luaProc struct {
	State   uint64    // the lua_State, read from globalL
	Offsets [8]uint32 // the first block of lua.Offsets
}

// luaStack has the layout of struct lua_stack in bpf/lua.h.
type luaStack struct {
	N      uint32
	TGID   uint32
	Cont   uint64 // the first CallInfo BPF could not read; the chain goes on from there (lua.WalkFrom)
	Frames [64]uint64
}

// luaPoll is how often the tracker looks for new Lua processes and names new Lua functions. Forked
// workers are caught within one period; samples taken before that have native frames only.
const luaPoll = 250 * time.Millisecond

// luaTracker registers Lua interpreters in lua_procs and names the Lua functions BPF records while
// their processes are still alive (DESIGN §5.3, "Lua").
type luaTracker struct {
	procs, stacks *ebpf.Map
	target        uint32 // --pid; 0: every process

	mu       sync.Mutex
	exes     map[string]*lua.Runtime // by dev:inode of the executable; nil: not Lua
	checked  map[uint32]bool         // pids looked at
	runtimes map[uint32]*lua.Runtime // Lua processes
	states   map[uint32]uint64       // their lua_State addresses
	names    map[luaProtoKey]string  // frame names of Protos
	chains   map[uint64][]uint64     // lua_stacks entries read so far, leaf first, with lua.FreshBit
	tgids    map[uint64]uint32       // the process of each chain
	sources  map[string][]byte       // Lua source files read
	warned   map[string]bool

	stop chan struct{}
	done chan struct{}
}

type luaProtoKey struct {
	tgid  uint32
	proto uint64
}

// startLua starts the tracker when the collection has the Lua maps and user stacks are recorded.
func startLua(coll *ebpf.Collection, o Options) *luaTracker {
	procs, stacks := coll.Maps["lua_procs"], coll.Maps["lua_stacks"]
	if procs == nil || stacks == nil || !o.UserStacks {
		return nil
	}
	t := &luaTracker{procs: procs, stacks: stacks, target: o.PID,
		exes: map[string]*lua.Runtime{}, checked: map[uint32]bool{}, runtimes: map[uint32]*lua.Runtime{}, states: map[uint32]uint64{},
		names: map[luaProtoKey]string{}, chains: map[uint64][]uint64{}, tgids: map[uint64]uint32{},
		sources: map[string][]byte{}, warned: map[string]bool{},
		stop: make(chan struct{}), done: make(chan struct{})}
	t.poll()
	go t.loop()
	return t
}

func (t *luaTracker) loop() {
	defer close(t.done)
	tick := time.NewTicker(luaPoll)
	defer tick.Stop()
	for {
		select {
		case <-t.stop:
			return
		case <-tick.C:
			t.poll()
		}
	}
}

// close stops the loop after one last pass, so chains recorded at the end still get names.
func (t *luaTracker) close() {
	if t == nil {
		return
	}
	select {
	case <-t.stop:
		return
	default:
	}
	close(t.stop)
	<-t.done
	t.poll()
}

func (t *luaTracker) poll() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.scan()
	t.resolve()
}

// scan registers Lua processes not seen before.
func (t *luaTracker) scan() {
	var pids []uint32
	if t.target != 0 {
		pids = []uint32{t.target}
	} else {
		ents, err := os.ReadDir("/proc")
		if err != nil {
			return
		}
		for _, e := range ents {
			if n, err := strconv.ParseUint(e.Name(), 10, 32); err == nil {
				pids = append(pids, uint32(n))
			}
		}
	}
	for _, pid := range pids {
		if t.checked[pid] {
			continue
		}
		t.checked[pid] = true
		rt, addr := t.detect(pid)
		if rt == nil {
			continue
		}
		state, err := readPtr(pid, addr)
		if err != nil || state == 0 {
			delete(t.checked, pid) // not started yet (globalL is set in main): look again next time
			continue
		}
		var p luaProc
		p.State = state
		o := rt.Offsets
		p.Offsets = [8]uint32{o.StateCI, o.StateBaseCI, o.CIFunc, o.CIPrevious, o.CICallStatus, o.ClosureProto,
			o.StatusC, o.StatusFresh}
		if err := t.procs.Put(pid, &p); err != nil {
			t.warn("lua_procs", fmt.Sprintf("cannot follow Lua in process %d: %v", pid, err))
			continue
		}
		t.runtimes[pid] = rt
		t.states[pid] = state
	}
}

// readPtr reads a pointer from process memory.
func readPtr(pid uint32, addr uint64) (uint64, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var b [8]byte
	if _, err := f.ReadAt(b[:], int64(addr)); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b[:]), nil
}

// detect returns the Lua runtime of a process and the runtime address of its globalL.
func (t *luaTracker) detect(pid uint32) (*lua.Runtime, uint64) {
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return nil, 0 // kernel threads, exited processes
	}
	exe = strings.TrimSuffix(exe, " (deleted)")
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, 0
	}
	var m *execMapping
	for _, em := range readExecMappings(raw) {
		if em.path == exe {
			m = &em
			break
		}
	}
	if m == nil {
		return nil, 0
	}
	key := m.dev + ":" + m.inode
	rt, ok := t.exes[key]
	if !ok {
		f, err := elf.Open(fmt.Sprintf("/proc/%d/root%s", pid, exe))
		if err == nil {
			rt, err = lua.Detect(f)
			f.Close()
			if err != nil {
				t.warn(key, fmt.Sprintf("%s: %v", exe, err))
			}
		}
		t.exes[key] = rt
	}
	if rt == nil {
		return nil, 0
	}
	bias, ok := biasOf(pid, *m)
	if !ok {
		return nil, 0
	}
	return rt, rt.GlobalL + bias
}

// resolve reads the chains BPF recorded since the last pass and names their Protos.
func (t *luaTracker) resolve() {
	var (
		hash uint64
		st   luaStack
		todo []uint64
	)
	it := t.stacks.Iterate()
	for it.Next(&hash, &st) {
		if _, ok := t.chains[hash]; ok {
			continue
		}
		t.addChain(hash, &st)
		todo = append(todo, hash)
	}
	for _, h := range todo {
		tgid := t.tgids[h]
		rt := t.runtimes[tgid]
		if rt == nil {
			continue
		}
		var mem *os.File
		for _, f := range t.chains[h] {
			k := luaProtoKey{tgid, f &^ lua.FreshBit}
			if _, ok := t.names[k]; ok {
				continue
			}
			if mem == nil {
				var err error
				if mem, err = os.Open(fmt.Sprintf("/proc/%d/mem", tgid)); err != nil {
					break // the process is gone
				}
			}
			t.names[k] = t.name(tgid, mem, k.proto, rt.Offsets)
		}
		if mem != nil {
			mem.Close()
		}
	}
}

// addChain keeps a chain BPF recorded, completing it from process memory where BPF stopped.
func (t *luaTracker) addChain(hash uint64, st *luaStack) []uint64 {
	n := min(int(st.N), len(st.Frames))
	chain := append([]uint64(nil), st.Frames[:n]...)
	if rt := t.runtimes[st.TGID]; st.Cont != 0 && rt != nil {
		if mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", st.TGID)); err == nil {
			rest, _ := lua.WalkFrom(mem, st.Cont, t.states[st.TGID], rt.Offsets, lua.MaxFrames-n)
			chain = append(chain, rest...)
			mem.Close()
		}
	}
	t.chains[hash], t.tgids[hash] = chain, st.TGID
	return chain
}

// name reads a Proto and names it lua::NAME:FILE:LINE.
func (t *luaTracker) name(tgid uint32, mem *os.File, proto uint64, o lua.Offsets) string {
	source, line, err := lua.ReadProto(mem, proto, o)
	if err != nil {
		return "lua::[unknown]"
	}
	fn := ""
	if file, ok := strings.CutPrefix(source, "@"); ok && line > 0 {
		fn = lua.FuncName(lua.SourceLine(t.source(tgid, file), line))
	}
	return lua.FrameName(fn, source, line)
}

// source reads a Lua file as the process sees it (relative names start from its working directory).
func (t *luaTracker) source(tgid uint32, file string) []byte {
	path := file
	if !filepath.IsAbs(path) {
		cwd, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", tgid))
		if err != nil {
			return nil
		}
		path = filepath.Join(cwd, path)
	}
	path = fmt.Sprintf("/proc/%d/root%s", tgid, path)
	if b, ok := t.sources[path]; ok {
		return b
	}
	b, _ := os.ReadFile(path)
	if len(b) > 16<<20 {
		b = nil
	}
	t.sources[path] = b
	return b
}

func (t *luaTracker) warn(key, msg string) {
	if !t.warned[key] {
		t.warned[key] = true
		fmt.Fprintln(os.Stderr, "ufg: warning:", msg)
	}
}

// groups returns the Lua frames of a chain in runs per luaV_execute, root first; nil for none.
func (t *luaTracker) groups(hash uint64) [][]profile.Frame {
	if t == nil || hash == 0 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	chain, ok := t.chains[hash]
	if !ok {
		var st luaStack
		if t.stacks.Lookup(hash, &st) != nil {
			return nil
		}
		chain = t.addChain(hash, &st)
	}
	tgid := t.tgids[hash]
	var out [][]profile.Frame
	for _, g := range lua.Groups(chain) {
		fs := make([]profile.Frame, len(g))
		for i, p := range g {
			name, ok := t.names[luaProtoKey{tgid, p}]
			if !ok {
				name = "lua::[unknown]"
			}
			fs[i] = profile.Frame{Name: name, Kind: profile.KindJIT}
		}
		out = append(out, fs)
	}
	return out
}

// isLuaExecute matches the interpreter loop's native frame.
func isLuaExecute(f profile.Frame) bool {
	return f.Kind == profile.KindUser && f.Name == "luaV_execute"
}
