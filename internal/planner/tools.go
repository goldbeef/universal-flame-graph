package planner

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/cilium/ebpf/btf"

	"ufg/internal/recipe"
	"ufg/internal/spec"
)

// The lookup tools offered to the model (DESIGN §9.5): all read the real environment of this machine,
// so the model does not guess symbols from memory. Every list tool has a limit, so tens of thousands
// of symbols never reach the context.

const (
	defaultLimit = 50
	maxLimit     = 200
	submitTool   = "submit_plan"
	askUserTool  = "ask_user"
)

// Tools runs the lookup tools.
type Tools struct {
	Env spec.Env
	PID uint32 // the target process (--pid), to resolve uprobe targets by library name and list its libraries; 0 if none
	// KernelBTF loads the kernel BTF; tests can replace it. btf.LoadKernelSpec when nil.
	KernelBTF func() (*btf.Spec, error)
}

func object(props map[string]any, required ...string) map[string]any {
	if required == nil {
		required = []string{}
	}
	return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
}

func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }

var (
	patternParam = str("Glob such as 'vfs_*' or '*fsync*'; without '*' it matches as a substring. Empty lists everything (up to the limit).")
	limitParam   = map[string]any{"type": "integer", "description": fmt.Sprintf("Max results (default %d, at most %d).", defaultLimit, maxLimit)}
	targetParam  = str("Executable or library: an absolute path, a library name such as 'libc' (resolved in the target process when --pid is given), or 'pid:N' (that process's main binary).")
)

// askUserDef is only offered in interactive mode.
var askUserDef = ToolDef{Type: "function", Function: FunctionDef{
	Name:        askUserTool,
	Description: "Ask the user one short clarifying question when the description is ambiguous in a way that changes the plan. Give 2-4 options when the likely answers are known; the user may also answer freely.",
	Parameters: object(map[string]any{
		"question": str("The question, in the user's language."),
		"options":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Suggested answers (optional)."},
	}, "question"),
}}

// Defs returns the function definitions offered to the model (including submit_plan).
func (t *Tools) Defs() []ToolDef {
	fn := func(name, desc string, params map[string]any) ToolDef {
		return ToolDef{Type: "function", Function: FunctionDef{Name: name, Description: desc, Parameters: params}}
	}
	return []ToolDef{
		fn("search_recipes", "Search ufg's built-in recipes (ready-made probe specs for common problems) by keywords. Prefer an existing recipe when one fits.",
			object(map[string]any{"query": str("Words describing the problem, in any language.")}, "query")),
		fn("get_recipe", "Show a recipe: its description, limitations, params and the full ProbeSpec it expands to.",
			object(map[string]any{"name": str("Recipe name from search_recipes.")}, "name")),
		fn("list_kernel_functions", "List kernel functions that can be probed with kprobe/kretprobe on this machine (from /proc/kallsyms). Functions can be inlined on some kernels; prefer tracepoints when one exists.",
			object(map[string]any{"pattern": patternParam, "limit": limitParam})),
		fn("list_tracepoints", "List kernel tracepoints on this machine as CATEGORY:NAME. Tracepoints are the most stable probe points across kernel versions.",
			object(map[string]any{"pattern": patternParam, "limit": limitParam})),
		fn("get_tracepoint_format", "Show the fields of a tracepoint (name, type, size). Only integer fields of 1/2/4/8 bytes can be used as values or match keys.",
			object(map[string]any{"category": str("e.g. block"), "name": str("e.g. block_rq_issue")}, "category", "name")),
		fn("get_function_signature", "Show a kernel function's parameters and return type from the kernel's BTF, to choose argN for mode arg or match keys.",
			object(map[string]any{"function": str("Kernel function name.")}, "function")),
		fn("list_binary_symbols", "List functions in an executable or library that can be probed with uprobe/uretprobe. Stripped files only list exported symbols.",
			object(map[string]any{"target": targetParam, "pattern": patternParam, "limit": limitParam}, "target")),
		fn("list_usdt_probes", "List USDT static probes (PROVIDER:NAME) in an executable or library.",
			object(map[string]any{"target": targetParam, "pattern": patternParam, "limit": limitParam}, "target")),
		fn("list_process_libs", "List the executable and shared libraries mapped by the target process (--pid, or the pid of the plan you last submitted).",
			object(map[string]any{})),
		fn(submitTool, "Submit the final plan, in one of three kinds: a builtin flame graph (type + flags), a recipe (name + params), or custom probes (a complete ProbeSpec). It is validated against this machine; on errors you get them back and should fix the plan and submit again.",
			object(map[string]any{
				"kind":      map[string]any{"type": "string", "enum": []string{KindBuiltin, KindRecipe, KindSpec}, "description": "builtin, recipe or spec."},
				"builtin":   str("kind builtin: the flame graph type (oncpu, offcpu, wakeup, offwake, pagefault)."),
				"flags":     map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "kind builtin: flags without dashes, e.g. {\"state\": \"D\", \"min-block\": \"1ms\"}. Omit to use the defaults."},
				"recipe":    str("kind recipe: the recipe name from search_recipes."),
				"params":    map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "kind recipe: params, e.g. {\"min\": \"10ms\"}. Omit to use the defaults."},
				"spec_yaml": str("kind spec: the complete ProbeSpec YAML, starting with 'apiVersion: ufg/v1'."),
				"rationale": str("Two to four sentences: what the graph will show and why this plan answers the question."),
				"pid":       map[string]any{"type": "integer", "description": "Optional, any kind: the one process to record, when the user names it by pid in the description or a change request and no --pid was given. ufg records only it (-p). Omit to record the whole system, or when --pid was given."},
			}, "kind", "rationale")),
	}
}

// Run runs a lookup tool and returns the text for the model. Errors come back as text too (the
// second result is true), and the model decides what to do next.
func (t *Tools) Run(name, argsJSON string) (string, bool) {
	var a struct {
		Pattern, Query, Name, Category, Function, Target string
		Limit                                            int
	}
	if strings.TrimSpace(argsJSON) != "" {
		if err := json.Unmarshal([]byte(argsJSON), &a); err != nil {
			return "invalid JSON arguments: " + err.Error(), true
		}
	}
	out, err := t.run(name, a.Pattern, a.Query, a.Name, a.Category, a.Function, a.Target, a.Limit)
	if err != nil {
		return "error: " + err.Error(), true
	}
	return out, false
}

func (t *Tools) run(name, pattern, query, rname, category, function, target string, limit int) (string, error) {
	switch name {
	case "search_recipes":
		var items []map[string]any
		for _, c := range recipe.Search(query) {
			items = append(items, map[string]any{"name": c.Recipe.Name, "summary": c.Recipe.Summary, "matched": c.Matched})
		}
		if len(items) == 0 {
			return "no recipe matches; build a spec from probe points instead", nil
		}
		return jsonText(items), nil
	case "get_recipe":
		r, err := recipe.Get(rname)
		if err != nil {
			return "", err
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%s — %s\n%s", r.Name, r.Summary, r.Description)
		if r.Builtin != "" {
			fmt.Fprintf(&b, "\nThis recipe is the builtin flame graph %q. Submit it as kind builtin with builtin %q, setting flags if needed (%s).\n", r.Builtin, r.Builtin, builtinFlagNames(r.Builtin))
			return b.String(), nil
		}
		y, err := r.SpecYAML(nil)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "\nParams: %s\nSpec with default params:\n%s", strings.Join(r.ParamNames(), ", "), y)
		return b.String(), nil
	case "list_kernel_functions":
		names, err := t.Env.KernelFunctions()
		if err != nil {
			return "", err
		}
		return listResult(names, pattern, limit, "kprobe:"), nil
	case "list_tracepoints":
		names, err := t.Env.Tracepoints()
		if err != nil {
			return "", err
		}
		return listResult(names, pattern, limit, "tracepoint:"), nil
	case "get_tracepoint_format":
		return t.tracepointFormat(category, rname)
	case "get_function_signature":
		return t.signature(function)
	case "list_binary_symbols", "list_usdt_probes":
		file, err := t.Env.ResolveUprobeTarget(target, t.PID)
		if err != nil {
			return "", err
		}
		if name == "list_usdt_probes" {
			probes, err := spec.USDTProbes(file)
			if err != nil {
				return "", err
			}
			seen := map[string]bool{}
			var ids []string
			for _, p := range probes {
				if !seen[p.ID()] {
					seen[p.ID()] = true
					ids = append(ids, p.ID())
				}
			}
			if len(ids) == 0 {
				return file + " has no USDT probes", nil
			}
			return listResult(ids, pattern, limit, "usdt:"+file+":"), nil
		}
		syms, stripped, err := spec.UserFunctions(file)
		if err != nil {
			return "", err
		}
		res := listResult(syms, pattern, limit, "uprobe:"+file+":")
		if stripped {
			res += "\nnote: the file is stripped; only exported functions are listed"
		}
		return res, nil
	case "list_process_libs":
		return t.processLibs()
	}
	return "", fmt.Errorf("unknown tool %q", name)
}

func jsonText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// listResult filters by pattern and truncates, returning the total, the number shown and the entries
// (with the probe point prefix).
func listResult(names []string, pattern string, limit int, prefix string) string {
	if limit <= 0 {
		limit = defaultLimit
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	var hit []string
	for _, n := range names {
		if matches(pattern, n) {
			hit = append(hit, n)
		}
	}
	sort.Strings(hit)
	res := map[string]any{"total": len(hit)}
	if len(hit) > limit {
		res["note"] = fmt.Sprintf("showing the first %d of %d; narrow the pattern", limit, len(hit))
		hit = hit[:limit]
	}
	items := make([]string, len(hit))
	for i, n := range hit {
		items[i] = prefix + n
	}
	res["items"] = items
	return jsonText(res)
}

func matches(pattern, name string) bool {
	if pattern == "" {
		return true
	}
	if strings.ContainsAny(pattern, "*?[") {
		ok, _ := path.Match(pattern, name)
		return ok
	}
	return strings.Contains(name, pattern)
}

func (t *Tools) tracepointFormat(category, name string) (string, error) {
	p, err := t.Env.TracepointFormat(category, name)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, line := range strings.Split(string(data), "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "field:") && !strings.Contains(l, " common_") {
			b.WriteString(l + "\n")
		}
	}
	if b.Len() == 0 {
		return "no fields", nil
	}
	return b.String(), nil
}

func (t *Tools) signature(function string) (string, error) {
	load := t.KernelBTF
	if load == nil {
		load = btf.LoadKernelSpec
	}
	s, err := load()
	if err != nil {
		return "", fmt.Errorf("kernel BTF unavailable: %w", err)
	}
	var fn *btf.Func
	if err := s.TypeByName(function, &fn); err != nil {
		return "", fmt.Errorf("no function %q in kernel BTF (it may be inlined, static with a suffix such as .isra.0, or not exist)", function)
	}
	proto, ok := fn.Type.(*btf.FuncProto)
	if !ok {
		return "", errors.New("function has no prototype in BTF")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s(", typeName(proto.Return), fn.Name)
	for i, p := range proto.Params {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %s", typeName(p.Type), p.Name)
	}
	b.WriteString(")\n")
	for i, p := range proto.Params {
		fmt.Fprintf(&b, "arg%d = %s\n", i+1, p.Name)
	}
	return b.String(), nil
}

// typeName writes a BTF type as a C-style name (down to pointers and named types, enough to tell what
// an argument means).
func typeName(t btf.Type) string {
	switch v := t.(type) {
	case nil:
		return "void"
	case *btf.Void:
		return "void"
	case *btf.Pointer:
		return typeName(v.Target) + " *"
	case *btf.Const:
		return "const " + typeName(v.Type)
	case *btf.Volatile:
		return typeName(v.Type)
	case *btf.Typedef:
		return v.Name
	case *btf.Int:
		return v.Name
	case *btf.Struct:
		return "struct " + v.Name
	case *btf.Union:
		return "union " + v.Name
	case *btf.Enum:
		return "enum " + v.Name
	case *btf.FuncProto:
		return "func"
	}
	return t.TypeName()
}

func (t *Tools) processLibs() (string, error) {
	if t.PID == 0 {
		return "", errors.New("no target process: the user did not give --pid")
	}
	f, err := os.Open(filepath.Join(t.Env.ProcRoot, strconv.Itoa(int(t.PID)), "maps"))
	if err != nil {
		return "", err
	}
	defer f.Close()
	seen := map[string]bool{}
	var files []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 || !strings.HasPrefix(fields[5], "/") || !strings.Contains(fields[1], "x") {
			continue
		}
		if p := fields[5]; !seen[p] {
			seen[p] = true
			files = append(files, p)
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return jsonText(map[string]any{"pid": t.PID, "executable_mappings": files}), nil
}
