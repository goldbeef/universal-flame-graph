package planner

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"ufg/internal/profile"
	"ufg/internal/recipe"
)

// 方案的三种形式（DESIGN §9.5）：内置火焰图、配方、自定义探针。
const (
	KindBuiltin = "builtin" // ufg record TYPE [flags]
	KindRecipe  = "recipe"  // ufg record --recipe NAME [--set K=V,...]
	KindSpec    = "spec"    // ufg record -f plan.yaml
)

// builtinFlag 是模型可以为内置火焰图设置的 record 参数。-p、-t、-d、-o 等由用户的命令行决定，不在其中。
type builtinFlag struct {
	name  string
	kind  string   // uint | duration | bool | enum | states
	enum  []string // kind enum 的取值
	help  string
	types []string // 适用的类型；空表示全部
}

var builtinFlags = []builtinFlag{
	{name: "F", kind: "uint", help: "sampling frequency in Hz (default 99)", types: []string{"oncpu"}},
	{name: "include-idle", kind: "bool", help: "include the idle task", types: []string{"oncpu"}},
	{name: "state", kind: "states", help: "blocked-thread states to count, comma-separated from R (preempted), S (sleep), D (uninterruptible); default R,S,D", types: []string{"offcpu", "wakeup", "offwake"}},
	{name: "min-block", kind: "duration", help: "ignore blocks shorter than this (default 1µs)", types: []string{"offcpu", "wakeup", "offwake"}},
	{name: "max-block", kind: "duration", help: "ignore blocks longer than this (default: no limit)", types: []string{"offcpu", "wakeup", "offwake"}},
	{name: "fault", kind: "enum", enum: []string{"all", "major", "minor"}, help: "which page faults (default all)", types: []string{"pagefault"}},
	{name: "period", kind: "uint", help: "record one stack every N faults (default 1)", types: []string{"pagefault"}},
	{name: "kernel-only", kind: "bool", help: "kernel stacks only"},
	{name: "user-only", kind: "bool", help: "user-space stacks only"},
}

func (f builtinFlag) appliesTo(typ string) bool {
	if len(f.types) == 0 {
		return true
	}
	for _, t := range f.types {
		if t == typ {
			return true
		}
	}
	return false
}

func (f builtinFlag) check(v string) error {
	switch f.kind {
	case "uint":
		if n, err := strconv.ParseUint(v, 10, 64); err != nil || n == 0 {
			return fmt.Errorf("--%s %q: want a positive integer", f.name, v)
		}
	case "duration":
		if _, err := time.ParseDuration(v); err != nil {
			return fmt.Errorf("--%s %q: want a duration such as 1ms", f.name, v)
		}
	case "bool":
		if v != "true" && v != "false" {
			return fmt.Errorf("--%s %q: want true or false", f.name, v)
		}
	case "enum":
		for _, e := range f.enum {
			if v == e {
				return nil
			}
		}
		return fmt.Errorf("--%s %q: want one of %s", f.name, v, strings.Join(f.enum, ", "))
	case "states":
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "R" && s != "S" && s != "D" {
				return fmt.Errorf("--%s %q: want a comma-separated subset of R, S, D", f.name, v)
			}
		}
	}
	return nil
}

// builtinArgs 校验内置火焰图的类型与参数，返回 record 的参数（类型在前，参数按名字排序）。
func builtinArgs(typ string, flags map[string]string) ([]string, error) {
	if _, ok := profile.Types[typ]; !ok {
		return nil, fmt.Errorf("unknown builtin flame graph %q (known: %s)", typ, strings.Join(profile.TypeNames(), ", "))
	}
	names := make([]string, 0, len(flags))
	for k := range flags {
		names = append(names, k)
	}
	sort.Strings(names)
	args := []string{typ}
	for _, k := range names {
		name := strings.TrimLeft(k, "-")
		v := strings.TrimSpace(flags[k])
		var f *builtinFlag
		for i := range builtinFlags {
			if builtinFlags[i].name == name {
				f = &builtinFlags[i]
			}
		}
		if f == nil || !f.appliesTo(typ) {
			return nil, fmt.Errorf("%s takes no flag --%s; its flags: %s (process, duration and output come from the user's command line)", typ, name, builtinFlagNames(typ))
		}
		if err := f.check(v); err != nil {
			return nil, err
		}
		switch {
		case f.kind == "bool" && v == "false":
			continue
		case f.kind == "bool":
			args = append(args, "--"+name)
		default:
			args = append(args, "--"+name, v)
		}
	}
	return args, nil
}

func builtinFlagNames(typ string) string {
	var out []string
	for _, f := range builtinFlags {
		if f.appliesTo(typ) {
			out = append(out, "--"+f.name)
		}
	}
	return strings.Join(out, ", ")
}

// builtinReference 写给模型看：每种内置火焰图回答什么问题、能设哪些参数。
func builtinReference() string {
	var b strings.Builder
	for _, name := range profile.TypeNames() {
		t := profile.Types[name]
		fmt.Fprintf(&b, "- %s: %s\n", name, t.Description)
		for _, f := range builtinFlags {
			if f.appliesTo(name) && len(f.types) > 0 {
				fmt.Fprintf(&b, "    %s: %s\n", f.name, f.help)
			}
		}
	}
	b.WriteString("  All types also take kernel-only / user-only: true.\n")
	return b.String()
}

// recipeArgs 返回运行配方的 record 参数。
func recipeArgs(name string, params map[string]string) []string {
	args := []string{"--recipe", name}
	if len(params) > 0 {
		keys := make([]string, 0, len(params))
		for k := range params {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		kv := make([]string, len(keys))
		for i, k := range keys {
			kv[i] = k + "=" + params[k]
		}
		args = append(args, "--set", strings.Join(kv, ","))
	}
	return args
}

// RecordArgs 返回执行方案的 ufg record 参数（不含用户命令行上的 -p、-d、-o 等）。
// 自定义探针的方案要先保存成文件，由调用者给出路径。
func (p *Plan) RecordArgs(specFile string) []string {
	switch p.Kind {
	case KindBuiltin:
		return append([]string(nil), p.Args...)
	case KindRecipe:
		if p.Builtin != "" { // 指向内置火焰图的配方：直接用类型与参数
			return append([]string(nil), p.Args...)
		}
		return recipeArgs(p.Recipe, p.Params)
	}
	return []string{"-f", specFile}
}

// RecipePlan 由配方构造方案（不经过模型），例如关键词匹配到的配方。builtin 配方没有参数。
func RecipePlan(r *recipe.Recipe, params map[string]string, rationale string) (*Plan, error) {
	if r.Builtin != "" {
		if len(params) > 0 {
			return nil, fmt.Errorf("recipe %s is the builtin graph %s; it takes no params (use the builtin kind with flags)", r.Name, r.Builtin)
		}
		args, err := builtinArgs(r.Builtin, nil)
		if err != nil {
			return nil, err
		}
		return &Plan{Kind: KindRecipe, Recipe: r.Name, Builtin: r.Builtin, Args: args, Rationale: rationale}, nil
	}
	sp, err := r.Instantiate(params) // 参数检查（未知参数、类型）在其中
	if err != nil {
		return nil, err
	}
	y, err := r.SpecYAML(params) // 供手工编辑（编辑后成为自定义探针）
	if err != nil {
		return nil, err
	}
	return &Plan{Kind: KindRecipe, Recipe: r.Name, Params: params, Spec: sp, SpecYAML: y, Rationale: rationale}, nil
}

// IsSpec 报告方案是否是自定义探针（Kind 为空也算，兼容只填了 Spec 的方案）。
func (p *Plan) IsSpec() bool { return p.Kind == "" || p.Kind == KindSpec }

// BuiltinSampleArgs 返回某个内置火焰图全部可设参数的一组合法取值（类型在前），供测试核对
// 这张参数表与 ufg record 的实际参数一致。
func BuiltinSampleArgs(typ string) []string {
	args := []string{typ}
	for _, f := range builtinFlags {
		if !f.appliesTo(typ) || f.name == "user-only" { // user-only 与 kernel-only 互斥，只取其一
			continue
		}
		switch f.kind {
		case "bool":
			args = append(args, "--"+f.name)
		case "uint":
			args = append(args, "--"+f.name, "2")
		case "duration":
			args = append(args, "--"+f.name, "1ms")
		case "enum":
			args = append(args, "--"+f.name, f.enum[0])
		case "states":
			args = append(args, "--"+f.name, "D")
		}
	}
	return args
}
