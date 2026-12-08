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

// The three kinds of plan (DESIGN §9.5): a builtin flame graph, a recipe, custom probes.
const (
	KindBuiltin = "builtin" // ufg record TYPE [flags]
	KindRecipe  = "recipe"  // ufg record --recipe NAME [--set K=V,...]
	KindSpec    = "spec"    // ufg record -f plan.yaml
)

// builtinFlag is a record flag the model may set for a builtin graph. -p, -t, -d, -o and the like come
// from the user's command line and are not among them.
type builtinFlag struct {
	name  string
	kind  string   // uint | duration | bool | enum | states
	enum  []string // values for kind enum
	help  string
	types []string // the types it applies to; empty means all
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

// builtinArgs checks a builtin graph type and its flags and returns record's arguments (the type
// first, flags sorted by name).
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

// builtinReference is for the model: what each builtin graph answers and which flags it takes.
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

// recipeArgs returns record's arguments for running a recipe.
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

// RecordArgs returns the ufg record arguments that run the plan, with -p when the model chose the
// process (without -d, -o and the like, and without the -p of --pid: those come from the user's
// command line). Custom-probe plans must be saved to a file first; the caller gives its path.
func (p *Plan) RecordArgs(specFile string) []string {
	var args []string
	switch {
	case p.Kind == KindBuiltin, p.Kind == KindRecipe && p.Builtin != "": // a recipe that is a builtin graph: the type and flags
		args = append(args, p.Args...)
	case p.Kind == KindRecipe:
		args = recipeArgs(p.Recipe, p.Params)
	default:
		args = []string{"-f", specFile}
	}
	if p.PID != 0 {
		args = append(args, "-p", strconv.FormatUint(uint64(p.PID), 10))
	}
	return args
}

// RecipePlan makes a plan from a recipe without the model, e.g. a keyword-matched recipe. Builtin
// recipes have no params.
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
	sp, err := r.Instantiate(params) // checks the params (unknown names, types)
	if err != nil {
		return nil, err
	}
	y, err := r.SpecYAML(params) // for editing by hand (which turns it into custom probes)
	if err != nil {
		return nil, err
	}
	return &Plan{Kind: KindRecipe, Recipe: r.Name, Params: params, Spec: sp, SpecYAML: y, Rationale: rationale}, nil
}

// OutputName is the file ufg record writes for this plan when -o is not given: TYPE.svg for a builtin
// graph, NAME.svg for probes (the spec's name), "" when unknown.
func (p *Plan) OutputName() string {
	switch {
	case p.Builtin != "":
		return p.Builtin + ".svg"
	case p.Spec != nil && p.Spec.Name != "":
		return p.Spec.Name + ".svg"
	}
	return ""
}

// IsSpec reports whether the plan is custom probes (an empty Kind counts, for plans with only a Spec).
func (p *Plan) IsSpec() bool { return p.Kind == "" || p.Kind == KindSpec }

// BuiltinSampleArgs returns valid values for every flag of a builtin graph (the type first), so tests
// can check this table against ufg record's real flags.
func BuiltinSampleArgs(typ string) []string {
	args := []string{typ}
	for _, f := range builtinFlags {
		if !f.appliesTo(typ) || f.name == "user-only" { // user-only and kernel-only are exclusive; take one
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
