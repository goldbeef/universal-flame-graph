// Package recipe is the recipe library (DESIGN §9.4): ready-made ProbeSpecs (or builtin graphs) for
// common troubleshooting scenarios, used by name or keyword.
//
// A recipe is a YAML file (recipes/*.yaml, built into the binary):
//
//	apiVersion: ufg/v1
//	kind: Recipe
//	name: fsync-latency
//	summary: which code paths have slow fsyncs
//	keywords: [fsync, flush, 刷盘, ...]
//	requires: {kernel: "5.5"}
//	params:
//	  min: {type: duration, default: 1ms, help: count only calls at least this long}
//	spec: |                # ProbeSpec template (text); {{ .min }} etc. are filled in before parsing
//	  probes: [...]
//	  filter: {min: {{ .min }}}
//
// or builtin: offcpu, naming a builtin flame graph (no spec, no params).
// pid / tid / comm, the stack kind and so on come from record's common flags, not recipe params.
package recipe

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/template"
	"time"

	"gopkg.in/yaml.v3"

	"ufg/internal/spec"
)

//go:embed recipes/*.yaml
var files embed.FS

// Recipe is a recipe.
type Recipe struct {
	APIVersion  string           `yaml:"apiVersion"`
	Kind        string           `yaml:"kind"`
	Name        string           `yaml:"name"`
	Summary     string           `yaml:"summary"`
	Description string           `yaml:"description,omitempty"` // how to read the graph, limitations
	Keywords    []string         `yaml:"keywords"`
	Requires    Requires         `yaml:"requires,omitempty"`
	Params      map[string]Param `yaml:"params,omitempty"`
	Builtin     string           `yaml:"builtin,omitempty"` // a builtin flame graph type
	Spec        string           `yaml:"spec,omitempty"`    // ProbeSpec template (without apiVersion, name)

	tmpl *template.Template
}

// Requires is what a recipe needs from the system. Whether tracepoints and kernel functions exist is
// left to the spec check (spec.Env.Check).
type Requires struct {
	Kernel string `yaml:"kernel,omitempty"` // minimum kernel version, e.g. "5.5"
	Note   string `yaml:"note,omitempty"`   // other requirements (hardware counters, systemtap-sdt, ...)
}

// Param is a recipe parameter.
type Param struct {
	Type    string `yaml:"type"` // int | duration | string
	Default string `yaml:"default"`
	Help    string `yaml:"help"`
}

const (
	TypeInt      = "int"
	TypeDuration = "duration"
	TypeString   = "string"
)

var paramName = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// String params allow only these characters: they are pasted into YAML text and must not change the
// structure of the spec (no quotes, newlines, #, {}, [], commas, ...). Enough for library names,
// paths and thread names.
var safeString = regexp.MustCompile(`^[A-Za-z0-9_./+@:-]*$`)

var all = mustLoad()

func mustLoad() []*Recipe {
	rs, err := load(files)
	if err != nil {
		panic(err)
	}
	return rs
}

func load(fsys fs.FS) ([]*Recipe, error) {
	names, err := fs.Glob(fsys, "recipes/*.yaml")
	if err != nil {
		return nil, err
	}
	var out []*Recipe
	seen := map[string]bool{}
	for _, n := range names {
		data, err := fs.ReadFile(fsys, n)
		if err != nil {
			return nil, err
		}
		r, err := Parse(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		if seen[r.Name] {
			return nil, fmt.Errorf("%s: duplicate recipe %s", n, r.Name)
		}
		seen[r.Name] = true
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Parse parses and checks a recipe (without filling in params).
func Parse(data []byte) (*Recipe, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var r Recipe
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("parse recipe: %w", err)
	}
	if r.APIVersion != spec.APIVersion || r.Kind != "Recipe" {
		return nil, fmt.Errorf("want apiVersion %s and kind Recipe", spec.APIVersion)
	}
	if !paramName.MatchString(strings.ReplaceAll(r.Name, "-", "_")) {
		return nil, fmt.Errorf("bad recipe name %q", r.Name)
	}
	if r.Summary == "" || len(r.Keywords) == 0 {
		return nil, fmt.Errorf("%s: summary and keywords are required", r.Name)
	}
	if r.Requires.Kernel != "" {
		if _, err := parseVersion(r.Requires.Kernel); err != nil {
			return nil, fmt.Errorf("%s: requires.kernel: %w", r.Name, err)
		}
	}
	hasSpec := strings.TrimSpace(r.Spec) != ""
	switch {
	case r.Builtin != "" && (hasSpec || len(r.Params) > 0):
		return nil, fmt.Errorf("%s: a builtin recipe has no spec or params", r.Name)
	case r.Builtin == "" && !hasSpec:
		return nil, fmt.Errorf("%s: needs a spec or builtin", r.Name)
	}
	for name, p := range r.Params {
		if !paramName.MatchString(name) {
			return nil, fmt.Errorf("%s: bad param name %q", r.Name, name)
		}
		if _, err := p.parse(p.Default); err != nil {
			return nil, fmt.Errorf("%s: param %s default: %w", r.Name, name, err)
		}
	}
	if hasSpec {
		var err error
		r.tmpl, err = template.New(r.Name).Option("missingkey=error").Parse(r.Spec)
		if err != nil {
			return nil, fmt.Errorf("%s: spec template: %w", r.Name, err)
		}
		// Fill in the defaults once, to make sure the template and the spec are both valid.
		if _, err := r.Instantiate(nil); err != nil {
			return nil, err
		}
	}
	return &r, nil
}

// parse checks a param value by type and returns the text to fill into the template.
func (p Param) parse(v string) (string, error) {
	switch p.Type {
	case TypeInt:
		if _, err := strconv.ParseUint(v, 10, 64); err != nil {
			return "", fmt.Errorf("%q is not a non-negative integer", v)
		}
	case TypeDuration:
		if v == "0" {
			return v, nil
		}
		if _, err := time.ParseDuration(v); err != nil {
			return "", fmt.Errorf("%q is not a duration (e.g. 5ms)", v)
		}
	case TypeString:
		if !safeString.MatchString(v) {
			return "", fmt.Errorf("%q: only letters, digits and _ . / + @ : - are allowed", v)
		}
	default:
		return "", fmt.Errorf("unknown param type %q (want int, duration or string)", p.Type)
	}
	return v, nil
}

// All returns all recipes, sorted by name.
func All() []*Recipe { return all }

// Get finds a recipe by name; the error for an unknown name suggests similar names.
func Get(name string) (*Recipe, error) {
	for _, r := range all {
		if r.Name == name {
			return r, nil
		}
	}
	var near []string
	for _, r := range all {
		if strings.Contains(r.Name, name) || strings.Contains(name, r.Name) {
			near = append(near, r.Name)
		}
	}
	hint := ""
	if len(near) > 0 {
		hint = "; did you mean: " + strings.Join(near, ", ")
	}
	return nil, fmt.Errorf("no recipe %q%s (see 'ufg recipes')", name, hint)
}

// ParseSet parses --set k=v[,k=v...], which may be repeated.
func ParseSet(sets []string) (map[string]string, error) {
	out := map[string]string{}
	for _, s := range sets {
		for _, kv := range strings.Split(s, ",") {
			if kv = strings.TrimSpace(kv); kv == "" {
				continue
			}
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				return nil, fmt.Errorf("--set %q: want NAME=VALUE", kv)
			}
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out, nil
}

// Values returns the param values to fill in: the defaults, overridden by set. Unknown params and wrong
// types are errors.
func (r *Recipe) Values(set map[string]string) (map[string]string, error) {
	vals := map[string]string{}
	for name, p := range r.Params {
		vals[name] = p.Default
	}
	var errs []error
	for k, v := range set {
		p, ok := r.Params[k]
		if !ok {
			errs = append(errs, fmt.Errorf("recipe %s has no param %q%s", r.Name, k, r.paramList()))
			continue
		}
		pv, err := p.parse(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("param %s: %w", k, err))
			continue
		}
		vals[k] = pv
	}
	return vals, errors.Join(errs...)
}

func (r *Recipe) paramList() string {
	if len(r.Params) == 0 {
		return " (it takes none)"
	}
	return " (params: " + strings.Join(r.ParamNames(), ", ") + ")"
}

// ParamNames returns the param names, sorted.
func (r *Recipe) ParamNames() []string {
	var out []string
	for n := range r.Params {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// SpecYAML returns the spec text with params filled in (a complete ProbeSpec, to save and run with -f).
func (r *Recipe) SpecYAML(set map[string]string) (string, error) {
	if r.Builtin != "" {
		return "", fmt.Errorf("recipe %s is the builtin graph %s; it has no spec", r.Name, r.Builtin)
	}
	vals, err := r.Values(set)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "apiVersion: %s\nname: %s\n", spec.APIVersion, r.Name)
	if !strings.Contains("\n"+r.Spec, "\ntitle:") {
		fmt.Fprintf(&b, "title: %q\n", r.Summary)
	}
	if err := r.tmpl.Execute(&b, vals); err != nil {
		return "", err
	}
	return b.String(), nil
}

// Instantiate fills in the params, then parses and validates the ProbeSpec.
func (r *Recipe) Instantiate(set map[string]string) (*spec.ProbeSpec, error) {
	text, err := r.SpecYAML(set)
	if err != nil {
		return nil, err
	}
	s, err := spec.Parse([]byte(text))
	if err != nil {
		return nil, fmt.Errorf("recipe %s: %w", r.Name, err)
	}
	return s, nil
}

// CheckKernel checks the kernel version against requires.kernel; release is the output of uname -r.
func (r *Recipe) CheckKernel(release string) error {
	if r.Requires.Kernel == "" {
		return nil
	}
	want, _ := parseVersion(r.Requires.Kernel)
	have, err := parseVersion(release)
	if err != nil {
		return nil // do not block on a version we cannot read; attaching will report problems
	}
	for i := range want {
		if have[i] != want[i] {
			if have[i] < want[i] {
				return fmt.Errorf("recipe %s needs Linux %s or later (this kernel is %s)", r.Name, r.Requires.Kernel, release)
			}
			return nil
		}
	}
	return nil
}

// parseVersion parses the first three parts of versions such as "5.15" and "6.8.0-149-generic".
func parseVersion(s string) ([3]int, error) {
	var v [3]int
	parts := strings.SplitN(s, ".", 3)
	for i, p := range parts {
		end := 0
		for end < len(p) && p[end] >= '0' && p[end] <= '9' {
			end++
		}
		if end == 0 {
			if i == 0 {
				return v, fmt.Errorf("bad version %q", s)
			}
			break
		}
		v[i], _ = strconv.Atoi(p[:end])
		if end < len(p) {
			break
		}
	}
	return v, nil
}
