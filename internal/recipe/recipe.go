// Package recipe 是配方库（DESIGN §9.4）：常见排查场景的现成 ProbeSpec，按名字或关键词使用。
//
// 配方是一个 YAML 文件（recipes/*.yaml，编进二进制）：
//
//	apiVersion: ufg/v1
//	kind: Recipe
//	name: fsync-latency
//	summary: 哪条代码路径的 fsync 慢
//	keywords: [fsync, 刷盘, ...]
//	requires: {kernel: "5.5"}
//	params:
//	  min: {type: duration, default: 1ms, help: 只统计不短于它的调用}
//	spec: |                # ProbeSpec 模板（文本），{{ .min }} 等在解析前代入
//	  probes: [...]
//	  filter: {min: {{ .min }}}
//
// 或者 builtin: offcpu，指向内置火焰图（没有 spec 与参数）。
// pid / tid / comm、栈类型等由 record 的通用参数给出，不作为配方参数。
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

// Recipe 是一个配方。
type Recipe struct {
	APIVersion  string           `yaml:"apiVersion"`
	Kind        string           `yaml:"kind"`
	Name        string           `yaml:"name"`
	Summary     string           `yaml:"summary"`
	Description string           `yaml:"description,omitempty"` // 读图方法、局限
	Keywords    []string         `yaml:"keywords"`
	Requires    Requires         `yaml:"requires,omitempty"`
	Params      map[string]Param `yaml:"params,omitempty"`
	Builtin     string           `yaml:"builtin,omitempty"` // 内置火焰图类型
	Spec        string           `yaml:"spec,omitempty"`    // ProbeSpec 模板（不含 apiVersion、name）

	tmpl *template.Template
}

// Requires 是配方对运行环境的要求。tracepoint、内核函数是否存在由 spec 检查（spec.Env.Check）负责。
type Requires struct {
	Kernel string `yaml:"kernel,omitempty"` // 最低内核版本，如 "5.5"
	Note   string `yaml:"note,omitempty"`   // 其他条件的说明（如硬件计数器、systemtap-sdt）
}

// Param 是配方参数。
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

// 字符串参数只允许这些字符：它们被代入 YAML 文本，不能借此改动 spec 的结构
// （引号、换行、#、{}、[]、逗号等都不允许）。足够写库名、路径、线程名。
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

// Parse 解析并检查一个配方（不代入参数）。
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
		// 用默认参数代入一次，确保模板和 spec 本身都合法。
		if _, err := r.Instantiate(nil); err != nil {
			return nil, err
		}
	}
	return &r, nil
}

// parse 按类型检查参数值，返回代入模板的文本。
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

// All 返回全部配方，按名字排序。
func All() []*Recipe { return all }

// Get 按名字查找配方；找不到时的错误附带相近的名字。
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

// ParseSet 解析 --set 的 k=v[,k=v...]，可以重复给出。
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

// Values 返回代入的参数值：默认值，被 set 覆盖。未知参数、类型不对时报错。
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

// ParamNames 返回参数名，排序。
func (r *Recipe) ParamNames() []string {
	var out []string
	for n := range r.Params {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// SpecYAML 返回代入参数后的 spec 文本（完整的 ProbeSpec，可以另存后用 -f 运行）。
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

// Instantiate 代入参数并解析、校验得到 ProbeSpec。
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

// CheckKernel 检查内核版本是否满足 requires.kernel；release 是 uname -r 的输出。
func (r *Recipe) CheckKernel(release string) error {
	if r.Requires.Kernel == "" {
		return nil
	}
	want, _ := parseVersion(r.Requires.Kernel)
	have, err := parseVersion(release)
	if err != nil {
		return nil // 认不出的版本号不拦截，交给挂载时报错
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

// parseVersion 解析 "5.15"、"6.8.0-149-generic" 这样的版本号的前三段。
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
