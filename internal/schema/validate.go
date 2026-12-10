package schema

import (
	"fmt"
	"slices"
	"strings"
)

// RowCheck is what an object's Validate function sees.
type RowCheck struct {
	Config *Config
	// Registry is every object type, for rules that read another object's defaults.
	Registry *Registry
	Object   *Object
	Row      Row
	// IDs are the numbers the allocator has given, when the caller has them: a rule that has to know
	// what a row's "auto" came to reads them. Nil from a caller with none.
	IDs map[PoolName]map[string]uint32
	out *[]Problem
}

// Get returns a field with its default applied.
func (c *RowCheck) Get(name string) Value {
	if v := c.Row.Get(name); !v.IsZero() {
		return v
	}
	if f := c.Object.Field(name); f != nil {
		return f.def
	}
	return Value{}
}

// Error reports a blocking problem on a field.
func (c *RowCheck) Error(code, field, rule, msg string) {
	*c.out = append(*c.out, Problem{Severity: SevError, Code: code, Path: c.Object.Path, ID: c.Row.ID,
		Field: field, Rule: rule, Message: msg})
}

// Notice reports something the preview shows that blocks nothing, such as advice.
func (c *RowCheck) Notice(code, field, rule, msg string) {
	*c.out = append(*c.out, Problem{Severity: SevNotice, Code: code, Path: c.Object.Path, ID: c.Row.ID,
		Field: field, Rule: rule, Message: msg})
}

// Warn reports a problem that needs an explicit acknowledge.
func (c *RowCheck) Warn(code, field, rule, msg string) {
	*c.out = append(*c.out, Problem{Severity: SevWarning, Code: code, Path: c.Object.Path, ID: c.Row.ID,
		Field: field, Rule: rule, Message: msg})
}

// LintCheck is what a whole-config rule sees.
type LintCheck struct {
	Registry *Registry
	Config   *Config
	Previous *Config
	// Source is the address of the session making the commit, for rules that
	// simulate its connection. Empty on the local socket.
	Source string
	// IDs are the allocator's numbers when the caller has them (see RowCheck.IDs).
	IDs map[PoolName]map[string]uint32
	// Managed is the managed layer under Config when the caller has it: the rows an addon publishes and
	// the fields it holds, which are in the kernel though no config row says so (N5). Nil when not given.
	Managed *Layer
	out     *[]Problem
}

// EffectiveRows are a path's configured rows with the managed layer's fields over them, and the rows the
// layer publishes, so a rule sees what the kernel will have.
func (c *LintCheck) EffectiveRows(path string) []Row {
	rows := c.Config.Rows(path)
	if c.Managed == nil {
		return rows
	}
	out := make([]Row, 0, len(rows))
	for _, r := range rows {
		for name, lv := range c.Managed.Fields[RowKey{path, r.ID}] {
			r = r.With(name, lv.Value)
		}
		out = append(out, r)
	}
	for k, r := range c.Managed.Rows {
		if k.Path == path {
			out = append(out, r)
		}
	}
	return out
}

// Error reports a blocking problem.
func (c *LintCheck) Error(p Problem) {
	p.Severity = SevError
	*c.out = append(*c.out, p)
}

// Warn reports a problem that needs an explicit acknowledge.
func (c *LintCheck) Warn(p Problem) {
	p.Severity = SevWarning
	*c.out = append(*c.out, p)
}

// ValidateRows runs step 2 of the pipeline: types, ranges, required fields, field
// conditions and per-object rules, for every row.
func ValidateRows(reg *Registry, c *Config) []Problem { return ValidateRowsIDs(reg, c, nil) }

// ValidateRowsIDs is ValidateRows for a caller that has the allocator's numbers.
func ValidateRowsIDs(reg *Registry, c *Config, ids map[PoolName]map[string]uint32) []Problem {
	var out []Problem
	for _, path := range c.Paths() {
		o := reg.Object(path)
		if o == nil && reg.Carried(path) {
			continue // an addon the core could not load: its rows are kept, and nothing checks them
		}
		if o == nil {
			out = append(out, Problem{Severity: SevError, Code: "E-UNKNOWN", Path: path, Rule: "unknown-object",
				Message: "no such object type"})
			continue
		}
		for _, r := range c.Rows(path) {
			out = append(out, validateRow(reg, c, o, r, ids)...)
		}
	}
	// A singleton with no row still has required fields and rules.
	for _, path := range reg.Paths() {
		o := reg.Object(path)
		if o.Kind != Singleton {
			continue
		}
		if _, ok := c.Row(path, SingletonID); !ok {
			out = append(out, validateRow(reg, c, o, NewRow(SingletonID, ""), ids)...)
		}
	}
	sortProblems(out)
	return out
}

func validateRow(reg *Registry, c *Config, o *Object, r Row, ids map[PoolName]map[string]uint32) []Problem {
	var out []Problem
	for i := range o.Fields {
		f := &o.Fields[i]
		v := r.Get(f.Name)
		if f.Required && v.IsZero() {
			out = append(out, Problem{Severity: SevError, Code: "E-REQUIRED", Path: o.Path, ID: r.ID, Field: f.Name,
				Rule: "required", Message: "must be set"})
		}
		if !v.IsZero() && len(f.OptionWhen) > 0 {
			out = append(out, optionProblems(o, r, f, v)...)
		}
		if v.IsZero() || (f.When == nil && len(f.WhenAll) == 0) {
			continue
		}
		for _, w := range f.Conditions() {
			cond := r.Get(w.Field)
			if cond.IsZero() {
				cond = o.Field(w.Field).def
			}
			if !w.Own && !w.holds(cond) {
				out = append(out, Problem{Severity: SevError, Code: "E-WHEN", Path: o.Path, ID: r.ID, Field: f.Name,
					Rule: "when", Message: fmt.Sprintf("has no effect unless %s, so it can't be set", w.describe())})
				break
			}
		}
	}
	if o.Validate != nil {
		o.Validate(&RowCheck{Config: c, Object: o, Row: r, Registry: reg, IDs: ids, out: &out})
	}
	return out
}

// optionProblems is E-WHEN for a value of the field whose value condition does not hold, unless the object's
// Validate refuses it with a code of its own (Own) (A-4500). A list is checked item by item.
func optionProblems(o *Object, r Row, f *Field, v Value) []Problem {
	items := []Value{v}
	if _, ok := f.Type.(ListType); ok {
		items = v.Items()
	}
	var out []Problem
	for _, it := range items {
		for i := range f.OptionWhen {
			ow := &f.OptionWhen[i]
			if ow.When.Own || ow.Value != it.Str() {
				continue
			}
			c := r.Get(ow.When.Field)
			if c.IsZero() {
				c = o.Field(ow.When.Field).def
			}
			if ow.When.holds(c) {
				continue
			}
			out = append(out, Problem{Severity: SevError, Code: "E-WHEN", Path: o.Path, ID: r.ID, Field: f.Name,
				Rule: "when", Message: fmt.Sprintf("%s is only for rows where %s", ow.Value, ow.When.describe())})
			break
		}
	}
	return out
}

func showValues(vs []Value) string {
	s := make([]string, len(vs))
	for i, v := range vs {
		s[i] = v.String()
	}
	return strings.Join(s, " or ")
}

// ValidateConfig runs step 3 of the pipeline: rules across objects.
func ValidateConfig(reg *Registry, c, previous *Config, source string) []Problem {
	return ValidateConfigIDs(reg, c, previous, source, nil)
}

// ValidateConfigIDs is ValidateConfig for a caller that has the allocator's numbers.
func ValidateConfigIDs(reg *Registry, c, previous *Config, source string, ids map[PoolName]map[string]uint32) []Problem {
	return ValidateConfigLayer(reg, c, previous, source, ids, nil)
}

// ValidateConfigLayer is ValidateConfigIDs for a caller that also has the managed layer under c.
func ValidateConfigLayer(reg *Registry, c, previous *Config, source string, ids map[PoolName]map[string]uint32, managed *Layer) []Problem {
	var out []Problem
	out = append(out, checkUnique(reg, c)...)
	out = append(out, checkRefs(reg, c)...)
	for _, lint := range reg.lints {
		lint(&LintCheck{Registry: reg, Config: c, Previous: previous, Source: source, IDs: ids, Managed: managed, out: &out})
	}
	sortProblems(out)
	return out
}

func checkUnique(reg *Registry, c *Config) []Problem {
	var out []Problem
	for _, path := range c.Paths() {
		o := reg.Object(path)
		if o == nil || o.Key == "" {
			continue
		}
		seen := map[Value]string{}
		for _, r := range c.Rows(path) {
			k := r.Get(o.Key)
			if k.IsZero() {
				continue // reported as missing already
			}
			if first, dup := seen[k]; dup {
				out = append(out, Problem{Severity: SevError, Code: "E-UNIQUE", Path: path, ID: r.ID, Field: o.Key,
					Rule: "unique", Shown: o.Key + "=" + k.Str(), Message: "already used by row " + first})
				continue
			}
			seen[k] = r.ID
		}
	}
	return out
}

func refTarget(t Type) (string, bool) {
	if l, ok := t.(ListType); ok {
		t = l.Elem
	}
	if o, ok := t.(OrType); ok {
		t = o.Elem
	}
	if r, ok := t.(RefType); ok {
		return r.Path, true
	}
	return "", false
}

// Referrer is a field that refers to a row.
type Referrer struct {
	Path  string
	ID    string
	Field string
}

func (r Referrer) String() string { return r.Path + " " + r.ID + " " + r.Field }

func refIDs(t Type, v Value) []string {
	if o, ok := t.(OrType); ok && slices.Contains(o.Words, v.Str()) {
		return nil // a word, such as a built-in table, names no row
	}
	if _, ok := t.(ListType); ok {
		items := v.Items()
		out := make([]string, len(items))
		for i, it := range items {
			out[i] = it.Str()
		}
		return out
	}
	return []string{v.Str()}
}

// Referrers lists everything in c that refers to a row. A row can't be removed
// while this is non-empty.
func Referrers(reg *Registry, c *Config, path, id string) []Referrer {
	var out []Referrer
	for _, p := range reg.Paths() {
		o := reg.Object(p)
		for i := range o.Fields {
			f := &o.Fields[i]
			target, ok := refTarget(f.Type)
			if !ok || target != path {
				continue
			}
			for _, r := range c.Rows(p) {
				if v := r.Get(f.Name); !v.IsZero() && slices.Contains(refIDs(f.Type, v), id) {
					out = append(out, Referrer{Path: p, ID: r.ID, Field: f.Name})
				}
			}
		}
	}
	return out
}

// checkRefs reports references to rows that don't exist. This catches a merge in
// which one session removed a row while another started referring to it, as well
// as a rollback to a config whose targets are gone.
func checkRefs(reg *Registry, c *Config) []Problem {
	var out []Problem
	for _, path := range c.Paths() {
		o := reg.Object(path)
		if o == nil {
			continue
		}
		for i := range o.Fields {
			f := &o.Fields[i]
			target, ok := refTarget(f.Type)
			if !ok {
				continue
			}
			for _, r := range c.Rows(path) {
				v := r.Get(f.Name)
				if v.IsZero() {
					continue
				}
				for _, id := range refIDs(f.Type, v) {
					if _, ok := c.Row(target, id); !ok {
						out = append(out, Problem{Severity: SevError, Code: "E-REF", Path: path, ID: r.ID, Field: f.Name,
							Rule: "reference", Message: fmt.Sprintf("refers to %s %s, which doesn't exist", target, id)})
					}
				}
			}
		}
	}
	return out
}

// FindRow resolves a selector: a permanent id, or a row's key such as its name. A
// singleton needs no selector.
func FindRow(o *Object, c *Config, selector string) (Row, bool) {
	if o.Kind == Singleton {
		if selector != "" && selector != SingletonID {
			return Row{}, false
		}
		r, ok := c.Row(o.Path, SingletonID)
		if !ok {
			return NewRow(SingletonID, ""), true
		}
		return r, true
	}
	if r, ok := c.Row(o.Path, selector); ok {
		return r, true
	}
	if o.Key == "" {
		return Row{}, false
	}
	key := o.Field(o.Key)
	want, err := key.Type.Normalize(selector)
	if err != nil {
		return Row{}, false
	}
	return c.RowByKey(o.Path, o.Key, want)
}
