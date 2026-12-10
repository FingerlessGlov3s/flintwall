package schema

import "encoding/json"

// FieldDiff is one field's change.
type FieldDiff struct {
	Name   string `json:"name"`
	Old    Value  `json:"old"`
	New    Value  `json:"new"`
	Impact Impact `json:"impact"`
}

// RowDiff is one row's change.
type RowDiff struct {
	Path   string      `json:"path"`
	ID     string      `json:"id"`
	Name   string      `json:"name,omitempty"`
	Op     string      `json:"op"` // add, update, remove
	Moved  bool        `json:"moved,omitempty"`
	Fields []FieldDiff `json:"fields,omitempty"`
	Impact Impact      `json:"impact"`
	// Withheld marks a row of a candidate's own diff on a path its reader can't read: the change is
	// shown, its name and values are not (A-2895).
	Withheld bool `json:"withheld,omitempty"`
}

// Diff compares two configs, row by row and field by field. Impact is the largest
// declared impact among fields whose effective value changes: a field moving from
// unset to its own default is a stored difference that disturbs nothing.
func Diff(reg *Registry, a, b *Config) []RowDiff {
	var out []RowDiff
	seen := map[string]bool{}
	for _, p := range append(a.Paths(), b.Paths()...) {
		seen[p] = true
	}
	for _, p := range reg.Paths() {
		if !seen[p] {
			continue
		}
		o := reg.Object(p)
		if o.Kind == Singleton {
			// A singleton always exists: a stored row is just the one with something
			// set, so appearing or going is an update, with its fields' real impact.
			old, ok := a.Row(p, SingletonID)
			if !ok {
				old = NewRow(SingletonID, "")
			}
			nu, ok := b.Row(p, SingletonID)
			if !ok {
				nu = NewRow(SingletonID, "")
			}
			if !old.Equal(nu) {
				fields := fieldDiffs(o, old, nu)
				out = append(out, RowDiff{Path: p, ID: SingletonID, Op: "update", Fields: fields, Impact: maxImpact(fields)})
			}
			continue
		}
		for _, old := range a.Rows(p) {
			nu, ok := b.Row(p, old.ID)
			if !ok {
				out = append(out, RowDiff{Path: p, ID: old.ID, Name: rowName(o, old), Op: "remove",
					Fields: fieldDiffs(o, old, NewRow(old.ID, "")), Impact: removeImpact(o)})
				continue
			}
			if old.Equal(nu) {
				continue
			}
			fields := fieldDiffs(o, old, nu)
			out = append(out, RowDiff{Path: p, ID: old.ID, Name: rowName(o, nu), Op: "update",
				Moved: old.Pos != nu.Pos, Fields: fields, Impact: maxImpact(fields)})
		}
		for _, nu := range b.Rows(p) {
			if _, ok := a.Row(p, nu.ID); !ok {
				out = append(out, RowDiff{Path: p, ID: nu.ID, Name: rowName(o, nu), Op: "add",
					Fields: fieldDiffs(o, NewRow(nu.ID, ""), nu), Impact: Live})
			}
		}
	}
	return out
}

func maxImpact(fields []FieldDiff) Impact {
	impact := Live
	for _, f := range fields {
		if f.Impact > impact {
			impact = f.Impact
		}
	}
	return impact
}

// removeImpact is the largest impact any of the row's fields declares: removing a
// thing disturbs at least what changing any part of it would.
func removeImpact(o *Object) Impact {
	impact := Live
	for i := range o.Fields {
		if o.Fields[i].Impact > impact {
			impact = o.Fields[i].Impact
		}
	}
	return impact
}

func rowName(o *Object, r Row) string {
	if o.Key == "" {
		return ""
	}
	return r.Get(o.Key).Str()
}

func fieldDiffs(o *Object, a, b Row) []FieldDiff {
	var out []FieldDiff
	for i := range o.Fields {
		f := &o.Fields[i]
		va, vb := a.Get(f.Name), b.Get(f.Name)
		if va == vb {
			continue
		}
		fd := FieldDiff{Name: f.Name, Old: va, New: vb, Impact: f.Impact}
		ea, eb := va, vb
		if ea.IsZero() {
			ea = f.def
		}
		if eb.IsZero() {
			eb = f.def
		}
		if ea == eb {
			fd.Impact = Live
		}
		out = append(out, fd)
	}
	return out
}

// DecodeStoredDiff reads a diff from a commit record. It's for showing history, so
// values aren't put back through their types: an old record must stay readable after
// a schema change, and nothing can use these values to change config.
func DecodeStoredDiff(data []byte, out *[]RowDiff) error {
	var rows []struct {
		Path   string `json:"path"`
		ID     string `json:"id"`
		Name   string `json:"name"`
		Op     string `json:"op"`
		Moved  bool   `json:"moved"`
		Impact Impact `json:"impact"`
		Fields []struct {
			Name   string          `json:"name"`
			Old    json.RawMessage `json:"old"`
			New    json.RawMessage `json:"new"`
			Impact Impact          `json:"impact"`
		} `json:"fields"`
	}
	if err := json.Unmarshal(data, &rows); err != nil {
		return err
	}
	res := make([]RowDiff, 0, len(rows))
	for _, r := range rows {
		d := RowDiff{Path: r.Path, ID: r.ID, Name: r.Name, Op: r.Op, Moved: r.Moved, Impact: r.Impact}
		for _, f := range r.Fields {
			d.Fields = append(d.Fields, FieldDiff{Name: f.Name, Old: storedValue(f.Old), New: storedValue(f.New), Impact: f.Impact})
		}
		res = append(res, d)
	}
	*out = res
	return nil
}

func storedValue(raw json.RawMessage) Value {
	if len(raw) == 0 || string(raw) == "null" {
		return Value{}
	}
	return Value{string(raw)}
}
