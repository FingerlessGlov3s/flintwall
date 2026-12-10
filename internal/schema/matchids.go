package schema

import "sort"

// MatchIDs is file with each row that stands for one of box's under another id given box's id, and every
// reference in file to such a row rewritten to box's id (A-5748). A JSON import or a backup restore brings the
// ids of the box that wrote the file, which differ from this box's for a row deleted and made again, or for
// another install; a row matched by id only would be removed and added, and everything a reconciler keeps by
// row id (interfaces, tunnels, daemons, kernel numbers) would go with it. Matched, the import is a change of
// the row's fields, as the text import already is (A-127), and a re-import is an empty diff.
//
// A row whose id box has at the same path keeps it: it is that row, renamed or not. Any other row of a keyed
// collection takes the id of box's row with the same key, and a keyless row the id of box's row with exactly
// the same fields, once its references are rewritten. Each of box's rows is taken at most once. A key or a
// content that holds a reference is compared after that reference is rewritten, so the rows are matched in
// passes until a pass matches nothing more. A row whose immutable fields differ from box's row of its key is
// another object and keeps its own id: it is removed and added, as a direct edit would need. Singletons, rows
// of a path the registry does not know (a carried addon's) and a row with no match are left as they are.
func MatchIDs(reg *Registry, file, box *Config) *Config {
	type pending struct {
		path string
		row  Row
	}
	mapped := map[string]map[string]string{} // path, file id, box id
	taken := map[string]map[string]bool{}    // path, box id
	var todo []pending
	for _, path := range file.Paths() {
		o := reg.Object(path)
		if o == nil || o.Kind == Singleton {
			continue
		}
		taken[path] = map[string]bool{}
		for _, r := range file.sortedRows(path) {
			if _, ok := box.Row(path, r.ID); ok {
				taken[path][r.ID] = true
				continue
			}
			todo = append(todo, pending{path, r})
		}
	}
	if len(todo) == 0 {
		return file
	}
	resolve := func(target, id string) string {
		if to, ok := mapped[target][id]; ok {
			return to
		}
		return id
	}
	// Box's keyless rows by their content, built once per path: ids in Rows order, each taken off as matched.
	content := map[string]map[string][]string{}
	byContent := func(path string, o *Object, r Row) string {
		idx := content[path]
		if idx == nil {
			idx = map[string][]string{}
			for _, br := range box.sortedRows(path) {
				if !taken[path][br.ID] {
					d := rowDigest(o, br)
					idx[d] = append(idx[d], br.ID)
				}
			}
			content[path] = idx
		}
		d := rowDigest(o, r)
		for len(idx[d]) > 0 {
			id := idx[d][0]
			idx[d] = idx[d][1:]
			if !taken[path][id] {
				return id
			}
		}
		return ""
	}
	for progress := true; progress && len(todo) > 0; {
		progress = false
		left := todo[:0]
		for _, p := range todo {
			o := reg.Object(p.path)
			r := rewriteRefs(o, p.row, resolve)
			match := ""
			if o.Key != "" {
				if k := r.Get(o.Key); !k.IsZero() {
					if br, ok := box.RowByKey(p.path, o.Key, k); ok && !taken[p.path][br.ID] && !immutableDiffers(o, r, br) {
						match = br.ID
					}
				}
			} else {
				match = byContent(p.path, o, r)
			}
			if match == "" {
				left = append(left, p)
				continue
			}
			if mapped[p.path] == nil {
				mapped[p.path] = map[string]string{}
			}
			mapped[p.path][p.row.ID] = match
			taken[p.path][match] = true
			progress = true
		}
		todo = left
	}
	if len(mapped) == 0 {
		return file
	}
	b := EmptyConfig().Edit()
	for _, path := range file.Paths() {
		o := reg.Object(path)
		for _, r := range file.sortedRows(path) {
			if o != nil {
				r = rewriteRefs(o, r, resolve)
				r.ID = resolve(path, r.ID)
			}
			b.Put(path, r)
		}
	}
	return b.Done()
}

// rewriteRefs is r with each reference resolve changes rewritten: a field of a reference type, a list of
// them, or either with words, a word left alone.
func rewriteRefs(o *Object, r Row, resolve func(target, id string) string) Row {
	out := r
	for i := range o.Fields {
		f := &o.Fields[i]
		target, ok := refTarget(f.Type)
		if !ok {
			continue
		}
		v := r.Get(f.Name)
		if v.IsZero() {
			continue
		}
		if _, isList := listOf(f.Type); isList {
			items := v.Items()
			changed := false
			for j, it := range items {
				if to := resolve(target, it.Str()); to != it.Str() {
					items[j], changed = strValue(to), true
				}
			}
			if changed {
				out = out.With(f.Name, listValue(items))
			}
			continue
		}
		if to := resolve(target, v.Str()); to != v.Str() {
			out = out.With(f.Name, strValue(to))
		}
	}
	return out
}

// listOf says whether a type is a list, under a choice of words or not.
func listOf(t Type) (ListType, bool) {
	if o, ok := t.(OrType); ok {
		t = o.Elem
	}
	l, ok := t.(ListType)
	return l, ok
}

// immutableDiffers says whether two rows differ in a field that can only be set when a row is added.
func immutableDiffers(o *Object, a, b Row) bool {
	for i := range o.Fields {
		if f := &o.Fields[i]; f.Immutable && a.Get(f.Name) != b.Get(f.Name) {
			return true
		}
	}
	return false
}

// rowDigest is a row's fields as one string, equal exactly when the fields are. A field stored at its default
// is the same as one not stored.
func rowDigest(o *Object, r Row) string {
	names := make([]string, 0, len(r.fields))
	for n, v := range r.fields {
		if f := o.Field(n); f != nil && !f.KeepDefault && !f.DefaultValue().IsZero() && v == f.DefaultValue() {
			continue
		}
		names = append(names, n)
	}
	sort.Strings(names)
	var s []byte
	for _, n := range names {
		s = append(s, n...)
		s = append(s, 0)
		s = append(s, r.fields[n].raw...)
		s = append(s, 0)
	}
	return string(s)
}
