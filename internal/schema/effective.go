package schema

import "slices"

// Provenance says which layer a value came from.
type Provenance string

const (
	FromConfig  Provenance = "config"
	FromDefault Provenance = "default"
)

// FromManaged is the provenance of a value owned through the managed layer.
func FromManaged(owner string) Provenance { return Provenance("managed:" + owner) }

// FromDynamic is the provenance of a value a subsystem produced at runtime.
func FromDynamic(owner string) Provenance { return Provenance("dynamic:" + owner) }

// RowKey names one row.
type RowKey struct {
	Path string
	ID   string
}

// Layer holds the values one layer sets over the config. Rows it publishes itself
// are listed in Rows, so they appear beside configured ones.
type Layer struct {
	Fields map[RowKey]map[string]LayerValue
	Rows   map[RowKey]Row
	// RowOwners says who published each row in Rows.
	RowOwners map[RowKey]string
}

// LayerValue is a value and who set it.
type LayerValue struct {
	Value Value
	Owner string
}

// Effective is the input to compile: running config plus managed and dynamic
// state, which is what the kernel should end up looking like. Immutable, so
// compilers are pure functions of it.
type Effective struct {
	Registry *Registry
	Config   *Config
	Managed  Layer
	Dynamic  Layer
	// IDs holds each row's permanent numbers from the identity allocator. They're
	// decided before compile, so compile stays pure.
	IDs map[PoolName]map[string]uint32
	// Running says this build is the config the box runs, or the one a commit is applying now (A-3940,
	// A-4000). Only the engine sets it: for a reconcile pass, boot, a restore, and the compile of a commit
	// that is not a dry run. A dry run, a lockout or stale-address check, an effective view, an action's
	// candidate and every build made outside the engine leave it false. A subsystem keeps nothing from a
	// build, and acts on nothing, unless it is set: what a loop, a timer, a hook, status or an action
	// reads between passes comes from the running config's build alone.
	Running bool
}

// EffRow is a row as compile and the effective API view see it.
type EffRow struct {
	ID    string
	Pos   string
	Owner string // who published this row. Empty for a configured row
	key   RowKey
	row   Row
	eff   *Effective
	obj   *Object
}

// Rows returns a path's rows: configured and published. Disabled rows are included
// with their effective disabled value, as subsystems must see them to remove
// what they already applied.
func (e *Effective) Rows(path string) []EffRow {
	o := e.Registry.Object(path)
	if o == nil {
		return nil
	}
	if o.Kind == Singleton {
		r, ok := e.Config.Row(path, SingletonID)
		if !ok {
			r = NewRow(SingletonID, "")
		}
		return []EffRow{{ID: SingletonID, key: RowKey{path, SingletonID}, row: r, eff: e, obj: o}}
	}
	cfg := e.Config.sortedRows(path)
	out := make([]EffRow, 0, len(cfg))
	for _, r := range cfg {
		out = append(out, EffRow{ID: r.ID, Pos: r.Pos, key: RowKey{path, r.ID}, row: r, eff: e, obj: o})
	}
	for _, l := range []*Layer{&e.Managed, &e.Dynamic} {
		for k, r := range l.Rows {
			if k.Path == path {
				out = append(out, EffRow{ID: r.ID, Pos: r.Pos, Owner: l.RowOwners[k], key: k, row: r, eff: e, obj: o})
			}
		}
	}
	if len(out) == len(cfg) {
		return out // the config's rows alone, already in order
	}
	slices.SortFunc(out, func(a, b EffRow) int {
		switch {
		case a.Pos < b.Pos:
			return -1
		case a.Pos > b.Pos:
			return 1
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		}
		return 0
	})
	return out
}

// RowBySelector finds a row the way a request names it: by its id, or, for an object with a key, by the key's value.
// It reaches the rows a layer holds that no config row matches, such as an addon's route, which a list names by its
// key (A-5160).
func (e *Effective) RowBySelector(path, selector string) (EffRow, bool) {
	if r, ok := e.Row(path, selector); ok {
		return r, true
	}
	o := e.Registry.Object(path)
	if o == nil || o.Key == "" {
		return EffRow{}, false
	}
	for _, r := range e.Rows(path) {
		if r.Get(o.Key).Str() == selector {
			return r, true
		}
	}
	return EffRow{}, false
}

// Row returns one row of a path: the first with the id in Rows order. It looks the id
// up rather than listing and sorting the path.
func (e *Effective) Row(path, id string) (EffRow, bool) {
	o := e.Registry.Object(path)
	if o == nil || o.Kind == Singleton {
		for _, r := range e.Rows(path) {
			if r.ID == id {
				return r, true
			}
		}
		return EffRow{}, false
	}
	var best EffRow
	found := false
	if r, ok := e.Config.Row(path, id); ok {
		best, found = EffRow{ID: r.ID, Pos: r.Pos, key: RowKey{path, r.ID}, row: r, eff: e, obj: o}, true
	}
	for _, l := range []*Layer{&e.Managed, &e.Dynamic} {
		for k, r := range l.Rows {
			if k.Path == path && r.ID == id && (!found || r.Pos < best.Pos) {
				best, found = EffRow{ID: r.ID, Pos: r.Pos, Owner: l.RowOwners[k], key: k, row: r, eff: e, obj: o}, true
			}
		}
	}
	return best, found
}

// Get returns a field's effective value.
func (r EffRow) Get(name string) Value {
	v, _ := r.Lookup(name)
	return v
}

// Lookup returns a field's effective value and where it came from. A dynamic value
// beats a managed one, and managed beats config: a PPP address is whatever the
// session negotiated, and a trigger's hold wins over what's configured.
func (r EffRow) Lookup(name string) (Value, Provenance) {
	if lv, ok := r.eff.Dynamic.Fields[r.key][name]; ok {
		return lv.Value, FromDynamic(lv.Owner)
	}
	if lv, ok := r.eff.Managed.Fields[r.key][name]; ok {
		return lv.Value, FromManaged(lv.Owner)
	}
	if v := r.row.Get(name); !v.IsZero() {
		if r.Owner != "" {
			return v, FromManaged(r.Owner)
		}
		return v, FromConfig
	}
	if f := r.obj.Field(name); f != nil {
		return f.def, FromDefault
	}
	return Value{}, FromDefault
}

// WithoutDynamic is a field's value as it is without the dynamic layer's: the managed layer's, the
// config's, or the default. A reader that has to fall back from a value the network supplied needs
// what the operator's own config says.
func (r EffRow) WithoutDynamic(name string) Value {
	if lv, ok := r.eff.Managed.Fields[r.key][name]; ok {
		return lv.Value
	}
	if v := r.row.Get(name); !v.IsZero() {
		return v
	}
	if f := r.obj.Field(name); f != nil {
		return f.def
	}
	return Value{}
}

// ManagedOwners lists who holds a managed value on this row, sorted: the row's own owner if it was
// published, and each owner of a field's managed value. It's what "managed by" shows.
func (r EffRow) ManagedOwners() []string {
	seen := map[string]bool{}
	if r.Owner != "" {
		seen[r.Owner] = true
	}
	for _, lv := range r.eff.Managed.Fields[r.key] {
		seen[lv.Owner] = true
	}
	out := make([]string, 0, len(seen))
	for o := range seen {
		out = append(out, o)
	}
	slices.Sort(out)
	return out
}

// Enabled reports the row's effective state.
func (r EffRow) Enabled() bool { return !r.Get("disabled").Bool() }

// ID returns a row's number from an identity pool.
func (e *Effective) ID(pool PoolName, rowID string) (uint32, bool) {
	n, ok := e.IDs[pool][rowID]
	return n, ok
}

// Effective returns what the row belongs to, for status that has to look at other rows.
func (r EffRow) Effective() *Effective { return r.eff }

// Path returns the object path a row belongs to.
func (r EffRow) Path() string { return r.key.Path }

// HeldConfig is the config with what the managed and dynamic layers decide about whether a row is
// on: a row's effective `disabled` (a trigger's hold wins over the configured value) and the
// rows an addon published. A reader that works on a plain config, such as the simulator and the
// lockout check, reads the box as the compiler does through it. With nothing held or published it
// returns the config itself.
func (e *Effective) HeldConfig() *Config {
	var b *Builder
	edit := func() *Builder {
		if b == nil {
			b = e.Config.Edit()
		}
		return b
	}
	for k, r := range e.Managed.Rows {
		edit().Put(k.Path, r)
	}
	for _, l := range []*Layer{&e.Managed, &e.Dynamic} {
		for k, fields := range l.Fields {
			_, ok := fields["disabled"]
			if !ok {
				continue
			}
			er, ok := e.Row(k.Path, k.ID)
			if !ok {
				continue
			}
			cur, ok := e.Config.Row(k.Path, k.ID)
			if !ok {
				continue // a published row carries its own field
			}
			edit().Put(k.Path, cur.With("disabled", er.Get("disabled")))
		}
	}
	if b == nil {
		return e.Config
	}
	return b.Done()
}
