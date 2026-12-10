package schema

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
)

// Migration turns a config document from one schema version to the next. It's a pure
// function, and a release that changes a default uses one to pin the old value on
// existing rows, so an upgrade doesn't change behaviour silently. Returning an error
// says it can't be done automatically, and why, which stops the update before reboot.
type Migration struct {
	From  int
	Apply func(objects map[string]any) error
}

// Migrate brings a document's objects up to version to. Every step must exist: a gap
// means this build can't read that config, and a version from the future is refused.
func Migrate(objects map[string]any, from, to int, migrations []Migration) error {
	if from > to {
		return fmt.Errorf("config is schema version %d, newer than this build's %d", from, to)
	}
	for v := from; v < to; v++ {
		i := slices.IndexFunc(migrations, func(m Migration) bool { return m.From == v })
		if i < 0 {
			return fmt.Errorf("no migration from schema version %d", v)
		}
		if err := migrations[i].Apply(objects); err != nil {
			return fmt.Errorf("migration from schema version %d: %w", v, err)
		}
	}
	return nil
}

// Migrations is every migration this build carries, oldest first (migrations.go; a schematest build
// adds one, so the rules about a newer or older schema can be tested before a real one exists).

// Row is one configured object. It holds only explicitly set fields (R-04), and
// it's immutable: With returns a changed copy, so a Config can be shared by readers
// while another commit builds its successor.
type Row struct {
	ID     string
	Pos    string // Ordered collections only
	fields map[string]Value
}

// NewRow returns a row with no fields set.
func NewRow(id, pos string) Row { return Row{ID: id, Pos: pos} }

// Get returns a stored field, or the zero Value if it isn't set.
func (r Row) Get(name string) Value { return r.fields[name] }

// Flag returns a stored yes/no, or def when none is stored. A Row holds only what was set, so a
// reader of a row that has not been through the effective view says the field's default itself.
func (r Row) Flag(name string, def bool) bool {
	v := r.fields[name]
	if v.IsZero() {
		return def
	}
	return v.Bool()
}

// Names returns the set fields, sorted.
func (r Row) Names() []string {
	out := make([]string, 0, len(r.fields))
	for n := range r.fields {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Empty reports whether no field is set.
func (r Row) Empty() bool { return len(r.fields) == 0 }

// With returns a copy with name set. A zero Value unsets it.
func (r Row) With(name string, v Value) Row {
	f := make(map[string]Value, len(r.fields)+1)
	for k, old := range r.fields {
		f[k] = old
	}
	if v.IsZero() {
		delete(f, name)
	} else {
		f[name] = v
	}
	r.fields = f
	return r
}

// WithPos returns a copy at another position.
func (r Row) WithPos(pos string) Row { r.Pos = pos; return r }

// Equal reports whether two rows hold the same id, position and fields.
func (r Row) Equal(o Row) bool {
	if r.ID != o.ID || r.Pos != o.Pos || len(r.fields) != len(o.fields) {
		return false
	}
	for k, v := range r.fields {
		if o.fields[k] != v {
			return false
		}
	}
	return true
}

// Config is the whole configuration at one revision. Immutable once built.
type Config struct {
	rows map[string]map[string]Row
	// sorted holds a path's rows in Rows order, filled on the path's first read (A-960). A Config is immutable once built, so an entry never goes stale. Edit hands
	// the entries to the copy and the builder drops a path's entry when it writes the
	// path, so a path a commit didn't touch isn't sorted again. The entries are shared:
	// nothing may change one, except an EditInPlace builder writing a path whose rows
	// the config owns, which changes it with the row (A-2801, rowindex.go).
	sorted *sync.Map // path -> *rowOrder
	// keys holds an index of a path's key, filled on the first lookup by key, and kept
	// and handed on as sorted is (A-2800).
	keys *sync.Map // path -> *keyIndex
	// derived holds what Derived built from this config, by its key. Nothing is handed on
	// to a copy, as a derived value may read any path.
	derived *sync.Map
}

// EmptyConfig returns a config with no rows: revision 0, a fresh box.
func EmptyConfig() *Config {
	return &Config{rows: map[string]map[string]Row{}, sorted: &sync.Map{}, keys: &sync.Map{}, derived: &sync.Map{}}
}

// Derived returns what build makes of c, building it on the first call with key and
// keeping it, as c doesn't change. It's for an index that every row of a path would
// otherwise rebuild, such as the leases by server, which made validation quadratic
// (A-960). key is a value of a type of the caller's package, so packages can't
// collide. The value is shared by every caller: nothing may change it.
func Derived[T any](c *Config, key any, build func(*Config) T) T {
	if c.derived == nil {
		return build(c)
	}
	if v, ok := c.derived.Load(key); ok {
		return v.(T)
	}
	v, _ := c.derived.LoadOrStore(key, build(c))
	return v.(T)
}

// Builder makes a changed copy of a Config. It copies only what it touches, so a
// commit that changes one row doesn't duplicate the whole tree.
type Builder struct {
	c      *Config
	copied map[string]bool
	// from is the config being changed, and touched the paths written, so Done can hand
	// on the sorted rows of every other path.
	from    *Config
	touched map[string]bool
}

// Edit starts a changed copy. Until Done the copy keeps nothing it reads, so a read
// between writes is always of the rows as they are.
func (c *Config) Edit() *Builder {
	n := &Config{rows: make(map[string]map[string]Row, len(c.rows))}
	for p, m := range c.rows {
		n.rows[p] = m
	}
	return &Builder{c: n, copied: map[string]bool{}, from: c, touched: map[string]bool{}}
}

// EditInPlace starts changing c itself rather than a copy. It is for a config that only its maker
// holds, such as a candidate's kept view between edits (A-2095), so one changed row costs that row
// and not a copy of its path's rows. owned is the paths whose rows c has its own copy of (Copied of
// the builder that made it, or of an earlier EditInPlace): any other path's rows are shared with the
// config c was made from, and are copied before the first write, as Edit does. owned is updated. A
// write drops everything derived. What is kept of the path, its order and key index, is changed with
// the row where c owns the path's rows, and otherwise dropped, as it may be shared (A-2801).
func (c *Config) EditInPlace(owned map[string]bool) *Builder {
	if owned == nil {
		owned = map[string]bool{}
	}
	return &Builder{c: c, copied: owned, from: c, touched: map[string]bool{}}
}

// Copied is the paths whose rows the builder copied, and its result therefore owns: what
// EditInPlace takes.
func (b *Builder) Copied() map[string]bool { return b.copied }

func (b *Builder) own(path string) map[string]Row {
	b.touched[path] = true
	if b.c.sorted != nil {
		// Changing a config that is done: EditInPlace. What was kept for a path whose rows are
		// shared may be shared too, so it is dropped; for a path the config owns, Put and Delete
		// change it with the row.
		b.c.derived.Clear()
		if !b.copied[path] {
			b.c.sorted.Delete(path)
			b.c.keys.Delete(path)
		}
	}
	if !b.copied[path] {
		m := make(map[string]Row, len(b.c.rows[path])+1)
		for id, r := range b.c.rows[path] {
			m[id] = r
		}
		b.c.rows[path] = m
		b.copied[path] = true
	}
	return b.c.rows[path]
}

// Put adds or replaces a row. An empty singleton row is dropped rather than
// stored, because a singleton with nothing set is the same as no row at all, and
// two spellings of one state would show up as a diff.
func (b *Builder) Put(path string, r Row) {
	if r.ID == SingletonID && r.Empty() {
		b.Delete(path, r.ID)
		return
	}
	m := b.own(path)
	old, had := m[r.ID]
	m[r.ID] = r
	b.rekeep(path, old, had, r, true)
}

// rekeep changes what an EditInPlace config keeps of a path it owns, for one row put or deleted.
func (b *Builder) rekeep(path string, old Row, had bool, r Row, put bool) {
	if b.c.sorted == nil {
		return // being built: nothing is kept until Done
	}
	if v, ok := b.c.sorted.Load(path); ok {
		o := v.(*rowOrder)
		switch {
		case had && put:
			o.replace(old, r)
		case had:
			o.remove(old)
		case put:
			o.insert(r)
		}
	}
	if v, ok := b.c.keys.Load(path); ok {
		x := v.(*keyIndex)
		if had {
			x.remove(old)
		}
		if put {
			x.add(r)
		}
	}
}

// Delete removes a row.
func (b *Builder) Delete(path, id string) {
	old, ok := b.c.rows[path][id]
	if !ok {
		return
	}
	m := b.own(path)
	delete(m, id)
	b.rekeep(path, old, true, Row{}, false)
	if len(m) == 0 {
		delete(b.c.rows, path)
		delete(b.copied, path)
	}
}

// Done returns the finished config. The builder must not be used after.
// The copy starts with the sorted rows and key index of each path the builder didn't write.
func (b *Builder) Done() *Config {
	if b.c.sorted != nil {
		return b.c // a second Done
	}
	b.c.sorted, b.c.keys, b.c.derived = &sync.Map{}, &sync.Map{}, &sync.Map{}
	for _, m := range [][2]*sync.Map{{b.from.sorted, b.c.sorted}, {b.from.keys, b.c.keys}} {
		if m[0] == nil {
			continue
		}
		m[0].Range(func(p, s any) bool {
			if !b.touched[p.(string)] {
				m[1].Store(p, s)
			}
			return true
		})
	}
	return b.c
}

// Row returns one row.
func (c *Config) Row(path, id string) (Row, bool) {
	r, ok := c.rows[path][id]
	return r, ok
}

// Rows returns a path's rows: by position for an ordered collection, otherwise by
// id, which for ULIDs is creation order. The position comes first with the id as
// tie-break, so an ordering is total however the keys were chosen.
//
// The slice is the caller's own, to sort or change. The sort is done once per path
// and kept, so a rule that reads a path for each row of another copies it rather than
// sorting it again.
func (c *Config) Rows(path string) []Row {
	s := c.sortedRows(path)
	out := make([]Row, len(s))
	copy(out, s)
	return out
}

// sortedRows is a path's rows in Rows order. The slice is shared: never change it.
func (c *Config) sortedRows(path string) []Row {
	if o := c.order(path); o != nil {
		return o.rows()
	}
	return sortRows(c.rows[path])
}

// compareRows is Rows order: position, then id.
func compareRows(a, b Row) int {
	if a.Pos != b.Pos {
		if a.Pos < b.Pos {
			return -1
		}
		return 1
	}
	if a.ID < b.ID {
		return -1
	}
	if a.ID > b.ID {
		return 1
	}
	return 0
}

// Paths returns the paths with at least one row, sorted.
func (c *Config) Paths() []string {
	out := make([]string, 0, len(c.rows))
	for p := range c.rows {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Equal reports whether two configs hold the same rows.
func (c *Config) Equal(o *Config) bool {
	if len(c.rows) != len(o.rows) {
		return false
	}
	for p, m := range c.rows {
		om := o.rows[p]
		if len(m) != len(om) {
			return false
		}
		for id, r := range m {
			or, ok := om[id]
			if !ok || !r.Equal(or) {
				return false
			}
		}
	}
	return true
}

// SecretRefs returns every secret reference in the config.
func (c *Config) SecretRefs(reg *Registry) []string {
	var out []string
	for p, m := range c.rows {
		o := reg.Object(p)
		if o == nil {
			// A carried row (an addon set aside, A-3503) has no object, so no field of it is known to be a
			// secret. Every value that has the form of a stored secret's reference is kept: keeping one
			// too many is safe, losing one destroys the owner's password (A-4070).
			for _, r := range m {
				for _, v := range r.fields {
					if s := v.Str(); ValidSecretRef(s) {
						out = append(out, s)
					}
				}
			}
			continue
		}
		for _, r := range m {
			for name, v := range r.fields {
				if f := o.Field(name); f != nil && f.Secret() && !ValidSecretName(v.Str()) {
					out = append(out, v.Str())
				}
			}
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// Snapshot is a config's stored form.
type Snapshot struct {
	SchemaVersion int                 `json:"schema-version"`
	Objects       map[string][]rowDoc `json:"objects"`
}

type rowDoc struct {
	ID     string           `json:"id"`
	Pos    string           `json:"pos,omitempty"`
	Fields map[string]Value `json:"fields"`
}

// Snapshot returns the stored form.
func (c *Config) Snapshot() Snapshot {
	s := Snapshot{SchemaVersion: Version, Objects: map[string][]rowDoc{}}
	for _, p := range c.Paths() {
		for _, r := range c.Rows(p) {
			f := make(map[string]Value, len(r.fields))
			for k, v := range r.fields {
				f[k] = v
			}
			s.Objects[p] = append(s.Objects[p], rowDoc{ID: r.ID, Pos: r.Pos, Fields: f})
		}
	}
	return s
}

// MarshalJSON writes a config's snapshot.
func (c *Config) MarshalJSON() ([]byte, error) { return json.Marshal(c.Snapshot()) }

// DecodeConfig parses a stored or imported config. Everything in it must be known
// to the schema: an unknown object or field is an error, not something to skip,
// on every path that reads a config (R-06).
//
// This is the box's own read: a stored revision, the replicated config, a snapshot of its dataset. It
// has no limit on the number of values (A-3163; a commit is refused when its result is over
// MaxStoredConfigBytes) and refuses a document over that size. A config that arrives from outside
// is read with DecodeConfigBody.
func DecodeConfig(reg *Registry, data []byte) (*Config, []Problem, error) {
	return decodeConfig(reg, data, DecodeStoredObject, true)
}

// DecodeConfigBody is DecodeConfig for a config that arrives in a request, an import or a backup
// file: held to the value count of MaxDecodeValues.
func DecodeConfigBody(reg *Registry, data []byte) (*Config, []Problem, error) {
	return decodeConfig(reg, data, DecodeStrictObject, false)
}

// DecodeConfigLimit is DecodeConfig for a config from a file that arrives in a request but is of the
// box's own export form (a backup file): the size bound of a stored config, and a count of values of
// the caller's choice.
func DecodeConfigLimit(reg *Registry, data []byte, maxValues int) (*Config, []Problem, error) {
	return decodeConfig(reg, data, func(b []byte) (map[string]any, error) { return DecodeStrictObjectLimit(b, maxValues) }, true)
}

func decodeConfig(reg *Registry, data []byte, decode func([]byte) (map[string]any, error), stored bool) (*Config, []Problem, error) {
	if stored && len(data) > MaxStoredConfigBytes {
		return nil, nil, fmt.Errorf("config: %d bytes is over the %d the core reads", len(data), MaxStoredConfigBytes)
	}
	doc, err := decode(data)
	if err != nil {
		return nil, nil, fmt.Errorf("config: %w", err)
	}
	for k := range doc {
		if k != "schema-version" && k != "objects" {
			return nil, []Problem{{Severity: SevError, Code: "E-UNKNOWN", Field: k, Rule: "unknown-field",
				Message: fmt.Sprintf("unknown key %q in config document", k)}}, nil
		}
	}
	ver, err := asInt(doc["schema-version"])
	if err != nil {
		return nil, nil, errors.New("config: schema-version must be a whole number")
	}
	objects, ok := doc["objects"].(map[string]any)
	if !ok {
		return nil, nil, errors.New("config: objects must be a JSON object")
	}
	// A retained commit or a backup can be older than this build. Reading one runs the
	// same pure migrations an update would, so a rollback across an upgrade means
	// what it says. The stored file is never changed.
	if err := Migrate(objects, int(ver), Version, Migrations); err != nil {
		return nil, nil, fmt.Errorf("config: %w", err)
	}
	b := EmptyConfig().Edit()
	var problems []Problem
	for path, rawRows := range objects {
		o := reg.Object(path)
		if o == nil && reg.Carried(path) {
			rows, ok := rawRows.([]any)
			if !ok {
				return nil, nil, fmt.Errorf("config: %s: rows must be a list", path)
			}
			for _, raw := range rows {
				r, err := carriedRow(raw)
				if err != nil {
					return nil, nil, fmt.Errorf("config: %s: %w", path, err)
				}
				b.Put(path, r)
			}
			continue
		}
		if o == nil {
			problems = append(problems, Problem{Severity: SevError, Code: "E-UNKNOWN", Path: path, Rule: "unknown-object",
				Message: "no such object type"})
			continue
		}
		if o.View {
			problems = append(problems, Problem{Severity: SevError, Code: "E-READONLY", Path: path, Rule: "read-only",
				Message: "this is a read-only view, and has no rows to set"})
			continue
		}
		rows, ok := rawRows.([]any)
		if !ok {
			return nil, nil, fmt.Errorf("config: %s: rows must be a list", path)
		}
		seen := map[string]bool{}
		for _, raw := range rows {
			r, ps := decodeRow(o, raw)
			problems = append(problems, ps...)
			if len(ps) == 0 {
				// A repeated key is refused by the decoder; a repeated row id is the same case one
				// level up, and Put would keep the last without a word.
				if seen[r.ID] {
					problems = append(problems, Problem{Severity: SevError, Code: "E-TYPE", Path: path, ID: r.ID, Rule: "duplicate-id",
						Message: "this row id appears more than once in the path; each row has one"})
					continue
				}
				seen[r.ID] = true
				b.Put(path, r)
			}
		}
	}
	sortProblems(problems)
	return b.Done(), problems, nil
}

// carriedRow reads a row of a path the core cannot name as an object: its id, position and fields as
// written, each field's value as its canonical JSON. Nothing is checked beyond the shape.
func carriedRow(raw any) (Row, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return Row{}, errors.New("a row must be a JSON object")
	}
	id, _ := m["id"].(string)
	pos, _ := m["pos"].(string)
	if id == "" {
		return Row{}, errors.New("a row has no id")
	}
	r := NewRow(id, pos)
	fields, _ := m["fields"].(map[string]any)
	for name, v := range fields {
		b, err := json.Marshal(v)
		if err != nil {
			return Row{}, err
		}
		r = r.With(name, Value{raw: string(b)})
	}
	return r, nil
}

func decodeRow(o *Object, raw any) (Row, []Problem) {
	bad := func(id, rule, msg string) (Row, []Problem) {
		return Row{}, []Problem{{Severity: SevError, Code: "E-TYPE", Path: o.Path, ID: id, Rule: rule, Message: msg}}
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return bad("", "row-shape", "a row must be a JSON object")
	}
	for k := range m {
		if k != "id" && k != "pos" && k != "fields" {
			return Row{}, []Problem{{Severity: SevError, Code: "E-UNKNOWN", Path: o.Path, Field: k, Rule: "unknown-field",
				Message: "unknown field"}}
		}
	}
	id, _ := m["id"].(string)
	pos, _ := m["pos"].(string)
	if o.Kind == Singleton {
		if id != SingletonID {
			return bad(id, "row-id", "the row of a singleton must have id "+SingletonID)
		}
	} else if !ValidID(id) {
		return bad("", "row-id", "row id must be a ULID")
	}
	if o.Kind == Ordered {
		if !ValidPos(pos) {
			return bad(id, "row-pos", "row of an ordered collection needs a valid position key")
		}
	} else if pos != "" {
		return bad(id, "row-pos", "only ordered collections have positions")
	}
	r := NewRow(id, pos)
	fields, ok := m["fields"].(map[string]any)
	if !ok {
		return bad(id, "row-shape", "row fields must be a JSON object")
	}
	var problems []Problem
	for name, in := range fields {
		f := o.Field(name)
		if f == nil {
			problems = append(problems, UnknownField(o, name))
			continue
		}
		v, err := f.Type.Normalize(in)
		if err != nil {
			problems = append(problems, FieldError(o, id, f, in, err))
			continue
		}
		r = r.With(name, v)
	}
	return r, problems
}
