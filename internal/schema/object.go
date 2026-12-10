// Package schema is the registry of everything configurable. Each object type,
// field, type, default, range and impact class is declared once, in Go, and the
// REST API, CLI, UI forms, docs and generated tests are all driven from it. It
// also holds the config tree itself, because a config is only meaningful in terms
// of its schema: values can't exist without passing a Type's check.
package schema

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Impact says what changing a setting disturbs. The commit preview adds these up.
// Declared in increasing order of disturbance, so the largest is the summary.
type Impact int

const (
	Live     Impact = iota // no disturbance
	Peer                   // one peer or session
	Flap                   // this object goes down briefly
	Restart                // a daemon restarts
	Recreate               // the interface is destroyed and made again
)

var impactNames = []string{"live", "peer", "flap", "restart", "recreate"}

func (i Impact) String() string { return impactNames[i] }

// MarshalText writes the class name.
func (i Impact) MarshalText() ([]byte, error) { return []byte(i.String()), nil }

// UnmarshalText reads the class name.
func (i *Impact) UnmarshalText(b []byte) error {
	n := slices.Index(impactNames, string(b))
	if n < 0 {
		return fmt.Errorf("unknown impact class %q", b)
	}
	*i = Impact(n)
	return nil
}

// Kind says how many rows an object type has.
type Kind int

const (
	Collection Kind = iota // any number of rows
	Ordered                // any number of rows, in an order that means something
	Singleton              // exactly one row, which always exists
)

func (k Kind) String() string { return [...]string{"collection", "ordered", "singleton"}[k] }

// MarshalText writes the kind's name.
func (k Kind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// Field declares one setting.
type Field struct {
	Name     string
	Type     Type
	Default  any    // in the type's input form. Nil means no default
	Required bool   // must be set: there's no sensible default
	Impact   Impact // what changing it disturbs
	Group    string // heading in generated forms and help
	Help     string

	// Immutable fields are set when a row is added, and can't be changed after.
	Immutable bool
	// Computed fields are made by the box when a row is added (a token's id and creation time): a client
	// can't give one, and every client draws it read-only, leaves it out of completion and never offers it
	// as a box. It is served as "computed" (M8-2-BOXSET).
	Computed bool
	// NodeSpecific fields stay local: they aren't replicated to an HA peer and can
	// be kept aside when restoring to different hardware.
	NodeSpecific bool
	// When, if set, limits this field to rows where another field has one of the
	// given values. Generated forms hide it otherwise, and setting it anyway is an
	// error, because a setting that's accepted and then ignored is R-08.
	When *When
	// WhenAll is further conditions, which must all hold with When: a field that applies only to
	// one protocol and not to a mode of it names two (A-3480).
	WhenAll []When
	// OptionWhen limits single values of an enum field (or of a list of enum) to rows where another field
	// holds: nptv6 is a NAT action for family=ipv6 alone. Generated forms offer such a value disabled, with
	// the condition as its reason, and setting it anyway is an error (E-WHEN, or the object's own code for
	// a condition that is Own) (A-4500).
	OptionWhen []OptionWhen
	// ShowWhen is a condition for showing the field only, never refused: where it doesn't hold the value does
	// nothing, so a form hides the field and a list shows the row's cell blank, but a row that has a value is
	// still taken, as it always was (reject-with on a rule that accepts, A-4544).
	ShowWhen []When
	// Advanced marks a field nearly every box leaves at its default, a protocol timer, a buffer size, a
	// kernel tuning knob or a compatibility switch: the web UI hides it behind "Show advanced". It is
	// set from one table (all/sections.go), not in declarations.
	Advanced bool

	// KeepDefault stores a value equal to the default as the row's own, where normally it would be
	// stored as unset. It is for a field another row can inherit a different value for: a peer that
	// says yes to what its template says no to has to keep its yes (BGP-REQROUTE-1), which equal to
	// the default and so unset would hand back to the template.
	KeepDefault bool

	// SecretText marks an action argument that holds a secret as plain text, such as a password or a
	// passphrase: the secret is typed or sent each time and kept nowhere. Clients ask for it with no echo
	// and keep it out of history, and the engine keeps it out of errors. It is for action arguments only;
	// a stored secret is a field of the secret type.
	SecretText bool
	// Masked is a setting that is no secret to the box but that a listing has no need to repeat, such as a
	// provider's account id: the CLI shows it as set, not as its value, so it is not in output pasted into a
	// report. A read and a write still carry the value (N10).
	Masked bool
	// Verbatim is a secret a form keeps exactly as typed though it is no password by name, such as a named secret's value,
	// which may be a password for something else (A-4582).
	Verbatim bool

	// Guard says the field is worth more than a write on its path: a change to it is held to what the guard
	// word asks (GuardLogin, GuardSecrets, GuardAddon), at every commit, whoever staged it (A-3990).
	Guard string

	// Paging marks an action's argument that the table showing the answer drives, never one a person types
	// (A-4661): PagingOffset (where the page starts), PagingLimit (the page's size), PagingAfter (the cursor
	// the answer's Action.PageNext gave) or PagingFilter (the table's filter box). A config field has none.
	Paging string

	// Positional marks an action's argument that may be given as the first bare word on a CLI line, with no
	// name= (A-5500): /tool/ping 192.0.2.1 is /tool/ping run address=192.0.2.1. At most one an action, on an
	// action that never takes a row, and never a yes-or-no or a secret. A config field has none.
	Positional bool

	def Value // Default, normalised by NewRegistry
}

// The words an action argument's Paging takes (A-4661).
const (
	PagingOffset = "offset"
	PagingLimit  = "limit"
	PagingAfter  = "after"
	PagingFilter = "filter"
)

// The guard words: what a setting outside the accounts is worth beyond a write on its path (A-3990). One list
// of such settings, read by the engine at commit and by RunAction for an action, and served in the schema so a
// form knows to ask for the current password.
const (
	// GuardLogin is a setting that logs in as a user or hands the accounts to another box: it needs what a root
	// key needs (a group that holds everything, never an API token, and the current password from a web session).
	GuardLogin = "login"
	// GuardSecrets is a setting that sends the box's secrets or volumes off it in a backup the box takes by
	// itself: it needs the backup-secrets permission while the backups carry secrets or volumes.
	GuardSecrets = "backup-secrets"
	// GuardAddon is a setting that decides what code the box will install: it needs the addon permission.
	GuardAddon = "addon"
)

// Guards are the guard words.
var Guards = []string{GuardLogin, GuardSecrets, GuardAddon}

// When is a field's condition on another field: its value is one of Is, when Is is given, and none of
// IsNot.
type When struct {
	Field string
	Is    []any
	IsNot []any
	// Own says the object's Validate refuses the field where it does not apply, with a code of its own:
	// the condition is served for forms, and the general check leaves it to Validate.
	Own bool

	is, isNot []Value
}

// OptionWhen is one value of a field and the condition that must hold for the value to be allowed.
type OptionWhen struct {
	Value string
	When  When
}

// normalize reads a condition's values through its field's type.
func (w *When) normalize(c *Object, path, name string) error {
	target := c.byName[w.Field]
	if target == nil {
		return fmt.Errorf("schema: %s %s: When names unknown field %s", path, name, w.Field)
	}
	w.is, w.isNot = nil, nil
	for _, in := range w.Is {
		v, err := target.Type.Normalize(in)
		if err != nil {
			return fmt.Errorf("schema: %s %s: When value: %w", path, name, err)
		}
		w.is = append(w.is, v)
	}
	for _, in := range w.IsNot {
		v, err := target.Type.Normalize(in)
		if err != nil {
			return fmt.Errorf("schema: %s %s: When value: %w", path, name, err)
		}
		w.isNot = append(w.isNot, v)
	}
	if len(w.Is) == 0 && len(w.IsNot) == 0 {
		return fmt.Errorf("schema: %s %s: When on %s names no value", path, name, w.Field)
	}
	return nil
}

// holds is whether the condition holds when its field has the value v.
func (w *When) holds(v Value) bool {
	if len(w.is) > 0 && !slices.Contains(w.is, v) {
		return false
	}
	return !slices.Contains(w.isNot, v)
}

// Holds is whether the condition holds when its field has the value v.
func (w *When) Holds(v Value) bool { return w.holds(v) }

// Conditions is every condition the field has, which must all hold.
func (f *Field) Conditions() []*When {
	var out []*When
	if f.When != nil {
		out = append(out, f.When)
	}
	for i := range f.WhenAll {
		out = append(out, &f.WhenAll[i])
	}
	return out
}

// Applies is whether the field applies to a row: each condition, read on the row's value of its field
// or that field's default.
func (f *Field) Applies(o *Object, get func(name string) Value) bool {
	for _, w := range f.Conditions() {
		v := get(w.Field)
		if v.IsZero() {
			if cf := o.Field(w.Field); cf != nil {
				v = cf.def
			}
		}
		if !w.holds(v) {
			return false
		}
	}
	return true
}

// describe says a condition in words.
func (w *When) describe() string {
	var parts []string
	if len(w.is) > 0 {
		parts = append(parts, w.Field+" is "+showValues(w.is))
	}
	if len(w.isNot) > 0 {
		parts = append(parts, w.Field+" is not "+showValues(w.isNot))
	}
	return strings.Join(parts, " and ")
}

// DefaultValue returns the normalised default, or the zero Value.
func (f *Field) DefaultValue() Value { return f.def }

// Secret reports whether the field holds a secret reference.
func (f *Field) Secret() bool { _, ok := f.Type.(SecretType); return ok }

// Password reports whether a secret field holds a person's password or passphrase, which a form keeps exactly as
// typed (a space can be meant), where any other secret (a licence key, a token, a key) is a pasted value that a form
// trims of the whitespace a paste carries (A-4582). A hashed secret is one; so is a field named password, ending in
// -password, or holding a passphrase. A test lists every secret field with its class, so a new one is decided.
func (f *Field) Password() bool {
	t, ok := f.Type.(SecretType)
	if !ok {
		return false
	}
	return t.Hash != nil || f.Verbatim || f.Name == "password" || strings.HasSuffix(f.Name, "-password") || strings.Contains(f.Name, "passphrase")
}

// StatusField declares one read-only value reported from the kernel or a daemon.
// Never stored, and not part of any commit.
type StatusField struct {
	Name string
	Type Type
	Help string
	// Watchable status fields can be used as trigger conditions.
	Watchable bool
}

// Object declares one type of configurable thing.
type Object struct {
	Path  string
	Title string // UI menu entry and window title
	Help  string
	Kind  Kind
	Key   string // the field that names a row, unique among rows. Empty if none

	Fields  []Field
	Status  []StatusField
	Actions []Action

	// Query is the filters a view accepts, ViewKey the field that names one of its rows, and Sort the
	// orders it offers. Nothing declares them yet.
	Query   []Field
	ViewKey string
	Sort    []string
	// ViewKeyFrom, set with ViewKey "id", names the fields of a view's row that together name it: the engine
	// makes the row's id of them, joined by a comma, so a row has a key that does not change while it is read
	// from page to page (A-4020). A listed view has a ViewKey or a Key, and the registry refuses one without.
	ViewKeyFrom []string

	// Merged are a list window's columns made of several fields, such as a rule's source (its addresses,
	// aliases, ports and interface in one cell), each field still a column of its own to choose (A-4542).
	// ListColumns, when set, are the columns a list shows until its user chooses: field names, status:<name>
	// for a status field and merged:<name> for a merged column (A-4545).
	Merged      []MergedColumn
	ListColumns []string

	// Validate checks one row. It sees defaults applied, and can see the rest of
	// the config for cross-object rules.
	Validate func(*RowCheck)
	// SecretRule checks a row's secret against the rest of the row, which Validate can't do as it
	// never sees the value: a key whose length depends on its type. The engine reads the value
	// (named secrets too) and calls it for each secret field of a row that is new or changed, with
	// the product code to raise. The message must not quote the value.
	SecretRule func(row Row, field string, plain []byte) (code, rule string, err error)
	// Grants returns the managed-layer claims a committed row gives its owner, so
	// a claim always traces back to an operator's commit.
	Grants func(Row) []Claim
	// GrantsIn is Grants for a row whose claims name other rows, which it finds in the config: HA's
	// active-only list names rows by path and name, and a trigger's action names the object it holds.
	GrantsIn func(Row, *Config) []Claim
	// Allocate names the identity pools a row needs a permanent number from.
	Allocate []PoolName
	// AllocateBy gives a number per distinct value of a field, rather than per row: a named
	// mark keeps its number whichever rows use the name. The owner is NamedOwner of the value.
	AllocateBy map[PoolName]string
	// View marks an object with no stored rows of its own: what it shows comes from the
	// kernel or the reconciler, through a recon.ViewSource, and a write is refused.
	View bool
	// KernelView marks a collection that has stored rows and also answers the kernel's own table of the same
	// kind, every origin, read-only: REST ?view=kernel and the CLI's print kernel (N3).
	KernelView bool
	// Personal marks an object whose one row is each user's own, such as their preferences: it
	// isn't config, so it's stored per user outside the commit model, takes effect when it's
	// written, and is in no candidate, export or history.
	Personal bool
	// Unaudited marks a personal object whose writes are not in the audit log: the web UI's own state,
	// saved as it changes, which would drown the log (A-3479). Only a personal object may set it.
	Unaudited bool
	// Guard holds every row of the object to a guard word: adding, changing or removing one is asked as a
	// guarded field is (A-3990).
	Guard string
	// Runs names the action the menu's own path runs (A-5500): /tool/ping 192.0.2.1 is /tool/ping run
	// address=192.0.2.1. Such a menu is a command, not a table of settings: it has no fields, offers none of the
	// standard verbs (print, get, set, monitor, add, remove and the rest), only its actions, the Runs one given by
	// the path alone. The action's name still works, so REST, scripts and the web interface are unchanged, and
	// its status, the last run's, is still what a REST read of the path answers.
	Runs string

	// Groups is the order of the object's groups, as the web UI shows them: the ones named come first,
	// in this order, and the rest follow in order of first appearance. Fields are sorted by it, so a group
	// is one run. It is set from one table (all/sections.go), not in declarations.
	Groups []string
	// Parent is the field of a child object that names its parent's row, such as a WireGuard peer's
	// interface. It is set from the same table.
	Parent string
	// Collapsed are groups a form shows closed, with a one-line summary, until a field in the group holds a
	// value or one of the group's open conditions holds (A-4768): a rule's Logging on a stateful pair, whose
	// connections are already in History.
	Collapsed []CollapsedGroup

	byName map[string]*Field
}

// CollapsedGroup is one group a form shows closed. OpenWhen are conditions that open it, each on a field or
// a status field of the row, any of which is enough.
type CollapsedGroup struct {
	Group    string
	OpenWhen []OpenWhen
}

// OpenWhen is a condition on a field or a status field: its value is one of Is.
type OpenWhen struct {
	Field string
	Is    []any
}

// CollapseGroup marks a group of an object closed in a form, opened by any of the conditions (A-4768).
func CollapseGroup(o *Object, group string, open ...OpenWhen) {
	o.Collapsed = append(o.Collapsed, CollapsedGroup{Group: group, OpenWhen: open})
}

// CollapsedMeta is a collapsed group as /rest/schema serves it.
type CollapsedMeta struct {
	Group    string     `json:"group"`
	OpenWhen []WhenMeta `json:"open-when,omitempty"`
}

// NamedOwner is who holds the number of a name, for AllocateBy.
func NamedOwner(value string) string { return "name:" + value }

// Field returns the named field, or nil.
func (o *Object) Field(name string) *Field {
	if o.byName != nil {
		return o.byName[name]
	}
	// A declaration that hasn't been through NewRegistry: subsystems read impact
	// classes from their own package variables.
	for i := range o.Fields {
		if o.Fields[i].Name == name {
			return &o.Fields[i]
		}
	}
	return nil
}

// Claim is a grant of ownership over fields of a row, or over publishing rows.
type Claim struct {
	Owner string
	Path  string
	ID    string // row id. Empty together with Publish means any row the owner publishes

	Fields []string
	// Publish lets the owner create rows of its own at Path, such as addon routes
	// or dynamic list entries, which appear beside configured rows.
	Publish bool
	// Overlay claims set the effective value while leaving the field editable: an
	// operator's edit goes to config and takes effect once the owner lets go. This
	// is how a trigger holds `disabled`. Other claims make the field read-only to
	// operators.
	Overlay bool
	// ScopeField and ScopeValue limit a publish claim to rows whose ScopeField holds ScopeValue,
	// so an addon granted one tunnel can publish peers on that tunnel and no other.
	ScopeField, ScopeValue string
	// Frozen claims hold their values while the owner can't write: an addon that's disabled with
	// on-release=keep. The field stays read-only to operators.
	Frozen bool
	// OnRelease says what happens to the values when the claim ends.
	OnRelease OnRelease
	// SetPorts grants the owner set-ports on the row, a dynamic service whose owner field names it
	// (A-710). It claims no field: the service's ports aren't config, and go when the owner stops.
	SetPorts bool
}

// OnRelease says what happens to managed values when a claim ends.
type OnRelease string

const (
	ReleaseClear OnRelease = "clear" // the values go, and config applies again
	ReleaseKeep  OnRelease = "keep"  // the values stay until something replaces them
)

// Lint is a rule over a whole config, run in step 3 of the pipeline. It gets the
// session's connection too, because rules like the lockout check depend on it.
type Lint func(*LintCheck)

// Registry holds every object type. It's immutable once built, so reads need no
// locking. Addons will register by building a new Registry that includes theirs.
type Registry struct {
	objects map[string]*Object
	paths   []string
	lints   []Lint
	// listeners are the ports declared by software no row names (listeners.go).
	listeners []Listener
	boxPorts  func(*Registry, *Config, map[PoolName]map[string]uint32) []PortUse
	// carried are path prefixes whose rows are kept and not read: an installed addon the core could not
	// load keeps its config rows, which it cannot name as objects.
	carried []string
}

// Carry makes every path at or under prefix that is not an object a path whose rows are carried: read
// from a stored config as they are, kept in every revision made from it, and not checked or used. It is
// how a config holding the rows of an addon the core could not load stays whole until the addon is
// repaired (the core's own objects are never carried).
func (r *Registry) Carry(prefix string) { r.carried = append(r.carried, prefix) }

// Carried reports whether a path that is no object is under a carried prefix.
func (r *Registry) Carried(path string) bool {
	if r.objects[path] != nil {
		return false
	}
	for _, p := range r.carried {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

var (
	pathRE  = regexp.MustCompile(`^(/[a-z0-9][a-z0-9-]*)+$`)
	fieldRE = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
)

// UniformFields returns the fields every row of a collection has, which is why
// "disable one peer" can't be forgotten. A singleton has neither: disabling the
// box's identity would mean nothing.
func UniformFields() []Field {
	return []Field{
		{Name: "comment", Type: String(1024), Impact: Live, Group: "General", Help: "A note for operators. Has no effect."},
		{Name: "disabled", Type: Bool, Default: false, Impact: Flap, Group: "General", Help: "Keep the configuration, but don't apply it."},
	}
}

// NewRegistry checks and indexes object types. A mistake in a declaration fails
// here, at startup and in tests, rather than when someone first uses the setting.
func NewRegistry(objects []*Object, lints ...Lint) (*Registry, error) {
	r := &Registry{objects: map[string]*Object{}, lints: lints}
	for _, o := range objects {
		if err := r.add(o); err != nil {
			return nil, err
		}
	}
	for _, p := range r.paths {
		if err := r.checkRefs(r.objects[p]); err != nil {
			return nil, err
		}
		if o := r.objects[p]; o.Parent != "" && r.parentOf(p) == "" {
			return nil, fmt.Errorf("schema: %s: names a parent field, and no object is above it", p)
		}
	}
	return r, nil
}

// CheckViewKeys refuses a listed view (a collection that is a view) that has no field naming one of its rows:
// the paging contract has nothing to hold a cursor by, and a made identity repeats and skips rows that change
// between two pages (A-3976). The product's registry is built through it; a test registry of stand-ins is not.
func CheckViewKeys(objects []*Object) error {
	for _, o := range objects {
		if o.View && o.Kind == Collection && o.ViewKey == "" && o.Key == "" {
			return fmt.Errorf("schema: %s: a listed view names a field that names one of its rows (ViewKey), so it can be paged", o.Path)
		}
	}
	return nil
}

func (r *Registry) add(o *Object) error {
	if !pathRE.MatchString(o.Path) {
		return fmt.Errorf("schema: bad object path %q", o.Path)
	}
	if _, dup := r.objects[o.Path]; dup {
		return fmt.Errorf("schema: %s declared twice", o.Path)
	}
	root, _, _ := strings.Cut(o.Path[1:], "/")
	if slices.Contains(reservedRoots, root) {
		return fmt.Errorf("schema: %s: /%s is a reserved API path", o.Path, root)
	}
	if o.Title == "" || o.Help == "" {
		return fmt.Errorf("schema: %s: needs a title and help", o.Path)
	}

	// Copy so a declaration in a package variable isn't changed, and can be used
	// to build more than one registry.
	c := *o
	c.Fields = slices.Clone(o.Fields)
	if c.Kind != Singleton && !c.View {
		for _, u := range UniformFields() {
			if !slices.ContainsFunc(c.Fields, func(f Field) bool { return f.Name == u.Name }) {
				c.Fields = append(c.Fields, u)
			}
		}
	}
	if c.Unaudited && !c.Personal {
		return fmt.Errorf("schema: %s: only a personal object may be unaudited", c.Path)
	}
	if c.Guard != "" && !oneOf(c.Guard, Guards...) {
		return fmt.Errorf("schema: %s: unknown guard %q", c.Path, c.Guard)
	}
	for _, f := range c.Fields {
		if f.Guard != "" && !oneOf(f.Guard, Guards...) {
			return fmt.Errorf("schema: %s %s: unknown guard %q", c.Path, f.Name, f.Guard)
		}
	}
	var err error
	if c.Fields, c.Groups, err = sortByGroups(c.Path, c.Fields, c.Groups); err != nil {
		return err
	}
	for _, cg := range c.Collapsed {
		if !slices.Contains(c.Groups, cg.Group) {
			return fmt.Errorf("schema: %s: a collapsed group %s, which no field is in", c.Path, cg.Group)
		}
		for _, w := range cg.OpenWhen {
			for _, x := range w.Is {
				if _, err := openType(&c, w.Field); err != nil {
					return err
				} else if _, err := mustOpenValue(&c, w.Field, x); err != nil {
					return err
				}
			}
		}
	}
	// An action's arguments are fields too: each has a type and help, its default is normalised, and the
	// schema document shows it. The copy keeps a declaration in a package variable as it was.
	c.Actions = slices.Clone(o.Actions)
	for i := range c.Actions {
		c.Actions[i].Args = slices.Clone(o.Actions[i].Args)
		for j := range c.Actions[i].Args {
			if err := checkFieldNamed(c.Path+" action "+c.Actions[i].Name, &c.Actions[i].Args[j], false); err != nil {
				return err
			}
		}
	}
	if c.ViewKey != "" && c.ViewKey != "id" && c.ViewKey != "name" && !slices.ContainsFunc(c.Status, func(s StatusField) bool { return s.Name == c.ViewKey }) {
		return fmt.Errorf("schema: %s: the view key %s is not a status field", c.Path, c.ViewKey)
	}
	if len(c.ViewKeyFrom) > 0 && c.ViewKey != "id" {
		return fmt.Errorf("schema: %s: ViewKeyFrom makes the id, so the view key is id", c.Path)
	}
	for _, f := range c.ViewKeyFrom {
		if !slices.ContainsFunc(c.Status, func(s StatusField) bool { return s.Name == f }) {
			return fmt.Errorf("schema: %s: ViewKeyFrom names %s, which is not a status field", c.Path, f)
		}
	}
	c.byName = map[string]*Field{}
	for i := range c.Fields {
		f := &c.Fields[i]
		if err := checkField(c.Path, f); err != nil {
			return err
		}
		if c.byName[f.Name] != nil {
			return fmt.Errorf("schema: %s: field %s declared twice", c.Path, f.Name)
		}
		c.byName[f.Name] = f
	}
	for i := range c.Fields {
		f := &c.Fields[i]
		if f.When != nil {
			w2 := *f.When
			if err := w2.normalize(&c, c.Path, f.Name); err != nil {
				return err
			}
			f.When = &w2
		}
		if len(f.WhenAll) > 0 {
			f.WhenAll = slices.Clone(f.WhenAll)
			for j := range f.WhenAll {
				if err := f.WhenAll[j].normalize(&c, c.Path, f.Name); err != nil {
					return err
				}
			}
		}
		if len(f.OptionWhen) > 0 {
			f.OptionWhen = slices.Clone(f.OptionWhen)
			values := enumValues(f.Type)
			for j := range f.OptionWhen {
				if !slices.Contains(values, f.OptionWhen[j].Value) {
					return fmt.Errorf("schema: %s %s: a value condition names %q, which is not one of its values", c.Path, f.Name, f.OptionWhen[j].Value)
				}
				if f.OptionWhen[j].When.Field == f.Name {
					return fmt.Errorf("schema: %s %s: a value condition is on the field itself", c.Path, f.Name)
				}
				if err := f.OptionWhen[j].When.normalize(&c, c.Path, f.Name); err != nil {
					return err
				}
			}
		}
		if len(f.ShowWhen) > 0 {
			f.ShowWhen = slices.Clone(f.ShowWhen)
			for j := range f.ShowWhen {
				if err := f.ShowWhen[j].normalize(&c, c.Path, f.Name); err != nil {
					return err
				}
			}
		}
	}
	if err := c.checkColumns(); err != nil {
		return err
	}
	if c.Parent != "" && c.byName[c.Parent] == nil {
		return fmt.Errorf("schema: %s: parent field %s is not a field", c.Path, c.Parent)
	}
	if c.Key != "" {
		k := c.byName[c.Key]
		if k == nil {
			return fmt.Errorf("schema: %s: key %s is not a field", c.Path, c.Key)
		}
		if !k.Required {
			return fmt.Errorf("schema: %s: key %s must be required", c.Path, c.Key)
		}
	}
	if c.Kind == Singleton && (c.Key != "" || len(c.Allocate) > 0 || len(c.AllocateBy) > 0) {
		return fmt.Errorf("schema: %s: a singleton has no key and allocates nothing", c.Path)
	}
	for _, p := range c.Allocate {
		if _, ok := Pools[p]; !ok {
			return fmt.Errorf("schema: %s: unknown identity pool %s", c.Path, p)
		}
	}
	for p, field := range c.AllocateBy {
		if _, ok := Pools[p]; !ok {
			return fmt.Errorf("schema: %s: unknown identity pool %s", c.Path, p)
		}
		if c.byName[field] == nil {
			return fmt.Errorf("schema: %s: allocating by unknown field %s", c.Path, field)
		}
	}
	seen := map[string]bool{}
	for _, s := range c.Status {
		if !fieldRE.MatchString(s.Name) || s.Type == nil || seen[s.Name] {
			return fmt.Errorf("schema: %s: bad status field %q", c.Path, s.Name)
		}
		seen[s.Name] = true
	}
	for i := range c.Fields {
		if c.Fields[i].SecretText {
			return fmt.Errorf("schema: %s %s: secret-text is for an action's arguments; a stored secret is a secret field", c.Path, c.Fields[i].Name)
		}
	}
	for _, a := range c.Actions {
		for _, x := range a.Args {
			if !x.SecretText {
				continue
			}
			if st, ok := x.Type.(StringType); !ok || st.Canon != nil || x.Default != nil {
				return fmt.Errorf("schema: %s %s %s: secret-text is for a plain string argument with no default", c.Path, a.Name, x.Name)
			}
		}
	}
	if err := checkActions(&c); err != nil {
		return err
	}
	r.objects[c.Path] = &c
	r.paths = append(r.paths, c.Path)
	sort.Strings(r.paths)
	return nil
}

func checkField(path string, f *Field) error { return checkFieldNamed(path, f, true) }

// checkFieldNamed is checkField; reserved says whether a row's own names, id and pos, are refused. An
// action's argument may be called id: it is not a row's field.
func checkFieldNamed(path string, f *Field, reserved bool) error {
	if !fieldRE.MatchString(f.Name) {
		return fmt.Errorf("schema: %s: bad field name %q", path, f.Name)
	}
	if reserved && (f.Name == "id" || f.Name == "pos") {
		return fmt.Errorf("schema: %s: field name %s is reserved", path, f.Name)
	}
	if reserved && f.Positional {
		return fmt.Errorf("schema: %s %s: positional is for an action's argument, typed as a bare word", path, f.Name)
	}
	if f.Type == nil {
		return fmt.Errorf("schema: %s %s: no type", path, f.Name)
	}
	if err := CheckValueHelp(f.Type); err != nil {
		return fmt.Errorf("schema: %s %s: %w", path, f.Name, err)
	}
	if f.Help == "" {
		return fmt.Errorf("schema: %s %s: no help text", path, f.Name)
	}
	if f.Required && f.Default != nil {
		return fmt.Errorf("schema: %s %s: required and has a default", path, f.Name)
	}
	if f.Secret() && f.Default != nil {
		return fmt.Errorf("schema: %s %s: a secret can't have a default", path, f.Name)
	}
	if f.Computed && (f.Required || f.Default != nil) {
		return fmt.Errorf("schema: %s %s: a computed field is made by the box, so it is neither required nor given a default", path, f.Name)
	}
	if f.Default != nil {
		v, err := f.Type.Normalize(f.Default)
		if err != nil {
			return fmt.Errorf("schema: %s %s: default: %w", path, f.Name, err)
		}
		f.def = v
	}
	return nil
}

func (r *Registry) checkRefs(o *Object) error {
	for i := range o.Fields {
		t := o.Fields[i].Type
		if l, ok := t.(ListType); ok {
			t = l.Elem
		}
		if or, ok := t.(OrType); ok {
			t = or.Elem
		}
		if ref, ok := t.(RefType); ok {
			if r.objects[ref.Path] == nil {
				return fmt.Errorf("schema: %s %s: refers to unknown object %s", o.Path, o.Fields[i].Name, ref.Path)
			}
		}
	}
	return nil
}

// Object returns the type declared at path, or nil.
func (r *Registry) Object(path string) *Object { return r.objects[path] }

// HasObject reports whether path is a registered object type.
func (r *Registry) HasObject(path string) bool { return r.objects[path] != nil }

// Paths returns all object paths, sorted.
func (r *Registry) Paths() []string { return r.paths }

// Lints returns the whole-config rules.
func (r *Registry) Lints() []Lint { return r.lints }

// Match finds the object type for a REST-style path, already split into unescaped
// segments, as a selector can hold / or : (2001:db8::/32 is a route's key). The
// longest match wins, so /a/b/peer is the peer object, not row "peer" of /a/b.
func (r *Registry) Match(segs []string) (o *Object, rest []string) {
	for n := len(segs); n > 0; n-- {
		if o := r.objects["/"+strings.Join(segs[:n], "/")]; o != nil {
			return o, segs[n:]
		}
	}
	return nil, nil
}

// FieldMeta is a field as generated surfaces see it.
type FieldMeta struct {
	Name         string   `json:"name"`
	Type         TypeMeta `json:"type"`
	Default      *Value   `json:"default,omitempty"`
	Required     bool     `json:"required,omitempty"`
	Impact       Impact   `json:"impact"`
	Group        string   `json:"group,omitempty"`
	Help         string   `json:"help"`
	Immutable    bool     `json:"immutable,omitempty"`
	Computed     bool     `json:"computed,omitempty"`
	NodeSpecific bool     `json:"node-specific,omitempty"`
	Secret       bool     `json:"secret,omitempty"`
	SecretText   bool     `json:"secret-text,omitempty"`
	// Masked says a listing shows the setting as set, not as its value.
	Masked bool `json:"masked,omitempty"`
	// Password is a secret that is a person's password or passphrase: a form keeps it as typed.
	Password bool `json:"password,omitempty"`
	// When is the conditions that must all hold for the field to apply.
	When []WhenMeta `json:"when,omitempty"`
	// ValueWhen is, by value of an enum (or of a list of enum), the conditions that must all hold for that
	// value to be allowed: a form offers it disabled otherwise, saying why (A-4500).
	ValueWhen map[string][]WhenMeta `json:"value-when,omitempty"`
	// ShowWhen is a condition for showing the field only: a form hides it and a list blanks it where it fails,
	// and the core never refuses it (A-4544).
	ShowWhen    []WhenMeta `json:"show-when,omitempty"`
	Advanced    bool       `json:"advanced,omitempty"`
	KeepDefault bool       `json:"keep-default,omitempty"`
	// Guard is what a change to the field needs beyond a write on its path: login, backup-secrets or addon.
	Guard string `json:"guard,omitempty"`
	// Paging is what an action's argument is to the table that shows the answer (A-4661): a client drives it.
	Paging string `json:"paging,omitempty"`
	// Positional is an action's argument that the CLI takes as the first bare word, with no name= (A-5500).
	Positional bool `json:"positional,omitempty"`
}

// WhenMeta is a condition as generated surfaces see it.
type WhenMeta struct {
	Field string  `json:"field"`
	Is    []Value `json:"is,omitempty"`
	IsNot []Value `json:"is-not,omitempty"`
}

// ParentMeta says which field of a child object names its parent's row.
type ParentMeta struct {
	Path  string `json:"path"`
	Field string `json:"field"`
}

// StatusMeta is a status field as generated surfaces see it.
type StatusMeta struct {
	Name      string   `json:"name"`
	Type      TypeMeta `json:"type"`
	Help      string   `json:"help,omitempty"`
	Watchable bool     `json:"watchable,omitempty"`
}

// ObjectMeta is an object type as generated surfaces see it: the body of
// /rest/schema.
type ObjectMeta struct {
	Path  string `json:"path"`
	Title string `json:"title"`
	Help  string `json:"help"`
	Kind  Kind   `json:"kind"`
	Key   string `json:"key,omitempty"`
	View  bool   `json:"view,omitempty"`
	// KernelView says the collection also answers the kernel's table, read as ?view=kernel.
	KernelView bool `json:"kernel-view,omitempty"`
	Personal   bool `json:"personal,omitempty"`
	// Unaudited is a personal object whose writes are not in the audit log.
	Unaudited bool `json:"unaudited,omitempty"`
	// Guard is what adding, changing or removing a row needs beyond a write on the path.
	Guard string `json:"guard,omitempty"`
	// Runs is the action the path itself runs: the menu is a command, with none of the standard verbs (A-5500).
	Runs string `json:"runs,omitempty"`
	// Groups is the order of the groups the fields fall in, every one, which is the order the fields come in.
	Groups []string `json:"groups,omitempty"`
	// Collapsed are the groups a form shows closed until one of their fields holds a value or an open
	// condition holds (A-4768).
	Collapsed []CollapsedMeta `json:"collapsed,omitempty"`
	// Parent names the parent object and the field that holds its row, for a child object.
	Parent  *ParentMeta  `json:"parent,omitempty"`
	Fields  []FieldMeta  `json:"fields"`
	Status  []StatusMeta `json:"status,omitempty"`
	Actions []ActionMeta `json:"actions,omitempty"`
	Query   []FieldMeta  `json:"query,omitempty"`
	ViewKey string       `json:"view-key,omitempty"`
	Sort    []string     `json:"sort,omitempty"`
	// Merged and ListColumns are the list window's merged columns and default columns (A-4542, A-4545).
	Merged      []MergedColumn `json:"merged,omitempty"`
	ListColumns []string       `json:"list-columns,omitempty"`
}

// MergedColumn is one list column made of several fields, in the order its cell shows them.
type MergedColumn struct {
	Name   string   `json:"name"`
	Help   string   `json:"help"`
	Fields []string `json:"fields"`
}

// checkColumns refuses a merged column that names a field the object doesn't have, and a default column that
// is neither a field, a status field nor a merged column.
func (c *Object) checkColumns() error {
	merged := map[string]bool{}
	for _, m := range c.Merged {
		if m.Name == "" || len(m.Fields) < 2 || merged[m.Name] {
			return fmt.Errorf("schema: %s: merged column %q needs a name of its own and two fields or more", c.Path, m.Name)
		}
		merged[m.Name] = true
		for _, f := range m.Fields {
			if c.byName[f] == nil {
				return fmt.Errorf("schema: %s: merged column %s names %s, which is not a field", c.Path, m.Name, f)
			}
		}
	}
	for _, col := range c.ListColumns {
		switch {
		case strings.HasPrefix(col, "merged:"):
			if !merged[strings.TrimPrefix(col, "merged:")] {
				return fmt.Errorf("schema: %s: list column %s is no merged column", c.Path, col)
			}
		case strings.HasPrefix(col, "status:"):
			if !slices.ContainsFunc(c.Status, func(s StatusField) bool { return "status:"+s.Name == col }) {
				return fmt.Errorf("schema: %s: list column %s is no status field", c.Path, col)
			}
		default:
			if c.byName[col] == nil {
				return fmt.Errorf("schema: %s: list column %s is not a field", c.Path, col)
			}
		}
	}
	return nil
}

func fieldMeta(f *Field) FieldMeta {
	m := FieldMeta{
		Name: f.Name, Type: f.Type.Meta(), Required: f.Required, Impact: f.Impact, Group: f.Group,
		Help: f.Help, Immutable: f.Immutable, Computed: f.Computed, NodeSpecific: f.NodeSpecific, Secret: f.Secret(), SecretText: f.SecretText, Masked: f.Masked, Password: f.Password(),
		Advanced: f.Advanced, KeepDefault: f.KeepDefault, Guard: f.Guard, Paging: f.Paging, Positional: f.Positional,
	}
	if f.SecretText {
		// A password is never shown as a placeholder, so the form has no example to fill in (A-3730).
		m.Type.Example = ""
		if m.Type.Elem != nil {
			e := *m.Type.Elem
			e.Example = ""
			m.Type.Elem = &e
		}
	}
	if !f.def.IsZero() {
		d := f.def
		m.Default = &d
	}
	for _, w := range f.Conditions() {
		m.When = append(m.When, WhenMeta{Field: w.Field, Is: w.is, IsNot: w.isNot})
	}
	for _, w := range f.ShowWhen {
		m.ShowWhen = append(m.ShowWhen, WhenMeta{Field: w.Field, Is: w.is, IsNot: w.isNot})
	}
	for _, o := range f.OptionWhen {
		if m.ValueWhen == nil {
			m.ValueWhen = map[string][]WhenMeta{}
		}
		m.ValueWhen[o.Value] = append(m.ValueWhen[o.Value], WhenMeta{Field: o.When.Field, Is: o.When.is, IsNot: o.When.isNot})
	}
	return m
}

// enumValues is an enum's values, or its elements' for a list of enum: what a value condition can name.
func enumValues(t Type) []string {
	switch x := t.(type) {
	case EnumType:
		return x.Values
	case ListType:
		return enumValues(x.Elem)
	case StringType:
		// A text type that offers words (an ICMP type's name) can limit an offered word as an enum's value is.
		return x.Offer
	}
	return nil
}

// OptionAllowed is whether value v of the field is allowed on a row, by the field's value conditions: each
// read on the row's value of its field, or that field's default.
func (f *Field) OptionAllowed(o *Object, v string, get func(name string) Value) bool {
	for i := range f.OptionWhen {
		ow := &f.OptionWhen[i]
		if ow.Value != v {
			continue
		}
		c := get(ow.When.Field)
		if c.IsZero() {
			if cf := o.Field(ow.When.Field); cf != nil {
				c = cf.def
			}
		}
		if !ow.When.holds(c) {
			return false
		}
	}
	return true
}

// Meta returns the registry's description for generated surfaces.
func (r *Registry) Meta() []ObjectMeta {
	out := make([]ObjectMeta, 0, len(r.paths))
	for _, p := range r.paths {
		o := r.objects[p]
		m := ObjectMeta{Path: o.Path, Title: o.Title, Help: o.Help, Kind: o.Kind, Key: o.Key, View: o.View, KernelView: o.KernelView, Personal: o.Personal, Unaudited: o.Unaudited, Guard: o.Guard, Runs: o.Runs, Groups: o.Groups}
		if o.Parent != "" {
			m.Parent = &ParentMeta{Path: r.parentOf(o.Path), Field: o.Parent}
		}
		for _, cg := range o.Collapsed {
			cm := CollapsedMeta{Group: cg.Group}
			for _, w := range cg.OpenWhen {
				var is []Value
				for _, x := range w.Is {
					is = append(is, openValue(o, w.Field, x))
				}
				cm.OpenWhen = append(cm.OpenWhen, WhenMeta{Field: w.Field, Is: is})
			}
			m.Collapsed = append(m.Collapsed, cm)
		}
		for i := range o.Fields {
			m.Fields = append(m.Fields, fieldMeta(&o.Fields[i]))
		}
		for _, s := range o.Status {
			m.Status = append(m.Status, StatusMeta{Name: s.Name, Type: s.Type.Meta(), Help: s.Help, Watchable: s.Watchable})
		}
		m.Actions = actionMetas(o)
		for i := range o.Query {
			m.Query = append(m.Query, fieldMeta(&o.Query[i]))
		}
		m.ViewKey, m.Sort = o.ViewKey, o.Sort
		m.Merged, m.ListColumns = o.Merged, o.ListColumns
		out = append(out, m)
	}
	return out
}

// AppliesWhen reports whether the field applies to a row whose first condition field has the value
// `cond` (the default if empty): a field with no When always does.
func (f *Field) AppliesWhen(o *Object, cond Value) bool {
	if f.When == nil {
		return true
	}
	if cond.IsZero() {
		if cf := o.Field(f.When.Field); cf != nil {
			cond = cf.def
		}
	}
	return f.When.holds(cond)
}

// parentOf is the longest path shorter than path that is an object: the one a child object's rows
// belong to.
func (r *Registry) parentOf(path string) string {
	for p := path; ; {
		i := strings.LastIndex(p, "/")
		if i <= 0 {
			return ""
		}
		p = p[:i]
		if r.objects[p] != nil {
			return p
		}
	}
}

// sortByGroups puts fields in group order, keeping declaration order inside a group, and gives the
// resolved order of the groups. The uniform disabled comes first in General and comment last.
func sortByGroups(path string, fields []Field, named []string) ([]Field, []string, error) {
	order := slices.Clone(named)
	for i, g := range order {
		if slices.Contains(order[:i], g) {
			return nil, nil, fmt.Errorf("schema: %s: group %s is named twice", path, g)
		}
	}
	seen := map[string]bool{}
	for _, f := range fields {
		seen[f.Group] = true
		if f.Group != "" && !slices.Contains(order, f.Group) {
			order = append(order, f.Group)
		}
	}
	for _, g := range named {
		if !seen[g] {
			return nil, nil, fmt.Errorf("schema: %s: group %s is named in the order, and no field is in it", path, g)
		}
	}
	rank := func(g string) int {
		if g == "" {
			return len(order)
		}
		return slices.Index(order, g)
	}
	out := slices.Clone(fields)
	slices.SortStableFunc(out, func(a, b Field) int { return rank(a.Group) - rank(b.Group) })
	// The uniform pair: disabled leads General, comment ends it.
	var gen []int
	for i, f := range out {
		if f.Group == "General" {
			gen = append(gen, i)
		}
	}
	if len(gen) > 1 {
		var first, last, mid []Field
		for _, i := range gen {
			switch out[i].Name {
			case "disabled":
				first = append(first, out[i])
			case "comment":
				last = append(last, out[i])
			default:
				mid = append(mid, out[i])
			}
		}
		run := append(append(first, mid...), last...)
		for k, i := range gen {
			out[i] = run[k]
		}
	}
	return out, order, nil
}

// openType is the type of the field or status field an open condition names.
func openType(o *Object, name string) (Type, error) {
	for i := range o.Fields {
		if o.Fields[i].Name == name {
			return o.Fields[i].Type, nil
		}
	}
	for _, st := range o.Status {
		if st.Name == name {
			return st.Type, nil
		}
	}
	return nil, fmt.Errorf("schema: %s: an open condition names %s, which is neither a field nor a status field", o.Path, name)
}

func mustOpenValue(o *Object, name string, x any) (Value, error) {
	t, err := openType(o, name)
	if err != nil {
		return Value{}, err
	}
	return t.Normalize(x)
}

// openValue is an open condition's value through its field's type; NewRegistry has checked it.
func openValue(o *Object, name string, x any) Value {
	v, _ := mustOpenValue(o, name, x)
	return v
}

// NoKernelView is what the CLI's print kernel and REST ?view=kernel both say of a menu that has no kernel view
// (A-5403), so a script and an API client are refused alike.
func NoKernelView(path string) string {
	return path + " has no kernel view: only the tables the kernel keeps itself have one, such as /ip/route, /ip/address and /ip/neighbor"
}
