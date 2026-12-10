package manifest

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// Object is one of the addon's own config objects, declared in the manifest and built into a
// schema object at install, so it's in the registry from boot step 3 whether or not the addon runs
// (audit, wrong item 4).
type Object struct {
	// Path is relative to /addon/<name>: "" for the addon's own settings, or such as "tunnel".
	Path    string       `json:"path"`
	Title   string       `json:"title"`
	Help    string       `json:"help"`
	Kind    string       `json:"kind"` // collection, ordered or singleton
	Key     string       `json:"key,omitempty"`
	Fields  []FieldDecl  `json:"fields"`
	Status  []StatusDecl `json:"status,omitempty"`
	Actions []ActionDecl `json:"actions,omitempty"`
	Grants  []GrantDecl  `json:"grants,omitempty"`
}

// FieldDecl is one setting of an addon object.
type FieldDecl struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Default  any      `json:"default,omitempty"`
	Required bool     `json:"required,omitempty"`
	Help     string   `json:"help"`
	Group    string   `json:"group,omitempty"`
	Values   []string `json:"values,omitempty"` // enum
	Min      *int64   `json:"min,omitempty"`    // int, duration and size: in the type's own unit
	Max      *int64   `json:"max,omitempty"`
	MaxLen   int      `json:"max-len,omitempty"` // string, text, and the length of a list
	Ref      string   `json:"ref,omitempty"`     // ref: the object path its value names
	Elem     string   `json:"elem,omitempty"`    // list and set: the element's type
	// Restart says changing it restarts the addon. Otherwise it's live: the addon is told.
	Restart bool `json:"restart,omitempty"`
}

// StatusDecl is one status field the addon reports.
type StatusDecl struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Help      string   `json:"help"`
	Watchable bool     `json:"watchable,omitempty"` // usable as a trigger condition
	Values    []string `json:"values,omitempty"`    // enum
	Elem      string   `json:"elem,omitempty"`      // list: the element's type
}

// ActionDecl is one action button, which the core sends to the addon.
type ActionDecl struct {
	Name string      `json:"name"`
	Help string      `json:"help"`
	Args []FieldDecl `json:"args,omitempty"`
}

// GrantDecl is how a committed row of this object grants the addon something on a core object,
// so every claim traces back to an operator's commit. From is a ref field of the row naming the
// target row.
type GrantDecl struct {
	From string `json:"from"`
	// Fields are claimed on the named row. Each must be in the capabilities' claims.
	Fields []string `json:"fields,omitempty"`
	// Publish is a path the addon may publish rows at, each carrying Scope set to the named row,
	// so a peer it publishes can only be on the granted tunnel.
	Publish string `json:"publish,omitempty"`
	Scope   string `json:"scope,omitempty"`
	// ScopeBy says what the scope field holds: "id", the default, for a ref such as a peer's
	// interface, or "name", the named row's name, for a field that names an interface by name, as
	// an address's does.
	ScopeBy string `json:"scope-by,omitempty"`
	// SetPorts lets the addon replace the named service's ports with set-ports, with no commit
	// (A-710). The ref must be to /firewall/service-list, and the service's owner the addon.
	SetPorts bool `json:"set-ports,omitempty"`
}

// ServicePath is the object a set-ports grant names.
const ServicePath = "/firewall/service-list"

var kinds = map[string]schema.Kind{"collection": schema.Collection, "ordered": schema.Ordered, "singleton": schema.Singleton}

func (m *Manifest) objectPath(rel string) string {
	if rel == "" {
		return m.Root()
	}
	return m.Root() + "/" + rel
}

func (m *Manifest) checkObjects() error {
	seen := map[string]bool{}
	for i := range m.Objects {
		o := &m.Objects[i]
		if o.Path != "" && !pathRE.MatchString("/"+o.Path) {
			return fmt.Errorf("manifest: object path %q", o.Path)
		}
		p := m.objectPath(o.Path)
		if seen[p] {
			return fmt.Errorf("manifest: object %s declared twice", p)
		}
		seen[p] = true
		if _, ok := kinds[o.Kind]; !ok {
			return fmt.Errorf("manifest: object %s: kind %q must be collection, ordered or singleton", p, o.Kind)
		}
		if strings.TrimSpace(o.Title) == "" || strings.TrimSpace(o.Help) == "" {
			return fmt.Errorf("manifest: object %s: needs a title and help", p)
		}
		for _, g := range o.Grants {
			if err := m.checkGrant(p, o, g); err != nil {
				return err
			}
		}
	}
	// Built once to check every field's type, default and range, the way the core's own
	// declarations are checked at start.
	if _, err := m.SchemaObjects(); err != nil {
		return err
	}
	return nil
}

func (m *Manifest) checkGrant(p string, o *Object, g GrantDecl) error {
	i := slices.IndexFunc(o.Fields, func(f FieldDecl) bool { return f.Name == g.From })
	if i < 0 || o.Fields[i].Type != "ref" {
		return fmt.Errorf("manifest: object %s: grant from %q must be a ref field", p, g.From)
	}
	target := o.Fields[i].Ref
	if len(g.Fields) == 0 && g.Publish == "" && !g.SetPorts {
		return fmt.Errorf("manifest: object %s: grant from %s grants nothing", p, g.From)
	}
	if g.SetPorts {
		if !m.Capabilities.SetPorts {
			return fmt.Errorf("manifest: object %s: grant from %s sets a service's ports, which the capabilities don't list", p, g.From)
		}
		if target != ServicePath {
			return fmt.Errorf("manifest: object %s: a set-ports grant's ref must be to %s, not %s", p, ServicePath, target)
		}
	}
	for _, f := range g.Fields {
		if !slices.Contains(m.ClaimFields(target), f) {
			return fmt.Errorf("manifest: object %s: grant claims %s %s, which the capabilities don't list", p, target, f)
		}
	}
	if g.Publish != "" {
		if !m.MayPublish(g.Publish) {
			return fmt.Errorf("manifest: object %s: grant publishes %s, which the capabilities don't list", p, g.Publish)
		}
		if !fieldRE.MatchString(g.Scope) {
			return fmt.Errorf("manifest: object %s: a grant to publish %s needs the scope field its rows carry", p, g.Publish)
		}
	}
	if g.ScopeBy != "" && g.ScopeBy != "id" && g.ScopeBy != "name" {
		return fmt.Errorf("manifest: object %s: scope-by is id or name, not %q", p, g.ScopeBy)
	}
	if g.ScopeBy != "" && g.Publish == "" {
		return fmt.Errorf("manifest: object %s: scope-by is for a grant to publish", p)
	}
	return nil
}

// SchemaObjects builds the addon's objects for the registry. Grants name the addon as
// owner, addon:<name> (A-663).
func (m *Manifest) SchemaObjects() ([]*schema.Object, error) {
	var out []*schema.Object
	for i := range m.Objects {
		d := &m.Objects[i]
		p := m.objectPath(d.Path)
		o := &schema.Object{Path: p, Title: d.Title, Help: d.Help, Kind: kinds[d.Kind], Key: d.Key}
		for _, fd := range d.Fields {
			f, err := buildField(p, fd)
			if err != nil {
				return nil, err
			}
			o.Fields = append(o.Fields, f)
		}
		for _, sd := range d.Status {
			t, err := buildType(p, FieldDecl{Name: sd.Name, Type: sd.Type, Values: sd.Values, Elem: sd.Elem})
			if err != nil {
				return nil, err
			}
			if sd.Help == "" {
				return nil, fmt.Errorf("manifest: %s status %s: no help", p, sd.Name)
			}
			o.Status = append(o.Status, schema.StatusField{Name: sd.Name, Type: t, Help: sd.Help, Watchable: sd.Watchable})
		}
		for _, ad := range d.Actions {
			if !fieldRE.MatchString(ad.Name) || ad.Help == "" {
				return nil, fmt.Errorf("manifest: %s action %q: a name and help", p, ad.Name)
			}
			a := schema.Action{Name: ad.Name, Help: ad.Help, Scope: schema.ScopeEither}
			for _, fd := range ad.Args {
				f, err := buildField(p, fd)
				if err != nil {
					return nil, err
				}
				a.Args = append(a.Args, f)
			}
			o.Actions = append(o.Actions, a)
		}
		if len(d.Grants) > 0 {
			o.GrantsIn = grantsFunc(m.Owner(), d)
		}
		out = append(out, o)
	}
	// The registry's own checks: names, keys, defaults against types.
	if len(out) > 0 {
		if _, err := schema.NewRegistry(withRefTargets(out)); err != nil {
			return nil, fmt.Errorf("manifest: %w", err)
		}
	}
	return out, nil
}

// Owner is the managed-layer owner the addon writes as.
// OwnerPrefix starts every addon owner's name in the managed layer (A-663).
const OwnerPrefix = "addon:"

func (m *Manifest) Owner() string { return OwnerPrefix + m.Name }

// withRefTargets adds stand-ins for objects outside the addon that its refs name, so the
// registry's checks can run on the addon's objects alone. The real targets are checked when the
// whole registry is built.
func withRefTargets(objs []*schema.Object) []*schema.Object {
	have := map[string]bool{}
	for _, o := range objs {
		have[o.Path] = true
	}
	out := slices.Clone(objs)
	for _, o := range objs {
		for _, f := range o.Fields {
			t := f.Type
			if l, ok := t.(schema.ListType); ok {
				t = l.Elem
			}
			if r, ok := t.(schema.RefType); ok && !have[r.Path] {
				have[r.Path] = true
				out = append(out, &schema.Object{Path: r.Path, Title: "target", Help: "target", Kind: schema.Collection,
					Key: "name", Fields: []schema.Field{{Name: "name", Type: schema.Label, Required: true, Help: "name"}}})
			}
		}
	}
	return out
}

func grantsFunc(owner string, d *Object) func(schema.Row, *schema.Config) []schema.Claim {
	grants := slices.Clone(d.Grants)
	targets := map[string]string{}
	for _, f := range d.Fields {
		if f.Type == "ref" {
			targets[f.Name] = f.Ref
		}
	}
	return func(r schema.Row, c *schema.Config) []schema.Claim {
		var out []schema.Claim
		for _, g := range grants {
			id := r.Get(g.From).Str()
			if id == "" {
				continue
			}
			if len(g.Fields) > 0 {
				out = append(out, schema.Claim{Owner: owner, Path: targets[g.From], ID: id, Fields: slices.Clone(g.Fields)})
			}
			if g.SetPorts {
				out = append(out, schema.Claim{Owner: owner, Path: targets[g.From], ID: id, SetPorts: true})
			}
			if g.Publish != "" {
				scope := id
				if g.ScopeBy == "name" {
					// The named row's name, as the config has it now: a row that's gone grants nothing.
					t, ok := c.Row(targets[g.From], id)
					if !ok || t.Get("name").Str() == "" {
						continue
					}
					scope = t.Get("name").Str()
				}
				out = append(out, schema.Claim{Owner: owner, Path: g.Publish, Publish: true, ScopeField: g.Scope, ScopeValue: scope})
			}
		}
		return out
	}
}

func buildField(p string, fd FieldDecl) (schema.Field, error) {
	if !fieldRE.MatchString(fd.Name) {
		return schema.Field{}, fmt.Errorf("manifest: %s: bad field name %q", p, fd.Name)
	}
	t, err := buildType(p, fd)
	if err != nil {
		return schema.Field{}, err
	}
	imp := schema.Live
	if fd.Restart {
		imp = schema.Restart
	}
	group := fd.Group
	if group == "" {
		group = "General"
	}
	return schema.Field{Name: fd.Name, Type: t, Default: fd.Default, Required: fd.Required, Impact: imp, Group: group, Help: fd.Help}, nil
}

func bound(v *int64, def int64) int64 {
	if v == nil {
		return def
	}
	return *v
}

func buildType(p string, fd FieldDecl) (schema.Type, error) {
	bad := func(why string) error { return fmt.Errorf("manifest: %s %s: %s", p, fd.Name, why) }
	maxLen := fd.MaxLen
	switch fd.Type {
	case "string", "text":
		if maxLen == 0 {
			maxLen = 256
		}
		if maxLen < 1 || maxLen > 4096 {
			return nil, bad("max-len 1 to 4096")
		}
		if fd.Type == "text" {
			return schema.Text(maxLen), nil
		}
		return schema.String(maxLen), nil
	case "label":
		return schema.Label, nil
	case "int":
		lo, hi := bound(fd.Min, 0), bound(fd.Max, 1<<31-1)
		if lo > hi {
			return nil, bad("min above max")
		}
		return schema.Int(lo, hi), nil
	case "bool":
		return schema.Bool, nil
	case "enum":
		if len(fd.Values) == 0 {
			return nil, bad("an enum needs values")
		}
		for _, v := range fd.Values {
			if !fieldRE.MatchString(v) {
				return nil, bad(fmt.Sprintf("enum value %q", v))
			}
		}
		return schema.Enum(fd.Values...), nil
	case "duration": // min and max in seconds
		lo, hi := bound(fd.Min, 0), bound(fd.Max, 366*24*3600)
		if lo > hi {
			return nil, bad("min above max")
		}
		return schema.Duration(time.Duration(lo)*time.Second, time.Duration(hi)*time.Second), nil
	case "size":
		lo, hi := bound(fd.Min, 0), bound(fd.Max, 1<<40)
		return schema.Size(lo, hi), nil
	case "ip":
		return schema.IP, nil
	case "prefix":
		return schema.Prefix, nil
	case "host":
		return schema.HostOrIP, nil
	case "endpoint":
		return schema.Endpoint, nil
	case "interface":
		return schema.IfName, nil
	case "secret":
		return schema.Secret, nil
	case "ref":
		if !pathRE.MatchString(fd.Ref) {
			return nil, bad("ref needs the path of the object it names")
		}
		return schema.Ref(fd.Ref), nil
	case "list", "set":
		if fd.Elem == "list" || fd.Elem == "set" || fd.Elem == "" {
			return nil, bad("a list needs an element type, which isn't a list")
		}
		e, err := buildType(p, FieldDecl{Name: fd.Name, Type: fd.Elem, Values: fd.Values, Min: fd.Min, Max: fd.Max, Ref: fd.Ref})
		if err != nil {
			return nil, err
		}
		if maxLen == 0 {
			maxLen = 64
		}
		if maxLen > 1024 {
			return nil, bad("a list holds at most 1024")
		}
		if fd.Type == "set" {
			return schema.Set(e, maxLen), nil
		}
		return schema.List(e, maxLen), nil
	}
	return nil, bad(fmt.Sprintf("unknown type %q", fd.Type))
}
