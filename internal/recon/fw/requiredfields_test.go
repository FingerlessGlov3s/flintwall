package fw

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// A config with a required field missing is refused at validation, and nothing that runs before that
// refusal (the lockout check compiles the candidate) may panic on it. For every object the schema
// declares, one row is made from the object's required fields, and then each required field is left
// out in turn: validation must say E-REQUIRED for exactly that field, and the firewall's compile and
// its lockout check must answer, with an error or not, and never panic (UX fixes 1).

// madeRows makes a row of path from its required fields, with the rows it refers to.
type madeRows struct {
	reg  *schema.Registry
	b    *schema.Builder
	made map[string]string // path to the id of a row made for others to refer to
	seq  int
	deep int
}

func (m *madeRows) row(path string, skip string, over ...map[string]string) (schema.Row, bool) {
	o := m.reg.Object(path)
	if o == nil || m.deep > 6 {
		return schema.Row{}, false
	}
	m.deep++
	defer func() { m.deep-- }()
	m.seq++
	id := fmt.Sprintf("r%04d", m.seq)
	if o.Kind == schema.Singleton {
		id = schema.SingletonID
	}
	r := schema.NewRow(id, "")
	for name, v := range schema.ExampleRow(o, func(target string) (string, bool) {
		if id, ok := m.made[target]; ok {
			return id, true
		}
		dep, ok := m.row(target, "")
		if !ok {
			return "", false
		}
		m.b.Put(target, dep)
		m.made[target] = dep.ID
		return dep.ID, true
	}) {
		if name != skip {
			r = r.With(name, v)
		}
	}
	// An enum's other values, so the actions of a row all reach the compiler (mangle's chain missing under
	// change-ttl is the case that panicked, where the first action returns before it).
	for name, word := range first(over) {
		if name == skip {
			continue
		}
		if v, err := o.Field(name).Type.Normalize(word); err == nil {
			r = r.With(name, v)
		}
	}
	return r, true
}

func panics(f func()) (msg string) {
	defer func() {
		if p := recover(); p != nil {
			msg = fmt.Sprint(p)
		}
	}()
	f()
	return ""
}

func TestMissingRequiredFieldNeverPanics(t *testing.T) {
	reg, err := simRegistry()
	if err != nil {
		t.Fatal(err)
	}
	f, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	sessions := []recon.SessionPath{
		{Source: netip.MustParseAddrPort("192.0.2.10:50000"), Local: netip.MustParseAddrPort("192.0.2.1:22")},
		{Source: netip.MustParseAddrPort("[2001:db8:1::10]:50000"), Local: netip.MustParseAddrPort("[2001:db8:1::1]:22")},
	}
	// Every config carries a management zone on eth0, so the lockout check compiles it as it does for a session.
	base := func(b *schema.Builder) {
		o := reg.Object("/firewall/zone")
		row := schema.NewRow("zmgmt", "")
		for k, v := range map[string]any{"name": "MGMT", "interfaces": []any{"eth0"}, "management": []any{"ssh"}} {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatal(err)
			}
			row = row.With(k, val)
		}
		b.Put("/firewall/zone", row)
	}
	run := func(c *schema.Config) string {
		return panics(func() {
			// Compile turns a panic into an error as a last resort; that is still a fault here, the row
			// should be refused by a check of its own.
			if _, err := f.Compile(simEffective(reg, c, nil)); err != nil && strings.Contains(err.Error(), "can't be compiled from this config") {
				panic(err.Error())
			}
			for _, s := range sessions {
				f.lockoutOn(schema.EmptyConfig(), c, s, "eth0")
				f.lockoutOn(c, schema.EmptyConfig(), s, "eth0")
			}
		})
	}

	// The control: the detector sees a panic, and a row with every required field is valid and compiles.
	if run(nil) == "" {
		t.Fatal("the panic detector found nothing in a run that must panic (a nil config)")
	}
	tried, missing := 0, 0
	for _, path := range reg.Paths() {
		o := reg.Object(path)
		var required []string
		for i := range o.Fields {
			if o.Fields[i].Required {
				required = append(required, o.Fields[i].Name)
			}
		}
		if len(required) == 0 {
			continue
		}
		// Each value of each required enum in turn, with the others as the example has them.
		variants := []map[string]string{nil}
		for i := range o.Fields {
			if e, ok := o.Fields[i].Type.(schema.EnumType); ok && o.Fields[i].Required {
				for _, w := range e.Values {
					variants = append(variants, map[string]string{o.Fields[i].Name: w})
				}
			}
		}
		for _, over := range variants {
			m := &madeRows{reg: reg, b: schema.EmptyConfig().Edit(), made: map[string]string{}}
			base(m.b)
			whole, ok := m.row(path, "", over)
			if !ok {
				break
			}
			m.b.Put(path, whole)
			full := m.b.Done()
			for _, p := range schema.ValidateRows(reg, full) {
				if p.Code == "E-REQUIRED" && p.Path == path && !whole.Get(p.Field).IsZero() {
					t.Errorf("%s %v: %s is given and is said to be missing", path, over, p.Field)
				}
			}
			if msg := run(full); msg != "" {
				t.Errorf("%s %v: panic with every required field given: %s", path, over, firstLine(msg))
			}
			for _, field := range required {
				m := &madeRows{reg: reg, b: schema.EmptyConfig().Edit(), made: map[string]string{}}
				base(m.b)
				r, ok := m.row(path, field, over)
				// A field the generator could not fill (a reference to a row it could not make) is not tried.
				if !ok || whole.Get(field).IsZero() || !r.Get(field).IsZero() {
					continue
				}
				m.b.Put(path, r)
				c := m.b.Done()
				tried++
				found := false
				for _, p := range schema.ValidateRows(reg, c) {
					if p.Code == "E-REQUIRED" && p.Path == path && p.Field == field {
						found = true
					}
				}
				if !found {
					missing++
					t.Errorf("%s %v: %s left out is not refused as E-REQUIRED", path, over, field)
				}
				if msg := run(c); msg != "" {
					t.Errorf("%s %v: %s left out: panic: %s", path, over, field, firstLine(msg))
				}
			}
		}
	}
	if tried < 100 {
		t.Fatalf("only %d object and field pairs were tried: the generator reads too little of the schema", tried)
	}
	t.Logf("%d required fields left out in turn over %d objects: refused at validation each (%d not), no panic", tried, len(reg.Paths()), missing)
}

func firstLine(s string) string { return strings.SplitN(s, "\n", 2)[0] }

func first(m []map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	return m[0]
}
