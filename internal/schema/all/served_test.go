package all

import (
	"encoding/json"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

type servedType struct {
	Kind      string            `json:"kind"`
	ValueHelp map[string]string `json:"value-help"`
	Values    []string          `json:"values"`
}

type servedField struct {
	Name     string     `json:"name"`
	Computed bool       `json:"computed"`
	Type     servedType `json:"type"`
}

func servedObjects(t *testing.T) map[string][]servedField {
	t.Helper()
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(reg.Meta())
	if err != nil {
		t.Fatal(err)
	}
	var objs []struct {
		Path   string        `json:"path"`
		Fields []servedField `json:"fields"`
	}
	if err := json.Unmarshal(b, &objs); err != nil {
		t.Fatal(err)
	}
	out := map[string][]servedField{}
	for _, o := range objs {
		out[o.Path] = o.Fields
	}
	return out
}

// The schema as /rest/schema serves it flags what the box makes (M8-2-BOXSET), and only that.
func TestServedSchemaFlagsComputedFields(t *testing.T) {
	served := servedObjects(t)
	got := map[string]bool{}
	for path, fs := range served {
		for _, f := range fs {
			if f.Computed {
				got[path+" "+f.Name] = true
			}
		}
	}
	want := map[string]bool{"/system/user/api-token token-id": true, "/system/user/api-token created": true}
	for k := range want {
		if !got[k] {
			t.Errorf("%s is not served as computed", k)
		}
	}
	for k := range got {
		if !want[k] {
			t.Errorf("%s is served as computed: a new computed field needs its place here and in the catalogue", k)
		}
	}
	// Controls: the fields beside them are not.
	for _, f := range served["/system/user/api-token"] {
		if (f.Name == "name" || f.Name == "expires" || f.Name == "comment") && f.Computed {
			t.Errorf("%s is served as computed", f.Name)
		}
	}
}

// Enums with their values' help, as the firewall's actions and zone and policy enums have (M8-2-ENUMHELP).
func TestServedEnumValueHelp(t *testing.T) {
	served := servedObjects(t)
	want := []struct{ path, field string }{
		{"/firewall/rule", "action"}, {"/firewall/nat", "action"}, {"/firewall/mangle", "action"},
		{"/firewall/policy", "default-action"}, {"/firewall/policy", "tracking"}, {"/firewall/zone", "role"},
	}
	for _, w := range want {
		var f *servedField
		for i := range served[w.path] {
			if served[w.path][i].Name == w.field {
				f = &served[w.path][i]
			}
		}
		if f == nil {
			t.Errorf("%s %s is not served", w.path, w.field)
			continue
		}
		// Every value has its help, and nothing else does.
		if len(f.Type.ValueHelp) != len(f.Type.Values) {
			t.Errorf("%s %s: help for %d of %d values", w.path, w.field, len(f.Type.ValueHelp), len(f.Type.Values))
		}
		for _, v := range f.Type.Values {
			if f.Type.ValueHelp[v] == "" {
				t.Errorf("%s %s: no help for %s", w.path, w.field, v)
			}
		}
	}
}

// Every enum's value help is for a word the enum has: the registry refuses a misspelt one, and this reads the
// whole schema again with the same check, and shows the check can fail.
func TestEveryValueHelpKeyIsAValue(t *testing.T) {
	n := 0
	for _, o := range Objects() {
		check := func(where string, f schema.Field) {
			if err := schema.CheckValueHelp(f.Type); err != nil {
				t.Errorf("%s %s: %v", where, f.Name, err)
			}
			for t2 := f.Type; t2 != nil; {
				switch x := t2.(type) {
				case schema.EnumType:
					if len(x.Help) > 0 {
						n++
					}
					t2 = nil
				case schema.ListType:
					t2 = x.Elem
				case schema.OrType:
					t2 = x.Elem
				default:
					t2 = nil
				}
			}
		}
		for _, f := range o.Fields {
			check(o.Path, f)
		}
		for _, a := range o.Actions {
			for _, f := range a.Args {
				check(o.Path+" "+a.Name, f)
			}
		}
	}
	if n < 6 {
		t.Errorf("only %d enums have value help", n)
	}
	// Control: a typo is caught, in the enum and in a list of it, and the same help spelt right is not.
	typo := schema.Enum("accept", "drop").Described(map[string]string{"acept": "Let it through."})
	if schema.CheckValueHelp(typo) == nil || schema.CheckValueHelp(schema.List(typo, 4)) == nil {
		t.Error("a misspelt key passed")
	}
	if err := schema.CheckValueHelp(schema.Enum("accept", "drop").Described(map[string]string{"accept": "Let it through."})); err != nil {
		t.Errorf("control: %v", err)
	}
	if schema.CheckValueHelp(schema.Enum("accept").Described(map[string]string{"accept": " "})) == nil {
		t.Error("an empty help passed")
	}
	// And the registry refuses it at start, so a typo never reaches a box.
	o := schema.Object{Path: "/test/typo", Title: "t", Help: "h", Kind: schema.Singleton, Fields: []schema.Field{{Name: "x", Type: typo, Impact: schema.Live, Help: "h"}}}
	if _, err := schema.NewRegistry([]*schema.Object{&o}); err == nil {
		t.Error("the registry took a misspelt value help")
	}
}
