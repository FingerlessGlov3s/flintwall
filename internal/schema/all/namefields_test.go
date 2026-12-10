package all

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
)

func isIfNameType(t schema.Type) bool {
	if s, ok := t.(schema.StringType); ok {
		return s.Rule == schema.IfName.Rule && s.Pattern != nil && s.Pattern.String() == schema.IfName.Pattern.String() && s.Canon != nil
	}
	if l, ok := t.(schema.ListType); ok {
		return isIfNameType(l.Elem)
	}
	return false
}

// Every field of the interface-name type is in iface.NameFields, which says what it does with the
// name and which of them the reference check reads. A new field of the type fails here until it is listed.
// The controls: every listed field exists and has the type, so the list can't hold a stale entry, and the
// reference check's fields are a part of it.
func TestEveryInterfaceNameFieldIsListed(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]iface.NameField{}
	for _, f := range iface.NameFields {
		k := f.Path + " " + f.Field
		if _, dup := listed[k]; dup {
			t.Errorf("%s is listed twice", k)
		}
		listed[k] = f
	}
	seen := map[string]bool{}
	for _, p := range reg.Paths() {
		for _, f := range reg.Object(p).Fields {
			if !isIfNameType(f.Type) {
				continue
			}
			k := p + " " + f.Name
			seen[k] = true
			l, ok := listed[k]
			if !ok {
				t.Errorf("%s holds an interface name and is not in iface.NameFields", k)
				continue
			}
			if _, isList := f.Type.(schema.ListType); isList != l.Many {
				t.Errorf("%s: listed with many=%v, the field is a list: %v", k, l.Many, isList)
			}
		}
	}
	for k := range listed {
		if !seen[k] {
			t.Errorf("%s is in iface.NameFields and is not an interface-name field", k)
		}
	}
	checked := 0
	for _, f := range iface.NameFields {
		if f.Role == iface.NameChecked {
			checked++
		}
	}
	// 14 before the list, and each package added since by the reference check's own test (ifref_test.go).
	want := 14
	for _, g := range refGroups {
		want += len(g.rows)
	}
	if checked != want {
		t.Errorf("the reference check reads %d fields, and the tests name %d", checked, want)
	}
}
