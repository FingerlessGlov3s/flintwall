package schema

import (
	"strings"
	"testing"
)

// A merged column and a list's default columns are served with the object, and the registry refuses one that
// names what the object doesn't have: a merged column of an unknown field, one of a single field, and a default
// column that is no field, status field or merged column. The control is the same object with every name right.
func TestMergedAndListColumnsAreChecked(t *testing.T) {
	obj := func(m []MergedColumn, l []string) *Object {
		return &Object{Path: "/x/y", Title: "x", Help: "x", Kind: Collection,
			Fields: []Field{{Name: "a", Type: String(10), Help: "a"}, {Name: "b", Type: String(10), Help: "b"}, {Name: "action", Type: Enum("accept", "reject"), Help: "c"}, {Name: "reject-with", Type: String(10), Help: "d"}},
			Status: []StatusField{{Name: "packets", Type: Counter("packets"), Help: "p"}}, Merged: m, ListColumns: l}
	}
	good := obj([]MergedColumn{{Name: "ab", Help: "a and b", Fields: []string{"a", "b"}}}, []string{"merged:ab", "a", "status:packets"})
	ShowWhenIs(good, "action", []any{"reject"}, "reject-with")
	reg, err := NewRegistry([]*Object{good})
	if err != nil {
		t.Fatalf("the control is refused: %v", err)
	}
	m := reg.Meta()[0]
	if len(m.Merged) != 1 || strings.Join(m.Merged[0].Fields, ",") != "a,b" || strings.Join(m.ListColumns, ",") != "merged:ab,a,status:packets" {
		t.Errorf("served %+v %v", m.Merged, m.ListColumns)
	}
	var shown bool
	for _, f := range m.Fields {
		if f.Name == "reject-with" && len(f.ShowWhen) == 1 && f.ShowWhen[0].Field == "action" && len(f.When) == 0 {
			shown = true
		}
	}
	if !shown {
		t.Error("reject-with's show condition is not served, or is served as a condition that refuses")
	}
	for name, o := range map[string]*Object{
		"unknown field":  obj([]MergedColumn{{Name: "ab", Fields: []string{"a", "zz"}}}, nil),
		"one field":      obj([]MergedColumn{{Name: "ab", Fields: []string{"a"}}}, nil),
		"unknown column": obj(nil, []string{"a", "zz"}),
		"unknown merged": obj(nil, []string{"merged:ab"}),
		"unknown status": obj(nil, []string{"status:bytes"}),
	} {
		if _, err := NewRegistry([]*Object{o}); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}
