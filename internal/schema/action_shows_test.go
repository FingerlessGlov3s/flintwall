package schema

import (
	"strings"
	"testing"
)

// showsObject is an object with one read action, which a test changes.
func showsObject(a Action) *Object {
	if a.Name == "" {
		a.Name = "list"
	}
	a.Needs, a.ReadOnly, a.Scope = "read", true, ScopeObject
	return &Object{Path: "/x/shows", Actions: []Action{a}}
}

func TestCheckActionsShows(t *testing.T) {
	refused := []struct {
		name string
		a    Action
		want string
	}{
		{"unknown shows", Action{Shows: "grid"}, "Shows must be lines or table"},
		{"shows with a file result", Action{Shows: ShowsLines, Result: ResultFile}, "Shows is for an answer that is an object"},
		{"shows with a candidate result", Action{Shows: ShowsTable, Result: ResultCandidate}, "Shows is for an answer that is an object"},
		{"key without shows", Action{ShowsKey: "rows"}, "ShowsKey and Columns need Shows"},
		{"columns without shows", Action{Columns: []string{"a"}}, "ShowsKey and Columns need Shows"},
		{"columns on lines", Action{Shows: ShowsLines, Columns: []string{"a"}}, "Columns are for a table"},
	}
	for _, c := range refused {
		a := c.a
		if c.a.Result == ResultCandidate {
			a.Args = []Field{{Name: "candidate"}} // so the refusal is Shows', not the candidate rule's
		}
		err := checkActions(showsObject(a))
		if err == nil {
			t.Errorf("%s: accepted", c.name)
		} else if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: refused with %q, want it to say %q", c.name, err, c.want)
		}
	}
	accepted := []struct {
		name string
		a    Action
	}{
		{"nothing", Action{}},
		{"lines", Action{Shows: ShowsLines}},
		{"lines with a key", Action{Shows: ShowsLines, ShowsKey: "text"}},
		{"table", Action{Shows: ShowsTable, ShowsKey: "rows", Columns: []string{"name", "size"}}},
		{"table with no columns", Action{Shows: ShowsTable}},
	}
	for _, c := range accepted {
		if err := checkActions(showsObject(c.a)); err != nil {
			t.Errorf("%s: refused: %v", c.name, err)
		}
	}
}

// TestActionMetaShows has the declaration reach the surfaces.
func TestActionMetaShows(t *testing.T) {
	o := showsObject(Action{Shows: ShowsTable, ShowsKey: "rows", Columns: []string{"a", "b"}})
	m := actionMetas(o)
	if len(m) != 1 || m[0].Shows != ShowsTable || m[0].ShowsKey != "rows" || len(m[0].Columns) != 2 || m[0].Columns[1] != "b" {
		t.Errorf("meta = %+v", m)
	}
}
