package all

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// Every object's fields come in one run per group, in the order the schema serves its groups, and the
// uniform disabled leads General while comment ends it.
func TestFieldsComeInOneRunPerGroupInServedOrder(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range reg.Meta() {
		var runs []string
		for _, f := range m.Fields {
			if len(runs) == 0 || runs[len(runs)-1] != f.Group {
				runs = append(runs, f.Group)
			}
		}
		seen := map[string]bool{}
		for _, g := range runs {
			if seen[g] {
				t.Errorf("%s: group %q is more than one run", m.Path, g)
			}
			seen[g] = true
		}
		// The served groups are every group, in the order of the runs (fields with no group are last).
		want := slices.DeleteFunc(slices.Clone(runs), func(g string) bool { return g == "" })
		if !slices.Equal(m.Groups, want) {
			t.Errorf("%s: groups %v, fields run in %v", m.Path, m.Groups, want)
		}
		var general []string
		for _, f := range m.Fields {
			if f.Group == "General" {
				general = append(general, f.Name)
			}
		}
		if i := slices.Index(general, "disabled"); i > 0 {
			t.Errorf("%s: disabled is not first in General: %v", m.Path, general)
		}
		if i := slices.Index(general, "comment"); i >= 0 && i != len(general)-1 {
			t.Errorf("%s: comment is not last in General: %v", m.Path, general)
		}
	}
}

// The order written in the table is the one served, and a group the table doesn't name follows.
func TestGroupOrderIsServed(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range groupOrder {
		var got []string
		for _, m := range reg.Meta() {
			if m.Path == path {
				got = m.Groups
			}
		}
		if len(got) < len(want) || !slices.Equal(got[:len(want)], want) {
			t.Errorf("%s: served %v, table %v", path, got, want)
		}
	}
	// Control: an object the table does not list keeps the order it was declared in.
	for _, m := range reg.Meta() {
		if m.Path == "/interface/vlan" && (len(m.Groups) == 0 || m.Groups[0] != "General") {
			t.Errorf("/interface/vlan: %v", m.Groups)
		}
	}
}

// A name in a table that no object has fails the build: each table, with the unchanged tables as the
// control.
func TestSectionsTablesNameRealThings(t *testing.T) {
	if _, err := Registry(); err != nil {
		t.Fatalf("control: %v", err)
	}
	plant := func(name string, set func(), undo func()) {
		t.Helper()
		set()
		defer undo()
		if _, err := Registry(); err == nil {
			t.Errorf("%s: a planted bad name did not fail the registry build", name)
		}
	}
	plant("group order path", func() { groupOrder["/no/such"] = []string{"General"} }, func() { delete(groupOrder, "/no/such") })
	plant("group order group", func() { groupOrder["/ip/dns"] = append(slices.Clone(groupOrder["/ip/dns"]), "Nope") },
		func() { groupOrder["/ip/dns"] = groupOrder["/ip/dns"][:len(groupOrder["/ip/dns"])-1] })
	plant("advanced field", func() { advanced["/ip/address"] = append(slices.Clone(advanced["/ip/address"]), "nope") },
		func() { advanced["/ip/address"] = advanced["/ip/address"][:len(advanced["/ip/address"])-1] })
	plant("advanced path", func() { advanced["/no/such"] = []string{"x"} }, func() { delete(advanced, "/no/such") })
	plant("parent field", func() { parents["/interface/wireguard/peer"] = "nope" }, func() { parents["/interface/wireguard/peer"] = "interface" })
}

func TestAdvancedAndParentsAreServed(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range reg.Meta() {
		switch m.Path {
		case "/routing/bgp/peer":
			for _, f := range m.Fields {
				if f.Name == "hold-time" && f.Advanced {
					t.Error("hold-time is the first thing a peer sets: it is not advanced")
				}
				if f.Name == "connect-retry" && !f.Advanced {
					t.Error("connect-retry is a protocol timer nearly every box keeps")
				}
			}
		case "/interface/wireguard/peer":
			if m.Parent == nil || m.Parent.Path != "/interface/wireguard" || m.Parent.Field != "interface" {
				t.Errorf("parent: %+v", m.Parent)
			}
		case "/interface/wireguard":
			if m.Parent != nil {
				t.Errorf("a top object has a parent: %+v", m.Parent)
			}
		}
	}
}

func TestTitlesUnique(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, m := range reg.Meta() {
		if p, dup := seen[m.Title]; dup {
			t.Errorf("title %q is on both %s and %s", m.Title, p, m.Path)
		}
		seen[m.Title] = m.Path
	}
}

var _ = schema.Version
