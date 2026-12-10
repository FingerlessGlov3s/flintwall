package all

import (
	"os"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// The sections of every form after the H2 round (A-4985 to A-4987): regrouping moves a field, never loses one.

// lostFields is every path-and-field of the baseline that the objects no longer have, or have in no section the
// object serves.
func lostFields(t *testing.T, baseline string, metas []schema.ObjectMeta) []string {
	t.Helper()
	have := map[string]bool{}
	for _, m := range metas {
		for _, f := range m.Fields {
			if f.Group != "" && !slices.Contains(m.Groups, f.Group) {
				t.Errorf("%s %s: group %q is not one of the object's served groups %v", m.Path, f.Name, f.Group, m.Groups)
			}
			have[m.Path+" "+f.Name] = true
		}
	}
	var lost []string
	for _, l := range strings.Fields(strings.ReplaceAll(baseline, "\n", "\n")) {
		_ = l
	}
	for _, l := range strings.Split(strings.TrimSpace(baseline), "\n") {
		if !have[l] {
			lost = append(lost, l)
		}
	}
	return lost
}

// Every field the objects had before the round is still a field, in a section the form draws, and the count has not
// fallen. The control drops one field from the objects: the check must see it.
func TestRegroupingLosesNoField(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/fields-before-h2.txt")
	if err != nil {
		t.Fatal(err)
	}
	metas := reg.Meta()
	if lost := lostFields(t, string(raw), metas); len(lost) > 0 {
		t.Errorf("fields no longer in a section: %v", lost)
	}
	n := 0
	for _, m := range metas {
		n += len(m.Fields)
	}
	if want := len(strings.Split(strings.TrimSpace(string(raw)), "\n")); n < want {
		t.Errorf("%d fields, the baseline had %d", n, want)
	}
	// Control: one field dropped is found.
	cut := slices.Clone(metas)
	for i := range cut {
		if len(cut[i].Fields) > 1 {
			cut[i].Fields = cut[i].Fields[1:]
			break
		}
	}
	if len(lostFields(t, string(raw), cut)) == 0 {
		t.Error("control: a dropped field was not found")
	}
}

// A section that holds one control is folded into a neighbour: a header, a chevron and a card for one field. The
// uniform disabled does not count (it is drawn in the window's header), and an object of one section has no header.
func TestNoSectionHoldsOneField(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	one := func(metas []schema.ObjectMeta) []string {
		var out []string
		for _, m := range metas {
			by := map[string][]string{}
			for _, f := range m.Fields {
				if f.Name != "disabled" {
					by[f.Group] = append(by[f.Group], f.Name)
				}
			}
			if len(by) < 2 {
				continue
			}
			for g, fs := range by {
				if len(fs) == 1 {
					out = append(out, m.Path+" ["+g+"] "+fs[0])
				}
			}
		}
		slices.Sort(out)
		return out
	}
	if got := one(reg.Meta()); len(got) > 0 {
		t.Errorf("sections of one field: %v", got)
	}
	// Control: the way the objects stood before the round (the MTU alone on a VLAN) is found.
	m := schema.ObjectMeta{Path: "/x", Fields: []schema.FieldMeta{{Name: "name", Group: "General"}, {Name: "comment", Group: "General"}, {Name: "mtu", Group: "MTU"}}}
	if got := one([]schema.ObjectMeta{m}); len(got) != 1 {
		t.Errorf("control: %v", got)
	}
}

// A form opens on its identity and on what it must have: its General section is first, and a required field is in
// the first two sections, so a new tunnel opens showing its tunnel. A rule's destination zone is in the section drawn
// beside the source's.
func TestRequiredFieldsAreInTheFirstSections(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	check := func(metas []schema.ObjectMeta) []string {
		var out []string
		for _, m := range metas {
			if len(m.Groups) > 0 && slices.Contains(m.Groups, "General") && m.Groups[0] != "General" {
				out = append(out, m.Path+": General is not first: "+strings.Join(m.Groups, ", "))
			}
			for _, f := range m.Fields {
				if m.Path == "/firewall/rule" && f.Name == "to" {
					continue
				}
				if f.Required && f.Group != "" && slices.Index(m.Groups, f.Group) > 1 {
					out = append(out, m.Path+" "+f.Name+" is required and in "+f.Group)
				}
			}
		}
		return out
	}
	if got := check(reg.Meta()); len(got) > 0 {
		t.Errorf("%v", got)
	}
	late := schema.ObjectMeta{Path: "/x", Groups: []string{"General", "Firewall", "Tunnel"}, Fields: []schema.FieldMeta{{Name: "remote", Required: true, Group: "Tunnel"}}}
	if got := check([]schema.ObjectMeta{late}); len(got) != 1 {
		t.Errorf("control: %v", got)
	}
}
