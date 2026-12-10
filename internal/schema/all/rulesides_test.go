package all

import (
	"slices"
	"testing"
)

// The rule form draws Source and Destination side by side, each with the same rows in the same order, so a
// person fills in both ends together. The order of the fields in a group is the order the page draws them in.
func TestRuleFormSourceAndDestinationLineUp(t *testing.T) {
	var rule form
	for _, f := range forms(t) {
		if f.path == "/firewall/rule" && f.what == "/firewall/rule" {
			rule = f
		}
	}
	if rule.path == "" {
		t.Fatal("no rule form")
	}
	names := func(group string, common bool) []string {
		var out []string
		for _, f := range rule.fields {
			if f.Group == group && (!common || !f.Advanced) {
				out = append(out, f.Name)
			}
		}
		return out
	}
	src := names("Source", true)
	dst := names("Destination", true)
	wantSrc := []string{"from", "src-address", "src-alias", "src-port", "src-service", "in-interface"}
	wantDst := []string{"to", "dst-address", "dst-alias", "dst-port", "dst-service", "out-interface"}
	if !slices.Equal(src, wantSrc) {
		t.Errorf("source (common) = %v, want %v", src, wantSrc)
	}
	if !slices.Equal(dst, wantDst) {
		t.Errorf("destination (common) = %v, want %v", dst, wantDst)
	}
	// Control: the old layout had the ports, services and interfaces behind Show advanced, or in other groups.
	for _, n := range []string{"src-port", "src-service", "in-interface", "out-interface"} {
		for _, f := range rule.fields {
			if f.Name == n && (f.Advanced || (f.Group != "Source" && f.Group != "Destination")) {
				t.Errorf("%s is advanced or in group %s", n, f.Group)
			}
		}
	}
	// The advanced rows are on the same side, too.
	for _, n := range []string{"src-mac-address", "orig-src-address", "src-address-type"} {
		if !slices.Contains(names("Source", false), n) {
			t.Errorf("%s is not in Source", n)
		}
	}
	for _, n := range []string{"orig-dst-address", "dst-address-type", "dst-interface"} {
		if !slices.Contains(names("Destination", false), n) {
			t.Errorf("%s is not in Destination", n)
		}
	}
	// The groups come in this order, Source then Destination right after General.
	var order []string
	for _, f := range rule.fields {
		if len(order) == 0 || order[len(order)-1] != f.Group {
			order = append(order, f.Group)
		}
	}
	if len(order) < 3 || order[0] != "General" || order[1] != "Source" || order[2] != "Destination" {
		t.Errorf("groups in order = %v", order)
	}
}
