package all

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

func suggestOf(t schema.Type) *schema.Suggestion {
	switch x := t.(type) {
	case schema.ListType:
		return suggestOf(x.Elem)
	case schema.OrType:
		return suggestOf(x.Elem)
	case schema.StringType:
		return x.Suggest
	}
	return nil
}

// Name fields with a clear target offer that object's names (A-3730). Each suggestion points at a
// real object and a real field of it, and the named fields have the one they should. The controls:
// a mark and a filter chain are the key of no object, so they stay free text.
func TestNameFieldsSuggestTheirTarget(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, p := range reg.Paths() {
		o := reg.Object(p)
		check := func(f schema.Field) {
			s := suggestOf(f.Type)
			// /interface is every kind of interface, not one object: its names are the form's own.
			if s == nil || s.Path == "/interface" {
				return
			}
			n++
			to := reg.Object(s.Path)
			if to == nil || to.Field(s.Field) == nil {
				t.Errorf("%s %s suggests %s %s, which is not a field", p, f.Name, s.Path, s.Field)
			}
		}
		for _, f := range o.Fields {
			check(f)
		}
		for _, a := range o.Actions {
			for _, f := range a.Args {
				check(f)
			}
		}
	}
	if n < 30 {
		t.Errorf("only %d suggestions", n)
	}
	want := []struct{ path, field, target string }{
		{"/firewall/rule", "src-alias", "/firewall/alias-list"},
		{"/firewall/nat", "dst-alias", "/firewall/alias-list"},
		{"/firewall/mangle", "in-zone", "/firewall/zone"},
		{"/firewall/zone", "management-src-alias", "/firewall/alias-list"},
		{"/ipv6/address", "from-pool", "/ipv6/pool"},
		{"/ipv6/nd/prefix", "from-pool", "/ipv6/pool"},
		{"/ip/dhcp-server", "address-pool", "/ip/pool"},
		{"/ipv6/dhcp-server", "delegate-pool", "/ipv6/pool"},
		{"/ipv6/dhcp-client", "pool-name", "/ipv6/pool"},
		{"/ip/dns/view", "zone", "/firewall/zone"},
		{"/system/addon", "listen-zones", "/firewall/zone"},
	}
	for _, w := range want {
		o := reg.Object(w.path)
		if o == nil || o.Field(w.field) == nil {
			t.Errorf("%s %s does not exist", w.path, w.field)
			continue
		}
		if s := suggestOf(o.Field(w.field).Type); s == nil || s.Path != w.target || s.Field != "name" {
			t.Errorf("%s %s suggests %v, want %s name", w.path, w.field, s, w.target)
		}
	}
	for _, c := range []struct{ path, field string }{
		{"/routing/bgp/peer", "in-filter"}, {"/routing/ospf/instance", "out-filter"},
	} {
		if s := suggestOf(reg.Object(c.path).Field(c.field).Type); s != nil {
			t.Errorf("%s %s is a filter chain, which is no object's key, and suggests %v", c.path, c.field, s)
		}
	}
	for _, p := range []string{"/firewall/rule", "/firewall/nat", "/firewall/mangle"} {
		for _, f := range reg.Object(p).Fields {
			if f.Name == "set-mark" || f.Name == "match-mark" {
				if s := suggestOf(f.Type); s != nil {
					t.Errorf("%s %s is a mark and suggests %v", p, f.Name, s)
				}
			}
		}
	}
}
