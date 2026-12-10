package all

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
)

// refGroups are the packages whose interface-name fields E-IF-REF reads, added one package at a time
// (A-3614): each field is a row that names the interface x0. The test below fails for a field that is
// left to its own package's checks, and passes on the controls: a commit that keeps the interface, one
// that removes the row with it, and a name that was never an interface.
var refGroups = []struct {
	name string
	rows []refRow
}{
	{"zones", []refRow{
		{"/firewall/zone", "interfaces", true},
	}},
	{"dhcp-servers", []refRow{
		{"/ip/dhcp-server", "interface", false},
		{"/ipv6/dhcp-server", "interface", false},
	}},
	{"ha", []refRow{
		{"/system/ha/sync", "interface", false},
		{"/system/ha/vrrp", "interface", false},
		{"/system/ha/vrrp", "track-interface", true},
	}},
	{"ipv6 tables", []refRow{ // A-5212: the IPv6 twins of the IPv4 tables, each read as its twin is
		{"/ipv6/address", "interface", false},
		{"/ipv6/neighbor", "interface", false},
		{"/ipv6/settings/interface", "interface", false},
	}},
	{"qos", []refRow{
		{"/queue/htb", "interface", false},
		{"/queue/interface", "interface", false},
		{"/queue/shaper", "interface", false},
	}},
}

type refRow struct {
	path, field string
	many        bool
}

func TestRemovingAnInterfaceThatARowNamesIsRefused(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	// A-3945: an interface made by a PPP client is named in zones as often as a loopback is: each
	// defining object is run through every group.
	for _, definer := range []string{"/interface/loopback", "/interface/pppoe-client", "/interface/l2tp-client"} {
		testRefs(t, reg, definer)
	}
}

func testRefs(t *testing.T, reg *schema.Registry, definer string) {
	build := func(rows []refRow, withIface bool, withRow bool, name string) *schema.Config {
		b := schema.EmptyConfig().Edit()
		if withIface {
			lo := schema.NewRow("01J0000000000000000000IFAC", "")
			v, err := reg.Object(definer).Field("name").Type.Normalize("x0")
			if err != nil {
				t.Fatal(err)
			}
			b.Put(definer, lo.With("name", v))
		}
		if withRow {
			for i, r := range rows {
				row := schema.NewRow("01J00000000000000000ROW"+string(rune('A'+i))+"", "")
				var in any = name
				if r.many {
					in = []any{name}
				}
				v, err := reg.Object(r.path).Field(r.field).Type.Normalize(in)
				if err != nil {
					t.Fatalf("%s %s: %v", r.path, r.field, err)
				}
				b.Put(r.path, row.With(r.field, v))
			}
		}
		return b.Done()
	}
	has := func(ps []schema.Problem, r refRow) bool {
		for _, p := range ps {
			if p.Code == "E-IF-REF" && p.Path == r.path && p.Field == r.field {
				return true
			}
		}
		return false
	}
	for _, g := range refGroups {
		t.Run(definer+" "+g.name, func(t *testing.T) {
			before := build(g.rows, true, true, "x0")
			// The interface goes and every row still names it: refused, at each field.
			ps := schema.ValidateConfig(reg, build(g.rows, false, true, "x0"), before, "")
			for _, r := range g.rows {
				if !has(ps, r) {
					t.Errorf("%s %s: removing the interface it names wasn't refused: %v", r.path, r.field, codes(ps))
				}
			}
			// Controls: the interface kept; the rows going with it; a name that was never defined.
			for what, after := range map[string]*schema.Config{
				"the interface kept":         build(g.rows, true, true, "x0"),
				"the rows removed with it":   build(g.rows, false, false, "x0"),
				"an interface never defined": build(g.rows, false, true, "x9"),
			} {
				prev := before
				if strings.HasPrefix(what, "an interface never") {
					prev = build(g.rows, false, true, "x9")
				}
				ps := schema.ValidateConfig(reg, after, prev, "")
				for _, r := range g.rows {
					if has(ps, r) {
						t.Errorf("%s %s: refused on the control %q", r.path, r.field, what)
					}
				}
			}
		})
	}
}

func TestEveryRefFieldIsReadByTheCheck(t *testing.T) {
	// Every field the groups name is one the reference check reads, and a group's fields are listed once.
	read := map[string]bool{}
	for _, f := range iface.NameFields {
		if f.Role == iface.NameChecked {
			read[f.Path+" "+f.Field] = true
		}
	}
	for _, g := range refGroups {
		for _, r := range g.rows {
			if !read[r.path+" "+r.field] {
				t.Errorf("%s %s is tested but E-IF-REF doesn't read it", r.path, r.field)
			}
		}
	}
}

func codes(ps []schema.Problem) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Code)
	}
	return out
}
