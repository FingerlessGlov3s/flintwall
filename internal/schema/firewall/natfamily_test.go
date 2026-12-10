package firewall_test

import (
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// W-FW-73 (A-4427): a masquerade or dest-nat row that translates IPv4 only, on an interface that has
// IPv6 addresses. Each near miss differs in one thing: the interface's addresses (IPv4 only is the
// control), the row's family, an IPv6 row beside it, the action, a disabled row.

func v6addr(ifc string) cfgRow {
	return row("/ipv6/address", m{"address": "2001:db8:ff::2/64", "interface": ifc})
}

func v4addr(ifc string) cfgRow {
	return row("/ip/address", m{"address": "192.0.2.2/24", "interface": ifc})
}

func natRow(action string, more ...m) cfgRow {
	f := m{"action": action}
	if action == "masquerade" {
		f["out-interface"] = "wan0"
	} else {
		f["in-interface"] = "wan0"
		f["to-addresses"] = "192.0.2.50"
	}
	for _, x := range more {
		for k, v := range x {
			if v == nil {
				delete(f, k)
			} else {
				f[k] = v
			}
		}
	}
	return nat(f)
}

var natFamilyCases = []lintCase{
	// the default family, on an interface with an IPv6 address; IPv4 only on it is the control
	{code: "W-FW-73", fires: wr(v4addr("wan0"), v6addr("wan0"), natRow("masquerade")), misses: wr(v4addr("wan0"), natRow("masquerade"))},
	{code: "W-FW-73", fires: wr(v4addr("wan0"), v6addr("wan0"), natRow("dest-nat")), misses: wr(v4addr("wan0"), natRow("dest-nat"))},
	// written ipv4 is the same as the default
	{code: "W-FW-73", fires: wr(v6addr("wan0"), natRow("masquerade", m{"family": "ipv4"})), misses: wr(v6addr("wan0"), natRow("masquerade", m{"family": "both"}))},
	{code: "W-FW-73", fires: wr(v6addr("wan0"), natRow("dest-nat", m{"family": "ipv4"})), misses: wr(v6addr("wan0"), natRow("dest-nat", m{"family": "ipv6", "to-addresses": "2001:db8::50"}))},
	// an IPv6 row of the same kind on the same interface beside it
	{code: "W-FW-73", fires: wr(v6addr("wan0"), natRow("masquerade")), misses: wr(v6addr("wan0"), natRow("masquerade"), natRow("masquerade", m{"family": "ipv6"}))},
	{code: "W-FW-73", fires: wr(v6addr("wan0"), natRow("dest-nat")), misses: wr(v6addr("wan0"), natRow("dest-nat"), natRow("dest-nat", m{"family": "ipv6", "to-addresses": "2001:db8::50"}))},
	// an IPv6 row for another interface does not cover this one, and a disabled one covers nothing
	{code: "W-FW-73", fires: wr(v6addr("wan0"), natRow("masquerade"), natRow("masquerade", m{"family": "ipv6", "out-interface": "dmz0"})),
		misses: wr(v6addr("wan0"), natRow("masquerade"), natRow("masquerade", m{"family": "ipv6", "out-interface": "dmz0"}), natRow("masquerade", m{"family": "ipv6"}))},
	{code: "W-FW-73", fires: wr(v6addr("wan0"), natRow("masquerade"), natRow("masquerade", m{"family": "ipv6", "disabled": true})),
		misses: wr(v6addr("wan0"), natRow("masquerade"), natRow("masquerade", m{"family": "ipv6"}))},
	// a masquerade is not covered by an IPv6 dest-nat
	{code: "W-FW-73", fires: wr(v6addr("wan0"), natRow("masquerade"), natRow("dest-nat", m{"family": "ipv6", "to-addresses": "2001:db8::50"})),
		misses: wr(v6addr("wan0"), natRow("masquerade"), natRow("masquerade", m{"family": "ipv6"}))},
	// by the zone the row names
	{code: "W-FW-73", fires: wr(v6addr("wan0"), natRow("masquerade", m{"out-interface": nil, "out-zone": []string{"WAN"}})),
		misses: wr(v6addr("wan0"), natRow("masquerade", m{"out-interface": nil, "out-zone": []string{"LAN"}}))},
	// a disabled row, an interface with no address, and a source-nat, which is not a masquerade
	{code: "W-FW-73", fires: wr(v6addr("wan0"), natRow("masquerade")), misses: wr(v6addr("wan0"), natRow("masquerade", m{"disabled": true}))},
	{code: "W-FW-73", fires: wr(v6addr("wan0"), natRow("masquerade")), misses: wr(v6addr("dmz0"), natRow("masquerade"))},
	{code: "W-FW-73", fires: wr(v6addr("wan0"), natRow("masquerade")), misses: wr(v6addr("wan0"), natRow("source-nat", m{"out-interface": "wan0", "to-addresses": "192.0.2.9"}))},
	// N8: a link-local address alone is not an IPv6 address NAT could translate
	{code: "W-FW-73", fires: wr(v6addr("wan0"), natRow("masquerade")), misses: wr(row("/ipv6/address", m{"address": "fe80::2/64", "interface": "wan0"}), natRow("masquerade"))},
	// a disabled address is none
	{code: "W-FW-73", fires: wr(v6addr("wan0"), natRow("masquerade")), misses: wr(row("/ipv6/address", m{"address": "2001:db8:ff::2/64", "interface": "wan0", "disabled": true}), natRow("masquerade"))},
}

func init() { lintCases = append(lintCases, natFamilyCases...) }

// A-4426: the NAT form draws its fields in the schema's order, so family, which decides whether IPv6 is
// translated at all, is among the first, and its default is the one the help and the lint warning name.
func TestNATFamilyIsAmongTheFirstFields(t *testing.T) {
	var names []string
	for _, f := range fw.NAT.Fields {
		if f.Name != "disabled" {
			names = append(names, f.Name)
		}
	}
	at := -1
	for i, n := range names {
		if n == "family" {
			at = i
		}
	}
	if at < 0 || at > 2 {
		t.Fatalf("family is field %d of %v, want among the first three", at, names)
	}
	if d := fw.NAT.Field("family").Default; d != "ipv4" {
		t.Fatalf("the NAT family default is %v, want ipv4", d)
	}
	// control: a field that is not meant to be early is not
	for i, n := range names {
		if n == "log-prefix" && i < 3 {
			t.Fatal("the order check cannot tell early from late")
		}
	}
}

// W-FW-73 named a row with no name by its raw id, and told the person to acknowledge it, also where
// it is listed as a standing warning that needs no acknowledgement again. It names the row by its name, else its
// comment, else what it is, and never by an id (control: the id is in the problem's own id field, not its text).
func TestWFW73NamesTheRowForAPerson(t *testing.T) {
	text := func(more m) (string, string) {
		t.Helper()
		for _, p := range problems(t, wr(v6addr("wan0"), natRow("masquerade", more)), nil, "") {
			if p.Code == "W-FW-73" {
				return p.Message, p.ID
			}
		}
		t.Fatalf("W-FW-73 did not fire for %v", more)
		return "", ""
	}
	for _, c := range []struct {
		more m
		want string
	}{
		{m{"name": "masq-lte"}, `masquerade row "masq-lte"`},
		{m{"comment": "the LTE line"}, `masquerade row "the LTE line"`},
		{m{}, "The masquerade row translates"},
	} {
		msg, id := text(c.more)
		if !strings.Contains(msg, c.want) {
			t.Errorf("%v: %q does not say %q", c.more, msg, c.want)
		}
		if id == "" || strings.Contains(msg, id) {
			t.Errorf("%v: the text carries the row's id %q: %q", c.more, id, msg)
		}
		if strings.Contains(msg, "acknowledge") {
			t.Errorf("%v: the text asks for an acknowledgement: %q", c.more, msg)
		}
	}
}
