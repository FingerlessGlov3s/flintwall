package ra

import (
	"slices"
	"testing"
)

// A-535: router advertisements' DNS search list is the interface's domain when the row sets none;
// a row's own list is the control, and another interface's domain is not taken.
func TestDNSSLFromTheInterfaceDomain(t *testing.T) {
	dnssl := func(rows ...row) []string {
		t.Helper()
		e, s := world(t, t0, nil, append(lanAddrs(), rows...)...)
		d := Build(e, s)
		if len(d.Ifaces) != 1 {
			t.Fatalf("interfaces: %+v", d.Ifaces)
		}
		return d.Ifaces[0].DNSSL
	}
	lanDomain := row{"/ipv6/settings/interface", "s1", map[string]any{"interface": "lan0", "domain": "lan.example.net"}}
	if got := dnssl(ndRow(nil)); len(got) != 0 {
		t.Errorf("no domain anywhere: %v", got)
	}
	if got := dnssl(ndRow(nil), lanDomain); !slices.Equal(got, []string{"lan.example.net"}) {
		t.Errorf("the interface's domain: %v", got)
	}
	if got := dnssl(ndRow(map[string]any{"dnssl": []any{"own.example.net"}}), lanDomain); !slices.Equal(got, []string{"own.example.net"}) {
		t.Errorf("the row's own list: %v", got)
	}
	if got := dnssl(ndRow(nil), row{"/ipv6/settings/interface", "s2", map[string]any{"interface": "dmz0", "domain": "dmz.example.net"}}); len(got) != 0 {
		t.Errorf("another interface's domain: %v", got)
	}
}
