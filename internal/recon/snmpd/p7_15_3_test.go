package snmpd

import (
	"context"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// Listen-address by interface name takes the addresses the interface has now. A pool's row holds
// only a host part in the config (::1/64): until its piece arrives snmpd listens on nothing of it and the box
// says so; with the piece it listens on the real address, never on ::1. A static IPv4 and IPv6 row are the
// controls and listen as before.
func TestListenByInterfaceUsesTheLiveAddresses(t *testing.T) {
	byIf := row{"/system/snmp", map[string]any{"disabled": false, "listen-address": []string{"lan"}}}
	static4 := row{"/ip/address", map[string]any{"address": "192.0.2.1/24", "interface": "lan"}}
	static6 := row{"/ipv6/address", map[string]any{"address": "2001:db8:77::1/64", "interface": "lan"}}
	pool := row{"/ipv6/address", map[string]any{"address": "::53/64", "interface": "lan", "from-pool": "isp"}}
	e := effective(t, byIf, static4, static6, pool)
	render := func() (string, State) {
		st, err := New(Options{Dir: "/var/lib/flintwall/snmp"}).Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		return st.(State).Model.Text, st.(State)
	}
	got, st := render()
	for _, want := range []string{"udp:192.0.2.1:161", "udp6:[2001:db8:77::1]:161"} {
		if !strings.Contains(got, want) {
			t.Errorf("control: %s missing:\n%s", want, got)
		}
	}
	if strings.Contains(got, "::53") || strings.Contains(got, "[::1]") {
		t.Errorf("snmpd is told to listen on the placeholder:\n%s", got)
	}
	if len(st.Model.Waiting) != 0 {
		t.Errorf("an interface with live addresses is reported waiting: %v", st.Model.Waiting)
	}

	// The pool's piece arrives: its real address is what is listened on.
	var objID string
	for _, r := range e.Config.Rows("/ipv6/address") {
		if r.Get("from-pool").Str() == "isp" {
			objID = r.ID
		}
	}
	v, err := e.Registry.Object("/ipv6/address").Field("address").Type.Normalize("2001:db8:5:1::53/64")
	if err != nil {
		t.Fatal(err)
	}
	e.Dynamic = schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{{Path: "/ipv6/address", ID: objID}: {"address": {Value: v, Owner: "pool"}}}}
	if got, _ := render(); !strings.Contains(got, "udp6:[2001:db8:5:1::53]:161") {
		t.Errorf("the pool's address is not listened on:\n%s", got)
	}
}

// With only the pool's row on the interface, nothing is listened on, and the alert says why.
func TestListenOnAWaitingPoolRowSaysSo(t *testing.T) {
	byIf := row{"/system/snmp", map[string]any{"disabled": false, "listen-address": []string{"lan"}}}
	pool := row{"/ipv6/address", map[string]any{"address": "::1/64", "interface": "lan", "from-pool": "isp"}}
	st, err := New(Options{Dir: "/var/lib/flintwall/snmp"}).Desired(effective(t, byIf, pool))
	if err != nil {
		t.Fatal(err)
	}
	m := st.(State).Model
	if len(m.Waiting) != 1 || m.Waiting[0] != "lan" || strings.Contains(m.Text, "[::1]") || strings.Contains(m.Text, "udp6:") {
		t.Errorf("waiting %v, text:\n%s", m.Waiting, m.Text)
	}
}

// The alarm of an interface that waits for its address is raised with the interface named, and is
// gone when the interface has its address (the control, and the lease that arrives after the commit).
func TestWaitingInterfaceRaisesItsAlarmAndClearsWithTheAddress(t *testing.T) {
	byIf := row{"/system/snmp", map[string]any{"disabled": false, "listen-address": []string{"lan"}}}
	pool := row{"/ipv6/address", map[string]any{"address": "::1/64", "interface": "lan", "from-pool": "isp"}}
	s := New(Options{Dir: "/var/lib/flintwall/snmp"})
	e := effective(t, byIf, pool)
	alerts := func() []string {
		st, err := s.Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		var kinds []string
		for _, a := range s.Alerts(context.Background(), st) {
			if a.Kind == "snmp-listen-waiting" && !strings.Contains(a.Detail, "lan") {
				t.Errorf("the alarm does not name the interface: %s", a.Detail)
			}
			kinds = append(kinds, a.Kind)
		}
		return kinds
	}
	if k := alerts(); !slices.Contains(k, "snmp-listen-waiting") {
		t.Fatalf("a waiting interface raised %v", k)
	}
	var objID string
	for _, r := range e.Config.Rows("/ipv6/address") {
		objID = r.ID
	}
	v, err := e.Registry.Object("/ipv6/address").Field("address").Type.Normalize("2001:db8:5:1::53/64")
	if err != nil {
		t.Fatal(err)
	}
	e.Dynamic = schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{{Path: "/ipv6/address", ID: objID}: {"address": {Value: v, Owner: "pool"}}}}
	if k := alerts(); slices.Contains(k, "snmp-listen-waiting") {
		t.Errorf("the alarm stays after the address arrived: %v", k)
	}
}
