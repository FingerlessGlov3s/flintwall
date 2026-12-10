//go:build linux

package nettest

import (
	"strings"
	"testing"
)

// unzonedWarnFor says whether the report has a W-FW-01 about the named interface.
func unzonedWarnFor(r *Report, name string) bool {
	for _, p := range r.Problems {
		if p.Code == "W-FW-01" && strings.Contains(p.Message, `"`+name+`"`) {
			return true
		}
	}
	return false
}

// A-862: W-FW-01 leaves out the Ethernet parent of an enabled PPPoE client, whose frames aren't IP,
// and still warns for what carries IP. No session needs to come up: the lint reads the config.
// Controls: the same parent with the client disabled warns; a session interface with an address and
// no zone warns, for an IPv4 address and for an IPv6 one; one with no address row warns too (A-879); zoning the session interface clears it.
func TestW_FW01_PPPoEParent(t *testing.T) {
	b := newFWBox(t, "fw")
	addHost(t, b, "par0", 5) // a cable for the parent; its far end is not used
	b.Start()
	x := b.Begin()
	eth := x.Add("/interface/ethernet", obj{"default-name": "par0"})
	cl := x.Add("/interface/pppoe-client", obj{"name": "pp0", "interface": "par0", "user": "u", "disabled": true})
	r := x.CommitRaw()
	// Control: client disabled, parent in no zone.
	if !unzonedWarnFor(r, "par0") {
		t.Fatalf("control: a parent of a disabled PPPoE client, in no zone, gave no W-FW-01: %s", r)
	}
	x.commitAcked()

	// The client enabled: the parent is no longer warned about.
	x = b.Begin()
	x.Set("/interface/pppoe-client", cl, obj{"disabled": false})
	r = x.CommitRaw()
	if unzonedWarnFor(r, "par0") {
		t.Errorf("W-FW-01 for the parent of an enabled PPPoE client: %s", r)
	}
	if r.Status != "applied" && r.Status != "needs-ack" {
		t.Fatalf("commit: %s", r)
	}
	x.commitAcked()

	// A session interface with an address and no zone: warned, for each family. The lint reads
	// every /ip/address row, IPv4 or IPv6, so an IPv6-only interface is covered too.
	for _, a := range []struct{ fam, addr string }{{"ipv4", "192.0.2.1/30"}, {"ipv6", "2001:db8:5::1/64"}} {
		x = b.Begin()
		row := x.Add("/ip/address", obj{"address": a.addr, "interface": "pp0"})
		r = x.CommitRaw()
		if !unzonedWarnFor(r, "pp0") {
			t.Errorf("%s: no W-FW-01 for a session interface with an address and no zone: %s", a.fam, r)
		}
		if unzonedWarnFor(r, "par0") {
			t.Errorf("%s: W-FW-01 for the parent again: %s", a.fam, r)
		}
		x.commitAcked()
		x = b.Begin()
		x.Del("/ip/address", row)
		x.commitAcked()
	}

	// A-879: a session interface with no address row and no zone is warned about too (its address
	// comes from the peer). Putting it in a zone clears the warning.
	x = b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:5::2/64", "interface": "par0"}) // an unrelated row, so the commit has a change
	r = x.CommitRaw()
	if !unzonedWarnFor(r, "pp0") {
		t.Errorf("no W-FW-01 for a session interface with no address row and no zone: %s", r)
	}
	x.commitAcked()
	x = b.Begin()
	x.Add("/firewall/zone", obj{"name": "SES", "interfaces": []string{"pp0"}})
	r = x.CommitRaw()
	if unzonedWarnFor(r, "pp0") {
		t.Errorf("W-FW-01 for a zoned session interface with no address row: %s", r)
	}
	x.commitAcked()

	// Control: the session interface in a zone is not warned about.
	x = b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:5::1/64", "interface": "pp0"})
	r = x.CommitRaw() // pp0 is in zone SES since the step above
	if unzonedWarnFor(r, "pp0") {
		t.Errorf("W-FW-01 for a zoned session interface: %s", r)
	}
	_ = eth
}
