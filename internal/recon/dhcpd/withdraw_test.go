package dhcpd

import (
	"net/netip"
	"testing"
)

// A delegation from a prefix the WAN has replaced loses its route, and says why (T-DHCP6-3). The
// controls: one from the current delegation keeps it, as do one whose server delegates nothing now
// (the WAN down: nothing has replaced it), an address lease, and another server's delegation.
func TestDelegationsOutsideTheDelegationAreWithdrawn(t *testing.T) {
	leases := []Lease{
		{Family: 6, Type: "prefix", Address: "2001:db8:a00:20::/60", Server: "lan6", State: "bound"},
		{Family: 6, Type: "prefix", Address: "2001:db8:b00:20::/60", Server: "lan6", State: "bound"},
		{Family: 6, Type: "address", Address: "2001:db8:a00:1::1000", Server: "lan6", State: "bound"},
		{Family: 6, Type: "prefix", Address: "2001:db8:a00:30::/60", Server: "waiting", State: "bound"},
		{Family: 6, Type: "prefix", Address: "2001:db8:b00::/56", Server: "lan6", State: "bound"},
	}
	delegates := map[string]netip.Prefix{"lan6": netip.MustParsePrefix("2001:db8:b00::/56"), "waiting": {}}
	keep, why := withdrawn(leases, delegates)
	if len(why) != 1 || why["2001:db8:a00:20::/60"] == "" {
		t.Errorf("only the old delegation's /60 should be withdrawn: %v", why)
	}
	if len(keep) != 4 {
		t.Errorf("the rest keep their routes: %v", keep)
	}
	for _, l := range keep {
		if l.Address == "2001:db8:a00:20::/60" {
			t.Error("the withdrawn one was kept")
		}
	}
}

// A prefix lease is routed only where its server could have delegated it. The controls
// are a lease inside the pool now, one inside the pool the server had before while the WAN has none,
// and a server whose pool is not known yet, which all keep their routes.
func TestHeldToServer(t *testing.T) {
	pfx := func(addr, server string) Lease {
		return Lease{Family: 6, Type: "prefix", State: "bound", Address: addr, Server: server}
	}
	pool := netip.MustParsePrefix("2001:db8:1:100::/56")
	old := netip.MustParsePrefix("2001:db8:2:100::/56")
	servers := map[string]delegationOf{
		"lan":   {Delegates: true, Length: 60, Now: pool},
		"down":  {Delegates: true, Length: 60, Past: []netip.Prefix{old}},
		"fresh": {Delegates: true, Length: 60},
		"none":  {Delegates: false, Length: 60},
	}
	leases := []Lease{
		pfx("2001:db8:1:110::/60", "lan"),   // control: kept
		pfx("2001:db8:2:120::/60", "down"),  // control: from the pool it had
		pfx("2001:db8:3:130::/60", "fresh"), // control: nothing known yet
		pfx("2001:db8:1:110::/60", "none"),  // the server delegates nothing
		pfx("2001:db8:9:130::/60", "down"),  // outside every prefix it has delegated from
		pfx("2001:db8:1:110::/48", "lan"),   // not a /60
		pfx("::/0", "lan"),                  // a default route
		pfx("2001:db8:1:110::/60", "ghost"), // no such server
		pfx("fd00:db8::/60", "none"),        // IPv6 only: the ULA form of the same
		{Family: 4, Type: "address", State: "bound", Address: "192.0.2.5"}, // not a prefix: untouched
	}
	keep, why := heldToServer(leases, servers)
	if len(keep) != 4 {
		t.Errorf("kept %d: %v", len(keep), keep)
	}
	for _, l := range keep {
		if l.Family == 6 && (l.Server == "none" || l.Server == "ghost" || l.Address == "::/0") {
			t.Errorf("kept %v", l)
		}
	}
	if len(why) != 5 {
		t.Errorf("refused %d: %v", len(why), why)
	}
}
