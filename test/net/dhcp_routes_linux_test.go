//go:build linux

package nettest

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// T-RELAY-7 (A-1162): a DHCPv6 relay's delegation routes go with the relay. A client behind the
// relay takes a prefix and the box has its route by the client's link-local address (the control, as
// TestDHCPv6Relay); disabling the relay takes the route out of the kernel at once, read with
// `ip -6 route` and not from the relay's status; enabling it and taking a prefix again brings one back
// (so the routes were the relay's); a crash of the core leaves the route in the kernel, which is the
// state the sweep is for, and the core started again removes it while the relay is running; a prefix
// taken then has its route; and deleting the relay takes that one away. IPv6 only: the DHCPv4 relay
// installs no routes.
func TestDHCPv6RelayRoutesGoWithTheRelay(t *testing.T) {
	l := newRelayLab(t)
	l.b.Start()
	startTestKea(t, l.srv, 6, relayKea6)
	x := l.b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:ff::1/64", "interface": "up0"})
	r6 := x.Add("/ipv6/dhcp-relay", obj{"name": "lan6", "interface": "lan0", "servers": []any{"2001:db8:ff::2"}})
	x.Commit()
	l.b.NS.Run("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
	eventually(t, 10*time.Second, "no tentative addresses", func() bool {
		return !strings.Contains(l.b.NS.IP("-6", "addr"), "tentative") && !strings.Contains(l.lan.IP("-6", "addr"), "tentative")
	})
	ll := settledLL(t, l.lan, "c0")
	routes := func() string { return strings.TrimSpace(l.b.NS.IP("-6", "route", "show", "proto", "dhcp")) }
	take := func(step string) string {
		t.Helper()
		var env map[string]string
		eventually(t, 40*time.Second, step+": a prefix through the relay", func() bool {
			env = l.client6(t, l.lan, "c0", "-d")
			return env["ipv6prefix"] != ""
		})
		pp, err := netip.ParsePrefix(env["ipv6prefix"])
		if err != nil {
			t.Fatalf("the prefix %q: %v", env["ipv6prefix"], err)
		}
		p := pp.String()
		eventually(t, 15*time.Second, step+": the route to "+p, func() bool {
			return strings.Contains(l.b.NS.IP("-6", "route", "show", p), "via "+ll+" dev lan0 proto dhcp")
		})
		return p
	}
	p1 := take("first")

	// Stopped: the route goes.
	x = l.b.Begin()
	x.Set("/ipv6/dhcp-relay", r6, obj{"disabled": true})
	x.Commit()
	eventually(t, 15*time.Second, "the relay's routes to leave the kernel", func() bool { return routes() == "" })
	if got := l.b.NS.IP("-6", "route", "show", p1); strings.TrimSpace(got) != "" {
		t.Errorf("after the relay stopped, %s still has a route: %s", p1, got)
	}
	x = l.b.Begin()
	x.Set("/ipv6/dhcp-relay", r6, obj{"disabled": false})
	x.Commit()
	p2 := take("after enabling")

	// A crash leaves the route (the state the sweep is for); the core started again removes it.
	l.b.Kill()
	if got := routes(); !strings.Contains(got, p2) {
		t.Fatalf("a crashed core should leave %s in the kernel, and routes are:\n%s", p2, got)
	}
	l.b.Start()
	eventually(t, 40*time.Second, "the core started again to remove the stale route", func() bool { return routes() == "" })
	if st := l.b.Status("/ipv6/dhcp-relay", "lan6"); st["state"] != "running" {
		t.Errorf("the relay after the restart: %v", st)
	}
	p3 := take("after the restart")

	// Deleted: the route goes.
	x = l.b.Begin()
	x.Del("/ipv6/dhcp-relay", r6)
	x.Commit()
	eventually(t, 15*time.Second, "the deleted relay's route to go", func() bool { return routes() == "" })
	_ = fmt.Sprint(p3)
}

// T-DHCP-10 (A-1160): a DHCPv4 server on the WAN that offers option 121 routes the box would
// not want is not obeyed on those. One lease offers two ordinary routes (the control: both are in the
// kernel with the lease's next hop), a route more specific than the lease's own network, a route whose
// next hop is not on the lease's link, and a route inside a network the box has configured. None of
// the three is installed, each is listed in the client's `refused` status with its reason, and the
// connected route is untouched. IPv4 only: the DHCPv6 client takes no routes from the server.
func TestDHCPv4Option121RefusedRoutes(t *testing.T) {
	l := newDHCPLab(t, false)
	l.dnsmasq(t, "192.0.2.100", "192.0.2.110",
		"--dhcp-option=121,203.0.113.0/24,192.0.2.1,10.88.0.0/16,192.0.2.1,192.0.2.128/25,192.0.2.1,198.51.100.0/24,10.99.0.1,10.77.0.0/25,192.0.2.1")
	l.b.Start()
	x := l.b.Begin()
	x.Add("/ip/address", obj{"address": "10.77.0.1/24", "interface": "lo"})
	id := x.Add("/ip/dhcp-client", obj{"interface": "wan0"})
	x.Commit()
	until(t, 20*time.Second, "a lease", func() (bool, string) { _, ok := l.b.NS.addrStarting("wan0", "192.0.2."); return ok, "" })
	until(t, 15*time.Second, "the accepted classless routes", func() (bool, string) {
		r := l.b.NS.IP("route", "show")
		return strings.Contains(r, "203.0.113.0/24 via 192.0.2.1 dev wan0") && strings.Contains(r, "10.88.0.0/16 via 192.0.2.1 dev wan0"), r
	})
	r := l.b.NS.IP("route", "show")
	for _, bad := range []string{"192.0.2.128/25", "198.51.100.0/24", "10.77.0.0/25"} {
		if strings.Contains(r, bad+" ") {
			t.Errorf("the refused route %s is in the kernel:\n%s", bad, r)
		}
	}
	if !strings.Contains(r, "192.0.2.0/24 dev wan0") {
		t.Errorf("the connected route is gone:\n%s", r)
	}
	st := fmt.Sprint(l.b.Status("/ip/dhcp-client", id)["refused"])
	for _, want := range []string{"192.0.2.128/25 via 192.0.2.1: it would take over 192.0.2.0/24", "198.51.100.0/24 via 10.99.0.1: the next hop 10.99.0.1 is not on the lease's link", "10.77.0.0/25 via 192.0.2.1: it would take over 10.77.0.0/24"} {
		if !strings.Contains(st, want) {
			t.Errorf("refused status lacks %q:\n%s", want, st)
		}
	}
	if strings.Contains(st, "203.0.113.0/24") || strings.Contains(st, "10.88.0.0/16") {
		t.Errorf("an accepted route is listed as refused: %s", st)
	}
}
