//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// T-CHECK-DHCPGW (A-1749). A DHCP uplink's default with a check of a far target that follows the
// lease's router, gateway=dhcp. With no lease the check has a private table that leads nowhere, and
// is down. With one, its private route goes by the lease's router; the target goes silent and the
// default is withdrawn; it answers again and the check recovers by its private path, so the default
// comes back. The control is the same check with no gateway, bound to the interface as before
// (W-CHECK-BOUND): once the default is out it can't recover. Then the server hands out another
// router, and the private route and the default follow it. Everything is read from the kernel.
// IPv4 only: a DHCPv4 lease is what gives a router, and gateway=dhcp with an IPv6 target is refused
// (E-CHECK-DHCPGW, unit-tested); the IPv6 counterpart is the advertised default's check (A-1750).
func TestCheckFollowsTheDHCPRouter(t *testing.T) {
	l := newDHCPLab(t, false)
	l.isp.IP("addr", "add", "192.0.2.2/24", "dev", "isp0")
	l.isp.IP("addr", "add", "203.0.113.250/32", "dev", "lo")
	l.isp.Run("sysctl", "-qw", "net.ipv4.ip_forward=1")
	l.b.Start()
	x := l.b.Begin()
	check := x.Add("/routing/check", obj{"name": "far", "target": "203.0.113.250", "gateway": "dhcp", "source-interface": "wan0",
		"interval": "1s", "timeout": "500ms", "fail-threshold": 2, "recover-threshold": 2})
	id := x.Add("/ip/dhcp-client", obj{"interface": "wan0", "add-default-route": "yes", "default-route-check": check})
	x.Commit()
	tid := mwTableID(t, l.b, "check-far")
	private := func() kroute { return l.b.NS.route(ipv4, tid, "203.0.113.250", -1) }
	dflt := func() kroute { return l.b.NS.route(ipv4, "main", "default", -1) }
	state := func() string { return fmt.Sprint(l.b.Status("/routing/check", check)["state"]) }
	show := func() string {
		return fmt.Sprintf("check %v; private %v; main %v", l.b.Status("/routing/check", check), l.b.NS.routes(ipv4, tid), l.b.NS.routes(ipv4, "main"))
	}

	// No lease: the private table leads nowhere, and the check is down.
	until(t, 15*time.Second, "no lease: the private path unreachable", func() (bool, string) {
		r := private()
		return r != nil && r["type"] == "unreachable", show()
	})
	time.Sleep(3 * time.Second)
	if s, p := state(), fmt.Sprint(l.b.Status("/routing/check", check)["probe-path"]); s != "down" || !strings.Contains(p, "gateway waiting for a DHCP lease on wan0") {
		t.Errorf("no lease: state %s, probe-path %q", s, p)
	}

	// A lease with router 192.0.2.1: the private route goes by it, the check comes up and the default goes in.
	stopSrv := l.dnsmasq(t, "192.0.2.100", "192.0.2.150")
	via := func(r kroute) string {
		if r == nil {
			return ""
		}
		return fmt.Sprint(r["gateway"])
	}
	up := func(router, what string) {
		t.Helper()
		until(t, 60*time.Second, what, func() (bool, string) {
			return via(private()) == router && state() == "up" && via(dflt()) == router, show()
		})
		if p := fmt.Sprint(l.b.Status("/routing/check", check)["probe-path"]); !strings.Contains(p, "gateway "+router) {
			t.Errorf("%s: probe-path %q", what, p)
		}
	}
	up("192.0.2.1", "a lease")

	silence := func() (restore func()) {
		nftOn(t, l.isp, "table ip silent {\n\tchain pre {\n\t\ttype filter hook prerouting priority -300;\n\t\tip daddr 203.0.113.250 drop\n\t}\n}\n")
		return func() { l.isp.Try("nft", "delete", "table", "ip", "silent") }
	}
	withdrawn := func(what string) {
		t.Helper()
		until(t, 20*time.Second, what, func() (bool, string) {
			_, bound := l.b.NS.addrStarting("wan0", "192.0.2.1")
			return bound && state() == "down" && dflt() == nil, show()
		})
	}

	// The target silent, then back: the check recovers by its private path, and the default with it.
	restore := silence()
	withdrawn("the target silent: the default withdrawn")
	restore()
	until(t, 20*time.Second, "the target back: the check up by its private path, and the default back", func() (bool, string) {
		return state() == "up" && via(dflt()) == "192.0.2.1", show()
	})

	// The control: no gateway, bound to the interface. Once the default is out it can't come back.
	// A new path is a new check, which starts down, and this one can't come up by itself with the
	// default out, which is the point: it starts up, so it has something to lose.
	x = l.b.Begin()
	x.Set("/routing/check", check, obj{"gateway": nil, "initial-state": "up"})
	r := x.Commit()
	if !r.hasProblem("W-CHECK-BOUND", "warning") {
		t.Errorf("the control: no W-CHECK-BOUND at commit: %s", r)
	}
	until(t, 20*time.Second, "the control: up with no gateway", func() (bool, string) { return state() == "up" && dflt() != nil, show() })
	restore = silence()
	withdrawn("the control: the default withdrawn")
	restore()
	time.Sleep(15 * time.Second)
	if state() != "down" || dflt() != nil {
		t.Errorf("the control recovered with no gateway, so the recovery above can't be told from it: %s", show())
	}
	x = l.b.Begin()
	x.Set("/routing/check", check, obj{"gateway": "dhcp", "initial-state": nil})
	x.Commit()
	up("192.0.2.1", "gateway=dhcp again: the check recovers")

	// Another router: the private route and the default follow the lease.
	stopSrv()
	l.dnsmasq(t, "192.0.2.100", "192.0.2.150", "--dhcp-option=3,192.0.2.2")
	l.b.Action("/rest/ip/dhcp-client/"+id+"/action/release", obj{})
	up("192.0.2.2", "another router: the check's path follows")
}
