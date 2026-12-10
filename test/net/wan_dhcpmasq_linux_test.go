//go:build linux

package nettest

import (
	"strings"
	"testing"
	"time"
)

// T-DHCP-3's masquerade half, on IPv4 with the firewall on: a LAN host's traffic leaves with the
// lease's address, read from a capture on the ISP's side, and after a new lease with another
// address it leaves with that one, with no commit. The capture before the change is the control
// that the check can see the address at all. IPv4 only: IPv6 is NPTv6's, in TestDHCPv6PoolsFollow.
func TestDHCPv4MasqueradeFollows(t *testing.T) {
	l := newDHCPLab(t, true)
	lan := addHost(t, l.b, "lan0", 1)
	stopSrv := l.dnsmasq(t, "192.0.2.100", "192.0.2.110")
	l.b.Start()
	x := l.b.Begin()
	x.Add("/ip/address", obj{"address": lan.gw4 + "/24", "interface": "lan0"})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN"})
	x.Add("/firewall/nat", obj{"action": "masquerade", "out-interface": "wan0", "name": "out"})
	id := x.Add("/ip/dhcp-client", obj{"interface": "wan0"})
	x.Commit()
	leased := func(start string) string {
		t.Helper()
		var a kaddr
		until(t, 40*time.Second, "a lease in "+start, func() (bool, string) {
			var ok bool
			a, ok = l.b.NS.addrStarting("wan0", start)
			return ok && dhcpDefaultVia(l.b.NS) == "192.0.2.1", l.b.NS.routeDump()
		})
		return a.Local
	}
	seen := func(addr string) {
		t.Helper()
		stop := capText(t, l.isp, "isp0", "icmp and icmp[0] == 8")
		lan.ns.Try("ping", "-c", "1", "-W", "2", "192.0.2.1")
		if text := stop(); !strings.Contains(text, addr+" > 192.0.2.1") {
			t.Errorf("the LAN's ping should leave from %s:\n%s", addr, text)
		}
	}
	first := leased("192.0.2.1")
	seen(first)

	stopSrv()
	l.dnsmasq(t, "192.0.2.200", "192.0.2.210")
	time.Sleep(time.Second)
	l.b.Action("/rest/ip/dhcp-client/"+id+"/action/release", obj{})
	second := leased("192.0.2.2")
	if second == first {
		t.Fatalf("the new lease has the old address %s", first)
	}
	seen(second)
	if !hasLog(l.b, "event=lease-acquired", "address="+second) {
		t.Errorf("the new lease isn't logged")
	}
}
