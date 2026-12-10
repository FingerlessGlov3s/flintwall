//go:build linux

package nettest

import (
	"os"
	"strings"
	"testing"
	"time"
)

// A-534 and A-535 in the lab: per-network lease limits and rogue detection, and the domain set once
// on an interface.

func init() {
	coveredBy(map[string]string{
		"/ip/settings/interface domain": "TestInterfaceDomains: two interfaces' domains in DHCPv4's options 15 and 119, DHCPv6's option 24 and the lease names, each against the other's",
		"/ipv6/settings/interface domain": "TestInterfaceDomains: the same two interfaces' domains on the IPv6 rows, in DHCPv6's option 24 and the AAAA names, each against the other's",
	})
}

// envOf is what a kept udhcpc's script wrote when it bound.
func (c *dhcpClient) envOf() map[string]string {
	out := map[string]string{}
	b, _ := os.ReadFile(c.env)
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			out[k] = v
		}
	}
	return out
}

// T-DNS-21: the domain on an interface (A-535), a LAN and a DMZ on one box, both families. With no
// domain on the DHCPv4 networks or the DHCPv6 servers, each interface's /ip/settings/interface
// domain is what its clients get, DHCPv4's domain and search list and DHCPv6's search list, as udhcpc
// and udhcpc6 decode them, and the zone their lease names go in, A and AAAA, each never the other
// interface's. A changed interface domain moves its own names alone, and a network's own domain
// beats its interface's for DHCPv4 while DHCPv6 on the same interface keeps the interface's.
func TestInterfaceDomains(t *testing.T) {
	const lanD, dmzD = "lan.example.net", "dmz.example.net"
	var dmz *NS
	var dmzSet, dmzSet6 string
	l := newLeaseLabWith(t, "1h", nil, func(l *leaseLab) {
		dmz = newNS(t, "dmz")
		veth(t, l.b.NS, "dmz0", dmz, "d0")
	}, func(l *leaseLab, x *Tx) {
		x.Set("/ip/dhcp-server/network", l.netID, obj{"domain": nil})
		x.Set("/ipv6/dhcp-server", "lan6", obj{"domain-search": nil})
		x.Add("/ip/settings/interface", obj{"interface": "lan0", "domain": lanD})
		dmzSet = x.Add("/ip/settings/interface", obj{"interface": "dmz0", "domain": dmzD})
		// Each family's settings row has its own domain: DHCPv6's search list and lease names take the IPv6 one.
		x.Add("/ipv6/settings/interface", obj{"interface": "lan0", "domain": lanD})
		dmzSet6 = x.Add("/ipv6/settings/interface", obj{"interface": "dmz0", "domain": dmzD})
		x.Add("/ip/address", obj{"address": "203.0.113.1/24", "interface": "dmz0"})
		x.Add("/ipv6/address", obj{"address": "2001:db8:0:200::1/64", "interface": "dmz0", "no-dad": true})
		x.Add("/ip/pool", obj{"name": "dmzpool", "ranges": []any{"203.0.113.100-203.0.113.149"}})
		x.Add("/ip/dhcp-server/network", obj{"address": "203.0.113.0/24"})
		x.Add("/ip/dhcp-server", obj{"name": "dmz", "interface": "dmz0", "address-pool": "dmzpool", "lease-time": "10m"})
		x.Add("/ipv6/dhcp-server", obj{"name": "dmz6", "interface": "dmz0", "addresses": true, "address-prefixes": "global", "address-range": "::1000-::1fff"})
	})
	dmz.IP("link", "set", "d0", "up")
	dmz.Run("sysctl", "-w", "net.ipv6.conf.d0.accept_dad=0")

	// DHCPv4: options 15 and 119 and the A records.
	// udhcpc asks for option 119 only when told to, and Kea sends only what is asked for.
	lcl, lip := l.startClientIn(t, l.lan, "c0", "Laptop1", "-O", "search")
	dcl, dip := l.startClientIn(t, dmz, "d0", "server1", "-O", "search")
	for _, c := range []struct {
		env        map[string]string
		want, not  string
		name, addr string
	}{
		{lcl.envOf(), lanD, dmzD, "laptop1", lip},
		{dcl.envOf(), dmzD, lanD, "server1", dip},
	} {
		if c.env["domain"] != c.want || !strings.Contains(c.env["search"], c.want) || strings.Contains(c.env["search"], c.not) {
			t.Errorf("%s's DHCPv4 options: domain %q, search %q, want %s", c.name, c.env["domain"], c.env["search"], c.want)
		}
		l.eventuallyAnswers(t, 4, c.name+"."+c.want, "A", c.addr)
		if got := l.ask(t, 4, c.name+"."+c.not, "A"); got.has(c.addr) {
			t.Errorf("%s under the other interface's domain: %v", c.name, got.records)
		}
	}

	// DHCPv6: option 24 and the AAAA records, named from the host's IPv4 lease by its source MAC.
	addr6 := func(ns *NS, dev string) (string, map[string]string) {
		var env map[string]string
		eventually(t, 30*time.Second, "an address from DHCPv6 on "+dev, func() bool {
			env = l.client6(t, ns, dev)
			return env["ipv6"] != ""
		})
		return canon6(env["ipv6"]), env
	}
	l6, lenv := addr6(l.lan, "c0")
	d6, denv := addr6(dmz, "d0")
	if !strings.Contains(lenv["search"], lanD) || strings.Contains(lenv["search"], dmzD) {
		t.Errorf("the LAN's DHCPv6 search list: %q", lenv["search"])
	}
	if !strings.Contains(denv["search"], dmzD) || strings.Contains(denv["search"], lanD) {
		t.Errorf("the DMZ's DHCPv6 search list: %q", denv["search"])
	}
	l.eventuallyAnswers(t, 6, "laptop1."+lanD, "AAAA", l6)
	l.eventuallyAnswers(t, 6, "server1."+dmzD, "AAAA", d6)

	// The DMZ's domain changes: its names move, the LAN's stay.
	x := l.b.Begin()
	x.Set("/ip/settings/interface", dmzSet, obj{"domain": "dmz2.example.net"})
	x.Set("/ipv6/settings/interface", dmzSet6, obj{"domain": "dmz2.example.net"})
	l.commit(t, x)
	l.eventuallyAnswers(t, 4, "server1.dmz2.example.net", "A", dip)
	l.eventuallyNot(t, 4, "server1."+dmzD, "A", dip)
	if got := l.ask(t, 4, "laptop1."+lanD, "A"); !got.has(lip) {
		t.Errorf("the LAN's name moved with the DMZ's domain: %s %v", got.status, got.records)
	}
	// The LAN network's own domain beats the interface's for DHCPv4; DHCPv6 keeps the interface's.
	x = l.b.Begin()
	x.Set("/ip/dhcp-server/network", l.netID, obj{"domain": "own.example.net"})
	l.commit(t, x)
	l.eventuallyAnswers(t, 4, "laptop1.own.example.net", "A", lip)
	l.eventuallyNot(t, 4, "laptop1."+lanD, "A", lip)
	if got := l.ask(t, 6, "laptop1."+lanD, "AAAA"); !got.has(l6) {
		t.Errorf("DHCPv6 left the interface's domain with the network's own: %s %v", got.status, got.records)
	}
}

// T-DHCP-7: a network's lease-max (A-534). With lease-max=1 on the LAN network, a first client
// gets a lease and a second, another MAC, gets nothing; raised to 2, the second gets one, the
// control. The server's lease-max of 10 is behind the network's throughout. IPv4: a DHCPv6
// server is one network, and its own lease-max is TestEveryDHCPSetting's.
func TestDHCPNetworkLeaseMax(t *testing.T) {
	l := newLeaseLab(t, "1h", obj{"lease-max": 1}, func(l *leaseLab, x *Tx) {
		x.Set("/ip/dhcp-server", "lan", obj{"lease-max": 10})
	})
	_, ip := l.startClient4(t, "first")
	if ip == "" {
		t.Fatal("the first client got nothing")
	}
	l.lan.IP("link", "add", "q1", "link", "c0", "type", "macvlan", "mode", "bridge")
	l.lan.IP("link", "set", "q1", "up")
	if env := l.client(t, l.lan, "q1"); env["ip"] != "" {
		t.Errorf("past the network's lease-max of 1, a second client got %s", env["ip"])
	}
	x := l.b.Begin()
	x.Set("/ip/dhcp-server/network", l.netID, obj{"lease-max": 2})
	l.commit(t, x)
	var env map[string]string
	eventually(t, 30*time.Second, "the second client's lease with lease-max 2", func() bool {
		env = l.client(t, l.lan, "q1")
		return env["ip"] != ""
	})
	if env["ip"] == ip {
		t.Errorf("both clients have %s", ip)
	}
}
