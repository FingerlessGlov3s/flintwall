//go:build linux

package nettest

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Use-peer-mtu on an interface (a bridge, as the lab's cables are not Ethernet ports) that carries a VLAN. The server's option 26 of 1400 lowers the port,
// and the kernel lowers the VLAN with it; no later pass may try to put the VLAN back above its parent,
// so an unrelated commit applies, and so does a start of the core inside the lease (the reboot case of
// With the interfaces made again as at a boot). The VLAN's IPv6 address is read back at
// each step, and the control is the port's own 1500 before the lease.
func TestDHCPv4PeerMTUOnAPortWithAVLAN(t *testing.T) {
	l := newDHCPLab(t, false)
	l.b.Start()
	x := l.b.Begin()
	x.Add("/interface/bridge", obj{"name": "br0", "mtu": 1500})
	x.Add("/interface/bridge/port", obj{"bridge": "br0", "interface": "wan0"})
	x.Add("/interface/vlan", obj{"name": "wan0.7", "parent": "br0", "vlan-id": 7, "mtu": 1500})
	x.Add("/ipv6/address", obj{"interface": "wan0.7", "address": "2001:db8:7::2/64"})
	x.Add("/ip/address", obj{"interface": "wan0.7", "address": "198.51.100.2/24"})
	x.Commit()
	until(t, 10*time.Second, "the VLAN", func() (bool, string) { return l.b.NS.Has("wan0.7"), "" })
	if l.b.NS.MTU("br0") != 1500 || l.b.NS.MTU("wan0.7") != 1500 {
		t.Fatalf("the control: both start at 1500, not %d and %d", l.b.NS.MTU("br0"), l.b.NS.MTU("wan0.7"))
	}
	stop := l.dnsmasq(t, "192.0.2.100", "192.0.2.110", "--dhcp-option=26,1400")
	defer stop()
	x = l.b.Begin()
	x.Add("/ip/dhcp-client", obj{"interface": "br0", "use-peer-mtu": true})
	x.Commit()
	until(t, 30*time.Second, "option 26's MTU on the port", func() (bool, string) {
		_, bound := l.b.NS.addrStarting("br0", "192.0.2.1")
		return bound && l.b.NS.MTU("br0") == 1400, fmt.Sprintf("bound %v, mtu %d, alarms %v, log %s", bound, l.b.NS.MTU("br0"), l.b.alarms(), tail(l.b.Log(), 1500))
	})
	read := func(step string) {
		t.Helper()
		if got := l.b.NS.MTU("wan0.7"); got != 1400 {
			t.Errorf("%s: the VLAN's MTU is %d, want 1400 (the kernel lowers it with its parent)", step, got)
		}
		if _, ok := l.b.NS.addrStarting("wan0.7", "2001:db8:7::2"); !ok {
			t.Errorf("%s: the VLAN lost its IPv6 address", step)
		}
		if _, ok := l.b.NS.addrStarting("br0", "192.0.2.1"); !ok {
			t.Errorf("%s: the lease's IPv4 address is gone", step)
		}
		if l.b.hasAlarm("apply-failed") || strings.Contains(l.b.Log(), "mtu 1400 to 1500") {
			t.Errorf("%s: the box tried to put the VLAN back above its parent", step)
		}
	}
	read("after the lease")
	// A few passes with nothing committed, then a commit of something unrelated.
	time.Sleep(5 * time.Second)
	x = l.b.Begin()
	x.Add("/ip/address", obj{"interface": "br0", "address": "203.0.113.77/24"})
	x.Commit()
	read("after an unrelated commit")
	// A start of the core inside the lease, with the interfaces made again as at a boot.
	l.b.Stop()
	l.b.NS.IP("link", "del", "wan0.7")
	l.b.NS.IP("link", "set", "br0", "mtu", "1500")
	l.b.Start()
	until(t, 40*time.Second, "the VLAN and the lease after a start", func() (bool, string) {
		_, bound := l.b.NS.addrStarting("br0", "192.0.2.1")
		return bound && l.b.NS.Has("wan0.7") && l.b.NS.MTU("br0") == 1400 && l.b.NS.MTU("wan0.7") == 1400, ""
	})
	read("after a start inside the lease")
	x = l.b.Begin()
	x.Add("/ip/address", obj{"interface": "br0", "address": "203.0.113.78/24"})
	x.Commit()
	read("after a commit following the start")
}

// A bond takes less than it reports when its member does. Option 26 above the member's maximum
// is left out and said (the bond's own MTU stays), and a commit applies. The member is a real NIC with a
// maximum under the bond's 65535, and the server is on another real NIC of the same lab VLAN, so this
// is skipped where the VM has no such pair.
func TestDHCPv4PeerMTUOnABondOfALimitedPort(t *testing.T) {
	// The member is an emulated e1000 (maximum MTU 16110) and the server's port the e1000e beside it:
	// both are on the lab VM's own test VLAN, which has no other host. Port names are not stable, so
	// they are found by driver, and nothing else is touched.
	var member, peer string
	var max int
	for _, n := range []string{"eth1", "eth2", "eth3", "eth4", "eth5", "eth6"} {
		drv, err := try("ethtool", "-i", n)
		if err != nil {
			continue
		}
		switch {
		case strings.Contains(drv, "driver: e1000e\n") && peer == "":
			peer = n
		case strings.Contains(drv, "driver: e1000\n") && member == "":
			member = n
		}
	}
	if member != "" {
		out, _ := try("ip", "-d", "-j", "link", "show", "dev", member)
		if i := strings.Index(out, `"max_mtu":`); i >= 0 {
			for _, c := range out[i+len(`"max_mtu":`):] {
				if c < '0' || c > '9' {
					break
				}
				max = max*10 + int(c-'0')
			}
		}
	}
	if member == "" || peer == "" || max <= 1500 || max >= 65535 {
		t.Skipf("needs an e1000 port (maximum MTU under 65535) and an e1000e one beside it: have %q and %q, maximum %d", member, peer, max)
	}
	l := newDHCPLab(t, false)
	b, isp := l.b, l.isp
	run(t, "ip", "link", "set", member, "netns", b.NS.Name)
	run(t, "ip", "link", "set", peer, "netns", isp.Name)
	isp.IP("link", "set", peer, "up")
	isp.IP("addr", "add", "192.0.2.254/24", "dev", peer)
	b.NS.IP("link", "set", member, "up")
	b.Start()
	x := b.Begin()
	x.Add("/interface/bond", obj{"name": "bd", "slaves": []string{member}, "mode": "active-backup"})
	x.Add("/ipv6/address", obj{"interface": "bd", "address": "2001:db8:7::2/64"})
	x.Commit()
	until(t, 10*time.Second, "the bond", func() (bool, string) { return b.NS.Has("bd"), "" })
	if got := b.NS.MTU("bd"); got != 1500 {
		t.Fatalf("the control: the bond starts at 1500, not %d", got)
	}
	over := max + 1000
	stop := l.dnsmasqOn(t, peer, "192.0.2.100", "192.0.2.110", "--dhcp-option=26,"+strconv.Itoa(over))
	defer stop()
	x = b.Begin()
	x.Add("/ip/dhcp-client", obj{"interface": "bd", "use-peer-mtu": true})
	x.Commit()
	until(t, 40*time.Second, "the lease", func() (bool, string) {
		_, bound := b.NS.addrStarting("bd", "192.0.2.1")
		return bound, ""
	})
	time.Sleep(5 * time.Second)
	x = b.Begin()
	x.Add("/ip/address", obj{"interface": "bd", "address": "203.0.113.77/24"})
	x.Commit()
	if got := b.NS.MTU("bd"); got != 1500 {
		t.Errorf("the bond's MTU is %d: option 26 of %d, above its member's %d, was not left out", got, over, max)
	}
	if _, ok := b.NS.addrStarting("bd", "2001:db8:7::2"); !ok {
		t.Errorf("the bond lost its IPv6 address")
	}
}
