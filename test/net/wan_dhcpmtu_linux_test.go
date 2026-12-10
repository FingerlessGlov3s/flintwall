//go:build linux

package nettest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// use-peer-mtu, on IPv4: a lease's option 26 sets the MTU of the interface's own row, a VLAN here,
// read from the kernel, with the row's 1500 before as the control, and turning it off gives the
// row's own back. IPv4 only: DHCPv6 has no MTU option, and an IPv6 MTU comes from RAs.
func TestDHCPv4PeerMTU(t *testing.T) {
	l := newDHCPLab(t, false)
	l.isp.IP("link", "add", "link", "isp0", "name", "isp0.7", "type", "vlan", "id", "7")
	l.isp.IP("addr", "add", "198.51.100.1/24", "dev", "isp0.7")
	l.isp.IP("link", "set", "isp0.7", "up")
	l.b.Start()
	x := l.b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "wan0"})
	x.Add("/interface/vlan", obj{"name": "wan0.7", "parent": "wan0", "vlan-id": 7, "mtu": 1500})
	x.Commit()
	until(t, 10*time.Second, "the VLAN", func() (bool, string) { return l.b.NS.Has("wan0.7"), "" })
	stop := l.dnsmasqOn(t, "isp0.7", "198.51.100.100", "198.51.100.110", "--dhcp-option=26,1400")
	defer stop()
	x = l.b.Begin()
	id := x.Add("/ip/dhcp-client", obj{"interface": "wan0.7", "use-peer-mtu": true})
	if l.b.NS.MTU("wan0.7") != 1500 {
		t.Fatalf("the control: the VLAN starts at its row's 1500, not %d", l.b.NS.MTU("wan0.7"))
	}
	x.Commit()
	until(t, 30*time.Second, "option 26's MTU", func() (bool, string) {
		_, bound := l.b.NS.addrStarting("wan0.7", "198.51.100.1")
		return bound && l.b.NS.MTU("wan0.7") == 1400, ""
	})
	x = l.b.Begin()
	x.Set("/ip/dhcp-client", id, obj{"use-peer-mtu": false})
	x.Commit()
	until(t, 30*time.Second, "the row's own MTU back", func() (bool, string) { return l.b.NS.MTU("wan0.7") == 1500, "" })
}

// An option 26 above what a VLAN can take (its parent's 1500) never fails an apply. The
// kernel reports 65535 for the VLAN and refuses the write, which took every commit to the failsafe
// state. Here the lease arrives, an unrelated commit goes through, the VLAN keeps its row's 1500, and
// a server giving 1400 beside it (control, the test above) is taken. An IPv6 address on the VLAN is
// kept too: a value under 1280 would take it away, and is left out as well.
func TestDHCPv4PeerMTUAboveTheParentIsLeftOut(t *testing.T) {
	for _, c := range []struct {
		name   string
		option string
	}{{"above the parent", "9000"}, {"under 1280 with IPv6", "1000"}} {
		t.Run(c.name, func(t *testing.T) {
			l := newDHCPLab(t, false)
			l.isp.IP("link", "add", "link", "isp0", "name", "isp0.7", "type", "vlan", "id", "7")
			l.isp.IP("addr", "add", "198.51.100.1/24", "dev", "isp0.7")
			l.isp.IP("link", "set", "isp0.7", "up")
			l.b.Start()
			x := l.b.Begin()
			x.Add("/interface/ethernet", obj{"default-name": "wan0"})
			x.Add("/interface/vlan", obj{"name": "wan0.7", "parent": "wan0", "vlan-id": 7, "mtu": 1500})
			x.Add("/ipv6/address", obj{"interface": "wan0.7", "address": "2001:db8:7::2/64"})
			x.Commit()
			until(t, 10*time.Second, "the VLAN", func() (bool, string) { return l.b.NS.Has("wan0.7"), "" })
			stop := l.dnsmasqOn(t, "isp0.7", "198.51.100.100", "198.51.100.110", "--dhcp-option=26,"+c.option)
			defer stop()
			x = l.b.Begin()
			x.Add("/ip/dhcp-client", obj{"interface": "wan0.7", "use-peer-mtu": true})
			x.Commit()
			until(t, 30*time.Second, "the lease", func() (bool, string) {
				_, bound := l.b.NS.addrStarting("wan0.7", "198.51.100.1")
				return bound, ""
			})
			// With the lease held, an unrelated commit must still apply.
			x = l.b.Begin()
			x.Add("/ip/address", obj{"interface": "wan0", "address": "192.0.2.77/24"})
			x.Commit()
			if got := l.b.NS.MTU("wan0.7"); got != 1500 {
				t.Errorf("the VLAN's MTU is %d: option 26 of %s was not left out", got, c.option)
			}
			if _, ok := l.b.NS.addrStarting("wan0.7", "2001:db8:7::2"); !ok {
				t.Errorf("the VLAN lost its IPv6 address")
			}
		})
	}
}

// DYN-MTU-RA-1 (A-2907, A-2905): an option 26 under 1280 on a WAN whose IPv6 comes from router
// advertisements only (accept-ra 2, no address row) is left out, so the interface keeps its IPv6
// address and its default route; a value that fits (the control) is taken and the same two are kept. Read
// from the kernel's own lists (ip), IPv4 beside IPv6.
func TestDHCPv4PeerMTUUnder1280KeepsAnRAOnlyWANsIPv6(t *testing.T) {
	for _, c := range []struct {
		name, option string
		wantMTU      int
	}{{"under 1280", "1000", 1500}, {"fits", "1400", 1400}} {
		t.Run(c.name, func(t *testing.T) {
			l := newDHCPLab(t, false)
			l.isp.IP("link", "add", "link", "isp0", "name", "isp0.7", "type", "vlan", "id", "7")
			l.isp.IP("addr", "add", "198.51.100.1/24", "dev", "isp0.7")
			l.isp.IP("link", "set", "isp0.7", "up")
			l.b.Start()
			x := l.b.Begin()
			x.Add("/interface/ethernet", obj{"default-name": "wan0"})
			x.Add("/interface/vlan", obj{"name": "wan0.7", "parent": "wan0", "vlan-id": 7, "mtu": 1500})
			x.Commit()
			until(t, 10*time.Second, "the VLAN", func() (bool, string) { return l.b.NS.Has("wan0.7"), "" })
			// The server's side sends advertisements: an autonomous prefix and a default router.
			i := &isp{t: t, ns: l.isp, dir: t.TempDir()}
			i.conf = filepath.Join(i.dir, "radvd.conf")
			os.WriteFile(i.conf, []byte("interface isp0.7 {\n\tAdvSendAdvert on;\n\tMinRtrAdvInterval 3;\n\tMaxRtrAdvInterval 4;\n\tAdvDefaultLifetime 1800;\n\tprefix 2001:db8:7a::/64 { AdvOnLink on; AdvAutonomous on; AdvValidLifetime 3600; AdvPreferredLifetime 1800; };\n};\n"), 0o644)
			t.Cleanup(i.stop)
			l.isp.Run("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
			i.start()
			stop := l.dnsmasqOn(t, "isp0.7", "198.51.100.100", "198.51.100.110", "--dhcp-option=26,"+c.option)
			defer stop()
			x = l.b.Begin()
			x.Add("/ipv6/settings/interface", obj{"interface": "wan0.7", "accept-ra": "2"})
			x.Add("/ip/dhcp-client", obj{"interface": "wan0.7", "use-peer-mtu": true})
			x.Commit()
			until(t, 30*time.Second, "the lease", func() (bool, string) {
				_, bound := l.b.NS.addrStarting("wan0.7", "198.51.100.1")
				return bound, ""
			})
			until(t, 60*time.Second, "a SLAAC address and a default route by the kernel's own lists", func() (bool, string) {
				a, _ := l.b.NS.Try("ip", "-6", "addr", "show", "dev", "wan0.7")
				r, _ := l.b.NS.Try("ip", "-6", "route", "show", "default", "dev", "wan0.7")
				return strings.Contains(a, "2001:db8:7a:") && strings.Contains(r, "default via fe80::"), a + r
			})
			// Another commit, with the lease held, still applies; and the MTU reads what the policy says.
			x = l.b.Begin()
			x.Add("/ip/address", obj{"interface": "wan0.7", "address": "203.0.113.77/24"})
			x.Commit()
			if c.wantMTU != 1500 {
				// The control: the value that fits is written a moment after the lease binds.
				until(t, 30*time.Second, "option 26's MTU", func() (bool, string) { return l.b.NS.MTU("wan0.7") == c.wantMTU, "" })
			}
			if got := l.b.NS.MTU("wan0.7"); got != c.wantMTU {
				t.Errorf("option 26 of %s: the MTU is %d, want %d", c.option, got, c.wantMTU)
			}
			a, _ := l.b.NS.Try("ip", "-6", "addr", "show", "dev", "wan0.7")
			r, _ := l.b.NS.Try("ip", "-6", "route", "show", "default", "dev", "wan0.7")
			if !strings.Contains(a, "2001:db8:7a:") || !strings.Contains(r, "default via fe80::") {
				t.Errorf("option 26 of %s: the IPv6 address or the default route is gone:\n%s%s", c.option, a, r)
			}
		})
	}
}
