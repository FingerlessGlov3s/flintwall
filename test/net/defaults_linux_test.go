//go:build linux

package nettest

import (
	"net"
	"net/netip"
	"strings"
	"testing"
)

// A-200 on the kernel. A value equal to a setting's default is stored as unset, so what the kernel
// gets for unset has to be the default, or the box doesn't do what its config says. Where the
// default is the kernel's own, unset leaves the kernel alone, and a value is written whatever it
// is, the kernel's default included. Each case starts from a kernel value that differs from what
// it then asks for, which is the control: before A-200, accept-dad=1 here left the kernel's 0.
func TestDefaultsReachTheKernel(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	// The harness turns duplicate detection off in every namespace, so these start at 0.
	veth(t, b.NS, "dfa", peer, "dqa")
	veth(t, b.NS, "dfb", peer, "dqb")
	veth(t, b.NS, "dfu", peer, "dqu")
	b.NS.IP("link", "set", "dfu", "mtu", "9000")
	b.NS.Run("sysctl", "-qw", "net.ipv6.conf.dfa.addr_gen_mode=1", "net.ipv6.conf.dfb.addr_gen_mode=1")
	for _, n := range []string{"dfa", "dfb"} {
		if got := b.NS.Sysctl("net.ipv6.conf." + n + ".accept_dad"); got != "0" {
			t.Fatalf("%s starts with accept_dad %s, not 0, so the case can't fail", n, got)
		}
	}
	b.Start()

	// IPv6's settings: dfa says the kernel's usual values out loud, and dfb leaves them unset.
	x := b.Begin()
	x.Add("/ipv6/settings/interface", obj{"interface": "dfa", "accept-dad": "1", "addr-gen-mode": "eui64"})
	x.Add("/ip/settings/interface", obj{"interface": "dfb"})
	x.Commit()
	for _, c := range []struct{ iface, file, want, why string }{
		{"dfa", "accept_dad", "1", "accept-dad=1 is the config's"},
		{"dfa", "addr_gen_mode", "0", "addr-gen-mode=eui64 is the config's"},
		{"dfb", "accept_dad", "0", "unset leaves the kernel's"},
		{"dfb", "addr_gen_mode", "1", "unset leaves the kernel's"},
	} {
		if got := b.NS.Sysctl("net.ipv6.conf." + c.iface + "." + c.file); got != c.want {
			t.Errorf("%s %s: the kernel has %s, not %s: %s", c.iface, c.file, got, c.want, c.why)
		}
	}
	// And they do what they say: with eui64 written, a flap gives dfa a link-local address made from
	// its MAC, where dfb, still none, gets no link-local at all.
	for _, n := range []string{"dfa", "dfb"} {
		b.NS.IP("link", "set", n, "down")
		b.NS.IP("link", "set", n, "up")
	}
	eventually(t, 3e9, "dfa's EUI-64 link-local", func() bool { return hasAddr(b.NS, "dfa", eui64LinkLocal(b.NS, "dfa")) })
	if lls := linkLocals(b.NS, "dfb"); len(lls) != 0 {
		t.Errorf("dfb, with addr-gen-mode none from the shell and unset in the config, has link-locals %v", lls)
	}
	// Setting them to something else and back, by unset, writes the value back where there's one.
	y := b.Begin()
	y.Set("/ipv6/settings/interface", "dfa", obj{"accept-dad": "2"})
	y.Commit()
	if got := b.NS.Sysctl("net.ipv6.conf.dfa.accept_dad"); got != "2" {
		t.Errorf("accept-dad=2: the kernel has %s", got)
	}
	z := b.Begin()
	z.Set("/ipv6/settings/interface", "dfa", obj{"accept-dad": "1"})
	z.Commit()
	if got := b.NS.Sysctl("net.ipv6.conf.dfa.accept_dad"); got != "1" {
		t.Errorf("accept-dad back to 1: the kernel has %s", got)
	}

	// A VXLAN on a 9000 underlay. auto is what the kernel works out, 8950, and 1500 is written,
	// where before 1500 was taken as unset and the kernel's 8950 stood. On both outer families.
	for _, fam := range []struct{ name, local, want string }{{"dvx4", "198.51.100.7", "8950"}, {"dvx6", "2001:db8:d::7", "8930"}} {
		w := b.Begin()
		w.Add("/interface/vxlan", obj{"name": fam.name, "vni": 70, "interface": "dfu", "local-address": fam.local})
		w.Commit()
		if got := b.NS.MTU(fam.name); got != num(fam.want) {
			t.Errorf("%s with mtu auto: the kernel has %d, not its own %s", fam.name, got, fam.want)
		}
		v := b.Begin()
		v.Set("/interface/vxlan", fam.name, obj{"mtu": 1500})
		v.Commit()
		if got := b.NS.MTU(fam.name); got != 1500 {
			t.Errorf("%s mtu=1500: the kernel has %d", fam.name, got)
		}
		// ttl set, then back to auto, which the kernel reports as 0: before A-200, 5 stayed.
		u := b.Begin()
		u.Set("/interface/vxlan", fam.name, obj{"ttl": 5})
		u.Commit()
		if got := data("ttl")(b, fam.name); got != "5" {
			t.Errorf("%s ttl=5: the kernel has %s", fam.name, got)
		}
		s := b.Begin()
		s.Set("/interface/vxlan", fam.name, obj{"ttl": "auto"})
		s.Commit()
		if got := data("ttl")(b, fam.name); got != "0" {
			t.Errorf("%s ttl back to auto: the kernel has %s, not 0", fam.name, got)
		}
	}
}

func linkLocals(n *NS, dev string) []string {
	var out []string
	for _, a := range n.Addrs(dev) {
		if strings.HasPrefix(a, "fe80:") {
			out = append(out, a)
		}
	}
	return out
}

func hasAddr(n *NS, dev, addr string) bool {
	for _, a := range n.Addrs(dev) {
		if strings.SplitN(a, "/", 2)[0] == addr {
			return true
		}
	}
	return false
}

// eui64LinkLocal is the link-local address EUI-64 makes from an interface's MAC, worked out here.
func eui64LinkLocal(n *NS, dev string) string {
	mac, err := net.ParseMAC(show(n.LinkJSON(dev)["address"]))
	if err != nil || len(mac) != 6 {
		n.t.Fatalf("%s's MAC: %v", dev, err)
	}
	a := [16]byte{0: 0xfe, 1: 0x80, 8: mac[0] ^ 0x02, 9: mac[1], 10: mac[2], 11: 0xff, 12: 0xfe, 13: mac[3], 14: mac[4], 15: mac[5]}
	return netip.AddrFrom16(a).String()
}
