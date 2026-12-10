//go:build linux

package nettest

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// monitor runs `ip monitor` for some seconds in a namespace and gives what it saw.
func monitor(ns *NS, seconds int, what ...string) func() string {
	args := append([]string{"netns", "exec", ns.Name, "timeout", fmt.Sprint(seconds), "ip", "monitor"}, what...)
	cmd := exec.Command("ip", args...)
	var out strings.Builder
	cmd.Stdout = &out
	cmd.Start()
	time.Sleep(300 * time.Millisecond)
	return func() string { cmd.Wait(); return out.String() }
}

// sendRA sends one router advertisement with an MTU option from a namespace, on an interface.
func sendRA(t *testing.T, ns *NS, dev string, mtu int, withMTU bool) {
	t.Helper()
	script := fmt.Sprintf(`
import socket, struct
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
body = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0)
if %v:
    body += struct.pack("!BBHI", 5, 1, 0, %d)
s.sendto(body, ("ff02::1", 0, 0, socket.if_nametoindex("%s")))
`, map[bool]string{true: "True", false: "False"}[withMTU], mtu, dev)
	if out, err := ns.Try("python3", "-c", script); err != nil {
		t.Fatalf("sending the advertisement: %v %s", err, out)
	}
}

// A router's MTU option lowers net.ipv6.conf.<i>.mtu, and a pass must not write the link's
// MTU back over it. The control is the same with no MTU option, where the file stays at the link's,
// and a row that pins ipv6-mtu, which the pass does hold.
func TestAdvertisedMTUSurvivesAPass(t *testing.T) {
	b := newBox(t, "fw")
	far := newNS(t, "far")
	veth(t, b.NS, "u0", far, "u1")
	far.IP("link", "set", "u1", "up")
	b.Start()
	x := b.Begin()
	x.Add("/ipv6/settings/interface", obj{"interface": "u0", "accept-ra": "2"})
	x.Commit()
	file := "net.ipv6.conf.u0.mtu"
	if got := b.NS.Sysctl(file); got != "1500" {
		t.Fatalf("before any advertisement the file reads %s", got)
	}
	// Control: an advertisement with no MTU option leaves it alone.
	sendRA(t, far, "u1", 0, false)
	time.Sleep(1500 * time.Millisecond)
	if got := b.NS.Sysctl(file); got != "1500" {
		t.Fatalf("an advertisement with no MTU option made it %s", got)
	}
	sendRA(t, far, "u1", 1400, true)
	eventually(t, 5*time.Second, "the kernel to take the advertised MTU", func() bool { return b.NS.Sysctl(file) == "1400" })
	// A commit makes a pass; the advertised value must hold through it, and through idle passes.
	x = b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "u0"})
	x.Commit()
	time.Sleep(4 * time.Second)
	if got := b.NS.Sysctl(file); got != "1400" {
		t.Errorf("a pass wrote the link's MTU back: the file reads %s", got)
	}
	// Both pinned and taken from advertisements is refused.
	x = b.Begin()
	x.Set("/ipv6/settings/interface", "u0", obj{"mtu": 1350, "accept-ra-mtu": true})
	if code, data := x.b.do("POST", "/commit", x.id, nil); code < 400 {
		t.Errorf("pinned and advertised together was accepted: %d %s", code, data)
	}
	x.Discard()
	// A pinned value is held: the positive control that passes do write this file.
	x = b.Begin()
	x.Set("/ipv6/settings/interface", "u0", obj{"mtu": 1350, "accept-ra-mtu": false})
	x.Commit()
	eventually(t, 5*time.Second, "the pinned MTU", func() bool { return b.NS.Sysctl(file) == "1350" })
	// With accept-ra-mtu left to follow accept-ra, a pin still holds against an advertisement
	// that carries an MTU option, which is the same row with the control's accept-ra 2 and an
	// advertised 1400 over a pinned 1350 (the kernel writes the file when accept_ra_mtu is 1).
	x = b.Begin()
	x.Set("/ipv6/settings/interface", "u0", obj{"mtu": 1350, "accept-ra": "2"})
	x.Commit()
	if got := b.NS.Sysctl("net.ipv6.conf.u0.accept_ra_mtu"); got != "0" {
		t.Errorf("accept_ra_mtu is %s with a pinned ipv6-mtu, want 0", got)
	}
	sendRA(t, far, "u1", 1400, true)
	time.Sleep(2 * time.Second)
	if got := b.NS.Sysctl(file); got != "1350" {
		t.Errorf("an advertisement changed the pinned MTU: the file reads %s", got)
	}
}

type unsetCase struct {
	name, path string
	far        []string // not used
	row        obj
	off        obj      // fields sent as null in the second commit, plus any replacements
	present    []string // in `ip -d link show` before
	gone       []string // not in it after
	idx        bool     // the interface must keep its index (an in-place change)
}

// A tunnel setting taken off its row is taken off the kernel's tunnel. Read with `ip -d
// link`, on both outer families. Each case is shown to hold the value before (the control), and the
// tunnel must then stay put through idle passes: a want that did not match what the kernel reads
// for an unset setting would recreate it for ever.
func TestUnsetTunnelSettingsLeaveTheKernel(t *testing.T) {
	cases := []unsetCase{
		{name: "gre4 local", path: "/interface/gre", row: obj{"local-address": "198.51.100.1", "remote-address": "198.51.100.2"},
			off: obj{"local-address": nil}, present: []string{"local 198.51.100.1"}, gone: []string{"local 198.51.100.1"}, idx: true},
		{name: "gre4 interface", path: "/interface/gre", row: obj{"remote-address": "198.51.100.2", "interface": "u0"},
			off: obj{"interface": nil}, present: []string{"dev u0"}, gone: []string{"dev u0"}, idx: true},
		{name: "gre6 interface", path: "/interface/gre", row: obj{"local-address": "2001:db8:1::1", "remote-address": "2001:db8:1::2", "interface": "u0"},
			off: obj{"interface": nil}, present: []string{"dev u0"}, gone: []string{"dev u0"}, idx: true},
		{name: "ipip interface", path: "/interface/ipip", row: obj{"remote-address": "198.51.100.2", "interface": "u0"},
			off: obj{"interface": nil}, present: []string{"dev u0"}, gone: []string{"dev u0"}, idx: true},
		{name: "sit interface", path: "/interface/sit", row: obj{"remote-address": "198.51.100.2", "interface": "u0"},
			off: obj{"interface": nil}, present: []string{"dev u0"}, gone: []string{"dev u0"}, idx: true},
		{name: "vxlan4 local", path: "/interface/vxlan", row: obj{"vni": 500, "local-address": "198.51.100.1", "vtep": []string{"198.51.100.2"}},
			off: obj{"local-address": nil}, present: []string{"local 198.51.100.1"}, gone: []string{"local 198.51.100.1"}},
		{name: "vxlan6 local", path: "/interface/vxlan", row: obj{"vni": 501, "local-address": "2001:db8:1::1", "group": "ff0e::1", "interface": "u0"},
			off: obj{"local-address": nil}, present: []string{"local 2001:db8:1::1"}, gone: []string{"local 2001:db8:1::1"}},
		{name: "vxlan4 group", path: "/interface/vxlan", row: obj{"vni": 502, "group": "233.252.0.1", "interface": "u0"},
			off: obj{"group": nil, "vtep": []string{"198.51.100.2"}}, present: []string{"group 233.252.0.1"}, gone: []string{"group 233.252.0.1"}},
		{name: "vxlan6 group", path: "/interface/vxlan", row: obj{"vni": 503, "local-address": "2001:db8:1::1", "group": "ff0e::1", "interface": "u0"},
			off: obj{"group": nil, "vtep": []string{"2001:db8:1::2"}}, present: []string{"group ff0e::1"}, gone: []string{"group ff0e::1"}},
		{name: "vxlan4 interface", path: "/interface/vxlan", row: obj{"vni": 504, "interface": "u0", "vtep": []string{"198.51.100.2"}},
			off: obj{"interface": nil}, present: []string{"dev u0"}, gone: []string{"dev u0"}},
		{name: "vxlan4 src-port-range", path: "/interface/vxlan", row: obj{"vni": 505, "src-port-range": []int{40000, 50000}, "vtep": []string{"198.51.100.2"}},
			off: obj{"src-port-range": nil}, present: []string{"srcport 40000 50000"}, gone: []string{"srcport 40000 50000"}},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			b := newBox(t, "fw")
			far := newNS(t, "far")
			veth(t, b.NS, "u0", far, "u1")
			b.Start()
			x := b.Begin()
			x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "u0"})
			x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "u0"})
			row := obj{"name": "tun1"}
			for k, v := range c.row {
				row[k] = v
			}
			x.Add(c.path, row)
			x.Commit()
			before := b.NS.IP("-d", "link", "show", "tun1")
			for _, p := range c.present {
				if !strings.Contains(before, p) {
					t.Fatalf("control: the tunnel does not show %q:\n%s", p, before)
				}
			}
			idx := b.NS.Index("tun1")
			x = b.Begin()
			x.Set(c.path, "tun1", c.off)
			if rep := x.CommitRaw(); rep.Status != "applied" {
				t.Fatalf("the commit is %s: %s", rep.Status, b.Log())
			}
			after := b.NS.IP("-d", "link", "show", "tun1")
			for _, g := range c.gone {
				if strings.Contains(after, g) {
					t.Errorf("%q is still in the kernel after the setting was taken off:\n%s", g, after)
				}
			}
			t.Logf("after:\n%s", after)
			if c.idx && b.NS.Index("tun1") != idx {
				t.Error("an in-place change recreated the tunnel")
			}
			// Idle passes change nothing: the want matches what the kernel reads for it.
			idx = b.NS.Index("tun1")
			time.Sleep(4 * time.Second)
			if b.NS.Index("tun1") != idx {
				t.Error("the tunnel was recreated by a pass with nothing changed")
			}
			if again := b.NS.IP("-d", "link", "show", "tun1"); again != after {
				t.Errorf("the tunnel changed by itself:\n%s\n%s", after, again)
			}
		})
	}
}

// What the kernel does with a zeroed VXLAN source port range, as the product writes an unset one.
func TestKernelReadsAZeroVXLANPortRangeAsUnset(t *testing.T) {
	ns := newNS(t, "k")
	ns.IP("link", "add", "vx0", "type", "vxlan", "id", "9", "dstport", "4789")
	def := ns.IP("-d", "link", "show", "vx0")
	ns.IP("link", "add", "vx1", "type", "vxlan", "id", "10", "dstport", "4789", "srcport", "0", "0")
	zero := ns.IP("-d", "link", "show", "vx1")
	ns.IP("link", "add", "vx2", "type", "vxlan", "id", "11", "dstport", "4789", "srcport", "40000", "50000")
	set := ns.IP("-d", "link", "show", "vx2")
	t.Logf("default:\n%s\nzero:\n%s\nset:\n%s", def, zero, set)
	if strings.Contains(def, "srcport") != strings.Contains(zero, "srcport") {
		t.Errorf("a zero range reads differently from none")
	}
	if !strings.Contains(set, "srcport 40000 50000") {
		t.Errorf("control: a range that was set does not read back")
	}
}

// An address with a peer, in the forms the report lists, on both families. The commit must
// pass, the kernel must hold it, and nothing may be added or removed by the passes after.
func TestPeerAddressForms(t *testing.T) {
	for _, c := range []struct {
		name string
		row  obj
		want []string // in `ip addr show u0`
		fam  string
	}{
		{"v4 with a prefix", obj{"address": "192.0.2.1/24", "network": "192.0.2.2"}, []string{"192.0.2.1 peer 192.0.2.2/32"}, "-4"},
		{"v4 peer-prefix and metric", obj{"address": "192.0.2.1/32", "network": "192.0.2.0", "peer-prefix": 30, "route-metric": 50}, []string{"192.0.2.1 peer 192.0.2.0/30", "metric 50"}, "-4"},
		{"v6 with a prefix", obj{"address": "2001:db8:5::1/64", "network": "2001:db8:5::2"}, []string{"2001:db8:5::1 peer 2001:db8:5::2/128"}, "-6"},
	} {
		c := c
		t.Run(c.name, func(t *testing.T) {
			b := newBox(t, "fw")
			far := newNS(t, "far")
			veth(t, b.NS, "u0", far, "u1")
			b.Start()
			row := obj{"interface": "u0"}
			for k, v := range c.row {
				row[k] = v
			}
			x := b.Begin()
			x.Add("/ip/address", row)
			rep := x.Commit()
			show := b.NS.IP(c.fam, "addr", "show", "dev", "u0")
			for _, w := range c.want {
				if !strings.Contains(show, w) {
					t.Errorf("the kernel does not show %q:\n%s", w, show)
				}
			}
			// Three more passes' worth of time: no address event at all. The control is an address
			// added by hand afterwards, which the same monitor must see.
			done := monitor(b.NS, 6, "address")
			time.Sleep(5 * time.Second)
			b.NS.IP("addr", "add", "203.0.113.9/24", "dev", "u0")
			out := done()
			if strings.Contains(out, "192.0.2.1") || strings.Contains(out, "2001:db8:5::1") || strings.Contains(out, "Deleted") {
				t.Errorf("a pass changed the address:\n%s", out)
			}
			if !strings.Contains(out, "203.0.113.9") {
				t.Errorf("control: the monitor missed an address added by hand:\n%s", out)
			}
			t.Logf("report %s: %s", rep.Status, show)
		})
	}
}

// A WireGuard peer that had an endpoint and is then set to responder starts no handshakes.
// The far end drops the box's peer, so nothing answers or sends; a ping into the tunnel makes the box
// send an initiation to the endpoint it has (the control), and after responder=yes it does not.
func TestResponderPeerStartsNoHandshakes(t *testing.T) {
	r := newPeerRig(t)
	b := r.b
	r.a.Run("wg", "set", "wg0", "peer", r.boxPub, "remove")
	initiations := func() int {
		stop := capture(t, r.a, "ua0", "udp port 51821")
		b.NS.Try("ping", "-c", "2", "-W", "1", "192.0.2.2")
		return len(strings.Split(strings.TrimSpace(strings.Join(stop(), "\n")), "\n"))
	}
	if n := initiations(); n < 2 {
		t.Fatalf("control: with an endpoint the box sent nothing (%d lines)", n)
	}
	x := b.Begin()
	x.Set("/interface/wireguard/peer", r.idA, obj{"responder": true})
	x.Commit()
	if ep := dumpPeers(t, b.NS, "wg0")[r.farA.pub].Endpoint; ep != "(none)" {
		t.Errorf("the kernel still has the endpoint %s", ep)
	}
	if n := initiations(); n > 1 {
		t.Errorf("the box went on sending handshakes to the old endpoint (%d lines)", n)
	}
	// And taking the endpoint address off a peer that has one, not a responder, ends it as well.
	x = b.Begin()
	x.Set("/interface/wireguard/peer", r.idA, obj{"responder": false, "endpoint-address": "198.51.100.2", "endpoint-port": 51821})
	x.Commit()
	if ep := dumpPeers(t, b.NS, "wg0")[r.farA.pub].Endpoint; !strings.HasPrefix(ep, "198.51.100.2") {
		t.Fatalf("the endpoint was not put back: %s", ep)
	}
	x = b.Begin()
	x.Set("/interface/wireguard/peer", r.idA, obj{"endpoint-address": nil, "endpoint-port": nil})
	x.Commit()
	if ep := dumpPeers(t, b.NS, "wg0")[r.farA.pub].Endpoint; ep != "(none)" {
		t.Errorf("an endpoint taken off the row is still in the kernel: %s", ep)
	}
}
