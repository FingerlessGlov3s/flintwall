//go:build linux

package nettest

import (
	"strings"
	"testing"
)

// One of each object, on a fresh box: everything comes up, reads back from the kernel, and
// a second commit with nothing different does nothing.
func TestEveryObjectComesUp(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "eth1", peer, "p1")
	veth(t, b.NS, "eth2", peer, "p2")
	veth(t, b.NS, "eth3", peer, "p3")
	veth(t, b.NS, "eth4", peer, "p4")
	b.Start()

	x := b.Begin()
	x.Add("/interface/loopback", obj{"name": "lo0", "mtu": 9000})
	x.Add("/interface/ethernet", obj{"default-name": "eth1"})
	x.Add("/interface/vlan", obj{"name": "v10", "vlan-id": 10, "parent": "eth1", "mtu": 1400})
	x.Add("/interface/bridge", obj{"name": "br0"})
	x.Add("/interface/bridge/port", obj{"interface": "eth2", "bridge": "br0"})
	x.Add("/interface/bond", obj{"name": "bond0", "mode": "active-backup", "slaves": []string{"eth3", "eth4"}})
	x.Add("/interface/gre", obj{"name": "gre1", "local-address": "198.51.100.1", "remote-address": "198.51.100.2", "ttl": 64})
	x.Add("/interface/ipip", obj{"name": "ipip1", "local-address": "198.51.100.1", "remote-address": "198.51.100.3", "ttl": 64})
	x.Add("/interface/sit", obj{"name": "sit0a", "local-address": "198.51.100.1", "remote-address": "198.51.100.4"})
	x.Add("/interface/vxlan", obj{"name": "vx0", "vni": 100, "local-address": "198.51.100.1", "vtep": []string{"198.51.100.5"}})
	x.Add("/interface/wireguard", obj{"name": "wg0", "mtu": 1400})
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "v10"})
	x.Add("/ipv6/address", obj{"address": "2001:DB8:10::1/64", "interface": "v10"})
	x.Add("/ip/neighbor", obj{"address": "192.0.2.9", "interface": "v10", "mac-address": "02:00:00:00:00:09"})
	// LLDP's System Name is the identity's name unless set, so it follows a rename (A-1698): named
	// here, the rename below is unrelated to everything but identity. Following a rename is
	// TestLLDPTransmit's to show, read on the wire.
	x.Set("/system/lldp/settings", "", obj{"system-name": "fw-lldp"})
	r := x.Commit()
	t.Logf("first commit: %d ops", len(r.Plan))
	for _, d := range r.Drift {
		// The neighbour limits are global to the kernel, so a namespace doesn't have those files.
		// The VLAN's parent has its row now (E-VLAN-NOROW), and the veth standing in for a port is of
		// kind veth, not a physical Ethernet port, so the port's row says it can't find one: a fact of
		// the test's stand-in, and the only drift this test accepts for it.
		if d.Object == "ethernet eth1" && d.Field == "exists" && d.Got == "interface-missing" {
			continue
		}
		if !strings.Contains(d.Field, "gc_thresh") {
			t.Errorf("drift after the first commit: %+v", d)
		}
	}

	for _, name := range []string{"lo0", "v10", "br0", "bond0", "gre1", "ipip1", "sit0a", "vx0", "wg0"} {
		l := b.NS.LinkJSON(name)
		flags, _ := l["flags"].([]any)
		up := false
		for _, f := range flags {
			if f == "UP" {
				up = true
			}
		}
		if !up {
			t.Errorf("%s isn't up: %v", name, l)
		}
	}
	if got := b.NS.MTU("lo0"); got != 9000 {
		t.Errorf("lo0 mtu %d", got)
	}
	if got := b.NS.MTU("v10"); got != 1400 {
		t.Errorf("v10 mtu %d", got)
	}
	if got := b.NS.MTU("wg0"); got != 1400 {
		t.Errorf("wg0 mtu %d", got)
	}
	addrs := strings.Join(b.NS.Addrs("v10"), " ")
	if !strings.Contains(addrs, "192.0.2.1/24") || !strings.Contains(addrs, "2001:db8:10::1/64") {
		t.Errorf("v10 addresses: %s", addrs)
	}
	if s := b.NS.IP("neigh", "show", "192.0.2.9", "dev", "v10"); !strings.Contains(s, "02:00:00:00:00:09") || !strings.Contains(s, "PERMANENT") {
		t.Errorf("neighbour: %s", s)
	}
	if m := b.NS.LinkJSON("eth2")["master"]; m != "br0" {
		t.Errorf("eth2 master %v", m)
	}
	for _, n := range []string{"eth3", "eth4"} {
		if m := b.NS.LinkJSON(n)["master"]; m != "bond0" {
			t.Errorf("%s master %v", n, m)
		}
	}
	// A commit that changes nothing in the kernel has no ops for any of this.
	x = b.Begin()
	x.Set("/system/identity", "", obj{"name": "second"})
	r = x.Commit()
	// The control: the rename itself is in the plan, so the loop below reads a real plan.
	named := false
	for _, p := range r.Plan {
		named = named || p.Subsystem == "identity"
	}
	if !named {
		t.Errorf("the rename's plan has no identity op: %+v", r.Plan)
	}
	for _, p := range r.Plan {
		if p.Subsystem != "identity" {
			t.Errorf("an unrelated commit touched %s: %s %s (%s)", p.Subsystem, p.Kind, p.Object, p.Detail)
		}
	}
	if t.Failed() {
		t.Logf("daemon log:\n%s", b.Log())
	}
}
