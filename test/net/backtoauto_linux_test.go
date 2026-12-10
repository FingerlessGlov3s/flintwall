//go:build linux

package nettest

import "testing"

// AUDIT-CODE-6 (A-350): what the kernel holds after a setting that has `auto` is put back to `auto`. The
// product writes nothing for `auto`, so a value set earlier is expected to stay until the interface is
// made again. Each case sets a value and reads it (the control: the setting works), sets `auto`, commits
// and reads again, and fails if the kernel's value went anywhere but where A-350 says (kept). Both
// families: the IPv6 tunnel is the second case of the tunnel's mtu. irq-affinity is not here (no NIC
// interrupts in a namespace test); its code is read in ethknobs.go and is recorded as unverified.
func TestSettingBackToAutoKeepsTheOldValue(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "tp1", peer, "q1")
	b.Start()
	cases := []struct {
		name, path, iface string
		base              obj
		extra             func(*Tx)
		field             string
		value             any
		read              reader
		want              string
	}{
		{name: "bridge mtu", path: "/interface/bridge", iface: "tbr", base: obj{"name": "tbr"}, field: "mtu", value: 1400, read: link("mtu"), want: "1400"},
		{name: "gre mtu (IPv4)", path: "/interface/gre", iface: "tgre", base: obj{"name": "tgre", "local-address": "198.51.100.1", "remote-address": "198.51.100.2", "ttl": 64}, field: "mtu", value: 1300, read: link("mtu"), want: "1300"},
		{name: "gre mtu (IPv6)", path: "/interface/gre", iface: "tg6", base: obj{"name": "tg6", "local-address": "2001:db8::1", "remote-address": "2001:DB8::2", "ttl": 64}, field: "mtu", value: 1400, read: link("mtu"), want: "1400"},
		{name: "ipip mtu", path: "/interface/ipip", iface: "tip", base: obj{"name": "tip", "local-address": "198.51.100.1", "remote-address": "198.51.100.2", "ttl": 64}, field: "mtu", value: 1300, read: link("mtu"), want: "1300"},
		{name: "sit mtu", path: "/interface/sit", iface: "tst", base: obj{"name": "tst", "local-address": "198.51.100.1", "remote-address": "198.51.100.2"}, field: "mtu", value: 1300, read: link("mtu"), want: "1300"},
		{name: "bridge port path-cost", path: "/interface/bridge/port", iface: "tp1", base: obj{"interface": "tp1", "bridge": "tbp"},
			extra: func(x *Tx) { x.Add("/interface/bridge", obj{"name": "tbp"}) }, field: "path-cost", value: 77, read: slaveData("cost"), want: "77"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b.t, b.NS.t = t, t
			x := b.Begin()
			if c.extra != nil {
				c.extra(x)
			}
			sel := x.Add(c.path, c.base)
			x.Commit()
			x = b.Begin()
			x.Set(c.path, sel, obj{c.field: c.value})
			x.Commit()
			if got := c.read(b, c.iface); got != c.want {
				t.Fatalf("control: %s=%v reads %q, want %q", c.field, c.value, got, c.want)
			}
			x = b.Begin()
			x.Set(c.path, sel, obj{c.field: "auto"})
			r := x.Commit()
			got := c.read(b, c.iface)
			t.Logf("%s set back to auto: the kernel holds %q (set to %q)", c.field, got, c.want)
			warned := false
			for _, p := range r.Problems {
				warned = warned || p.Code == "W-IF-AUTO" && p.Field == c.field
			}
			if !warned {
				t.Errorf("%s back to auto: the commit did not warn that the kernel keeps the old value", c.field)
			}
			if got != c.want {
				t.Errorf("%s back to auto changed the kernel to %q: A-350 says the old value %q stays", c.field, got, c.want)
			}
		})
	}
}
