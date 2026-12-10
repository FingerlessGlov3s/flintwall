package nft

import (
	"fmt"
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

func haRows(syncFields, vrrp4, vrrp6 map[string]any) map[string][]map[string]any {
	sync := map[string]any{"interface": "sync0", "local-address": "198.51.100.1", "peer-address": "198.51.100.2"}
	for k, v := range syncFields {
		sync[k] = v
	}
	v4 := map[string]any{"name": "lan4", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []string{"192.0.2.1/24"}}
	for k, v := range vrrp4 {
		v4[k] = v
	}
	v6 := map[string]any{"name": "lan6", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []string{"fe80::1/64", "2001:db8:1::1/64"}}
	for k, v := range vrrp6 {
		v6[k] = v
	}
	return map[string][]map[string]any{
		fw.ZonePath:       zones(),
		"/system/ha":      {{"disabled": false, "config-role": "primary"}},
		"/system/ha/sync": {sync},
		"/system/ha/vrrp": {v4, v6},
		"/ip/address":     {{"interface": "lan0", "address": "192.0.2.2/24"}, {"interface": "sync0", "address": "198.51.100.1/30"}},
		"/ipv6/address":   {{"interface": "lan0", "address": "2001:db8:1::2/64"}},
	}
}

func TestTakeoverGate(t *testing.T) {
	o := compile(t, haRows(nil, nil, nil))
	fwd := chain(t, o, "forward")
	if !strings.Contains(fwd, "ct state new meta nfproto != @ha_gate_open") || !strings.Contains(fwd, "drop") {
		t.Fatalf("no gate:\n%s", fwd)
	}
	// It comes before the dispatch to any pair, so nothing new is accepted past it.
	if strings.Index(fwd, "ha_gate_open") > strings.Index(fwd, "vmap") {
		t.Errorf("the gate is after the dispatch:\n%s", fwd)
	}
	found := false
	for _, s := range o.Sets {
		if s.Name == GateSet {
			found = s.Dyn && len(s.Elements) == 0
		}
	}
	if !found {
		t.Error("the gate's set should be the packet path's, and empty as compiled: closed")
	}
	// takeover-gate=no, and HA off: no gate.
	rows := haRows(nil, nil, nil)
	rows["/system/ha"] = []map[string]any{{"disabled": false, "config-role": "primary", "takeover-gate": false}}
	if strings.Contains(chain(t, compile(t, rows), "forward"), "ha_gate") {
		t.Error("takeover-gate=no still gates")
	}
	rows["/system/ha"] = []map[string]any{{"disabled": true}}
	if strings.Contains(chain(t, compile(t, rows), "forward"), "ha_gate") {
		t.Error("HA off still gates")
	}
}

func TestSyncRows(t *testing.T) {
	o := compile(t, haRows(nil, nil, nil))
	in, out := chain(t, o, "input"), chain(t, o, "output")
	for _, want := range []string{
		`iifname "sync0" ip saddr 198.51.100.2 udp dport 3780`,
		`iifname "sync0" ip saddr 198.51.100.2 tcp dport 8731`,
		`iifname "sync0" ip saddr 198.51.100.2 tcp sport 8731 ct state established`,
	} {
		if !strings.Contains(in, want) {
			t.Errorf("input lacks %q:\n%s", want, in)
		}
	}
	for _, want := range []string{`oifname "sync0" ip daddr 198.51.100.2 udp dport 3780`, `oifname "sync0" ip daddr 198.51.100.2 tcp dport 8731`} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// Ahead of the unzoned drop, and only from the peer: no row takes the sync link from anywhere.
	if strings.Index(in, "ha-state-sync") > strings.Index(in, "p_unzoned_input") {
		t.Errorf("the sync rows are after the unzoned drop:\n%s", in)
	}
	for _, l := range strings.Split(in, "\n") {
		if strings.Contains(l, `"sync0"`) && !strings.Contains(l, "198.51.100.2") && !strings.Contains(l, "nd-neighbor") {
			t.Errorf("a sync row not limited to the peer: %s", l)
		}
	}
	// On IPv6, the peer's address and neighbour discovery.
	o = compile(t, haRows(map[string]any{"local-address": "2001:db8:ff::1", "peer-address": "2001:db8:ff::2"}, nil, nil))
	in = chain(t, o, "input")
	if !strings.Contains(in, `ip6 saddr 2001:db8:ff::2 udp dport 3780`) || !strings.Contains(in, "nd-neighbor-solicit") {
		t.Errorf("IPv6 sync:\n%s", in)
	}
	// config-sync=no stops config being copied, not the pair's channel: its rows stay, on both
	// families of sync link (A-812). The control is HA off, where they go.
	for _, f := range []map[string]any{
		{"config-sync": false},
		{"local-address": "2001:db8:ff::1", "peer-address": "2001:db8:ff::2", "config-sync": false},
	} {
		o = compile(t, haRows(f, nil, nil))
		in, out := chain(t, o, "input"), chain(t, o, "output")
		ipw, peer := "ip", "198.51.100.2"
		if f["peer-address"] != nil {
			ipw, peer = "ip6", "2001:db8:ff::2"
		}
		for _, want := range []string{
			`iifname "sync0" ` + ipw + ` saddr ` + peer + ` tcp dport 8731`,
			`iifname "sync0" ` + ipw + ` saddr ` + peer + ` tcp sport 8731 ct state established`,
		} {
			if !strings.Contains(in, want) {
				t.Errorf("config-sync=no: input lacks %q:\n%s", want, in)
			}
		}
		for _, want := range []string{
			`oifname "sync0" ` + ipw + ` daddr ` + peer + ` tcp dport 8731`,
			`oifname "sync0" ` + ipw + ` daddr ` + peer + ` tcp sport 8731 ct state established`,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("config-sync=no: output lacks %q:\n%s", want, out)
			}
		}
	}
	off := haRows(map[string]any{"config-sync": false}, nil, nil)
	off["/system/ha"] = []map[string]any{{"disabled": true}}
	if o := compile(t, off); strings.Contains(chain(t, o, "input"), "8731") || strings.Contains(chain(t, o, "output"), "8731") {
		t.Error("HA off left the pair channel's rows")
	}
	o = compile(t, haRows(map[string]any{"conntrack-sync": false}, nil, nil))
	if strings.Contains(chain(t, o, "input"), "3780") {
		t.Error("conntrack-sync=no left its row")
	}
	// The sync link carries nothing forwarded: it's in no zone's set.
	for _, s := range o.Sets {
		if strings.HasPrefix(s.Name, "z_") && strings.Contains(strings.Join(s.Elements, " "), "sync0") {
			t.Errorf("sync0 is in %s", s.Name)
		}
	}
}

func TestVRRPRows(t *testing.T) {
	o := compile(t, haRows(nil, nil, nil))
	in := chain(t, o, "pair_LAN.self")
	if !strings.Contains(in, `iifname "lan0" meta l4proto 112 ip saddr { 192.0.2.0/24 } ip ttl 255`) {
		t.Errorf("IPv4 adverts in:\n%s", in)
	}
	if !strings.Contains(in, `iifname "lan0" meta l4proto 112 ip6 saddr { fe80::/10 } ip6 hoplimit 255`) {
		t.Errorf("IPv6 adverts in:\n%s", in)
	}
	out := chain(t, o, "pair_self.LAN")
	if !strings.Contains(out, `oifname "lan0" meta l4proto 112 ip daddr { 224.0.0.18 }`) || !strings.Contains(out, `oifname "lan0" meta l4proto 112 ip6 daddr { ff02::12 }`) {
		t.Errorf("adverts out:\n%s", out)
	}
	// None in the WAN's pair: no instance there.
	if strings.Contains(chain(t, o, "pair_WAN.self"), "vrrp") {
		t.Error("a vrrp row on a zone with no instance")
	}
	// Unicast: from and to the peer alone.
	o = compile(t, haRows(nil, map[string]any{"unicast-peer": []string{"192.0.2.3"}, "unicast-source": "192.0.2.2"}, nil))
	in = chain(t, o, "pair_LAN.self")
	if !strings.Contains(in, `ip saddr { 192.0.2.3 } ip ttl 255`) || strings.Contains(in, "192.0.2.0/24 } ip ttl") {
		t.Errorf("unicast in:\n%s", in)
	}
	// Once the peer has been heard: its own addresses only, on both families. An IPv4 address outside
	// the interface's subnets and a global IPv6 address aren't taken, as adverts don't come from them.
	peer := func(in *Input) {
		in.HAPeer = func() ([]string, []string) {
			return []string{"192.0.2.3", "198.51.100.2"}, []string{"fe80::2", "2001:db8:1::3"}
		}
	}
	in = chain(t, compile(t, haRows(nil, nil, nil), peer), "pair_LAN.self")
	if !strings.Contains(in, `iifname "lan0" meta l4proto 112 ip saddr { 192.0.2.3 } ip ttl 255`) {
		t.Errorf("IPv4 adverts from the heard peer:\n%s", in)
	}
	if !strings.Contains(in, `iifname "lan0" meta l4proto 112 ip6 saddr { fe80::2 } ip6 hoplimit 255`) {
		t.Errorf("IPv6 adverts from the heard peer:\n%s", in)
	}
}

// A virtual MAC puts the adverts and the traffic to the virtual address on the instance's
// macvlan, which is in its parent's zone, so the unzoned drop never meets them (A-3060). Each case
// is read for both families. The control is the instance without a virtual MAC, which names the
// parent only.
func TestVMACIsInItsParentsZone(t *testing.T) {
	inSet := func(o *Output, set, name string) bool {
		s := setOf(o, set)
		if s == nil {
			t.Fatalf("no set %s", set)
		}
		for _, e := range s.Elements {
			if e == `"`+name+`"` {
				return true
			}
		}
		return false
	}
	t.Run("control", func(t *testing.T) {
		o := compile(t, haRows(nil, nil, nil))
		if inSet(o, "z_LAN", "fwv1-4") || inSet(o, "z_LAN", "fwv1-6") {
			t.Error("a macvlan in the zone with no virtual MAC")
		}
	})
	t.Run("macvlan", func(t *testing.T) {
		o := compile(t, haRows(nil, map[string]any{"use-vmac": true}, map[string]any{"use-vmac": true}))
		for _, n := range []string{"lan0", "fwv1-4", "fwv1-6"} {
			if !inSet(o, "z_LAN", n) {
				t.Errorf("%s is not in z_LAN", n)
			}
		}
		// Nothing leaks into the other zone.
		if inSet(o, "z_WAN", "fwv1-4") {
			t.Error("the macvlan is in the WAN zone")
		}
		in, out := chain(t, o, "pair_LAN.self"), chain(t, o, "pair_self.LAN")
		for _, want := range []string{`iifname "fwv1-4" meta l4proto 112 ip saddr { 192.0.2.0/24 } ip ttl 255`, `iifname "fwv1-6" meta l4proto 112 ip6 saddr { fe80::/10 } ip6 hoplimit 255`} {
			if !strings.Contains(in, want) {
				t.Errorf("missing %q in:\n%s", want, in)
			}
		}
		for _, want := range []string{`oifname "fwv1-4" meta l4proto 112 ip daddr { 224.0.0.18 }`, `oifname "fwv1-6" meta l4proto 112 ip6 daddr { ff02::12 }`} {
			if !strings.Contains(out, want) {
				t.Errorf("missing %q in:\n%s", want, out)
			}
		}
		if strings.Contains(in, `iifname "lan0" meta l4proto 112`) || strings.Contains(out, `oifname "lan0" meta l4proto 112`) {
			t.Errorf("the adverts are on the parent:\n%s\n%s", in, out)
		}
	})
	t.Run("macvlan with adverts on the parent", func(t *testing.T) {
		o := compile(t, haRows(nil, map[string]any{"use-vmac": true, "vmac-xmit-base": true}, map[string]any{"use-vmac": true, "vmac-xmit-base": true}))
		// The traffic to the virtual address still arrives on the macvlan.
		if !inSet(o, "z_LAN", "fwv1-4") || !inSet(o, "z_LAN", "fwv1-6") {
			t.Error("the macvlan is not in the zone with vmac-xmit-base")
		}
		in := chain(t, o, "pair_LAN.self")
		if !strings.Contains(in, `iifname "lan0" meta l4proto 112 ip saddr`) || !strings.Contains(in, `iifname "lan0" meta l4proto 112 ip6 saddr`) || strings.Contains(in, `iifname "fwv1-`) {
			t.Errorf("adverts in:\n%s", in)
		}
	})
	t.Run("the heard peer", func(t *testing.T) {
		// The macvlan's own link-local address is the IPv6 adverts' source (the heartbeat sends it).
		peer := func(in *Input) {
			in.HAPeer = func() ([]string, []string) {
				return []string{"192.0.2.3"}, []string{"fe80::2", "fe80::200:5eff:fe00:201"}
			}
		}
		o := compile(t, haRows(nil, map[string]any{"use-vmac": true}, map[string]any{"use-vmac": true}), peer)
		in := chain(t, o, "pair_LAN.self")
		if !strings.Contains(in, `iifname "fwv1-6" meta l4proto 112 ip6 saddr { fe80::2, fe80::200:5eff:fe00:201 } ip6 hoplimit 255`) ||
			!strings.Contains(in, `iifname "fwv1-4" meta l4proto 112 ip saddr { 192.0.2.3 } ip ttl 255`) {
			t.Errorf("adverts from the heard peer:\n%s", in)
		}
	})
	t.Run("a disabled pair has no macvlan", func(t *testing.T) {
		rows := haRows(nil, map[string]any{"use-vmac": true}, nil)
		rows["/system/ha"] = []map[string]any{{"disabled": true}}
		if inSet(compile(t, rows), "z_LAN", "fwv1-4") {
			t.Error("a macvlan in the zone with HA off")
		}
	})
}

// A box sends from a virtual MAC only while it is master of the instance (A-3096): the first row of
// output drops what would leave a macvlan the speak set doesn't hold, VRRP aside, for both families
// and with the adverts on the parent too. The control is a pair without the virtual MAC: no row, no
// set, and the parent is never quietened.
func TestVMACIsQuietUnlessMaster(t *testing.T) {
	const row = `oifname { "fwv1-4", "fwv1-6" } oifname != @ha_vmac_speak meta l4proto != 112 counter name "ha-vmac-quiet" drop comment "implicit:ha-vmac-quiet"`
	t.Run("control", func(t *testing.T) {
		o := compile(t, haRows(nil, nil, nil))
		if setOf(o, VMACSpeakSet) != nil || strings.Contains(chain(t, o, "output"), VMACSpeakSet) {
			t.Errorf("a pair with no virtual MAC has the quiet row:\n%s", chain(t, o, "output"))
		}
	})
	for _, base := range []bool{false, true} {
		t.Run(fmt.Sprintf("vmac-xmit-base=%v", base), func(t *testing.T) {
			o := compile(t, haRows(nil, map[string]any{"use-vmac": true, "vmac-xmit-base": base}, map[string]any{"use-vmac": true, "vmac-xmit-base": base}))
			s := setOf(o, VMACSpeakSet)
			if s == nil || !s.Dyn || s.Type != "ifname" || len(s.Elements) != 0 {
				t.Fatalf("the speak set: %+v", s)
			}
			out := chain(t, o, "output")
			if first, _, _ := strings.Cut(out, "\n"); first != row {
				t.Errorf("output's first row is %q, want %q\n%s", first, row, out)
			}
			if strings.Contains(out, `"lan0" } oifname != @`) {
				t.Errorf("the parent is quietened:\n%s", out)
			}
		})
	}
}

// ARP leaves by the arp family's hooks, which the inet row never sees, so the same quiet row is in an
// arp table of its own (A-3110). An nft set belongs to one table, so that table has its own speak set,
// made empty (quiet) as the inet one is, and a counter of its own. The expected lines are written from
// the decision. The control is a pair without the virtual MAC, and HA off: no arp table at all.
func TestVMACARPIsQuietUnlessMaster(t *testing.T) {
	want := []string{
		"add table arp flintwall\n",
		"add set arp flintwall ha_vmac_speak { type ifname; }\n",
		"add counter arp flintwall ha-vmac-quiet-arp\n",
		"add chain arp flintwall output { type filter hook output priority filter; policy accept; }\n",
		"flush chain arp flintwall output\n",
		`add rule arp flintwall output oifname { "fwv1-4", "fwv1-6" } oifname != @ha_vmac_speak counter name "ha-vmac-quiet-arp" drop comment "implicit:ha-vmac-quiet"` + "\n",
	}
	t.Run("control", func(t *testing.T) {
		o := compile(t, haRows(nil, nil, nil))
		if o.ARP != nil || o.ARPText() != "" || strings.Contains(o.Text(), " arp ") {
			t.Errorf("a pair with no virtual MAC has an arp table:\n%s", o.ARPText())
		}
		rows := haRows(nil, map[string]any{"use-vmac": true}, map[string]any{"use-vmac": true})
		rows["/system/ha"] = []map[string]any{{"disabled": true}}
		if o := compile(t, rows); o.ARPText() != "" {
			t.Errorf("HA off has an arp table:\n%s", o.ARPText())
		}
	})
	for _, base := range []bool{false, true} {
		t.Run(fmt.Sprintf("vmac-xmit-base=%v", base), func(t *testing.T) {
			o := compile(t, haRows(nil, map[string]any{"use-vmac": true, "vmac-xmit-base": base}, map[string]any{"use-vmac": true, "vmac-xmit-base": base}))
			got := o.ARPText()
			if got != strings.Join(want, "") {
				t.Errorf("the arp table:\n%s\nwant:\n%s", got, strings.Join(want, ""))
			}
			// The set is the HA subsystem's to fill: the compiler never writes or empties its elements.
			if strings.Contains(got, "element") || strings.Contains(got, "flush set") {
				t.Errorf("the compiler fills the arp speak set:\n%s", got)
			}
			// The declarations alone come first, so an apply can make the set beside the inet one.
			if o.ARPDecl() != want[0]+want[1] {
				t.Errorf("the declarations: %q", o.ARPDecl())
			}
			// It is in the whole-ruleset text the compile view shows and nft -c checks.
			if !strings.Contains(o.Text(), got) || !strings.Contains(o.CheckText(), got) {
				t.Error("the arp table is not in the ruleset's text")
			}
		})
	}
}

// The HA subsystem's write of the speak sets: both tables', in one transaction, so the inet row and
// the arp row never disagree on who may speak (A-3110). Read for a master of two macvlans and for none.
func TestVMACSpeakScriptFillsBothSets(t *testing.T) {
	got := VMACSpeakScript([]string{"fwv1-4", "fwv1-6"})
	want := `flush set inet flintwall ha_vmac_speak; flush set arp flintwall ha_vmac_speak; ` +
		`add element inet flintwall ha_vmac_speak { "fwv1-4", "fwv1-6" }; add element arp flintwall ha_vmac_speak { "fwv1-4", "fwv1-6" }`
	if got != want {
		t.Errorf("master:\n%s\nwant:\n%s", got, want)
	}
	if got, want := VMACSpeakScript(nil), "flush set inet flintwall ha_vmac_speak; flush set arp flintwall ha_vmac_speak"; got != want {
		t.Errorf("not master: %q, want %q", got, want)
	}
}
