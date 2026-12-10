package netdev

import (
	"testing"

	"flintwall.org/flintwall/internal/recon"

	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/ipcfg"
)

// A virtual-MAC macvlan is made by keepalived, so no row of /ip/settings names it: it takes its
// parent's settings, with strict reverse-path filtering made loose (the connected route is on the
// parent), ARP answered only for what the macvlan holds, and no router advertisements (A-3061).
func TestVMACSysctls(t *testing.T) {
	build := func(vmac4, vmac6, haOn bool) *SysctlDesired {
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			b.Put(ipcfg.SettingsInterface.Path, row(t, o[ipcfg.SettingsInterface.Path], "01J0000000000000000000000A", map[string]any{
				"interface": "lan0", "rp-filter": "strict", "arp-announce": "1"}))
			b.Put(ipcfg.SettingsInterface6.Path, row(t, o[ipcfg.SettingsInterface6.Path], "01J0000000000000000000000B", map[string]any{
				"interface": "lan0", "accept-ra": "1"}))
			b.Put(schemaha.Path, row(t, o[schemaha.Path], schema.SingletonID, map[string]any{"disabled": !haOn, "config-role": "primary"}))
			b.Put(schemaha.VRRPPath, row(t, o[schemaha.VRRPPath], "01J0000000000000000000001A", map[string]any{
				"name": "lan4", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []any{"192.0.2.1/24"}, "use-vmac": vmac4}))
			b.Put(schemaha.VRRPPath, row(t, o[schemaha.VRRPPath], "01J0000000000000000000001B", map[string]any{
				"name": "lan6", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []any{"fe80::1/64", "2001:db8:1::1/64"}, "use-vmac": vmac6}))
		})
		d := sysctlDesired(e)
		return &d
	}
	d := build(true, true, true)
	v4, v6 := d.want("fwv1-4", false), d.want("fwv1-6", false)
	for _, c := range []struct{ name, got, want string }{
		{"fwv1-4 rp_filter: strict on the parent, loose on the macvlan", v4["ipv4/conf/%s/rp_filter"], "2"},
		{"fwv1-4 arp_ignore: answers only for what it holds", v4["ipv4/conf/%s/arp_ignore"], "1"},
		{"fwv1-4 arp_announce: the parent's", v4["ipv4/conf/%s/arp_announce"], "1"},
		{"fwv1-4 accept_ra", v4["ipv6/conf/%s/accept_ra"], "0"},
		{"fwv1-4 autoconf", v4["ipv6/conf/%s/autoconf"], "0"},
		{"fwv1-6 accept_ra: the parent's is on", v6["ipv6/conf/%s/accept_ra"], "0"},
		{"fwv1-6 autoconf", v6["ipv6/conf/%s/autoconf"], "0"},
		{"fwv1-6 rp_filter", v6["ipv4/conf/%s/rp_filter"], "2"},
		{"the parent keeps strict", d.want("lan0", true)["ipv4/conf/%s/rp_filter"], "1"},
		{"the parent keeps its router advertisements", d.want("lan0", true)["ipv6/conf/%s/accept_ra"], "1"},
	} {
		if c.got != c.want {
			t.Errorf("%s: %q, want %q", c.name, c.got, c.want)
		}
	}
	// Only the IPv6 instance's macvlan has no ARP to answer for.
	if got := build(false, true, true).want("fwv1-4", false)["ipv4/conf/%s/arp_ignore"]; got != "0" {
		t.Errorf("a name no instance uses has arp_ignore %q", got)
	}
	// The controls: no virtual MAC, or HA off, writes nothing for the name.
	for name, c := range map[string]*SysctlDesired{"no use-vmac": build(false, false, true), "HA off": build(true, true, false)} {
		if _, ok := c.Rows["fwv1-4"]; ok {
			t.Errorf("%s: a row for the macvlan", name)
		}
		if _, ok := c.Fixed["fwv1-4"]; ok {
			t.Errorf("%s: arp_ignore fixed for the macvlan", name)
		}
	}
	// The plan, against a macvlan the kernel made with the defaults: the writes are the values above.
	a := &SysctlActual{Ifaces: map[string]IfaceValues{"fwv1-4": {Exists: true, Values: Values{"ipv4/conf/%s/rp_filter": "1", "ipv4/conf/%s/arp_ignore": "0", "ipv6/conf/%s/accept_ra": "0"}}}}
	ops := (&SysctlIf{}).Plan(d, a)
	if len(ops) != 1 {
		t.Fatalf("plan: %+v", ops)
	}
	w := ops[0].Data.(sysctlAction).Writes
	if w["ipv4/conf/fwv1-4/rp_filter"] != "2" || w["ipv4/conf/fwv1-4/arp_ignore"] != "1" {
		t.Errorf("plan writes %v", w)
	}
}

// Forwarding=no on an interface reaches its virtual-MAC macvlan, for both families, as the
// hosts' packets to the virtual address arrive on the macvlan. Controls: no row on the parent gives the
// macvlan the global value, and with use-vmac off nothing is planned for the name.
func TestForwardingNoReachesTheVMACMacvlan(t *testing.T) {
	build := func(row4 bool, vmac bool) recon.State {
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			if row4 {
				b.Put(ipcfg.SettingsInterface.Path, row(t, o[ipcfg.SettingsInterface.Path], "01J0000000000000000000000A", map[string]any{"interface": "lan0", "forwarding": "no"}))
				b.Put(ipcfg.SettingsInterface6.Path, row(t, o[ipcfg.SettingsInterface6.Path], "01J0000000000000000000000B", map[string]any{"interface": "lan0", "forwarding": "no"}))
			}
			b.Put(schemaha.Path, row(t, o[schemaha.Path], schema.SingletonID, map[string]any{"disabled": false, "config-role": "primary"}))
			b.Put(schemaha.VRRPPath, row(t, o[schemaha.VRRPPath], "01J0000000000000000000001A", map[string]any{
				"name": "lan4", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []any{"192.0.2.1/24"}, "use-vmac": vmac}))
			b.Put(schemaha.VRRPPath, row(t, o[schemaha.VRRPPath], "01J0000000000000000000001B", map[string]any{
				"name": "lan6", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []any{"fe80::1/64", "2001:db8:1::1/64"}, "use-vmac": vmac}))
		})
		d, err := (&Forwarding{}).Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	on := Values{"ipv4/conf/%s/forwarding": "1", "ipv6/conf/%s/forwarding": "1"}
	kernel := func(d recon.State) recon.State {
		return &ForwardActual{Global: d.(*ForwardDesired).Global, Ifaces: map[string]Values{"lan0": {"ipv4/conf/%s/forwarding": "0", "ipv6/conf/%s/forwarding": "0"}, "fwv1-4": on, "fwv1-6": on}}
	}
	d := build(true, true)
	ops := (&Forwarding{}).Plan(d, kernel(d))
	if len(ops) != 1 {
		t.Fatalf("plan: %+v", ops)
	}
	w := ops[0].Data.(forwardAction).Iface
	for _, k := range []string{"ipv4/conf/fwv1-4/forwarding", "ipv6/conf/fwv1-4/forwarding", "ipv4/conf/fwv1-6/forwarding", "ipv6/conf/fwv1-6/forwarding"} {
		if w[k] != "0" {
			t.Errorf("%s: %q, want 0 (writes %v)", k, w[k], w)
		}
	}
	d = build(false, true)
	if ops := (&Forwarding{}).Plan(d, &ForwardActual{Global: d.(*ForwardDesired).Global, Ifaces: map[string]Values{"fwv1-4": on}}); len(ops) != 0 {
		t.Errorf("no row on the parent, and the macvlan is changed: %+v", ops)
	}
	d = build(true, false)
	if _, ok := d.(*ForwardDesired).Rows["fwv1-4"]; ok {
		t.Error("use-vmac off, and a row for the name")
	}
}
