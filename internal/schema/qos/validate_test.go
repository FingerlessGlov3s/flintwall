package qos_test

import (
	"fmt"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

type row struct {
	path, id string
	fields   map[string]any
}

type m = map[string]any

// problems validates a config of rows and returns each code that fired.
func problems(t *testing.T, rows ...row) map[string]bool {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for _, r := range rows {
		o := reg.Object(r.path)
		x := schema.NewRow(r.id, "")
		for k, v := range r.fields {
			f := o.Field(k)
			if f == nil {
				t.Fatalf("%s has no field %s", r.path, k)
			}
			nv, err := f.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s=%v: %v", r.path, k, v, err)
			}
			x = x.With(k, nv)
		}
		b.Put(r.path, x)
	}
	out := map[string]bool{}
	for _, p := range schema.ValidateRows(reg, b.Done()) {
		out[p.Code] = true
	}
	return out
}

var n int

func id() string { n++; return fmt.Sprintf("01J%023d", n) }

func over(x, f m) m {
	for k, v := range f {
		x[k] = v
	}
	return x
}

func shaper(f m) row {
	return row{"/queue/shaper", id(), over(m{"interface": "eth1", "direction": "egress", "bandwidth": "10M"}, f)}
}

func htb(kind, name string, f m) row {
	return row{"/queue/htb", id(), over(m{"kind": kind, "name": name}, f)}
}

func root(f m) row {
	return htb("root", "r", over(m{"interface": "eth1", "default-class": "c1"}, f))
}

func class(name string, f m) row {
	return htb("class", name, over(m{"parent": "r", "rate": "5M"}, f))
}

func qif(f m) row {
	return row{"/queue/interface", id(), over(m{"interface": "eth1", "type": "fq_codel"}, f)}
}

func eth(name string, f m) row {
	return row{"/interface/ethernet", id(), over(m{"name": name, "default-name": name}, f)}
}

func fwset(off string) row {
	return row{"/firewall/settings", schema.SingletonID, m{"flow-offload": off}}
}

func offPolicy() row {
	return row{"/firewall/policy", id(), m{"from": "any", "to": "any", "offload": true}}
}

func pppoe() row {
	return row{"/interface/pppoe-client", id(), m{"name": "pppoe0", "interface": "eth9"}}
}

// Each code with a case that fires and a near miss that doesn't, so a rule can't pass by never running.
func TestRules(t *testing.T) {
	for _, c := range []struct {
		code     string
		fire, ok []row
	}{
		{"E-QOS-01", []row{shaper(nil), shaper(nil)}, []row{shaper(nil), shaper(m{"direction": "ingress"})}},
		{"E-QOS-01", []row{root(nil), class("c1", nil), root(m{"name": "r2"})}, []row{root(nil), class("c1", nil), root(m{"name": "r2", "interface": "eth2"})}},
		{"E-QOS-02", []row{shaper(m{"overhead-scheme": "raw", "overhead": 20})}, []row{shaper(m{"overhead-scheme": "none", "overhead": 20})}},
		{"E-QOS-02", []row{shaper(m{"overhead-scheme": "raw", "ether-vlan": 1})}, []row{shaper(m{"overhead-scheme": "ethernet", "ether-vlan": 1})}},
		{"E-QOS-03", []row{shaper(m{"overhead-scheme": "pppoe-ptm", "atm": "atm"})}, []row{shaper(m{"overhead-scheme": "pppoe-ptm", "atm": "ptm"})}},
		{"E-QOS-04", []row{shaper(m{"direction": "ingress"}), qif(m{"interface": "ifb-eth1"})}, []row{shaper(m{"direction": "ingress"}), qif(m{"interface": "eth2"})}},
		{"E-QOS-05", []row{shaper(m{"direction": "ingress", "ifb-name": "eth9"}), eth("eth9", nil)}, []row{shaper(m{"direction": "ingress", "ifb-name": "ifb9"}), eth("eth9", nil)}},
		{"E-QOS-06", []row{shaper(nil), qif(nil)}, []row{shaper(m{"direction": "ingress"}), qif(nil)}},
		{"E-QOS-07", []row{qif(m{"fq-maxrate": "10M"})}, []row{qif(m{"type": "fq", "fq-maxrate": "10M"})}},
		{"E-QOS-11", []row{root(nil), class("c1", m{"rate": "5M", "ceil": "4M"})}, []row{root(nil), class("c1", m{"rate": "5M", "ceil": "5M"})}},
		// A burst longer than HTB's 32-bit field holds at the rate wraps, so it is refused, with the most the rate allows.
		{"E-QOS-24", []row{root(nil), class("c1", m{"rate": "1M", "burst": 40000000})}, []row{root(nil), class("c1", m{"rate": "1M", "burst": 33000000})}},
		{"E-QOS-24", []row{root(nil), class("c1", m{"rate": "1M", "ceil": "2M", "cburst": 70000000})}, []row{root(nil), class("c1", m{"rate": "1M", "ceil": "2M", "cburst": 65000000})}},
		{"E-QOS-12", []row{shaper(nil), root(nil), class("c1", nil)}, []row{shaper(nil), root(m{"direction": "ingress"}), class("c1", nil)}},
		{"E-QOS-13", []row{root(nil), class("c1", m{"parent": "nope"})}, []row{root(nil), class("c1", nil)}},
		{"E-QOS-13", []row{root(nil), class("c1", m{"parent": "c2"}), class("c2", m{"parent": "c1"})}, []row{root(nil), class("c1", m{"parent": "c2"}), class("c2", nil)}},
		{"E-QOS-14", []row{eth("eth9", nil), pppoe(), shaper(m{"interface": "eth9", "attach-to-lower": true})}, []row{eth("eth9", nil), pppoe(), shaper(m{"interface": "pppoe0", "attach-to-lower": true})}},
		// A bad rate is its own error, not "no check called ".
		{"E-QOS-23", []row{shaper(m{"rate-by-check": []any{"wan1=0"}}), {"/routing/check", id(), m{"name": "wan1", "target": "192.0.2.1"}}}, []row{shaper(m{"rate-by-check": []any{"wan1=10M"}}), {"/routing/check", id(), m{"name": "wan1", "target": "192.0.2.1"}}}},
		{"E-QOS-23", []row{shaper(m{"rate-by-check": []any{"wan1=2000G"}}), {"/routing/check", id(), m{"name": "wan1", "target": "2001:db8::1"}}}, []row{shaper(m{"rate-by-check": []any{"wan1=900G"}}), {"/routing/check", id(), m{"name": "wan1", "target": "2001:db8::1"}}}},
		{"E-QOS-15", []row{shaper(m{"rate-by-check": []any{"wan1=10M"}})}, []row{shaper(m{"rate-by-check": []any{"wan1=10M"}}), {"/routing/check", id(), m{"name": "wan1", "target": "192.0.2.1"}}}},
		{"E-QOS-16", []row{qif(m{"type": "fq", "fq-weights": []any{1, 2}})}, []row{qif(m{"type": "fq", "fq-weights": []any{1, 2, 3}})}},
		{"E-QOS-16", []row{qif(m{"type": "fq", "fq-buckets": 1000})}, []row{qif(m{"type": "fq", "fq-buckets": 1024})}},
		{"E-QOS-17", []row{qif(m{"tx-queue-len": 500}), eth("eth1", m{"tx-queue-len": 1000})}, []row{qif(m{"tx-queue-len": 1000}), eth("eth1", m{"tx-queue-len": 1000})}},
		{"E-QOS-18", []row{htb("root", "r", m{})}, []row{root(nil), class("c1", nil)}},
		{"E-QOS-19", []row{root(nil), htb("class", "c1", m{"parent": "r"})}, []row{root(nil), class("c1", nil)}},
		{"E-QOS-20", []row{root(m{"default-class": "zz"}), class("c1", nil)}, []row{root(nil), class("c1", nil)}},
		{"E-QOS-21", []row{root(m{"rate": "5M"}), class("c1", nil)}, []row{root(nil), class("c1", nil)}},
		{"E-QOS-21", []row{root(nil), class("c1", m{"r2q": 10})}, []row{root(nil), class("c1", nil)}},
		// prio and quantum are a leaf's: on a class with one under it, refused; on the leaf, fine.
		{"E-QOS-21", []row{root(nil), class("c1", m{"prio": 3}), class("c2", m{"parent": "c1"})}, []row{root(nil), class("c1", nil), class("c2", m{"parent": "c1", "prio": 3})}},
		{"E-QOS-21", []row{root(nil), class("c1", m{"quantum": 3000}), class("c2", m{"parent": "c1"})}, []row{root(nil), class("c1", m{"prio": 0}), class("c2", m{"parent": "c1", "quantum": 3000})}},
		// A leaf's CAKE (A-831): the same rules as a shaper's, on cake- names.
		{"E-QOS-22", []row{root(nil), class("c1", m{"cake-nat": true})}, []row{root(nil), class("c1", m{"leaf-qdisc": "cake", "cake-nat": true})}},
		{"E-QOS-21", []row{root(m{"cake-nat": true}), class("c1", nil)}, []row{root(nil), class("c1", m{"leaf-qdisc": "cake", "cake-nat": true})}},
		{"E-QOS-21", []row{root(nil), class("c1", m{"leaf-qdisc": "cake", "cake-wash": true}), class("c2", m{"parent": "c1"})}, []row{root(nil), class("c1", nil), class("c2", m{"parent": "c1", "leaf-qdisc": "cake", "cake-wash": true})}},
		{"E-QOS-02", []row{root(nil), class("c1", m{"leaf-qdisc": "cake", "cake-overhead-scheme": "raw", "cake-overhead": 20})}, []row{root(nil), class("c1", m{"leaf-qdisc": "cake", "cake-overhead-scheme": "none", "cake-overhead": 20})}},
		{"E-QOS-02", []row{root(nil), class("c1", m{"leaf-qdisc": "cake", "cake-overhead-scheme": "raw", "cake-ether-vlan": 1})}, []row{root(nil), class("c1", m{"leaf-qdisc": "cake", "cake-overhead-scheme": "ethernet", "cake-ether-vlan": 1})}},
		{"E-QOS-03", []row{root(nil), class("c1", m{"leaf-qdisc": "cake", "cake-overhead-scheme": "pppoe-ptm", "cake-atm": "atm"})}, []row{root(nil), class("c1", m{"leaf-qdisc": "cake", "cake-overhead-scheme": "pppoe-ptm", "cake-atm": "ptm"})}},
		{"W-QOS-03", []row{root(nil), class("c1", m{"leaf-qdisc": "cake", "cake-nat": true, "cake-flow-mode": "flows"})}, []row{root(nil), class("c1", m{"leaf-qdisc": "cake", "cake-nat": true, "cake-flow-mode": "dual-srchost"})}},
		{"W-QOS-04", []row{root(m{"direction": "ingress"}), class("c1", m{"leaf-qdisc": "cake", "cake-fwmark": "tin-mark"})}, []row{root(nil), class("c1", m{"leaf-qdisc": "cake", "cake-fwmark": "tin-mark"})}},
		{"W-QOS-05", []row{root(nil), class("c1", m{"leaf-qdisc": "cake", "cake-wash": true})}, []row{root(m{"direction": "ingress"}), class("c1", m{"leaf-qdisc": "cake", "cake-wash": true})}},
		{"W-QOS-06", []row{root(m{"direction": "ingress"}), class("c1", m{"leaf-qdisc": "cake", "cake-ingress-mode": false})}, []row{root(m{"direction": "ingress"}), class("c1", m{"leaf-qdisc": "cake", "cake-ingress-mode": true})}},
		{"W-QOS-01", []row{shaper(m{"bandwidth": "unlimited"})}, []row{shaper(m{"bandwidth": "unlimited", "autorate-ingress": true, "direction": "ingress"})}},
		{"W-QOS-02", []row{shaper(m{"autorate-ingress": true})}, []row{shaper(m{"autorate-ingress": true, "direction": "ingress"})}},
		{"W-QOS-03", []row{shaper(m{"nat": true, "flow-mode": "flows"})}, []row{shaper(m{"nat": true, "flow-mode": "dual-srchost"})}},
		{"W-QOS-04", []row{shaper(m{"direction": "ingress", "fwmark": "tin-mark"})}, []row{shaper(m{"fwmark": "tin-mark"})}},
		{"W-QOS-05", []row{shaper(m{"wash": true})}, []row{shaper(m{"wash": true, "direction": "ingress"})}},
		{"W-QOS-06", []row{shaper(m{"direction": "ingress", "ingress-mode": false})}, []row{shaper(m{"direction": "ingress", "ingress-mode": true})}},
		{"W-QOS-07", []row{root(nil), class("c1", nil), fwset("hardware-if-available"), offPolicy()}, []row{root(nil), class("c1", nil), fwset("software"), offPolicy()}},
		{"W-QOS-10", []row{root(m{"default-class": ""}), class("c1", nil)}, []row{root(nil), class("c1", nil)}},
		{"W-QOS-12", []row{root(nil), class("c1", m{"rate": "10M"}), class("c2", m{"parent": "c1", "rate": "8M"}), class("c3", m{"parent": "c1", "rate": "8M"})}, []row{root(nil), class("c1", m{"rate": "10M"}), class("c2", m{"parent": "c1", "rate": "4M"}), class("c3", m{"parent": "c1", "rate": "4M"})}},
		{"W-QOS-13", []row{qif(m{"type": "noqueue"}), eth("eth1", nil)}, []row{qif(m{"type": "fq_codel"}), eth("eth1", nil)}},
		{"W-QOS-14", []row{qif(m{"multiqueue": false}), eth("eth1", nil)}, []row{qif(m{"multiqueue": true}), eth("eth1", nil)}},
		{"N-QOS-01", []row{eth("eth9", nil), pppoe(), shaper(m{"interface": "pppoe0"}), fwset("software"), offPolicy()},
			[]row{eth("eth9", nil), pppoe(), shaper(m{"interface": "pppoe0", "attach-to-lower": true}), fwset("software"), offPolicy()}},
	} {
		if got := problems(t, c.fire...); !got[c.code] {
			t.Errorf("%s: the firing case didn't raise it: %v", c.code, got)
		}
		if got := problems(t, c.ok...); got[c.code] {
			t.Errorf("%s: the near miss raised it: %v", c.code, got)
		}
	}
}

// A well-formed config of each kind raises nothing of ours, so the cases above aren't noise.
func TestCleanConfigs(t *testing.T) {
	for name, rs := range map[string][]row{
		"shaper": {shaper(nil), shaper(m{"direction": "ingress", "autorate-ingress": true})},
		"htb":    {root(nil), class("c1", nil), class("c2", m{"parent": "c1"})},
		"iface":  {qif(nil), eth("eth1", nil)},
	} {
		for code := range problems(t, rs...) {
			if len(code) > 5 && code[2:5] == "QOS" {
				t.Errorf("%s raised %s", name, code)
			}
		}
	}
}

func vlan(name string, id int) row {
	return row{"/interface/vlan", fmt.Sprintf("01JV%022d", id), m{"name": name, "vlan-id": id, "parent": "eth0"}}
}

func lowerShaper(ifn string, f m) row {
	return shaper(over(m{"interface": ifn, "attach-to-lower": true}, f))
}

// Attach-to-lower puts the qdisc on the bottom device, so rows that name different
// interfaces but resolve to one device want the same root qdisc (recon/qos Build keys its trees
// by that device and the second would silently replace the first).
func TestRootsCollideOnTheDeviceBeneath(t *testing.T) {
	two := []row{vlan("v10", 10), vlan("v20", 20)}
	for _, c := range []struct {
		name, code string
		fire, ok   []row
	}{
		{"two VLANs on one parent, egress", "E-QOS-01",
			append(two, lowerShaper("v10", nil), lowerShaper("v20", nil)),
			append(two, lowerShaper("v10", nil), shaper(m{"interface": "v20"}))},
		{"two VLANs on one parent, ingress", "E-QOS-01",
			append(two, lowerShaper("v10", m{"direction": "ingress"}), lowerShaper("v20", m{"direction": "ingress"})),
			append(two, lowerShaper("v10", m{"direction": "ingress"}), lowerShaper("v20", m{"direction": "egress"}))},
		{"parent's own shaper and a VLAN's", "E-QOS-01",
			append(two, lowerShaper("v10", nil), shaper(m{"interface": "eth0"})),
			append(two, lowerShaper("v10", nil), shaper(m{"interface": "eth1"}))},
		{"HTB root on the parent", "E-QOS-12",
			append(two, lowerShaper("v10", nil), root(m{"interface": "eth0"}), class("c1", nil)),
			append(two, lowerShaper("v10", nil), root(m{"interface": "eth1"}), class("c1", nil))},
		{"queue type on the parent", "E-QOS-06",
			append(two, lowerShaper("v10", nil), qif(m{"interface": "eth0"})),
			append(two, lowerShaper("v10", nil), qif(m{"interface": "eth1"}))},
		// The qdisc is on eth0, not v10, so a queue type on v10 itself is no collision.
		{"queue type on the VLAN itself", "E-QOS-06",
			append(two, shaper(m{"interface": "v10"}), qif(m{"interface": "v10"})),
			append(two, lowerShaper("v10", nil), qif(m{"interface": "v10"}))},
	} {
		if got := problems(t, c.fire...); !got[c.code] {
			t.Errorf("%s: no %s: %v", c.name, c.code, got)
		}
		if got := problems(t, c.ok...); got[c.code] {
			t.Errorf("%s: %s on the near miss: %v", c.name, c.code, got)
		}
	}
}

// The settings an inner class refuses are named (leaf-only), not a slice of the class-only
// list by position. Each of the first and last of every group is checked on an inner class
// (refused) with the same setting on a leaf as its control, and a root refuses the shared ones.
func TestInnerClassRefusesLeafOnlySettings(t *testing.T) {
	for _, c := range []struct {
		field string
		v     any
	}{
		{"packet-mark", []any{"m1"}}, {"leaf-qdisc", "sfq"},
		{"fq-codel-limit", 2000}, {"fq-codel-drop-batch", 32}, {"fq-codel-memory-limit", "8M"},
		{"cake-flow-mode", "flows"}, {"cake-memlimit", "8M"},
	} {
		inner := []row{root(nil), class("c1", m{c.field: c.v}), class("c2", m{"parent": "c1"})}
		leaf := []row{root(nil), class("c1", nil), class("c2", m{"parent": "c1", c.field: c.v})}
		if got := problems(t, inner...); !got["E-QOS-21"] {
			t.Errorf("%s on an inner class wasn't refused: %v", c.field, got)
		}
		if got := problems(t, leaf...); got["E-QOS-21"] {
			t.Errorf("%s on a leaf was refused: %v", c.field, got)
		}
	}
	for _, c := range []struct {
		field string
		v     any
	}{{"parent", "x"}, {"rate", "5M"}, {"linklayer", "atm"}, {"packet-mark", []any{"m1"}}, {"cake-memlimit", "8M"}} {
		if got := problems(t, root(m{c.field: c.v}), class("c1", nil)); !got["E-QOS-21"] {
			t.Errorf("%s on a root wasn't refused: %v", c.field, got)
		}
	}
}
