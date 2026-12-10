package netdev

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// A setting with a fixed default has to reach the kernel when it's left unset, or the box doesn't
// do what its config says once the kernel holds something else. As the config is sparse, a value
// equal to the default is stored as unset (R-04), so "unset" and "set to the default" are one
// thing, and what the kernel gets has to be the default (A-200).
//
// This holds the subsystems that change something in place, a link's attributes, a port's driver
// settings, the sysctls and a tunnel's device, to that: for every field with a default, setting it
// to something else mustn't make Flintwall write a knob that unset leaves out. Routes, rules,
// addresses and neighbours are written whole, so a knob left out there is the kernel's own default
// for a new object, and they aren't here. A default that's a word meaning "the kernel's" or "the
// driver's" writes nothing on purpose, and is listed below with why. A field neither written nor
// listed fails, and so does a listing that's no longer needed.
func TestFixedDefaultsReachTheKernel(t *testing.T) {
	kernelsOwn := map[string]string{
		"/interface/ethernet speed":           "driver: the driver's, with auto-negotiation on",
		"/interface/ethernet rx-flow-control": "driver: the driver's",
		"/interface/ethernet tx-flow-control": "driver: the driver's",
		"/interface/ethernet gro":             "driver: the driver's",
		"/interface/ethernet gso":             "driver: the driver's",
		"/interface/ethernet tso":             "driver: the driver's",
		"/interface/ethernet lro":             "driver: the driver's",
		"/interface/ethernet rx-checksum":     "driver: the driver's",
		"/interface/ethernet tx-checksum":     "driver: the driver's",
		"/interface/ethernet rx-vlan":         "driver: the driver's",
		"/interface/ethernet tx-vlan":         "driver: the driver's",
		"/interface/ethernet sg":              "driver: the driver's",
		"/interface/ethernet rx-hash":         "driver: the driver's",
		"/interface/ethernet ntuple":          "driver: the driver's",
		"/interface/ethernet eee":             "driver: the driver's",
		"/interface/ethernet eee-tx-lpi":      "driver: the driver's",
		"/interface/ethernet irq-affinity":    "kernel: where the kernel puts the interrupts",
		"/interface/ethernet arp-timeout":     "auto: /ip/settings/interface's arp-timeout, which writes it",
		"/interface/vlan arp-timeout":         "auto: /ip/settings/interface's arp-timeout, which writes it",
		"/interface/bridge arp-timeout":       "auto: /ip/settings/interface's arp-timeout, which writes it",
		"/interface/bond arp-timeout":         "auto: /ip/settings/interface's arp-timeout, which writes it",
		"/interface/ethernet arp":             "enabled: /ip/settings/interface's proxy-arp and proxy-arp-pvlan, which write them",
		"/interface/vlan arp":                 "enabled: /ip/settings/interface's proxy-arp and proxy-arp-pvlan, which write them",
		"/interface/bridge arp":               "enabled: /ip/settings/interface's proxy-arp and proxy-arp-pvlan, which write them",
		"/interface/bond arp":                 "enabled: /ip/settings/interface's proxy-arp and proxy-arp-pvlan, which write them",
		"/interface/veth arp":                 "enabled: /ip/settings/interface's proxy-arp and proxy-arp-pvlan, which write them",
		"/interface/veth arp-timeout":         "auto: /ip/settings/interface's arp-timeout, which writes it",
		"/interface/veth gro":                 "driver: the kernel's",
		"/interface/veth gro-list":            "driver: the kernel's",
		"/interface/veth udp-gro-forwarding":  "driver: the kernel's",
		"/interface/veth gso":                 "driver: the kernel's",
		"/interface/veth tso":                 "driver: the kernel's",
		"/interface/veth sg":                  "driver: the kernel's",
		"/interface/veth rx-checksum":         "driver: the kernel's",
		"/interface/veth tx-checksum":         "driver: the kernel's",
		"/interface/veth rx-vlan":             "driver: the kernel's",
		"/interface/veth tx-vlan":             "driver: the kernel's",
		"/interface/bridge mtu":               "auto: the bridge follows its smallest port",
		"/interface/bridge/port path-cost":    "auto: the kernel's cost by speed",
		"/interface/bridge vlan-filtering":    "off: a bridge with no filtering has no VLAN table to keep",
		"/interface/bond link-monitoring":     "mii: the ARP monitor's settings only apply with arp",
		"/interface/gre mtu":                  "auto: the kernel works it out from the route to the far end",
		"/interface/ipip mtu":                 "auto: the kernel works it out from the route to the far end",
		"/interface/sit mtu":                  "auto: the kernel works it out from the route to the far end",
		"/interface/vxlan mtu":                "auto: 1500, or what fits in the underlay, as the kernel works it out",
		"/interface/gre key":                  "none: no key, which the flags say",
		"/ip/settings/interface arp-ignore":   "auto: worked out from the interface's addresses",
		"/interface/bridge pvid":              "1: written as the bridge's own VLAN entry",
		"/interface/bridge/port pvid":         "1: written as the port's VLAN entry",
	}
	bases := defaultBases()
	flagged := map[string]string{}
	checked := 0
	for _, b := range bases {
		o := objectAny(t, b.path)
		for i := range o.Fields {
			f := &o.Fields[i]
			if f.DefaultValue().IsZero() || f.Secret() || f.Name == "disabled" || f.Name == "comment" {
				continue
			}
			if _, set := b.fields[f.Name]; set {
				continue
			}
			alts := alternatives(f)
			if len(alts) == 0 {
				t.Errorf("%s %s: no other value to try, so its default isn't checked: give it one", b.path, f.Name)
			}
			base := knobs(t, b, nil)
			for _, alt := range alts {
				checked++
				other := knobs(t, b, map[string]any{f.Name: alt})
				var extra []string
				for k := range other {
					if !base[k] {
						extra = append(extra, k)
					}
				}
				if len(extra) > 0 {
					sort.Strings(extra)
					key := b.path + " " + f.Name
					if _, ok := flagged[key]; !ok {
						flagged[key] = fmt.Sprintf("unset writes nothing to %s, which %v writes (%s)", strings.Join(extra, ", "), alt, b.name)
					}
				}
			}
		}
	}
	for key, why := range flagged {
		if _, ok := kernelsOwn[key]; !ok {
			t.Errorf("%s: %s, so the default %s says it has isn't what the kernel gets", key, why, "the catalogue")
		}
	}
	for key := range kernelsOwn {
		if _, ok := flagged[key]; !ok {
			t.Errorf("%s is listed as writing nothing at its default, and does write something: take it off the list", key)
		}
	}
	if checked < 300 {
		t.Errorf("only %d values were tried: this isn't checking what it says", checked)
	}
	t.Logf("%d values of %d objects tried, %d defaults that are the kernel's own", checked, len(bases), len(kernelsOwn))
}

type defaultBase struct {
	name, path string
	fields     map[string]any
	extra      func(t *testing.T, b *schema.Builder, o map[string]*schema.Object)
}

const idDefRow = "01J0000000000000000000000D"

func defaultBases() []defaultBase {
	bridge := func(fields map[string]any) func(*testing.T, *schema.Builder, map[string]*schema.Object) {
		return func(t *testing.T, b *schema.Builder, o map[string]*schema.Object) {
			b.Put("/interface/bridge", row(t, o["/interface/bridge"], "01J0000000000000000000000B", fields))
		}
	}
	out := []defaultBase{
		{name: "port", path: "/interface/ethernet", fields: map[string]any{"default-name": "eth9"}},
		{name: "port forced", path: "/interface/ethernet", fields: map[string]any{"default-name": "eth9", "auto-negotiation": false, "speed": "1G"}},
		{name: "vlan", path: "/interface/vlan", fields: map[string]any{"name": "v9", "vlan-id": 9, "parent": "eth9"}},
		{name: "bridge", path: "/interface/bridge", fields: map[string]any{"name": "br9"}},
		{name: "bridge filtering", path: "/interface/bridge", fields: map[string]any{"name": "br9", "vlan-filtering": true, "mcast-vlan-snooping": true}},
		{name: "bridge port", path: "/interface/bridge/port", fields: map[string]any{"interface": "eth9", "bridge": "br8"}, extra: bridge(map[string]any{"name": "br8"})},
		{name: "bridge port filtering", path: "/interface/bridge/port", fields: map[string]any{"interface": "eth9", "bridge": "br8"}, extra: bridge(map[string]any{"name": "br8", "vlan-filtering": true})},
		{name: "bridge vlan", path: "/interface/bridge/vlan", fields: map[string]any{"bridge": "br8", "vlan-ids": []any{"30"}, "tagged": []any{"br8"}},
			extra: bridge(map[string]any{"name": "br8", "vlan-filtering": true, "mcast-vlan-snooping": true})},
		{name: "loopback", path: "/interface/loopback", fields: map[string]any{"name": "lo9"}},
		{name: "veth", path: "/interface/veth", fields: map[string]any{"name": "ve9", "peer-name": "vp9"}},
		{name: "gre", path: "/interface/gre", fields: map[string]any{"name": "gre9", "remote-address": "192.0.2.1"}},
		{name: "gre6", path: "/interface/gre", fields: map[string]any{"name": "gre9", "local-address": "2001:db8::2", "remote-address": "2001:db8::1"}},
		{name: "ipip", path: "/interface/ipip", fields: map[string]any{"name": "ipip9", "remote-address": "192.0.2.1"}},
		{name: "sit", path: "/interface/sit", fields: map[string]any{"name": "sit9", "remote-address": "192.0.2.1"}},
		{name: "vxlan", path: "/interface/vxlan", fields: map[string]any{"name": "vx9", "vni": 9}},
		{name: "vxlan6", path: "/interface/vxlan", fields: map[string]any{"name": "vx9", "vni": 9, "local-address": "2001:db8::1"}},
		{name: "vxlan on an underlay", path: "/interface/vxlan", fields: map[string]any{"name": "vx9", "vni": 9, "interface": "eth9"}},
		{name: "wireguard", path: "/interface/wireguard", fields: map[string]any{"name": "wg9"}},
		{name: "ip settings", path: "/ip/settings", fields: map[string]any{}},
		{name: "ip settings per interface", path: "/ip/settings/interface", fields: map[string]any{"interface": "eth9"}},
		{name: "ip settings with ra", path: "/ipv6/settings/interface", fields: map[string]any{"interface": "eth9", "accept-ra": "2"}},
	}
	for _, mode := range []string{"balance-rr", "active-backup", "balance-xor", "broadcast", "802.3ad", "balance-tlb", "balance-alb"} {
		out = append(out, defaultBase{name: "bond " + mode, path: "/interface/bond", fields: map[string]any{"name": "bo9", "mode": mode, "slaves": []any{"eth9"}}})
		out = append(out, defaultBase{name: "bond arp " + mode, path: "/interface/bond", fields: map[string]any{"name": "bo9", "mode": mode, "slaves": []any{"eth9"}, "link-monitoring": "arp"}})
	}
	return out
}

func objectAny(t *testing.T, path string) *schema.Object {
	t.Helper()
	e := effective(t, func(*schema.Builder, map[string]*schema.Object) {})
	o := e.Registry.Object(path)
	if o == nil {
		t.Fatalf("no object %s", path)
	}
	return o
}

// alternatives gives other values a field takes than its default.
func alternatives(f *schema.Field) []any {
	def := f.DefaultValue()
	var out []any
	add := func(v any) {
		if n, err := f.Type.Normalize(v); err == nil && n != def {
			out = append(out, v)
		}
	}
	var gen func(t schema.Type)
	gen = func(t schema.Type) {
		switch ty := t.(type) {
		case schema.BoolType:
			add(!def.Bool())
		case schema.EnumType:
			for _, v := range ty.Values {
				add(v)
			}
		case schema.IntType:
			for _, n := range []int64{def.Int() + 1, def.Int() - 1, ty.Min, ty.Max} {
				if n >= ty.Min && n <= ty.Max {
					add(n)
				}
			}
		case schema.DurationType:
			for _, d := range []time.Duration{ty.Min, ty.Max, 3 * time.Second} {
				if d >= ty.Min && d <= ty.Max {
					add(schema.FormatDuration(d))
				}
			}
		case schema.OrType:
			for _, w := range ty.Words {
				add(w)
			}
			gen(ty.Elem)
		default:
			if ex := t.Example(); !ex.IsZero() {
				var v any
				if json.Unmarshal([]byte(ex.String()), &v) == nil {
					add(v)
				}
			}
		}
	}
	gen(f.Type)
	// Text that has to match a pattern has no example to make, so these are given.
	for _, v := range map[string][]any{"rps-cpus": {"3"}, "irq-affinity": {"3"}, "local-port-range": {[]any{1024, 2048}}}[f.Name] {
		add(v)
	}
	return out
}

// knobs is every knob the in-place subsystems would write for one row, as a set of paths.
func knobs(t *testing.T, b defaultBase, change map[string]any) map[string]bool {
	t.Helper()
	fields := map[string]any{}
	for k, v := range b.fields {
		fields[k] = v
	}
	for k, v := range change {
		fields[k] = v
	}
	e := effective(t, func(bl *schema.Builder, o map[string]*schema.Object) {
		if b.extra != nil {
			b.extra(t, bl, o)
		}
		id := idDefRow
		if o[b.path].Kind == schema.Singleton {
			id = schema.SingletonID
		}
		bl.Put(b.path, row(t, o[b.path], id, fields))
	})
	e.IDs = map[schema.PoolName]map[string]uint32{schema.PoolWGPort: {idDefRow: 51820}}
	k := &Kernel{}
	out := map[string]bool{}
	for _, s := range []recon.Subsystem{&Links{k: k}, &WireGuard{k: k}, &SysctlGlobal{k: k}, &SysctlIf{k: k}} {
		st, err := s.Desired(e)
		if err != nil {
			t.Fatalf("%s %v: %s: %v", b.name, change, s.Name(), err)
		}
		raw, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		var tree any
		if err := json.Unmarshal(raw, &tree); err != nil {
			t.Fatal(err)
		}
		flatten(s.Name(), tree, out)
	}
	return out
}

// absentWhen are values that mean "write nothing" for one key, as an MTU of 0 does.
var absentWhen = map[string]float64{"MTU": 0, "TxQLen": -1, "GSOMax": -1, "GROMax": -1}

func flatten(path string, v any, out map[string]bool) {
	switch x := v.(type) {
	case nil:
	case string:
		// driver is how a port's spec says "write nothing" for its link settings.
		if x != "" && x != "driver" {
			out[path] = true
		}
	case map[string]any:
		for k, c := range x {
			if n, ok := c.(float64); ok {
				if a, special := absentWhen[k]; special && n == a {
					continue
				}
			}
			flatten(path+"."+k, c, out)
		}
	case []any:
		for i, c := range x {
			flatten(path+"["+itemKey(i, c)+"]", c, out)
		}
	default:
		out[path] = true
	}
}

// itemKey names an item of a list by what it is, so one more item somewhere isn't every item after
// it moving: an attribute by its number and field, a member by its interface, a link by its name.
func itemKey(i int, c any) string {
	m, ok := c.(map[string]any)
	if !ok {
		return fmt.Sprint(i)
	}
	if _, attr := m["Field"]; attr {
		return fmt.Sprintf("attr %v %v", m["ID"], m["Field"])
	}
	for _, k := range []string{"Iface", "Name"} {
		if v, ok := m[k]; ok {
			return fmt.Sprintf("%s=%v", k, v)
		}
	}
	if v, ok := m["VID"]; ok {
		return fmt.Sprintf("%v/%v", m["Port"], v)
	}
	return fmt.Sprint(i)
}
