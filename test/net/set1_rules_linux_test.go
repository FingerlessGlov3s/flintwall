//go:build linux

package nettest

import (
	"encoding/json"
	"strings"
	"testing"
)

// ruleBySrc finds the kernel rule whose source is a prefix, by ip -j rule.
func kRuleBySrc(b *Box, src string) map[string]any {
	addr, bits, _ := strings.Cut(src, "/")
	args := []string{"-j", "rule", "show"}
	if strings.Contains(src, ":") {
		args = append([]string{"-6"}, args...)
	}
	var out []map[string]any
	if err := json.Unmarshal([]byte(b.NS.IP(args...)), &out); err != nil {
		b.t.Fatal(err)
	}
	for _, r := range out {
		if r["src"] == addr && show(r["srclen"]) == bits {
			return r
		}
	}
	return nil
}

func kRuleField(src, key string) reader {
	return func(b *Box, _ string) string {
		r := kRuleBySrc(b, src)
		if r == nil {
			return "no rule"
		}
		v, there := r[key]
		if !there {
			return ""
		}
		if v == nil {
			return "yes" // a flag, such as not, is a key with no value
		}
		return show(v)
	}
}

func ruleSetBackGroups() []sbGroup {
	return []sbGroup{
		{name: "rule-v4", path: "/routing/rule", iface: "", base: obj{"src-address": "192.0.2.0/24", "table": "main"}, cases: []sbCase{
			{field: "invert", value: true, read: kRuleField("192.0.2.0/24", "not"), want: "yes", back: false, wantBack: ""},
			{field: "dscp", value: "46", read: kRuleField("192.0.2.0/24", "dscp"), want: "EF", back: nil, wantBack: ""},
			{field: "dscp", value: "32/0x38", read: kRuleField("192.0.2.0/24", "dscp_mask"), want: "0x38", back: nil, wantBack: ""},
			{field: "suppress-ifgroup", value: 7, read: kRuleField("192.0.2.0/24", "suppress_ifgroup"), want: "7", back: nil, wantBack: ""},
			{field: "realm", value: "2/5", read: kRuleField("192.0.2.0/24", "flow_from"), want: "2", back: nil, wantBack: ""},
			{field: "realm", value: "5", read: kRuleField("192.0.2.0/24", "flow_to"), want: "5", back: nil, wantBack: ""},
		}},
		{name: "rule-v6", path: "/routing/rule", iface: "", base: obj{"src-address": "2001:db8:c::/48", "table": "main"}, cases: []sbCase{
			{field: "invert", value: true, read: kRuleField("2001:db8:c::/48", "not"), want: "yes", back: false, wantBack: ""},
			{field: "flow-label", value: "0x12345", read: kRuleField("2001:db8:c::/48", "flowlabel"), want: "0x12345", back: nil, wantBack: ""},
			{field: "flow-label", value: "0x10000/0xf0000", read: kRuleField("2001:db8:c::/48", "flowlabel_mask"), want: "0xf0000", back: nil, wantBack: ""},
			{field: "dscp", value: "46", read: kRuleField("2001:db8:c::/48", "dscp"), want: "EF", back: nil, wantBack: ""},
			{field: "suppress-ifgroup", value: 7, read: kRuleField("2001:db8:c::/48", "suppress_ifgroup"), want: "7", back: nil, wantBack: ""},
		}},
	}
}

// T-SET-1 for A-118's rule settings, read back with ip -j rule and set back, on both families.
func TestRuleSettingsSetBack(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	n := 0
	for _, g := range ruleSetBackGroups() {
		t.Run(g.name, func(t *testing.T) {
			b.t, b.NS.t = t, t
			x := b.Begin()
			sel := x.Add(g.path, g.base)
			x.Commit()
			for _, c := range g.cases {
				n++
				runSetBack(t, b, g.path, sel, g.iface, c)
			}
		})
		b.t, b.NS.t = t, t
	}
	t.Logf("T-SET-1: %d rule settings set, read back and set back", n)
}

// invert and goto, read from which route the kernel picks for a packet, on both families. Three
// tables hold one destination by three gateways. invert sends what isn't from a prefix to one of
// them, and the control is the same rule without it, which sends what is. goto jumps over a rule
// in between, and the control is that rule winning with the goto disabled.
func TestRuleInvertAndGoto(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	type fam struct {
		inside, outside, dst, net string
		gw                        [4]string
		lo                        []string
		gwAddr                    string
	}
	fams := []fam{
		{inside: "192.0.2.5", outside: "203.0.113.5", dst: "203.0.113.200", net: "192.0.2.0/24",
			gw: [4]string{"", "198.51.100.2", "198.51.100.3", "198.51.100.4"}, lo: []string{"192.0.2.5/32", "203.0.113.5/32"}, gwAddr: "198.51.100.1/24"},
		{inside: "2001:db8:c::5", outside: "2001:db8:f::5", dst: "2001:db8:a::200", net: "2001:db8:c::/48",
			gw: [4]string{"", "2001:db8:e::2", "2001:db8:e::3", "2001:db8:e::4"}, lo: []string{"2001:db8:c::5/128", "2001:db8:f::5/128"}, gwAddr: "2001:db8:e::1/64"},
	}
	x := b.Begin()
	x.Add("/interface/loopback", obj{"name": "rlo"})
	x.Add("/interface/loopback", obj{"name": "rgw"})
	t1 := x.Add("/routing/table", obj{"name": "t1"})
	t2 := x.Add("/routing/table", obj{"name": "t2"})
	_, _ = t1, t2
	for _, f := range fams {
		for _, a := range f.lo {
			x.Add("/ipv6/address", obj{"address": a, "interface": "rlo", "no-dad": strings.Contains(a, ":")})
		}
		x.Add("/ipv6/address", obj{"address": f.gwAddr, "interface": "rgw", "no-dad": strings.Contains(f.gwAddr, ":")})
		d := "203.0.113.128/25"
		if strings.Contains(f.dst, ":") {
			d = "2001:db8:a::/48"
		}
		x.Add(routePath(d), obj{"dst-address": d, "gateway": []string{f.gw[1]}, "routing-table": "t1"})
		x.Add(routePath(d), obj{"dst-address": d, "gateway": []string{f.gw[2]}, "routing-table": "t2"})
		x.Add(routePath(d), obj{"dst-address": d, "gateway": []string{f.gw[3]}})
	}
	x.Commit()
	via := func(dst, src string) string {
		args := []string{"route", "get", dst, "from", src}
		if strings.Contains(dst, ":") {
			args = append([]string{"-6"}, args...)
		}
		out := b.NS.IP(args...)
		if i := strings.Index(out, " via "); i >= 0 {
			return strings.Fields(out[i+5:])[0]
		}
		return out
	}
	for _, f := range fams {
		t.Run("invert "+f.net, func(t *testing.T) {
			b.t, b.NS.t = t, t
			y := b.Begin()
			sel := y.Add("/routing/rule", obj{"src-address": f.net, "table": "t1"})
			y.Commit()
			if got := via(f.dst, f.inside); got != f.gw[1] {
				t.Errorf("the control: without invert, %s should go by t1's %s, not %s", f.inside, f.gw[1], got)
			}
			if got := via(f.dst, f.outside); got != f.gw[3] {
				t.Errorf("the control: without invert, %s should go by main's %s, not %s", f.outside, f.gw[3], got)
			}
			z := b.Begin()
			z.Set("/routing/rule", sel, obj{"invert": true})
			z.Commit()
			if got := via(f.dst, f.outside); got != f.gw[1] {
				t.Errorf("inverted, %s isn't from %s, so it should go by t1's %s, not %s", f.outside, f.net, f.gw[1], got)
			}
			if got := via(f.dst, f.inside); got != f.gw[3] {
				t.Errorf("inverted, %s should go by main's %s, not %s", f.inside, f.gw[3], got)
			}
			w := b.Begin()
			w.Del("/routing/rule", sel)
			w.Commit()
		})
		t.Run("goto "+f.net, func(t *testing.T) {
			b.t, b.NS.t = t, t
			y := b.Begin()
			jump := y.Add("/routing/rule", obj{"src-address": f.net, "table": "main", "disabled": true})
			y.Add("/routing/rule", obj{"src-address": f.net, "table": "t1"})
			target := y.Add("/routing/rule", obj{"src-address": f.net, "table": "t2"})
			y.Commit()
			if got := via(f.dst, f.inside); got != f.gw[1] {
				t.Errorf("the control: with no goto, the rule in between, t1's %s, should win, not %s", f.gw[1], got)
			}
			z := b.Begin()
			z.Set("/routing/rule", jump, obj{"table": nil, "goto": target, "disabled": false})
			z.Commit()
			if got := via(f.dst, f.inside); got != f.gw[2] {
				t.Errorf("the goto should jump over t1 to t2's %s, not %s", f.gw[2], got)
			}
			// Unrelated traffic isn't moved by it.
			if got := via(f.dst, f.outside); got != f.gw[3] {
				t.Errorf("%s matches no rule here, so it should go by main's %s, not %s", f.outside, f.gw[3], got)
			}
		})
		b.t, b.NS.t = t, t
	}
}
