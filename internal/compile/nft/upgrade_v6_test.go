package nft

import (
	"encoding/json"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

const (
	v6Lan = "01J0000000000000000000Z001"
	v6Wan = "01J0000000000000000000Z002"
)

// v6Build decodes a config document written at the schema version given, with a LAN and a WAN zone, and
// compiles it.
func v6Build(t *testing.T, version int, rules []map[string]any) (*schema.Config, string) {
	t.Helper()
	list := make([]map[string]any, len(rules))
	for i, r := range rules {
		list[i] = r
	}
	rb, _ := json.Marshal(list)
	data := []byte(`{"schema-version":` + string(rune('0'+version)) + `,"objects":{"/firewall/zone":[` +
		`{"id":"` + v6Lan + `","fields":{"name":"LAN","interfaces":["lan0"]}},{"id":"` + v6Wan + `","fields":{"name":"WAN","interfaces":["wan0"]}}],"` +
		fw.RulePath + `":` + string(rb) + `}}`)
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	cfg, problems, err := schema.DecodeConfig(reg, data)
	if err != nil || len(problems) > 0 {
		t.Fatalf("decoding: %v %v", err, problems)
	}
	ids := map[schema.PoolName]map[string]uint32{schema.PoolZone: {v6Lan: 1, v6Wan: 2}, schema.PoolRoutingMark: {}, schema.PoolPacketMark: {}, schema.PoolConnMark: {}, schema.PoolCompanionLabel: {}}
	out, err := Compile(Input{E: &schema.Effective{Registry: reg, Config: cfg, IDs: ids}})
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, c := range out.Chains {
		for _, r := range c.Rules {
			b.WriteString(c.Name + ": " + r.Text + "\n")
		}
	}
	return cfg, b.String()
}

// ruleLines are the compiled lines of the rule with this comment marker, in a chain.
func ruleLines(all, marker string) []string {
	var out []string
	for _, l := range strings.Split(all, "\n") {
		if strings.Contains(l, marker) {
			out = append(out, l)
		}
	}
	return out
}

// T-FW-PORTGONE: a version 5 row with port, upgraded, compiles to the packets the either-port match took:
// one rule for the source port and one for the destination port, and for a negated port one rule that
// excludes it on both sides. The expected lines are written out here, from nft's own words, on IPv4 and
// IPv6, and a row with only a destination port is the control that the source port isn't added.
func TestUpgradeToV6PortMatchesBothSides(t *testing.T) {
	for _, fam := range []struct{ name, family, addr, fp string }{
		{"IPv4", "ipv4", "192.0.2.0/24", "ip saddr 192.0.2.0/24"},
		{"IPv6", "ipv6", "2001:db8::/32", "ip6 saddr 2001:db8::/32"},
	} {
		t.Run(fam.name, func(t *testing.T) {
			row := func(id string, f map[string]any) map[string]any {
				f["from"], f["to"], f["family"], f["src-address"] = v6Lan, v6Wan, fam.family, []any{fam.addr}
				return map[string]any{"id": id, "pos": id[len(id)-2:], "fields": f}
			}
			const either, negated, control = "01J0000000000000000000R001", "01J0000000000000000000R002", "01J0000000000000000000R003"
			before := []map[string]any{
				row(either, map[string]any{"protocol": []any{"udp"}, "port": []any{"5555"}}),
				row(negated, map[string]any{"protocol": []any{"udp"}, "port": []any{"!5556"}}),
				row(control, map[string]any{"protocol": []any{"udp"}, "dst-port": []any{"5557"}}),
			}
			cfg, got := v6Build(t, 5, before)
			rows := cfg.Rows(fw.RulePath)
			if len(rows) != 4 {
				t.Fatalf("%d rows after the upgrade, want 4 (the either-port row became two): %v", len(rows), got)
			}
			// The same config written as version 6, by hand, with the second row's id as the upgrade made it.
			second := rows[1].ID
			after := []map[string]any{
				row(either, map[string]any{"protocol": []any{"udp"}, "src-port": []any{"5555"}}),
				row(second, map[string]any{"protocol": []any{"udp"}, "dst-port": []any{"5555"}}),
				row(negated, map[string]any{"protocol": []any{"udp"}, "src-port": []any{"!5556"}, "dst-port": []any{"!5556"}}),
				row(control, map[string]any{"protocol": []any{"udp"}, "dst-port": []any{"5557"}}),
			}
			after[1]["pos"] = rows[1].Pos
			_, want := v6Build(t, 6, after)
			strip := func(s string) []string {
				// The comments the upgrade wrote are the only difference between the two configs.
				var out []string
				for _, l := range strings.Split(s, "\n") {
					out = append(out, l)
				}
				return out
			}
			g, w := strip(got), strip(want)
			if len(g) != len(w) {
				t.Fatalf("compiled lines differ in number: %d against %d\n%s\n---\n%s", len(g), len(w), got, want)
			}
			for i := range g {
				if g[i] != w[i] {
					t.Errorf("line %d\n got %s\nwant %s", i, g[i], w[i])
				}
			}
			// The policy, written out: one line for each side, the negated port excluded on both in one line,
			// and the control's destination port alone.
			for _, need := range []string{
				fam.fp + " meta l4proto udp th sport 5555 goto",
				fam.fp + " meta l4proto udp th dport 5555 goto",
				fam.fp + " meta l4proto udp th sport != 5556 th dport != 5556 goto",
				fam.fp + " meta l4proto udp th dport 5557 goto",
			} {
				if !strings.Contains(got, need) {
					t.Errorf("the compiled rules have no %q:\n%s", need, got)
				}
			}
			if strings.Contains(got, "th sport 5557") {
				t.Errorf("the control row, a destination port alone, matches the source port too:\n%s", got)
			}
		})
	}
}

// T-FW-FAMILY: a rule's family decides the nft family it compiles for, with nothing else on the row that
// names one: ipv4 is written for IPv4 packets only, ipv6 for IPv6 only, and both (the default) is written
// for each, in the same place. The expected words are nft's own, and each family's row is the control for
// the other: a row of one family must not carry the other's.
func TestRuleFamilyChoosesTheNftFamily(t *testing.T) {
	rule := func(id, family string) map[string]any {
		f := map[string]any{"from": v6Lan, "to": v6Wan, "protocol": []any{"tcp"}, "dst-port": []any{"8080"}}
		if family != "" {
			f["family"] = family
		}
		return map[string]any{"id": id, "pos": id[len(id)-2:], "fields": f}
	}
	lines := func(family string) string {
		_, got := v6Build(t, 6, []map[string]any{rule("01J0000000000000000000R001", family)})
		return strings.Join(ruleLines(got, "rule:01J0000000000000000000R001:match"), "\n")
	}
	v4, v6, both, unset := lines("ipv4"), lines("ipv6"), lines("both"), lines("")
	if !strings.Contains(v4, "meta nfproto ipv4") || strings.Contains(v4, "nfproto ipv6") {
		t.Errorf("family=ipv4:\n%s", v4)
	}
	if !strings.Contains(v6, "meta nfproto ipv6") || strings.Contains(v6, "nfproto ipv4") {
		t.Errorf("family=ipv6:\n%s", v6)
	}
	if strings.Contains(both, "nfproto") || strings.Count(both, "th dport 8080") != 1 || both != unset {
		t.Errorf("family=both, and the default, must be one rule for both families, alike:\nboth:  %s\nunset: %s", both, unset)
	}
	if v4 == v6 || v4 == both || v6 == both {
		t.Errorf("the three families compile alike:\n%s\n%s\n%s", v4, v6, both)
	}
}

// T-FW-PORTGONE: port is no field of a rule, a NAT row or a mangle row at this schema version: a document that
// still has it is refused as an unknown field, on each of the three, and the same row with dst-port is read.
func TestRemovedPortIsRefused(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []struct{ path, fields string }{
		{fw.RulePath, `"from":"` + v6Lan + `","to":"` + v6Wan + `","protocol":["udp"],`},
		{fw.NATPath, `"action":"masquerade","protocol":["udp"],`},
		{fw.ManglePath, `"chain":"forward","action":"change-dscp","new-dscp":"ef","protocol":["udp"],`},
	} {
		doc := func(field string) []byte {
			return []byte(`{"schema-version":6,"objects":{"` + p.path + `":[{"id":"01J0000000000000000000R001","pos":"a","fields":{` + p.fields + `"` + field + `":["53"]}}]}}`)
		}
		if _, problems, err := schema.DecodeConfig(reg, doc("dst-port")); err != nil || len(problems) > 0 {
			t.Errorf("%s, the control with dst-port: %v %v", p.path, err, problems)
		}
		_, problems, err := schema.DecodeConfig(reg, doc("port"))
		if err == nil && (len(problems) == 0 || problems[0].Code != "E-UNKNOWN") {
			t.Errorf("%s: a row with port was read: %v", p.path, problems)
		}
	}
}

// The protocol icmp follows the family: ICMP on an IPv4 row, ICMPv6 on an IPv6 row and each on a row of both,
// and ipv6-icmp is written for IPv6 only. The words are nft's own.
func TestICMPFollowsTheRuleFamily(t *testing.T) {
	lines := func(family, proto string) string {
		row := map[string]any{"id": "01J0000000000000000000R001", "pos": "a", "fields": map[string]any{"from": v6Lan, "to": v6Wan, "family": family, "protocol": []any{proto}}}
		_, got := v6Build(t, 6, []map[string]any{row})
		return strings.Join(ruleLines(got, "rule:01J0000000000000000000R001:match"), "\n")
	}
	for _, c := range []struct {
		family, proto string
		want          []string
		not           []string
	}{
		{"ipv4", "icmp", []string{"meta nfproto ipv4 meta l4proto icmp "}, []string{"ipv6-icmp"}},
		{"ipv6", "icmp", []string{"meta nfproto ipv6 meta l4proto ipv6-icmp "}, []string{"l4proto icmp "}},
		{"both", "icmp", []string{"meta nfproto ipv4 meta l4proto icmp ", "meta nfproto ipv6 meta l4proto ipv6-icmp "}, nil},
		{"ipv6", "ipv6-icmp", []string{"meta nfproto ipv6 meta l4proto ipv6-icmp "}, nil},
		{"ipv4", "ipv6", []string{"meta nfproto ipv4 meta l4proto 41 "}, []string{"nfproto ipv6"}},
	} {
		got := lines(c.family, c.proto)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("family=%s protocol=%s: no %q in\n%s", c.family, c.proto, w, got)
			}
		}
		for _, n := range c.not {
			if strings.Contains(got, n) {
				t.Errorf("family=%s protocol=%s: has %q in\n%s", c.family, c.proto, n, got)
			}
		}
	}
	// ipv6-icmp on an IPv4 row compiles to nothing: the row is refused (E-FW-08), and here it writes no rule.
	if got := lines("ipv4", "ipv6-icmp"); got != "" {
		t.Errorf("ipv6-icmp on an IPv4 row compiled: %s", got)
	}
}
