package nft

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// T-REACH-3: an upgraded box's ruleset (A-4764). A version 4 config with matches that could never be true,
// or were always true, where their rows compile, goes through the version 5 migration, and what it compiles to
// is byte for byte what a version 5 config written out by hand compiles to: the rows that never matched
// absent, the conditions that always held left out, the list items that never held left out, and every
// other row as it was. The hand-written config is the independent policy, so a migration that widened a row
// (dropped a never-true condition and kept the row on) or lost one fails here. On IPv4 and IPv6 rows both.
func TestUpgradeToV5KeepsTheRuleset(t *testing.T) {
	const (
		lan = "01J0000000000000000000Z001"
		wan = "01J0000000000000000000Z002"
	)
	zonesJS := `"/firewall/zone":[{"id":"` + lan + `","fields":{"name":"LAN","interfaces":["lan0"]}},{"id":"` + wan + `","fields":{"name":"WAN","interfaces":["wan0"]}}]`
	type row struct {
		id     string
		before map[string]any // in the version 4 config
		after  map[string]any // in the hand-written version 5 config; nil: the row is gone (disabled)
	}
	same := func(m map[string]any) map[string]any { return m }
	without := func(m map[string]any, field string, v any) map[string]any {
		out := map[string]any{}
		for k, x := range m {
			out[k] = x
		}
		if v == nil {
			delete(out, field)
		} else {
			out[field] = v
		}
		return out
	}
	r1 := map[string]any{"from": "self", "to": wan, "protocol": []any{"udp"}, "dst-port": []any{"53"}, "packet-type": "host", "name": "dns-out"}
	r2 := map[string]any{"from": "self", "to": wan, "src-mac-address": "02:00:5e:00:53:01", "name": "mac-out", "action": "drop"}
	r3 := map[string]any{"from": lan, "to": "self", "connection-nat-state": []any{"srcnat", "dstnat"}, "name": "redirected"}
	r4 := map[string]any{"from": lan, "to": "self", "connection-nat-state": []any{"srcnat"}, "name": "never-in", "action": "drop"}
	r5 := map[string]any{"from": lan, "to": wan, "protocol": []any{"tcp"}, "dst-port": []any{"443"}, "name": "web"}
	r6 := map[string]any{"from": lan, "to": wan, "protocol": []any{"tcp"}, "dst-port": []any{"25"}, "log-connection": "no", "name": "quiet"}
	rules := []row{
		{"01J0000000000000000000R001", r1, without(r1, "packet-type", nil)},
		{"01J0000000000000000000R002", r2, nil},
		{"01J0000000000000000000R003", r3, without(r3, "connection-nat-state", []any{"dstnat"})},
		{"01J0000000000000000000R004", r4, nil},
		{"01J0000000000000000000R005", r5, same(r5)},
		{"01J0000000000000000000R006", r6, without(without(r6, "log-connection", nil), "record-connections", "no")},
	}
	n1 := map[string]any{"action": "masquerade", "family": "ipv4", "out-interface": "wan0", "src-address": []any{"10.1.0.0/16"}, "connection-direction": "original", "name": "m4"}
	n2 := map[string]any{"action": "dest-nat", "family": "ipv6", "in-interface": "wan0", "dst-address": []any{"2001:db8:1::1"}, "to-addresses": "2001:db8:2::2", "connection-direction": "reply", "name": "d6"}
	n3 := map[string]any{"action": "source-nat", "family": "ipv4", "out-interface": "wan0", "to-addresses": "203.0.113.1", "connection-state": []any{"new", "established"}, "name": "s4"}
	n4 := map[string]any{"action": "masquerade", "family": "ipv6", "out-interface": "wan0", "protocol": []any{"ipv6-icmp"}, "icmp-type": []any{"echo-reply"}, "name": "m6"}
	n5 := map[string]any{"action": "masquerade", "family": "ipv4", "out-interface": "wan0", "protocol": []any{"icmp"}, "icmp-type": []any{"echo-request", "!destination-unreachable"}, "name": "ping4"}
	n6 := map[string]any{"action": "dest-nat", "family": "ipv4", "in-interface": "wan0", "dst-address": []any{"192.0.2.1"}, "to-addresses": "10.1.0.2", "connection-nat-state": []any{"dstnat"}, "name": "d4"}
	n7 := map[string]any{"action": "masquerade", "family": "both", "out-interface": "wan0", "name": "plain"}
	nats := []row{
		{"01J0000000000000000000N001", n1, without(n1, "connection-direction", nil)},
		{"01J0000000000000000000N002", n2, nil},
		{"01J0000000000000000000N003", n3, without(n3, "connection-state", []any{"new"})},
		{"01J0000000000000000000N004", n4, nil},
		{"01J0000000000000000000N005", n5, without(n5, "icmp-type", []any{"echo-request"})},
		{"01J0000000000000000000N006", n6, nil},
		{"01J0000000000000000000N007", n7, same(n7)},
	}
	m1 := map[string]any{"chain": "output", "action": "change-dscp", "new-dscp": "ef", "packet-type": "host", "protocol": []any{"udp"}, "name": "dscp"}
	m2 := map[string]any{"chain": "forward", "action": "change-dscp", "new-dscp": "cs1", "owner-user": "0", "name": "never-fwd"}
	mangles := []row{
		{"01J0000000000000000000M001", m1, without(m1, "packet-type", nil)},
		{"01J0000000000000000000M002", m2, nil},
	}
	doc := func(version int, pick func(row) map[string]any) []byte {
		objs := "{" + zonesJS
		for _, p := range []struct {
			path string
			rows []row
		}{{fw.RulePath, rules}, {fw.NATPath, nats}, {fw.ManglePath, mangles}} {
			var list []map[string]any
			for i, r := range p.rows {
				f := pick(r)
				if f == nil {
					continue
				}
				list = append(list, map[string]any{"id": r.id, "pos": string(rune('a' + i)), "fields": f})
			}
			b, _ := json.Marshal(list)
			objs += `,"` + p.path + `":` + string(b)
		}
		objs += "}"
		return []byte(`{"schema-version":` + string(rune('0'+version)) + `,"objects":` + objs + `}`)
	}
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	build := func(data []byte) (*schema.Config, *Output) {
		t.Helper()
		cfg, problems, err := schema.DecodeConfig(reg, data)
		if err != nil || len(problems) > 0 {
			t.Fatalf("decoding: %v %v", err, problems)
		}
		ids := map[schema.PoolName]map[string]uint32{schema.PoolZone: {lan: 1, wan: 2}, schema.PoolRoutingMark: {}, schema.PoolPacketMark: {}, schema.PoolConnMark: {}, schema.PoolCompanionLabel: {}}
		out, err := Compile(Input{E: &schema.Effective{Registry: reg, Config: cfg, IDs: ids}})
		if err != nil {
			t.Fatal(err)
		}
		return cfg, out
	}
	upgraded, got := build(doc(4, func(r row) map[string]any { return r.before }))
	_, want := build(doc(5, func(r row) map[string]any { return r.after }))
	render := func(o *Output) string {
		var b strings.Builder
		for _, c := range o.Chains {
			b.WriteString("chain " + c.Name + " " + c.Base + "\n")
			for _, r := range c.Rules {
				b.WriteString("  " + r.Text + "\n")
			}
		}
		for _, s := range o.Sets {
			b.WriteString("set " + s.Name + " " + s.Decl() + " " + strings.Join(s.Elements, ",") + "\n")
		}
		return b.String()
	}
	if g, w := render(got), render(want); g != w {
		gl, wl := strings.Split(g, "\n"), strings.Split(w, "\n")
		var diff []string
		for _, l := range gl {
			if !slices.Contains(wl, l) {
				diff = append(diff, "+ "+l)
			}
		}
		for _, l := range wl {
			if !slices.Contains(gl, l) {
				diff = append(diff, "- "+l)
			}
		}
		t.Errorf("the upgraded config compiles differently from the hand-written one:\n%s", strings.Join(diff, "\n"))
	}
	// The rows that could never match are kept, disabled, and say why, and the core's check passes on them,
	// with N-FW-1 naming each.
	for _, p := range []struct {
		path string
		rows []row
	}{{fw.RulePath, rules}, {fw.NATPath, nats}, {fw.ManglePath, mangles}} {
		for _, r := range p.rows {
			got, ok := upgraded.Row(p.path, r.id)
			if !ok {
				t.Errorf("%s %s: the upgrade lost the row", p.path, r.id)
				continue
			}
			disabled := got.Get("disabled").Bool()
			if disabled != (r.after == nil) {
				t.Errorf("%s %s: disabled=%v after the upgrade", p.path, r.id, disabled)
			}
			if disabled && !strings.HasPrefix(got.Get("comment").Str(), schema.UpgradeNote) {
				t.Errorf("%s %s: disabled with no note: %q", p.path, r.id, got.Get("comment").Str())
			}
		}
	}
	notices := 0
	for _, pr := range append(schema.ValidateRows(reg, upgraded), schema.ValidateConfig(reg, upgraded, nil, "")...) {
		if pr.Severity == schema.SevError {
			t.Errorf("the upgraded config is refused: %s %s %s: %s", pr.Code, pr.Path, pr.Field, pr.Message)
		}
		if pr.Code == "N-FW-1" {
			notices++
		}
	}
	if notices != 6 {
		t.Errorf("%d rows named by N-FW-1, want the 6 disabled", notices)
	}
}
