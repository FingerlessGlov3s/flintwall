package nft

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	fw "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/routing"
)

// holdOverlay sets the managed layer's `disabled` on every row of a path, as a trigger's enable or
// disable action holds it.
func holdOverlay(t *testing.T, path string, disabled bool) func(*Input) {
	return func(in *Input) {
		v, err := in.E.Registry.Object(path).Field("disabled").Type.Normalize(disabled)
		if err != nil {
			t.Fatal(err)
		}
		fields := map[schema.RowKey]map[string]schema.LayerValue{}
		for _, r := range in.E.Config.Rows(path) {
			fields[schema.RowKey{Path: path, ID: r.ID}] = map[string]schema.LayerValue{"disabled": {Value: v, Owner: "trigger"}}
		}
		in.E.Managed = schema.Layer{Fields: fields}
	}
}

// A trigger's hold on a row of any held path reaches the compiled text, in both directions:
// a row the config disables and a hold enables compiles, and a row the config enables and a hold
// disables does not. The controls are the same rows with no hold. Every case is read on both
// families, and the expected text is written by hand from what the row means.
func TestHeldRowsReachTheCompiler(t *testing.T) {
	type tc struct {
		name  string
		path  string
		rows  func(off bool) map[string][]map[string]any
		chain string
		want  string
	}
	z := func(path string, row map[string]any) func(bool) map[string][]map[string]any {
		return func(off bool) map[string][]map[string]any {
			r := map[string]any{"disabled": off}
			for k, v := range row {
				r[k] = v
			}
			return map[string][]map[string]any{fw.ZonePath: zones(), path: {r}}
		}
	}
	wan := PairChain(fw.Pair{From: "WAN", To: "self"})
	out := PairChain(fw.Pair{From: "self", To: "WAN"})
	cases := []tc{
		{"nat masquerade v4", fw.NATPath, z(fw.NATPath, map[string]any{"family": "ipv4", "action": "masquerade", "out-interface": "wan0"}), "nat_post", "masquerade"},
		{"nat masquerade v6", fw.NATPath, z(fw.NATPath, map[string]any{"family": "ipv6", "action": "masquerade", "out-interface": "wan0"}), "nat_post", "masquerade"},
		{"nat dest-nat v4", fw.NATPath, z(fw.NATPath, map[string]any{"family": "ipv4", "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{"8080"}, "to-addresses": "192.0.2.5"}), "nat_pre", "192.0.2.5"},
		{"nat dest-nat v6", fw.NATPath, z(fw.NATPath, map[string]any{"family": "ipv6", "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{"8080"}, "to-addresses": "2001:db8:a::5"}), "nat_pre", "2001:db8:a::5"},
		{"mangle", fw.ManglePath, z(fw.ManglePath, map[string]any{"chain": "forward", "action": "change-dscp", "new-dscp": "af11", "name": "m"}), "mangle_fwd", "dscp"},
		{"tunnel listener wireguard", "/interface/wireguard", z("/interface/wireguard", map[string]any{"name": "wg0", "listen-port": 51820, "allow-from": []string{"WAN"}}), wan, "udp dport 51820"},
		{"tunnel clamp wireguard", "/interface/wireguard", z("/interface/wireguard", map[string]any{"name": "wg0", "mss-clamp": "pmtu"}), "mangle_fwd", "maxseg size set rt mtu"},
		{"tunnel listener gre", "/interface/gre", z("/interface/gre", map[string]any{"name": "gre0", "allow-from": []string{"WAN"}}), wan, "meta l4proto 47"},
		{"check probe v4", "/routing/check", z("/routing/check", map[string]any{"name": "c4", "type": "icmp", "target": "192.0.2.1"}), out, "icmp type echo-request"},
		{"check probe v6", "/routing/check", z("/routing/check", map[string]any{"name": "c6", "type": "icmp", "target": "2001:db8::1"}), out, "icmpv6 type echo-request"},
		{"bgp peer v4", routing.BGPPeerPath, z(routing.BGPPeerPath, map[string]any{"name": "p4", "remote-address": "203.0.113.1", "remote-as": 64500}), wan, "ip saddr 203.0.113.1 tcp dport 179"},
		{"bgp peer v6", routing.BGPPeerPath, z(routing.BGPPeerPath, map[string]any{"name": "p6", "remote-address": "2001:db8::1", "remote-as": 64500}), wan, "ip6 saddr 2001:db8::1 tcp dport 179"},
		{"bfd route v4", routing.Route4.Path, z(routing.Route4.Path, map[string]any{"dst-address": "198.51.100.0/24", "gateway": []string{"192.0.2.77"}, "check-gateway": "bfd"}), wan, "ip saddr 192.0.2.77 udp dport 3784"},
		{"bfd route v6", routing.Route6.Path, z(routing.Route6.Path, map[string]any{"dst-address": "2001:db8:1::/48", "gateway": []string{"2001:db8::77"}, "check-gateway": "bfd"}), wan, "ip6 saddr 2001:db8::77 udp dport 3784"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			text := func(off bool, hold func(*Input)) string {
				var extra []func(*Input)
				if hold != nil {
					extra = append(extra, hold)
				}
				ch := compile(t, c.rows(off), extra...)
				if ch.Chain(c.chain) == nil {
					return "" // an empty hook is not written (A-771)
				}
				return chain(t, ch, c.chain)
			}
			// The controls: no hold, so the config decides.
			if !strings.Contains(text(false, nil), c.want) {
				t.Fatalf("control: an enabled row has no %q", c.want)
			}
			if strings.Contains(text(true, nil), c.want) {
				t.Fatalf("control: a disabled row has %q", c.want)
			}
			if !strings.Contains(text(true, holdOverlay(t, c.path, false)), c.want) {
				t.Errorf("a row the config disables and a hold enables has no %q", c.want)
			}
			if strings.Contains(text(false, holdOverlay(t, c.path, true)), c.want) {
				t.Errorf("a row the config enables and a hold disables still has %q", c.want)
			}
		})
	}
}

// A rule that a hold enables and that adds to an alias makes the rules reading that alias
// read the packet-path set, as one the config enables does. The control is the same rule enabled in
// the config. The expected text is by hand: a rule matching an alias that something adds to has an
// alternative on @ld_<alias>_v<4|6>, in each family.
func TestHeldAddToAliasReachesTheReaders(t *testing.T) {
	rows := func(off bool) map[string][]map[string]any {
		r := rule(
			map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"22"}, "add-src-to-alias": "bad", "action": "drop", "disabled": off, "name": "adds"},
			map[string]any{"from": "LAN", "to": "WAN", "src-alias": "bad", "action": "drop", "name": "blocks"},
		)
		r[fw.AliasPath] = []map[string]any{{"name": "bad", "type": "host"}}
		return r
	}
	read := func(off bool, hold func(*Input)) string {
		var extra []func(*Input)
		if hold != nil {
			extra = append(extra, hold)
		}
		return chain(t, compile(t, rows(off), extra...), PairChain(fw.Pair{From: "LAN", To: "WAN"}))
	}
	for _, fam := range []string{"4", "6"} {
		dyn := "saddr @ld_bad_v" + fam // the reader's match; the add rule's own lines say "add @ld_bad"
		if !strings.Contains(read(false, nil), dyn) {
			t.Fatalf("control: an enabled add rule leaves the reader without %s", dyn)
		}
		if strings.Contains(read(true, nil), dyn) {
			t.Fatalf("control: a disabled add rule leaves %s in the reader", dyn)
		}
		if !strings.Contains(read(true, holdOverlay(t, fw.RulePath, false)), dyn) {
			t.Errorf("a hold enables the add rule and the readers don't look at %s", dyn)
		}
	}
}

// The sibling of the trigger-hold test: a zone is a row a trigger can hold too, and the compiler reads it through the
// same accessor. The zone LAN is off in the config and a hold turns it on (its set appears), and on
// in the config and a hold turns it off (its set is gone). The controls are the two configs with no
// hold.
func TestHeldZoneReachesTheCompiler(t *testing.T) {
	rows := func(off bool) map[string][]map[string]any {
		return map[string][]map[string]any{fw.ZonePath: {{"name": "LAN", "interfaces": []string{"lan0"}, "disabled": off}, {"name": "WAN", "interfaces": []string{"wan0"}}}}
	}
	has := func(off bool, hold func(*Input)) bool {
		var extra []func(*Input)
		if hold != nil {
			extra = append(extra, hold)
		}
		return setOf(compile(t, rows(off), extra...), "z_LAN") != nil
	}
	if !has(false, nil) || has(true, nil) {
		t.Fatal("control: the zone's set doesn't follow its disabled")
	}
	if !has(true, holdOverlay(t, fw.ZonePath, false)) {
		t.Error("a hold that turns the zone on leaves it out")
	}
	if has(false, holdOverlay(t, fw.ZonePath, true)) {
		t.Error("a hold that turns the zone off leaves it in")
	}
}

// A-3729: a check with target=current-router has no address of its own, so its probes are let out of the
// box to any link-local address on its interface, of its own type alone. The controls: another interface's
// pair has the row too, as every pair has a check's row, but names the interface, so it matches nothing there; a check of a fixed IPv6 target gets that address alone, and the row is the
// probe's own type (an echo request for icmp, a port for tcp).
func TestAProbeOfTheCurrentRouterIsLetOutOnItsInterface(t *testing.T) {
	for _, c := range []struct {
		name  string
		row   map[string]any
		wants []string
	}{
		{"icmp", map[string]any{"name": "near", "type": "icmp", "target": "current-router", "source-interface": "wan0"}, []string{`oifname "wan0" ip6 daddr fe80::/10 icmpv6 type echo-request`}},
		{"tcp", map[string]any{"name": "near", "type": "tcp", "port": 443, "target": "current-router", "source-interface": "wan0"}, []string{`oifname "wan0" ip6 daddr fe80::/10 tcp dport 443`}},
	} {
		o := compile(t, map[string][]map[string]any{fw.ZonePath: zones(), "/routing/check": {c.row}})
		text := chain(t, o, PairChain(fw.Pair{From: "self", To: "WAN"}))
		for _, want := range c.wants {
			if !strings.Contains(text, want) {
				t.Errorf("%s: no %q in\n%s", c.name, want, text)
			}
		}
	}
	fixed := compile(t, map[string][]map[string]any{fw.ZonePath: zones(), "/routing/check": {{"name": "far", "type": "icmp", "target": "2001:db8:fa::250", "source-interface": "wan0", "gateway": "fe80::1"}}})
	text := chain(t, fixed, PairChain(fw.Pair{From: "self", To: "WAN"}))
	if !strings.Contains(text, "ip6 daddr 2001:db8:fa::250 icmpv6 type echo-request") || strings.Contains(text, "fe80::/10") {
		t.Errorf("a fixed target should get its own address alone:\n%s", text)
	}
}
