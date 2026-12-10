package nft

import (
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

func portMapRows(disabled bool) map[string][]map[string]any {
	return map[string][]map[string]any{
		fw.ZonePath:    zones(),
		fw.PortMapPath: {{"name": "games", "disabled": disabled}, {"name": "other"}},
		fw.PortMapEntryPath: {
			{"map": "ref:games", "protocol": "tcp", "external-port": 5000, "to-address": "192.0.2.10"},
			{"map": "ref:games", "protocol": "udp", "external-port": 6000, "to-address": "192.0.2.11", "to-port": 7000},
			{"map": "ref:games", "protocol": "tcp", "external-port": 8080, "to-address": "2001:db8::10"},
			{"map": "ref:games", "protocol": "tcp", "external-port": 9000, "to-address": "192.0.2.12", "disabled": true},
			{"map": "ref:other", "protocol": "tcp", "external-port": 5001, "to-address": "192.0.2.13"},
		},
		fw.NATPath:  {{"action": "dest-nat", "in-interface": "wan0", "port-map": "ref:games"}},
		fw.RulePath: {{"from": "WAN", "to": "LAN", "port-map": "ref:games"}},
	}
}

// A-333: a port map is three objects of the compiler's own, filled from its enabled entries alone:
// the dnat map, IPv4 entries' targets, and IPv6 entries as pinholes. One dest-nat row looks the
// map up, on IPv4 only, and one filter row allows what it translated and the pinholes.
func TestPortMapCompile(t *testing.T) {
	o := compile(t, portMapRows(false))
	sets := map[string]Set{}
	for _, s := range o.Sets {
		sets[s.Name] = s
	}
	want := map[string]struct {
		kind, typ string
		elems     []string
	}{
		"pmap_games":  {"map", "inet_proto . inet_service : ipv4_addr . inet_service", []string{"tcp . 5000 : 192.0.2.10 . 5000", "udp . 6000 : 192.0.2.11 . 7000"}},
		"pmapt_games": {"set", "inet_proto . ipv4_addr . inet_service", []string{"tcp . 192.0.2.10 . 5000", "udp . 192.0.2.11 . 7000"}},
		"pmaph_games": {"set", "inet_proto . ipv6_addr . inet_service", []string{"tcp . 2001:db8::10 . 8080"}},
	}
	for name, w := range want {
		s, ok := sets[name]
		if !ok {
			t.Errorf("no %s", name)
			continue
		}
		if s.Kind() != w.kind || s.Type != w.typ || !slices.Equal(s.Elements, w.elems) {
			t.Errorf("%s: %s %q %q, want %s %q %q", name, s.Kind(), s.Type, s.Elements, w.kind, w.typ, w.elems)
		}
	}
	// A map nothing uses isn't made, and another map's entry is in no set of this one's.
	if _, ok := sets["pmap_other"]; ok {
		t.Error("an unused map was compiled")
	}
	text := o.Text()
	if !strings.Contains(text, "add map inet flintwall pmap_games { type inet_proto . inet_service : ipv4_addr . inet_service; }") ||
		!strings.Contains(text, "flush map inet flintwall pmap_games") {
		t.Errorf("the map isn't declared as a map:\n%s", text)
	}
	pre := chain(t, o, "nat_pre")
	if !strings.Contains(pre, `iifname "wan0" meta l4proto { tcp, udp }`) || !strings.Contains(pre, "dnat ip to meta l4proto . th dport map @pmap_games") {
		t.Errorf("nat_pre:\n%s", pre)
	}
	if strings.Contains(pre, "ip6") || strings.Count(pre, "@pmap_games") != 1 || !strings.Contains(pre, "meta nfproto ipv4 iifname \"wan0\"") {
		t.Errorf("the dnat isn't IPv4 alone, once:\n%s", pre)
	}
	pair := chain(t, o, "pair_WAN.LAN")
	for _, w := range []string{"ct status dnat meta l4proto . ip daddr . th dport @pmapt_games", "meta l4proto . ip6 daddr . th dport @pmaph_games"} {
		if !strings.Contains(pair, w) {
			t.Errorf("no %q in:\n%s", w, pair)
		}
	}
}

// A disabled map stops both rows matching anything, rather than either matching more.
func TestPortMapDisabledMatchesNothing(t *testing.T) {
	o := compile(t, portMapRows(true))
	for _, s := range o.Sets {
		if strings.HasPrefix(s.Name, "pmap") {
			t.Errorf("a disabled map's set %s was made", s.Name)
		}
	}
	if pre := chain(t, o, "nat_pre"); strings.Contains(pre, "dnat") {
		t.Errorf("nat_pre:\n%s", pre)
	}
	if pair := chain(t, o, "pair_WAN.LAN"); strings.Contains(pair, "daddr") {
		t.Errorf("pair:\n%s", pair)
	}
	if !slices.ContainsFunc(o.Notes, func(n string) bool { return strings.Contains(n, "port map games is disabled") }) {
		t.Errorf("notes: %q", o.Notes)
	}
}

// An addon's mappings are published rows, in the managed layer and not in config, and compile sees
// them as it sees an operator's.
func TestPortMapTakesPublishedEntries(t *testing.T) {
	o := compile(t, portMapRows(false), func(in *Input) {
		b := in.E.Config.Edit()
		layer := schema.Layer{Rows: map[schema.RowKey]schema.Row{}, RowOwners: map[schema.RowKey]string{}}
		for _, r := range in.E.Config.Rows(fw.PortMapEntryPath) {
			b.Delete(fw.PortMapEntryPath, r.ID)
			k := schema.RowKey{Path: fw.PortMapEntryPath, ID: r.ID}
			layer.Rows[k], layer.RowOwners[k] = r, "addon:port-mapping"
		}
		e := *in.E
		e.Config, e.Managed = b.Done(), layer
		in.E = &e
	})
	for _, s := range o.Sets {
		if s.Name == "pmap_games" && slices.Equal(s.Elements, []string{"tcp . 5000 : 192.0.2.10 . 5000", "udp . 6000 : 192.0.2.11 . 7000"}) {
			return
		}
	}
	t.Errorf("published entries aren't in the map: %+v", o.Sets)
}

// A port map translates IPv4 alone. Validation refuses port-map on another family, so this is the
// compiler's own guard: a row of both families compiles only its IPv4 rule, guarded as IPv4, and an
// IPv6 one compiles nothing.
func TestPortMapDNATIsIPv4Only(t *testing.T) {
	for _, fam := range []string{"both", "ipv6"} {
		rows := portMapRows(false)
		rows[fw.NATPath] = []map[string]any{{"action": "dest-nat", "family": fam, "in-interface": "wan0", "port-map": "ref:games"}}
		pre := chain(t, compile(t, rows), "nat_pre")
		want := 0
		if fam == "both" {
			want = 1
			if !strings.Contains(pre, "meta nfproto ipv4 iifname \"wan0\"") {
				t.Errorf("%s: the dnat isn't guarded as IPv4:\n%s", fam, pre)
			}
		}
		if got := strings.Count(pre, "@pmap_games"); got != want {
			t.Errorf("%s: %d dnat rules, want %d:\n%s", fam, got, want, pre)
		}
	}
}
