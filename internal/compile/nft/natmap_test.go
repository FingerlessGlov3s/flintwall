package nft

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// forwards is n port forwards a family on wan0, IPv4 and IPv6 in turn as an operator might write
// them, each TCP 20000+i to 30000+i on a host of its own, with its companion accept.
func forwards(n int, extra ...map[string]any) []map[string]any {
	var out []map[string]any
	for i := 0; i < n; i++ {
		out = append(out,
			map[string]any{"name": fmt.Sprintf("f4-%d", i), "action": "dest-nat", "family": "ipv4", "in-interface": "wan0", "protocol": []string{"tcp"},
				"dst-port": []string{fmt.Sprint(20000 + i)}, "to-addresses": fmt.Sprintf("192.0.2.%d", 10+i), "to-ports": fmt.Sprint(30000 + i),
				"companion-accept": true, "companion-from": "WAN", "companion-to": "LAN"},
			map[string]any{"name": fmt.Sprintf("f6-%d", i), "action": "dest-nat", "family": "ipv6", "in-interface": "wan0", "protocol": []string{"tcp"},
				"dst-port": []string{fmt.Sprint(20000 + i)}, "to-addresses": fmt.Sprintf("2001:db8:a::%x", 10+i), "to-ports": fmt.Sprint(30000 + i),
				"companion-accept": true, "companion-from": "WAN", "companion-to": "LAN"})
	}
	return append(out, extra...)
}

func mapLines(o *Output, name string) []string {
	var out []string
	for _, r := range o.Chain(name).Rules {
		if strings.HasPrefix(r.Tag, "fold-map:") {
			out = append(out, r.Text)
		}
	}
	return out
}

// A-819: a run of forwards is one map in nat_pre and one a family in the pair's chain, each element
// going to a chain of its row's own holding the lines the row had, so a new connection looks its
// forward up instead of walking every one ahead of it. The control is three forwards a family, which
// stay lines, as a map costs about what a few lines do.
func TestForwardsFoldIntoMaps(t *testing.T) {
	o := compile(t, map[string][]map[string]any{fw.ZonePath: zones(), fw.NATPath: forwards(5)})
	nat := mapLines(o, "nat_pre")
	if len(nat) != 1 {
		t.Fatalf("nat_pre has %d maps, want 1:\n%s", len(nat), chain(t, o, "nat_pre"))
	}
	if len(o.Chain("nat_pre").Rules) != 1 {
		t.Errorf("nat_pre still has lines beside its map:\n%s", chain(t, o, "nat_pre"))
	}
	for i := 0; i < 5; i++ {
		for _, fam := range []string{"ipv4", "ipv6"} {
			if want := fmt.Sprintf(`%s . "wan0" . tcp . %d : goto nr_`, fam, 20000+i); !strings.Contains(nat[0], want) {
				t.Errorf("nat_pre's map lacks %q:\n%s", want, nat[0])
			}
		}
	}
	// Each row's chain holds its own translation, after the protocol it needs, both families
	var dnat4, dnat6 int
	for _, c := range o.Chains {
		if !strings.HasPrefix(c.Name, "nr_") {
			continue
		}
		if len(c.Rules) != 1 || !strings.HasPrefix(c.Rules[0].Text, "meta l4proto tcp counter name ") {
			t.Errorf("%s: %v", c.Name, c.Rules)
			continue
		}
		switch {
		case strings.Contains(c.Rules[0].Text, "dnat ip to 192.0.2."):
			dnat4++
		case strings.Contains(c.Rules[0].Text, "dnat ip6 to [2001:db8:a::"):
			dnat6++
		}
	}
	if dnat4 != 5 || dnat6 != 5 {
		t.Errorf("row chains: %d IPv4 and %d IPv6 translations, want 5 each", dnat4, dnat6)
	}
	// The companions are one map for both families, keyed on the label each row's translation sets
	// (A-820), jumping to the row's chain, which checks the interface
	comp := mapLines(o, "pair_WAN.LAN")
	if len(comp) != 1 || !strings.HasPrefix(comp[0], "ct status dnat ct label vmap { 0 : jump nc_") {
		t.Fatalf("pair_WAN.LAN's companion maps:\n%s", strings.Join(comp, "\n"))
	}
	if strings.Contains(chain(t, o, "pair_WAN.LAN"), "implicit:dnat-companion-record") == false {
		t.Errorf("the folded lines aren't kept for the compile view")
	}
	for _, c := range o.Chains {
		if strings.HasPrefix(c.Name, "nc_") && (len(c.Rules) != 2 || !strings.HasPrefix(c.Rules[0].Text, `iifname "wan0" `+FirstPacket+" log group") || !strings.HasPrefix(c.Rules[1].Text, `iifname "wan0" counter`) || !strings.Contains(c.Rules[1].Text, "_companion\" accept")) {
			t.Errorf("%s: %v", c.Name, c.Rules)
		}
	}
	// Each row's translation sets its own label, and its companion's element is that label: ten rows,
	// ten labels, each once
	elems := regexp.MustCompile(`([0-9]+(?: \| [0-9]+)*) : jump nc_(\w+)`).FindAllStringSubmatch(comp[0], -1)
	seen := map[string]bool{}
	for _, e := range elems {
		label, id := e[1], e[2]
		seen[label] = true
		sets := 0
		for _, fam := range []string{"4", "6"} {
			if c := o.Chain("nr_" + id + "_" + fam); c != nil && len(c.Rules) == 1 && strings.Contains(c.Rules[0].Text, "ct label set "+label+" dnat") {
				sets++
			}
		}
		if sets != 1 {
			t.Errorf("nc_%s is keyed on %s, which its row's translation doesn't set", id, label)
		}
	}
	if len(elems) != 10 || len(seen) != 10 {
		t.Errorf("want ten companions on ten labels, got %d on %d:\n%s", len(elems), len(seen), comp[0])
	}

	// The control: three a family stay lines
	o = compile(t, map[string][]map[string]any{fw.ZonePath: zones(), fw.NATPath: forwards(1)})
	if n := len(mapLines(o, "nat_pre")) + len(mapLines(o, "pair_WAN.LAN")); n != 0 {
		t.Errorf("one forward a family made %d maps", n)
	}
	if !strings.Contains(chain(t, o, "nat_pre"), `meta nfproto ipv4 iifname "wan0" meta l4proto tcp th dport 20000`) {
		t.Errorf("one forward isn't its line:\n%s", chain(t, o, "nat_pre"))
	}
}

// A-819: a forward that matches more than an interface, protocols and ports stays a line where it is,
// and splits the run around it, so first-match order holds; and of two forwards on one port, the map
// gives the port to the first, as the lines did.
func TestForwardsMapKeepsTheFirstMatch(t *testing.T) {
	src := map[string]any{"name": "from-one", "action": "dest-nat", "family": "ipv4", "in-interface": "wan0", "protocol": []string{"tcp"},
		"dst-port": []string{"20002"}, "src-address": []string{"198.51.100.7"}, "to-addresses": "192.0.2.99", "companion-accept": true, "companion-from": "WAN", "companion-to": "LAN"}
	dup := map[string]any{"name": "dup", "action": "dest-nat", "family": "ipv4", "in-interface": "wan0", "protocol": []string{"tcp"},
		"dst-port": []string{"20000-20001"}, "to-addresses": "192.0.2.98"}
	rows := append([]map[string]any{src}, forwards(3)...)
	rows = append(rows, dup)
	rows = append(rows, forwards(4)[6:]...) // f4-3 and f6-3, named again after the dup
	o := compile(t, map[string][]map[string]any{fw.ZonePath: zones(), fw.NATPath: rows})
	pre := o.Chain("nat_pre").Rules
	if !strings.Contains(pre[0].Text, "ip saddr 198.51.100.7") || !strings.HasPrefix(pre[0].Tag, "nat:") {
		t.Fatalf("the row with a source address isn't first, on its own:\n%s", chain(t, o, "nat_pre"))
	}
	nat := mapLines(o, "nat_pre")
	if len(nat) != 1 {
		t.Fatalf("want one map after the source row:\n%s", chain(t, o, "nat_pre"))
	}
	if strings.Contains(nat[0], `ipv4 . "wan0" . tcp . 20000-20001`) {
		t.Errorf("the dup's ports, which f4-0 and f4-1 take first, are in the map:\n%s", nat[0])
	}
	if strings.Count(nat[0], `ipv4 . "wan0" . tcp . 20000 :`) != 1 || strings.Count(nat[0], `ipv4 . "wan0" . tcp . 20001 :`) != 1 {
		t.Errorf("20000 and 20001 aren't each in the map once:\n%s", nat[0])
	}
}
