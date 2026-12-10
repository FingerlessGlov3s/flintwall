package fw

import (
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// A-4304: a pair's compile view gives its chain as rows, for the web UI's rule list: in the kernel's order, the
// implicit rows marked as such with their own counters, each rule's line by its row id, and the default action
// last. The config is compiled for real, with a rule of each family. A counter the running table has is given;
// one it lacks (a rule not applied yet), or every one when the counters could not be read, is left out rather
// than shown as 0, and the control is the same rows with the counters read.
func TestPairRowsAreTheChainInOrderWithCounters(t *testing.T) {
	f, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	e := effectiveOf(t, map[string][]map[string]any{
		fwschema.ZonePath:   {{"name": "LAN", "interfaces": []string{"lan0"}}, {"name": "WAN", "interfaces": []string{"wan0"}}},
		fwschema.PolicyPath: {{"from": "LAN", "to": "WAN"}},
		fwschema.RulePath: {
			{"name": "web-v4", "from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "dst-address": []string{"192.0.2.0/24"}},
			{"name": "dns-v6", "from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"53"}, "dst-address": []string{"2001:db8::/32"}, "action": "drop"},
		},
	})
	d, err := f.Compile(e)
	if err != nil {
		t.Fatal(err)
	}
	ch := d.Out.Chain(nft.PairChain(fwschema.Pair{From: "LAN", To: "WAN"}))
	if ch == nil {
		t.Fatal("no LAN to WAN chain")
	}
	var v4, v6 string
	for _, r := range e.Config.Rows(fwschema.RulePath) {
		switch r.Get("name").Str() {
		case "web-v4":
			v4 = r.ID
		case "dns-v6":
			v6 = r.ID
		}
	}
	counters := map[string][2]uint64{
		nft.PairCounter(fwschema.Pair{From: "LAN", To: "WAN"}, "established"): {5, 500},
		nft.PairCounter(fwschema.Pair{From: "LAN", To: "WAN"}, "default"):     {2, 120},
	}
	rows := pairRows(ch, counters, nil, nil)
	index := func(match func(map[string]any) bool) int {
		for i, r := range rows {
			if match(r) {
				return i
			}
		}
		return -1
	}
	// A rule with an address jumps to a chain of its own, so its line in the pair is its match line, and its counter is
	// in that chain: the rule's own status has it.
	est := index(func(r map[string]any) bool { return r["tag"] == "implicit:established" })
	r4 := index(func(r map[string]any) bool { return r["rule"] == v4 })
	r6 := index(func(r map[string]any) bool { return r["rule"] == v6 })
	if est < 0 || r4 < 0 || r6 < 0 {
		t.Fatalf("rows lack the established row (%d) or a rule's own line (%d, %d): %v", est, r4, r6, rows)
	}
	if !(est < r4 && r4 < r6) {
		t.Errorf("order: established %d, the IPv4 rule %d, the IPv6 rule %d; want them in that order", est, r4, r6)
	}
	last := rows[len(rows)-1]
	if last["tag"] != "implicit:default" || last["kind"] != "implicit" {
		t.Errorf("the last row is %v, want the default action", last)
	}
	if rows[est]["kind"] != "implicit" || rows[r4]["kind"] != "rule" {
		t.Errorf("kinds: %v and %v", rows[est]["kind"], rows[r4]["kind"])
	}
	if rows[est]["packets"] != uint64(5) || rows[est]["bytes"] != uint64(500) || last["packets"] != uint64(2) {
		t.Errorf("counters: established %v %v, default %v", rows[est]["packets"], rows[est]["bytes"], last["packets"])
	}
	// The invalid-drop counter is named and not in the table: left out, not 0.
	inv := index(func(r map[string]any) bool { return r["tag"] == "implicit:invalid-drop" })
	if inv < 0 || rows[inv]["counter"] != nft.PairCounter(fwschema.Pair{From: "LAN", To: "WAN"}, "invalid") {
		t.Fatalf("the invalid-drop row: %v", rows[inv])
	}
	if _, has := rows[inv]["packets"]; has {
		t.Errorf("a counter the table lacks is shown as %v, not left out", rows[inv]["packets"])
	}
	for _, i := range []int{r4, r6} {
		if _, has := rows[i]["packets"]; has {
			t.Errorf("rule line %v has packets, though it names no counter in the table", rows[i]["tag"])
		}
	}
	// The counters could not be read: none is given, though the map still holds what an earlier read had.
	for _, r := range pairRows(ch, counters, errors.New("nft: no table"), nil) {
		if _, has := r["packets"]; has {
			t.Errorf("with the counters unreadable, %v still has packets", r["tag"])
		}
	}
}

// A rule map's lines come one by one, each with its own rule's id, marked folded, in their order.
func TestPairRowsSayARuleMapLineByLine(t *testing.T) {
	ch := &nft.Chain{Name: "pair_A.B", Rules: []nft.Rule{
		{Text: `counter name "p_A.B.in" comment "implicit:pair"`, Tag: "implicit:pair"},
		{Text: "map line", Tag: "rule-map", Folded: []nft.Rule{
			{Text: `ip daddr 192.0.2.1 counter name "c_r1" accept comment "rule:r1"`, Tag: "rule:r1"},
			{Text: `ip6 daddr 2001:db8::1 counter name "c_r2" accept comment "rule:r2"`, Tag: "rule:r2"},
		}},
		{Text: `meta l4proto tcp log comment "rule:r3:record"`, Tag: "rule:r3:record"},
	}}
	rows := pairRows(ch, map[string][2]uint64{"c_r2": {7, 70}}, nil, nil)
	if len(rows) != 4 {
		t.Fatalf("%d rows, want 4: %v", len(rows), rows)
	}
	if rows[1]["rule"] != "r1" || rows[2]["rule"] != "r2" || rows[1]["folded"] != true || rows[0]["folded"] != nil {
		t.Errorf("the map's lines: %v %v", rows[1], rows[2])
	}
	if rows[2]["packets"] != uint64(7) || rows[1]["packets"] != nil {
		t.Errorf("the map's counters: %v %v", rows[1]["packets"], rows[2]["packets"])
	}
	if rows[3]["rule"] != "r3" || rows[3]["part"] != "record" || rows[3]["counter"] != nil {
		t.Errorf("a rule's record line: %v", rows[3])
	}
}
