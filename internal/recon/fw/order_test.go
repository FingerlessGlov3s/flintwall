package fw

import (
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
)

// A-94: what only empties a set goes after the rules, as a rule still pointing at the set must not
// run against an emptied one. The expected classification here is written from that rule, not from
// the code: a change is "early" only if it leaves the set holding something, or only adds.
func TestSetEmptyingGoesAfterRules(t *testing.T) {
	r := func(s string) nft.Range {
		p := netip.MustParsePrefix(s)
		return nft.Range{First: p.Addr(), Last: p.Addr()}
	}
	someAdd := []nft.Range{r("192.0.2.1/32")}
	cases := []struct {
		name string
		c    setChange
		late bool
	}{
		{"flush to empty, v4 (contents unknown after a restart)", setChange{Set: "l_a4", Flush: true}, true},
		{"flush to empty, v6", setChange{Set: "l_a6", Family: 6, Flush: true}, true},
		{"delete-only delta", setChange{Set: "l_a4", Del: someAdd}, true},
		{"flush and reload with members (positive control)", setChange{Set: "l_a4", Flush: true, Add: someAdd}, false},
		{"add-only delta (positive control)", setChange{Set: "l_a4", Add: someAdd}, false},
		{"delta with both", setChange{Set: "l_a4", Del: someAdd, Add: someAdd}, false},
	}
	for _, tc := range cases {
		early, late := splitFills([]setChange{tc.c})
		if tc.late && (len(late) != 1 || len(early) != 0) {
			t.Errorf("%s: want after the rules, got early=%d late=%d", tc.name, len(early), len(late))
		}
		if !tc.late && (len(early) != 1 || len(late) != 0) {
			t.Errorf("%s: want before the rules, got early=%d late=%d", tc.name, len(early), len(late))
		}
	}
}

// The same through planData: an alias whose data is now empty, with its contents unknown.
func TestUnknownEmptyAliasPlansLate(t *testing.T) {
	f := &Firewall{}
	d := &Desired{
		Out:      &nft.Output{Sets: []nft.Set{{Name: "l_x4", Type: "ipv4_addr", Flags: "interval", Alias: "x", Family: 4}}},
		Contents: map[string][]nft.Range{"l_x4": nil},
	}
	a := &Actual{Chains: map[string]tableBlock{}, Sets: map[string]tableBlock{"l_x4": {}}, Counters: map[string]bool{}, Known: map[string][]nft.Range{}}
	data := f.planData(d, a)
	if len(data.fills) != 1 || !data.fills[0].Flush || len(data.fills[0].Add) != 0 {
		t.Fatalf("setup: want one flush to empty, got %+v", data.fills)
	}
	early, late := splitFills(data.fills)
	if len(early) != 0 || len(late) != 1 {
		t.Fatalf("a flush to empty ran before the rules: early=%d late=%d", len(early), len(late))
	}
}
