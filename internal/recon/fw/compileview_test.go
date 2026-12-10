package fw

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
)

// A rule's compile view shows its line in a rule map as the line it stands for (A-769), and not the map
// line of the run it's first or last in. The control is a rule whose line is its own.
func TestARuleCompileViewShowsItsLineInAMap(t *testing.T) {
	d := &Desired{Out: &nft.Output{Chains: []*nft.Chain{{Name: "pair_LAN.WAN", Rules: []nft.Rule{
		{Text: `meta l4proto . th dport vmap { tcp . 1 : goto rl_A_LAN.WAN, tcp . 2 : goto rl_B_LAN.WAN } comment "rule-map:A:B"`, Tag: "rule-map:A:B",
			Folded: []nft.Rule{{Text: "meta l4proto tcp th dport 1 goto rl_A_LAN.WAN", Tag: "rule:A:match"}, {Text: "meta l4proto tcp th dport 2 goto rl_B_LAN.WAN", Tag: "rule:B:match"}}},
		{Text: `ip daddr 192.0.2.9 goto rl_C_LAN.WAN comment "rule:C:match"`, Tag: "rule:C:match"},
	}}}}}
	for id, want := range map[string]string{"A": "th dport 1 goto rl_A_LAN.WAN (one of a rule map's lines", "C": "ip daddr 192.0.2.9 goto rl_C_LAN.WAN"} {
		got := linesTagged(d, func(t string) bool { return strings.Contains(t, ":"+id) })
		if len(got) != 1 || !strings.Contains(got[0], want) {
			t.Errorf("rule %s: %q", id, got)
		}
	}
}
