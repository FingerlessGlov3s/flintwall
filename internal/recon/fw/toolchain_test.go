package fw

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
)

// A running tool's accept in the tool chain (A-520) is not the firewall's to remove: a plan with the
// chain there leaves it alone, and verify doesn't call it drift. The controls: a missing tool chain is
// made and is drift, and a rule nobody compiled in input is drift as before.
func TestToolChainIsLeftToTheTool(t *testing.T) {
	input := &nft.Chain{Name: "input", Base: "type filter hook input priority filter; policy drop;", Rules: []nft.Rule{
		{Text: `iifname "lo" accept comment "implicit:loopback"`, Tag: "implicit:loopback"},
		{Text: `jump tool comment "implicit:tool"`, Tag: "implicit:tool"}}}
	tool := &nft.Chain{Name: nft.ToolChain}
	d := &Desired{Out: &nft.Output{Chains: []*nft.Chain{input, tool}}}
	actual := func(withTool bool, toolTags ...string) *Actual {
		a := &Actual{Exists: true, Chains: map[string]tableBlock{"input": {Hash: "k-input", Tags: []string{"implicit:loopback", "implicit:tool"}}},
			Sets: map[string]tableBlock{}, Counters: map[string]bool{},
			Rec: record{Chains: map[string]applied{"input": {D: input.Hash(), K: "k-input"}, nft.ToolChain: {D: tool.Hash(), K: "k-empty"}}}}
		if withTool {
			a.Chains[nft.ToolChain] = tableBlock{Hash: "k-running", Tags: toolTags}
		}
		return a
	}
	names := func(chs []*nft.Chain) []string {
		var out []string
		for _, ch := range chs {
			out = append(out, ch.Name)
		}
		return out
	}
	s := &Firewall{}

	// A server is running: its accept is in the chain, whose hash isn't what was applied.
	running := actual(true, "tool:bandwidth-server")
	if got := names(s.planData(d, running).chains); slices.Contains(got, nft.ToolChain) {
		t.Errorf("a plan would rewrite the tool chain, closing a running server's port: %v", got)
	}
	if drift := verify(d, running); len(drift) != 0 {
		t.Errorf("a running tool's accept is not drift: %v", drift)
	}
	// The control: with no tool chain at all, the plan makes it and verify says it's missing.
	gone := actual(false)
	if got := names(s.planData(d, gone).chains); !slices.Contains(got, nft.ToolChain) {
		t.Errorf("a missing tool chain should be made: %v", got)
	}
	if drift := verify(d, gone); len(drift) != 1 || drift[0].Object != "chain "+nft.ToolChain || !drift[0].MustHold {
		t.Errorf("a missing tool chain is drift: %v", drift)
	}
	// The control for verify: a rule in input that wasn't compiled is drift, as it always was.
	extra := actual(true)
	extra.Chains["input"] = tableBlock{Hash: "k-input", Tags: []string{"implicit:loopback", "implicit:tool", "someone"}}
	if drift := verify(d, extra); len(drift) != 1 || drift[0].Object != "chain input" {
		t.Errorf("an extra rule in input should be drift: %v", drift)
	}
}
