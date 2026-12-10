package firewall_test

import "testing"

import fw "flintwall.org/flintwall/internal/schema/firewall"

// A pair's limit and rate of none turn the WAN zone's defaults off and say so in their own words, and
// the control is the same pair with them left at auto, which carries the defaults (A-3603).
func TestPairLimitAndRateNone(t *testing.T) {
	p := fw.Pair{From: "WAN", To: "LAN"}
	none := build(t, roleWAN(policy("WAN", "LAN", m{"source-connection-limit": "none", "source-connection-rate": "none"})))
	if l := fw.PairConnLimit(none, p); l.Count != 0 || l.Why != "source-connection-limit=none" || l.String() != "none: source-connection-limit=none" {
		t.Errorf("limit none: %+v %q", l, l.String())
	}
	if r := fw.PairConnRate(none, p); r.Count != 0 || r.Why != "source-connection-rate=none" || r.String() != "none: source-connection-rate=none" {
		t.Errorf("rate none: %+v %q", r, r.String())
	}
	auto := build(t, roleWAN(policy("WAN", "LAN")))
	if l := fw.PairConnLimit(auto, p); l.Count != fw.DefaultWANConnLimit {
		t.Errorf("the control: limit auto on a WAN pair is %+v", l)
	}
	if r := fw.PairConnRate(auto, p); r.Count == 0 || r.Why == "source-connection-rate=none" {
		t.Errorf("the control: rate auto on a WAN pair is %+v", r)
	}
}
