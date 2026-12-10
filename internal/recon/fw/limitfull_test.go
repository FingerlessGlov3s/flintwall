package fw

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// A rule that refuses whatever its full limit set had no room for raises an alarm while
// that counter rises, names the rule, and lets go once it has stopped. The controls: a counter that
// does not move raises nothing, and a rule that does not refuse is not watched.
func TestAFullLimitSetOnARefusingRuleRaisesAnAlarm(t *testing.T) {
	f, e, _ := listingRig(t, 2, 1, 0)
	rule := e.Rows(fwschema.RulePath)[0]
	var packets uint64
	f.fakeNft = func(_ string, args []string) (string, error) {
		items := []map[string]any{
			{"counter": map[string]any{"name": nft.RowCounter(rule.ID) + ".limit-untracked", "packets": packets, "bytes": 0}},
			{"counter": map[string]any{"name": nft.RowCounter("other") + ".limit-untracked", "packets": 99, "bytes": 0}},
		}
		b, _ := json.Marshal(map[string]any{"nftables": items})
		return string(b), nil
	}
	d := &Desired{Out: &nft.Output{LimitRefused: map[string]string{rule.ID: "scan-guard"}}}
	now := time.Now()
	f.limitFull.now = func() time.Time { return now }
	alerts := func() []string {
		var out []string
		for _, a := range f.Alerts(context.Background(), d) {
			if strings.HasPrefix(a.Kind, "rule-limit-set-full:") {
				out = append(out, a.Kind+" "+a.Detail)
			}
		}
		return out
	}
	if got := alerts(); len(got) != 0 {
		t.Fatalf("first look, nothing has risen: %v", got)
	}
	now = now.Add(5 * time.Second)
	if got := alerts(); len(got) != 0 {
		t.Fatalf("the counter did not move: %v", got)
	}
	packets = 40
	now = now.Add(5 * time.Second)
	got := alerts()
	if len(got) != 1 || !strings.Contains(got[0], rule.ID) || !strings.Contains(got[0], "scan-guard") || !strings.Contains(got[0], "40") {
		t.Fatalf("the counter rose by 40: %v", got)
	}
	// It stays a while after the last rise, so it can be seen, and then goes.
	now = now.Add(limitFullClear - time.Second)
	if got := alerts(); len(got) != 1 {
		t.Errorf("still raised shortly after: %v", got)
	}
	now = now.Add(2 * time.Second)
	if got := alerts(); len(got) != 0 {
		t.Errorf("not cleared once it stopped rising: %v", got)
	}
	// A counter that restarted lower (a rebuilt table) is not a rise.
	packets = 3
	now = now.Add(5 * time.Second)
	if got := alerts(); len(got) != 0 {
		t.Errorf("a counter that went down raised: %v", got)
	}
	// Unreadable counters raise nothing and say nothing wrong: the next read carries on.
	f.fakeNft = func(string, []string) (string, error) { return "", context.DeadlineExceeded }
	if got := alerts(); len(got) != 0 {
		t.Errorf("unreadable counters: %v", got)
	}
}

// A pass that cannot read the counters leaves a raised alarm standing, held by its prefix (so the engine
// marks it not read since and does not clear it), and raises nothing of its own. Control: with the alarm
// not raised, an unreadable pass holds nothing.
func TestUnreadableCountersKeepALimitFullAlarm(t *testing.T) {
	f, e, _ := listingRig(t, 2, 1, 0)
	rule := e.Rows(fwschema.RulePath)[0]
	var packets uint64
	fail := false
	f.fakeNft = func(string, []string) (string, error) {
		if fail {
			return "", context.DeadlineExceeded
		}
		b, _ := json.Marshal(map[string]any{"nftables": []map[string]any{{"counter": map[string]any{"name": nft.RowCounter(rule.ID) + ".limit-untracked", "packets": packets, "bytes": 0}}}})
		return string(b), nil
	}
	d := &Desired{Out: &nft.Output{LimitRefused: map[string]string{rule.ID: "scan-guard"}}}
	now := time.Now()
	f.limitFull.now = func() time.Time { return now }
	alerts := func() (out []recon.Alert) {
		for _, a := range f.Alerts(context.Background(), d) {
			if strings.HasPrefix(a.Kind, "rule-limit-set-full:") {
				out = append(out, a)
			}
		}
		return out
	}
	alerts()
	fail = true
	if got := alerts(); len(got) != 0 {
		t.Fatalf("control: an unreadable pass with nothing raised gave %v", got)
	}
	fail = false
	packets = 40
	now = now.Add(5 * time.Second)
	if got := alerts(); len(got) != 1 {
		t.Fatalf("the counter rose: %v", got)
	}
	fail = true
	now = now.Add(5 * time.Second)
	got := alerts()
	if len(got) != 1 || got[0].Kind != "rule-limit-set-full:"+rule.ID || len(got[0].Hold) != 1 || got[0].Hold[0] != "rule-limit-set-full:" {
		t.Fatalf("an unreadable pass: %+v, want the alert again, held by its prefix", got)
	}
}
