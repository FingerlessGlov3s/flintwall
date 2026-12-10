package commit_test

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// A-5744: web and api on one port with different limits is warned, not refused: the commit that makes them
// differ needs the warning acknowledged (nothing is applied without it), the acknowledged one applies, and once
// they are alike again, or are on separate ports, a commit carries no such warning. IPv4 and IPv6 listeners.
func TestSharedPortWithDifferentLimitsIsWarned(t *testing.T) {
	limit := func(cfg *schema.Config) int64 {
		r, _ := cfg.Row(system.WebServicePath, schema.SingletonID)
		return r.Get("max-connections").Int()
	}
	for _, addr := range []string{"192.0.2.1", "2001:db8::1"} {
		x := newAPIBox(t)
		x.token("mon", nil) // the API needs a token to be turned on
		has := func(rep *commit.Report, code string) bool {
			return slices.ContainsFunc(rep.Problems, func(p schema.Problem) bool { return p.Code == code })
		}
		c := x.Candidate(x.root)
		x.Set(x.root, c, system.WebServicePath, schema.SingletonID, F{"listen-address": strs(addr), "force": true})
		x.Set(x.root, c, system.APIServicePath, schema.SingletonID, F{"disabled": false, "listen-address": strs(addr), "force": true})
		x.MustApply(x.root, c, func(r *commit.Request) {
			r.Acknowledge = []string{"W-WEB-2", "W-WEB-3", "W-WEB-6", "W-WEB-7", "W-TOKEN-1", "W-TOKEN-2"}
		})
		// Control: alike, so no warning.
		c = x.Candidate(x.root)
		x.Set(x.root, c, system.WebServicePath, schema.SingletonID, F{"max-connections": 100})
		x.Set(x.root, c, system.APIServicePath, schema.SingletonID, F{"max-connections": 100})
		if rep := x.Commit(x.root, c); has(rep, "W-WEB-8") || rep.Status != commit.StatusApplied {
			t.Fatalf("%s: equal limits: %s %+v", addr, rep.Status, rep.Problems)
		}
		// Different: needs the acknowledgement, and applies nothing without it.
		c = x.Candidate(x.root)
		x.Set(x.root, c, system.WebServicePath, schema.SingletonID, F{"max-connections": 50})
		rep := x.Commit(x.root, c)
		if rep.Status != commit.StatusNeedsAck || !has(rep, "W-WEB-8") {
			t.Fatalf("%s: differing limits: %s %+v, want the W-WEB-8 warning", addr, rep.Status, rep.Problems)
		}
		if _, cfg := x.Engine.Running(); limit(cfg) != 100 {
			t.Errorf("%s: the unacknowledged commit changed the running limit", addr)
		}
		x.MustApply(x.root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-WEB-8"} })
		if _, cfg := x.Engine.Running(); limit(cfg) != 50 {
			t.Errorf("%s: the acknowledged commit did not apply", addr)
		}
	}
}
