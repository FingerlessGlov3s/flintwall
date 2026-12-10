package commit_test

import (
	"context"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// lockoutProbe is a subsystem whose lockout check counts how often it is asked, and fails the test
// if a config validation refused reached it.
type lockoutProbe struct {
	stager
	asked int
}

func (*lockoutProbe) Name() string { return "lockoutprobe" }
func (l *lockoutProbe) Lockout(_, next *schema.Config, _ recon.SessionPath) string {
	l.asked++
	return ""
}

// A row with a required field missing is refused at validation, and the lockout check, which compiles
// the candidate in the firewall, is not asked of it (a mangle row with no chain panicked the compiler
// there). Each session family; the control is the same row with its chain, which is asked.
func TestRefusedConfigIsNotLockoutChecked(t *testing.T) {
	probe := &lockoutProbe{}
	b := testbox.NewWith(t, testbox.With{Objects: objectsFor(), Subsystems: []recon.Subsystem{probe}})
	for _, s := range []struct{ name, source, local string }{
		{"IPv4", "192.0.2.10", "192.0.2.1:22"},
		{"IPv6", "2001:db8:1::10", "[2001:db8:1::1]:22"},
	} {
		a := testbox.Admin("root")
		a.Source, a.Local, a.Auth = s.source, s.local, "password"
		for _, c := range []struct {
			name   string
			fields map[string]any
			want   bool // refused as E-REQUIRED
		}{
			{"no chain", map[string]any{"name": "zz", "action": "change-ttl", "family": "ipv4", "new-ttl": "set:64"}, true},
			{"with its chain", map[string]any{"name": "zz", "chain": "forward", "action": "change-ttl", "family": "ipv4", "new-ttl": "set:64"}, false},
		} {
			cand, err := b.Engine.NewCandidate(a)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := b.Engine.Add(a, cand.ID, "/firewall/mangle", c.fields, commit.Placement{}); err != nil {
				t.Fatalf("%s %s: %v", s.name, c.name, err)
			}
			before := probe.asked
			rep, err := b.Engine.Commit(context.Background(), commit.Request{Actor: a, Candidate: cand.ID, DryRun: true})
			if err != nil {
				t.Fatalf("%s %s: %v", s.name, c.name, err)
			}
			required := false
			for _, p := range rep.Problems {
				if p.Code == "E-REQUIRED" && p.Field == "chain" {
					required = true
				}
			}
			asked := probe.asked > before
			if required != c.want || asked == c.want {
				t.Errorf("%s %s: E-REQUIRED on chain %v (want %v), lockout asked %v (want %v); status %s, problems %v",
					s.name, c.name, required, c.want, asked, !c.want, rep.Status, rep.Problems)
			}
			b.Engine.Discard(a, cand.ID)
		}
	}
}
