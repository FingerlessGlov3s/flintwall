package commit_test

import (
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// standing counts a report's L-T01 warnings, standing and new.
func standing(rep *commit.Report) (old, fresh int) {
	for _, p := range rep.Problems {
		if p.Code != "L-T01" || p.Severity != schema.SevWarning {
			continue
		}
		if p.Standing {
			old++
		} else {
			fresh++
		}
	}
	return
}

// A-5439: a warning the running revision already has is in a later commit's
// report marked standing, and needs no acknowledgement; a new one of the same code on another row is
// not standing and is asked for. The control is the commit that brings the warning in, where it is new.
func TestAStandingWarningIsMarked(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"disabled": true})
	rep := b.Commit(a, c)
	if old, fresh := standing(rep); rep.Status != commit.StatusNeedsAck || old != 0 || fresh != 1 {
		t.Fatalf("the commit that brings it in: %s, %d standing, %d new", rep.Status, old, fresh)
	}
	b.MustApply(a, c, func(r *commit.Request) { r.Acknowledge = []string{"L-T01"} })

	// Something else: applied with no acknowledgement, the warning in the report, standing.
	c = b.Candidate(a)
	b.Add(a, c, fake.Link.Path, F{"name": "lan0"})
	rep = b.Commit(a, c)
	if old, fresh := standing(rep); rep.Status != commit.StatusApplied || old != 1 || fresh != 0 {
		t.Fatalf("a later commit: %s, %d standing, %d new", rep.Status, old, fresh)
	}

	// A new one of the same code on another tunnel: asked for; the old one stays standing.
	c = b.Candidate(a)
	b.Add(a, c, fake.Tunnel.Path, F{"name": "tun1", "parent": "wan0"})
	rep = b.Commit(a, c)
	if old, fresh := standing(rep); rep.Status != commit.StatusNeedsAck || old != 1 || fresh != 1 {
		t.Fatalf("a new warning: %s, %d standing, %d new", rep.Status, old, fresh)
	}
}
