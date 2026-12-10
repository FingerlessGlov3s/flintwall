package commit_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testbox"
)

// collector stands in for logd taking audit entries for an action, and can be told to refuse.
type collector struct {
	mu   sync.Mutex
	down bool
	got  map[string][]store.AuditEntry
}

func (c *collector) forward(_ context.Context, action string, es []store.AuditEntry) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.down {
		return errors.New("the collector is not reachable")
	}
	if c.got == nil {
		c.got = map[string][]store.AuditEntry{}
	}
	c.got[action] = append(c.got[action], es...)
	return nil
}

func (c *collector) entries(action string) []store.AuditEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]store.AuditEntry(nil), c.got[action]...)
}

func (c *collector) setDown(d bool) { c.mu.Lock(); c.down = d; c.mu.Unlock() }

func forwardBox(t *testing.T, c *collector) (*testbox.Box, commit.Actor) {
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&system.LoggingAction, &system.Certificate, &system.ACMEAccount, &system.DNSUpdate, &firewall.Zone}}, func(o *commit.Options) { o.ForwardAudit = c.forward })
	root := b.Session("root")
	cm := b.Candidate(root)
	b.Add(root, cm, system.LoggingActionPath, F{"name": "col6", "target": "remote", "remote": "2001:db8::53", "remote-protocol": "tls", "tls-server-name": "collector.example.net"})
	b.Add(root, cm, system.LoggingActionPath, F{"name": "col4", "target": "remote", "remote": "192.0.2.53", "remote-protocol": "tls", "tls-server-name": "collector.example.net"})
	b.Add(root, cm, system.LoggingActionPath, F{"name": "disk1", "target": "disk", "disk-file-name": "auditcopy"})
	b.MustApply(root, cm)
	return b, root
}

func setForward(t *testing.T, b *testbox.Box, root commit.Actor, v string) *commit.Report {
	t.Helper()
	cm := b.Candidate(root)
	b.Set(root, cm, system.AuditPath, "", F{"forward-action": v})
	return b.Commit(root, cm, func(r *commit.Request) { r.Acknowledge = []string{"W-AUDIT-1", "W-AUDIT-2"} })
}

func drain(b *testbox.Box) {
	for commit.ForwardOnceForTest(b.Engine, context.Background()) {
	}
}

// T-AUDIT-1: entries are forwarded from the moment forwarding is set, in order, each once, and their hash chain
// verifies on the receiving side. Controls: with forward-action none nothing is sent, and the old
// history is not sent when it is switched on.
func TestAuditForwardingSendsEachEntryOnceAndTheChainVerifies(t *testing.T) {
	c := &collector{}
	b, root := forwardBox(t, c)
	drain(b)
	if got := c.entries("col6"); len(got) != 0 {
		t.Fatalf("control: %d entries sent with forward-action unset", len(got))
	}
	if rep := setForward(t, b, root, "col6"); rep.Status != commit.StatusApplied {
		t.Fatalf("%s %v", rep.Status, rep.Problems)
	}
	drain(b)
	before := len(c.entries("col6"))
	for i := 0; i < 20; i++ {
		cm := b.Candidate(root)
		b.Add(root, cm, "/test/link", F{"name": "n" + string(rune('a'+i))})
		b.MustApply(root, cm)
	}
	drain(b)
	drain(b)
	got := c.entries("col6")
	if len(got) <= before || len(c.entries("col4")) != 0 {
		t.Fatalf("%d entries to col6 (was %d), %d to col4", len(got), before, len(c.entries("col4")))
	}
	// Contiguous, no repeats, and the chain holds.
	for i := 1; i < len(got); i++ {
		if got[i].Seq != got[i-1].Seq+1 || got[i].PrevHash != got[i-1].Hash {
			t.Fatalf("entries %d and %d: seq %d/%d, prev-hash links %v", i-1, i, got[i-1].Seq, got[i].Seq, got[i].PrevHash == got[i-1].Hash)
		}
	}
	if got[0].Seq < 5 {
		t.Errorf("the history was sent: the first forwarded is %d", got[0].Seq)
	}
	// The log's own entries are the same ones.
	own, _ := b.Engine.AuditEntries(root, got[0].Seq-1, 0)
	for i, e := range got {
		if own[i].Hash != e.Hash {
			t.Fatalf("forwarded entry %d differs from the log's", i)
		}
	}
	// A restart doesn't send them again.
	b.Restart()
	n := len(c.entries("col6"))
	drain(b)
	again := c.entries("col6")
	seen := map[int64]int{}
	for _, e := range again {
		seen[e.Seq]++
		if seen[e.Seq] > 1 {
			t.Fatalf("entry %d was sent twice (%d before the restart)", e.Seq, n)
		}
	}
}

// An outage holds entries, shows as unreachable, and when the collector is back the gap is sent, none
// twice. Behind by count or age raises the alarm, and it clears.
func TestAuditForwardingCatchesUpAfterAnOutage(t *testing.T) {
	c := &collector{}
	b, root := forwardBox(t, c)
	if rep := setForward(t, b, root, "col4"); rep.Status != commit.StatusApplied {
		t.Fatalf("%s %v", rep.Status, rep.Problems)
	}
	drain(b)
	st := func() map[string]any {
		out, err := b.Engine.RowStatus(context.Background(), root, system.AuditPath, schema.SingletonID)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if st()["forward-state"] != "current" {
		t.Fatalf("status: %v", st())
	}
	sent0 := len(c.entries("col4"))
	c.setDown(true)
	commit.AuditNForTest(b.Engine, 50)
	drain(b)
	if len(c.entries("col4")) != sent0 {
		t.Fatal("entries were taken by a collector that is down")
	}
	if st()["forward-state"] != "unreachable" && st()["forward-state"] != "current" {
		t.Errorf("state during an outage: %v", st()["forward-state"])
	}
	if _, ok := engineAlarm(b.Engine, "audit-forward-behind"); ok {
		t.Error("an alarm 50 entries into an outage")
	}
	// Ten minutes on: behind by age.
	b.Clock.Advance(11 * time.Minute)
	drain(b)
	if _, ok := engineAlarm(b.Engine, "audit-forward-behind"); !ok {
		t.Fatalf("no alarm after 11 minutes: %v", st())
	}
	if st()["forward-state"] != "unreachable" {
		t.Errorf("state: %v", st()["forward-state"])
	}
	// More than 1000 behind.
	commit.AuditNForTest(b.Engine, 1100)
	c.setDown(false)
	drain(b)
	drain(b)
	got := c.entries("col4")
	last, _ := b.Engine.AuditEntries(root, 0, 0)
	if got[len(got)-1].Seq < last[len(last)-1].Seq-5 {
		t.Fatalf("not caught up: %d of %d", got[len(got)-1].Seq, last[len(last)-1].Seq)
	}
	seen := map[int64]bool{}
	for i, e := range got {
		if seen[e.Seq] {
			t.Fatalf("entry %d sent twice", e.Seq)
		}
		seen[e.Seq] = true
		if i > 0 && e.Seq != got[i-1].Seq+1 {
			t.Fatalf("a gap before %d", e.Seq)
		}
	}
	if _, ok := engineAlarm(b.Engine, "audit-forward-behind"); ok {
		t.Error("the alarm stands after catching up")
	}
	if st()["forward-state"] != "current" {
		t.Errorf("state after: %v", st()["forward-state"])
	}
}

// The rules for forward-action: not remote is E-AUDIT-1, none is W-AUDIT-1, UDP is W-AUDIT-2. Each has
// the near miss that raises nothing.
func TestAuditForwardActionRules(t *testing.T) {
	c := &collector{}
	b, root := forwardBox(t, c)
	cm := b.Candidate(root)
	b.Add(root, cm, system.LoggingActionPath, F{"name": "udp1", "target": "remote", "remote": "192.0.2.54"})
	b.MustApply(root, cm, func(r *commit.Request) { r.Acknowledge = []string{"W-LOG-1", "W-LOG-2", "W-LOG-3"} })
	try := func(v string) *commit.Report {
		cm := b.Candidate(root)
		b.Set(root, cm, system.AuditPath, "", F{"forward-action": v})
		defer b.Engine.Discard(root, cm)
		return b.Commit(root, cm, func(r *commit.Request) { r.DryRun = true })
	}
	if rep := try("disk1"); !hasProblem(rep, "E-AUDIT-1") {
		t.Errorf("a disk action: %v", rep.Problems)
	}
	if rep := try("nowhere"); !hasProblem(rep, "E-AUDIT-1") {
		t.Errorf("an action that isn't there: %v", rep.Problems)
	}
	for _, ok := range []string{"col6", "col4"} {
		if rep := try(ok); hasProblem(rep, "E-AUDIT-1") || hasProblem(rep, "W-AUDIT-1") || hasProblem(rep, "W-AUDIT-2") {
			t.Errorf("%s: %v", ok, rep.Problems)
		}
	}
	// A row exists once something is set on it; none is what an unset forward-action is.
	cm2 := b.Candidate(root)
	b.Set(root, cm2, system.AuditPath, "", F{"retention": "400d"})
	if rep := b.Commit(root, cm2, func(r *commit.Request) { r.DryRun = true }); !hasProblem(rep, "W-AUDIT-1") {
		t.Errorf("none: %v", rep.Problems)
	}
	b.Engine.Discard(root, cm2)
	if rep := try("udp1"); !hasProblem(rep, "W-AUDIT-2") {
		t.Errorf("udp: %v", rep.Problems)
	}
}
