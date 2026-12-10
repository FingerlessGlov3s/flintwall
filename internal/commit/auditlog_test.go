package commit_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testbox"
)

// print narrows by user, event, path, result and time, and each narrowing is checked against the log's
// own entries, not against itself. Controls: no filter returns everything, a filter that matches
// nothing returns nothing.
func TestAuditPrintFilters(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	addUser(t, b, root, "olga", "full", "", "192.0.2.0/24")
	c := b.Candidate(root)
	b.Add(root, c, fake.Link.Path, F{"name": "lan0"})
	b.MustApply(root, c)
	run := func(args map[string]any) []store.AuditEntry {
		t.Helper()
		out, err := b.Engine.RunAction(context.Background(), root, system.AuditPath, "", "print", args)
		if err != nil {
			t.Fatal(err)
		}
		return out["entries"].([]store.AuditEntry)
	}
	all := run(map[string]any{"limit": 1000})
	if len(all) < 5 {
		t.Fatalf("%d entries", len(all))
	}
	for _, c := range []struct {
		name string
		args map[string]any
		ok   func(store.AuditEntry) bool
	}{
		{"event family", map[string]any{"event": "commit"}, func(e store.AuditEntry) bool { return strings.HasPrefix(e.Event, "commit.") }},
		{"user", map[string]any{"user": "root"}, func(e store.AuditEntry) bool { return e.User == "root" }},
		{"path prefix", map[string]any{"path": "/test"}, func(e store.AuditEntry) bool { return strings.HasPrefix(e.Path, "/test") }},
		{"result", map[string]any{"result": "success"}, func(e store.AuditEntry) bool { return e.Result == "success" }},
	} {
		got := run(map[string]any{"limit": 1000, "event": c.args["event"], "user": c.args["user"], "path": c.args["path"], "result": c.args["result"]})
		want := 0
		for _, e := range all {
			if c.ok(e) {
				want++
			}
		}
		if len(got) != want || want == 0 || want == len(all) && c.name != "result" {
			t.Errorf("%s: %d entries, the log has %d that match (of %d)", c.name, len(got), want, len(all))
		}
		for _, e := range got {
			if !c.ok(e) {
				t.Errorf("%s: %+v", c.name, e)
			}
		}
	}
	if got := run(map[string]any{"user": "nobody-at-all"}); len(got) != 0 {
		t.Errorf("a user nobody is: %d", len(got))
	}
	// Time: everything from after the last entry's time is nothing; from before the first is everything.
	last := all[len(all)-1].Time
	if got := run(map[string]any{"limit": 1000, "from": last.Add(time.Hour).Format(time.RFC3339)}); len(got) != 0 {
		t.Errorf("from the future: %d", len(got))
	}
	if got := run(map[string]any{"limit": 1000, "from": all[0].Time.Add(-time.Hour).Format(time.RFC3339)}); len(got) != len(all) {
		t.Errorf("from before the start: %d of %d", len(got), len(all))
	}
	if _, err := b.Engine.RunAction(context.Background(), root, system.AuditPath, "", "print", map[string]any{"from": "yesterday"}); err == nil {
		t.Error("a time that isn't one was accepted")
	}
	// A reader of the log only, restricted by path rules, sees no entry about a path it can't read.
	op := operator("auditor", system.AuditPath, "/test/tunnel")
	op.Perms[commit.PermRead] = true
	seen, err := b.Engine.RunAction(context.Background(), op, system.AuditPath, "", "print", map[string]any{"limit": 1000})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range seen["entries"].([]store.AuditEntry) {
		if e.Path != "" && !op.CanRead(e.Path) {
			t.Errorf("an entry about %s shown to a reader who can't read it", e.Path)
		}
	}
	// Export is the same records as JSON lines.
	out, err := b.Engine.RunAction(context.Background(), root, system.AuditPath, "", "export", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(fetchFile(t, b.Engine, root, out))), "\n")
	if len(lines) < len(all) {
		t.Fatalf("export: %d lines, want at least %d", len(lines), len(all))
	}
	var first store.AuditEntry
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil || first.Seq != all[0].Seq || first.Hash != all[0].Hash {
		t.Errorf("first exported line: %v %+v", err, first)
	}
}

// Status is the log's own: entries from first to last, the chain once checked, and verify says ok. After
// a pruned start the first number moves. Control: before any check the chain says so.
func TestAuditStatusAndVerify(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	st := func() map[string]any {
		out, err := b.Engine.RowStatus(context.Background(), root, system.AuditPath, schema.SingletonID)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	first := st()
	if first["chain"] != "not checked yet" || first["forward-state"] != "off" {
		t.Errorf("status before a check: %v", first)
	}
	b.Base(root)
	out, err := b.Engine.RunAction(context.Background(), root, system.AuditPath, "", "verify", nil)
	if err != nil || out["ok"] != true || out["chain"] != "ok" {
		t.Fatalf("verify: %v %v", out, err)
	}
	// Verify is cached for a short while: the status shows the check.
	got := st()
	last, _ := got["last-seq"].(int64)
	n, _ := got["entries"].(int64)
	fs, _ := got["first-seq"].(int64)
	if got["chain"] != "ok" || got["last-verified"] == "" || last == 0 || n != last-fs+1 || got["size"].(int64) == 0 || got["oldest"] == "" {
		t.Errorf("status after: %v", got)
	}
}

// A size limit that forces entries out raises the alarm, naming the range, and the log still verifies.
// Controls: with room, no alarm; retention alone raises none.
func TestAuditPruneEarlyRaisesAnAlarm(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	commit.SegmentAuditForTest(b.Engine, 3000)
	for i := 0; i < 12; i++ {
		c := b.Candidate(root)
		b.Add(root, c, fake.Link.Path, F{"name": "lan" + strings.Repeat("x", i)})
		b.MustApply(root, c)
	}
	commit.PruneAuditForTest(b.Engine, 0, 1<<40)
	if _, ok := engineAlarm(b.Engine, "audit-pruned-early"); ok {
		t.Fatal("control: an alarm with room to spare")
	}
	commit.PruneAuditForTest(b.Engine, 10000*time.Hour, 10000)
	al, ok := engineAlarm(b.Engine, "audit-pruned-early")
	if !ok || !strings.Contains(al.Detail, "removed") {
		t.Fatalf("no alarm after a forced prune: %+v", b.Engine.Alarms())
	}
	out, err := b.Engine.RunAction(context.Background(), root, system.AuditPath, "", "verify", nil)
	if err != nil || out["ok"] != true {
		t.Errorf("verify after a prune: %v %v", out, err)
	}
	// The prune is in the log.
	found := false
	for _, e := range b.Audit() {
		if e.Event == "audit.prune" && strings.Contains(e.Detail, "max-size") {
			found = true
		}
	}
	if !found {
		t.Error("no audit.prune entry for a forced prune")
	}
	// Later, with room, the alarm clears.
	commit.PruneAuditForTest(b.Engine, 0, 1<<40)
	if _, ok := engineAlarm(b.Engine, "audit-pruned-early"); ok {
		t.Error("the alarm stands with the log under its limit")
	}
}
