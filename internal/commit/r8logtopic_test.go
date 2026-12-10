package commit_test

import (
	"context"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/paging"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// logSays is a stand-in for the log's view: it answers the rows it holds.
type logSays struct {
	classIDs
	rows []map[string]any
}

func (v *logSays) Name() string          { return "logsays" }
func (v *logSays) ViewPaths() []string   { return []string{system.LogPath} }
func (v *logSays) ActionPaths() []string { return nil }
func (v *logSays) View(context.Context, string, map[string]string) ([]map[string]any, error) {
	return append([]map[string]any(nil), v.rows...), nil
}

// A-3937: a log read that holds topic container needs backup-secrets. Without it those lines are left
// out and counted, through the whole read and through a page; with it (the control) every line is there and
// nothing is said. The other topics are left alone (the control for the rule's reach). Sources of both
// families are in the rows, as a container's output may hold either.
func TestContainerLinesInTheLogNeedBackupSecrets(t *testing.T) {
	v := &logSays{rows: []map[string]any{
		{"id": "1", "time": "2026-11-28T10:00:00Z", "topic": "container", "severity": "info", "message": "token=secret-from-192.0.2.7"},
		{"id": "2", "time": "2026-11-28T10:00:01Z", "topic": "firewall", "severity": "info", "message": "drop from 2001:db8::7"},
		{"id": "3", "time": "2026-11-28T10:00:02Z", "topic": "container", "severity": "info", "message": "token=secret-from-2001:db8::9"},
		{"id": "4", "time": "2026-11-28T10:00:03Z", "topic": "system", "severity": "info", "message": "started"},
	}}
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&system.Log}, Subsystems: []recon.Subsystem{v}})
	all := func(string, string) bool { return true }
	reader := commit.Actor{User: "rita", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true}, Allow: all, AllowPlain: all}
	holder := reader
	holder.User, holder.Perms = "kim", map[commit.Perm]bool{commit.PermRead: true, commit.PermSecrets: true}
	topics := func(rows []map[string]any) map[string]int {
		m := map[string]int{}
		for _, r := range rows {
			m[r["topic"].(string)]++
		}
		return m
	}
	ctx, n := commit.CountWithheld(context.Background())
	rows, err := b.Engine.ViewRows(ctx, reader, system.LogPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m := topics(rows); m["container"] != 0 || m["firewall"] != 1 || m["system"] != 1 || *n != 2 {
		t.Errorf("a reader without backup-secrets: %v, %d withheld; want no container line and 2 withheld", m, *n)
	}
	res, err := b.Engine.ViewPage(context.Background(), reader, system.LogPath, nil, paging.Query{Limit: 10}, "id")
	if err != nil {
		t.Fatal(err)
	}
	if m := topics(res.Rows); m["container"] != 0 || res.Withheld != 2 || res.Doc()["withheld"] != 2 {
		t.Errorf("a page for a reader without backup-secrets: %v, withheld %d", m, res.Withheld)
	}
	// Control.
	ctx, n = commit.CountWithheld(context.Background())
	rows, err = b.Engine.ViewRows(ctx, holder, system.LogPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m := topics(rows); m["container"] != 2 || *n != 0 {
		t.Errorf("control: a holder of backup-secrets: %v, %d withheld", m, *n)
	}
	res, _ = b.Engine.ViewPage(context.Background(), holder, system.LogPath, nil, paging.Query{Limit: 10}, "id")
	if _, said := res.Doc()["withheld"]; said || len(res.Rows) != 4 {
		t.Errorf("control: a page for a holder: %d rows, doc %v", len(res.Rows), res.Doc())
	}
}
