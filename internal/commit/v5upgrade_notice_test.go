package commit_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testbox"
)

// T-REACH-6: the version 5 upgrade disables a row whose condition could never be true, writes why into its comment,
// and N-FW-1 names it. All three ways a version 4 config reaches this build must do that, the same way:
// a text import, a change staged by an older build, and a stored commit read at boot. The comment must hold
// the reason with no stray quotes (the text path once stored it with a quote at each end, so the notice,
// which tests the start of the comment, never fired), a row that had a comment of its own keeps it, and a
// row that could match is left on and unnoted (the control).
const (
	v5zLAN = "01J0000000000000000000Z001"
	v5zWAN = "01J0000000000000000000Z002"
	v5r1   = "01J0000000000000000000R001"
	v5r2   = "01J0000000000000000000R002"
	v5r3   = "01J0000000000000000000R003"
	v5r4   = "01J0000000000000000000R004"
)

func v5Box(t *testing.T) *testbox.Box {
	t.Helper()
	have, err := testbox.Registry()
	if err != nil {
		t.Fatal(err)
	}
	var more []*schema.Object
	for _, o := range all.Objects() {
		if have.Object(o.Path) == nil {
			more = append(more, o)
		}
	}
	return testbox.NewWith(t, testbox.With{Objects: more})
}

// v5Check is what a commit check says and what the rows say, after the upgrade.
func v5Check(t *testing.T, b *testbox.Box, a commit.Actor, cand string) {
	t.Helper()
	rep, err := b.Engine.Commit(context.Background(), commit.Request{Actor: a, Candidate: cand, Message: "check", DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	view, err := b.Engine.View(a, cand)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range rep.Problems {
		if p.Severity == schema.SevError {
			t.Errorf("refused: %s %s %s: %s", p.Code, p.Path, p.Field, p.Message)
		}
	}
	type want struct {
		disabled bool
		comment  string // the end of the comment
	}
	wants := map[string]want{
		"mac-out":    {true, ""},
		"redirected": {true, "Its comment was: keep me"},
		"never-in":   {true, ""},
		"web":        {false, ""},
	}
	nameOf := map[string]string{}
	disabled := 0
	for _, r := range view.Rows("/firewall/rule") {
		name := r.Get("name").Str()
		nameOf[r.ID] = name
		w, known := wants[name]
		if !known {
			t.Errorf("unexpected rule %q", name)
			continue
		}
		c := r.Get("comment").Str()
		if r.Get("disabled").Bool() != w.disabled {
			t.Errorf("%s: disabled=%v, want %v", name, r.Get("disabled").Bool(), w.disabled)
		}
		if !w.disabled {
			if c != "" {
				t.Errorf("%s: the control row got a comment %q", name, c)
			}
			continue
		}
		disabled++
		if !strings.HasPrefix(c, schema.UpgradeNote+" ") || strings.Contains(c, `"`) || !strings.HasSuffix(c, w.comment) {
			t.Errorf("%s: comment %q", name, c)
		}
	}
	if disabled != 3 || len(nameOf) != 4 {
		t.Errorf("%d disabled of %d rules, want 3 of 4", disabled, len(nameOf))
	}
	fired := map[string]int{}
	for _, p := range rep.Problems {
		if p.Code == "N-FW-1" {
			fired[nameOf[p.ID]]++
		}
	}
	for _, name := range []string{"mac-out", "redirected", "never-in"} {
		if fired[name] != 1 {
			t.Errorf("N-FW-1 fired %d times for %s, want once (%v)", fired[name], name, fired)
		}
	}
	if len(fired) != 3 {
		t.Errorf("N-FW-1 named %v, want the three disabled rows and not web", fired)
	}
}

const v5Text = `# Flintwall config, schema version 4, box flintwall, revision 1 (running), 2026-11-16T09:30:00Z
/firewall/zone add name=LAN
/firewall/zone add name=WAN
/firewall/rule add name=mac-out from=self to=WAN src-mac-address=02:00:5e:00:53:01 action=drop
/firewall/rule add name=redirected from=LAN to=self connection-nat-state=srcnat action=drop comment="keep me"
/firewall/rule add name=never-in from=LAN to=self connection-nat-state=srcnat,srcnat action=drop
/firewall/rule add name=web from=LAN to=WAN protocol=tcp dst-port=443
`

func TestV4TextImportDisablesWithANoticeAndAPlainComment(t *testing.T) {
	b := v5Box(t)
	a := b.Session("root")
	c := b.Candidate(a)
	if _, err := b.Engine.ImportText(a, c, v5Text, commit.TextImportOptions{Merge: true}); err != nil {
		t.Fatal(err)
	}
	v5Check(t, b, a, c)
}

func v5Rows(nameField bool) []map[string]any {
	_ = nameField
	return []map[string]any{
		{"id": v5r1, "name": "mac-out", "from": "self", "to": v5zWAN, "src-mac-address": "02:00:5e:00:53:01", "action": "drop"},
		{"id": v5r2, "name": "redirected", "from": v5zLAN, "to": "self", "connection-nat-state": []any{"srcnat"}, "action": "drop", "comment": "keep me"},
		{"id": v5r3, "name": "never-in", "from": v5zLAN, "to": "self", "connection-nat-state": []any{"srcnat"}, "action": "drop"},
		{"id": v5r4, "name": "web", "from": v5zLAN, "to": v5zWAN, "protocol": []any{"tcp"}, "dst-port": []any{"443"}},
	}
}

// A change an older build staged (a journal that says schema 4) is read as this build's, and the rows come out as
// the text import's do.
func TestV4StagedChangeDisablesWithANoticeAndAPlainComment(t *testing.T) {
	b := v5Box(t)
	root := testbox.Admin("root")
	c := b.Candidate(root)
	b.Restart()
	b.Engine.Close()
	var changes []stagedChange
	for _, z := range []struct{ id, name string }{{v5zLAN, "LAN"}, {v5zWAN, "WAN"}} {
		changes = append(changes, stagedChange{Path: "/firewall/zone", ID: z.id, Op: "add", Set: map[string]json.RawMessage{"name": json.RawMessage(`"` + z.name + `"`)}})
	}
	for _, r := range v5Rows(true) {
		set := map[string]json.RawMessage{}
		for k, v := range r {
			if k == "id" {
				continue
			}
			raw, _ := json.Marshal(v)
			set[k] = raw
		}
		changes = append(changes, stagedChange{Path: "/firewall/rule", ID: r["id"].(string), Op: "add", Set: set})
	}
	writeStaged(t, b, c, 3, 4, changes)
	b.Start()
	v5Check(t, b, root, c)
}

// A commit this box's older build stored at schema 4 is upgraded as it is read at boot (the stored file is
// never changed), and the next check names its disabled rows.
func TestV4StoredConfigUpgradedAtBootHasTheNotice(t *testing.T) {
	b := v5Box(t)
	root := testbox.Admin("root")
	b.Engine.Close()
	lg, err := store.OpenLog(b.Dir + "/config/commits")
	if err != nil {
		t.Fatal(err)
	}
	objs := map[string]any{"/firewall/zone": []any{
		map[string]any{"id": v5zLAN, "fields": map[string]any{"name": "LAN"}},
		map[string]any{"id": v5zWAN, "fields": map[string]any{"name": "WAN"}},
	}}
	var rules []any
	for i, r := range v5Rows(true) {
		f := map[string]any{}
		for k, v := range r {
			if k != "id" {
				f[k] = v
			}
		}
		rules = append(rules, map[string]any{"id": r["id"], "pos": string(rune('a' + i)), "fields": f})
	}
	objs["/firewall/rule"] = rules
	snap, _ := json.Marshal(map[string]any{"schema-version": 4, "objects": objs})
	head := lg.Head()
	if err := lg.Append(&store.Record{Rev: head + 1, Parent: head, Time: b.Clock.Now(), Author: "root", Source: store.SourceMigration, Message: "stored at schema 4", Diff: json.RawMessage(`[]`), Snapshot: snap}); err != nil {
		t.Fatal(err)
	}
	if err := lg.SetOutcome(store.Outcome{Rev: head + 1, Status: store.Applied, Time: b.Clock.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.TryStart(); err != nil {
		t.Fatal(err)
	}
	if _, running := b.Engine.Running(); running == nil {
		t.Fatal("no running config")
	}
	a := b.Session("root")
	_ = root
	// A check with nothing changed is "no change" and lints nothing; the notice is on the first commit that
	// changes anything, for every row still disabled with the upgrade's comment (a stored row is not
	// rewritten by the upgrade, so nothing else would show it).
	c := b.Candidate(a)
	b.Add(a, c, "/firewall/zone", testbox.F{"name": "OTHER"})
	v5Check(t, b, a, c)
}
