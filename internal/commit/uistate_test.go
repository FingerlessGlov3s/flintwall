package commit_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

func uiUsers(t *testing.T, b *testbox.Box, names ...string) map[string]string {
	t.Helper()
	root := b.Session("root")
	c := b.Candidate(root)
	pw := "Pw-" + "x7x7x7x7x7x7x7x7"
	ids := map[string]string{}
	for _, n := range names {
		ids[n] = b.Add(root, c, system.UserPath, testbox.F{"name": n, "group": "full", "allowed-address": []any{"192.0.2.0/24", "2001:db8::/32"}, "password": pw})
	}
	b.MustApply(root, c)
	return ids
}

func auditCount(b *testbox.Box) int { return len(b.Audit()) }

// A write of the web UI's state is no audit entry; a write of preferences still is (the control).
func TestUIStateWriteIsNotAudited(t *testing.T) {
	b := testbox.New(t)
	uiUsers(t, b, "alice")
	alice := testbox.Admin("alice")
	before := auditCount(b)
	for i := 0; i < 5; i++ {
		if _, err := b.Engine.SetPersonal(alice, system.UIStatePath, map[string]any{"layout": strings.Repeat("x", i+1)}); err != nil {
			t.Fatal(err)
		}
	}
	if got := auditCount(b); got != before {
		t.Errorf("five UI state writes added %d audit entries", got-before)
	}
	row, err := b.Engine.Personal(alice, system.UIStatePath)
	if err != nil || row.Get("layout").Str() != "xxxxx" {
		t.Fatalf("read back: %v %q", err, row.Get("layout").Str())
	}
	if _, err := b.Engine.SetPersonal(alice, system.PreferencesPath, map[string]any{"theme": "dark"}); err != nil {
		t.Fatal(err)
	}
	if got := auditCount(b); got != before+1 {
		t.Errorf("control: a preferences write added %d audit entries, want 1", got-before)
	}
}

// State is a user's own, and a nil value goes back to the default.
func TestUIStateIsEachUsersOwn(t *testing.T) {
	b := testbox.New(t)
	uiUsers(t, b, "alice", "bob")
	alice, bob := testbox.Admin("alice"), testbox.Admin("bob")
	if _, err := b.Engine.SetPersonal(alice, system.UIStatePath, map[string]any{"favourites": []any{"/ip/address"}}); err != nil {
		t.Fatal(err)
	}
	if row, _ := b.Engine.Personal(bob, system.UIStatePath); !row.Get("favourites").IsZero() {
		t.Error("bob read alice's state")
	}
	if row, _ := b.Engine.Personal(alice, system.UIStatePath); row.Get("favourites").IsZero() {
		t.Error("control: alice lost her own")
	}
	if _, err := b.Engine.SetPersonal(alice, system.UIStatePath, map[string]any{"favourites": nil}); err != nil {
		t.Fatal(err)
	}
	if row, _ := b.Engine.Personal(alice, system.UIStatePath); !row.Get("favourites").IsZero() {
		t.Error("a nil value did not go back to the default")
	}
	if _, err := b.Engine.SetPersonal(alice, system.UIStatePath, map[string]any{"nope": "x"}); err == nil {
		t.Error("an unknown field was accepted")
	}
}

// A renamed user keeps their state (it is keyed by row id), a removed user's is dropped, and a new user
// of the removed name starts empty.
func TestUIStateFollowsTheRowNotTheName(t *testing.T) {
	b := testbox.New(t)
	ids := uiUsers(t, b, "alice", "carol")
	root := b.Session("root")
	for _, u := range []string{"alice", "carol"} {
		if _, err := b.Engine.SetPersonal(testbox.Admin(u), system.UIStatePath, map[string]any{"layout": "mine-" + u}); err != nil {
			t.Fatal(err)
		}
	}
	c := b.Candidate(root)
	b.Set(root, c, system.UserPath, ids["alice"], testbox.F{"name": "alicia"})
	b.MustApply(root, c)
	row, _ := b.Engine.Personal(testbox.Admin("alicia"), system.UIStatePath)
	if row.Get("layout").Str() != "mine-alice" {
		t.Errorf("a renamed user lost their state: %q", row.Get("layout").Str())
	}
	c = b.Candidate(root)
	if _, err := b.Engine.Remove(root, c, system.UserPath, ids["carol"]); err != nil {
		t.Fatal(err)
	}
	b.MustApply(root, c)
	c = b.Candidate(root)
	b.Add(root, c, system.UserPath, testbox.F{"name": "carol", "group": "full", "allowed-address": []any{"192.0.2.0/24"}, "password": "Pw-" + "x7x7x7x7x7x7x7x7"})
	b.MustApply(root, c)
	if row, _ := b.Engine.Personal(testbox.Admin("carol"), system.UIStatePath); row.Get("layout").Str() != "" {
		t.Errorf("a new carol inherited %q", row.Get("layout").Str())
	}
	files, _ := os.ReadDir(filepath.Join(b.Dir, "config", "state", "ui-state"))
	for _, f := range files {
		if strings.HasPrefix(f.Name(), ids["carol"]) {
			t.Errorf("the removed user's file is still there: %s", f.Name())
		}
	}
}

func TestUIStateIsLimited(t *testing.T) {
	b := testbox.New(t)
	alice := testbox.Admin("alice")
	big := strings.Repeat("x", 200000)
	// Each field is within its own limit; together they pass a megabyte.
	var err error
	for _, f := range []string{"layout", "dashboard"} {
		_, err = b.Engine.SetPersonal(alice, system.UIStatePath, map[string]any{f: big[:min(len(big), 65536)]})
		if err != nil {
			t.Fatalf("control: a write within the limit failed: %v", err)
		}
	}
	cols := make([]any, 256)
	for i := range cols {
		cols[i] = strings.Repeat("c", 4000)
	}
	_, err = b.Engine.SetPersonal(alice, system.UIStatePath, map[string]any{"columns": cols})
	var ce *commit.Error
	if err == nil {
		t.Fatal("state over a megabyte was accepted")
	}
	if e, ok := err.(*commit.Error); ok {
		ce = e
	}
	if ce == nil || ce.Problems[0].Code != "E-UISTATE-1" {
		t.Errorf("%v", err)
	}
	row, _ := b.Engine.Personal(alice, system.UIStatePath)
	if len(row.Get("columns").Items()) != 0 {
		t.Error("the refused write was kept")
	}
}

// The menu state a user kept in preferences before it had an object of its own moves, once.
func TestMenuStateMovesFromPreferencesOnce(t *testing.T) {
	b := testbox.New(t)
	uiUsers(t, b, "alice")
	dir := filepath.Join(b.Dir, "config", "state")
	old := `{"/system/user/preferences":{"alice":{"menu-state":["/ip","/firewall"],"theme":"dark"}}}`
	if err := os.WriteFile(filepath.Join(dir, "preferences.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	b.Restart()
	alice := testbox.Admin("alice")
	row, err := b.Engine.Personal(alice, system.UIStatePath)
	if err != nil || len(row.Get("menu-state").Items()) != 2 {
		t.Fatalf("not moved: %v %v", err, row.Get("menu-state"))
	}
	if p, _ := b.Engine.Personal(alice, system.PreferencesPath); p.Get("theme").Str() != "dark" {
		t.Error("control: the rest of the preferences did not stay")
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "preferences.json"))
	if strings.Contains(string(raw), "menu-state") {
		t.Errorf("preferences still hold it: %s", raw)
	}
	n := 0
	for _, e := range b.Audit() {
		if e.Event == "preferences.moved" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d preferences.moved lines, want 1", n)
	}
	// The user changes it; a second start must not bring the old one back or log again.
	b.Engine.SetPersonal(alice, system.UIStatePath, map[string]any{"menu-state": []any{"/routing"}})
	b.Restart()
	row, _ = b.Engine.Personal(testbox.Admin("alice"), system.UIStatePath)
	if len(row.Get("menu-state").Items()) != 1 {
		t.Errorf("a second start moved again: %v", row.Get("menu-state"))
	}
	n = 0
	for _, e := range b.Audit() {
		if e.Event == "preferences.moved" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("after a second start %d preferences.moved lines, want still 1", n)
	}
}
