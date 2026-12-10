package commit_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// A-3967: a user's preferences follow a rename, matched by row id, as the web UI state and the
// second factor do. Controls: a removed user's go with the row (a new user of the name starts with none),
// a user who is not renamed keeps theirs, and two users that swap names swap their preferences.
func TestPreferencesFollowARename(t *testing.T) {
	b := testbox.New(t)
	ids := uiUsers(t, b, "alice", "bob", "carol")
	set := func(user, theme string) {
		t.Helper()
		if _, err := b.Engine.SetPersonal(testbox.Admin(user), system.PreferencesPath, map[string]any{"theme": theme}); err != nil {
			t.Fatal(err)
		}
	}
	theme := func(user string) string {
		t.Helper()
		row, err := b.Engine.Personal(testbox.Admin(user), system.PreferencesPath)
		if err != nil {
			t.Fatal(err)
		}
		return row.Get("theme").Str()
	}
	set("alice", "dark")
	set("bob", "light")
	set("carol", "dark")
	root := b.Session("root")

	// alice becomes alicia; carol is removed; bob stays.
	c := b.Candidate(root)
	b.Set(root, c, system.UserPath, ids["alice"], testbox.F{"name": "alicia"})
	if _, err := b.Engine.Remove(root, c, system.UserPath, ids["carol"]); err != nil {
		t.Fatal(err)
	}
	b.MustApply(root, c)
	if got := theme("alicia"); got != "dark" {
		t.Errorf("the renamed user's theme: %q, want dark", got)
	}
	if got := theme("alice"); got != "" {
		t.Errorf("the old name still has %q", got)
	}
	if got := theme("bob"); got != "light" {
		t.Errorf("control: a user not renamed lost theirs: %q", got)
	}
	if got := theme("carol"); got != "" {
		t.Errorf("control: a removed user's preferences stayed: %q", got)
	}

	// bob and alicia swap names.
	c = b.Candidate(root)
	b.Set(root, c, system.UserPath, ids["alice"], testbox.F{"name": "bob"})
	b.Set(root, c, system.UserPath, ids["bob"], testbox.F{"name": "alicia"})
	b.MustApply(root, c)
	if a, bo := theme("alicia"), theme("bob"); a != "light" || bo != "dark" {
		t.Errorf("after a swap alicia has %q and bob %q, want light and dark", a, bo)
	}
}

// A-3967: the menu state leaves the preferences only once the web UI state file holds it. A file
// that cannot be read leaves it in the preferences, with a failed entry in the audit log, and the next start
// moves it. Control: the same start with the file readable moves it.
func TestMenuStateStaysWhenItCannotBeMoved(t *testing.T) {
	b := testbox.New(t)
	ids := uiUsers(t, b, "alice")
	dir := filepath.Join(b.Dir, "config", "state")
	prefs := filepath.Join(dir, "preferences.json")
	old := `{"/system/user/preferences":{"alice":{"menu-state":["/ip","/firewall"],"theme":"dark"}}}`
	state := filepath.Join(dir, "ui-state", ids["alice"]+".json")
	if err := os.MkdirAll(filepath.Dir(state), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, []byte("{ not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prefs, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	b.Restart()
	if raw, _ := os.ReadFile(prefs); !strings.Contains(string(raw), "menu-state") {
		t.Fatalf("the menu state left the preferences though the state file could not be read: %s", raw)
	}
	failed, moved := 0, 0
	for _, e := range b.Audit() {
		if e.Event == "preferences.moved" && e.Result == "failed" {
			failed++
		}
		if e.Event == "preferences.moved" && e.Result == "success" {
			moved++
		}
	}
	if failed != 1 || moved != 0 {
		t.Errorf("the audit log has %d failed and %d moved lines, want 1 and 0", failed, moved)
	}
	// Control: the file is readable at the next start, and the menu state moves.
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	b.Restart()
	row, err := b.Engine.Personal(testbox.Admin("alice"), system.UIStatePath)
	if err != nil || len(row.Get("menu-state").Items()) != 2 {
		t.Errorf("control: not moved at the next start: %v %v", err, row.Get("menu-state"))
	}
	if raw, _ := os.ReadFile(prefs); strings.Contains(string(raw), "menu-state") {
		t.Errorf("control: the preferences still hold it: %s", raw)
	}
}
