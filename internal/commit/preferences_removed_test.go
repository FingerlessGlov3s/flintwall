package commit_test

import (
	"testing"

	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// A user removed by a commit takes their preferences with them, so a new user of the same name does
// not inherit them (found by T-BACKUP-1 in the lab). The controls: the user who stays keeps theirs,
// and so does an actor that is in no config at all, such as root on the local socket.
func TestRemovedUsersPreferencesAreDropped(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	c := b.Candidate(root)
	pw := "Pw-" + "x7x7x7x7x7x7x7x7"
	allowed := []any{"192.0.2.0/24", "2001:db8::/32"}
	carol := b.Add(root, c, system.UserPath, testbox.F{"name": "carol", "group": "full", "allowed-address": allowed, "password": pw})
	b.Add(root, c, system.UserPath, testbox.F{"name": "alice", "group": "full", "allowed-address": allowed, "password": pw})
	b.MustApply(root, c)
	for _, u := range []string{"carol", "alice", "root"} {
		if _, err := b.Engine.SetPersonal(testbox.Admin(u), system.PreferencesPath, map[string]any{"history-size": testbox.Num(9)}); err != nil {
			t.Fatal(err)
		}
	}
	size := func(u string) int64 {
		row, err := b.Engine.Personal(testbox.Admin(u), system.PreferencesPath)
		if err != nil {
			t.Fatal(err)
		}
		return row.Get("history-size").Int()
	}

	c = b.Candidate(root)
	if _, err := b.Engine.Remove(root, c, system.UserPath, carol); err != nil {
		t.Fatal(err)
	}
	b.MustApply(root, c)
	if got := size("carol"); got != 0 {
		t.Errorf("carol's history-size after she was removed: %d", got)
	}
	if size("alice") != 9 || size("root") != 9 {
		t.Errorf("the controls lost theirs: alice %d, root %d", size("alice"), size("root"))
	}

	// A new carol starts from the defaults.
	c = b.Candidate(root)
	b.Add(root, c, system.UserPath, testbox.F{"name": "carol", "group": "full", "allowed-address": allowed, "password": pw})
	b.MustApply(root, c)
	if got := size("carol"); got != 0 {
		t.Errorf("a new carol inherited history-size %d", got)
	}
	if !b.HasAudit("preferences.removed") {
		t.Error("dropping a removed user's preferences isn't in the audit log")
	}
}
