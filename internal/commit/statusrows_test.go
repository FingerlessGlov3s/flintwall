package commit_test

import (
	"reflect"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// A-2930: a status listing answers every row of the path, configured and published,
// each with what RowStatus answers for that row alone. The expected answers come from RowStatus,
// row by row; the listing must hold the same ids, no more, and the same status. Routes of both
// families, one published by an addon, and one gone from the kernel so its status differs.
func TestStatusRowsAnswersWhatRowStatusDoes(t *testing.T) {
	b, a, _ := addonBox(t, nil)
	c := b.Candidate(a)
	b.Add(a, c, fake.Route.Path, F{"dst": "198.51.100.0/24", "via": "tun0"})
	b.Add(a, c, fake.Route.Path, F{"dst": "2001:db8:5::/48", "via": "tun0"})
	b.MustApply(a, c)
	pub, err := b.Engine.ManagedPublish(bg, vpn, fake.Route.Path, F{"dst": "2001:db8:9::/48", "via": "tun0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Kernel.Do("delete", "route/198.51.100.0/24", nil); err != nil { // its status now reads inactive
		t.Fatal(err)
	}
	got, err := b.Engine.StatusRows(bg, a, fake.Route.Path)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]any{}
	_, cfg := b.Engine.Running()
	for _, r := range cfg.Rows(fake.Route.Path) {
		st, err := b.Engine.RowStatus(bg, a, fake.Route.Path, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		want[r.ID] = st
	}
	st, err := b.Engine.RowStatus(bg, a, fake.Route.Path, pub.ID)
	if err != nil {
		t.Fatal(err)
	}
	want[pub.ID] = st
	if len(want) < 4 {
		t.Fatalf("the test's own config: %d routes", len(want))
	}
	if len(got) != len(want) {
		t.Errorf("%d answers, want %d", len(got), len(want))
	}
	actives := map[any]int{}
	for _, g := range got {
		w, ok := want[g.ID]
		if !ok || g.Err != nil || !reflect.DeepEqual(g.Status, w) {
			t.Errorf("row %s: %v %v, RowStatus says %v", g.ID, g.Status, g.Err, w)
		}
		actives[g.Status["active"]]++
	}
	if actives[true] == 0 || actives[false] != 1 {
		t.Errorf("the rows' own states should differ (one route removed): %v", actives)
	}
}

// The core's own status paths answer in a listing too, with what they add to a subsystem's: a
// user's password-changed and second factor.
func TestStatusRowsOfTheCoresOwnPaths(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	addUser(t, b, root, "olga", "full", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	addUser(t, b, root, "pat", "full", newPassword(t), "198.51.100.0/24")
	got, err := b.Engine.StatusRows(bg, root, system.UserPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 {
		t.Fatal("no users listed")
	}
	for _, g := range got {
		w, err := b.Engine.RowStatus(bg, root, system.UserPath, g.ID)
		if err != nil || g.Err != nil || !reflect.DeepEqual(g.Status, w) {
			t.Errorf("user %s: %v %v, RowStatus says %v %v", g.ID, g.Status, g.Err, w, err)
		}
		if _, ok := g.Status["password-changed"]; !ok {
			t.Errorf("user %s: no password-changed in %v", g.ID, g.Status)
		}
	}
}

// A listing asks the path's read rule as a row's status does: refused for an actor whose group
// can't read the path, answered for one that can (the positive control).
func TestStatusRowsAsksThePathRule(t *testing.T) {
	b, a, _ := addonBox(t, nil)
	denied := testbox.Admin("reader")
	denied.Allow = func(path, _ string) bool { return path != fake.Route.Path }
	if _, err := b.Engine.StatusRows(bg, denied, fake.Route.Path); kind(err) != commit.ErrForbidden {
		t.Errorf("a path the group can't read: %v", err)
	}
	if _, err := b.Engine.RowStatus(bg, denied, fake.Route.Path, "x"); kind(err) != commit.ErrForbidden {
		t.Errorf("the same rule on one row: %v", err)
	}
	allowed := testbox.Admin("reader")
	allowed.Allow = func(path, _ string) bool { return path != fake.Link.Path }
	if got, err := b.Engine.StatusRows(bg, allowed, fake.Route.Path); err != nil || len(got) == 0 {
		t.Errorf("control, a path the group can read: %d rows, %v", len(got), err)
	}
	_ = a
}
