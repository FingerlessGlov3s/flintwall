package commit_test

import (
	"context"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dns"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// operator is an actor whose group may write only the paths it lists, with commit, as a group of
// the box's own would be (A-1488).
func operator(name string, paths ...string) commit.Actor {
	g := auth.Group{Name: "ops", Perms: map[string]bool{auth.PermCommit: true}}
	for _, p := range paths {
		g.Rules = append(g.Rules, auth.Rule{Prefix: p, Verbs: []string{auth.Read, auth.Write}})
	}
	return commit.Actor{User: name, Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true, commit.PermCommit: true},
		Allow: func(path, verb string) bool { return g.Check(path, verb).Allowed }}
}

func rowSecretRef(t *testing.T, b *testbox.Box, path, id, field string) string {
	t.Helper()
	_, cfg := b.Engine.Running()
	r, ok := cfg.Row(path, id)
	if !ok {
		t.Fatalf("no row %s %s", path, id)
	}
	return r.Get(field).Str()
}

// F-1: an operator who can write one secret field that leaves the box can't point it at another
// field's secret, such as a user's password hash.
func TestSecretRefIsBoundToItsField(t *testing.T) {
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&dns.Blocklist}})
	root := b.Session("root")
	pw := newPassword(t)
	uid := addUser(t, b, root, "alice", "full", pw, "192.0.2.0/24", "2001:db8::/32")
	userRef := rowSecretRef(t, b, system.UserPath, uid, "password")
	if userRef == "" {
		t.Fatal("no password reference to aim at")
	}
	c := b.Candidate(root)
	feedA := b.Add(root, c, dns.BlocklistPath, F{"name": "a", "url": "https://feeds.example.net/a.txt", "url-auth": "Bearer token-a-0001"})
	b.MustApply(root, c)
	feedRef := rowSecretRef(t, b, dns.BlocklistPath, feedA, "url-auth")

	op := operator("ops1", dns.BlocklistPath)
	c = b.Candidate(op)
	// The attack: the user's password reference in a feed's url-auth.
	_, _, err := b.Engine.Add(op, c, dns.BlocklistPath, F{"name": "evil", "url": "https://feeds.example.net/e.txt",
		"url-auth": F{"secret-ref": userRef}}, commit.Placement{})
	if err == nil || problemCode(err) != "E-SECRET-1" {
		t.Fatalf("a user's password reference in a feed was not refused with E-SECRET-1: %v", err)
	}
	if strings.Contains(err.Error(), userRef) {
		t.Errorf("the refusal quotes the reference: %v", err)
	}
	// Control: the same field's own reference, as a row copy sends it, commits.
	copyID := b.Add(op, c, dns.BlocklistPath, F{"name": "copy", "url": "https://feeds.example.net/c.txt", "url-auth": F{"secret-ref": feedRef}})
	b.MustApply(op, c)
	if got := rowSecretRef(t, b, dns.BlocklistPath, copyID, "url-auth"); got != feedRef {
		t.Errorf("the copy holds %q, want %q", got, feedRef)
	}
	// A nonexistent reference is still refused, as before.
	c = b.Candidate(op)
	if _, _, err := b.Engine.Add(op, c, dns.BlocklistPath, F{"name": "x", "url": "https://feeds.example.net/x.txt",
		"url-auth": F{"secret-ref": "secret:0000000000000000"}}, commit.Placement{}); err == nil {
		t.Error("a reference to nothing was taken")
	}
}

// An edit undone (the row removed, then added back with its old reference) and a candidate's own
// staged value both stay inside the bound set.
func TestSecretRefBindingKeepsUndoAndOwnCandidates(t *testing.T) {
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&dns.Blocklist}})
	root := b.Session("root")
	c := b.Candidate(root)
	id := b.Add(root, c, dns.BlocklistPath, F{"name": "a", "url": "https://feeds.example.net/a.txt", "url-auth": "Bearer token-a-0002"})
	b.MustApply(root, c)
	old := rowSecretRef(t, b, dns.BlocklistPath, id, "url-auth")
	// Remove it; its reference is now only in a retained revision.
	c = b.Candidate(root)
	if _, err := b.Engine.Remove(root, c, dns.BlocklistPath, id); err != nil {
		t.Fatal(err)
	}
	b.MustApply(root, c)
	op := operator("ops1", dns.BlocklistPath)
	c = b.Candidate(op)
	backID := b.Add(op, c, dns.BlocklistPath, F{"name": "back", "url": "https://feeds.example.net/a.txt", "url-auth": F{"secret-ref": old}})
	b.MustApply(op, c)
	if got := rowSecretRef(t, b, dns.BlocklistPath, backID, "url-auth"); got != old {
		t.Errorf("the re-added row holds %q, want %q", got, old)
	}
	// Control for the old-reference path: a reference no revision holds for this field is refused,
	// even when it exists in the store (a password's).
	pw := newPassword(t)
	bid := addUser(t, b, root, "bob", "full", pw, "192.0.2.0/24")
	c = b.Candidate(op)
	if _, _, err := b.Engine.Add(op, c, dns.BlocklistPath, F{"name": "z", "url": "https://feeds.example.net/z.txt",
		"url-auth": F{"secret-ref": rowSecretRef(t, b, system.UserPath, bid, "password")}}, commit.Placement{}); problemCode(err) != "E-SECRET-1" {
		t.Errorf("want E-SECRET-1, got %v", err)
	}
}

// uidOf is the uid the allocation gave a user row, read from the account's status as a client sees it.
func uidOf(t *testing.T, b *testbox.Box, rowID string) int {
	t.Helper()
	st, err := b.Engine.RowStatus(context.Background(), testbox.Admin("root"), system.UserPath, rowID)
	if err != nil {
		t.Fatal(err)
	}
	switch v := st["uid"].(type) {
	case uint32:
		return int(v)
	case int:
		return v
	}
	t.Fatalf("no uid in %v", st)
	return 0
}
