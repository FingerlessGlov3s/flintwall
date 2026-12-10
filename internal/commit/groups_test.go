package commit_test

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

func strs(s ...string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

// addGroup commits a group as root and returns its row id.
func addGroup(t *testing.T, b *testbox.Box, f F) string {
	t.Helper()
	root := testbox.Admin("root")
	c := b.Candidate(root)
	id := b.Add(root, c, system.GroupPath, f)
	b.MustApply(root, c)
	return id
}

// groupErr tries to commit a group as root and returns the code of the first problem, or "".
func groupErr(b *testbox.Box, f F) (string, *commit.Report) {
	root := testbox.Admin("root")
	c := b.Candidate(root)
	if _, _, err := b.Engine.Add(root, c, system.GroupPath, f, commit.Placement{}); err != nil {
		return problemCode(err), nil
	}
	rep := b.Commit(root, c)
	defer b.Engine.Discard(root, c)
	for _, p := range rep.Problems {
		if p.Severity == schema.SevError {
			return p.Code, rep
		}
	}
	return "", rep
}

func hasProblem(rep *commit.Report, code string) bool {
	if rep == nil {
		return false
	}
	for _, p := range rep.Problems {
		if p.Code == code {
			return true
		}
	}
	return false
}

// The group's own rules: reserved names, prefixes, commit and rollback needs, and the warnings, each
// with a near-miss that raises nothing.
func TestGroupValidation(t *testing.T) {
	b := testbox.New(t)
	base := func(over F) F {
		f := F{"name": "ops", "path-rules": strs("/test/link:read,write"), "permissions": strs("commit")}
		for k, v := range over {
			f[k] = v
		}
		return f
	}
	if code, rep := groupErr(b, base(nil)); code != "" {
		t.Fatalf("control: a plain group is refused: %s %+v", code, rep)
	}
	for name, c := range map[string]struct {
		over F
		want string
	}{
		"a built-in name":          {F{"name": "full"}, "E-GROUP-1"},
		"the other built-in":       {F{"name": "read"}, "E-GROUP-1"},
		"a prefix that is no path": {F{"path-rules": strs("/nowhere:read")}, "E-GROUP-2"},
		"commit with no write":     {F{"path-rules": strs("/test/link:read")}, "E-GROUP-4"},
		"rollback with no commit":  {F{"permissions": strs("rollback")}, "E-GROUP-4"},
	} {
		if code, _ := groupErr(b, base(c.over)); code != c.want {
			t.Errorf("%s: %q, want %s", name, code, c.want)
		}
	}
	// Near misses: a longer name is fine, and a prefix that leads to a path is a path.
	if code, _ := groupErr(b, base(F{"name": "fuller", "path-rules": strs("/test:read,write")})); code != "" {
		t.Errorf("near-miss: %q", code)
	}
	// Warnings.
	warn := map[string]F{
		"W-GROUP-1": base(F{"path-rules": strs("/system/user:read,write")}),
		"W-GROUP-2": base(F{"permissions": strs("commit", "shell")}),
		"W-GROUP-3": base(F{"permissions": strs("commit", "capture")}),
		"W-GROUP-5": base(F{"permissions": strs("commit", "dns-raw")}),
		"W-GROUP-4": base(F{"path-rules": strs("/test/link:write"), "login-channels": strs("api")}),
	}
	for code, f := range warn {
		f["name"] = strings.ToLower(strings.ReplaceAll(code, "-", ""))
		if _, rep := groupErr(b, f); !hasProblem(rep, code) {
			t.Errorf("%s was not raised", code)
		}
	}
	// Controls: with user-admin, W-GROUP-1 is not raised; an api group that reads, W-GROUP-4 is not.
	if _, rep := groupErr(b, base(F{"name": "ctl1", "path-rules": strs("/system/user:read,write"), "permissions": strs("commit", "user-admin")})); hasProblem(rep, "W-GROUP-1") {
		t.Error("W-GROUP-1 raised for a group that has user-admin")
	}
	if _, rep := groupErr(b, base(F{"name": "ctl2", "login-channels": strs("api")})); hasProblem(rep, "W-GROUP-4") {
		t.Error("W-GROUP-4 raised for an api group that can read")
	}
}

// E-USER-5 and E-GROUP-3: a user's group must exist, and a group with members can't be removed.
func TestUserGroupMustExist(t *testing.T) {
	b := testbox.New(t)
	root := testbox.Admin("root")
	c := b.Candidate(root)
	b.Add(root, c, system.UserPath, F{"name": "dave", "group": "ghosts", "allowed-address": strs("192.0.2.0/24")})
	rep := b.Commit(root, c)
	if !hasProblem(rep, "E-USER-5") {
		t.Fatalf("a user in a group that doesn't exist: %v", rep.Problems)
	}
	b.Engine.Discard(root, c)

	gid := addGroup(t, b, F{"name": "ghosts", "path-rules": strs("/test/link:read")})
	addUser(t, b, root, "dave", "ghosts", "", "192.0.2.0/24")
	c = b.Candidate(root)
	_, err := b.Engine.Remove(root, c, system.GroupPath, gid)
	if problemCode(err) != "E-GROUP-3" && !strings.Contains(fmt.Sprint(err), "has members") {
		t.Fatalf("removing a group with members: %v", err)
	}
	b.Engine.Discard(root, c)
	// Control: once the member has moved, it goes.
	c = b.Candidate(root)
	b.Set(root, c, system.UserPath, "dave", F{"group": "read"})
	if _, err := b.Engine.Remove(root, c, system.GroupPath, gid); err != nil {
		t.Fatalf("removing an empty group: %v", err)
	}
	b.MustApply(root, c)
}

// T-GROUP-1: a group of your own decides what its member can do, from the config at the next request, and the
// login cache follows in the same commit. Controls: full does all of it, and the same member in read
// can't write.
func TestCustomGroupDecidesAccessAndLoginCache(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	addGroup(t, b, F{"name": "ops", "path-rules": strs("/test/link:read,write", "/test:read", "/test/tunnel:!read"),
		"permissions": strs("commit"), "login-channels": strs("ssh")})
	id := addUser(t, b, root, "olga", "ops", "", "192.0.2.0/24")
	a := b.Engine.ActorFor("olga", uidOf(t, b, id))
	if !a.CanWrite(fake.Link.Path) || a.CanWrite("/test/daemon") || !a.CanRead("/test/daemon") || a.CanRead("/test/tunnel") {
		t.Errorf("rules: write link %v, write daemon %v, read daemon %v, read tunnel %v", a.CanWrite(fake.Link.Path), a.CanWrite("/test/daemon"), a.CanRead("/test/daemon"), a.CanRead("/test/tunnel"))
	}
	if !a.Can(commit.PermCommit) || a.Can(commit.PermShell) || a.Can(commit.PermRollback) {
		t.Errorf("permissions: %v", a.Perms)
	}
	cache, err := login.Open(filepath.Join(b.Dir, "login"), false)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := cache.User("olga")
	if u == nil || u.Shell || len(u.Channels) != 1 || u.Channels[0] != "ssh" || u.Group != "ops" || u.ReadLog {
		t.Errorf("cache: %+v", u)
	}

	// Change the group: the next request sees it, and the cache follows.
	root2 := b.Session("root")
	c := b.Candidate(root2)
	b.Set(root2, c, system.GroupPath, "ops", F{"path-rules": strs("/test:read"), "permissions": strs(), "login-channels": strs("ssh", "api"), "totp-required": true})
	b.MustApply(root2, c)
	a = b.Engine.ActorFor("olga", uidOf(t, b, id))
	if a.CanWrite(fake.Link.Path) || a.Can(commit.PermCommit) || !a.CanRead("/test/tunnel") {
		t.Errorf("after the change: write %v, commit %v, read tunnel %v", a.CanWrite(fake.Link.Path), a.Can(commit.PermCommit), a.CanRead("/test/tunnel"))
	}
	cache, _ = login.Open(filepath.Join(b.Dir, "login"), false)
	u, _ = cache.User("olga")
	if u == nil || len(u.Channels) != 2 || !u.SecondFactor {
		t.Errorf("cache after the change: %+v", u)
	}
	// Controls: a full user is unlimited, and a read user can't write.
	fid := addUser(t, b, root2, "fay", "full", "", "192.0.2.0/24")
	if f := b.Engine.ActorFor("fay", uidOf(t, b, fid)); !f.CanWrite(fake.Link.Path) || !f.Can(commit.PermShell) {
		t.Error("control: a full user is limited")
	}
	rid := addUser(t, b, root2, "rex", "read", "", "192.0.2.0/24")
	if r := b.Engine.ActorFor("rex", uidOf(t, b, rid)); r.CanWrite(fake.Link.Path) {
		t.Error("control: a read user writes")
	}
}

// A-1491: someone with user-admin can't commit a group with more than they hold, or join one. Controls:
// equal rights commit, and root and a full user are unaffected.
func TestGroupEscalationIsRefused(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	addGroup(t, b, F{"name": "admins", "path-rules": strs("/system/user:read,write", "/test/link:read,write"),
		"permissions": strs("commit", "user-admin")})
	aid := addUser(t, b, root, "ann", "admins", "", "192.0.2.0/24")
	ann := b.Engine.ActorFor("ann", uidOf(t, b, aid))
	ann.Session = b.Session("ann").Session

	try := func(f F) (string, string) {
		c := b.Candidate(ann)
		defer b.Engine.Discard(ann, c)
		if _, _, err := b.Engine.Add(ann, c, system.GroupPath, f, commit.Placement{}); err != nil {
			return problemCode(err), err.Error()
		}
		rep := b.Commit(ann, c)
		for _, p := range rep.Problems {
			if p.Severity == schema.SevError {
				return p.Code, p.Message
			}
		}
		return "", ""
	}
	// Equal rights: allowed (control).
	if code, msg := try(F{"name": "peers", "path-rules": strs("/test/link:read,write"), "permissions": strs("commit")}); code != "" {
		t.Fatalf("control: a group with rights the actor holds: %s %s", code, msg)
	}
	for name, f := range map[string]F{
		"a permission the actor lacks":  {"name": "g1", "path-rules": strs("/test/link:read"), "permissions": strs("shell")},
		"a wider rule":                  {"name": "g2", "path-rules": strs("/test:read,write"), "permissions": strs("commit")},
		"a verb the actor lacks":        {"name": "g3", "path-rules": strs("/test/tunnel:read")},
		"user-admin without everything": {"name": "g4", "path-rules": strs("/test/link:read"), "permissions": strs("user-admin")},
	} {
		code, msg := try(f)
		if code != "E-GROUP-5" {
			t.Errorf("%s: %q %s", name, code, msg)
		} else if !strings.Contains(msg, f["name"].(string)) {
			t.Errorf("%s: the message doesn't name the group: %s", name, msg)
		}
	}
	// Joining a group with more: a user moved into full.
	c := b.Candidate(ann)
	b.Set(ann, c, system.UserPath, "ann", F{"group": "full"})
	rep := b.Commit(ann, c)
	if !hasProblem(rep, "E-GROUP-5") {
		t.Errorf("an actor put themselves in full: %v", rep.Problems)
	}
	b.Engine.Discard(ann, c)
	// Control: root, and a full user, do all of it.
	if code, rep := groupErr(b, F{"name": "everything", "path-rules": strs("/:read,write"), "permissions": strs(auth.AllPerms...)}); code != "" || rep.Status == commit.StatusRefused {
		t.Errorf("control: root's group is refused: %s %v", code, rep.Status)
	}
	fid := addUser(t, b, root, "fay", "full", "", "192.0.2.0/24")
	fay := b.Engine.ActorFor("fay", uidOf(t, b, fid))
	fay.Session = b.Session("fay").Session
	c = b.Candidate(fay)
	b.Add(fay, c, system.GroupPath, F{"name": "bigger", "path-rules": strs("/:read,write"), "permissions": strs("shell", "user-admin", "commit")})
	b.MustApply(fay, c, func(r *commit.Request) { r.Acknowledge = []string{"W-GROUP-2"} })
}

// check agrees with what a real request does, for every user, path and verb in a set.
func TestGroupCheckAgreesWithRequests(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	addGroup(t, b, F{"name": "ops", "path-rules": strs("/test:read", "/test/link:read,write", "/test/daemon:write", "/test/daemon:!write"), "permissions": strs("commit", "tools")})
	oid := addUser(t, b, root, "olga", "ops", "", "192.0.2.0/24")
	addUser(t, b, root, "rex", "read", "", "192.0.2.0/24")
	addUser(t, b, root, "fay", "full", "", "192.0.2.0/24")
	paths := []string{"/test", "/test/link", "/test/daemon", "/test/route", "/test/tunnel", "/test/grant", "/test/policy", "/system", "/", "/system/user"}
	n := 0
	for _, user := range []string{"olga", "rex", "fay"} {
		var u commit.Actor
		if user == "olga" {
			u = b.Engine.ActorFor(user, uidOf(t, b, oid))
		} else {
			u = b.Engine.ActorFor(user, uidOf(t, b, user))
		}
		for _, p := range paths {
			for _, verb := range []string{"read", "write"} {
				res, err := b.Engine.RunAction(context.Background(), root, system.GroupPath, "", "check", map[string]any{"user": user, "path": p, "verb": verb})
				if err != nil {
					t.Fatal(err)
				}
				got := res["allowed"] == true
				want := u.CanRead(p)
				if verb == "write" {
					want = u.CanWrite(p)
				}
				if got != want {
					t.Errorf("%s %s %s: check says %v, a request %v (rule %v)", user, verb, p, got, want, res["rule"])
				}
				n++
			}
		}
	}
	if n != 60 {
		t.Fatalf("%d triples", n)
	}
	// Permissions, and the control that a deny is a deny: ops has no shell.
	res, _ := b.Engine.RunAction(context.Background(), root, system.GroupPath, "", "check", map[string]any{"user": "olga", "permission": "tools"})
	deny, _ := b.Engine.RunAction(context.Background(), root, system.GroupPath, "", "check", map[string]any{"user": "olga", "permission": "shell"})
	if res["allowed"] != true || deny["allowed"] != false {
		t.Errorf("permission checks: %v %v", res, deny)
	}
	if _, err := b.Engine.RunAction(context.Background(), root, system.GroupPath, "", "check", map[string]any{"user": "nobody1"}); err == nil {
		t.Error("check for a user that isn't there succeeded")
	}
	bi, err := b.Engine.RunAction(context.Background(), root, system.GroupPath, "", "builtins", nil)
	if err != nil || len(bi["groups"].([]map[string]any)) != 2 {
		t.Errorf("builtins: %v %v", bi, err)
	}
	// A reader may run the read-only actions; check takes no action on the box.
	rexID := uidOf(t, b, "rex")
	if _, err := b.Engine.RunAction(context.Background(), b.Engine.ActorFor("rex", rexID), system.GroupPath, "", "builtins", nil); err != nil {
		t.Errorf("a read user may not list the built-ins: %v", err)
	}
}

// A web session is a user's, with the rights of the user's group and no uid to match: a member of a
// narrow group gets the narrow rights, a full user everything, and a name that is nobody's, or a
// disabled user's, nothing. Controls: the full user and the read user.
func TestActorForSessionHasTheGroupsRights(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	addGroup(t, b, F{"name": "ops", "path-rules": strs("/test/link:read,write", "/test:read"), "permissions": strs("commit"), "login-channels": strs("web")})
	addUser(t, b, root, "olga", "ops", "", "192.0.2.0/24")
	addUser(t, b, root, "fay", "full", "", "192.0.2.0/24")
	addUser(t, b, root, "rex", "read", "", "192.0.2.0/24")
	o := b.Engine.ActorForSession("olga")
	if !o.CanWrite(fake.Link.Path) || o.CanWrite("/test/daemon") || !o.CanRead("/test/daemon") || o.Can(commit.PermShell) {
		t.Errorf("a member of ops: write link %v, write daemon %v, read daemon %v, shell %v", o.CanWrite(fake.Link.Path), o.CanWrite("/test/daemon"), o.CanRead("/test/daemon"), o.Can(commit.PermShell))
	}
	if f := b.Engine.ActorForSession("fay"); !f.CanWrite("/test/daemon") || !f.Can(commit.PermShell) {
		t.Error("control: a full user is limited")
	}
	if r := b.Engine.ActorForSession("rex"); r.CanWrite(fake.Link.Path) || !r.CanRead(fake.Link.Path) {
		t.Error("control: a read user writes, or can't read")
	}
	if n := b.Engine.ActorForSession("nobody"); n.CanRead(fake.Link.Path) || n.CanWrite(fake.Link.Path) {
		t.Error("a name that is nobody's has rights")
	}
	c := b.Candidate(root)
	b.Set(root, c, system.UserPath, "olga", F{"disabled": true})
	b.MustApply(root, c)
	if o := b.Engine.ActorForSession("olga"); o.CanRead(fake.Link.Path) || o.CanWrite(fake.Link.Path) {
		t.Error("a disabled user has rights")
	}
}
