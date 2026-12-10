package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/sign"
	"flintwall.org/flintwall/internal/update/trial"
)

func run(e *env, a commit.Actor, name string, args map[string]any) (map[string]any, error) {
	return e.box.Engine.RunAction(context.Background(), a, system.UpdatePath, "", name, args)
}

func actor(perms ...commit.Perm) commit.Actor {
	a := commit.Actor{User: "op", Via: "api", Perms: map[commit.Perm]bool{}}
	for _, p := range perms {
		a.Perms[p] = true
	}
	return a
}

func denied(err error) bool {
	var ce *commit.Error
	return errors.As(err, &ce) && len(ce.Problems) > 0 && ce.Problems[0].Code == "E-PERM"
}

// A-138: update is its own permission. check and verify need only read; trust-key and
// distrust-key need update, which commit does not give. Each denial has a positive control.
func TestUpdatePermission(t *testing.T) {
	k, _ := sign.Generate()
	url := mirror(t, "tcp4", "127.0.0.1:0", k, 3, rel("1.1.0", "bugfix"))
	e := newEnv(t, k, "")
	e.set(testFSource(url))
	pub := k.Public().String()
	staged := filepath.Join(e.fw.u.P.Staging, "r.fwi")
	os.WriteFile(staged, []byte("not a release"), 0o600)

	reader := actor(commit.PermRead)
	committer := actor(commit.PermRead, commit.PermCommit, commit.PermWrite)
	updater := actor(commit.PermRead, commit.PermUpdate)
	for _, c := range []struct {
		who  string
		a    commit.Actor
		name string
		args map[string]any
		ok   bool
	}{
		{"a reader checks", reader, "check", nil, true},
		{"a reader verifies", reader, "verify", map[string]any{"file": "r.fwi"}, true},
		{"a reader cannot trust a key", reader, "trust-key", map[string]any{"key": pub}, false},
		{"a committer cannot trust a key", committer, "trust-key", map[string]any{"key": pub}, false},
		{"a committer cannot distrust a key", committer, "distrust-key", map[string]any{"id": "0123456789ABCDEF"}, false},
		{"an updater trusts a key (control)", updater, "trust-key", map[string]any{"key": pub}, true},
		{"an updater distrusts a key (control)", updater, "distrust-key", map[string]any{"id": "0123456789ABCDEF"}, true},
		{"nobody at all cannot check", actor(), "check", nil, false},
		// A-3152: the deep verify hashes every file as root, so it is an update operator's.
		{"a reader runs the quick verify of the root (control)", reader, "verify", nil, true},
		{"a reader cannot run the deep verify", reader, "verify", map[string]any{"deep": true}, false},
		{"a committer cannot run the deep verify", committer, "verify", map[string]any{"deep": true}, false},
		{"a reader may name deep=no (control)", reader, "verify", map[string]any{"deep": false}, true},
		{"an updater runs the deep verify (control)", updater, "verify", map[string]any{"deep": true}, true},
	} {
		_, err := run(e, c.a, c.name, c.args)
		if c.ok && denied(err) || !c.ok && !denied(err) {
			t.Errorf("%s: %v", c.who, err)
		}
	}
	// The deep verify given as text is no way round the permission: it is refused for its type, whoever
	// asks, before anything is looked at (A-3152). The updater is the control: the same text
	// is refused for them too, and a real boolean is taken.
	for _, a := range []commit.Actor{reader, updater} {
		_, err := run(e, a, "verify", map[string]any{"deep": "yes"})
		var ce *commit.Error
		if !errors.As(err, &ce) || len(ce.Problems) == 0 || ce.Problems[0].Code != "E-TYPE" {
			t.Errorf("deep as text by %s: %v", a.User, err)
		}
	}
	// Root (the full set) holds the permission.
	if _, err := run(e, testAdmin(), "trust-key", map[string]any{"key": pub}); denied(err) {
		t.Errorf("an administrator: %v", err)
	}
}

func testAdmin() commit.Actor {
	return commit.Actor{User: "root", Via: "api", Perms: commit.AllPerms()}
}

func testFSource(url string) map[string]any { return map[string]any{"source": []any{url}} }

func TestTrustKeyArguments(t *testing.T) {
	k, _ := sign.Generate()
	e := newEnv(t, k, "")
	a := testAdmin()
	pub := k.Public().String()
	// A good key reaches fw-update as flags, then "--", then the key: nothing else.
	if _, err := run(e, a, "trust-key", map[string]any{"key": pub, "channels": []any{"stable", "testing"}, "index": true, "name": "lab-1"}); err != nil {
		t.Fatal(err)
	}
	c := e.fw.called("trust-key")
	if len(c) != 1 {
		t.Fatalf("calls: %v", c)
	}
	want := []string{"trust-key", "-channels", "stable,testing", "-index", "-name", "lab-1", "--", pub}
	if !slices.Equal(c[0], want) {
		t.Errorf("fw-update was run with %v, want %v", c[0], want)
	}
	// Refusals reach no program, and each has the good call above as its control.
	before := len(e.fw.called("trust-key"))
	for _, bad := range []map[string]any{
		{"key": "-channels"},
		{"key": "not a key"},
		{"key": ""},
		{"key": pub, "channels": []any{"nightly"}},
		{"key": pub, "name": "-x; rm"},
		{"key": pub, "name": "a b"},
	} {
		if _, err := run(e, a, "trust-key", bad); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
	if len(e.fw.called("trust-key")) != before {
		t.Error("a refused key reached fw-update")
	}
	// The engine's argument types refuse a channel or a name that isn't one before the subsystem
	// sees it; the subsystem refuses them as well, for whoever calls it without the engine.
	for _, bad := range []map[string]any{{"key": pub, "channels": []any{"nightly"}}, {"key": pub, "channels": "stable,beta"}, {"key": pub, "name": "a b"}} {
		if _, err := e.sub.Action(context.Background(), system.UpdatePath, "trust-key", nil, "", bad); err == nil {
			t.Errorf("%v was accepted by the subsystem", bad)
		}
	}
	if len(e.fw.called("trust-key")) != before {
		t.Error("a refused channel reached fw-update")
	}
	if _, err := e.sub.Action(context.Background(), system.UpdatePath, "trust-key", nil, "", map[string]any{"key": pub, "channels": "stable"}); err != nil {
		t.Errorf("control: a good channel as a string: %v", err)
	}
	// distrust-key takes a 16-digit id only, upper-cased.
	if _, err := run(e, a, "distrust-key", map[string]any{"id": "0123456789abcdef"}); err != nil {
		t.Fatal(err)
	}
	if c := e.fw.called("distrust-key"); len(c) != 1 || c[0][1] != "0123456789ABCDEF" {
		t.Errorf("distrust-key: %v", c)
	}
	for _, bad := range []string{"", "-v", "0123", "0123456789abcdeg", "0123456789abcdef0"} {
		if _, err := run(e, a, "distrust-key", map[string]any{"id": bad}); err == nil {
			t.Errorf("id %q was accepted", bad)
		}
	}
	// fw-update failing is the action failing, with its words.
	e.sub.o.Exec = func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
		return nil, []byte("no operator key 0123"), errors.New("exit status 1")
	}
	if _, err := run(e, a, "distrust-key", map[string]any{"id": "0123456789abcdef"}); err == nil || !strings.Contains(err.Error(), "no operator key") {
		t.Errorf("a failing fw-update: %v", err)
	}
}

func TestVerifyIsConfinedToStagedFiles(t *testing.T) {
	k, _ := sign.Generate()
	e := newEnv(t, k, "")
	a := actor(commit.PermRead)
	good := filepath.Join(e.fw.u.P.Staging, "good.fwi")
	os.WriteFile(good, []byte("x"), 0o600)
	e.sub.o.Exec = func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
		if args[0] == "verify" {
			return []byte(`{"signer":"ABC (image)","preflight":[]}`), nil, nil
		}
		return []byte(`{}`), nil, nil
	}
	m, err := run(e, a, "verify", map[string]any{"file": "good.fwi"})
	if err != nil || m["signer"] != "ABC (image)" {
		t.Fatalf("control: a staged file: %v %v", m, err)
	}
	for _, bad := range []string{"../good.fwi", "/etc/passwd", "sub/good.fwi", "good.fwi/", "good", "good.tar", ".fwi", "..\\good.fwi", "missing.fwi"} {
		if _, err := run(e, a, "verify", map[string]any{"file": bad}); err == nil {
			t.Errorf("file %q was verified", bad)
		}
	}
	// A directory or a link is not a release file.
	os.Mkdir(filepath.Join(e.fw.u.P.Staging, "dir.fwi"), 0o700)
	if _, err := run(e, a, "verify", map[string]any{"file": "dir.fwi"}); err == nil {
		t.Error("a directory was verified")
	}
	// deep, or no file, is the running version against its release; a name that is not the staged
	// index is refused by check file=.
	// deep is an update operator's (A-3152).
	updater := actor(commit.PermRead, commit.PermUpdate)
	for _, args := range []map[string]any{{"file": "good.fwi", "deep": true}, {}, {"deep": true}} {
		if _, err := run(e, updater, "verify", args); err != nil {
			t.Errorf("verify %v: %v", args, err)
		}
	}
	if _, err := run(e, a, "check", map[string]any{"file": "index.json"}); err == nil || !strings.Contains(err.Error(), "isn't staged") {
		t.Errorf("check file=: %v", err)
	}
	if _, err := run(e, a, "check", map[string]any{"file": "../index.json"}); err == nil || !strings.Contains(err.Error(), "index.json") {
		t.Errorf("check file= with a path: %v", err)
	}
	// fw-update refusing the file is the action failing, with the code.
	e.sub.o.Exec = func(context.Context, string, ...string) ([]byte, []byte, error) {
		return nil, []byte("E-UPDATE-SIG: no slot signed by a trusted key"), errors.New("exit status 1")
	}
	if _, err := run(e, a, "verify", map[string]any{"file": "good.fwi"}); err == nil || !strings.Contains(err.Error(), "E-UPDATE-SIG") {
		t.Errorf("a release fw-update refuses: %v", err)
	}
}

// download-via names real things: a table that is no row is refused (E-UPDATE-VIA), and an interface
// or a built-in table commits (the control).
func TestDownloadViaIsValidated(t *testing.T) {
	k, _ := sign.Generate()
	e := newEnv(t, k, "")
	c := e.box.Candidate(e.act)
	if !e.box.Set(e.act, c, system.UpdatePath, "", map[string]any{"download-via": []any{"table:nonesuch"}}) {
		t.Fatal("set refused")
	}
	rep := e.box.Commit(e.act, c)
	if rep.Status == commit.StatusApplied {
		t.Fatal("download-via naming no table was applied")
	}
	found := false
	for _, p := range rep.Problems {
		found = found || p.Code == "E-UPDATE-VIA"
	}
	if !found {
		t.Errorf("no E-UPDATE-VIA in %v", rep.Problems)
	}
	c2 := e.box.Candidate(e.act)
	e.box.Set(e.act, c2, system.UpdatePath, "", map[string]any{"download-via": []any{"wan2", "table:main"}})
	e.box.MustApply(e.act, c2)
}

func TestHealthGraceNeverExceedsTimeout(t *testing.T) {
	k, _ := sign.Generate()
	e := newEnv(t, k, "")
	c := e.box.Candidate(e.act)
	e.box.Set(e.act, c, system.UpdatePath, "", map[string]any{"health-grace": "10m", "health-timeout": "5m"})
	rep := e.box.Commit(e.act, c)
	ok := false
	for _, p := range rep.Problems {
		ok = ok || p.Code == "E-UPDATE-HEALTH"
	}
	if !ok {
		t.Errorf("grace over timeout: %v %v", rep.Status, rep.Problems)
	}
	c2 := e.box.Candidate(e.act)
	e.box.Set(e.act, c2, system.UpdatePath, "", map[string]any{"health-grace": "5m", "health-timeout": "5m"})
	e.box.MustApply(e.act, c2)
}

func TestStatusAndViews(t *testing.T) {
	k, _ := sign.Generate()
	url := mirror(t, "tcp6", "[::1]:0", k, 3, rel("1.1.0", "bugfix"), rel("1.0.5", "security"))
	e := newEnv(t, k, "")
	e.set(testFSource(url))
	if _, err := e.sub.RunCheck(context.Background(), e.ae(), mustSettings(t, e), "x"); err != nil {
		t.Fatal(err)
	}
	// Give the fake fw-update a trial history and boot environments to show.
	e.fw.extra = func(st *box.Status) {
		st.Environments = []bootenv.BE{{Name: "fw-1.0.0", Version: "1.0.0", Running: true, Default: true, Counter: 7, Installed: issued, InstalledBy: "root", Used: 1 << 20},
			{Name: "fw-0.9.0", Version: "0.9.0", Pinned: true, State: "committed", Note: "known good", ZFS: "2.3.4", BootMenu: "3.1.0", HasConfig: true, ConfigRevision: 4},
			{Name: "fw-0.8.0", Version: "0.8.0", State: "committed"}}
		st.History = []trial.Record{
			{ID: "t1", FromVersion: "0.9.0", ToVersion: "1.0.0", By: "root", How: "file", Armed: issued, Result: "committed", Stages: []trial.Stage{{Name: "armed"}, {Name: "committing"}},
				Checks: []trial.Result{{Name: "core", Status: "pass", Value: "ok", Want: "ok"}}, RebootAt: issued, UpAt: issued.Add(42 * time.Second)},
			{ID: "t2", FromVersion: "1.0.0", ToVersion: "1.1.0", By: "root", How: "index", Armed: issued.Add(time.Hour), Result: "reverted", Reason: "listeners"},
		}
	}
	e.sub.refreshStatus(context.Background())
	st, err := e.sub.Status(context.Background(), mustRow(t, e))
	if err != nil {
		t.Fatal(err)
	}
	av, _ := st["available"].([]string)
	if len(av) != 2 {
		t.Errorf("available: %v", av)
	}
	if st["downtime"] != "42s" || st["running-version"] != "1.0.0" || st["alpine-branch"] != "v3.24" {
		t.Errorf("status: %v", st)
	}
	be, err := e.sub.View(context.Background(), system.UpdateBEPath, map[string]string{})
	if err != nil || len(be) != 3 || be[1]["name"] != "fw-0.9.0" || be[2]["active"] != true || be[2]["counter"] != int64(7) {
		t.Errorf("boot environments: %v %v", be, err)
	}
	// The columns the schema names are filled: the note and the image's versions are the version's own, and
	// commits-since is the running revision less the clone's (10 less 4), none for the running one or for a
	// version with no config of its own. Control: with no revision source nothing is claimed.
	e.sub.o.Head = func() int { return 10 }
	be, _ = e.sub.View(context.Background(), system.UpdateBEPath, map[string]string{})
	if be[1]["note"] != "known good" || be[1]["zfs"] != "2.3.4" || be[1]["boot-menu"] != "3.1.0" || be[1]["commits-since"] != int64(6) {
		t.Errorf("the columns of fw-0.9.0: %v", be[1])
	}
	if be[0]["commits-since"] != int64(0) || be[2]["commits-since"] != int64(0) {
		t.Errorf("no config, or running: %v %v", be[0], be[2])
	}
	e.sub.o.Head = nil
	if be, _ = e.sub.View(context.Background(), system.UpdateBEPath, map[string]string{}); be[1]["commits-since"] != int64(0) {
		t.Errorf("with no revision source: %v", be[1])
	}
	if one, _ := e.sub.View(context.Background(), system.UpdateBEPath, map[string]string{"name": "fw-1.0.0"}); len(one) != 1 {
		t.Errorf("?name=: %v", one)
	}
	h, err := e.sub.View(context.Background(), system.UpdateHistoryPath, map[string]string{})
	if err != nil || len(h) != 2 || h[0]["id"] != "t2" || h[1]["stage-reached"] != "committing" || h[1]["downtime"] != "42s" {
		t.Errorf("history: %v %v", h, err)
	}
	if rv, _ := e.sub.View(context.Background(), system.UpdateHistoryPath, map[string]string{"result": "reverted"}); len(rv) != 1 || rv[0]["reason"] != "listeners" {
		t.Errorf("?result=: %v", rv)
	}
	// An unreadable fw-update is shown as such, not as an empty box.
	e.fw.failStatus = true
	fresh := New(e.sub.o)
	if st, _ := fresh.Status(context.Background(), mustRow(t, e)); !strings.HasPrefix(st["state"].(string), "unknown: ") {
		t.Errorf("state when fw-update can't be read: %v", st["state"])
	}
	if _, err := fresh.View(context.Background(), system.UpdateBEPath, nil); err == nil {
		t.Error("a view of boot environments with no fw-update answer")
	}
}

// An expired index offers nothing in status, though the alarm for the release it last heard of
// stands (fail closed, A-340; a security release is not forgotten).
func TestExpiredIndexOffersNothingButTheAlarmStands(t *testing.T) {
	k, _ := sign.Generate()
	url := mirror(t, "tcp4", "127.0.0.1:0", k, 3, rel("1.0.1", "security"))
	e := newEnv(t, k, "")
	e.set(testFSource(url))
	if _, err := e.sub.RunCheck(context.Background(), e.ae(), mustSettings(t, e), "x"); err != nil {
		t.Fatal(err)
	}
	e.advance(15 * 24 * time.Hour) // past the index's 14 days
	res, err := e.sub.RunCheck(context.Background(), e.ae(), mustSettings(t, e), "late")
	if err == nil || res == nil || !strings.Contains(err.Error(), "E-UPDATE-INDEX-EXPIRED") {
		t.Fatalf("an expired index: %v", err)
	}
	st, _ := e.sub.Status(context.Background(), mustRow(t, e))
	if av, _ := st["available"].([]string); len(av) != 0 {
		t.Errorf("an expired index offered %v", av)
	}
	if _, ok := e.alarm(KindIndexExpired); !ok {
		t.Error("no update-index-expired")
	}
	if a, ok := e.alarm(KindSecurity); !ok || a.Severity != "error" {
		t.Errorf("the security release was forgotten: %+v", a)
	}
	if _, ok := e.alarm(KindAvailable); !ok {
		t.Log("update-available stays from the retained offers")
	}
}
