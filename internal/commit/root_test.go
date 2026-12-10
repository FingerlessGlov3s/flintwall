package commit_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testbox"
)

// An ECDSA key for a user, another than root's, from ssh-keygen with its private half thrown away.
const otherKey = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFQDPMeb3SON2hpCkhC8w4MYOfUIy7PSxuL/d9flPLWPVPFfmijeCjD771kzw0xqRKUFWzuEevPkTfLyXwzvQQ0="

func alarmed(b *testbox.Box, kind string) (string, bool) {
	for _, a := range b.Engine.Alarms() {
		if a.Kind == kind {
			return a.Detail, true
		}
	}
	return "", false
}

// rootLines are root's key lines from the login cache, read from disk as the keys helper would.
func rootLines(t *testing.T, b *testbox.Box, source string) []string {
	t.Helper()
	c, err := login.Open(filepath.Join(b.Dir, "login"), false)
	if err != nil {
		t.Fatal(err)
	}
	return c.KeyLines(login.RootUser, source, time.Now())
}

func aliceLines(t *testing.T, b *testbox.Box) []string {
	t.Helper()
	c, err := login.Open(filepath.Join(b.Dir, "login"), false)
	if err != nil {
		t.Fatal(err)
	}
	return c.KeyLines("alice", "192.0.2.10", time.Now())
}

var withConfirm = func(r *commit.Request) { r.Confirm = 5 * time.Minute }

// A-300 through the engine: root-login is no by default, so root's key does nothing; changing
// it is refused without a confirm, and with one the cache has root's keys and an alarm stands;
// a key removed or added is in the cache at once; and turning it off again, also with a
// confirm, takes root out and clears the alarm. alice's key is the control throughout.
func TestRootLogin(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	id := addUser(t, b, root, "alice", "full", "", "192.0.2.0/24", "2001:db8:1::/48")
	c := b.Candidate(root)
	b.Add(root, c, system.SSHKeyPath, F{"user": id, "key": otherKey})
	keyRow := b.Add(root, c, system.RootKeyPath, F{"key": system.SampleKey, "allowed-from": []any{"203.0.113.0/24", "2001:db8:9::/48"}})
	rep := b.MustApply(root, c)
	if !hasCode(rep, "N-SSH-3") {
		t.Errorf("root's keys with root-login=no: no notice that they do nothing: %v", rep.Problems)
	}
	if l := rootLines(t, b, "203.0.113.10"); len(l) != 0 {
		t.Fatalf("root-login=no by default, and root has key lines: %v", l)
	}
	if len(aliceLines(t, b)) != 1 {
		t.Fatal("the control: alice's key isn't in the cache")
	}
	if _, on := alarmed(b, "root-login"); on {
		t.Fatal("the alarm with root-login=no")
	}

	// On, without a confirm: refused, naming root-login. A dry run says so too.
	c = b.Candidate(root)
	b.Set(root, c, system.SSHServicePath, "", F{"root-login": "key"})
	rep = b.Commit(root, c)
	if rep.Status != commit.StatusRefused || !hasCode(rep, "E-CONFIRM-1") || !strings.Contains(confirmMessage(rep), "root-login") {
		t.Fatalf("root-login=key without a confirm: %s %v", rep.Status, rep.Problems)
	}
	if l := rootLines(t, b, "203.0.113.10"); len(l) != 0 {
		t.Fatalf("the refused commit reached the cache: %v", l)
	}
	rep = b.MustApply(root, c, withConfirm)
	if err := b.Engine.Confirm(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	if !hasCode(rep, "N-SSH-2") {
		t.Errorf("no notice that root can log in: %v", rep.Problems)
	}
	want := `restrict,pty,from="2001:db8:9::/48,203.0.113.0/24" ` + system.SampleKey
	for _, src := range []string{"203.0.113.10", "2001:db8:9::10"} {
		if l := rootLines(t, b, src); strings.Join(l, "\n") != want {
			t.Errorf("root-login=key from %s: %q", src, l)
		}
	}
	if len(aliceLines(t, b)) != 1 {
		t.Error("alice's key changed with root's login")
	}
	detail, on := alarmed(b, "root-login")
	if !on || !strings.Contains(detail, "root can log in over SSH") || !strings.Contains(detail, "1 enabled keys") {
		t.Fatalf("no standing alarm while root-login=key: %q %v", detail, b.Engine.Alarms())
	}
	// What the list shows says the same as the sentence: a warning, said once, in the severity and not in the
	// text. Before this the alarm raised no severity of its own and the list showed none.
	found := false
	for _, a := range b.Engine.Alarms() {
		if a.Kind != "root-login" {
			continue
		}
		found = true
		if a.Severity != "warning" || strings.HasPrefix(strings.ToLower(a.Detail), "warning") {
			t.Errorf("severity %q with the sentence %q", a.Severity, a.Detail)
		}
	}
	if !found {
		t.Error("the root-login alarm is not in the list")
	}
	// A restart keeps it: the alarm is on disk, and the cache is as it was.
	b.Restart()
	if _, on := alarmed(b, "root-login"); !on {
		t.Error("the alarm went with a restart")
	}

	// The key removed: gone from the cache by this commit, which needs no confirm, and says root
	// can't log in now. The alarm stays, and says so.
	c = b.Candidate(root)
	if _, err := b.Engine.Remove(root, c, system.RootKeyPath, keyRow); err != nil {
		t.Fatal(err)
	}
	rep = b.Commit(root, c)
	if rep.Status != commit.StatusNeedsAck || !hasCode(rep, "W-SSH-4") {
		t.Fatalf("root-login=key with no key: %s %v", rep.Status, rep.Problems)
	}
	b.MustApply(root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-SSH-4"} })
	if l := rootLines(t, b, "203.0.113.10"); len(l) != 0 {
		t.Errorf("a removed root key: %v", l)
	}
	if detail, on := alarmed(b, "root-login"); !on || !strings.Contains(detail, "0 enabled keys") {
		t.Errorf("the alarm, with no key: %q %v", detail, on)
	}
	// And added again: there at once.
	c = b.Candidate(root)
	b.Add(root, c, system.RootKeyPath, F{"key": system.SampleKey, "allowed-from": []any{"203.0.113.0/24"}})
	b.MustApply(root, c)
	if l := rootLines(t, b, "203.0.113.10"); len(l) != 1 || !strings.Contains(l[0], `from="203.0.113.0/24"`) {
		t.Errorf("a root key added again: %v", l)
	}

	// Off: refused without a confirm, then root has nothing and the alarm clears.
	c = b.Candidate(root)
	b.Set(root, c, system.SSHServicePath, "", F{"root-login": "no"})
	if rep := b.Commit(root, c); rep.Status != commit.StatusRefused || !hasCode(rep, "E-CONFIRM-1") {
		t.Fatalf("root-login=no without a confirm: %s %v", rep.Status, rep.Problems)
	}
	b.MustApply(root, c, withConfirm)
	if err := b.Engine.Confirm(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	if l := rootLines(t, b, "203.0.113.10"); len(l) != 0 {
		t.Errorf("root-login back to no: %v", l)
	}
	if _, on := alarmed(b, "root-login"); on {
		t.Error("the alarm wasn't cleared with root-login=no")
	}
	if len(aliceLines(t, b)) != 1 {
		t.Error("alice's key went with root's login")
	}
	// With the core stopped, the cache on disk is what it last wrote: no root.
	if err := b.Engine.Close(); err != nil {
		t.Fatal(err)
	}
	if l := rootLines(t, b, "203.0.113.10"); len(l) != 0 {
		t.Errorf("with the core stopped: %v", l)
	}
	b.Start()
}

func confirmMessage(rep *commit.Report) string {
	for _, p := range rep.Problems {
		if p.Code == "E-CONFIRM-1" {
			return p.Message
		}
	}
	return ""
}

// A key logs in as one account: root's can't also be a user's, with a different key as the
// control. And root's key needs an allowed-from.
func TestRootKeyValidation(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	id := addUser(t, b, root, "alice", "full", "", "192.0.2.0/24")
	c := b.Candidate(root)
	b.Add(root, c, system.SSHKeyPath, F{"user": id, "key": otherKey})
	b.MustApply(root, c)

	c = b.Candidate(root)
	b.Add(root, c, system.RootKeyPath, F{"key": otherKey, "allowed-from": []any{"203.0.113.0/24"}})
	if rep := b.Commit(root, c); rep.Status != commit.StatusRejected || !hasCode(rep, "E-KEY-4") {
		t.Errorf("alice's key as root's: %s %v", rep.Status, rep.Problems)
	}
	b.Engine.Discard(root, c)
	c = b.Candidate(root)
	if _, _, err := b.Engine.Add(root, c, system.RootKeyPath, F{"key": system.SampleKey}, commit.Placement{}); err == nil {
		if rep := b.Commit(root, c); rep.Status != commit.StatusRejected || !hasCode(rep, "E-KEY-5") {
			t.Errorf("a root key with no allowed-from: %s %v", rep.Status, rep.Problems)
		}
	}
	b.Engine.Discard(root, c)
	c = b.Candidate(root)
	b.Add(root, c, system.RootKeyPath, F{"key": system.SampleKey, "allowed-from": []any{"203.0.113.0/24"}})
	b.MustApply(root, c)

	// root-login=key with pubkey-auth=no says root can't log in.
	c = b.Candidate(root)
	b.Set(root, c, system.SSHServicePath, "", F{"root-login": "key", "pubkey-auth": false})
	if rep := b.Commit(root, c, withConfirm); !hasCode(rep, "W-SSH-5") {
		t.Errorf("root-login=key, pubkey-auth=no: %v", rep.Problems)
	}
}

// Each root login the helper recorded, with the core up or down, reaches the audit log once,
// with its source and key, by the time anyone reads the log, and at boot.
func TestRootLoginAudited(t *testing.T) {
	b := testbox.New(t)
	dir := filepath.Join(b.Dir, "login")
	t0 := time.Date(2026, 11, 6, 9, 0, 0, 0, time.UTC)
	if err := login.RecordRootLogin(dir, login.RootLogin{Time: t0, From: "2001:db8:9::10", Key: "SHA256:HutTF8TrmAD05MwyuPCnNdi8HIBIJV6RzXu4h4XSiwc"}); err != nil {
		t.Fatal(err)
	}
	logins := func() []store.AuditEntry {
		var out []store.AuditEntry
		for _, e := range b.Audit() {
			if e.Event == "login.root" {
				out = append(out, e)
			}
		}
		return out
	}
	got := logins()
	if len(got) != 1 || got[0].User != "root" || got[0].Via != "ssh" || got[0].Source != "2001:db8:9::10" ||
		!strings.Contains(got[0].Detail, "SHA256:HutTF8TrmAD05MwyuPCnNdi8HIBIJV6RzXu4h4XSiwc") || !got[0].Time.Equal(t0) {
		t.Fatalf("the root login in the audit log: %+v", got)
	}
	if again := logins(); len(again) != 1 {
		t.Fatalf("read twice, logged twice: %d", len(again))
	}
	// Made while the core was down: in the log once it's back.
	if err := b.Engine.Close(); err != nil {
		t.Fatal(err)
	}
	if err := login.RecordRootLogin(dir, login.RootLogin{Time: t0.Add(time.Hour), From: "203.0.113.10"}); err != nil {
		t.Fatal(err)
	}
	b.Start()
	got = logins()
	if len(got) != 2 || got[1].Source != "203.0.113.10" || !strings.Contains(got[1].Detail, "didn't name") {
		t.Fatalf("a root login made with the core down: %+v", got)
	}
	if in, err := b.Engine.CheckIntegrity(); err != nil || !in.OK() {
		t.Errorf("the audit chain after root logins: %+v %v", in, err)
	}
}

// Every login and refused attempt the helpers recorded reaches the audit log once, with user,
// channel, source, method and result, IPv4 and IPv6 (A-805). A name the helper didn't keep shows
// as unknown, and refused attempts only counted, as the record was full, are audited as a count.
func TestLoginsAudited(t *testing.T) {
	b := testbox.New(t)
	dir := filepath.Join(b.Dir, "login")
	t0 := time.Date(2026, 11, 13, 9, 0, 0, 0, time.UTC)
	for _, r := range []login.LoginRecord{
		{Time: t0, User: "alice", Channel: login.ChannelSSH, From: "2001:db8:9::10", Method: login.MethodPublicKey, Key: "SHA256:example", Result: "success"},
		{Time: t0.Add(time.Second), User: "alice", Channel: login.ChannelSSH, From: "192.0.2.10", Method: login.MethodPassword, Result: "failed", Reason: "wrong password"},
		{Time: t0.Add(2 * time.Second), Channel: login.ChannelConsole, Method: login.MethodPassword, Result: "failed", Reason: "no such user"},
		// A refusal whose method was not known has no "by" (AUDIT-METHOD-1).
		{Time: t0.Add(3 * time.Second), User: "alice", Channel: login.ChannelSSH, From: "192.0.2.11", Result: "failed", Reason: "login held"},
	} {
		if err := login.RecordLogin(dir, r); err != nil {
			t.Fatal(err)
		}
	}
	if err := login.UpdateState(dir, func(s *login.State) error { s.LoginsDropped = 7; return nil }); err != nil {
		t.Fatal(err)
	}
	logins := func() []store.AuditEntry {
		var out []store.AuditEntry
		for _, e := range b.Audit() {
			if e.Event == "login" {
				out = append(out, e)
			}
		}
		return out
	}
	got := logins()
	if len(got) != 5 {
		t.Fatalf("%d login entries, want 5: %+v", len(got), got)
	}
	want := []struct{ user, via, source, result, detail string }{
		{"alice", "ssh", "2001:db8:9::10", "success", "by publickey SHA256:example"},
		{"alice", "ssh", "192.0.2.10", "failed", "by password: wrong password"},
		{"(unknown)", "console", "", "failed", "by password: no such user"},
		{"alice", "ssh", "192.0.2.11", "failed", "login held"},
		{"system", "system", "", "failed", "7 refused logins"},
	}
	for i, w := range want {
		e := got[i]
		if e.User != w.user || e.Via != w.via || e.Source != w.source || e.Result != w.result || !strings.HasPrefix(e.Detail, w.detail) {
			t.Errorf("entry %d: %+v, want %+v", i, e, w)
		}
	}
	if !got[0].Time.Equal(t0) {
		t.Errorf("the login's own time wasn't kept: %v", got[0].Time)
	}
	for _, e := range got {
		if strings.Contains(e.Detail, "by :") || strings.HasPrefix(e.Detail, ": ") || strings.HasSuffix(e.Detail, " by") {
			t.Errorf("an audit detail with an empty method: %q", e.Detail)
		}
	}
	if again := logins(); len(again) != 5 {
		t.Fatalf("read twice, logged twice: %d", len(again))
	}
	if st, err := login.ReadState(dir); err != nil || st.LoginsDropped != 0 {
		t.Errorf("the dropped count wasn't cleared once audited: %d %v", st.LoginsDropped, err)
	}
}
