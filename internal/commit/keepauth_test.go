package commit_test

import (
	"context"
	"encoding/json"
	"os"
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

// pair is a newer and an older version of one box: two engines with their own configs (each
// version's config dataset), one master key (the box's) and one keep-auth file (the state dataset's).
type pair struct {
	newer, older *testbox.Box
	file         string
}

func keepAuthPair(t *testing.T) *pair {
	t.Helper()
	file := filepath.Join(t.TempDir(), "update", "keep-auth.json")
	tune := func(v string) func(*commit.Options) {
		return func(o *commit.Options) { o.KeepAuthFile, o.Version = file, v }
	}
	p := &pair{older: testbox.New(t, tune("1.0.0")), newer: testbox.New(t, tune("1.1.0")), file: file}
	// One box, one master key: the newer version's is the older's.
	key, err := os.ReadFile(filepath.Join(p.older.Dir, "keys", "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.newer.Dir, "keys", "master.key"), key, 0o600); err != nil {
		t.Fatal(err)
	}
	p.newer.Restart()
	return p
}

func userNames(b *testbox.Box) string {
	_, cfg := b.Engine.Running()
	var out []string
	for _, r := range cfg.Rows(system.UserPath) {
		out = append(out, r.Get("name").Str())
	}
	return strings.Join(out, " ")
}

// T-UPD-KEEPAUTH-2 (A-1882): users, keys and their passwords made on the newer version are what the
// older one has after its start, its own users that the newer one removed are gone, and the
// passwords are the same values, sealed all the way. The control is the same older version started
// with no file: its own users stand.
func TestKeepAuthCarriesUsersToTheOlderVersion(t *testing.T) {
	p := keepAuthPair(t)
	ctx := context.Background()
	oa := p.older.Session("root")
	addUser(t, p.older, oa, "oldie", "full", "Battery-staple-77", "192.0.2.0/24")

	na := p.newer.Session("root")
	alice := addUser(t, p.newer, na, "alice", "full", "Correct-horse-123", "192.0.2.0/24", "2001:db8::/32")
	c := p.newer.Candidate(na)
	p.newer.Add(na, c, system.SSHKeyPath, F{"user": alice, "key": otherKey})
	p.newer.Add(na, c, system.GroupPath, F{"name": "ops", "path-rules": []any{"/system/note:read"}})
	p.newer.MustApply(na, c)

	// The control: no file, nothing is carried.
	if ok, err := p.older.Engine.ApplyKeepAuth(ctx); ok || err != nil {
		t.Fatalf("with no file: %v %v", ok, err)
	}
	if got := userNames(p.older); got != "oldie" {
		t.Fatalf("with no file the older version has %q", got)
	}

	sum, err := p.newer.Engine.KeepAuth(na, "1.0.0", "fw-1.0.0", true)
	if err != nil {
		t.Fatal(err)
	}
	if s := strings.Join(sum, "\n"); !strings.Contains(s, "user alice, group full, with a password") || !strings.Contains(s, "of user alice") || !strings.Contains(s, "group ops") {
		t.Fatalf("summary: %s", s)
	}
	raw, _ := os.ReadFile(p.file)
	if strings.Contains(string(raw), "Correct-horse-123") || strings.Contains(string(raw), "$argon2") {
		t.Fatal("the file holds a password or its hash in the clear")
	}
	if fi, err := os.Stat(p.file); err != nil || fi.Size() == 0 {
		t.Fatal(err)
	}
	// A commit on the newer version after the activation is in the file: it is kept up to date.
	c = p.newer.Candidate(na)
	p.newer.Add(na, c, system.UserPath, F{"name": "late", "group": "read", "allowed-address": []any{"198.51.100.0/24"}})
	p.newer.MustApply(na, c)

	// The newer version's start leaves a file for another version alone.
	p.newer.Restart()
	if ok, _ := p.newer.Engine.ApplyKeepAuth(ctx); ok {
		t.Fatal("the version that wrote the file applied it")
	}
	if _, err := os.Stat(p.file); err != nil {
		t.Fatal("the newer version's start took the file away")
	}

	p.older.Restart()
	ok, err := p.older.Engine.ApplyKeepAuth(ctx)
	if !ok || err != nil {
		t.Fatalf("apply: %v %v", ok, err)
	}
	if got := userNames(p.older); got != "alice late root" && got != "alice late" {
		// root is the test's own session, not a row
		t.Fatalf("after keep-auth the older version has %q", got)
	}
	if _, err := os.Stat(p.file); !os.IsNotExist(err) {
		t.Fatal("the applied file is still there, to be applied again")
	}
	_, cfg := p.older.Engine.Running()
	var ref string
	for _, r := range cfg.Rows(system.UserPath) {
		if r.Get("name").Str() == "alice" {
			ref = r.Get("password").Str()
		}
	}
	stored, err := p.older.Engine.Secrets().Get(ref)
	if err != nil {
		t.Fatalf("alice's password on the older version: %v", err)
	}
	if !login.VerifyPassword(stored, []byte("Correct-horse-123")) || login.VerifyPassword(stored, []byte("Correct-horse-124")) {
		t.Fatal("alice's password on the older version isn't hers")
	}
	if len(cfg.Rows(system.SSHKeyPath)) != 1 || len(cfg.Rows(system.GroupPath)) != 1 {
		t.Fatalf("keys %d, groups %d", len(cfg.Rows(system.SSHKeyPath)), len(cfg.Rows(system.GroupPath)))
	}
	h, _ := p.older.Engine.History(1)
	if len(h) != 1 || h[0].Author != "system" || !strings.Contains(h[0].Message, "carried over from 1.1.0") {
		t.Fatalf("the commit: %+v", h)
	}
	if _, raised := engineAlarm(p.older.Engine, "keep-auth"); raised {
		t.Fatal("an alarm after an applied carry")
	}
}

// T-UPD-KEEPAUTH-4 (A-1882): the TOTP enrolments go with the users. A user enrolled on the newer
// version is enrolled on the older one, with the same secret; a user the older version had enrolled
// and the newer one not (reset, as for a lost phone) is not enrolled after. The controls: before the
// carry, the older version has its own.
func TestKeepAuthCarriesTOTP(t *testing.T) {
	p := keepAuthPair(t)
	boxes := map[*testbox.Box]*totpBox{}
	for _, b := range []*testbox.Box{p.older, p.newer} {
		b.Options.LoginDir = filepath.Join(b.Dir, "login")
		logins := withLogins(b)
		b.Restart()
		boxes[b] = &totpBox{Box: b, t: t, logins: logins}
	}
	root := testbox.Admin("root")
	// bob on both versions, enrolled on the older one only; alice on the newer, enrolled there.
	addUser(t, p.older, root, "bob", "full", "Battery-staple-77", "192.0.2.0/24")
	addUser(t, p.newer, root, "bob", "full", "Battery-staple-77", "192.0.2.0/24")
	addUser(t, p.newer, root, "alice", "full", "Correct-horse-123", "192.0.2.0/24")
	boxes[p.older].enrolAs("bob")
	aliceSecret := boxes[p.newer].enrolAs("alice")
	if p.older.Engine.TOTPEnrolled("alice") || !p.older.Engine.TOTPEnrolled("bob") {
		t.Fatal("the control: before the carry, the older version's enrolments are its own")
	}
	if _, err := p.newer.Engine.KeepAuth(root, "1.0.0", "fw-1.0.0", true); err != nil {
		t.Fatal(err)
	}
	if ok, err := p.older.Engine.ApplyKeepAuth(context.Background()); !ok || err != nil {
		t.Fatalf("apply: %v %v", ok, err)
	}
	if !p.older.Engine.TOTPEnrolled("alice") {
		t.Fatal("alice's enrolment wasn't carried")
	}
	if p.older.Engine.TOTPEnrolled("bob") {
		t.Fatal("bob's enrolment on the older version came back, though the newer one has none")
	}
	// The secret is alice's: a code from it is taken on the older version.
	x := boxes[p.older]
	x.secret = aliceSecret
	a := x.loginAs("alice", login.SessionRecord{User: "alice", Channel: login.ChannelSSH, From: "192.0.2.20", Method: login.MethodPassword},
		commit.SessionOptions{Via: "ssh", Source: "192.0.2.20", Auth: "password"})
	if x.Engine.SecondFactor(a.Session) == "" {
		t.Fatal("a password login of alice on the older version isn't asked for a code")
	}
	// The next step's code: the one taken at enrolment is never taken again, on either version.
	if err := x.Engine.VerifySecondFactor(a, refTOTP(aliceSecret, x.Clock.Now().Unix(), 6)); err == nil {
		t.Fatal("the code taken at enrolment on the newer version is taken again on the older one")
	}
	x.Clock.Advance(30 * time.Second) // past the wait a wrong code earns, into the next step
	a = x.loginAs("alice", login.SessionRecord{User: "alice", Channel: login.ChannelSSH, From: "192.0.2.20", Method: login.MethodPassword},
		commit.SessionOptions{Via: "ssh", Source: "192.0.2.20", Auth: "password"})
	if err := x.Engine.VerifySecondFactor(a, refTOTP(aliceSecret, x.Clock.Now().Unix(), 6)); err != nil {
		t.Fatalf("alice's code on the older version: %v", err)
	}
}

// writeDoc writes the file with a change made to its JSON.
func writeDoc(t *testing.T, file string, change func(map[string]any)) {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	change(m)
	b, _ = json.Marshal(m)
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// T-UPD-KEEPAUTH-3 (A-1882): it fails closed. A file of a newer format, a row the older version
// doesn't know, a secret it can't open, or rows of a newer config schema: each is set aside with the
// alarm, and the older version's users stand. Each case's control is the same file unchanged, which
// applies.
func TestKeepAuthFailsClosed(t *testing.T) {
	cases := map[string]func(t *testing.T, p *pair, m map[string]any){
		"a newer format": func(t *testing.T, p *pair, m map[string]any) {
			m["format"] = store.KeepAuthFormat + 1
			m["new-key"] = 1
		},
		"a field this version doesn't have": func(t *testing.T, p *pair, m map[string]any) {
			rows := m["objects"].(map[string]any)[system.UserPath].([]any)
			rows[0].(map[string]any)["fields"].(map[string]any)["favourite-colour"] = "blue"
		},
		"an object that isn't a user's": func(t *testing.T, p *pair, m map[string]any) {
			m["objects"].(map[string]any)[system.NotePath] = []any{}
		},
		"a newer config schema": func(t *testing.T, p *pair, m map[string]any) {
			m["schema-version"] = 99
		},
		"a secret sealed under another key": func(t *testing.T, p *pair, m map[string]any) {
			for ref, v := range m["secrets"].(map[string]any) {
				f := v.(map[string]any)
				ct := []byte(f["ciphertext"].(string))
				ct[3] ^= 1
				f["ciphertext"] = string(ct)
				m["secrets"].(map[string]any)[ref] = f
			}
		},
		"a secret left out": func(t *testing.T, p *pair, m map[string]any) {
			m["secrets"] = map[string]any{}
		},
		"none: the control": nil,
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			p := keepAuthPair(t)
			ctx := context.Background()
			addUser(t, p.older, p.older.Session("root"), "oldie", "full", "Battery-staple-77", "192.0.2.0/24")
			na := p.newer.Session("root")
			addUser(t, p.newer, na, "alice", "full", "Correct-horse-123", "192.0.2.0/24")
			if _, err := p.newer.Engine.KeepAuth(na, "1.0.0", "fw-1.0.0", true); err != nil {
				t.Fatal(err)
			}
			if change != nil {
				writeDoc(t, p.file, func(m map[string]any) { change(t, p, m) })
			}
			ok, err := p.older.Engine.ApplyKeepAuth(ctx)
			if change == nil {
				if !ok || err != nil || userNames(p.older) != "alice" {
					t.Fatalf("the control: %v %v, users %q", ok, err, userNames(p.older))
				}
				return
			}
			if ok || err == nil {
				t.Fatalf("applied: %v %v", ok, err)
			}
			if got := userNames(p.older); got != "oldie" {
				t.Fatalf("the older version's users are %q, not its own", got)
			}
			a, raised := engineAlarm(p.older.Engine, "keep-auth")
			if !raised || !strings.Contains(a.Detail, "this version's own users and keys stand") {
				t.Fatalf("no alarm: %+v", a)
			}
			// Found before anything is stored, not by the commit that would need it.
			if name == "a secret left out" && !strings.Contains(a.Detail, "not in the file") {
				t.Fatalf("a secret left out was found by: %s", a.Detail)
			}
			if _, err := os.Stat(p.file); !os.IsNotExist(err) {
				t.Fatal("the refused file is still where it would be tried again")
			}
			aside, _ := filepath.Glob(filepath.Join(filepath.Dir(p.file), "keep-auth.refused-*.json"))
			if len(aside) != 1 {
				t.Fatalf("set aside: %v", aside)
			}
		})
	}
}

// A file for another version is left alone; DropKeepAuth removes one. The control: a file for this
// version applies.
func TestKeepAuthForAnotherVersionAndDrop(t *testing.T) {
	p := keepAuthPair(t)
	na := p.newer.Session("root")
	addUser(t, p.newer, na, "alice", "full", "Correct-horse-123", "192.0.2.0/24")
	if _, err := p.newer.Engine.KeepAuth(na, "0.9.0", "fw-0.9.0", true); err != nil {
		t.Fatal(err)
	}
	if ok, err := p.older.Engine.ApplyKeepAuth(context.Background()); ok || err != nil {
		t.Fatalf("a file for 0.9.0 on 1.0.0: %v %v", ok, err)
	}
	if _, err := os.Stat(p.file); err != nil {
		t.Fatal("another version's file was taken away")
	}
	if !p.newer.Engine.DropKeepAuth(na) {
		t.Fatal("drop found no file")
	}
	if _, err := os.Stat(p.file); !os.IsNotExist(err) {
		t.Fatal("the dropped file is there")
	}
	if p.newer.Engine.DropKeepAuth(na) {
		t.Fatal("a second drop found a file")
	}
	// A preview writes nothing.
	if _, err := p.newer.Engine.KeepAuth(na, "1.0.0", "fw-1.0.0", false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p.file); !os.IsNotExist(err) {
		t.Fatal("a preview wrote the file")
	}
}
