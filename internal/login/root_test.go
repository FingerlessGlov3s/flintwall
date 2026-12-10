package login

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func keyOf(line string) string { return strings.Join(strings.Fields(line)[:2], " ") }

// writeRoot rewrites the fixture's cache with root's section, or without it, as the core does
// for root-login=key and no, and reopens it from disk as a helper would.
func (f *fixture) writeRoot(root *Root) {
	f.t.Helper()
	users := f.cache.Users
	users.Root = root
	if err := Write(f.dir, users, *f.cache.Secrets, -1); err != nil {
		f.t.Fatal(err)
	}
	c, err := Open(f.dir, true)
	if err != nil {
		f.t.Fatal(err)
	}
	f.cache = c
}

// Root's keys reach sshd only while root-login=key, each from its own allowed-from, with a
// terminal allowed. alice's key lines are the control: they're there throughout.
func TestRootKeyLines(t *testing.T) {
	f := newFixture(t, Lockout{Threshold: 3, Window: time.Minute, Duration: time.Minute, IPv6Prefix: 64})
	ec := keyOf(ecKey)
	if l := f.cache.KeyLines(RootUser, "192.0.2.10", f.now); len(l) != 0 {
		t.Fatalf("root-login=no: root gets %v", l)
	}
	if l := f.cache.KeyLines("alice", "192.0.2.10", f.now); len(l) == 0 {
		t.Fatal("root-login=no: alice, the control, gets none either")
	}
	f.writeRoot(&Root{Keys: []Key{
		{Key: ec, Fingerprint: ecFP, AllowedFrom: []string{"203.0.113.0/24", "2001:db8:9::/48"}},
		{Key: keyOf(rsaKey), Fingerprint: rsaFP, AllowedFrom: []string{"203.0.113.0/24"}, Disabled: true},
		{Key: keyOf(edKey), Fingerprint: edFP, AllowedFrom: []string{"203.0.113.7/32"}, Expires: f.now.Add(-time.Minute)},
	}})
	want := `restrict,pty,from="2001:db8:9::/48,203.0.113.0/24" ` + ec
	for _, src := range []string{"203.0.113.10", "2001:db8:9::10"} {
		if l := f.cache.KeyLines(RootUser, src, f.now); strings.Join(l, "\n") != want {
			t.Errorf("root-login=key from %s: got %q, want %q", src, l, want)
		}
	}
	if l := f.cache.KeyLines("alice", "192.0.2.10", f.now); len(l) != 2 {
		t.Errorf("alice's keys changed with root's: %v", l)
	}
	if p := f.cache.PrincipalLines(RootUser, "203.0.113.10", f.now); len(p) != 0 {
		t.Errorf("a certificate could log in as root: %v", p)
	}
	// A key with no allowed-from has nowhere to log in from, rather than everywhere.
	f.writeRoot(&Root{Keys: []Key{{Key: ec, Fingerprint: ecFP}}})
	if l := f.cache.KeyLines(RootUser, "203.0.113.10", f.now); len(l) != 0 {
		t.Errorf("a root key with no allowed-from: %v", l)
	}
	// Off again: nothing, at once.
	f.writeRoot(nil)
	if l := f.cache.KeyLines(RootUser, "203.0.113.10", f.now); len(l) != 0 {
		t.Errorf("root-login back to no: %v", l)
	}
}

// Root never logs in by password, on any channel, and a try isn't counted: it can't lock
// root's key out. alice's wrong passwords, the control, are counted and do lock her out.
func TestRootPasswordNever(t *testing.T) {
	f := newFixture(t, Lockout{Threshold: 2, Window: time.Hour, Duration: time.Hour, IPv6Prefix: 64})
	// Even a cache that somehow held a hash for root, matching the password tried, lets no
	// password in for root.
	f.cache.Secrets.Hashes[RootUser] = f.cache.Secrets.Hashes["alice"]
	f.writeRoot(&Root{Keys: []Key{{Key: keyOf(edKey), Fingerprint: edFP, AllowedFrom: []string{"192.0.2.0/24", "2001:db8:1::/48"}}}})
	for _, src := range []string{"192.0.2.10", "2001:db8:1::10"} {
		for i := 0; i < 3; i++ {
			for _, ch := range []string{ChannelSSH, ChannelConsole} {
				if err := f.try(RootUser, f.pw, src, ch); !refused(err) {
					t.Fatalf("root by password from %s on %s: %v", src, ch, err)
				}
			}
		}
		if l := f.cache.KeyLines(RootUser, src, f.now); len(l) != 1 {
			t.Errorf("root's key from %s after password tries: %v", src, l)
		}
	}
	f.try("alice", "wrong", "192.0.2.10", ChannelSSH)
	f.try("alice", "wrong", "192.0.2.10", ChannelSSH)
	if l := f.cache.KeyLines("alice", "192.0.2.10", f.now); len(l) != 0 {
		t.Errorf("the control: alice's failures didn't lock her keys: %v", l)
	}
	s, _ := ReadState(f.dir)
	for k := range s.Failures {
		if u, _ := SplitLockKey(k); u == RootUser {
			t.Errorf("a root password try was counted: %s", k)
		}
	}
}

func TestRootAccount(t *testing.T) {
	f := newFixture(t, Lockout{})
	if err := f.cache.RootAccount(ChannelSSH); !refused(err) {
		t.Errorf("root-login=no: the account stage let root in: %v", err)
	}
	f.writeRoot(&Root{Keys: []Key{}})
	if err := f.cache.RootAccount(ChannelSSH); err != nil {
		t.Errorf("root-login=key: %v", err)
	}
	if err := f.cache.RootAccount(ChannelConsole); !refused(err) {
		t.Errorf("root on the console: %v", err)
	}
}

// The fingerprint comes from SSH_AUTH_INFO_0 as sshd writes it, checked against ssh-keygen's.
func TestAuthInfoKey(t *testing.T) {
	for info, want := range map[string]string{
		"publickey " + keyOf(edKey) + "\n":    edFP,
		"password\npublickey " + keyOf(ecKey): ecFP,
		"password\n":                          "",
		"":                                    "",
		"publickey ssh-ed25519 not-base64-at-all\n":        "",
		"keyboard-interactive\npublickey " + keyOf(rsaKey): rsaFP,
	} {
		if got := AuthInfoKey(info); got != want {
			t.Errorf("%q: got %q, want %q", info, got, want)
		}
	}
}

// Each root login is recorded, and a take gets each exactly once, with a crash between the
// take and done giving it again rather than losing it. Logins recorded during a take go to
// the next one.
func TestRootLoginRecords(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	if got, done, err := TakeRootLogins(dir); err != nil || len(got) != 0 || done() != nil {
		t.Fatalf("nothing recorded: %v %v", got, err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(RecordRootLogin(dir, RootLogin{Time: t0, From: "203.0.113.10", Key: edFP}))
	must(RecordRootLogin(dir, RootLogin{Time: t0.Add(time.Second), From: "2001:db8:9::10"}))
	got, _, err := TakeRootLogins(dir)
	must(err)
	if len(got) != 2 || got[0].From != "203.0.113.10" || got[0].Key != edFP || got[1].From != "2001:db8:9::10" {
		t.Fatalf("first take: %+v", got)
	}
	// No done: as if the core crashed before the audit log had them. One more login meanwhile.
	must(RecordRootLogin(dir, RootLogin{Time: t0.Add(2 * time.Second), From: "203.0.113.11"}))
	again, done, err := TakeRootLogins(dir)
	must(err)
	if len(again) != 2 || again[0].From != "203.0.113.10" {
		t.Fatalf("after a crash, the same two again: %+v", again)
	}
	must(done())
	third, done, err := TakeRootLogins(dir)
	must(err)
	if len(third) != 1 || third[0].From != "203.0.113.11" {
		t.Fatalf("the login made in between: %+v", third)
	}
	must(done())
	if got, _, _ := TakeRootLogins(dir); len(got) != 0 {
		t.Fatalf("taken twice: %+v", got)
	}
	// The key is recorded as used, and root's last login kept.
	s, err := ReadState(dir)
	must(err)
	if !s.KeyUsed[edFP].Equal(t0) || s.LastLogin[RootUser].From != "203.0.113.11" {
		t.Errorf("state: %+v %+v", s.KeyUsed, s.LastLogin[RootUser])
	}
	// A line that doesn't parse reaches the caller as it is.
	must(os.WriteFile(filepath.Join(dir, RootLoginsFile), []byte("{not json\n"), 0o600))
	bad, _, err := TakeRootLogins(dir)
	must(err)
	if len(bad) != 1 || bad[0].Bad != "{not json" {
		t.Errorf("a bad line: %+v", bad)
	}
}

// If the record can't be written, the caller hears so, which is what refuses the login.
func TestRootLoginRecordFails(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, RootLoginsFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RecordRootLogin(dir, RootLogin{Time: time.Now(), From: "203.0.113.10"}); err == nil {
		t.Fatal("a record that can't be written was reported as written")
	}
	if err := RecordRootLogin(t.TempDir(), RootLogin{Time: time.Now(), From: "203.0.113.10"}); err != nil {
		t.Fatalf("the control, a writable directory: %v", err)
	}
}

// A box whose core has never written a login cache has no login directory. Taking records there
// finds none, without an error and without creating it. The control is a record in a directory
// that exists, which is found.
func TestRootLoginRecordsNoDirectory(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "login")
	got, done, err := TakeRootLogins(missing)
	if err != nil || len(got) != 0 || done() != nil {
		t.Fatalf("missing directory: %v, %v", got, err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("taking records made the directory: %v", err)
	}
	present := t.TempDir()
	if err := RecordRootLogin(present, RootLogin{Time: time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC), From: "2001:db8:9::10"}); err != nil {
		t.Fatal(err)
	}
	if got, _, err := TakeRootLogins(present); err != nil || len(got) != 1 {
		t.Fatalf("control: %v, %v", got, err)
	}
}
