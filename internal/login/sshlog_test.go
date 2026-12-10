package login

import (
	"testing"
	"time"
)

const logFP = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"

// sshd's own line is read for a login by key, from either family, and for a certificate too; a
// password login, a fingerprint of another kind and a pid that can't be sshd's are not one.
func TestParseAccepted(t *testing.T) {
	for _, c := range []struct {
		name, line string
		pid        int
		ok         bool
		from       string
	}{
		{"IPv4 key", "Accepted publickey for root from 192.0.2.7 port 50000 ssh2: ED25519 " + logFP, 500, true, "192.0.2.7"},
		{"IPv6 key", "Accepted publickey for alice from 2001:db8::7 port 50000 ssh2: RSA " + logFP, 500, true, "2001:db8::7"},
		{"certificate", "Accepted publickey for alice from 192.0.2.7 port 1 ssh2: ED25519-CERT " + logFP + " ID bob (serial 0) CA ED25519 " + logFP, 500, true, "192.0.2.7"},
		{"password", "Accepted password for root from 192.0.2.7 port 50000 ssh2", 500, false, ""},
		{"an MD5 fingerprint", "Accepted publickey for root from 192.0.2.7 port 50000 ssh2: RSA MD5:00:11", 500, false, ""},
		{"text that only contains it", "x Accepted publickey for root from 192.0.2.7 port 50000 ssh2: ED25519 " + logFP, 500, false, ""},
		{"pid 1", "Accepted publickey for root from 192.0.2.7 port 50000 ssh2: ED25519 " + logFP, 1, false, ""},
	} {
		a, ok := ParseAccepted(c.pid, c.line)
		if ok != c.ok || (ok && (a.Key != logFP || a.From != c.from || a.PID != c.pid)) {
			t.Errorf("%s: %+v %v", c.name, a, ok)
		}
	}
}

// The key sshd's line names reaches what the helpers couldn't fill: the key's last use, the
// session record, and the audit of a root login and of a user's, found by the connection's pid. A
// login the line doesn't name stays without a key, so no key is invented; so does one whose pid was
// used again later, or by another user. A short session's process may be gone when the line is
// read, and its login still gets the key.
func TestAcceptedLineFillsTheLoginsKey(t *testing.T) {
	dir := t.TempDir()
	procs := procTable{1: {0, 1}, 500: {1, 111}, 600: {1, 222}}
	t0 := time.Date(2026, 11, 14, 9, 0, 0, 0, time.UTC)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(writeSessionRecord(dir, 500, SessionRecord{Time: t0, User: "alice", Channel: ChannelSSH, Method: MethodPublicKey}, procs.info))
	must(RecordLogin(dir, LoginRecord{Time: t0, User: "alice", Channel: ChannelSSH, Method: MethodPublicKey, Result: "success", PID: 500}))
	must(RecordRootLogin(dir, RootLogin{Time: t0, From: "192.0.2.7", PID: 600}))  // line arrives, process alive
	must(RecordRootLogin(dir, RootLogin{Time: t0, From: "192.0.2.8", PID: 4242})) // line arrives, process gone
	must(RecordRootLogin(dir, RootLogin{Time: t0, From: "192.0.2.9", PID: 700}))  // no line (control)
	must(RecordRootLogin(dir, RootLogin{Time: t0.Add(time.Hour), PID: 4242}))     // the pid used again an hour later
	must(RecordRootLogin(dir, RootLogin{Time: t0, From: "192.0.2.10", PID: 800})) // the line names another user
	must(noteAccepted(dir, Accepted{User: "alice", From: "192.0.2.7", Key: logFP, PID: 500}, t0.Add(time.Second), procs.info))
	must(noteAccepted(dir, Accepted{User: "root", Key: logFP, PID: 600}, t0.Add(time.Second), procs.info))
	must(noteAccepted(dir, Accepted{User: "root", Key: logFP, PID: 4242}, t0.Add(time.Second), procs.info))
	must(noteAccepted(dir, Accepted{User: "alice", Key: logFP, PID: 800}, t0.Add(time.Second), procs.info))

	if got, ok := findSessionRecord(dir, 500, "alice", procs.info); !ok || got.Key != logFP {
		t.Errorf("the session record: %+v %v", got, ok)
	}
	roots, _, err := TakeRootLogins(dir)
	must(err)
	if len(roots) != 5 {
		t.Fatalf("root logins: %+v", roots)
	}
	for i, want := range []string{logFP, logFP, "", "", ""} {
		if roots[i].Key != want {
			t.Errorf("root login %d (%s): key %q, want %q", i, roots[i].From, roots[i].Key, want)
		}
	}
	logins, _, err := TakeLogins(dir)
	must(err)
	if len(logins) != 1 || logins[0].Key != logFP {
		t.Errorf("logins: %+v", logins)
	}
	st, err := ReadState(dir)
	must(err)
	if !st.KeyUsed[logFP].Equal(t0.Add(time.Second)) {
		t.Errorf("the key's last use: %v", st.KeyUsed)
	}
}

// A login by key whose line hasn't been read yet is held back for the next take, not audited
// without its key; once the line is read it is taken with the key, and a login of the same age
// that needs no key (a console's, with no pid) isn't held. Past the wait it is taken as it is.
func TestLoginByKeyWaitsForSSHDsLine(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	procs := procTable{1: {0, 1}, 600: {1, 222}}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(RecordRootLogin(dir, RootLogin{Time: now, From: "2001:db8::7", PID: 600}))
	must(RecordRootLogin(dir, RootLogin{Time: now, From: "192.0.2.7"})) // no pid: nothing to wait for
	must(RecordRootLogin(dir, RootLogin{Time: now.Add(-time.Minute), From: "192.0.2.8", PID: 601}))
	got, done, err := TakeRootLogins(dir)
	must(err)
	must(done())
	if len(got) != 2 || got[0].From != "192.0.2.7" || got[1].From != "192.0.2.8" {
		t.Fatalf("first take: %+v", got)
	}
	must(noteAccepted(dir, Accepted{User: "root", Key: logFP, PID: 600}, now, procs.info))
	got, done, err = TakeRootLogins(dir)
	must(err)
	must(done())
	if len(got) != 1 || got[0].From != "2001:db8::7" || got[0].Key != logFP {
		t.Fatalf("second take: %+v", got)
	}
	if got, _, _ := TakeRootLogins(dir); len(got) != 0 {
		t.Errorf("taken twice: %+v", got)
	}
}

// A watcher that starts with no position reads sshd's old lines first. An old "Accepted publickey"
// line whose pid, user and process all match a newer session's record, which has no key yet, must not
// put its key on that record. Control: the line for the new login, within the slack, does.
func TestOldAcceptedLineDoesNotKeyANewerSession(t *testing.T) {
	dir := t.TempDir()
	procs := procTable{1: {0, 1}, 500: {1, 111}}
	t0 := time.Date(2026, 11, 14, 9, 0, 0, 0, time.UTC)
	const oldFP = "SHA256:ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"
	if err := writeSessionRecord(dir, 500, SessionRecord{Time: t0, User: "alice", Channel: ChannelSSH, Method: MethodPublicKey}, procs.info); err != nil {
		t.Fatal(err)
	}
	if err := noteAccepted(dir, Accepted{User: "alice", Key: oldFP, PID: 500}, t0.Add(-20*time.Minute), procs.info); err != nil {
		t.Fatal(err)
	}
	if got, ok := findSessionRecord(dir, 500, "alice", procs.info); !ok || got.Key != "" {
		t.Fatalf("an old line keyed the newer session: %+v %v", got, ok)
	}
	if err := noteAccepted(dir, Accepted{User: "alice", Key: logFP, PID: 500}, t0.Add(time.Second), procs.info); err != nil {
		t.Fatal(err)
	}
	if got, ok := findSessionRecord(dir, 500, "alice", procs.info); !ok || got.Key != logFP {
		t.Errorf("control: the line for this login did not key it: %+v %v", got, ok)
	}
}
