package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/login"
)

// Every SSH login, by key or by password, and every refusal in either PAM stage, leaves a login
// record with the user, the source, the method and the result, for the core to audit (A-805). No password is ever in it, and a name the cache doesn't know isn't kept,
// as it can be a password typed at the name prompt. IPv4 and IPv6 sources both.
func TestPAMRecordsEveryLogin(t *testing.T) {
	pw := "Correct-Horse-7"
	dir := fixture(t, pw)
	pam := func(stage, user, rhost, password, info string) int {
		return run([]string{"pam"}, strings.NewReader(password+"\x00"), &bytes.Buffer{}, &bytes.Buffer{},
			env(map[string]string{"FLINTWALL_LOGIN_DIR": dir, "PAM_USER": user, "PAM_RHOST": rhost, "PAM_TYPE": stage,
				"PAM_SERVICE": "sshd", "SSH_AUTH_INFO_0": info}))
	}
	if pam("auth", "alice", "192.0.2.5", "Wrong-Horse-7", "") == 0 {
		t.Fatal("a wrong password")
	}
	if pam("auth", "Hunter2-typed-as-a-name", "2001:db8::5", pw, "") == 0 {
		t.Fatal("an unknown name")
	}
	// A right password leaves nothing at the auth stage: the account stage records the login.
	if pam("auth", "alice", "2001:db8::6", pw, "") != 0 {
		t.Fatal("control: the right password")
	}
	if pam("account", "alice", "2001:db8::6", "", "password\n") != 0 {
		t.Fatal("the account stage after a password")
	}
	if pam("account", "alice", "::ffff:192.0.2.7", "", "publickey "+key+"\n") != 0 {
		t.Fatal("the account stage after a key")
	}
	raw, err := os.ReadFile(filepath.Join(dir, login.LoginsFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{pw, "Wrong-Horse-7", "Hunter2"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Errorf("the login records hold %q:\n%s", secret, raw)
		}
	}
	recs, done, err := login.TakeLogins(dir)
	if err != nil {
		t.Fatal(err)
	}
	type want struct{ user, from, method, result, reason string }
	wants := []want{
		{"alice", "192.0.2.5", "password", "failed", "wrong password"},
		{"", "2001:db8::5", "password", "failed", "no such user"},
		{"alice", "2001:db8::6", "password", "success", ""},
		{"alice", "192.0.2.7", "publickey", "success", ""},
	}
	if len(recs) != len(wants) {
		t.Fatalf("%d records, want %d: %+v", len(recs), len(wants), recs)
	}
	for i, w := range wants {
		r := recs[i]
		got := want{r.User, r.From, r.Method, r.Result, r.Reason}
		if got != w || r.Channel != login.ChannelSSH || r.Time.IsZero() {
			t.Errorf("record %d: %+v, want %+v", i, r, w)
		}
	}
	if recs[3].Key != "SHA256:HutTF8TrmAD05MwyuPCnNdi8HIBIJV6RzXu4h4XSiwc" {
		t.Errorf("the key login's record doesn't name its key: %q", recs[3].Key)
	}
	if err := done(); err != nil {
		t.Fatal(err)
	}
	if again, _, _ := login.TakeLogins(dir); len(again) != 0 {
		t.Errorf("records taken twice: %+v", again)
	}
	// A refusal at the account stage is recorded too: a user whose group can't use SSH.
	if pam("account", "mallory", "192.0.2.8", "", "publickey "+key+"\n") == 0 {
		t.Fatal("an unknown user's account stage")
	}
	recs, _, _ = login.TakeLogins(dir)
	if len(recs) != 1 || recs[0].Result != "failed" || recs[0].User != "" || recs[0].Method != "publickey" || recs[0].From != "192.0.2.8" {
		t.Errorf("the account stage's refusal: %+v", recs)
	}
}

// The account stage leaves a session record under its parent, sshd's process for the connection,
// which every process of the session descends from. Here the parent is the test's: the record is
// found from this process, by alice, and not by bob (A-806).
func TestPAMLeavesASessionRecord(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("session records are found through /proc")
	}
	dir := fixture(t, "Pw-0123456789")
	code := run([]string{"pam"}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}, env(map[string]string{"FLINTWALL_LOGIN_DIR": dir,
		"PAM_USER": "alice", "PAM_RHOST": "2001:db8::9", "PAM_TYPE": "account", "PAM_SERVICE": "sshd", "SSH_AUTH_INFO_0": "publickey " + key + "\n"}))
	if code != 0 {
		t.Fatal(code)
	}
	r, ok := login.FindSessionRecord(dir, os.Getpid(), "alice")
	if !ok || r.Method != login.MethodPublicKey || r.From != "2001:db8::9" || r.PID != os.Getppid() {
		t.Fatalf("alice's session record: %+v %v", r, ok)
	}
	if _, ok := login.FindSessionRecord(dir, os.Getpid(), "bob"); ok {
		t.Error("alice's session record was found for bob")
	}
}

// The console's login program records each password tried, as the PAM helper does (A-805).
func TestConsoleRecord(t *testing.T) {
	dir := fixture(t, "Pw-0123456789")
	c, err := login.Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ok := consoleRecord(c, "alice", nil, now)
	if ok.User != "alice" || ok.Result != "success" || ok.Channel != login.ChannelConsole || ok.Method != login.MethodPassword || ok.From != "" {
		t.Errorf("a good console login: %+v", ok)
	}
	bad := consoleRecord(c, "alice", &login.Refusal{Reason: "wrong password"}, now)
	if bad.Result != "failed" || bad.Reason != "wrong password" {
		t.Errorf("a wrong password: %+v", bad)
	}
	stranger := consoleRecord(c, "S3cret-pass", errors.New("login refused: no such user"), now)
	if stranger.User != "" || stranger.Reason != "no such user" {
		t.Errorf("an unknown name was kept: %+v", stranger)
	}
}

// sshd gives the account stage no SSH_AUTH_INFO_0 it can use (it's empty there on 10.x, found in
// the lab), so the method comes from the auth stage's password mark on the same connection: a
// right password leaves it, the account stage takes it, and with none the login was by key
// (A-806). A wrong password leaves none, and a password whose mark can't be left is refused, so
// a missing mark never stands for a password that got through.
func TestAccountStageMethodFromThePasswordMark(t *testing.T) {
	// The take would wait for sshd's line to name a key login's key (A-413); there is none here.
	login.SSHLineWait = 0
	t.Cleanup(func() { login.SSHLineWait = 3 * time.Second })
	pw := "Correct-Horse-7"
	dir := fixture(t, pw)
	pam := func(stage, password string) int {
		return run([]string{"pam"}, strings.NewReader(password+"\x00"), &bytes.Buffer{}, &bytes.Buffer{},
			env(map[string]string{"FLINTWALL_LOGIN_DIR": dir, "PAM_USER": "alice", "PAM_RHOST": "2001:db8::7", "PAM_TYPE": stage, "PAM_SERVICE": "sshd"}))
	}
	method := func() string {
		recs, done, err := login.TakeLogins(dir)
		if err != nil {
			t.Fatal(err)
		}
		done()
		if len(recs) == 0 {
			return "no record"
		}
		return recs[len(recs)-1].Method
	}
	if pam("account", "") != 0 || method() != login.MethodPublicKey {
		t.Error("control: no password on the connection: not taken as a key login")
	}
	if pam("auth", pw) != 0 || pam("account", "") != 0 {
		t.Fatal("a right password")
	}
	if m := method(); m != login.MethodPassword {
		t.Errorf("a password login was recorded as %q", m)
	}
	if pam("account", "") != 0 || method() != login.MethodPublicKey {
		t.Error("the mark outlived the login it was for")
	}
	if pam("auth", "Wrong-Horse-7") == 0 || pam("account", "") != 0 || method() != login.MethodPublicKey {
		t.Error("a wrong password, then a key: not a key login")
	}
	// The mark can't be left: the right password is refused.
	os.RemoveAll(filepath.Join(dir, login.SessionsDir))
	if err := os.WriteFile(filepath.Join(dir, login.SessionsDir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if pam("auth", pw) == 0 {
		t.Error("a right password whose mark couldn't be left was let through")
	}
}
