package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/login"
)

const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHEA3bwEl9oOQz+bI/W3p7I+ERfwXwCWSvIy7Ed60/YI"

func fixture(t *testing.T, pw string) string {
	dir := t.TempDir()
	h, err := login.HashPassword([]byte(pw))
	if err != nil {
		t.Fatal(err)
	}
	users := login.Users{Settings: login.Lockout{Threshold: 3, Window: 60e9, Duration: 60e9, IPv6Prefix: 64}, Users: []login.User{
		{Name: "alice", UID: 2000, Group: "full", Allowed: []string{"192.0.2.0/24", "2001:db8::/32"}, Channels: []string{"console", "ssh"},
			Principals: []string{"alice"}, HasPass: true, Keys: []login.Key{{Key: key}}},
	}}
	if err := login.Write(dir, users, login.Secrets{Hashes: map[string]string{"alice": string(h)}}, -1); err != nil {
		t.Fatal(err)
	}
	return dir
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// pam_exec writes the password NUL-terminated on stdin, with the user and source in the
// environment.
func TestPAM(t *testing.T) {
	pw := "Correct-Horse-7"
	dir := fixture(t, pw)
	try := func(password, rhost string) int {
		var errb bytes.Buffer
		return run([]string{"pam"}, strings.NewReader(password+"\x00"), &bytes.Buffer{}, &errb,
			env(map[string]string{"FLINTWALL_LOGIN_DIR": dir, "PAM_USER": "alice", "PAM_RHOST": rhost, "PAM_TYPE": "auth", "PAM_SERVICE": "sshd"}))
	}
	if code := try(pw, "192.0.2.5"); code != 0 {
		t.Fatalf("the right password: %d", code)
	}
	if code := try(pw+"x", "192.0.2.5"); code == 0 {
		t.Fatal("a wrong password")
	}
	if code := try(pw, "2001:db8::5"); code != 0 {
		t.Fatalf("IPv6: %d", code)
	}
	if code := try(pw, "203.0.113.5"); code == 0 {
		t.Fatal("from outside allowed-address")
	}
	acct := run([]string{"pam"}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{},
		env(map[string]string{"FLINTWALL_LOGIN_DIR": dir, "PAM_USER": "mallory", "PAM_TYPE": "account"}))
	if acct == 0 {
		t.Fatal("the account stage let an unknown user in")
	}
}

// The account stage, which sshd runs after a key as well as a password, holds a locked-out user
// from that source, so a key can't get past a lockout the keys helper missed. Another source, and
// the console, whose lockouts never apply, are the controls.
func TestAccountStageHoldsALockout(t *testing.T) {
	pw := "Correct-Horse-7"
	dir := fixture(t, pw)
	pam := func(stage, service, rhost, password string) int {
		return run([]string{"pam"}, strings.NewReader(password+"\x00"), &bytes.Buffer{}, &bytes.Buffer{},
			env(map[string]string{"FLINTWALL_LOGIN_DIR": dir, "PAM_USER": "alice", "PAM_RHOST": rhost, "PAM_TYPE": stage, "PAM_SERVICE": service}))
	}
	for _, src := range []string{"192.0.2.5", "2001:db8::5"} {
		if code := pam("account", "sshd", src, ""); code != 0 {
			t.Fatalf("control, before any failure, from %s: %d", src, code)
		}
		for i := 0; i < 3; i++ {
			pam("auth", "sshd", src, "wrong")
		}
		if code := pam("auth", "sshd", src, pw); code == 0 {
			t.Fatalf("control: the right password isn't locked out from %s", src)
		}
		if code := pam("account", "sshd", src, ""); code == 0 {
			t.Errorf("a key login's account stage let alice in from %s, locked out", src)
		}
	}
	if code := pam("account", "sshd", "192.0.2.6", ""); code != 0 {
		t.Errorf("another IPv4 address is held: %d", code)
	}
	if code := pam("account", "sshd", "2001:db8:0:1::5", ""); code != 0 {
		t.Errorf("another /64 is held: %d", code)
	}
	if code := pam("account", "login", "", ""); code != 0 {
		t.Errorf("the console is held: %d", code)
	}
}

func TestKeys(t *testing.T) {
	dir := fixture(t, "Pw-0123456789")
	var out bytes.Buffer
	if code := run([]string{"keys", "alice", "192.0.2.5", "50000", "192.0.2.1", "22"}, nil, &out, &bytes.Buffer{},
		env(map[string]string{"FLINTWALL_LOGIN_DIR": dir})); code != 0 {
		t.Fatal(code)
	}
	if out.String() != `restrict,pty,from="192.0.2.0/24,2001:db8::/32" `+key+"\n" {
		t.Fatalf("%q", out.String())
	}
	// As sshd really passes %C: one argument, the four values in it.
	out.Reset()
	if code := run([]string{"keys", "alice", "2001:db8::5 50000 2001:db8::1 22"}, nil, &out, &bytes.Buffer{},
		env(map[string]string{"FLINTWALL_LOGIN_DIR": dir})); code != 0 || !strings.Contains(out.String(), key) {
		t.Fatalf("%%C as one argument: %d %q", code, out.String())
	}
	out.Reset()
	run([]string{"keys", "nobody"}, nil, &out, &bytes.Buffer{}, env(map[string]string{"FLINTWALL_LOGIN_DIR": dir}))
	if out.Len() != 0 {
		t.Fatalf("an unknown user: %q", out.String())
	}
	if code := run([]string{"keys", "alice"}, nil, &out, &bytes.Buffer{}, env(map[string]string{"FLINTWALL_LOGIN_DIR": dir + "/missing"})); code == 0 {
		t.Fatal("no cache, and it didn't fail")
	}
}

// Root through the helpers as sshd and pam_exec call them (A-300): with root-login=no, no key
// lines and no account; with it on, its key from its allowed-from, the account stage passing
// only once the login is recorded, and a password refused whatever. alice's key is the control.
func TestRoot(t *testing.T) {
	dir := fixture(t, "Pw-0123456789")
	e := env(map[string]string{"FLINTWALL_LOGIN_DIR": dir})
	keys := func(user, client string) string {
		var out bytes.Buffer
		if code := run([]string{"keys", user, client + " 50000 203.0.113.1 22"}, nil, &out, &bytes.Buffer{}, e); code != 0 {
			t.Fatalf("keys %s: %d", user, code)
		}
		return out.String()
	}
	account := func(rhost, info string) (int, string) {
		var errb bytes.Buffer
		code := run([]string{"pam"}, strings.NewReader(""), &bytes.Buffer{}, &errb, env(map[string]string{"FLINTWALL_LOGIN_DIR": dir,
			"PAM_USER": "root", "PAM_RHOST": rhost, "PAM_TYPE": "account", "PAM_SERVICE": "sshd", "SSH_AUTH_INFO_0": info}))
		return code, errb.String()
	}
	password := func(rhost string) int {
		return run([]string{"pam"}, strings.NewReader("Pw-0123456789\x00"), &bytes.Buffer{}, &bytes.Buffer{}, env(map[string]string{"FLINTWALL_LOGIN_DIR": dir,
			"PAM_USER": "root", "PAM_RHOST": rhost, "PAM_TYPE": "auth", "PAM_SERVICE": "sshd"}))
	}
	if out := keys("root", "203.0.113.10"); out != "" {
		t.Fatalf("root-login=no: %q", out)
	}
	if out := keys("alice", "192.0.2.5"); !strings.Contains(out, key) {
		t.Fatalf("the control, alice's key: %q", out)
	}
	if code, _ := account("203.0.113.10", "publickey "+key+"\n"); code == 0 {
		t.Fatal("root-login=no: the account stage let root in")
	}

	c, err := login.Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	c.Users.Root = &login.Root{Keys: []login.Key{{Key: key, AllowedFrom: []string{"203.0.113.0/24", "2001:db8:9::/48"}}}}
	if err := login.Write(dir, c.Users, *c.Secrets, -1); err != nil {
		t.Fatal(err)
	}
	for _, from := range []string{"203.0.113.10", "2001:db8:9::10"} {
		if out := keys("root", from); out != `restrict,pty,from="2001:db8:9::/48,203.0.113.0/24" `+key+"\n" {
			t.Errorf("root-login=key from %s: %q", from, out)
		}
	}
	if code := password("203.0.113.10"); code == 0 {
		t.Error("root by password, with root-login=key")
	}
	code, msg := account("2001:db8:9::10", "publickey "+key+"\n")
	if code != 0 {
		t.Fatalf("root-login=key: the account stage: %d %s", code, msg)
	}
	// The fingerprint is ssh-keygen -l's for this key, not this package's.
	recs, done, err := login.TakeRootLogins(dir)
	if err != nil || len(recs) != 1 || recs[0].From != "2001:db8:9::10" || recs[0].Key != "SHA256:HutTF8TrmAD05MwyuPCnNdi8HIBIJV6RzXu4h4XSiwc" {
		t.Fatalf("the login's record: %+v %v", recs, err)
	}
	if err := done(); err != nil {
		t.Fatal(err)
	}
	// The record can't be written: the login is refused, not let in unrecorded.
	if err := os.Mkdir(filepath.Join(dir, login.RootLoginsFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if code, _ := account("203.0.113.10", ""); code == 0 {
		t.Error("a root login that couldn't be recorded was let in")
	}
}
