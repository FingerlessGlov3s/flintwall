package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/login"
)

// T-UPD-KEEPAUTH-7 (A-1940, KEEPAUTH-WINDOW-1): while logins are held at start for a keep-auth carry,
// every way in through the helpers is refused: a user's keys and principals, root's keys, a password
// over SSH, the account stage after a key, and the console, over IPv4 and IPv6, each saying why. The
// controls are the same calls with the hold lifted, which let the same users in, and a hold run out,
// which lets them in and says so.
func TestLoginsHeldForKeepAuth(t *testing.T) {
	pw := "Pw-0123456789"
	dir := fixture(t, pw)
	c, err := login.Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	c.Users.Root = &login.Root{Keys: []login.Key{{Key: key, AllowedFrom: []string{"203.0.113.0/24", "2001:db8:9::/48"}}}}
	if err := login.Write(dir, c.Users, *c.Secrets, -1); err != nil {
		t.Fatal(err)
	}
	hold := filepath.Join(t.TempDir(), "login-hold")
	clock := 50.0
	old := login.BootClock
	login.BootClock = func() (float64, error) { return clock, nil }
	t.Cleanup(func() { login.BootClock = old })
	base := map[string]string{"FLINTWALL_LOGIN_DIR": dir, "FLINTWALL_LOGIN_HOLD": hold}
	with := func(m map[string]string) func(string) string {
		all := map[string]string{}
		for k, v := range base {
			all[k] = v
		}
		for k, v := range m {
			all[k] = v
		}
		return env(all)
	}
	keys := func(user, client string) (int, string, string) {
		var out, errb bytes.Buffer
		code := run([]string{"keys", user, client + " 50000 192.0.2.1 22"}, nil, &out, &errb, with(nil))
		return code, out.String(), errb.String()
	}
	principals := func(user, client string) (int, string) {
		var out bytes.Buffer
		code := run([]string{"principals", user, client + " 50000 192.0.2.1 22"}, nil, &out, &bytes.Buffer{}, with(nil))
		return code, out.String()
	}
	password := func(rhost string) (int, string) {
		var errb bytes.Buffer
		code := run([]string{"pam"}, strings.NewReader(pw+"\x00"), &bytes.Buffer{}, &errb,
			with(map[string]string{"PAM_USER": "alice", "PAM_RHOST": rhost, "PAM_TYPE": "auth", "PAM_SERVICE": "sshd"}))
		return code, errb.String()
	}
	account := func(user, rhost string) int {
		return run([]string{"pam"}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{},
			with(map[string]string{"PAM_USER": user, "PAM_RHOST": rhost, "PAM_TYPE": "account", "PAM_SERVICE": "sshd", "SSH_AUTH_INFO_0": "publickey " + key + "\n"}))
	}
	console := func() (bool, string, login.LoginRecord) {
		var out, errb bytes.Buffer
		rec, held := heldConsoleLogin(c, "alice", with(nil), time.Now(), &out, &errb)
		return held, out.String(), rec
	}

	// Held: the boot's line, a deadline 70 s on.
	if err := os.WriteFile(hold, []byte("until=120\nset-by=boot\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{"192.0.2.5", "2001:db8::5"} {
		if code, out, msg := keys("alice", src); code == 0 || out != "" || !strings.Contains(msg, "held") {
			t.Errorf("held, alice's keys from %s: %d %q %q", src, code, out, msg)
		}
		if code, out := principals("alice", src); code == 0 || out != "" {
			t.Errorf("held, alice's principals from %s: %d %q", src, code, out)
		}
		if code, msg := password(src); code == 0 || !strings.Contains(msg, "held") {
			t.Errorf("held, alice's password from %s: %d %q", src, code, msg)
		}
		if code := account("alice", src); code == 0 {
			t.Errorf("held, the account stage let alice in from %s", src)
		}
	}
	for _, src := range []string{"203.0.113.10", "2001:db8:9::10"} {
		if code, out, _ := keys("root", src); code == 0 || out != "" {
			t.Errorf("held, root's keys from %s: %d %q", src, code, out)
		}
		if code := account("root", src); code == 0 {
			t.Errorf("held, the account stage let root in from %s", src)
		}
	}
	if held, out, rec := console(); !held || !strings.Contains(out, "held") || rec.Result != "failed" || rec.Reason != login.HoldRefusal {
		t.Errorf("held, the console: %v %q %+v", held, out, rec)
	}
	// A name the cache hasn't got, as the other version's users may be in it during the hold: the record
	// still gives the hold's reason, not "no such user", on SSH and at the console.
	if _, done, err := login.TakeLogins(dir); err != nil {
		t.Fatal(err)
	} else {
		done()
	}
	run([]string{"pam"}, strings.NewReader(pw+"\x00"), &bytes.Buffer{}, &bytes.Buffer{},
		with(map[string]string{"PAM_USER": "keeper", "PAM_RHOST": "2001:db8::5", "PAM_TYPE": "auth", "PAM_SERVICE": "sshd"}))
	recs, done, err := login.TakeLogins(dir)
	if err != nil || len(recs) != 1 || recs[0].Reason != login.HoldRefusal || recs[0].Result != "failed" {
		t.Errorf("held, the record of a name the cache hasn't got: %+v %v", recs, err)
	}
	done()
	if rec, _ := heldConsoleLogin(c, "keeper", with(nil), time.Now(), &bytes.Buffer{}, &bytes.Buffer{}); rec.Reason != login.HoldRefusal {
		t.Errorf("held, the console's record of a name the cache hasn't got: %+v", rec)
	}

	// Lifted: the same calls let the same users in, the controls.
	if _, err := login.LiftHold(hold, login.BootClock); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{"192.0.2.5", "2001:db8::5"} {
		if code, out, msg := keys("alice", src); code != 0 || !strings.Contains(out, key) || msg != "" {
			t.Errorf("lifted, alice's keys from %s: %d %q %q", src, code, out, msg)
		}
		if code, msg := password(src); code != 0 {
			t.Errorf("lifted, alice's password from %s: %d %q", src, code, msg)
		}
	}
	for _, src := range []string{"203.0.113.10", "2001:db8:9::10"} {
		if code, out, _ := keys("root", src); code != 0 || !strings.Contains(out, key) {
			t.Errorf("lifted, root's keys from %s: %d %q", src, code, out)
		}
	}
	if held, _, _ := console(); held {
		t.Error("lifted, the console is still held")
	}

	// Run out: logins go on, and each says the hold ran out.
	if err := os.WriteFile(hold, []byte("until=40\nset-by=boot\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, msg := keys("alice", "2001:db8::5"); code != 0 || !strings.Contains(out, key) || !strings.Contains(msg, "ran out") {
		t.Errorf("run out, alice's keys: %d %q %q", code, out, msg)
	}
	if held, _, _ := console(); held {
		t.Error("run out, the console is held")
	}
}
