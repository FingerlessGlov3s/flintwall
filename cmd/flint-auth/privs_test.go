package main

import "testing"

// Only rescue-shell keeps a setuid root, and it takes nothing from the environment but a sane TERM
// (A-462). The control is the same names read without the setuid view.
func TestSetuidRunsKeepLittle(t *testing.T) {
	for _, args := range [][]string{{"keys", "admin"}, {"pam"}, {"login"}, {"ctrl-alt-del"}, {"principals", "x"}, nil, {"rescue-shellx"}, {"rescue-logx"}} {
		if keepsRoot(args) {
			t.Errorf("%v keeps root", args)
		}
	}
	if !keepsRoot([]string{"rescue-shell"}) || !keepsRoot([]string{"rescue-log", "limit=5"}) {
		t.Error("rescue-shell or rescue-log doesn't keep root")
	}
	env := map[string]string{"FLINTWALL_LOGIN_DIR": "/tmp/mine", "FLINT_SOCKET": "/tmp/nothing", "TERM": "xterm-256color"}
	plain := func(k string) string { return env[k] }
	if cacheDir(plain) != "/tmp/mine" {
		t.Fatal("control: the plain environment names the directory")
	}
	view := setuidEnv(plain)
	if cacheDir(view) != "/var/lib/flintwall/login" || view("FLINT_SOCKET") != "" {
		t.Errorf("the setuid view passes the directory or socket: %q %q", cacheDir(view), view("FLINT_SOCKET"))
	}
	if view("TERM") != "xterm-256color" {
		t.Errorf("TERM: %q", view("TERM"))
	}
	env["TERM"] = "x;reboot"
	if view("TERM") != "" {
		t.Errorf("an odd TERM passed: %q", view("TERM"))
	}
}

// The setuid view passes TERM and nothing about the login: how it was made comes from its session
// record alone, so a forged SSH_CONNECTION or SSH_USER_AUTH is no use (A-806).
func TestSetuidViewPassesNothingAboutTheLogin(t *testing.T) {
	env := map[string]string{"SSH_CONNECTION": "192.0.2.9 50000 192.0.2.1 22", "SSH_USER_AUTH": "/tmp/sshauth.AbC123xyz", "TERM": "vt100"}
	view := setuidEnv(func(k string) string { return env[k] })
	if view("SSH_CONNECTION") != "" || view("SSH_USER_AUTH") != "" {
		t.Errorf("the view passes the login's facts: %q %q", view("SSH_CONNECTION"), view("SSH_USER_AUTH"))
	}
	if view("TERM") != "vt100" {
		t.Errorf("control: TERM is dropped: %q", view("TERM"))
	}
}
