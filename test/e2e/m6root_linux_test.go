//go:build linux

package e2e

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/login"
)

// T-LOGIN-6, root's SSH login (A-300), in the M6 lab: the real flintwalld, flint-auth and
// OpenSSH's sshd with PAM, over IPv4 and IPv6. Root by key is refused while root-login=no, with
// a full user's key as the control; changing root-login without confirm= is refused; with it on,
// root's key logs in to root's own shell with stdin and the real exit code, and a password never
// does, with alice's password as the control; a standing alarm says so, and each login is in the
// audit log; root's key removed or added takes effect at the next login; and with the core
// stopped, sshd and the login cache keep what the core last wrote, both ways.
//
// Runs where TestM6 does: root, FLINTWALL_BIN, and openssh-server-pam.
func TestM6RootLogin(t *testing.T) {
	l := newLab(t)
	l.setup()
	l.useLogd() // the key's fingerprint comes from sshd's log line via logd (A-413)
	c := &checker{t: t}
	t.Cleanup(func() {
		t.Logf("root login: %d passed, %d failed", c.ok, c.bad)
		if c.bad > 0 {
			t.Logf("sshd log:\n%s", tail(l.sshdLog.String(), 60))
			t.Logf("daemon log:\n%s", tail(l.dlog.String(), 40))
		}
	})
	// sshd's own penalties would start refusing a source this test is refused from on purpose,
	// which would look like a refusal of the next case. TestM6Service tests them.
	l.rootOK("/system/service/ssh set per-source-penalties=no", "/commit")

	rootKey := filepath.Join(l.work, "root_key")
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "root-lab", "-f", rootKey)
	pubData, err := os.ReadFile(rootKey + ".pub")
	must(t, err)
	pub := strings.Join(strings.Fields(string(pubData))[:2], " ")
	fp := strings.Fields(run(t, "ssh-keygen", "-l", "-f", rootKey+".pub"))[1]
	froms := []string{cli4, cli6}
	asRoot := func(from string) sshResult { return l.ssh("root", from, "key:"+rootKey, "id -u", "") }
	rootIn := func(r sshResult) bool { return r.code == 0 && strings.TrimSpace(r.out) == "0" }
	sshdConfig := func() string {
		data, _ := os.ReadFile(filepath.Join(l.work, "sshd", "sshd_config"))
		return string(data)
	}
	logins := func() int { return strings.Count(l.rootOK("audit"), "login.root") }
	// A key login is held back in the login file for up to login.SSHLineWait until sshd's
	// "Accepted publickey" line is matched (A-413), so the audit lags the login. loginsAfter polls
	// until the count reaches want, or 8 s, and returns the count; it still fails if the count is
	// wrong, too few after the wait or too many at once.
	loginsAfter := func(before, want int) int {
		deadline := time.Now().Add(8 * time.Second)
		for {
			n := logins() - before
			if n >= want || time.Now().After(deadline) {
				return n
			}
			time.Sleep(250 * time.Millisecond)
		}
	}

	// The control: a full user's key logs in, on each family.
	for _, from := range froms {
		r := l.ssh("alice", from, "key:"+l.key, "/system/identity get name", "")
		c.check("the control: alice's key from "+from, r.code == 0 && strings.TrimSpace(r.out) == "flintwall", r)
	}

	// root-login=no, as the image ships, with root's key in config: refused on each family.
	l.rootOK(`/system/user/root-key add key="`+pub+`" allowed-from=192.0.2.0/24,2001:db8:1::/48 comment=lab-root`, "/commit")
	c.check("root-login=no: sshd has PermitRootLogin no", strings.Contains(sshdConfig(), "\nPermitRootLogin no\n"), sshdConfig())
	for _, from := range froms {
		r := asRoot(from)
		c.check("root-login=no: root's key from "+from+" is refused", r.code == 255 && !strings.Contains(r.out, "0"), r)
	}
	c.check("root-login=no: no alarm", !strings.Contains(l.alarmKinds(), "root-login"), l.alarmKinds())

	// Changing it without confirm= is refused, and root stays out.
	out, err := l.root("/system/service/ssh set root-login=key", "/commit")
	c.check("root-login=key without confirm= is refused", err != nil && strings.Contains(err.Error(), "confirm"), out, err)
	c.check("the refused commit didn't reach sshd", !strings.Contains(sshdConfig(), "prohibit-password"), sshdConfig())
	r := asRoot(cli4)
	c.check("after the refused commit, root's key is still refused", r.code == 255, r)

	// On, with a confirm.
	before := logins()
	l.rootOK("/system/service/ssh set root-login=key", "/commit confirm=5m", "/confirm")
	c.check("root-login=key: sshd has PermitRootLogin prohibit-password", strings.Contains(sshdConfig(), "\nPermitRootLogin prohibit-password\n"), sshdConfig())
	for _, from := range froms {
		r := asRoot(from)
		c.check("root-login=key: root's key from "+from+" logs in to root's shell", rootIn(r), r)
	}
	r = l.ssh("root", cli4, "key:"+rootKey, "read x; echo got-$x; exit 7", "lab-line\n")
	c.check("root: stdin reaches the command, and its exit code comes back", r.code == 7 && strings.TrimSpace(r.out) == "got-lab-line", r)
	// From outside its allowed-from, the same key is refused, on each family.
	for _, from := range []string{out4, out6} {
		r := asRoot(from)
		c.check("root's key from outside its allowed-from, "+from, r.code == 255, r)
	}
	// A password never, though alice's, the control, works right then.
	r = l.ssh("alice", cli4, l.pw["alice"], "/system/identity get name", "")
	c.check("the control: alice's password", r.code == 0, r)
	for _, from := range froms {
		r := l.ssh("root", from, l.pw["alice"], "id -u", "")
		c.check("root by password from "+from+" is refused", r.code == 255 && !strings.Contains(r.out, "0"), r)
	}
	c.check("sshd never accepted a password for root", !strings.Contains(l.sshdLog.String(), "Accepted password for root"), tail(l.sshdLog.String(), 20))
	// The standing alarm, and the audit log: one login.root per login, with source and key.
	c.check("root-login=key: the alarm stands", strings.Contains(l.alarmKinds(), "root-login"), l.alarmKinds())
	n := loginsAfter(before, 3)
	time.Sleep(login.SSHLineWait + 500*time.Millisecond) // a fourth, wrongly audited, would show now
	audit := l.rootOK("audit")
	c.check("each root login is audited", n == 3 && logins()-before == 3, n, logins()-before)
	c.check("the audit names the sources, both families", strings.Contains(audit, cli4) && strings.Contains(audit, cli6), tail(audit, 30))
	c.check("the audit names the key, from sshd's Accepted publickey line (A-413)", strings.Contains(audit, "by key "+fp), fp, tail(audit, 30))
	used := strings.TrimSpace(l.rootOK(`/system/user/root-key get "` + pub + `" last-used`))
	usedAt, perr := time.ParseInLocation("2006-01-02 15:04:05", used, time.Local) // the CLI prints a time as date and time, in its own zone (the lab VMs keep UTC)
	c.check("root's key's last-used is the login's time", perr == nil && time.Since(usedAt) < 2*time.Minute && time.Since(usedAt) >= 0, used, perr)

	// The key removed: refused at the next login, no commit-confirm needed. Added again: in.
	l.rootOK("/system/user/root-key print", "/system/user/root-key remove 0", "/commit acknowledge=W-SSH-4") // the only key, with root-login=key: warned, and meant
	r = asRoot(cli6)
	c.check("root's key removed: refused at the next login", r.code == 255, r)
	l.rootOK(`/system/user/root-key add key="`+pub+`" allowed-from=192.0.2.0/24,2001:db8:1::/48 comment=lab-root`, "/commit")
	r = asRoot(cli6)
	c.check("root's key added again: in at the next login", rootIn(r), r)

	// The core stopped with it on: sshd and the cache keep it, so root still logs in, by key and
	// not by password. Each login is audited once the core is back.
	// The login just above may still be held back for sshd's line (A-413): let it be audited first,
	// or it would be counted among these.
	time.Sleep(login.SSHLineWait + 500*time.Millisecond)
	before = logins()
	l.stopDaemon()
	for _, from := range froms {
		r := asRoot(from)
		c.check("core down, root-login=key: root's key from "+from, rootIn(r), r)
	}
	r = l.ssh("root", cli4, l.pw["alice"], "id -u", "")
	c.check("core down, root-login=key: root by password is refused", r.code == 255, r)
	l.start()
	c.check("logins made with the core down are audited once it's back", loginsAfter(before, 2) == 2, logins()-before)

	// Off, with a confirm: root is out and the alarm clears.
	out, err = l.root("/system/service/ssh set root-login=no", "/commit")
	c.check("root-login=no without confirm= is refused", err != nil && strings.Contains(err.Error(), "confirm"), out, err)
	l.rootOK("/system/service/ssh set root-login=no", "/commit confirm=5m", "/confirm")
	for _, from := range froms {
		r := asRoot(from)
		c.check("root-login back to no: root's key from "+from+" is refused", r.code == 255, r)
	}
	c.check("root-login back to no: the alarm is cleared", !strings.Contains(l.alarmKinds(), "root-login"), l.alarmKinds())
	r = l.ssh("alice", cli6, "key:"+l.key, "/system/identity get name", "")
	c.check("the control: alice's key still works", r.code == 0, r)

	// The core stopped with it off: still off, with alice's key as the control.
	l.stopDaemon()
	r = asRoot(cli4)
	c.check("core down, root-login=no: root's key is refused", r.code == 255, r)
	r = l.ssh("alice", cli4, "key:"+l.key, "/system/identity get name", "")
	c.check("core down: the control, alice's key, logs in and the CLI says the core isn't answering", r.code == 1 && strings.Contains(r.stderr, "isn't answering"), r)
	l.start()
}

// alarmKinds lists the alarms' kinds, from the API on the box's own socket, as root.
func (l *lab) alarmKinds() string {
	cl := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", "/run/flintwall/api.sock")
	}}}
	resp, err := cl.Get("http://flintwall/rest/alarm")
	if err != nil {
		return "error: " + err.Error()
	}
	defer resp.Body.Close()
	var doc struct {
		Alarms []struct {
			Kind string `json:"kind"`
		} `json:"alarms"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return "error: " + err.Error()
	}
	var kinds []string
	for _, a := range doc.Alarms {
		kinds = append(kinds, a.Kind)
	}
	return strings.Join(kinds, ",")
}
