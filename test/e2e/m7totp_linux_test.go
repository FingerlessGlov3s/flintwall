//go:build linux

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// oath is oathtool's code for a time, which is a second implementation of RFC 6238 from outside
// this repository: the product is checked against it, not against itself.
func oath(t *testing.T, secret, now string) string {
	t.Helper()
	args := []string{"--totp", "-b"}
	if now != "" {
		args = append(args, "--now", now)
	}
	out, err := exec.Command("oathtool", append(args, secret)...).Output()
	if err != nil {
		t.Fatalf("oathtool: %v", err)
	}
	return strings.TrimSpace(string(out))
}

// TestM7TOTP is A-311 and A-502 end to end, with real sshd and PAM: an SSH key login needs no
// code, a password login is asked for one in the session, a code is taken once, a clock a step
// out is tolerated and three steps is not, wrong codes keep counting although a right password
// came before each (the source is locked out at the password check), and a recovery code works
// once, from a source that isn't locked out.
func TestM7TOTP(t *testing.T) {
	if _, err := exec.LookPath("oathtool"); err != nil {
		prereq(t, "oathtool isn't installed: apk add oath-toolkit-oathtool")
	}
	l := newLab(t)
	l.setup()
	key := "key:" + l.key
	prompt := `alice@flintwall.{0,12} > `

	// Enrolment is done over an SSH key, which needs no code. It's alice's own row.
	r := l.ssh("alice", cli6, key, "/system/user enrol-totp alice current-password="+l.pw["alice"], "")
	m := regexp.MustCompile(`secret:\s+([A-Z2-7]{32})`).FindStringSubmatch(r.out)
	if r.code != 0 || m == nil {
		t.Fatalf("enrol-totp: %d %q %q", r.code, r.out, r.stderr)
	}
	secret := m[1]
	if r := l.ssh("alice", cli6, key, "/system/user confirm-totp alice code=000000", ""); r.code == 0 {
		t.Fatalf("confirm-totp took a wrong code: %q", r.out)
	}
	r = l.ssh("alice", cli6, key, "/system/user confirm-totp alice code="+oath(t, secret, ""), "")
	_, list, _ := strings.Cut(r.out, "recovery-codes:")
	rc := regexp.MustCompile(`[a-z2-9]{5}-[a-z2-9]{5}`).FindAllString(list, -1)
	if r.code != 0 || len(rc) != 10 {
		t.Fatalf("confirm-totp: %d %q %q", r.code, r.out, r.stderr)
	}

	// The control: a key login still needs no code.
	if r := l.ssh("alice", cli6, key, "/system/identity get name", ""); r.code != 0 {
		t.Errorf("a key login after enrolment: %d %q", r.code, r.stderr)
	}
	// A password login can't be scripted: nothing can answer for the code.
	if r := l.ssh("alice", cli6, l.pw["alice"], "/system/identity get name", ""); r.code == 0 || !strings.Contains(r.stderr+r.out, "verification code") {
		t.Errorf("a scripted password login: %d %q %q", r.code, r.out, r.stderr)
	}

	login := func(from string) *pty {
		p := l.interactive("alice", from, l.pw["alice"])
		p.expect(`Verification code: `, 15*time.Second)
		p.mark()
		return p
	}
	// A code from a clock a step ahead is taken: the window is a step either side. Over IPv6.
	p := login(cli6)
	p.send(oath(t, secret, "30 seconds") + "\r")
	p.expect(prompt, 15*time.Second)
	p.send("/quit\r")

	// Replays and out-of-window codes are refused, from IPv4. The same code again, the codes
	// before it, and one three steps ahead: each is a failure toward the IPv4 lockout (3). Each
	// wrong code makes alice wait before the next is checked, a second, doubling (A-808): the
	// test waits it out, so each is refused for what it is, not for the wait.
	wrongs := 0
	waitOut := func() {
		if wrongs > 0 {
			time.Sleep(time.Second<<(wrongs-1) + 500*time.Millisecond)
		}
	}
	refused := func(from, code, why string) {
		t.Helper()
		waitOut()
		defer func() { wrongs++ }()
		p := login(from)
		p.send(code + "\r")
		out := p.expect(`error:[^\r\n]*[\r\n]`, 15*time.Second)
		if strings.Contains(out, "alice@flintwall") {
			t.Errorf("%s was taken", why)
		}
		if strings.Contains(out, "too many wrong codes") {
			t.Errorf("%s was refused for the wait, not checked: %s", why, out)
		}
	}
	refused(cli4, oath(t, secret, "30 seconds"), "a code used already")
	refused(cli4, oath(t, secret, ""), "a code older than the last one taken")
	refused(cli4, oath(t, secret, "90 seconds"), "a code three steps ahead")

	// Wrong codes were counted although a right password came before each: the source is locked
	// out now, and even the right password is refused at the password check.
	p = l.interactive("alice", cli4, l.pw["alice"])
	out := p.expect(`Permission denied`, 30*time.Second)
	if strings.Contains(out, "Verification code") || strings.Contains(out, "alice@flintwall") {
		t.Errorf("a locked-out source got as far as a code: %s", out)
	}
	// The control: from IPv6, which isn't locked out, the same recovery code works, once.
	waitOut()
	p = login(cli6)
	p.send(rc[0] + "\r")
	p.expect(prompt, 15*time.Second)
	p.send("/quit\r")
	p = login(cli6)
	p.send(rc[0] + "\r")
	out = p.expect(`error:`, 15*time.Second)
	if strings.Contains(out, "alice@flintwall") {
		t.Error("a recovery code worked twice")
	}
	if strings.Contains(l.sshdLog.String(), rc[0]) || strings.Contains(l.sshdLog.String(), secret) {
		t.Error("a code or the secret is in sshd's log")
	}
	t.Log(fmt.Sprint("sshd log lines about alice: ", strings.Count(l.sshdLog.String(), "alice")))

	// Every SSH login above is in the audit log from the PAM helper's record, with how it was
	// made and where from, IPv6 and IPv4, the refused ones too, and no code or password (A-805).
	// sshd doesn't name the key to PAM (SSH_AUTH_INFO_0 is empty in the account stage), so a key
	// login's record says publickey without the fingerprint.
	audit := l.rootOK("audit")
	for _, want := range []string{"by publickey", "by password", cli6, cli4, "locked out"} {
		if !strings.Contains(audit, want) {
			t.Errorf("the audit log has no login %q:\n%s", want, tail(audit, 40))
		}
	}
	if strings.Contains(audit, l.pw["alice"]) || strings.Contains(audit, rc[1]) {
		t.Error("a password or code is in the audit log")
	}

	// A-806: alice's own uid, outside any login, runs the CLI with
	// sshd's variables forged to say it came by key. The core finds no record of a key login for
	// that process and asks for the code, which a command with no terminal can't give.
	pub, err := os.ReadFile(l.key + ".pub")
	must(t, err)
	forged := filepath.Join(l.work, "forged-auth")
	must(t, os.WriteFile(forged, []byte("publickey "+strings.TrimSpace(string(pub))+"\n"), 0o644))
	u, err := user.Lookup("alice")
	must(t, err)
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	// As sshd runs a command: the shell with -c.
	forge := exec.Command(filepath.Join(l.bin, "flint"), "-c", "/system/identity get name")
	forge.Env = []string{"PATH=/usr/bin:/bin", "HOME=/", "SSH_CONNECTION=" + cli6 + " 50000 " + srv6 + " 22", "SSH_USER_AUTH=" + forged}
	forge.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{2000}}}
	fout, ferr := forge.CombinedOutput()
	if ferr == nil || !strings.Contains(string(fout), "verification code") {
		t.Errorf("a forged key login skipped the code: %v %q", ferr, fout)
	}
	// The control: a real key login, recorded by the PAM helper, needs no code.
	if r := l.ssh("alice", cli4b, key, "/system/identity get name", ""); r.code != 0 {
		t.Errorf("control: a real key login after the forged one: %d %q %q", r.code, r.out, r.stderr)
	}
}
