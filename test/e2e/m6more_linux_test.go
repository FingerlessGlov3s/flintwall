//go:build linux

package e2e

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fileLog is sshd's log, read from its file each time it's asked for.
type fileLog struct{ path string }

func (f *fileLog) String() string {
	if f == nil {
		return ""
	}
	data, _ := os.ReadFile(f.path)
	return string(data)
}

// fakePower is a reboot or shutdown command that only leaves a file saying it ran.
func (l *lab) fakePower(what string) string {
	path := filepath.Join(l.work, "fake-"+what)
	os.WriteFile(path, []byte("#!/bin/sh\ndate > "+path+".ran\n"), 0o755)
	return path
}

// onPty runs a command on a new pseudo-terminal, as a console's getty would give it one.
func (l *lab) onPty(cmd *exec.Cmd) *pty {
	t := l.t
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	must(t, err)
	fd := int(master.Fd())
	must(t, unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0))
	n, err := unix.IoctlGetUint32(fd, unix.TIOCGPTN)
	must(t, err)
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	must(t, err)
	unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Row: 40, Col: 160})
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	must(t, cmd.Start())
	slave.Close()
	p := &pty{t: t, master: master, cmd: cmd, done: make(chan struct{}), log: l.sshdLog}
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := master.Read(b)
			p.mu.Lock()
			p.buf.Write(b[:n])
			p.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	go func() { cmd.Wait(); close(p.done) }()
	t.Cleanup(p.close)
	return p
}

// console is the console's login program, flint-auth login, on a terminal of its own, as getty
// -n -l runs it.
func (l *lab) console() *pty {
	cmd := exec.Command(filepath.Join(l.bin, "flint-auth"), "login")
	cmd.Env = []string{"TERM=vt100", "PATH=/usr/bin:/bin", "FLINTWALL_LOGIN_DIR=/var/lib/flintwall/login"}
	return l.onPty(cmd)
}

// sshx is ssh from the client namespace with options of the test's own, which come first, as
// ssh takes the first value it's given for an option.
func (l *lab) sshx(user, from, auth, command string, opts ...string) sshResult {
	l.t.Helper()
	target := srv4
	if strings.Contains(from, ":") {
		target = srv6
	}
	args := []string{"netns", "exec", "m6c", "ssh", "-p", m6Port, "-b", from}
	for _, o := range opts {
		args = append(args, "-o", o)
	}
	args = append(args, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
		"-o", "ConnectTimeout=10", "-o", "NumberOfPasswordPrompts=1")
	env := os.Environ()
	if k, ok := strings.CutPrefix(auth, "key:"); ok {
		args = append(args, "-i", k, "-o", "IdentitiesOnly=yes", "-o", "PreferredAuthentications=publickey", "-o", "PasswordAuthentication=no")
	} else {
		askpass := filepath.Join(l.work, "askpass")
		os.WriteFile(askpass, []byte("#!/bin/sh\necho \"$M6_PW\"\n"), 0o700)
		args = append(args, "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password")
		env = append(env, "SSH_ASKPASS="+askpass, "SSH_ASKPASS_REQUIRE=force", "DISPLAY=:0", "M6_PW="+auth)
	}
	args = append(args, user+"@"+target, command)
	cmd := exec.Command("ip", args...)
	cmd.Env = env
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		code = -1
	}
	return sshResult{code: code, out: out.String(), stderr: errb.String()}
}

// field reads one status or config field as root, trimmed.
func (l *lab) field(path, name string) string {
	return strings.TrimSpace(l.rootOK(path + " get " + name))
}

type checker struct {
	t       *testing.T
	ok, bad int
}

func (c *checker) check(name string, cond bool, detail ...any) {
	c.t.Helper()
	if cond {
		c.ok++
		c.t.Logf("ok   %s", name)
		return
	}
	c.bad++
	c.t.Errorf("FAIL %s: %v", name, detail)
}

// The SSH service's settings that only a real sshd can show: passwords from some sources only,
// the effective algorithms and penalties from sshd -T, the host certificate, new host keys, what
// sshd's log says of penalised sources, the login banner, and the box's own objects.
func TestM6Service(t *testing.T) {
	l := newLab(t)
	l.setup()
	c := &checker{t: t}
	t.Cleanup(func() {
		t.Logf("service: %d passed, %d failed", c.ok, c.bad)
		if c.bad > 0 {
			t.Logf("sshd log:\n%s", tail(l.sshdLog.String(), 40))
		}
	})

	// password-auth-from: passwords from these sources only, keys from anywhere allowed.
	l.rootOK("/system/service/ssh set password-auth-from=192.0.2.10/32,2001:db8:1::10/128", "/commit confirm=5m", "/confirm")
	for _, x := range []struct {
		from string
		pw   bool
	}{{cli4, true}, {cli4b, false}, {cli6, true}, {cli6same, false}} {
		r := l.ssh("alice", x.from, l.pw["alice"], "/system/identity get name", "")
		c.check(fmt.Sprintf("password-auth-from: a password from %s is %v", x.from, x.pw), (r.code == 0) == x.pw, r)
		r = l.ssh("alice", x.from, "key:"+l.key, "/system/identity get name", "")
		c.check("password-auth-from: the key from "+x.from+" works whatever it says", r.code == 0, r)
	}
	l.rootOK("/system/service/ssh unset password-auth-from", "/commit confirm=5m", "/confirm")

	// What sshd -T says sshd really offers: MACs without hmac-sha1 by default, then exactly
	// what's set, and the penalties as written.
	macs := l.field("/system/service/ssh", "effective-macs")
	c.check("effective-macs, with nothing set, from sshd -T", macs != "" && !regexp.MustCompile(`(^|,)hmac-sha1(,|$)`).MatchString(macs) &&
		strings.Contains(macs, "hmac-sha2-256-etm@openssh.com"), macs)
	l.rootOK("/system/service/ssh set macs=hmac-sha2-512-etm@openssh.com kex-algorithms=mlkem768x25519-sha256", "/commit")
	c.check("effective-macs follows macs", l.field("/system/service/ssh", "effective-macs") == "hmac-sha2-512-etm@openssh.com")
	c.check("effective-kex follows kex-algorithms", l.field("/system/service/ssh", "effective-kex") == "mlkem768x25519-sha256")
	r := l.ssh("alice", cli6, "key:"+l.key, "/system/identity get name", "")
	c.check("a login with those algorithms", r.code == 0, r)
	l.rootOK("/system/service/ssh unset macs kex-algorithms", "/commit")
	pen := l.field("/system/service/ssh", "effective-penalties")
	c.check("effective-penalties are OpenSSH's own, from sshd -T", strings.Contains(pen, "authfail:5.000000") && strings.Contains(pen, "max:600.000000"), pen)

	// Penalties: a user that doesn't exist, from outside, is penalised, and sshd's log says so.
	before := l.field("/system/service/ssh", "penalised-sources")
	c.check("no source penalised to begin with, from "+out4, !strings.Contains(before, out4), before)
	l.ssh("nosuchuser", out4, "wrong", "/system/identity get name", "")
	l.ssh("nosuchuser", out4, "wrong", "/system/identity get name", "")
	after := l.field("/system/service/ssh", "penalised-sources")
	c.check("penalised-sources names "+out4+", from sshd's log", strings.Contains(after, out4+"/32: ") && strings.Contains(after, "penalty of"), after)
	l.rootOK("/system/service/ssh set penalty-invaliduser=0s penalty-authfail=7s", "/commit")
	pen = l.field("/system/service/ssh", "effective-penalties")
	c.check("penalties set reach sshd", strings.Contains(pen, "invaliduser:0.000000") && strings.Contains(pen, "authfail:7.000000"), pen)

	// The host certificate: a client trusting only the CA can't connect until the box has it.
	box := filepath.Join(l.work, "box-host.pub")
	data, err := os.ReadFile("/var/lib/flintwall/ssh/ssh_host_ed25519_key.pub")
	must(t, err)
	must(t, os.WriteFile(box, data, 0o644))
	hostCA := filepath.Join(l.work, "host-ca")
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "host-ca", "-f", hostCA)
	run(t, "ssh-keygen", "-q", "-s", hostCA, "-h", "-I", "lab-box", "-n", srv4+","+srv6, "-V", "-5m:+1h", box)
	caPub, _ := os.ReadFile(hostCA + ".pub")
	kh := filepath.Join(l.work, "known_hosts")
	os.WriteFile(kh, []byte("@cert-authority * "+string(caPub)), 0o644)
	trust := []string{"StrictHostKeyChecking=yes", "UserKnownHostsFile=" + kh, "HostKeyAlgorithms=ssh-ed25519-cert-v01@openssh.com"}
	for _, from := range []string{cli4, cli6} {
		r := l.sshx("alice", from, "key:"+l.key, "/system/identity get name", trust...)
		c.check("trusting only the host CA, with no certificate set, from "+from, r.code == 255, r)
	}
	cert, _ := os.ReadFile(strings.TrimSuffix(box, ".pub") + "-cert.pub")
	l.rootOK("/system/service/ssh set host-certificate=\""+strings.TrimSpace(string(cert))+"\"", "/commit")
	for _, from := range []string{cli4, cli6} {
		r := l.sshx("alice", from, "key:"+l.key, "/system/identity get name", trust...)
		c.check("trusting only the host CA, with the certificate set, from "+from, r.code == 0, r)
	}
	l.rootOK("/system/service/ssh unset host-certificate", "/commit")

	// regenerate-host-keys: the new key is beside the old, which sshd still offers first, and with
	// remove-old the new one is the only one.
	scan := func() string {
		out, _ := exec.Command("ip", "netns", "exec", "m6c", "ssh-keyscan", "-p", m6Port, "-t", "ed25519", srv4).Output()
		for _, l := range strings.Split(string(out), "\n") {
			// "[192.0.2.1]:2222 ssh-ed25519 AAAA...", after a comment line naming sshd's version.
			if f := strings.Fields(l); len(f) == 3 && !strings.HasPrefix(l, "#") {
				return f[2]
			}
		}
		return ""
	}
	old := scan()
	l.rootOK("/system/service/ssh regenerate-host-keys")
	fps := l.field("/system/service/ssh", "host-key-fingerprints")
	c.check("regenerate-host-keys: two ed25519 keys in status", strings.Count(fps, "ssh-ed25519") == 2, fps)
	c.check("regenerate-host-keys: sshd still offers the old key first", old != "" && scan() == old, old)
	l.rootOK("/system/service/ssh regenerate-host-keys remove-old=yes")
	time.Sleep(time.Second)
	now := scan()
	fps = l.field("/system/service/ssh", "host-key-fingerprints")
	c.check("remove-old: one ed25519 key, and sshd offers the new one", strings.Count(fps, "ssh-ed25519") == 1 && now != "" && now != old, fps, old, now)
	r = l.ssh("alice", cli4, "key:"+l.key, "/system/identity get name", "")
	c.check("a login after new host keys", r.code == 0, r)

	// The login banner, before authentication, on SSH; none set is the control.
	r = l.sshx("alice", cli4, "key:"+l.key, "/system/identity get name", "LogLevel=INFO")
	c.check("no banner with none set", !strings.Contains(r.stderr, "Authorised use only"), r.stderr)
	l.rootOK(`/system/note set login-banner="Authorised use only." note="lab note: the reference box"`, "/commit")
	r = l.sshx("alice", cli6, "key:"+l.key, "/system/identity get name", "LogLevel=INFO")
	c.check("the login banner, over SSH", r.code == 0 && strings.Contains(r.stderr, "Authorised use only."), r)

	// /system/resource, against what the kernel says itself.
	uname, _ := exec.Command("uname", "-r").Output()
	c.check("resource kernel is uname -r", l.field("/system/resource", "kernel") == strings.TrimSpace(string(uname)))
	c.check("resource has uptime and memory", l.field("/system/resource", "uptime") != "" && strings.Contains(l.field("/system/resource", "memory-total"), "B"))

	// /system/reboot, which here only leaves a file: refused with a confirm pending, unless force.
	ran := filepath.Join(l.work, "fake-reboot.ran")
	l.rootOK("/system/identity set name=pending", "/commit confirm=5m")
	out, err := l.root("/system/reboot reboot")
	_, gone := os.Stat(ran)
	c.check("reboot with a confirm pending is refused", err != nil && strings.Contains(err.Error(), "E-REBOOT-1") && strings.Contains(err.Error(), "confirm the commit first") && gone != nil, out, err)
	l.rootOK("/system/reboot reboot force=yes")
	_, gone = os.Stat(ran)
	c.check("reboot force=yes runs", gone == nil)
	l.rootOK("/confirm")

	// /diff from=: running against two revisions back shows what changed since.
	revs := l.rootOK("/history")
	var latest int
	fmt.Sscan(strings.Fields(strings.Split(strings.TrimSpace(revs), "\n")[0])[0], &latest)
	l.rootOK("/system/identity set name=later", "/commit")
	d := l.rootOK(fmt.Sprintf("/diff from=%d", latest))
	c.check("/diff from= a revision shows the change since", strings.Contains(d, "/system/identity"), d, revs)

	// The login summary lists a revert since the last login, with what it undid.
	p := l.interactive("carol", cli4, l.pw["carol"])
	p.expect(`\[carol@[a-z-]+\] > `, 20*time.Second)
	p.send("/system/identity set name=reverting\r/commit confirm=10s\r")
	p.expect(`<CONFIRM`, 15*time.Second)
	p.send("exit\r")
	p.exited(10 * time.Second)
	for start := time.Now(); time.Since(start) < 45*time.Second && l.field("/system/identity", "name") != "later"; time.Sleep(time.Second) {
	}
	p = l.interactive("carol", cli4, l.pw["carol"])
	summary := p.expect(`\[carol@[a-z-]+\] > `, 20*time.Second)
	c.check("the login summary lists the revert since the last login", strings.Contains(summary, "Reverted at") && strings.Contains(summary, "no /confirm"), summary)

	// Preferences are carol's own and take effect at once: history-size keeps two lines.
	p.mark()
	p.send("/system/user/preferences set history-size=2\r")
	p.expect(`saved`, 10*time.Second)
	for _, cmd := range []string{"/system/identity get name", "/system/resource get uptime", "/history 1"} {
		p.send(cmd + "\r")
		time.Sleep(700 * time.Millisecond)
	}
	p.send("exit\r")
	p.exited(10 * time.Second)
	hist, _ := os.ReadFile(filepath.Join(l.work, "home", "carol", ".flint_history"))
	lines := strings.Split(strings.TrimSpace(string(hist)), "\n")
	c.check("history-size=2 keeps the last two lines", len(lines) == 2 && lines[0] == "/history 1" && lines[1] == "exit", lines)
	c.check("another user's preferences are their own", strings.Contains(l.rootOK("/system/user/preferences print"), "history-size") == false)
	p = l.interactive("carol", cli6, l.pw["carol"])
	p.expect(`\[carol@[a-z-]+\] > `, 20*time.Second)
	p.send("/system/user/preferences clear-history\r")
	// It removes data and asks first now: the answer is yes here.
	p.expect(`Go on\? \[y/N\]`, 10*time.Second)
	p.send("y\r")
	p.expect(`cleared`, 10*time.Second)
	p.send("exit\r")
	p.exited(10 * time.Second)
	// What was typed before is gone; only the exit that came after is kept.
	hist, _ = os.ReadFile(filepath.Join(l.work, "home", "carol", ".flint_history"))
	c.check("clear-history empties the history", strings.TrimSpace(string(hist)) == "exit", string(hist))
}

// The console: the login program on a terminal, its banner, a wrong password and the right one,
// the note after login, safe mode by Ctrl-X, the console's own idle timeout, and the rescue shell
// with the core stopped. A pseudo-terminal stands in for the serial line; the real box comes with
// the image.
func TestM6Console(t *testing.T) {
	l := newLab(t)
	l.setup()
	c := &checker{t: t}
	t.Cleanup(func() { t.Logf("console: %d passed, %d failed", c.ok, c.bad) })
	l.rootOK(`/system/note set login-banner="Authorised use only." note="lab note: the reference box"`,
		"/system/console set idle-timeout=1m", "/commit")

	p := l.console()
	banner := p.expect(`login: `, 15*time.Second)
	c.check("the banner comes before the login prompt", strings.Index(banner, "Authorised use only.") >= 0 &&
		strings.Index(banner, "Authorised use only.") < strings.Index(banner, "login: "), banner)
	p.send("alice\r")
	p.expect(`Password: `, 10*time.Second)
	p.send(l.pw["alice"] + "x\r")
	p.expect(`Login incorrect`, 15*time.Second)
	c.check("a wrong password on the console", true)
	p.expect(`login: `, 10*time.Second)
	p.mark()
	p.send("alice\r")
	p.expect(`Password: `, 10*time.Second)
	p.send(l.pw["alice"] + "\r")
	summary := p.expect(`\[alice@flintwall\] > `, 20*time.Second)
	c.check("the right password lands in the CLI, with the note after login", strings.Contains(summary, "Note: lab note: the reference box"), summary)
	c.check("the password isn't echoed", !strings.Contains(summary, l.pw["alice"]), summary)
	sessions := l.rootOK("/system/user/session print terse")
	c.check("a console session is listed", strings.Contains(sessions, "via=console") && strings.Contains(sessions, "user=alice"), sessions)
	consoleSt := l.rootOK("/system/console print status")
	c.check("/system/console status lists the session", strings.Contains(consoleSt, "alice since"), consoleSt)

	// Ctrl-X: safe mode on, from the middle of a line, and off again, the line kept.
	p.mark()
	p.send("/system/ident")
	p.send("\x18")
	p.expect(`<SAFE`, 10*time.Second)
	c.check("Ctrl-X turns safe mode on, on the console", strings.Contains(l.rootOK("/safe-mode status"), "alice"))
	p.send("ity get name\r")
	p.expect(`flintwall`, 10*time.Second)
	p.mark()
	p.send("\x18")
	time.Sleep(2 * time.Second)
	st := l.rootOK("/safe-mode status")
	c.check("Ctrl-X again turns it off", !strings.Contains(st, "alice"), st)

	// The console's idle timeout, a minute here, counting input only.
	idle := time.Now()
	gone := p.exited(80 * time.Second)
	c.check(fmt.Sprintf("the console logs out after its idle-timeout, in %s", time.Since(idle).Round(time.Second)),
		gone && time.Since(idle) >= 55*time.Second && strings.Contains(p.text(), "logged out after"), p.text())

	// The console's logins, the wrong password and the right one, are in the audit log from the
	// login program's record (A-805).
	audit := l.rootOK("audit")
	c.check("the console's logins are audited, refused and good", strings.Count(audit, "by password: wrong password") >= 1 &&
		strings.Contains(audit, "console") && !strings.Contains(audit, l.pw["alice"]), tail(audit, 30))

	// The rescue shell, with the core stopped: the login works from the cache, the CLI says the
	// core isn't answering, and shell gives root, logged. Another account has planted a home in
	// /tmp where the rescue shell's used to be, with a .bash_profile root would have read: the
	// home is under /run now, and the planted file is never read (A-807).
	planted := "/tmp/flintwall-rescue-alice"
	os.RemoveAll(planted)
	must(t, os.MkdirAll(planted, 0o777))
	marker := filepath.Join(l.work, "planted-profile-ran")
	os.Remove(marker)
	must(t, os.WriteFile(filepath.Join(planted, ".bash_profile"), []byte("touch "+marker+"\n"), 0o644))
	t.Cleanup(func() { os.RemoveAll(planted) })
	must(t, os.MkdirAll("/usr/libexec/flintwall", 0o755))
	must(t, unix.Mount("tmpfs", "/usr/libexec/flintwall", "tmpfs", 0, "mode=0755"))
	run(t, "cp", filepath.Join(l.bin, "flint-auth"), "/usr/libexec/flintwall/flint-auth")
	run(t, "chmod", "4755", "/usr/libexec/flintwall/flint-auth")
	l.stopDaemon()
	p = l.console()
	p.expect(`login: `, 15*time.Second)
	p.send("alice\r")
	p.expect(`Password: `, 10*time.Second)
	p.send(l.pw["alice"] + "\r")
	rescue := p.expect(`<RESCUE> > `, 20*time.Second)
	c.check("with the core stopped, the console login works and offers the rescue set", strings.Contains(rescue, "isn't answering"), rescue)
	p.mark()
	p.send("shell\r")
	p.expect(`Rescue shell, as root`, 10*time.Second)
	// bash takes the terminal back a moment after it starts, and what's typed before is lost.
	p.expect(`# $`, 10*time.Second)
	time.Sleep(time.Second)
	p.send("\r")
	time.Sleep(500 * time.Millisecond)
	p.send("echo uid=$(id -u)\r")
	got := p.expect(`uid=\d`, 10*time.Second)
	c.check("the rescue shell is root", strings.Contains(got, "uid=0"), got)
	p.send("echo home=$HOME\r")
	got = p.expect(`home=/\S+`, 10*time.Second)
	c.check("the rescue shell's home is root's, under /run", strings.Contains(got, "home=/run/flintwall/shell/rescue-alice"), got)
	_, err := os.Stat(marker)
	c.check("the .bash_profile planted in /tmp wasn't read", os.IsNotExist(err), err)
	fi, err := os.Lstat("/run/flintwall/shell/rescue-alice")
	c.check("the rescue shell's home is a directory only root can read", err == nil && fi.IsDir() && fi.Mode().Perm() == 0o700, fi, err)
	p.send("exit\r")
	p.expect(`<RESCUE> > `, 10*time.Second)
	logged, _ := os.ReadFile("/var/lib/flintwall/login/rescue.log")
	c.check("the rescue shell is logged", strings.Contains(string(logged), "rescue shell for alice"), string(logged))
	p.send("quit\r")
	p.exited(10 * time.Second)
}
