//go:build linux

package e2e

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/logd/logdtest"
)

// The M6 lab: the real flintwalld, flint and flint-auth, with OpenSSH's own sshd, PAM and ssh
// client, logging in over IPv4 and IPv6 from a client namespace. It runs in a private mount
// and UTS namespace, with a copy of /etc over the real one, so the account files the core
// writes, and the PAM stack, are the test's and vanish with it: the machine's own logins are
// never touched.
//
// Needs root, FLINTWALL_BIN with flintwalld (test build), flint and flint-auth, and
// openssh-server-pam, openssh-client, openssh-keygen and bash.

const (
	m6Port   = "2222"
	srv4     = "192.0.2.1"
	srv6     = "2001:db8:1::1"
	cli4     = "192.0.2.10"
	cli4b    = "192.0.2.11"
	out4     = "198.51.100.10"
	cli6     = "2001:db8:1::10"
	cli6same = "2001:db8:1:0:1::20" // the same /64 as cli6
	cli6far  = "2001:db8:1:1::30"   // another /64, still inside allowed-address
	out6     = "2001:db8:2::10"
)

type lab struct {
	t      *testing.T
	bin    string // where the binaries are, readable by users
	work   string
	daemon *exec.Cmd
	dlog   *bytes.Buffer
	sshd   *exec.Cmd
	pw     map[string]string
	key    string // alice's private key
	// The link's link-local addresses, server and client.
	serverLL, clientLL string
	sshdLog            *fileLog
	logd               *logdtest.Fake // set by useLogd, with syslog
	syslog             bool           // sshd logs to /dev/log, not to a file
	// box, when set, is the network namespace the box runs in, with its firewall on and its
	// port's addresses from config. Otherwise it runs in the machine's, with no firewall.
	box string
}

func newLab(t *testing.T) *lab { return newLabIn(t, "") }

// newLabIn is the lab with the box in a network namespace of its own, with its firewall on.
func newLabIn(t *testing.T, box string) *lab {
	t.Helper()
	bin := os.Getenv("FLINTWALL_BIN")
	if bin == "" {
		prereq(t, "FLINTWALL_BIN isn't set")
	}
	if os.Getuid() != 0 {
		prereq(t, "needs root")
	}
	for _, p := range []string{"/usr/sbin/sshd.pam", "/usr/bin/ssh", "/usr/bin/ssh-keygen", "/bin/bash", "/usr/lib/security/pam_exec.so"} {
		if _, err := os.Stat(p); err != nil {
			prereq(t, "needs %s", p)
		}
	}
	if os.Getenv("FLINTWALL_IN_M6") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.timeout=30m")
		cmd.Env = append(os.Environ(), "FLINTWALL_IN_M6=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS | syscall.CLONE_NEWUTS}
		out, err := cmd.CombinedOutput()
		t.Logf("%s", out)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), "no tests to run") {
			t.Fatal("the inner run didn't run the test")
		}
		t.Skip("DELEGATED: passed in the inner run, in its own namespace")
	}
	l := &lab{t: t, pw: map[string]string{}, box: box}
	must(t, unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""))
	// Not under /tmp: sshd refuses a helper on a path anyone can write to, and /tmp is.
	l.work = "/opt/flintwall-m6"
	must(t, os.MkdirAll(l.work, 0o755))
	must(t, unix.Mount("tmpfs", l.work, "tmpfs", 0, "mode=0755"))
	w := l.work
	// Binaries where any user can run them.
	l.bin = filepath.Join(w, "bin")
	must(t, os.MkdirAll(l.bin, 0o755))
	bins := []string{"flintwalld", "flint", "flint-auth"}
	if labWeb {
		bins = append(bins, "flintwall-web")
	}
	for _, b := range bins {
		run(t, "cp", filepath.Join(bin, b), filepath.Join(l.bin, b))
		must(t, os.Chmod(filepath.Join(l.bin, b), 0o755))
	}
	// /etc, as the image will have it: the account files linked to what the core writes.
	run(t, "cp", "-a", "/etc", filepath.Join(w, "etc"))
	must(t, os.MkdirAll(filepath.Join(w, "base"), 0o755))
	for _, f := range []string{"passwd", "group", "shadow"} {
		run(t, "cp", "-a", filepath.Join("/etc", f), filepath.Join(w, "base", f))
		os.Remove(filepath.Join(w, "etc", f))
		must(t, os.Symlink(filepath.Join(w, "accounts", f), filepath.Join(w, "etc", f)))
	}
	must(t, os.MkdirAll(filepath.Join(w, "accounts"), 0o755))
	for _, f := range []string{"passwd", "group", "shadow"} {
		run(t, "cp", "-a", filepath.Join(w, "base", f), filepath.Join(w, "accounts", f))
	}
	pam := fmt.Sprintf("auth required pam_exec.so expose_authtok quiet %[1]s/flint-auth pam\naccount required pam_exec.so quiet %[1]s/flint-auth pam\npassword required pam_deny.so\nsession required pam_permit.so\n", l.bin)
	must(t, os.WriteFile(filepath.Join(w, "etc", "pam.d", "sshd"), []byte(pam), 0o644))
	must(t, unix.Mount(filepath.Join(w, "etc"), "/etc", "", unix.MS_BIND, ""))
	if labWeb {
		// A terminal runs /usr/bin/flint: this mount namespace's copy of it is the test's build.
		if _, err := os.Stat("/usr/bin/flint"); err != nil {
			must(t, os.WriteFile("/usr/bin/flint", nil, 0o755))
		}
		must(t, unix.Mount(filepath.Join(l.bin, "flint"), "/usr/bin/flint", "", unix.MS_BIND, ""))
	}
	for _, d := range []string{"/var/lib/flintwall", "/run/flintwall"} {
		must(t, os.MkdirAll(d, 0o755))
		must(t, unix.Mount("tmpfs", d, "tmpfs", 0, "mode=0755"))
	}
	must(t, os.MkdirAll(filepath.Join(w, "home"), 0o755))
	l.network()
	l.start()
	return l
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
	return string(out)
}

// network makes a client namespace on a veth: two IPv4 subnets and two IPv6 ones, one of each
// inside the users' allowed-address and one outside.
func (l *lab) network() {
	t := l.t
	exec.Command("ip", "netns", "del", "m6c").Run()
	exec.Command("ip", "link", "del", "m6h").Run()
	run(t, "ip", "netns", "add", "m6c")
	t.Cleanup(func() {
		exec.Command("ip", "netns", "del", "m6c").Run()
		exec.Command("ip", "link", "del", "m6h").Run()
	})
	run(t, "ip", "link", "add", "m6h", "type", "veth", "peer", "name", "m6v", "netns", "m6c")
	if l.box != "" {
		// The box's own namespace: its port's addresses come from config, so a commit can change
		// them, and its firewall stands between the client and sshd.
		exec.Command("ip", "netns", "del", l.box).Run()
		run(t, "ip", "netns", "add", l.box)
		t.Cleanup(func() { exec.Command("ip", "netns", "del", l.box).Run() })
		run(t, "ip", "link", "set", "m6h", "netns", l.box)
		run(t, "ip", "-n", l.box, "link", "set", "lo", "up")
		run(t, "ip", "-n", l.box, "link", "set", "m6h", "up")
		run(t, "ip", "netns", "exec", l.box, "sysctl", "-qw", "net.ipv6.conf.all.accept_dad=0", "net.ipv6.conf.default.accept_dad=0", "net.ipv6.conf.m6h.accept_dad=0")
	} else {
		for _, a := range []string{srv4 + "/24", "198.51.100.1/24"} {
			run(t, "ip", "addr", "add", a, "dev", "m6h")
		}
		for _, a := range []string{srv6 + "/48", "2001:db8:2::1/64"} {
			run(t, "ip", "addr", "add", a, "dev", "m6h", "nodad")
		}
		run(t, "ip", "link", "set", "m6h", "up")
	}
	ns := func(args ...string) { run(t, "ip", append([]string{"netns", "exec", "m6c", "ip"}, args...)...) }
	for _, a := range []string{cli4 + "/24", cli4b + "/24", out4 + "/24"} {
		ns("addr", "add", a, "dev", "m6v")
	}
	for _, a := range []string{cli6 + "/48", cli6same + "/48", cli6far + "/48", out6 + "/64"} {
		ns("addr", "add", a, "dev", "m6v", "nodad")
	}
	ns("link", "set", "m6v", "up")
	ns("link", "set", "lo", "up")
	// The path is cut by taking the link down, and the addresses must still be there after.
	for _, c := range [][]string{{"sysctl", "-qw", "net.ipv6.conf.m6v.keep_addr_on_down=1"}} {
		run(t, "ip", append([]string{"netns", "exec", "m6c"}, c...)...)
	}
	keep := l.inBox("sysctl", "-qw", "net.ipv6.conf.m6h.keep_addr_on_down=1")
	run(t, keep[0], keep[1:]...)
}

// inBox is a command line run in the box's namespace.
func (l *lab) inBox(name string, args ...string) []string {
	if l.box == "" {
		return append([]string{name}, args...)
	}
	return append([]string{"ip", "netns", "exec", l.box, name}, args...)
}

func (l *lab) start() {
	t := l.t
	w := l.work
	l.dlog = &bytes.Buffer{}
	args := []string{"--root", "/var/lib/flintwall", "--socket", "/run/flintwall/api.sock",
		"--key-file", "/var/lib/flintwall/keys/master.key", "--hostname-file", filepath.Join(w, "hostname"),
		"--iproute-dir", filepath.Join(w, "iproute2"), "--ip-database-dir", filepath.Join(w, "ipdb"), "--safe-mode-grace", "10s",
		"--accounts-dir", filepath.Join(w, "accounts"), "--accounts-base", filepath.Join(w, "base"), "--home-dir", filepath.Join(w, "home"),
		"--cli", filepath.Join(l.bin, "flint"), "--socket-gid", "2000", "--users-gid", "2000",
		"--sshd-config", filepath.Join(w, "sshd", "sshd_config"), "--sshd-dir", "/var/lib/flintwall/ssh", "--sshd", "/usr/sbin/sshd.pam",
		"--auth-helper", filepath.Join(l.bin, "flint-auth"), "--auth-helper-user", "root", "--sshd-pid-file", filepath.Join(w, "sshd.pid"), "--sshd-start=false",
		"--shell", "/bin/bash", "--sshd-log", filepath.Join(w, "sshd.log"),
		// A reboot from a test only says so: never the VM's own.
		"--reboot-command", l.fakePower("reboot"), "--shutdown-command", l.fakePower("shutdown")}
	if l.logd != nil {
		args = append(args, "--logd-socket", l.logd.Path)
	}
	if labWeb {
		args = append(args, "--web-sock", "/run/flintwall/web.sock", "--web-binary", filepath.Join(l.bin, "flintwall-web"), "--web-user", "988:988")
	}
	if l.box == "" {
		args = append(args, "--no-firewall")
	}
	cmdline := l.inBox(filepath.Join(l.bin, "flintwalld"), args...)
	l.daemon = exec.Command(cmdline[0], cmdline[1:]...)
	l.daemon.Stderr = l.dlog
	must(t, l.daemon.Start())
	t.Cleanup(l.stopDaemon)
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat("/run/flintwall/api.sock"); err == nil {
			if out, err := l.root("/system/identity get name"); err == nil && strings.TrimSpace(out) != "" {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("flintwalld didn't come up: %s", l.dlog)
}

func (l *lab) stopDaemon() {
	if l.daemon != nil && l.daemon.Process != nil {
		l.daemon.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() { l.daemon.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			l.daemon.Process.Kill()
			<-done
		}
		l.daemon = nil
	}
}

// root runs CLI lines as root on the box's own socket.
func (l *lab) root(lines ...string) (string, error) {
	cmd := exec.Command(filepath.Join(l.bin, "flint"))
	// Root on the box's own socket, not the ssh session the test itself was started from.
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "SSH_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err != nil {
		return out.String(), fmt.Errorf("%v: %s", err, errb.String())
	}
	return out.String(), nil
}

func (l *lab) rootOK(lines ...string) string {
	l.t.Helper()
	out, err := l.root(lines...)
	if err != nil {
		l.t.Fatalf("%v: %v", lines, err)
	}
	return out
}

func password() string {
	b := make([]byte, 9)
	rand.Read(b)
	return "Lab-" + hex.EncodeToString(b)
}

func (l *lab) startSSHD() {
	t := l.t
	cfg := filepath.Join(l.work, "sshd", "sshd_config")
	// sshd logs to a file, which the daemon reads for penalised sources, as it would syslog.
	logPath := filepath.Join(l.work, "sshd.log")
	sshdArgs := []string{"-D", "-E", logPath, "-f", cfg}
	if l.syslog {
		sshdArgs = []string{"-D", "-f", cfg}
	}
	cmdline := l.inBox("/usr/sbin/sshd.pam", sshdArgs...)
	l.sshd = exec.Command(cmdline[0], cmdline[1:]...)
	l.sshdLog = &fileLog{path: logPath}
	must(t, l.sshd.Start())
	t.Cleanup(func() {
		if l.sshd.Process != nil {
			l.sshd.Process.Kill()
			l.sshd.Wait()
		}
	})
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(filepath.Join(l.work, "sshd.pid")); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("sshd didn't start: %s", l.sshdLog.String())
}

// sshResult is one ssh run.
type sshResult struct {
	code        int
	out, stderr string
}

// ssh logs in from the client namespace, from a given source, by password or key, and runs a
// command, with stdin if given.
func (l *lab) ssh(user, from, auth, command, stdin string) sshResult {
	l.t.Helper()
	target := srv4
	if strings.Contains(from, ":") {
		target = srv6
	}
	if strings.HasPrefix(from, "fe80:") {
		// Link-local, to the server's own on the same link.
		target = l.serverLL + "%m6v"
		from = strings.Split(from, "%")[0] + "%m6v"
	}
	args := []string{"netns", "exec", "m6c", "ssh", "-p", m6Port, "-b", from, "-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10", "-o", "NumberOfPasswordPrompts=1"}
	env := os.Environ()
	switch {
	case strings.HasPrefix(auth, "key:"):
		args = append(args, "-i", strings.TrimPrefix(auth, "key:"), "-o", "IdentitiesOnly=yes", "-o", "PreferredAuthentications=publickey",
			"-o", "PasswordAuthentication=no")
	default:
		askpass := filepath.Join(l.work, "askpass")
		os.WriteFile(askpass, []byte("#!/bin/sh\necho \"$M6_PW\"\n"), 0o700)
		args = append(args, "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password")
		env = append(env, "SSH_ASKPASS="+askpass, "SSH_ASKPASS_REQUIRE=force", "DISPLAY=:0", "M6_PW="+auth)
	}
	args = append(args, user+"@"+target)
	if command != "" {
		args = append(args, command)
	}
	cmd := exec.Command("ip", args...)
	cmd.Env = env
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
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

// pty is an interactive ssh session on a pseudo-terminal, driven by keys.
type pty struct {
	t      *testing.T
	master *os.File
	cmd    *exec.Cmd
	mu     sync.Mutex
	buf    bytes.Buffer
	done   chan struct{}
	log    *fileLog
}

func (l *lab) interactive(user, from, password string) *pty {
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
	target := srv4
	if strings.Contains(from, ":") {
		target = srv6
	}
	askpass := filepath.Join(l.work, "askpass")
	os.WriteFile(askpass, []byte("#!/bin/sh\necho \"$M6_PW\"\n"), 0o700)
	cmd := exec.Command("ip", "netns", "exec", "m6c", "ssh", "-tt", "-p", m6Port, "-b", from, "-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password",
		user+"@"+target)
	cmd.Env = append(os.Environ(), "SSH_ASKPASS="+askpass, "SSH_ASKPASS_REQUIRE=force", "DISPLAY=:0", "M6_PW="+password, "TERM=xterm")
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

func (p *pty) close() {
	if p.cmd.Process != nil {
		p.cmd.Process.Kill()
	}
	p.master.Close()
}

func (p *pty) send(s string) { p.master.Write([]byte(s)) }

// sgr is a terminal's colour codes, which the CLI's prompt has had since A-459 on a terminal that
// shows colour. Patterns are matched against the text without them.
var sgr = regexp.MustCompile("\x1b\\[[0-9;]*m")

// expect waits for a pattern in what the session has printed since the mark, and returns it.
func (p *pty) expect(re string, d time.Duration) string {
	p.t.Helper()
	rx := regexp.MustCompile(re)
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		s := sgr.ReplaceAllString(p.buf.String(), "")
		p.mu.Unlock()
		if rx.MatchString(s) {
			return s
		}
		time.Sleep(50 * time.Millisecond)
	}
	p.mu.Lock()
	s := p.buf.String()
	p.mu.Unlock()
	if p.log != nil {
		p.t.Logf("sshd log:\n%s", tail(p.log.String(), 40))
	}
	p.t.Fatalf("waited %s for %q, the session printed:\n%s", d, re, s)
	return ""
}

func (p *pty) mark() {
	p.mu.Lock()
	p.buf.Reset()
	p.mu.Unlock()
}

func (p *pty) text() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return sgr.ReplaceAllString(p.buf.String(), "")
}

func (p *pty) exited(d time.Duration) bool {
	select {
	case <-p.done:
		return true
	case <-time.After(d):
		return false
	}
}

// setup makes the users and starts sshd on its own port, through the CLI as root.
func (l *lab) setup() {
	t := l.t
	for _, u := range []string{"alice", "bob", "carol", "dave"} {
		l.pw[u] = password()
	}
	l.serverLL = linkLocal(t, l.box, "m6h")
	l.clientLL = linkLocal(t, "m6c", "m6v")
	keyFile := filepath.Join(l.work, "alice_key")
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "alice-lab", "-f", keyFile)
	l.key = keyFile
	pub, _ := os.ReadFile(keyFile + ".pub")
	allowed := "allowed-address=192.0.2.0/24,2001:db8:1::/48"
	l.rootOK(
		"/system/user add name=alice group=full "+allowed+" password="+l.pw["alice"],
		"/system/user add name=bob group=read "+allowed+" password="+l.pw["bob"],
		"/system/user add name=carol group=full "+allowed+" password="+l.pw["carol"],
		"/system/user add name=dave group=full allowed-address=fe80::/10 password="+l.pw["dave"],
		"/system/user/ssh-key add user=alice key=\""+strings.TrimSpace(string(pub))+"\"",
		"/system/user/settings set lockout-threshold=3",
		"/system/service/ssh set port="+m6Port+" log-level=VERBOSE",
		"/firewall/zone add name=mgmt interfaces=m6h management=ssh",
		"/commit confirm=10m message=users",
		"/confirm")
	l.startSSHD()
}

func TestM6(t *testing.T) {
	l := newLab(t)
	l.setup()
	ok, bad := 0, 0
	check := func(name string, cond bool, detail ...any) {
		t.Helper()
		if cond {
			ok++
			t.Logf("ok   %s", name)
			return
		}
		bad++
		t.Errorf("FAIL %s: %v", name, detail)
	}

	// T-LOGIN-1, T-LOGIN-5: a password logs in over each family and lands in the CLI, not a
	// shell; a wrong one is refused; and from outside allowed-address, the right one is too.
	for _, from := range []string{cli4, cli6} {
		r := l.ssh("alice", from, l.pw["alice"], "/system/identity get name", "")
		check("password from "+from+" lands in the CLI", r.code == 0 && strings.TrimSpace(r.out) == "flintwall", r)
		r = l.ssh("alice", from, l.pw["alice"]+"x", "/system/identity get name", "")
		check("a wrong password from "+from, r.code == 255 && r.out == "", r)
	}
	r := l.ssh("alice", cli4, l.pw["alice"], "id -u", "")
	check("a shell command is a CLI error, not run", r.code == 2 && !strings.Contains(r.out, "2000"), r)
	for _, from := range []string{out4, out6} {
		r := l.ssh("alice", from, l.pw["alice"], "/system/identity get name", "")
		check("the right password from outside allowed-address, "+from, r.code == 255, r)
		r = l.ssh("alice", from, "key:"+l.key, "/system/identity get name", "")
		check("the key from outside allowed-address, "+from, r.code == 255, r)
	}
	for _, from := range []string{cli4, cli6} {
		r := l.ssh("alice", from, "key:"+l.key, "/system/identity get name", "")
		check("the key from "+from, r.code == 0 && strings.TrimSpace(r.out) == "flintwall", r)
		if r.code != 0 {
			out, err := exec.Command(filepath.Join(l.bin, "flint-auth"), "keys", "alice", from, "1", srv4, m6Port).CombinedOutput()
			t.Logf("the keys helper says: %q %v", out, err)
		}
	}
	r = l.ssh("bob", cli4, l.pw["bob"], "/system/identity set name=x", "")
	check("a read user can't stage a change", r.code != 0 && strings.Contains(r.stderr, "write"), r)

	// The session table: who, how, from where, and the key's fingerprint from ExposeAuthInfo.
	p := l.interactive("alice", cli6, l.pw["alice"])
	p.expect(`\[alice@flintwall\] > `, 20*time.Second)
	sessions := l.rootOK("/system/user/session print terse")
	check("an SSH session is listed with its IPv6 source", strings.Contains(sessions, "user=alice") && strings.Contains(sessions, "address="+cli6) &&
		strings.Contains(sessions, "via=ssh"), sessions)

	// T-CLI-2: a ? pasted inside a value stays in it; a typed one opens help.
	p.mark()
	p.send("\x1b[200~/system/user set bob comment=\"a?b\"\x1b[201~\r")
	p.expect(`\[\+1\] > `, 10*time.Second)
	p.send("/system/user get bob comment\r")
	got := p.expect(`a\?b`, 10*time.Second)
	check("a pasted ? is data", strings.Contains(got, "a?b") && !strings.Contains(got, "commands:"), got)
	p.mark()
	p.send("/system/identity ?")
	help := p.expect(`commands:`, 10*time.Second)
	check("a typed ? is help", strings.Contains(help, "print"), help)
	p.send("\x15") // Ctrl-U clears the line
	p.send("/discard\r")
	p.expect(`\[alice@flintwall\] > `, 10*time.Second)

	// T-CLI-3: a password typed with no value is asked for with no echo, twice, and neither
	// that nor one typed on the line reaches the history file.
	newPw := password()
	p.mark()
	p.send("/system/user set bob password=\r")
	p.expect(`password: `, 10*time.Second)
	p.send(newPw + "\r")
	p.expect(`password again: `, 10*time.Second)
	p.send(newPw + "\r")
	p.expect(`\[\+1\] > `, 10*time.Second)
	check("the asked-for password isn't echoed", !strings.Contains(p.text(), newPw), p.text())
	typed := password()
	p.send("/system/user set carol password=" + typed + " comment=visible\r")
	p.expect(`\[\+\d\] > `, 10*time.Second)
	p.send("/discard\r")
	p.expect(`\[alice@flintwall\] > `, 10*time.Second)

	// T-CLI-5: safe mode needs a terminal.
	r = l.ssh("alice", cli4, l.pw["alice"], "/safe-mode on", "")
	check("safe mode refused with no terminal", r.code == 3 && strings.Contains(r.stderr, "terminal"), r)
	p.mark()
	p.send("/safe-mode on\r")
	p.expect(`<SAFE 0> \[alice@flintwall\]`, 10*time.Second)
	check("safe mode in a terminal", true)

	// T-SAFE-5: another admin's commit is refused while it's held, and takeover is logged.
	out, err := l.root("/system/identity set name=bybob", "/commit")
	check("another admin's commit is refused under safe mode", err != nil && strings.Contains(err.Error(), "alice"), out, err)
	p.mark()
	l.rootOK("/safe-mode takeover", "/safe-mode off")
	notice := p.expect(`taken over by root|safe mode ended`, 15*time.Second)
	check("a takeover is told to the session that held it", strings.Contains(notice, "taken over by root") || strings.Contains(notice, "safe mode ended"), notice)
	auditLog := l.rootOK("audit")
	check("the takeover is in the audit log", strings.Contains(auditLog, `"safe-mode.takeover"`), tail(auditLog, 5))
	p.send("exit\r")
	p.exited(10 * time.Second)
	hist, _ := os.ReadFile(filepath.Join(l.work, "home", "alice", ".flint_history"))
	check("history is kept, with secrets replaced", strings.Contains(string(hist), "comment=visible") && strings.Contains(string(hist), "password=(secret)") &&
		!strings.Contains(string(hist), typed) && !strings.Contains(string(hist), newPw), string(hist))

	// T-SAFE-1: the network path dies with safe mode on and two commits made; it reverts to
	// the checkpoint after dead-peer detection, about 15 s, and the grace, 10 s here.
	p = l.interactive("carol", cli4, l.pw["carol"])
	p.expect(`\[carol@flintwall\] > `, 20*time.Second)
	p.send("/safe-mode on\r")
	p.expect(`<SAFE 0>`, 10*time.Second)
	p.send("/system/identity set name=one\r/commit\r")
	p.expect(`<SAFE 1>`, 15*time.Second)
	p.send("/system/user/settings set lockout-duration=20m\r/commit\r")
	p.expect(`<SAFE 2>`, 15*time.Second)
	name := strings.TrimSpace(l.rootOK("/system/identity get name"))
	check("safe-mode commits applied", name == "one", name)
	lost := time.Now()
	run(t, "ip", "netns", "exec", "m6c", "ip", "link", "set", "m6v", "down")
	reverted := false
	for time.Since(lost) < 75*time.Second {
		if strings.TrimSpace(l.rootOK("/system/identity get name")) == "flintwall" &&
			strings.TrimSpace(l.rootOK("/system/user/settings get lockout-duration")) == "15m" {
			reverted = true
			break
		}
		time.Sleep(time.Second)
	}
	took := time.Since(lost).Round(time.Second)
	check(fmt.Sprintf("T-SAFE-1: both commits reverted after the path died, in %s", took), reverted && took >= 15*time.Second && took < 60*time.Second, took)
	run(t, "ip", "netns", "exec", "m6c", "ip", "link", "set", "m6v", "up")
	time.Sleep(2 * time.Second)

	// T-SAFE-4, the service case: a change that shuts the operator out of new logins, made with
	// a confirm and not confirmed, reverts by itself, and the session it came from isn't cut.
	p = l.interactive("carol", cli6, l.pw["carol"])
	p.expect(`\[carol@flintwall\] > `, 20*time.Second)
	p.send("/system/service/ssh set allowed-from=198.51.100.0/24\r/commit confirm=20s\r")
	p.expect(`<CONFIRM`, 15*time.Second)
	shut := time.Now()
	r = l.ssh("alice", cli4, "key:"+l.key, "/system/identity get name", "")
	check("the service change shuts out a new login", r.code == 255, r)
	back := false
	for time.Since(shut) < 60*time.Second {
		if strings.TrimSpace(l.rootOK("/system/service/ssh get allowed-from")) == "" {
			back = true
			break
		}
		time.Sleep(time.Second)
	}
	check(fmt.Sprintf("T-SAFE-4, service: reverted by itself in %s", time.Since(shut).Round(time.Second)), back)
	time.Sleep(2 * time.Second)
	r = l.ssh("alice", cli4, "key:"+l.key, "/system/identity get name", "")
	check("after the revert, a new login works again", r.code == 0, r)
	p.mark()
	p.send("/system/identity get name\r")
	p.expect(`flintwall`, 10*time.Second)
	check("the session that made it was never cut", true)
	p.send("exit\r")
	p.exited(10 * time.Second)

	// A link-local source: allowed only where allowed-address names fe80::/10, with a user
	// whose list doesn't as the control.
	r = l.ssh("dave", l.clientLL, l.pw["dave"], "/system/identity get name", "")
	check("a link-local source, allowed", r.code == 0, r)
	r = l.ssh("alice", l.clientLL, l.pw["alice"], "/system/identity get name", "")
	check("a link-local source, not in allowed-address, refused by the password check", r.code == 255 &&
		strings.Contains(l.sshdLog.String(), "Failed password for alice from "+l.clientLL), r)

	// T-CLI-6: the shell. Refused to read, root to full, listed, and ended by kill.
	r = l.ssh("bob", cli4, l.pw["bob"], `/system/shell command="id -u"`, "")
	check("a user without shell is refused it", r.code != 0 && strings.Contains(r.stderr, "shell"), r)
	r = l.ssh("alice", cli6, l.pw["alice"], `/system/shell command="id -u"`, "")
	check("a full user's one-shot shell command is root", r.code == 0 && strings.TrimSpace(r.out) == "0", r)
	r = l.ssh("alice", cli6, l.pw["alice"], `/system/shell command="echo $HOME"`, "")
	check("a one-shot command's HOME is /, not /tmp (A-807)", r.code == 0 && strings.TrimSpace(r.out) == "/", r)
	p = l.interactive("alice", cli4, l.pw["alice"])
	p.expect(`\[alice@flintwall\] > `, 20*time.Second)
	p.send("/system/shell\r")
	p.expect(`Root shell on the box`, 15*time.Second)
	time.Sleep(time.Second)
	p.mark()
	p.send("echo uid=$(id -u) ppid-$PPID\r")
	shellOut := p.expect(`uid=0 ppid`, 10*time.Second)
	check("the interactive shell is root", strings.Contains(shellOut, "uid=0"), shellOut)
	// Its home is its own, under /run, never in /tmp (A-807).
	p.send("echo home=$HOME\r")
	homeOut := p.expect(`home=/\S+`, 10*time.Second)
	shellHome := regexp.MustCompile(`home=(/run/flintwall/shell/session-[0-9a-z]{26})`).FindStringSubmatch(homeOut)
	check("the interactive shell's home is under /run/flintwall/shell", shellHome != nil, homeOut)
	sessions = l.rootOK("/system/user/session print terse")
	check("the shell is listed under its CLI session", regexp.MustCompile(`via=shell.*parent=[0-9A-Z]{26}`).MatchString(sessions), sessions)
	bashBefore := countProcs("FLINTWALL_SHELL_FOR=alice")
	p.send("exit\r")
	p.expect(`\[alice@flintwall\] > `, 10*time.Second)
	check("exit returns to the CLI", true)
	if shellHome != nil {
		time.Sleep(time.Second)
		_, err := os.Stat(shellHome[1])
		check("the shell's home is removed when it ends", os.IsNotExist(err), err)
	}
	p.send("/system/shell\r")
	p.expect(`Root shell on the box`, 15*time.Second)
	time.Sleep(time.Second)
	cliID := sessionID(sessions, "via=ssh", "user=alice")
	const nonRoot = "/system/user/session print terse where (via=ssh or via=shell) and user!=root"
	// Positive control: before the kill the same query does find rows.
	check("before the kill, the query finds the CLI session", strings.Contains(l.rootOK(nonRoot), "user=alice"))
	l.rootOK("/system/user/session kill " + cliID)
	gone := p.exited(15 * time.Second)
	time.Sleep(time.Second)
	check("kill ends the CLI session and its shell", gone && countProcs("FLINTWALL_SHELL_FOR=alice") == 0, gone, bashBefore)
	// The query itself is root's session, which the test's own ssh login makes look like ssh.
	// A where that matches no row is an error in a script (A-860), so "none left" is that error.
	left, leftErr := l.root(nonRoot)
	check("killed sessions are gone from the table", strings.TrimSpace(left) == "" && leftErr != nil &&
		strings.Contains(leftErr.Error(), "no row matches where"), left, leftErr)

	// T-LOGIN-3: lockout by user and source, with IPv6 counted by its /64.
	// sshd has its own per-source penalties, by the same /64, which refuse a source for some
	// seconds after failures, before PAM is asked. So each check waits them out, and reads
	// sshd's log to see the refusal came from the password check, which is ours.
	penalty := 20 * time.Second
	for i := 0; i < 3; i++ {
		l.ssh("carol", cli6, "wrong-"+strconv.Itoa(i), "/system/identity get name", "")
	}
	time.Sleep(penalty)
	r = l.ssh("carol", cli6same, l.pw["carol"], "/system/identity get name", "")
	check("locked out: the same /64, another address, the right password, refused by the password check",
		r.code == 255 && strings.Contains(l.sshdLog.String(), "Failed password for carol from "+cli6same), r)
	r = l.ssh("carol", cli6far, l.pw["carol"], "/system/identity get name", "")
	check("another /64 isn't locked", r.code == 0, r)
	r = l.ssh("carol", cli4, l.pw["carol"], "/system/identity get name", "")
	check("IPv4 isn't locked", r.code == 0, r)
	status := l.rootOK("/system/user get carol locked-until")
	check("the user's status names the locked /64", strings.Contains(status, "2001:db8:1::/64"), status)
	l.rootOK("/system/user unlock carol")
	time.Sleep(penalty)
	r = l.ssh("carol", cli6, l.pw["carol"], "/system/identity get name", "")
	check("unlock clears it", r.code == 0, r)

	// T-CLI-4 and T-CLI-7: stdout is only what was asked for, an export imports as no change,
	// and one changed by hand is exactly that change.
	r = l.ssh("alice", cli4, "key:"+l.key, "/export", "")
	check("ssh /export is a clean file", r.code == 0 && strings.HasPrefix(r.out, "# Flintwall config") && r.stderr == "", r.stderr)
	export := r.out
	r = l.ssh("alice", cli4, "key:"+l.key, "", "/import\n"+export+".\n/diff\n")
	check("an export re-imported is an empty diff", r.code == 0 && strings.TrimSpace(r.out) == "", r)
	changed := strings.Replace(export, "lockout-threshold=3", "lockout-threshold=4", 1)
	r = l.ssh("alice", cli4, "key:"+l.key, "", "/import\n"+changed+".\n/diff detail\n")
	check("one change by hand is that change", r.code == 0 && strings.Count(r.out, "/system/") == 1 && strings.Contains(r.out, "3 -> 4"), r)
	check("a script's candidate is discarded at its end", strings.Contains(r.stderr, "discarded"), r.stderr)

	// T-LOGIN-4: certificates, by principal, and revocation.
	ca := filepath.Join(l.work, "ca")
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "lab-ca", "-f", ca)
	certKey := filepath.Join(l.work, "cert_key")
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", certKey)
	run(t, "ssh-keygen", "-q", "-s", ca, "-I", "alice-cert", "-n", "alice", "-V", "-5m:+1h", certKey+".pub")
	other := filepath.Join(l.work, "other_key")
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", other)
	run(t, "ssh-keygen", "-q", "-s", ca, "-I", "other-cert", "-n", "somebody", "-V", "-5m:+1h", other+".pub")
	caPub, _ := os.ReadFile(ca + ".pub")
	l.rootOK("/system/service/ssh set trusted-user-ca=\""+strings.TrimSpace(string(caPub))+"\"", "/commit")
	r = l.ssh("alice", cli4, "key:"+certKey, "/system/identity get name", "")
	check("a certificate for principal alice", r.code == 0, r)
	r = l.ssh("alice", cli4, "key:"+other, "/system/identity get name", "")
	check("a certificate for another principal", r.code == 255, r)
	certPub, _ := os.ReadFile(certKey + ".pub")
	l.rootOK("/system/service/ssh set revoked-keys=\""+strings.TrimSpace(string(certPub))+"\"", "/commit")
	r = l.ssh("alice", cli4, "key:"+certKey, "/system/identity get name", "")
	check("a revoked key is refused", r.code == 255, r)
	r = l.ssh("alice", cli4, "key:"+l.key, "/system/identity get name", "")
	check("an unrevoked key still works", r.code == 0, r)
	out, err = l.root("/system/service/ssh set revoked-keys=bm90IGEga3Js", "/commit")
	check("a revoked-keys that doesn't parse is refused", err != nil, out)

	// password-auth=no needs a confirm, and refuses passwords while the key works.
	out, err = l.root("/system/service/ssh set password-auth=no", "/commit")
	check("password-auth=no without a confirm is refused", err != nil && strings.Contains(err.Error(), "confirm"), out, err)
	l.rootOK("/system/service/ssh set password-auth=no", "/commit confirm=5m", "/confirm")
	r = l.ssh("alice", cli4, l.pw["alice"], "/system/identity get name", "")
	check("passwords off: the password is refused", r.code == 255, r)
	r = l.ssh("alice", cli6, "key:"+l.key, "/system/identity get name", "")
	check("passwords off: the key works", r.code == 0, r)
	l.rootOK("/system/service/ssh set password-auth=yes", "/commit confirm=5m", "/confirm")

	// T-LOGIN-2: with the core stopped, login still works from the cache, and the CLI says so.
	l.stopDaemon()
	r = l.ssh("alice", cli4, l.pw["alice"], "/system/identity get name", "")
	check("core down: a password logs in, and the CLI says the core isn't answering", r.code == 1 && strings.Contains(r.stderr, "isn't answering"), r)
	r = l.ssh("alice", cli6, "key:"+l.key, "/system/identity get name", "")
	check("core down: the key logs in too", r.code == 1 && strings.Contains(r.stderr, "isn't answering"), r)
	r = l.ssh("alice", cli4, l.pw["alice"]+"x", "/system/identity get name", "")
	check("core down: a wrong password is still refused", r.code == 255, r)

	t.Logf("M6 lab: %d passed, %d failed", ok, bad)
	if bad > 0 {
		t.Logf("sshd log:\n%s", tail(l.sshdLog.String(), 60))
	}
	if testing.Verbose() {
		t.Logf("daemon log:\n%s", tail(l.dlog.String(), 40))
	}
}

// linkLocal reads an interface's link-local address, waiting for duplicate address detection.
func linkLocal(t *testing.T, netns, dev string) string {
	t.Helper()
	for i := 0; i < 100; i++ {
		args := []string{"-6", "-o", "addr", "show", "dev", dev, "scope", "link"}
		if netns != "" {
			args = append([]string{"-n", netns}, args...)
		}
		out, _ := exec.Command("ip", args...).CombinedOutput()
		if f := strings.Fields(string(out)); len(f) > 3 && !strings.Contains(string(out), "tentative") {
			for j, w := range f {
				if w == "inet6" && j+1 < len(f) {
					return strings.Split(f[j+1], "/")[0]
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("no link-local address on %s", dev)
	return ""
}

func tail(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// countProcs counts processes whose environment holds a string.
func countProcs(env string) int {
	dirs, _ := filepath.Glob("/proc/[0-9]*/environ")
	n := 0
	for _, d := range dirs {
		data, err := os.ReadFile(d)
		if err == nil && bytes.Contains(data, []byte(env)) {
			n++
		}
	}
	return n
}

// sessionID finds a session's id in print terse output by its fields.
func sessionID(terse string, has ...string) string {
	for _, l := range strings.Split(terse, "\n") {
		all := true
		for _, h := range has {
			if !strings.Contains(l, h) {
				all = false
			}
		}
		if all {
			for _, f := range strings.Fields(l) {
				if v, ok := strings.CutPrefix(f, "id="); ok {
					return v
				}
			}
		}
	}
	return ""
}
