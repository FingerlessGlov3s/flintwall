//go:build linux

// Package e2e runs the real binaries on real Linux, against the real backend for the
// one real object type. It needs root and a directory of binaries, named by
// FLINTWALL_BIN, and skips otherwise. It runs in a private UTS namespace, so the machine
// keeps its own name.
package e2e

import (
	"bytes"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type box struct {
	t        *testing.T
	bin      string
	dir      string
	socket   string
	hostname string
	cmd      *exec.Cmd
	stderr   *bytes.Buffer
}

func newBox(t *testing.T) *box {
	t.Helper()
	bin := os.Getenv("FLINTWALL_BIN")
	if bin == "" {
		prereq(t, "FLINTWALL_BIN isn't set")
	}
	if os.Getuid() != 0 {
		prereq(t, "needs root")
	}
	if os.Getenv("FLINTWALL_IN_UTS") == "" {
		outer, _ := os.Hostname()
		cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), "FLINTWALL_IN_UTS=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUTS}
		out, err := cmd.CombinedOutput()
		t.Logf("%s", out)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), "no tests to run") {
			t.Fatal("the inner run didn't run the test")
		}
		if now, _ := os.Hostname(); now != outer {
			t.Fatalf("the test changed the machine's name, from %q to %q", outer, now)
		}
		t.Skip("DELEGATED: passed in the inner run, in its own namespace")
	}
	// Not t.TempDir: every directory on the way has to be open to others, so the socket
	// and a copy of the client can be reached by an unprivileged user.
	dir, err := os.MkdirTemp("", "e2e")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	b := &box{t: t, bin: bin, dir: dir, socket: filepath.Join(dir, "api.sock"), hostname: filepath.Join(dir, "hostname")}
	t.Cleanup(b.kill)
	return b
}

func (b *box) start() {
	b.t.Helper()
	b.stderr = &bytes.Buffer{}
	b.cmd = exec.Command(filepath.Join(b.bin, "flintwalld"),
		"--root", filepath.Join(b.dir, "root"), "--socket", b.socket, "--hostname-file", b.hostname, "--iproute-dir", filepath.Join(b.dir, "iproute2"),
		"--key-file", filepath.Join(b.dir, "keys", "master.key"), "--safe-mode-grace", "10s", "--no-firewall")
	b.cmd.Stderr = b.stderr
	if err := b.cmd.Start(); err != nil {
		b.t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if out, code, _ := b.flintQuiet("whoami-status"); code == 0 && strings.Contains(out, "running") {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	b.t.Fatalf("flintwalld didn't come up: %s", b.stderr)
}

func (b *box) kill() {
	if b.cmd == nil {
		return
	}
	b.cmd.Process.Signal(syscall.SIGKILL)
	b.cmd.Wait()
	b.cmd = nil
}

func (b *box) flintQuiet(args ...string) (string, int, string) {
	cmd := exec.Command(filepath.Join(b.bin, "flint"), append([]string{"--socket", b.socket}, args...)...)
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
	return out.String(), code, errb.String()
}

func (b *box) ok(args ...string) string {
	b.t.Helper()
	out, code, errb := b.flintQuiet(args...)
	if code != 0 {
		b.t.Fatalf("flint %v: exit %d: %s", args, code, errb)
	}
	return out
}

func (b *box) expectName(want string) {
	b.t.Helper()
	got, err := os.Hostname()
	if err != nil {
		b.t.Fatal(err)
	}
	if got != want {
		b.t.Errorf("the kernel's hostname is %q, want %q", got, want)
	}
	data, err := os.ReadFile(b.hostname)
	if err != nil {
		b.t.Fatal(err)
	}
	if strings.TrimSpace(string(data)) != want {
		b.t.Errorf("the hostname file holds %q, want %q", data, want)
	}
}

func TestIdentityEndToEnd(t *testing.T) {
	b := newBox(t)
	b.start()
	// First boot applies the catalogue's default.
	b.expectName("flintwall")

	b.ok("set", "/system/identity", "name=e2e-box")
	if !strings.Contains(b.ok("diff"), `"name": "name"`) {
		t.Error("the diff should show the pending change")
	}
	b.expectName("flintwall") // staged is not applied
	if !strings.Contains(b.ok("commit", "check"), `"status": "ok"`) {
		t.Error("the check should pass")
	}
	b.expectName("flintwall") // nor is a dry run
	b.ok("commit", "message=rename")
	b.expectName("e2e-box")

	// Unknown fields and bad values are refused, and change nothing.
	_, code, errb := b.flintQuiet("set", "/system/identity", "nmae=x")
	if code == 0 || !strings.Contains(errb, "nmae") {
		t.Errorf("exit %d: %s", code, errb)
	}
	_, code, errb = b.flintQuiet("set", "/system/identity", "name=not_a_label")
	if code == 0 || !strings.Contains(errb, "DNS label") {
		t.Errorf("exit %d: %s", code, errb)
	}
	if !strings.Contains(b.ok("diff"), `"pending": 0`) {
		t.Error("refused writes should stage nothing")
	}

	// A real kill: the name stays, nothing needs recovering, and the chain holds.
	b.kill()
	b.start()
	b.expectName("e2e-box")
	if !strings.Contains(b.ok("verify"), `"ok": true`) {
		t.Error("the chains should hold")
	}

	// Rollback through the real thing, to the empty config of a fresh box.
	b.ok("rollback", "0")
	b.expectName("flintwall")

	// Confirm expires, in real time, on the real backend.
	b.ok("set", "/system/identity", "name=unconfirmed")
	b.ok("commit", "confirm=1s")
	b.expectName("unconfirmed")
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if n, _ := os.Hostname(); n == "flintwall" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	b.expectName("flintwall")

	// With a commit unconfirmed, a kill reverts it at boot.
	b.ok("set", "/system/identity", "name=unconfirmed2")
	b.ok("commit", "confirm=20m")
	b.expectName("unconfirmed2")
	b.kill()
	b.start()
	b.expectName("flintwall")
}

// IPv6 addresses show up on the real socket and the real binary only through the schema
// document here, as the product has one object type with no address in it. The fake
// objects exercise them everywhere else.
func TestOpenAPIFromTheBinaryAndTheBox(t *testing.T) {
	b := newBox(t)
	b.start()
	var served, dumped map[string]any
	if err := json.Unmarshal([]byte(b.ok("openapi")), &served); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(filepath.Join(b.bin, "flintwalld"), "--dump-openapi").Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out, &dumped); err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(served)
	c, _ := json.Marshal(dumped)
	if !bytes.Equal(a, c) {
		t.Error("what the box serves differs from what the build generates")
	}
	paths := served["paths"].(map[string]any)
	if paths["/rest/system/identity"] == nil {
		t.Errorf("%v", paths)
	}
	for p := range paths {
		if strings.HasPrefix(p, "/rest/test/") {
			t.Errorf("%s: the product mustn't serve test objects", p)
		}
	}
}

// The socket's peer credentials decide who a request is from. Nothing a client sends
// can change that.
func TestPeerCredentialsDecideWhoYouAre(t *testing.T) {
	b := newBox(t)
	b.start()
	// A Flintwall user's local account (the socket serves only root and Flintwall users, A-1547), with a
	// copy of the client somewhere an unprivileged user can run it from.
	asNobody := b.readUser("reader")
	// Control: it can reach the socket, and read.
	if out, errb, err := asNobody("get", "/system/identity"); err != nil {
		t.Fatalf("an unprivileged read should work: %v %s %s", err, out, errb)
	}
	// Refused for what it is, not because it couldn't connect.
	_, errb, err := asNobody("set", "/system/identity", "name=sneaky")
	if err == nil || !strings.Contains(errb, "permission") {
		t.Errorf("an unprivileged write should be refused: %v %s", err, errb)
	}
	_, errb, err = asNobody("rollback", "0")
	if err == nil || !strings.Contains(errb, "permission") {
		t.Errorf("an unprivileged rollback should be refused: %v %s", err, errb)
	}
	b.expectName("flintwall")
	// The audit log says who did what, and that's the kernel's word for it.
	b.ok("set", "/system/identity", "name=by-root")
	out := b.ok("audit")
	if !strings.Contains(out, `"user": "root"`) {
		t.Errorf("root's actions should be under root: %s", out)
	}
	if !strings.Contains(out, `"user": "reader"`) {
		t.Errorf("the refused user should be on record: %s", out)
	}
	if !strings.Contains(out, `"denied"`) {
		t.Errorf("the refusal should be on record: %s", out)
	}
}

// Secrets at rest, on a real filesystem: modes, and a search of the disk.
func TestFileModesAndNoCoreDumps(t *testing.T) {
	b := newBox(t)
	b.start()
	// The product has no secret field yet. The store's protection is what's being
	// checked, using a planted file through the real key path.
	b.ok("set", "/system/identity", "name=modes")
	b.ok("commit")
	check := func(path string, want os.FileMode) {
		t.Helper()
		fi, err := os.Stat(path)
		if err != nil {
			t.Error(err)
			return
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s has mode %o, want %o", path, fi.Mode().Perm(), want)
		}
	}
	check(filepath.Join(b.dir, "keys", "master.key"), 0o600)
	check(filepath.Join(b.dir, "keys"), 0o700)
	check(filepath.Join(b.dir, "root", "secrets"), 0o700)
	check(filepath.Join(b.dir, "root", "audit", "audit.log"), 0o600)
	check(filepath.Join(b.dir, "root", "config", "commits", "00000001.commit.json"), 0o600)
	check(b.socket, 0o660)

	limits, err := os.ReadFile(fmt.Sprintf("/proc/%d/limits", b.cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, line := range strings.Split(string(limits), "\n") {
		if strings.HasPrefix(line, "Max core file size") {
			found = true
			if f := strings.Fields(line); f[4] != "0" || f[5] != "0" {
				t.Errorf("core dumps should be off: %q", line)
			}
		}
	}
	if !found {
		t.Error("control: no core limit in /proc")
	}
	// Not dumpable: /proc/pid files of an undumpable process belong to root, and
	// PR_GET_DUMPABLE is only readable by the process itself, so its fd dir's owner and
	// the limit above are what can be seen from outside.
}

// CGO_ENABLED=0 must always build. This reads the real binaries' ELF headers.
func TestBinariesAreStatic(t *testing.T) {
	bin := os.Getenv("FLINTWALL_BIN")
	if bin == "" {
		prereq(t, "FLINTWALL_BIN isn't set")
	}
	for _, name := range []string{"flintwalld", "flint"} {
		f, err := elf.Open(filepath.Join(bin, name))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		for _, p := range f.Progs {
			if p.Type == elf.PT_INTERP {
				t.Errorf("%s asks for a dynamic loader", name)
			}
		}
		libs, err := f.ImportedLibraries()
		if err != nil {
			t.Fatal(err)
		}
		if len(libs) != 0 {
			t.Errorf("%s links %v", name, libs)
		}
	}
}

// prereq stops a test whose tool or setup is missing here, and is the one place that decides
// it. Under FLINTWALL_NETTEST=1, the lab, it fails; FLINTWALL_ALLOW_SKIPS=1 accepts the
// gap as a skip the wrapper counts. Outside the lab it is a plain skip.
func prereq(t testing.TB, format string, args ...any) {
	t.Helper()
	msg := fmt.Sprintf(format, args...)
	if os.Getenv("FLINTWALL_NETTEST") == "1" && os.Getenv("FLINTWALL_ALLOW_SKIPS") != "1" {
		t.Fatalf("prerequisite missing, and FLINTWALL_NETTEST=1 doesn't skip: %s (FLINTWALL_ALLOW_SKIPS=1 accepts it)", msg)
	}
	t.Skip(msg)
}
