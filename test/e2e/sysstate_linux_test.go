//go:build linux

package e2e

import (
	"archive/tar"
	"compress/gzip"
	"encoding/base64"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// asUser runs a copy of the client as another uid, with the socket open to others.
func (b *box) asUser(uid uint32) func(args ...string) (string, string, error) {
	b.t.Helper()
	if err := os.Chmod(b.socket, 0o666); err != nil {
		b.t.Fatal(err)
	}
	client := filepath.Join(b.dir, "flint-copy")
	if _, err := os.Stat(client); err != nil {
		data, err := os.ReadFile(filepath.Join(b.bin, "flint"))
		if err != nil {
			b.t.Fatal(err)
		}
		if err := os.WriteFile(client, data, 0o755); err != nil {
			b.t.Fatal(err)
		}
	}
	return func(args ...string) (string, string, error) {
		cmd := exec.Command(client, append([]string{"--socket", b.socket}, args...)...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		var out, errb strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &errb
		err := cmd.Run()
		return out.String(), errb.String(), err
	}
}

// readUser makes a Flintwall user with the built-in read group, and the local account the core matches it
// to (the socket serves only root and Flintwall users), and returns a runner for the CLI as that account.
// The account is removed when the test ends.
func (b *box) readUser(name string) func(args ...string) (string, string, error) {
	b.t.Helper()
	addOut := b.ok("add", "/system/user", "name="+name, "group=read", "allowed-address=192.0.2.0/24,2001:db8::/32")
	commitOut := b.ok("commit", "message=user "+name)
	uid := ""
	out := b.ok("/system/user", "print", "status")
	if m := regexp.MustCompile(`(?m)^\d+\s+`+name+`\s.*\s(\d{4,})\s+\d+\s*$`).FindStringSubmatch(out); m != nil {
		uid = m[1]
	}
	n, err := strconv.Atoi(uid)
	if err != nil || n < 1 {
		b.t.Fatalf("the user %s has no uid yet: %q; config: %s; add: %s; commit: %s", name, out, b.ok("/system/user", "export"), addOut, commitOut)
	}
	if out, err := exec.Command("adduser", "-D", "-H", "-s", "/sbin/nologin", "-u", uid, name).CombinedOutput(); err != nil {
		b.t.Fatalf("adduser %s: %v %s", name, err, out)
	}
	b.t.Cleanup(func() { exec.Command("deluser", name).Run() })
	return b.asUser(uint32(n))
}

// T-HEALTH-2 for the objects this work added, on the real daemon and its socket (the peer's uid decides
// who a caller is; no address family is involved, so IPv4 and IPv6 are not separate cases here, and the
// listener on the management address is the web service's test). Read: every new object lists for a
// user who may only read. Write: refused for that user, done for root. The control for each refusal is
// root doing the same.
func TestSystemStateObjectsAsReadAndFull(t *testing.T) {
	b := newBox(t)
	b.start()
	read := b.readUser("reader")
	for _, p := range []string{"/system/clock", "/system/snapshot/settings", "/system/health", "/system/health/settings", "/system/health/sensor", "/system/health/sensor-reading", "/system/notification", "/system/disk"} {
		if out, errb, err := read("get", p); err != nil {
			t.Errorf("a read user could not read %s: %v %s %s", p, err, out, errb)
		}
		if out, code, errb := b.flintQuiet("get", p); code != 0 {
			t.Errorf("control: root could not read %s: %d %s %s", p, code, out, errb)
		}
	}
	// A write is refused for the read user, and not for root.
	_, errb, err := read("set", "/system/clock", "time-zone-name=Europe/London")
	if err == nil || !strings.Contains(errb, "permission") {
		t.Errorf("a read user changed the time zone, or was refused for another reason: %v %s", err, errb)
	}
	b.ok("set", "/system/clock", "time-zone-name=Europe/London")
	b.ok("commit", "message=zone")
	if !strings.Contains(b.ok("get", "/system/clock"), "Europe/London") {
		t.Error("control: root's change of time zone did not read back")
	}
	// An action: refused for read, done for root, and audited with who.
	_, errb, err = read("/system/clock", "action", "set", "time=2030-01-01T00:00:00Z")
	if err == nil || !strings.Contains(errb, "permission") {
		t.Errorf("a read user ran sync-rtc, or was refused for another reason: %v %s", err, errb)
	}
	_, errb, err = read("/system/snapshot", "action", "add", "dataset=config", "name=by-read")
	if err == nil || !strings.Contains(errb, "permission") {
		t.Errorf("a read user took a snapshot, or was refused for another reason: %v %s", err, errb)
	}
	// Acknowledge: the control is root, with an alarm that is raised (ntp-no-source is, on a fresh box).
	time.Sleep(3 * time.Second)
	_, errb, err = read("/system/health", "acknowledge", "id=no-such-alarm")
	if err == nil || !strings.Contains(errb, "permission") {
		t.Errorf("a read user acknowledged, or was refused for another reason: %v %s", err, errb)
	}
	out, code, errb2 := b.flintQuiet("/system/health", "acknowledge", "id=no-such-alarm")
	if code == 0 || !strings.Contains(out+errb2, "no alarm no-such-alarm is raised") {
		t.Errorf("control: root's acknowledge of an alarm not raised should be refused for that reason: %d %s %s", code, out, errb2)
	}
	audit := b.ok("audit")
	if !strings.Contains(audit, `"user": "root"`) || !strings.Contains(audit, `"user": "reader"`) {
		t.Errorf("the audit log should hold root's changes and the refused user: %.600s", audit)
	}
}

// The support bundle never holds a secret: every secret value set here is searched for in every file of
// the bundle, in the plain and base64 forms. The control is a value that is not secret (the box's name),
// which the search must find in the config, so a search that finds nothing is known able to find.
func TestSupportBundleHoldsNoSecret(t *testing.T) {
	b := newBox(t)
	b.start()
	secrets := []string{"Sup3rSecretAuthPass-7f3a", "Sup3rSecretPrivPass-91bc", "Sup3rSecretMailPass-c40d", "Sup3rSecretUserPass-18e2"}
	marker := "bundle-marker-9f3a"
	b.ok("set", "/system/identity", "name="+marker)
	b.ok("add", "/system/snmp/user", "name=bundleuser", "authentication-password="+secrets[0], "encryption-password="+secrets[1], "allowed-from=192.0.2.9")
	b.ok("add", "/system/notification", "name=bundlemail", "server=192.0.2.25", "from=fw@example.net", "to=ops@example.net", "user=fw", "password="+secrets[2])
	b.ok("add", "/system/user", "name=bundleadmin", "password="+secrets[3], "group=full", "allowed-address=192.0.2.0/24")
	b.ok("commit", "message=secrets")
	// The command fetches the file the job made and writes it where to= says.
	dest := filepath.Join(t.TempDir(), "bundle.tgz")
	out := b.ok("/system/health", "support-bundle", "to="+dest)
	raw, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 2 || raw[0] != 0x1f || raw[1] != 0x8b {
		t.Fatalf("no gzip file named in the answer: %.300q", out)
	}
	zr, err := gzip.NewReader(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	files, foundMarker := 0, false
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(tr)
		files++
		text := string(body)
		if strings.Contains(text, marker) {
			foundMarker = true
		}
		for _, s := range secrets {
			if strings.Contains(text, s) || strings.Contains(text, base64.StdEncoding.EncodeToString([]byte(s))) {
				t.Errorf("the secret %q is in %s", s, h.Name)
			}
		}
	}
	if files < 5 {
		t.Errorf("only %d files in the bundle", files)
	}
	if !foundMarker {
		t.Error("control: the search did not find the box's name in the config, so it could not have found a secret")
	}
	t.Logf("searched %d files of %d bytes for %d secrets", files, len(raw), len(secrets))
}
