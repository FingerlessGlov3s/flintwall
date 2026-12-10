//go:build linux

package nettest

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/testenv"
)

// HOSTILE-TYPES-READ-1: a /system/user principal is written, after the options, into the authorized
// principals lines the keys helper hands the SSH daemon. This feeds the worst principals the type
// takes through the product's own line writer to a real sshd, and checks the daemon reads each as the
// principal it is: a certificate naming exactly it logs in, from IPv4 and IPv6; a certificate naming
// only a part of it, or another name, does not. The principals the type refuses (a quote, a comma,
// a space, a control character or a line break, each of which could end a field or a line) never reach the file.
func TestPrincipalsReachTheDaemonAsGiven(t *testing.T) {
	needRoot(t, "sshd is started with its privilege separation")
	sshd := testenv.NeedBinary(t, "sshd") // sshd re-executes itself, and wants its absolute path
	testenv.NeedBinary(t, "ssh")
	testenv.NeedBinary(t, "ssh-keygen")
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	var ty schema.Type
	for _, f := range reg.Object("/system/user").Fields {
		if f.Name == "principals" {
			ty = f.Type
			if l, ok := ty.(schema.ListType); ok {
				ty = l.Elem
			}
		}
	}
	if ty == nil {
		t.Fatal("no principals field")
	}
	for _, bad := range []string{"a\"b", "a,b", "a#b", "a b", "a\nb", "a\tb", "a\rb", "a\"; command=\"x", "vt\vq", "a\x00b", "a\u00a0b", "a\u2028b", "a\u202eb"} {
		if _, err := ty.Normalize(bad); err == nil {
			t.Errorf("the type accepted the principal %q", bad)
		}
	}
	// What the type takes, and what a certificate can name: the worst of it.
	good := []string{"ops", "a'b;c$d", "x{y}*z?[w]|v&u<t>s", "caf\u00e9", "p`q~r!s%t^u=v:w@x/y\\z"}
	var principals []string
	for _, p := range good {
		n, err := ty.Normalize(p)
		if err != nil {
			t.Fatalf("control: the type refused %q: %v", p, err)
		}
		principals = append(principals, n.Str())
	}

	dir := tmpdir(t)
	os.Chmod(dir, 0o755)
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
	}
	ca, host, user := filepath.Join(dir, "ca"), filepath.Join(dir, "host"), filepath.Join(dir, "user")
	for _, k := range []string{ca, host, user} {
		run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", k)
	}
	// The product's writer: a cache with one user, who may log in from loopback on both families.
	c := &login.Cache{Users: login.Users{Version: login.Version, Users: []login.User{{
		Name: "alice", Allowed: []string{"127.0.0.0/8", "::1/128"}, Channels: []string{login.ChannelSSH}, Principals: principals}}}}
	lines := c.PrincipalLines("alice", "127.0.0.1", time.Now())
	if len(lines) != len(principals) {
		t.Fatalf("%d lines for %d principals: %q", len(lines), len(principals), lines)
	}
	for _, l := range lines {
		if strings.ContainsAny(l, "\n\r") {
			t.Fatalf("a line holds a line break: %q", l)
		}
	}
	pfile := filepath.Join(dir, "principals")
	if err := os.WriteFile(pfile, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	port := 20000 + os.Getpid()%20000
	conf := fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nListenAddress ::1\nHostKey %s\nTrustedUserCAKeys %s.pub\nAuthorizedPrincipalsFile %s\n"+
		"PermitRootLogin yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nStrictModes no\nPerSourcePenalties no\nPidFile %s/pid\nLogLevel VERBOSE\n",
		port, host, ca, pfile, dir)
	cf := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(cf, []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := exec.CommandContext(ctx, sshd, "-D", "-e", "-f", cf)
	logf, _ := os.Create(filepath.Join(dir, "sshd.log"))
	srv.Stderr = logf
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); srv.Wait() }()
	eventually(t, 10*time.Second, "sshd listens", func() bool {
		cn, err := net.DialTimeout("tcp6", fmt.Sprintf("[::1]:%d", port), time.Second)
		if err == nil {
			cn.Close()
		}
		return err == nil
	})
	// login signs a certificate naming certPrincipals, and tries it from one address.
	n := 0
	lastOut := ""
	login1 := func(addr string, certPrincipals string) bool {
		n++
		cert := filepath.Join(dir, fmt.Sprintf("user-%d-cert.pub", n))
		run("ssh-keygen", "-q", "-s", ca, "-I", fmt.Sprint("id", n), "-n", certPrincipals, "-V", "-5m:+1h", "-z", fmt.Sprint(n), user+".pub")
		os.Rename(user+"-cert.pub", cert)
		out, err := exec.Command("ssh", "-p", fmt.Sprint(port), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
			"-o", "IdentitiesOnly=yes", "-o", "IdentityFile="+user, "-o", "CertificateFile="+cert, "-o", "ConnectTimeout=5", "root@"+addr, "echo ok").CombinedOutput()
		lastOut = string(out)
		return err == nil && strings.Contains(string(out), "ok")
	}
	for _, addr := range []string{"127.0.0.1", "::1"} {
		for _, p := range principals {
			if !login1(addr, p) {
				t.Errorf("%s: a certificate naming %q was refused: ssh said %q", addr, p, lastOut)
			}
		}
		// Denies, each with the controls above: a part of a principal, a longer name, a name that is
		// not listed, and the text after a character a line or a shell would end at.
		for _, other := range []string{"a'b", "a'b;c$d2", "x", "d", "c$d", "a", "'b;c$d", "vt", "q", "stranger"} {
			if login1(addr, other) {
				t.Errorf("%s: a certificate naming %q, which is no listed principal, was taken", addr, other)
			}
		}
	}
	if t.Failed() {
		data, _ := os.ReadFile(filepath.Join(dir, "sshd.log"))
		t.Logf("sshd said:\n%s", data)
	}
}
