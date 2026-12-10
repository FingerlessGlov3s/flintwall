//go:build linux

package nettest

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestHelperAuthServer is a registry that wants a token, and the token server it names, on one process
// (CT-AUTHHOSTS-1). FLINTWALL_AUTHSRV is the directory of the lab's certificate. The registry is on 8443 and
// answers any request without the right token with 401 and a Bearer challenge whose realm is the token
// server on 8444, on the host that matches the registry's family (auth4 for reg4, auth6 for reg6); with the
// token it answers 404 (no such manifest), so a pull that got that far shows it was let in. The token
// server gives the token "good" to anyone. Every request is printed: "REG <host> <auth header>" and
// "TOK <host> <user>".
func TestHelperAuthServer(t *testing.T) {
	dir := os.Getenv("FLINTWALL_AUTHSRV")
	if dir == "" {
		t.Skip("a helper, run by the container tests")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "srv.pem"), filepath.Join(dir, "srv.key"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	var mu sync.Mutex
	say := func(f string, a ...any) {
		mu.Lock()
		fmt.Printf(f+"\n", a...)
		mu.Unlock()
	}
	reg := http.NewServeMux()
	reg.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.Host)
		say("REG %s %s", host, r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") == "Bearer good" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}`))
			return
		}
		realm := ctAuth4
		if host == ctReg6 {
			realm = ctAuth6
		}
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="https://%s:8444/token",service="lab"`, realm))
		w.WriteHeader(http.StatusUnauthorized)
	})
	tok := http.NewServeMux()
	tok.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.Host)
		u, _, _ := r.BasicAuth()
		say("TOK %s %s", host, u)
		json.NewEncoder(w).Encode(map[string]any{"token": "good", "expires_in": 60})
	})
	for addr, h := range map[string]http.Handler{"[::]:8443": reg, "[::]:8444": tok} {
		ln, err := tls.Listen("tcp", addr, cfg)
		if err != nil {
			t.Fatal(err)
		}
		go http.Serve(ln, h)
	}
	say("READY")
	select {}
}

// TestContainerRegistryAuthHosts is CT-AUTHHOSTS-1: a registry's auth-hosts, read back. A registry on a lab
// host answers 401 with a Bearer realm on a second host, and a token server there gives a token. The pull is
// made on IPv4 (a registry name and a token host that exist on IPv4 only) and on IPv6 (both on IPv6 only):
//
//   - with the realm host not listed the pull is refused, the message names the realm, and the token server
//     never sees a request (so the credentials were not sent there);
//   - with another host listed it is refused the same way (the list is not a wildcard);
//   - with the realm host listed the token server is asked, with the row's user name, and the registry then
//     sees the token it gave and answers "no manifest", which the pull reports instead of the refusal: the
//     positive control that the refusal is the list's doing.
// T-CT-17: a registry's auth-hosts, listed and unlisted.
func TestContainerRegistryAuthHosts(t *testing.T) {
	l := newCTLab(t)
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", l.wan.Name, self, "-test.run=^TestHelperAuthServer$", "-test.v")
	cmd.Env = append(os.Environ(), "FLINTWALL_AUTHSRV="+l.regDir)
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	var mu sync.Mutex
	var lines []string
	ready := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			ln := sc.Text()
			if strings.Contains(ln, "READY") {
				ready <- true
			}
			if strings.HasPrefix(ln, "REG ") || strings.HasPrefix(ln, "TOK ") {
				mu.Lock()
				lines = append(lines, ln)
				mu.Unlock()
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(15 * time.Second):
		t.Fatal("the authenticating registry didn't start")
	}
	seen := func(prefix string) int {
		mu.Lock()
		defer mu.Unlock()
		n := 0
		for _, ln := range lines {
			if strings.HasPrefix(ln, prefix) {
				n++
			}
		}
		return n
	}
	l.manager()
	x := l.b.Begin()
	for _, r := range []struct{ name, host string }{{"auth4", ctReg4 + ":8443"}, {"auth6", ctReg6 + ":8443"}} {
		x.Add("/container/registry", obj{"name": r.name, "host": r.host, "trusted-key": []string{strings.TrimSpace(l.trusted)},
			"ca-certificate": "lab-ca", "username": "puller", "password": "a password for the token server", "pull-timeout": "20s"})
	}
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("the registries: %s %s", r.Status, r.raw)
	}
	setHosts := func(name string, hosts []string) {
		t.Helper()
		x := l.b.Begin()
		x.Set("/container/registry", name, obj{"auth-hosts": hosts})
		if r := x.commitAcked(); r.Status != "applied" && r.Status != "no-change" {
			t.Fatalf("auth-hosts of %s: %s %s", name, r.Status, r.raw)
		}
	}
	for _, f := range []struct {
		fam                   family
		name, regHost, tokHost string
	}{{ipv4, "auth4", ctReg4, ctAuth4}, {ipv6, "auth6", ctReg6, ctAuth6}} {
		f := f
		ref := f.regHost + ":8443/apps/x:v1"
		tokBefore, regBefore := seen("TOK "), seen("REG ")
		// Not listed: refused, and the token server was never asked.
		code, body := l.pullRaw(ref)
		if code == 200 || !strings.Contains(body, "auth-hosts") || !strings.Contains(body, f.tokHost) {
			t.Errorf("%s: unlisted realm host: %d %.300s", f.fam.name, code, body)
		}
		if seen("REG ") == regBefore {
			t.Errorf("%s: control: the registry was not reached at all", f.fam.name)
		}
		if seen("TOK ") != tokBefore {
			t.Errorf("%s: the token server was asked although its host is not listed", f.fam.name)
		}
		// Another host listed: the same.
		setHosts(f.name, []string{"somewhere-else.example.net"})
		code, body = l.pullRaw(ref)
		if code == 200 || !strings.Contains(body, "auth-hosts") || seen("TOK ") != tokBefore {
			t.Errorf("%s: another host listed: %d %.300s (token requests %d)", f.fam.name, code, body, seen("TOK ")-tokBefore)
		}
		// Listed: the token server is asked as the row's user, and the registry sees the token.
		setHosts(f.name, []string{f.tokHost})
		regMid := seen("REG ")
		code, body = l.pullRaw(ref)
		if strings.Contains(body, "auth-hosts") {
			t.Errorf("%s: control: the realm host is listed and the pull is still refused for it: %d %.300s", f.fam.name, code, body)
		}
		if seen("TOK "+f.tokHost+" puller") != 1 {
			t.Errorf("%s: the token server saw %d requests from the user, want 1: %v", f.fam.name, seen("TOK "+f.tokHost+" puller"), lines)
		}
		mu.Lock()
		got := false
		for _, ln := range lines[regMid:] {
			got = got || ln == "REG "+f.regHost+" Bearer good"
		}
		mu.Unlock()
		if !got {
			t.Errorf("%s: the registry never saw the token it gave: %v", f.fam.name, lines[regMid:])
		}
		if code == 200 {
			t.Errorf("%s: a pull of an image the registry doesn't have succeeded: %.300s", f.fam.name, body)
		}
		t.Logf("%s: listed pull answered %d: %.200s", f.fam.name, code, body)
	}
}
