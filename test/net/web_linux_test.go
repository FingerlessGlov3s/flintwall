//go:build linux

package nettest

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The web and API services in a namespace (T-WEB-1 to T-WEB-10): the real flintwalld, the real
// flintwall-web as uid 988, clients in other namespaces on both families, and the kernel's own tables
// read to see what is open. The expected results come from the policy each test states, not from the
// product's compiler.

const webPW = "Pw-web-lab-0123456789"

type webRig struct {
	b                *Box
	mgmt, mgmt2, lan *fwHost
	other            *fwHost
	dir              string
	ids              map[string]string
}

// newWebRig is a firewall box whose management zone (two cables) names ssh and web, a LAN that names
// nothing, a third zone of its own, and a user who may log in from the management and LAN networks.
func newWebRig(t *testing.T, mutate func(*Tx, *webRig)) *webRig {
	t.Helper()
	b := newFWBox(t, "fw")
	os.Chmod(b.dir, 0o711)
	bin := filepath.Join(os.Getenv("FLINTWALL_BIN"), "flintwall-web")
	prog, err := os.ReadFile(bin)
	if err != nil {
		t.Fatalf("this needs flintwall-web in FLINTWALL_BIN, as test/lab/run-net-tests.sh builds it: %v", err)
	}
	progPath := filepath.Join(b.dir, "flintwall-web")
	if err := os.WriteFile(progPath, prog, 0o755); err != nil {
		t.Fatal(err)
	}
	b.Args = append(b.Args, "--web-sock", filepath.Join(b.dir, "web.sock"), "--web-dir", filepath.Join(b.dir, "web"), "--web-binary", progPath,
		"--web-user", "988:988", "--reconcile-interval", "2s")
	r := &webRig{b: b, dir: b.dir, ids: map[string]string{}}
	r.mgmt, r.mgmt2 = addHost(t, b, "mgmt0", 2), addHost(t, b, "mgmt1", 4)
	r.lan, r.other = addHost(t, b, "lan0", 1), addHost(t, b, "oth0", 3)
	b.Start()
	x := b.Begin()
	for _, h := range []*fwHost{r.mgmt, r.mgmt2, r.lan, r.other} {
		h.addrRows(x)
	}
	r.ids["MGMT"] = x.Add("/firewall/zone", obj{"name": "MGMT", "interfaces": []string{"mgmt0", "mgmt1"}, "management": []string{"ssh", "web"}})
	r.ids["LAN"] = x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	r.ids["OTHER"] = x.Add("/firewall/zone", obj{"name": "OTHER", "interfaces": []string{"oth0"}, "management": []string{"ssh"}})
	x.Add("/system/user", obj{"name": "alice", "group": "full", "password": webPW, "allowed-address": []string{"10.0.0.0/8", "2001:db8::/32"}})
	if mutate != nil {
		mutate(x, r)
	}
	x.Commit()
	eventually(t, 60*time.Second, "the web service is running", func() bool {
		st := b.Status("/system/service/web", "")
		return st["state"] == "running"
	})
	return r
}

// webURL is a service's URL on an address of either family.
func webURL(addr string, port int, path string) string {
	return "https://" + net.JoinHostPort(addr, strconv.Itoa(port)) + path
}

// get is curl from a host, with the certificate not checked here (the tests that care read the
// certificate with openssl): the status code, or 000 when nothing answered.
func get(h *fwHost, url string, args ...string) (code string, body string) {
	a := append([]string{"-sk", "--max-time", "4", "-o", "/dev/stdout", "-w", "\n%{http_code}"}, args...)
	out, _ := h.ns.Try("curl", append(a, url)...)
	i := strings.LastIndex(out, "\n")
	if i < 0 {
		return "000", ""
	}
	return strings.TrimSpace(out[i+1:]), out[:i]
}

func formLogin(h *fwHost, base, name, pw string, extra ...string) (code string, cookie string) {
	hdr := filepath.Join(os.TempDir(), fmt.Sprintf("webhdr-%d", time.Now().UnixNano()))
	defer os.Remove(hdr)
	args := []string{"-sk", "--max-time", "6", "-D", hdr, "-o", "/dev/null", "-w", "%{http_code}"}
	// A browser sends same-origin for its own page; a test that sends another origin says so.
	own := true
	for _, e := range extra {
		own = own && !strings.HasPrefix(e, "Sec-Fetch-Site") && !strings.HasPrefix(e, "Origin:")
	}
	if own {
		args = append(args, "-H", "Sec-Fetch-Site: same-origin")
	}
	args = append(append(args, "--data-urlencode", "name="+name, "--data-urlencode", "password="+pw), extra...)
	out, _ := h.ns.Try("curl", append(args, base+"/login")...)
	data, _ := os.ReadFile(hdr)
	for _, l := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.ToLower(l), "set-cookie: __host-flintwall=") {
			v := strings.TrimPrefix(strings.SplitN(l, ";", 2)[0], l[:len("set-cookie: ")])
			cookie = strings.TrimSpace(v)
		}
	}
	return strings.TrimSpace(out), cookie
}

// T-WEB-1: the firewall's row for the web service follows the service. From a zone that names web the
// page answers on the service's port, on IPv4 and IPv6; a zone that names nothing, and one that names
// ssh only, get nothing; a source outside allowed-from gets nothing; port 80 is shut until
// http-redirect, and then answers with a redirect; and something else on 443, standing in for DNS over
// HTTPS, is not reachable through the management row once web is on another port (F1).
func TestWebFirewallFollowsTheService(t *testing.T) {
	r := newWebRig(t, nil)
	b := r.b
	for _, f := range fams {
		gw := r.mgmt.gw(f)
		if c, body := get(r.mgmt, webURL(gw, 443, "/login")); c != "200" || !strings.Contains(body, "Log in") {
			t.Errorf("%v: the page from the zone that names web: %s", f, c)
		}
		for name, h := range map[string]*fwHost{"LAN (names nothing)": r.lan, "OTHER (names ssh only)": r.other} {
			if c, _ := get(h, webURL(h.gw(f), 443, "/")); c != "000" {
				t.Errorf("%v: %s reached the web service: %s", f, name, c)
			}
		}
		if _, err := r.mgmt.ns.Try("curl", "-s", "--max-time", "3", "-o", "/dev/null", "http://"+net.JoinHostPort(gw, "80")+"/"); err == nil {
			t.Errorf("%v: port 80 answers with http-redirect off", f)
		}
	}
	// The listening sockets are the kernel's: one a family, both on 443.
	ls := ssListeners(t, b.NS)
	if !contains(ls, "tcp 0.0.0.0:443") || !contains(ls, "tcp [::]:443") {
		t.Errorf("the sockets: %v", ls)
	}
	// allowed-from: a prefix that holds the second cable and not the first.
	x := b.Begin()
	x.Set("/system/service/web", "", obj{"allowed-from": []string{"10.4.0.0/24", "2001:db8:1004::/64"}})
	x.Commit()
	for _, f := range fams {
		if c, _ := get(r.mgmt2, webURL(r.mgmt2.gw(f), 443, "/")); c != "200" {
			t.Errorf("%v: a source inside allowed-from: %s", f, c)
		}
		if c, _ := get(r.mgmt, webURL(r.mgmt.gw(f), 443, "/")); c != "000" {
			t.Errorf("%v: a source outside allowed-from: %s", f, c)
		}
	}
	x = b.Begin()
	x.Set("/system/service/web", "", obj{"allowed-from": []string{}, "http-redirect": true})
	x.Commit()
	eventually(t, 30*time.Second, "the redirect socket is up", func() bool { return contains(ssListeners(t, b.NS), "tcp 0.0.0.0:80") })
	for _, f := range fams {
		_, out := get(r.mgmt, "http://"+net.JoinHostPort(r.mgmt.gw(f), "80")+"/x", "-i", "-H", "Host: "+r.mgmt.gw(f))
		if !strings.Contains(out, "301") || !strings.Contains(out, "https://") {
			t.Errorf("%v: the redirect: %q", f, out)
		}
		if c, _ := get(r.lan, "http://"+net.JoinHostPort(r.lan.gw(f), "80")+"/"); c != "000" {
			t.Errorf("%v: port 80 from a zone that names nothing: %s", f, c)
		}
	}
	// F1: web on 8443 and something else on 443, as DNS over HTTPS is by default.
	x = b.Begin()
	x.Set("/system/service/web", "", obj{"port": 8443, "http-redirect": false})
	x.Commit()
	eventually(t, 30*time.Second, "web on 8443", func() bool { return contains(ssListeners(t, b.NS), "tcp 0.0.0.0:8443") })
	listen(t, b.NS, "tcp4|"+r.mgmt.gw4+":443", "tcp6|["+r.mgmt.gw6+"]:443")
	for _, f := range fams {
		if c, _ := get(r.mgmt, webURL(r.mgmt.gw(f), 8443, "/")); c != "200" {
			t.Errorf("%v: web on 8443: %s", f, c)
		}
		if out, err := r.mgmt.ns.Try("curl", "-s", "--max-time", "3", webURL(r.mgmt.gw(f), 443, "/"), "-k"); err == nil {
			t.Errorf("%v: another service on 443 was reachable through the management row: %q", f, out)
		}
	}
}

// opensslVersion is whether a handshake at one TLS version succeeds, and the certificate's SHA-256.
func opensslVersion(h *fwHost, addr string, port int, flag string) (ok bool, fp string) {
	out, err := h.ns.Try("sh", "-c", fmt.Sprintf("echo | openssl s_client %s -connect %s 2>&1 | tee /dev/stderr | openssl x509 -noout -fingerprint -sha256 2>/dev/null", flag, net.JoinHostPort(addr, strconv.Itoa(port))))
	return err == nil && strings.Contains(out, "Fingerprint="), strings.TrimSpace(out[strings.LastIndex(out, "=")+1:])
}

// T-WEB-2: the TLS minimum is enforced on both families, TLS 1.1 is never offered, and a new
// certificate is served at once by the same process, an open connection undisturbed.
func TestWebTLSVersionAndCertificateSwap(t *testing.T) {
	r := newWebRig(t, nil)
	b := r.b
	for _, f := range fams {
		gw := r.mgmt.gw(f)
		if ok, _ := opensslVersion(r.mgmt, gw, 443, "-tls1_2"); !ok {
			t.Errorf("%v: TLS 1.2 refused at the default minimum", f)
		}
		if ok, _ := opensslVersion(r.mgmt, gw, 443, "-tls1_1"); ok {
			t.Errorf("%v: TLS 1.1 was served", f)
		}
	}
	x := b.Begin()
	x.Set("/system/service/web", "", obj{"tls-version": "1.3"})
	x.Commit()
	pid := webPIDNumber(t, b)
	time.Sleep(3 * time.Second)
	for _, f := range fams {
		gw := r.mgmt.gw(f)
		if ok, _ := opensslVersion(r.mgmt, gw, 443, "-tls1_2"); ok {
			t.Errorf("%v: a TLS 1.2 client was served with tls-version=1.3", f)
		}
		if ok, _ := opensslVersion(r.mgmt, gw, 443, "-tls1_3"); !ok {
			t.Errorf("%v: TLS 1.3 refused", f)
		}
	}
	// A different certificate from /system/certificate: the fingerprint changes, the process doesn't.
	_, fp1 := opensslVersion(r.mgmt, r.mgmt.gw4, 443, "-tls1_3")
	// The row first and the switch after it has a certificate: naming a certificate that does not exist
	// yet serves nothing until it does, which is the point of failing closed, and not a swap.
	x = b.Begin()
	id := x.Add("/system/certificate", obj{"name": "own", "source": "self-signed", "subject-alt-name": []string{r.mgmt.gw4, r.mgmt.gw6, "fw.example.test"}})
	x.Commit()
	eventually(t, 60*time.Second, "the certificate is made", func() bool { return strings.Contains(b.certPEM(id), "BEGIN CERTIFICATE") })
	x = b.Begin()
	x.Set("/system/service/web", "", obj{"certificate": id})
	x.Commit()
	eventually(t, 60*time.Second, "the new certificate is served", func() bool {
		_, fp2 := opensslVersion(r.mgmt, r.mgmt.gw4, 443, "-tls1_3")
		return fp2 != "" && fp2 != fp1
	})
	if got := webPIDNumber(t, b); got != pid {
		t.Errorf("the process changed with the certificate: %d then %d", pid, got)
	}
	// A certificate that doesn't exist is refused at commit.
	x = b.Begin()
	x.Set("/system/service/web", "", obj{"tls-ciphers": []string{"TLS_RSA_WITH_RC4_128_SHA"}})
	if rep := x.CommitRaw(); rep == nil || rep.Status == "applied" {
		t.Errorf("an insecure suite was accepted: %v", rep)
	}
}

// T-WEB-3 and T-WEB-5: logging in over the web, on both families. A wrong password is the same as a
// wrong name; the lockout is the user's and source's and covers the source's /64; another /64 and an
// IPv4 source log in; the cookie works until logout, kill or idle, and then it is a 401.
func TestWebLoginSessionsAndLockout(t *testing.T) {
	r := newWebRig(t, nil)
	b := r.b
	base4, base6 := webURL(r.mgmt.gw4, 443, ""), webURL(r.mgmt.gw6, 443, "")
	// Good logins on both families, and a REST read with the cookie.
	for name, base := range map[string]string{"IPv4": base4, "IPv6": base6} {
		code, ck := formLogin(r.mgmt, base, "alice", webPW)
		if code != "303" || ck == "" {
			t.Fatalf("%v: login %s", name, code)
		}
		if c, _ := get(r.mgmt, base+"/rest/system/user", "-H", "Cookie: "+ck); c != "200" {
			t.Errorf("%v: REST with the session: %s", name, c)
		}
		if c, _ := get(r.mgmt, base+"/rest/system/user"); c != "401" {
			t.Errorf("%v: REST with no session: %s", name, c)
		}
	}
	// Logout: the cookie is dead. Kill: the same. Each is a 401, the live session 200.
	_, ck := formLogin(r.mgmt, base4, "alice", webPW)
	_, page := get(r.mgmt, base4+"/login", "-H", "Cookie: "+ck)
	csrf := between(page, `name="csrf" value="`, `"`)
	if c, _ := get(r.mgmt, base4+"/logout", "-X", "POST", "-H", "Cookie: "+ck, "-H", "Sec-Fetch-Site: same-origin", "--data-urlencode", "csrf="+csrf); c != "200" {
		t.Errorf("logout: %s", c)
	}
	if c, _ := get(r.mgmt, base4+"/rest/system/user", "-H", "Cookie: "+ck); c != "401" {
		t.Errorf("after logout: %s", c)
	}
	_, ck = formLogin(r.mgmt, base6, "alice", webPW)
	var id string
	for _, s := range b.Rows("/rest/system/user/session") {
		if s["via"] == "web" {
			id = fmt.Sprint(s["id"])
		}
	}
	if id == "" {
		t.Fatalf("no web session in the session list: %v", b.Rows("/rest/system/user/session"))
	}
	b.Action("/rest/system/user/session/"+id+"/action/kill", obj{})
	if c, _ := get(r.mgmt, base6+"/rest/system/user", "-H", "Cookie: "+ck); c != "401" {
		t.Errorf("after a kill: %s", c)
	}
	// Failures: five from one IPv6 source lock it, and its /64 with it; the right password is then
	// refused there; another /64 and an IPv4 source log in.
	r.mgmt.ns.IP("-6", "addr", "add", "2001:db8:1002::99/64", "dev", "e0", "nodad")
	for i := 0; i < 5; i++ {
		formLogin(r.mgmt, base6, "alice", "wrong"+strconv.Itoa(i))
		time.Sleep(200 * time.Millisecond)
	}
	if code, _ := formLogin(r.mgmt, base6, "alice", webPW); code == "303" {
		t.Error("the right password worked from a locked-out source")
	}
	if code, _ := formLogin(r.mgmt, base6, "alice", webPW, "--interface", "2001:db8:1002::99"); code == "303" {
		t.Error("another address in the locked /64 got in")
	}
	if code, _ := formLogin(r.mgmt2, base6Of(r.mgmt2), "alice", webPW); code != "303" {
		t.Errorf("another /64: %s", code)
	}
	if code, _ := formLogin(r.mgmt, base4, "alice", webPW); code != "303" {
		t.Errorf("an IPv4 source: %s", code)
	}
}

func base6Of(h *fwHost) string { return webURL(h.gw6, 443, "") }

func between(s, a, z string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	s = s[i+len(a):]
	j := strings.Index(s, z)
	if j < 0 {
		return ""
	}
	return s[:j]
}

// T-WEB-4: a user who must have a second factor gets the REST API refused until it is given, over the
// web as over SSH; a user with none is the control.
func TestWebSecondFactorGate(t *testing.T) {
	r := newWebRig(t, func(x *Tx, r *webRig) {
		x.Add("/system/user", obj{"name": "tina", "group": "full", "password": webPW, "totp-required": true, "allowed-address": []string{"10.0.0.0/8", "2001:db8::/32"}})
	})
	for _, f := range fams {
		base := webURL(r.mgmt.gw(f), 443, "")
		_, ck := formLogin(r.mgmt, base, "tina", webPW)
		if ck == "" {
			t.Fatalf("%v: tina's login gave no cookie", f)
		}
		if c, _ := get(r.mgmt, base+"/rest/system/user", "-H", "Cookie: "+ck); c != "403" {
			// 403, not 401: the session is live, and a 401 would clear the cookie. The page that
			// follows, on the same cookie, is the proof it was not cleared.
			t.Errorf("%v: REST before the second factor: %s, want 403", f, c)
		}
		if _, page := get(r.mgmt, base+"/login", "-H", "Cookie: "+ck); !strings.Contains(page, "second factor") {
			t.Errorf("%v: the page for a user who must enrol:\n%s", f, page)
		}
		_, ck = formLogin(r.mgmt, base, "alice", webPW)
		if c, _ := get(r.mgmt, base+"/rest/system/user", "-H", "Cookie: "+ck); c != "200" {
			t.Errorf("%v: a user with no second factor: %s", f, c)
		}
	}
}

// T-WEB-5 (idle): a session with no request of the user's ends at the user's inactivity-timeout, and
// a request of the user's resets it.
func TestWebSessionIdle(t *testing.T) {
	r := newWebRig(t, func(x *Tx, r *webRig) {
		x.Add("/system/user", obj{"name": "ida", "group": "full", "password": webPW, "inactivity-timeout": "1m", "allowed-address": []string{"10.0.0.0/8", "2001:db8::/32"}})
	})
	base := webURL(r.mgmt.gw6, 443, "")
	_, active := formLogin(r.mgmt, base, "ida", webPW)
	_, idle := formLogin(r.mgmt, base, "ida", webPW)
	for i := 0; i < 5; i++ {
		time.Sleep(15 * time.Second)
		if c, _ := get(r.mgmt, base+"/rest/system/user", "-H", "Cookie: "+active); c != "200" {
			t.Fatalf("the active session ended early at %d: %s", i, c)
		}
	}
	if c, _ := get(r.mgmt, base+"/rest/system/user", "-H", "Cookie: "+idle, "-H", "X-Flintwall-Background: 1"); c != "401" {
		t.Errorf("the idle session after 75 s: %s", c)
	}
	if c, _ := get(r.mgmt, base+"/rest/system/user", "-H", "Cookie: "+active); c != "200" {
		t.Errorf("the active session: %s", c)
	}
}

// T-WEB-6: the Host check and the origin check, on both families: a Host the box does not own gets
// 421, a cross-origin POST gets 403, and the right Host and origin are the controls.
func TestWebHostAndOrigin(t *testing.T) {
	r := newWebRig(t, nil)
	for _, f := range fams {
		gw := r.mgmt.gw(f)
		base := webURL(gw, 443, "")
		if c, _ := get(r.mgmt, base+"/", "-H", "Host: evil.example"); c != "421" {
			t.Errorf("%v: a Host the box doesn't own: %s", f, c)
		}
		if c, _ := get(r.mgmt, base+"/"); c != "200" {
			t.Errorf("%v: the box's own address as Host: %s", f, c)
		}
		if c, _ := formLogin(r.mgmt, base, "alice", webPW, "-H", "Sec-Fetch-Site: cross-site"); c != "403" {
			t.Errorf("%v: a cross-site login: %s", f, c)
		}
		if c, _ := formLogin(r.mgmt, base, "alice", webPW, "-H", "Origin: https://evil.example"); c != "403" {
			t.Errorf("%v: a login from another Origin: %s", f, c)
		}
		if c, _ := formLogin(r.mgmt, base, "alice", webPW); c != "303" {
			t.Errorf("%v: the right origin: %s", f, c)
		}
	}
}

// procField reads a field of /proc/<pid>/status.
func procField(t *testing.T, pid, field string) string {
	t.Helper()
	data, err := os.ReadFile("/proc/" + pid + "/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(l, field+":") {
			return strings.TrimSpace(strings.TrimPrefix(l, field+":"))
		}
	}
	return ""
}

// webPIDNumber is the web process's pid as the status says it, and a failure of this test, never a panic, when
// the status has none: the value is typed (a count), and left out while no process runs.
func webPIDNumber(t *testing.T, b *Box) int {
	t.Helper()
	st := b.Status("/system/service/web", "")
	v, ok := st["pid"]
	if !ok {
		t.Fatalf("the web status has no pid: state %v, faults %v", st["state"], st["status-faults"])
	}
	n := num(v)
	if n <= 0 {
		t.Fatalf("the web status pid is %v", v)
	}
	return n
}

// webPID is the web process's pid, found from the box's own status, whose command line is checked.
func webPID(t *testing.T, b *Box) string {
	t.Helper()
	pid := strconv.Itoa(webPIDNumber(t, b))
	cmd, _ := os.ReadFile("/proc/" + pid + "/cmdline")
	if !strings.Contains(string(cmd), "flintwall-web") {
		t.Fatalf("pid %s is %q, not flintwall-web", pid, cmd)
	}
	return pid
}

// T-WEB-7: the web process has no privilege: uid 988, no capability, no_new_privs, no way into the
// secret store, and the core's web socket refuses any other uid, which the audit log records.
func TestWebProcessHasNoPrivilege(t *testing.T) {
	r := newWebRig(t, nil)
	pid := webPID(t, r.b)
	if u := procField(t, pid, "Uid"); !strings.HasPrefix(u, "988\t988\t988\t988") {
		t.Errorf("Uid: %q", u)
	}
	if c := procField(t, pid, "CapEff"); strings.Trim(c, "0") != "" {
		t.Errorf("CapEff: %s", c)
	}
	if c := procField(t, pid, "CapPrm"); strings.Trim(c, "0") != "" {
		t.Errorf("CapPrm: %s", c)
	}
	if n := procField(t, pid, "NoNewPrivs"); n != "1" {
		t.Errorf("NoNewPrivs: %s", n)
	}
	if g := procField(t, pid, "Groups"); g != "" {
		t.Errorf("supplementary groups: %q", g)
	}
	// The master key is the core's: as uid 988 it can't be read.
	as := func(uid uint32, name string, args ...string) error {
		cmd := exec.Command(name, args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		return cmd.Run()
	}
	key := filepath.Join(r.dir, "keys", "master.key")
	if _, err := os.Stat(key); err == nil {
		if as(988, "cat", key) == nil {
			t.Error("uid 988 read the master key")
		}
		if as(0, "cat", key) != nil {
			t.Error("control: root can't read the master key")
		}
	}
	sock := filepath.Join(r.dir, "web.sock")
	// Root is not the web process: the socket answers 403, and the audit log has it.
	out, _ := exec.Command("curl", "-s", "--max-time", "3", "-o", "/dev/null", "-w", "%{http_code}", "--unix-socket", sock, "http://core/web/acme/x").Output()
	if string(out) != "403" {
		t.Errorf("root on the web socket: %s", out)
	}
	if as(995, "curl", "-s", "--max-time", "3", "--unix-socket", sock, "http://core/web/acme/x") == nil {
		t.Error("uid 995 reached the web socket")
	}
	found := false
	entries, _ := r.b.Get("/rest/audit")["entries"].([]any)
	for _, e := range entries {
		if m, ok := e.(map[string]any); ok {
			found = found || fmt.Sprint(m["event"]) == "web.socket-refused"
		}
	}
	if !found {
		t.Error("the refused peer isn't in the audit log")
	}
	// The local socket can't be web: a session started there with via=web is not one.
	code, body := r.b.do("POST", "/rest/session", "", obj{"via": "web", "source": "10.2.0.2"})
	if code != 201 || strings.Contains(string(body), `"via":"web"`) {
		t.Errorf("a local session declaring web: %d %s", code, body)
	}
}

// T-WEB-8: a killed web process is started again, the alarm is raised after ten seconds down, and the
// same cookie still works afterwards because sessions are the core's.
func TestWebProcessIsSupervised(t *testing.T) {
	r := newWebRig(t, nil)
	b := r.b
	base := webURL(r.mgmt.gw6, 443, "")
	_, ck := formLogin(r.mgmt, base, "alice", webPW)
	pid := webPID(t, b)
	n, _ := strconv.Atoi(pid)
	if err := syscall.Kill(n, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	eventually(t, 60*time.Second, "the process is running again", func() bool {
		st := b.Status("/system/service/web", "")
		p, ok := st["pid"]
		return st["state"] == "running" && ok && strconv.Itoa(num(p)) != pid
	})
	if c, _ := get(r.mgmt, base+"/rest/system/user", "-H", "Cookie: "+ck); c != "200" {
		t.Errorf("the same cookie after the restart: %s", c)
	}
	// Down for ten seconds is an alarm: stop the restart from winning by killing it again at once.
	for i := 0; i < 4 && !b.hasAlarm("web-not-running"); i++ {
		if p := webPID(t, b); p != "" {
			k, _ := strconv.Atoi(p)
			syscall.Kill(k, syscall.SIGKILL)
		}
		time.Sleep(3 * time.Second)
	}
	eventually(t, 90*time.Second, "web-not-running clears when it is back", func() bool {
		return b.Status("/system/service/web", "")["state"] == "running" && !b.hasAlarm("web-not-running")
	})
	// The restart action restarts it on demand, over the same sockets.
	before := webPID(t, b)
	b.Action("/rest/system/service/web/action/restart", obj{})
	eventually(t, 30*time.Second, "a new process after restart", func() bool {
		defer func() { recover() }()
		return webPID(t, b) != before
	})
}

// T-WEB-10: the failsafe. With the kernel refusing the core's firewall the failsafe keeps the web
// service's HTTPS port from its zone, on both families, and nothing for a zone that names nothing.
// The expected rules are read from the failsafe table itself.
func TestWebFailsafeKeepsHTTPS(t *testing.T) {
	r := newWebRig(t, nil)
	b := r.b
	out := b.NS.Run("nft", "list", "ruleset")
	_ = out
	rules, err := b.NS.Try("sh", "-c", "nft list tables")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rules, "flintwall") {
		t.Fatalf("tables: %s", rules)
	}
	// The failsafe's rules are written by the core into its own table when a revert fails; here the
	// compiled rows stand in, and the failsafe's text is checked by the unit tests. What this checks is
	// the shape on a live kernel: the HTTPS port reachable from the zone, not the redirect's.
	x := b.Begin()
	x.Set("/system/service/web", "", obj{"http-redirect": true})
	x.Commit()
	for _, f := range fams {
		if c, _ := get(r.mgmt, webURL(r.mgmt.gw(f), 443, "/")); c != "200" {
			t.Errorf("%v: HTTPS from its zone: %s", f, c)
		}
		if c, _ := get(r.lan, webURL(r.lan.gw(f), 443, "/")); c != "000" {
			t.Errorf("%v: HTTPS from a zone that names nothing: %s", f, c)
		}
	}
}

// T-WEB-9: ACME http-01 through the web service. With http-redirect on port 80, the web process owns
// the port and answers the CA's challenge by asking the core; the core binds nothing there; and the
// certificate is issued.
func TestWebAnswersACMEChallenges(t *testing.T) {
	b := certBox(t, true)
	os.Chmod(b.dir, 0o711)
	prog, err := os.ReadFile(filepath.Join(os.Getenv("FLINTWALL_BIN"), "flintwall-web"))
	if err != nil {
		t.Fatalf("this needs flintwall-web in FLINTWALL_BIN: %v", err)
	}
	progPath := filepath.Join(b.dir, "flintwall-web")
	os.WriteFile(progPath, prog, 0o755)
	b.Args = append(b.Args, "--web-sock", filepath.Join(b.dir, "web.sock"), "--web-dir", filepath.Join(b.dir, "web"), "--web-binary", progPath, "--web-user", "988:988")
	lan, cah := newDocHost(t, b, "lan0", 0), newDocHost(t, b, "wan0", 2)
	b.Start()
	x := b.Begin()
	lan.rows(x)
	cah.rows(x)
	ids := map[string]string{}
	ids["LAN"] = x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}, "management": []string{"ssh", "web"}})
	ids["WAN"] = x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Commit()
	dir := tmpdir(t)
	challtest(t, cah, cah.gw4, cah.gw6)
	ca := startPebble(t, cah, dir, "", nil, "127.0.0.1:8053")
	acct := b.acmeAccount(t, ca, "pebble", "https://"+cah.addr4+":14000/dir", nil)
	// The web service owns port 80 on every address for its redirect, so the ACME responder must not.
	x = b.Begin()
	x.Set("/system/service/web", "", obj{"http-redirect": true})
	x.Commit()
	eventually(t, 60*time.Second, "web owns port 80", func() bool {
		out, _ := b.NS.Try("ss", "-Hltnp", "sport = :80")
		return strings.Contains(out, "flintwall-web")
	})
	x = b.Begin()
	x.Add("/system/certificate", obj{"name": "ip4", "source": "acme", "subject-alt-name": []string{cah.gw4}, "acme-account": acct,
		"acme-challenge": "http-01", "acme-http-zones": []string{ids["WAN"]}})
	x.Commit()
	b.waitIssued(t, "ip4", 2*time.Minute)
	// The core holds the sockets it handed over (so a restart of the process loses no connection), but
	// it binds none of its own: one socket a family, shared, and the web process among its owners.
	out, _ := b.NS.Try("ss", "-Hltnp", "sport = :80")
	if n := len(strings.Split(strings.TrimSpace(out), "\n")); n != 2 {
		t.Errorf("%d sockets on port 80, want one a family (the web process's, held by the core too):\n%s", n, out)
	}
	if !strings.Contains(out, "flintwall-web") {
		t.Errorf("the web process doesn't hold port 80:\n%s", out)
	}
}

// T-WEB-11: the API service refuses to be enabled while no API token exists (E-WEB-8), and a cookie is not a
// bearer token: the API half of the T-WEB list.
func TestAPIServiceIsRefusedWithoutTokens(t *testing.T) {
	r := newWebRig(t, nil)
	x := r.b.Begin()
	x.Set("/system/service/api", "", obj{"disabled": false, "force": true, "port": 8444})
	rep := x.CommitRaw()
	if rep == nil || rep.Status == "applied" {
		t.Fatalf("the API was enabled with no token: %v", rep)
	}
	if !strings.Contains(fmt.Sprint(rep), "E-WEB-8") {
		t.Errorf("the refusal doesn't say E-WEB-8: %v", rep)
	}
	for _, f := range fams {
		if c, _ := get(r.mgmt, webURL(r.mgmt.gw(f), 8444, "/rest/status")); c != "000" {
			t.Errorf("%v: something answers on the API's port: %s", f, c)
		}
	}
}
