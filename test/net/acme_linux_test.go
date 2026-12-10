//go:build linux

package nettest

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netns"
)

// T-CERT-2: ACME against Pebble, Alpine's packaged test CA, with pebble-challtestsrv answering its
// DNS questions for http-01 and BIND's named taking RFC 2136 updates for dns-01, all in namespaces
// on documentation ranges, on both families. Nothing reaches a real CA. Each refusal has its control:
// a challenge from a zone port 80 isn't opened to fails, beside the same order from the right zone;
// a wrong TSIG key is refused by named, beside the right one; an account with no EAB is refused by a
// CA that needs it, beside one with it; and a rate limit is waited out, then the order succeeds.

// acmeCA is Pebble in a host's namespace, its HTTPS certificate from an OpenSSL CA that the box is
// told to trust.
type acmeCA struct {
	h               *docHost
	dir, tlsCA      string
	tlsCert, tlsKey string
}

func startPebble(t *testing.T, h *docHost, dir string, extra string, env []string, dnsServer string) *acmeCA {
	t.Helper()
	tca, tcaKey := testCA(t, dir, "Pebble TLS Test CA")
	cert, key := testLeaf(t, dir, "pebble-tls", tca, tcaKey, "IP:"+h.addr4+",IP:"+h.addr6+",IP:127.0.0.1,IP:::1", 365)
	conf := fmt.Sprintf(`{"pebble": {"listenAddress": "[::]:14000", "managementListenAddress": "[::]:15000", "certificate": %q, "privateKey": %q,
		"httpPort": 80, "tlsPort": 443, "ocspResponderURL": "", "retryAfter": {"authz": 1, "order": 1}%s}}`, cert, key, extra)
	cf := write(t, filepath.Join(dir, "pebble.json"), conf)
	cmd := exec.Command("ip", "netns", "exec", h.ns.Name, "pebble", "-config", cf, "-dnsserver", dnsServer)
	cmd.Env = append(os.Environ(), append([]string{"PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0", "PEBBLE_AUTHZREUSE=0"}, env...)...)
	logf, _ := os.Create(filepath.Join(dir, "pebble.log"))
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait(); logf.Close() })
	certWait(t, 15*time.Second, "pebble", func() bool {
		out, err := h.ns.Try("curl", "-sk", "https://127.0.0.1:14000/dir")
		return err == nil && strings.Contains(out, "newOrder")
	}, func() string { return read(t, filepath.Join(dir, "pebble.log")) })
	return &acmeCA{h: h, dir: dir, tlsCA: tca, tlsCert: cert, tlsKey: key}
}

// challtest answers every A and AAAA question with the box's addresses, as the zone of a domain
// pointing at the box would.
func challtest(t *testing.T, h *docHost, v4, v6 string) {
	t.Helper()
	cmd := exec.Command("ip", "netns", "exec", h.ns.Name, "pebble-challtestsrv", "-dns01", "127.0.0.1:8053", "-http01", "", "-https01", "", "-tlsalpn01", "",
		"-doh", "", "-management", "127.0.0.1:8055", "-defaultIPv4", v4, "-defaultIPv6", v6)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	time.Sleep(time.Second)
}

func (a *acmeCA) mgmt(t *testing.T, path string) string {
	t.Helper()
	out, _ := a.h.ns.Try("curl", "-sk", "https://127.0.0.1:15000"+path)
	return out
}

// verifyACME checks an issued chain against Pebble's root, as OpenSSL reads it.
func (a *acmeCA) verify(t *testing.T, chain, target string) (string, bool) {
	t.Helper()
	root := write(t, filepath.Join(a.dir, "pebble-root.pem"), a.mgmt(t, "/roots/0"))
	untrusted := write(t, filepath.Join(a.dir, fmt.Sprintf("chain-%d.pem", time.Now().UnixNano())), chain)
	lf := write(t, filepath.Join(a.dir, fmt.Sprintf("acme-leaf-%d.pem", time.Now().UnixNano())), firstPEM(chain))
	flag := "-verify_hostname"
	if net.ParseIP(target) != nil {
		flag = "-verify_ip"
	}
	return opensslOK("verify", "-CAfile", root, "-untrusted", untrusted, flag, target, "-purpose", "sslserver", lf)
}

// acmeBox is a box with the firewall, a WAN zone to the CA's host and a LAN.
func acmeBox(t *testing.T) (*Box, *docHost, *docHost, map[string]string) {
	t.Helper()
	b := certBox(t, true)
	lan, ca := newDocHost(t, b, "lan0", 0), newDocHost(t, b, "wan0", 2)
	b.Start()
	x := b.Begin()
	lan.rows(x)
	ca.rows(x)
	ids := map[string]string{}
	ids["LAN"] = x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}, "management": []string{"ssh"}})
	ids["WAN"] = x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Commit()
	return b, lan, ca, ids
}

func (b *Box) acmeAccount(t *testing.T, ca *acmeCA, name, dirURL string, extra obj) string {
	t.Helper()
	x := b.Begin()
	trust := x.Add("/system/certificate", obj{"name": name + "-tls", "source": "imported", "certificate": read(t, ca.tlsCA), "trusted": true})
	f := obj{"name": name, "directory-url": dirURL, "terms-agreed": true, "contact": []string{"ops@example.test"}, "trusted-certs": []string{trust}}
	for k, v := range extra {
		f[k] = v
	}
	id := x.Add("/system/certificate/acme-account", f)
	x.Commit()
	return id
}

func (b *Box) certByName(name string) (string, obj) {
	for _, r := range b.Rows("/rest/system/certificate") {
		if r["name"] == name {
			id := fmt.Sprint(r["id"])
			return id, b.Status("/system/certificate", id)
		}
	}
	return "", obj{}
}

func (b *Box) waitIssued(t *testing.T, name string, d time.Duration) obj {
	t.Helper()
	var st obj
	certWait(t, d, name+" issued", func() bool {
		_, st = b.certByName(name)
		return st["state"] == "ok" && st["acme-status"] == "issued"
	}, func() string { return fmt.Sprint(st, "\n", b.Log()) })
	return st
}

// TestACMEHTTP01OnBothFamilies: orders for an IPv4 address, an IPv6 address (RFC 8738) and a name
// that resolves to both, each proved by http-01. Port 80 to the box is shut before, open only while
// a challenge is, as the implicit row acme-http-01 in WAN's pair to self, read from nft, and shut
// after. Each certificate verifies under Pebble's root with OpenSSL. The control: a certificate
// whose challenge zone is LAN can't be proved from WAN, fails, and says why, with its alarm.
func TestACMEHTTP01OnBothFamilies(t *testing.T) {
	b, _, cah, ids := acmeBox(t)
	dir := tmpdir(t)
	challtest(t, cah, cah.gw4, cah.gw6)
	ca := startPebble(t, cah, dir, "", nil, "127.0.0.1:8053")
	port80 := func(addr string) bool {
		_, err := cah.ns.Try("curl", "-s", "--max-time", "2", "-o", "/dev/null", "http://"+net.JoinHostPort(addr, "80")+"/")
		return err == nil
	}
	if port80(cah.gw4) || port80(cah.gw6) {
		t.Fatal("port 80 answers before any challenge")
	}
	acct := b.acmeAccount(t, ca, "pebble", "https://"+cah.addr4+":14000/dir", nil)
	// Watch nft for the implicit row while the orders run.
	var seen, listened atomic.Int32
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if out, err := b.NS.Try("nft", "list", "table", "inet", "flintwall"); err == nil && strings.Contains(out, "implicit:acme-http-01:") {
				if strings.Contains(out, "tcp dport 80") {
					seen.Add(1)
				}
			}
			if out, _ := b.NS.Try("ss", "-Hltn", "sport = :80"); strings.TrimSpace(out) != "" {
				listened.Add(1)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	x := b.Begin()
	for name, san := range map[string]string{"ip4": cah.gw4, "ip6": cah.gw6, "named": "web.example.test"} {
		x.Add("/system/certificate", obj{"name": name, "source": "acme", "subject-alt-name": []string{san}, "acme-account": acct,
			"acme-challenge": "http-01", "acme-http-zones": []string{ids["WAN"]}})
	}
	r := x.Commit()
	found := false
	for _, p := range r.Plan {
		found = found || p.Kind == "order"
	}
	if !found {
		t.Errorf("the commit's plan doesn't say it orders: %s", r)
	}
	for name, target := range map[string]string{"ip4": cah.gw4, "ip6": cah.gw6, "named": "web.example.test"} {
		st := b.waitIssued(t, name, 2*time.Minute)
		_, row := b.certByName(name)
		id, _ := b.certByName(name)
		chain := b.certPEM(id)
		if out, ok := ca.verify(t, chain, target); !ok {
			t.Errorf("%s: openssl verify under Pebble's root for %s: %s", name, target, out)
		}
		if !strings.Contains(fmt.Sprint(st["acme-challenge-used"]), "http-01") || st["acme-order-url"] == "" {
			t.Errorf("%s: %v", name, row)
		}
	}
	close(stop)
	wg.Wait()
	if seen.Load() == 0 {
		t.Error("the implicit acme-http-01 row was never seen in nft while challenges were open")
	}
	eventually(t, 10*time.Second, "no implicit acme row once done", func() bool {
		out, _ := b.NS.Try("nft", "list", "table", "inet", "flintwall")
		return !strings.Contains(out, "acme-http-01")
	})
	if port80(cah.gw4) || port80(cah.gw6) {
		t.Error("port 80 still answers once the challenges are done")
	}
	// Nothing listens on port 80 either, read from the box's own socket table, which the firewall
	// doesn't hide. The control is the listener seen while a challenge was open.
	if out, _ := b.NS.Try("ss", "-Hltn", "sport = :80"); strings.TrimSpace(out) != "" {
		t.Errorf("something still listens on port 80:\n%s", out)
	}
	if listened.Load() == 0 {
		t.Error("no listener on port 80 was ever seen while a challenge was open, so the check above proves nothing")
	}
	if v := b.Rows("/rest/system/certificate/challenge"); len(v) != 0 {
		t.Errorf("challenges still open: %v", v)
	}
	if st := b.Status("/system/certificate/acme-account", acct); st["state"] != "valid" || st["account-url"] == "" || st["renewal-info"] != "yes" {
		t.Errorf("the account: %v", st)
	}

	// The control: proved from WAN, while only LAN would have port 80.
	x = b.Begin()
	x.Add("/system/certificate", obj{"name": "wrongzone", "source": "acme", "subject-alt-name": []string{cah.gw4}, "acme-account": acct,
		"acme-challenge": "http-01", "acme-http-zones": []string{ids["LAN"]}})
	x.Commit()
	var st obj
	certWait(t, 2*time.Minute, "the order with the wrong zone to fail", func() bool {
		_, st = b.certByName("wrongzone")
		return st["acme-status"] == "failed"
	}, func() string { return fmt.Sprint(st) })
	if e := fmt.Sprint(st["acme-last-error"]); !strings.Contains(e, "couldn't validate") || num(st["acme-failures"]) < 1 || st["acme-retry-after"] == "" {
		t.Errorf("the failure says: %v", st)
	}
	eventually(t, 10*time.Second, "certificate-acme-failed:wrongzone", func() bool { return contains(b.alarms(), "certificate-acme-failed:wrongzone") })
}

// named runs BIND in a host's namespace, primary for example.test, taking TXT updates under it
// signed with fw-key.
func named(t *testing.T, h *docHost, dir, secret string) {
	t.Helper()
	d := filepath.Join(dir, "named")
	os.Mkdir(d, 0o755)
	write(t, filepath.Join(d, "example.test.db"), "$TTL 60\n@ IN SOA ns.example.test. admin.example.test. 1 60 60 600 60\n@ IN NS ns.example.test.\nns IN A "+h.addr4+"\n")
	conf := fmt.Sprintf(`options { directory %q; pid-file %q; listen-on { any; }; listen-on-v6 { any; }; recursion no; dnssec-validation no; };
key "fw-key" { algorithm hmac-sha256; secret %q; };
zone "example.test" { type primary; file "example.test.db"; update-policy { grant fw-key zonesub TXT; }; };
`, d, filepath.Join(d, "named.pid"), secret)
	cf := write(t, filepath.Join(d, "named.conf"), conf)
	exec.Command("chown", "-R", "named", d).Run()
	if out, err := h.ns.Try("named", "-c", cf, "-u", "named"); err != nil {
		t.Fatalf("named: %v %s", err, out)
	}
	t.Cleanup(func() {
		if pid, err := os.ReadFile(filepath.Join(d, "named.pid")); err == nil {
			var p int
			fmt.Sscan(string(pid), &p)
			syscall.Kill(p, syscall.SIGTERM)
		}
	})
	certWait(t, 10*time.Second, "named", func() bool {
		out, _ := h.ns.Try("dig", "+short", "@127.0.0.1", "SOA", "example.test")
		return strings.Contains(out, "ns.example.test")
	}, func() string { return "" })
}

func txt(h *docHost, name string) string {
	out, _ := h.ns.Try("dig", "+short", "@127.0.0.1", "TXT", name)
	return strings.TrimSpace(out)
}

// TestACMEDNS01ByDynamicUpdate: dns-01 by RFC 2136 with TSIG to named, over IPv4 and then IPv6, for
// a name and a wildcard. The record is read at named while the challenge is open, and is gone after.
// The test action adds and reads back a record. The control: a wrong secret is refused by named, at
// the test action and in an order, which fails and says so.
func TestACMEDNS01ByDynamicUpdate(t *testing.T) {
	b, _, cah, _ := acmeBox(t)
	dir := tmpdir(t)
	secret := randB64(32)
	named(t, cah, dir, secret)
	ca := startPebble(t, cah, dir, "", nil, "127.0.0.1:53")
	acct := b.acmeAccount(t, ca, "pebble", "https://["+cah.addr6+"]:14000/dir", nil)
	x := b.Begin()
	good := x.Add("/system/certificate/dns-update", obj{"name": "named", "server": cah.addr4, "zone": "example.test", "tsig-key-name": "fw-key", "tsig-secret": secret,
		"propagation-delay": "3s"})
	bad := x.Add("/system/certificate/dns-update", obj{"name": "wrong", "server": cah.addr4, "zone": "example.test", "tsig-key-name": "fw-key", "tsig-secret": randB64(32)})
	x.Commit()
	if code, out := b.runAction("/rest/system/certificate/dns-update/"+good+"/action/test", obj{}); code != 200 || out["seen"] != true || out["removed"] != true {
		t.Errorf("test with the right key: %d %v", code, out)
	}
	if code, out := b.runAction("/rest/system/certificate/dns-update/"+bad+"/action/test", obj{}); code == 200 || !strings.Contains(fmt.Sprint(out), "BADSIG") && !strings.Contains(fmt.Sprint(out), "NOTAUTH") {
		t.Errorf("test with the wrong key: %d %v", code, out)
	}
	if st := b.Status("/system/certificate/dns-update", bad); num(st["failures"]) < 1 || st["last-error"] == "" {
		t.Errorf("the wrong key's status: %v", st)
	}
	// While the challenge is open, named holds the record.
	var sawRecord atomic.Bool
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if txt(cah, "_acme-challenge.a.example.test") != "" {
				sawRecord.Store(true)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}()
	x = b.Begin()
	x.Add("/system/certificate", obj{"name": "dns4", "source": "acme", "subject-alt-name": []string{"a.example.test", "*.example.test"}, "acme-account": acct,
		"acme-challenge": "dns-01", "acme-dns-update": good})
	x.Commit()
	st := b.waitIssued(t, "dns4", 3*time.Minute)
	close(stop)
	id, _ := b.certByName("dns4")
	chain := b.certPEM(id)
	for _, n := range []string{"a.example.test", "x.example.test"} {
		if out, ok := ca.verify(t, chain, n); !ok {
			t.Errorf("for %s: %s", n, out)
		}
	}
	if !sawRecord.Load() {
		t.Error("named never held the challenge record while it was open")
	}
	if r := txt(cah, "_acme-challenge.a.example.test"); r != "" {
		t.Errorf("the record stays after: %s", r)
	}
	if !strings.Contains(fmt.Sprint(st["acme-challenge-used"]), "dns-01") {
		t.Errorf("challenge used: %v", st["acme-challenge-used"])
	}
	// Over IPv6: the update goes to named's IPv6 address, seen on the wire.
	x = b.Begin()
	x.Set("/system/certificate/dns-update", good, obj{"server": cah.addr6})
	x.Add("/system/certificate", obj{"name": "dns6", "source": "acme", "subject-alt-name": []string{"b.example.test"}, "acme-account": acct,
		"acme-challenge": "dns-01", "acme-dns-update": good})
	stopCap := capText(t, cah.ns, "e0", "ip6 and port 53")
	x.Commit()
	b.waitIssued(t, "dns6", 3*time.Minute)
	if c := stopCap(); !strings.Contains(c, cah.gw6+".") || !strings.Contains(c, cah.addr6+".53") {
		t.Errorf("no update over IPv6 seen:\n%s", c)
	}
	// The control for the key: an order with the wrong one fails, with named's refusal.
	x = b.Begin()
	x.Add("/system/certificate", obj{"name": "dnsbad", "source": "acme", "subject-alt-name": []string{"c.example.test"}, "acme-account": acct,
		"acme-challenge": "dns-01", "acme-dns-update": bad})
	x.Commit()
	certWait(t, time.Minute, "the order with the wrong key to fail", func() bool {
		_, st = b.certByName("dnsbad")
		return st["acme-status"] == "failed"
	}, func() string { return fmt.Sprint(st) })
	if e := fmt.Sprint(st["acme-last-error"]); !strings.Contains(e, "BADSIG") && !strings.Contains(e, "NOTAUTH") {
		t.Errorf("the error: %s", e)
	}
}

// inNS runs f on a thread in a namespace, so the sockets it opens are there.
func inNS(t *testing.T, ns *NS, f func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer orig.Close()
	h, err := netns.GetFromName(ns.Name)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if err := netns.Set(h); err != nil {
		t.Fatal(err)
	}
	defer netns.Set(orig)
	f()
}

// limiter is an HTTPS proxy in front of Pebble that answers the first new orders with 429 and a
// Retry-After, as a CA's rate limit does. Pebble has none.
type limiter struct {
	orders   []time.Time
	mu       sync.Mutex
	limit    int
	retryFor int
}

func startLimiter(t *testing.T, ca *acmeCA, port int, limit, retryFor int) *limiter {
	t.Helper()
	l := &limiter{limit: limit, retryFor: retryFor}
	target, _ := url.Parse("https://127.0.0.1:14000")
	rp := httputil.NewSingleHostReverseProxy(target)
	orig := rp.Director
	rp.Director = func(r *http.Request) {
		host := r.Host
		orig(r)
		r.Host = host // Pebble writes its URLs from the Host it's asked by, so they come back here
	}
	rp.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		var c net.Conn
		var err error
		inNS(t, ca.h.ns, func() { c, err = net.Dial(network, addr) })
		return c, err
	}}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/order-plz") {
			l.mu.Lock()
			l.orders = append(l.orders, time.Now())
			n := len(l.orders)
			l.mu.Unlock()
			if n <= l.limit {
				io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", "application/problem+json")
				w.Header().Set("Retry-After", fmt.Sprint(l.retryFor))
				w.WriteHeader(429)
				io.WriteString(w, `{"type":"urn:ietf:params:acme:error:rateLimited","detail":"too many new orders for this test","status":429}`)
				return
			}
		}
		rp.ServeHTTP(w, r)
	})
	pair, err := tls.LoadX509KeyPair(ca.tlsCert, ca.tlsKey)
	if err != nil {
		t.Fatal(err)
	}
	var ln net.Listener
	inNS(t, ca.h.ns, func() { ln, err = tls.Listen("tcp", fmt.Sprintf("[::]:%d", port), &tls.Config{Certificates: []tls.Certificate{pair}}) })
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return l
}

// TestACMERenewalRevocationAndLimits: with a CA that needs External Account Binding, an account with
// none is refused and one with it registers. A short profile's certificate is renewed when Pebble's
// renewal information says (RFC 9773), not before its window, and one with renewal information off
// waits for two thirds of its life, read from its own dates. A revoked certificate is revoked at the
// CA, read from Pebble's management API, and a new one ordered. A rate limit is waited out for the
// time the CA gave, then the order succeeds.
func TestACMERenewalRevocationAndLimits(t *testing.T) {
	b, _, cah, ids := acmeBox(t)
	dir := tmpdir(t)
	challtest(t, cah, cah.gw4, cah.gw6)
	const kid, hmac = "kid-1", "zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W"
	ca := startPebble(t, cah, dir, `, "externalAccountBindingRequired": true, "externalAccountMACKeys": {"`+kid+`": "`+hmac+`"},
		"profiles": {"default": {"description": "default", "validityPeriod": 7776000}, "short": {"description": "short", "validityPeriod": 360}}`, nil, "127.0.0.1:8053")
	noEAB := b.acmeAccount(t, ca, "noeab", "https://"+cah.addr4+":14000/dir", nil)
	eab := b.acmeAccount(t, ca, "eab", "https://["+cah.addr6+"]:14000/dir", obj{"eab-key-id": kid, "eab-hmac-key": hmac})
	order := func(name, acct string, extra obj) {
		x := b.Begin()
		f := obj{"name": name, "source": "acme", "subject-alt-name": []string{cah.gw4}, "acme-account": acct, "acme-challenge": "http-01", "acme-http-zones": []string{ids["WAN"]}}
		for k, v := range extra {
			f[k] = v
		}
		x.Add("/system/certificate", f)
		x.Commit()
	}
	// No EAB: refused by the CA. The control, with it, follows.
	order("noeab", noEAB, nil)
	var st obj
	certWait(t, time.Minute, "the order with no EAB to fail", func() bool { _, st = b.certByName("noeab"); return st["acme-status"] == "failed" }, func() string { return fmt.Sprint(st) })
	if e := fmt.Sprint(st["acme-last-error"]); !strings.Contains(e, "externalAccountRequired") {
		t.Errorf("no EAB: %s", e)
	}
	if a := b.Status("/system/certificate/acme-account", noEAB); a["external-account-required"] != "yes" || a["account-url"] != "" {
		t.Errorf("the account with no EAB: %v", a)
	}
	order("short", eab, obj{"acme-profile": "short"})
	order("fallback", eab, obj{"acme-renewal-info": false})
	if a := b.Status("/system/certificate/acme-account", eab); a["state"] != "valid" || !contains(list(a["profiles"]), "short") {
		t.Errorf("the EAB account: %v", a)
	}
	short := b.waitIssued(t, "short", 2*time.Minute)
	fb := b.waitIssued(t, "fallback", 2*time.Minute)
	// The short profile's lifetime, from the certificate.
	shortID, _ := b.certByName("short")
	first := b.certPEM(shortID)
	nb, na := certDates(t, dir, first)
	if na.Sub(nb) > 7*time.Minute {
		t.Errorf("the short profile gave %s", na.Sub(nb))
	}
	if short["renewal-from"] != "renewal-info" || short["acme-renewal-window"] == "" {
		t.Errorf("the short certificate's renewal: %v", short)
	}
	// Renewed in its window.
	window := strings.Split(fmt.Sprint(short["acme-renewal-window"]), " to ")
	wstart, _ := time.Parse(time.RFC3339, window[0])
	certWait(t, 8*time.Minute, "the short certificate renewed", func() bool {
		return firstPEM(b.certPEM(shortID)) != firstPEM(first)
	}, func() string { return fmt.Sprint(b.Status("/system/certificate", shortID)) })
	if issued, _ := time.Parse(time.RFC3339, fmt.Sprint(b.Status("/system/certificate", shortID)["last-issued"])); issued.Before(wstart.Add(-2 * time.Second)) {
		t.Errorf("renewed at %s, before its window opened at %s", issued, wstart)
	}
	// With renewal information off: two thirds of the way through, from its own dates.
	// The status and the certificate are read together: the fallback can renew while the short
	// certificate is waited for, and its next renewal belongs to the certificate it has now. A renewal
	// between the two reads shows as a changed last-issued, and is read again.
	fbID, _ := b.certByName("fallback")
	var fbPEM string
	for range 5 {
		fb = b.Status("/system/certificate", fbID)
		fbPEM = b.certPEM(fbID)
		if fmt.Sprint(b.Status("/system/certificate", fbID)["last-issued"]) == fmt.Sprint(fb["last-issued"]) {
			break
		}
	}
	fnb, fna := certDates(t, dir, fbPEM)
	next, _ := time.Parse(time.RFC3339, fmt.Sprint(fb["next-renewal"]))
	// renew-before auto: two thirds of the lifetime, or half of one under ten days (A-476).
	want := fnb.Add(fna.Sub(fnb) * 2 / 3)
	if fna.Sub(fnb) < 10*24*time.Hour {
		want = fnb.Add(fna.Sub(fnb) / 2)
	}
	if fb["renewal-from"] != "renew-before" || next.Sub(want) > time.Second || want.Sub(next) > time.Second {
		t.Errorf("the fallback renews at %v from %v, not %s", next, fb["renewal-from"], want)
	}

	// Revocation, read at the CA.
	serial := strings.TrimPrefix(strings.TrimSpace(openssl(t, "x509", "-noout", "-serial", "-in", write(t, filepath.Join(dir, "fb.pem"), firstPEM(b.certPEM(fbID))))), "serial=")
	if s := ca.mgmt(t, "/cert-status-by-serial/"+serial); !strings.Contains(s, "Valid") {
		t.Errorf("before revoking, the CA says: %s", s)
	}
	if code, out := b.runAction("/rest/system/certificate/"+fbID+"/action/revoke", obj{"reason": "superseded"}); code != 200 {
		t.Fatalf("revoke: %d %v", code, out)
	}
	if s := ca.mgmt(t, "/cert-status-by-serial/"+serial); !strings.Contains(s, "Revoked") {
		t.Errorf("after revoking, the CA says: %s", s)
	}
	certWait(t, 2*time.Minute, "a new certificate after revoking", func() bool {
		st := b.Status("/system/certificate", fbID)
		return st["state"] == "ok" && st["acme-status"] == "issued" && !strings.EqualFold(strings.ReplaceAll(fmt.Sprint(st["serial-number"]), ":", ""), strings.TrimLeft(serial, "0"))
	}, func() string { return fmt.Sprint(b.Status("/system/certificate", fbID)) })
	if code, _ := b.runAction("/rest/system/certificate/"+fbID+"/action/revoke", obj{"reason": "bogus"}); code == 200 {
		t.Error("a reason that isn't one was taken")
	}

	// A rate limit, waited out.
	l := startLimiter(t, ca, 14443, 1, 45)
	lim := b.acmeAccount(t, ca, "limited", "https://"+cah.addr4+":14443/dir", obj{"eab-key-id": kid, "eab-hmac-key": hmac})
	order("limited", lim, nil)
	certWait(t, time.Minute, "rate-limited", func() bool { _, st = b.certByName("limited"); return st["acme-status"] == "rate-limited" }, func() string { return fmt.Sprint(st) })
	retry, _ := time.Parse(time.RFC3339, fmt.Sprint(st["acme-retry-after"]))
	l.mu.Lock()
	firstOrder := l.orders[0]
	l.mu.Unlock()
	if d := retry.Sub(firstOrder); d < 40*time.Second || d > 50*time.Second {
		t.Errorf("retry after %s, not the 45 s the CA said", d)
	}
	eventually(t, 10*time.Second, "certificate-acme-failed:limited", func() bool { return contains(b.alarms(), "certificate-acme-failed:limited") })
	b.waitIssued(t, "limited", 2*time.Minute)
	l.mu.Lock()
	orders := append([]time.Time{}, l.orders...)
	l.mu.Unlock()
	if len(orders) != 2 || orders[1].Sub(orders[0]) < 44*time.Second {
		t.Errorf("new orders at %v: the second should wait out the limit", orders)
	}
	eventually(t, 15*time.Second, "the failed alarm to clear", func() bool { return !contains(b.alarms(), "certificate-acme-failed:limited") })
}

func certDates(t *testing.T, dir, chain string) (time.Time, time.Time) {
	t.Helper()
	f := write(t, filepath.Join(dir, fmt.Sprintf("dates-%d.pem", time.Now().UnixNano())), firstPEM(chain))
	out := openssl(t, "x509", "-noout", "-dates", "-dateopt", "iso_8601", "-in", f)
	var nb, na time.Time
	for _, l := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		tm, err := time.Parse("2006-01-02 15:04:05Z", strings.TrimSpace(v))
		if err != nil {
			continue
		}
		if k == "notBefore" {
			nb = tm
		} else if k == "notAfter" {
			na = tm
		}
	}
	if nb.IsZero() || na.IsZero() {
		t.Fatalf("dates: %s", out)
	}
	return nb, na
}
