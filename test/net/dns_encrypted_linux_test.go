//go:build linux

package nettest

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// kdig asks with Knot's kdig, a real DoT and DoH client, checking the server's certificate against
// ca for name, and returns its short answer and whether it ran clean.
func kdig(t *testing.T, n *NS, transport, ca, name, server, port string) (string, bool) {
	t.Helper()
	out, err := n.Try("kdig", "+"+transport, "+tls-ca="+ca, "+tls-hostname="+name, "+time=3", "+retry=0", "-p", port, "@"+server, "www.example.com", "A", "+short")
	return strings.TrimSpace(out), err == nil
}

// dohGet asks by RFC 8484's GET with curl, checking the certificate against ca, and says what HTTP
// status came back and whether the answer holds 192.0.2.80.
func dohGet(t *testing.T, n *NS, ca, host, port string) (string, bool) {
	t.Helper()
	// www.example.com A, id 0, as base64url.
	q := "AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB"
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	out, _ := n.Try("curl", "-sS", "--max-time", "4", "--cacert", ca, "-H", "accept: application/dns-message", "-o", "/dev/stdout", "-w", "\n%{http_code}",
		"https://"+host+":"+port+"/dns-query?dns="+q)
	i := strings.LastIndex(out, "\n")
	if i < 0 {
		return out, false
	}
	body, code := out[:i], out[i+1:]
	return code, strings.Contains(body, "\xc0\x00\x02\x50")
}

// T-DNS-10, A-309: DNS over TLS and over HTTPS served to LAN clients by unbound, on both families,
// with a certificate from /system/certificate, read with kdig and curl, real clients that check it.
// Before dot-server and doh-server, the same questions get nothing: the control. A client checking
// against another CA is refused. unbound's own socket list and counters say what was served, and
// the fingerprint is the certificate's, as OpenSSL reads it. A new certificate restarts unbound.
func TestDNSServesTLSAndHTTPS(t *testing.T) {
	// Not 443, which the web service holds; not 8443, which the settings below move DoH to.
	const dohPort = "8444"
	l := newDNSLab(t, false)
	l.startUpstream(t, "", "")
	dir := tmpdir(t)
	ca, caKey := testCA(t, dir, "DNS Service Test CA")
	other, _ := testCA(t, dir, "Another Test CA")
	crt, key := testLeaf(t, dir, "dns-svc", ca, caKey, fmt.Sprintf("DNS:dns.example.org,IP:%s,IP:%s", l.lan.gw4, l.lan.gw6), 30)
	x := l.b.Begin()
	certRow := x.Add("/system/certificate", obj{"name": "dns-svc", "source": "imported", "certificate": read(t, crt), "private-key": read(t, key)})
	x.Set("/ip/dns", "", l.base(l.up.addr4, obj{"service-certificate": "dns-svc"}))
	l.allowLAN(x)
	x.apply()
	_ = certRow

	for _, f := range fams {
		if out, ok := kdig(t, l.lan.ns, "tls", ca, "dns.example.org", l.lan.gw(f), "853"); ok && strings.Contains(out, "192.0.2.80") {
			t.Fatalf("DoT answered over %s before dot-server: %s", f.name, out)
		}
	}
	// The web service owns port 443 on every address, so DoH there is refused (E-PORT-1); with the
	// port moved, the same commit applies. Both are checked: the refusal is the control.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"dot-server": true, "doh-server": true})
	if r := x.commitAcked(); r.Status == "applied" || !r.hasProblem("E-PORT-1", "") {
		t.Fatalf("DoH on 443 with the web service on 443 should be refused with E-PORT-1: %s", r)
	}
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"dot-server": true, "doh-server": true, "doh-port": 8444})
	r := x.apply()
	if !strings.Contains(r.String(), `"kind": "restart"`) {
		t.Errorf("dot-server is restart, and the plan has no restart: %s", r)
	}
	for _, f := range fams {
		t.Run(f.name, func(t *testing.T) {
			if out, ok := kdig(t, l.lan.ns, "tls", ca, "dns.example.org", l.lan.gw(f), "853"); !ok || out != "192.0.2.80" {
				t.Errorf("DoT: %q", out)
			}
			if out, ok := kdig(t, l.lan.ns, "https", ca, "dns.example.org", l.lan.gw(f), dohPort); !ok || out != "192.0.2.80" {
				t.Errorf("DoH by kdig: %q", out)
			}
			if code, ok := dohGet(t, l.lan.ns, ca, l.lan.gw(f), dohPort); code != "200" || !ok {
				t.Errorf("DoH by curl's GET: HTTP %s, answer there %v", code, ok)
			}
			// The control for the certificate check: another CA doesn't vouch for it.
			if out, ok := kdig(t, l.lan.ns, "tls", other, "dns.example.org", l.lan.gw(f), "853"); ok && strings.Contains(out, "192.0.2.80") {
				t.Errorf("DoT answered a client checking against another CA: %s", out)
			}
		})
	}
	st := l.b.Status("/ip/dns", "")
	listeners := fmt.Sprint(st["encrypted-listeners"])
	for _, want := range []string{"dot " + l.lan.gw4 + ":853", "doh " + l.lan.gw4 + ":" + dohPort, "dot [" + l.lan.gw6 + "]:853", "doh [" + l.lan.gw6 + "]:" + dohPort} {
		if !strings.Contains(listeners, want) {
			t.Errorf("encrypted-listeners %s: no %s", listeners, want)
		}
	}
	stats := l.control(t, "stats_noreset")
	if !regexp.MustCompile(`num.query.tls=[1-9]`).MatchString(stats) || !regexp.MustCompile(`num.query.https=[1-9]`).MatchString(stats) {
		t.Errorf("unbound counted no TLS or HTTPS queries:\n%s", stats)
	}
	if fp := strings.ToLower(strings.ReplaceAll(fingerprint(t, crt), ":", "")); fmt.Sprint(st["service-certificate-fingerprint"]) != fp {
		t.Errorf("service-certificate-fingerprint %v, OpenSSL says %s", st["service-certificate-fingerprint"], fp)
	}

	// Every DoT and DoH setting away from its default, read back from unbound's get_option and its
	// sockets: encrypted-listen-address names the IPv4 address alone, so IPv6 serves plain DNS only.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"dot-port": 8853, "doh-port": 8443, "doh-endpoint": "/q", "doh-max-streams": 50, "doh-query-buffer-size": "8M",
		"doh-response-buffer-size": "2M", "encrypted-listen-address": []string{l.lan.gw4}})
	x.apply()
	opt := func(o string) string { return strings.Join(strings.Fields(l.control(t, "get_option", o)), " ") }
	for o, want := range map[string]string{"tls-port": "8853", "https-port": "8443", "http-endpoint": "/q", "http-max-streams": "50",
		"http-query-buffer-size": "8388608", "http-response-buffer-size": "2097152"} {
		if got := opt(o); got != want {
			t.Errorf("unbound's %s is %q, want %q", o, got, want)
		}
	}
	if out, ok := kdig(t, l.lan.ns, "tls", ca, "dns.example.org", l.lan.gw4, "8853"); !ok || out != "192.0.2.80" {
		t.Errorf("DoT on 8853: %q", out)
	}
	if out, ok := l.lan.ns.Try("kdig", "+https=/q", "+tls-ca="+ca, "+tls-hostname=dns.example.org", "+time=3", "+retry=0", "-p", "8443", "@"+l.lan.gw4, "www.example.com", "A", "+short"); ok != nil || strings.TrimSpace(out) != "192.0.2.80" {
		t.Errorf("DoH on 8443 at /q: %q %v", out, ok)
	}
	if out, ok := kdig(t, l.lan.ns, "tls", ca, "dns.example.org", l.lan.gw6, "8853"); ok && strings.Contains(out, "192.0.2.80") {
		t.Errorf("DoT answered on IPv6, which encrypted-listen-address leaves out: %s", out)
	}
	if a := dig(t, l.lan.ns, l.lan.gw6, "www.example.com", "A"); !a.has("192.0.2.80") {
		t.Errorf("plain DNS on IPv6 stopped: %s", a.status)
	}
	// HOSTILE-TYPES-READ-1: the worst path the endpoint's type takes (an apostrophe, a semicolon, a dollar
	// sign, a comma, brackets, an at sign: everything but a quote, a backslash and a space) and a trust
	// anchor whose owner name has the unusual characters its type takes, are written into unbound's config
	// as quoted strings, and unbound reads each back as it was given. The control is the plain "/q" above.
	// The values a quote could break out with are refused by the types before any generator sees them.
	hostilePath := "/q'a;b$c=d,e(f)*g:h@i"
	hostileAnchor := "ex*ample_-.test. 3600 IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ=="
	for _, bad := range []obj{{"doh-endpoint": "/q\"x"}, {"doh-endpoint": "/q" + string(rune(92)) + "x"}, {"doh-endpoint": "/q x"}, {"trust-anchors": []string{"example.test. DS 1 13 2 AB\" ; x"}}} {
		xb := l.b.Begin()
		if code, _ := l.b.do("PATCH", "/rest/ip/dns", xb.id, bad); code < 400 {
			t.Errorf("%v was accepted by the type", bad)
		}
	}
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"dot-port": 8853, "doh-port": 8443, "doh-endpoint": hostilePath, "encrypted-listen-address": []string{l.lan.gw4}})
	x.apply()
	if got := opt("http-endpoint"); got != hostilePath {
		t.Errorf("unbound's http-endpoint is %q, want %q", got, hostilePath)
	}
	if out, ok := l.lan.ns.Try("kdig", "+https="+hostilePath, "+tls-ca="+ca, "+tls-hostname=dns.example.org", "+time=3", "+retry=0", "-p", "8443", "@"+l.lan.gw4, "www.example.com", "A", "+short"); ok != nil || strings.TrimSpace(out) != "192.0.2.80" {
		t.Errorf("DoH at the hostile path: %q %v", out, ok)
	}
	if out, ok := l.lan.ns.Try("kdig", "+https=/q", "+tls-ca="+ca, "+tls-hostname=dns.example.org", "+time=3", "+retry=0", "-p", "8443", "@"+l.lan.gw4, "www.example.com", "A", "+short"); ok == nil && strings.TrimSpace(out) == "192.0.2.80" {
		t.Errorf("DoH answered at /q, which is not the endpoint now: %q", out)
	}
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"dot-port": nil, "doh-port": 8444, "doh-endpoint": nil, "doh-max-streams": nil, "doh-query-buffer-size": nil,
		"doh-response-buffer-size": nil, "encrypted-listen-address": nil})
	x.apply()

	// A new certificate restarts unbound, which reads it only at start, and the new one is served.
	crt2, key2 := testLeaf(t, dir, "dns-svc2", ca, caKey, fmt.Sprintf("DNS:dns2.example.org,IP:%s,IP:%s", l.lan.gw4, l.lan.gw6), 30)
	before := pidRE2.FindString(l.control(t, "status"))
	x = l.b.Begin()
	x.Set("/system/certificate", "dns-svc", obj{"certificate": read(t, crt2), "private-key": read(t, key2)})
	x.apply()
	if after := pidRE2.FindString(l.control(t, "status")); after == before {
		t.Error("a new certificate left unbound's pid alone, so it still serves the old one")
	}
	for _, f := range fams {
		if out, ok := kdig(t, l.lan.ns, "tls", ca, "dns2.example.org", l.lan.gw(f), "853"); !ok || out != "192.0.2.80" {
			t.Errorf("DoT over %s with the new certificate's name: %q", f.name, out)
		}
	}
	// The trust anchor's owner name with the characters its type takes besides letters and digits, last
	// because turning DNSSEC on and off restarts the resolver: unbound reads the quoted string back.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"dnssec": true, "trust-anchors": []string{hostileAnchor}})
	x.apply()
	if got := opt("trust-anchor"); got != hostileAnchor {
		t.Errorf("unbound's trust-anchor is %q, want %q", got, hostileAnchor)
	}
	x = l.b.Begin()
	// dnssec goes back to false, the lab's base, and not to nil: the default is on, and a resolver
	// validating with no root reachable answers nothing (DNS-DNSSEC-TOGGLE-1).
	x.Set("/ip/dns", "", obj{"dnssec": false, "trust-anchors": nil})
	x.apply()
}

// dohProgram copies flintwalld where unbound's user can run it, as /usr/sbin is on the image: the
// lab's binaries are under /root.
func dohProgram(t *testing.T, b *Box) {
	t.Helper()
	dir := tmpdir(t)
	src, err := os.Open(filepath.Join(b.bin, "flintwalld"))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := os.OpenFile(filepath.Join(dir, "flintwalld"), os.O_CREATE|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(dst, src)
	dst.Close()
	b.Args = append(b.Args, "--doh-forwarder-program", filepath.Join(dir, "flintwalld"))
}

// T-DNS-11, A-309: DNS over HTTPS upstream, through the forwarder unbound sends to on loopback, to an
// upstream unbound serving DoH in its own namespace, on each family. The upstream's own counters say
// the queries came over HTTPS, by POST and by GET. With the upstream's CA not trusted, nothing comes
// back: the control. The forwarder runs as unbound's user, and a restart of the core leaves it and
// unbound answering.
func TestDNSOverHTTPSUpstream(t *testing.T) {
	l := newDNSLab(t, false)
	l.b.Stop()
	dohProgram(t, l.b)
	l.b.Start()
	dir := tmpdir(t)
	ca, caKey := testCA(t, dir, "DoH Upstream Test CA")
	crt, key := testLeaf(t, dir, "doh-up", ca, caKey, "DNS:doh.example.net", 30)
	l.startUpstream(t, fmt.Sprintf("extended-statistics: yes\n\ttls-service-key: %q\n\ttls-service-pem: %q\n\thttps-port: 443\n\thttp-endpoint: \"/dns-query\"\n\tinterface: %s@443\n\tinterface: %s@443", key, crt, l.up.addr4, l.up.addr6), "")
	upConf := filepath.Join(l.upDir, "up.conf")
	upHTTPS := func() string {
		out, _ := l.up.ns.Try("unbound-control", "-c", upConf, "stats_noreset")
		m := regexp.MustCompile(`num.query.https=(\d+)`).FindStringSubmatch(out)
		if m == nil {
			return "0"
		}
		return m[1]
	}
	x := l.b.Begin()
	caRow := x.Add("/system/certificate", obj{"name": "dohca", "source": "imported", "certificate": read(t, ca), "trusted": true})
	x.Set("/ip/dns", "", obj{"listen-address": []string{l.lan.gw4, l.lan.gw6}, "dnssec": false, "doh-upstream": []string{"https://doh.example.net/dns-query"},
		"doh-upstream-addresses": []string{"doh.example.net=" + l.up.addr4}})
	l.allowLAN(x)
	x.apply()
	// list_forwards gives the address without its port: the answers below are what show the port.
	if root := rootForwards(t, l.b, l.dir); root != "127.0.0.1" {
		t.Fatalf("the root's forward is %q, not the forwarder", root)
	}
	// The control: the upstream's CA isn't trusted, so the forwarder gets nothing.
	if a := dig(t, l.lan.ns, l.lan.gw4, "www.example.com", "A"); a.has("192.0.2.80") {
		t.Fatalf("answered with the DoH server's CA not trusted: %v", a.records)
	}
	for _, f := range fams {
		t.Run("upstream-"+f.name, func(t *testing.T) {
			for _, method := range []string{"post", "get"} {
				x := l.b.Begin()
				x.Set("/ip/dns", "", obj{"trusted-certs": []string{caRow}, "doh-upstream-addresses": []string{"doh.example.net=" + l.up.addr(f)}, "doh-upstream-method": method})
				x.apply()
				l.control(t, "flush_zone", ".")
				before := upHTTPS()
				for _, ask := range fams {
					if a := dig(t, l.lan.ns, l.lan.gw(ask), "www.example.com", "A"); !a.has("192.0.2.80") {
						t.Errorf("%s, asked over %s: %s %v", method, ask.name, a.status, a.records)
					}
				}
				if after := upHTTPS(); after == before {
					t.Errorf("%s: the upstream counted no HTTPS queries (%s)", method, after)
				}
			}
		})
	}
	st := l.b.Status("/ip/dns", "")
	if s := fmt.Sprint(st["doh-forwarder"]); !strings.HasPrefix(s, "running, pid ") {
		t.Errorf("doh-forwarder: %s", s)
	}
	pid := strings.TrimSpace(read(t, filepath.Join(l.dir, "doh.pid")))
	if u, _ := l.b.NS.Try("ps", "-o", "user=", "-p", pid); strings.TrimSpace(u) != "unbound" && !strings.Contains(u, "unbound") {
		if out, _ := l.b.NS.Try("ps", "-o", "pid,user,args"); !regexp.MustCompile(pid + `\s+unbound\s`).MatchString(out) {
			t.Errorf("the forwarder doesn't run as unbound:\n%s", out)
		}
	}
	// A restart of the core leaves the forwarder and unbound answering.
	l.b.Stop()
	l.control(t, "flush_zone", ".")
	if a := dig(t, l.lan.ns, l.lan.gw4, "www.example.com", "A"); !a.has("192.0.2.80") {
		t.Errorf("with the core stopped, no answer: %s", a.status)
	}
	l.b.Start()
	time.Sleep(time.Second)
	if now := strings.TrimSpace(read(t, filepath.Join(l.dir, "doh.pid"))); now != pid {
		t.Errorf("the core's restart restarted the forwarder: pid %s, then %s", pid, now)
	}
	// doh-upstream gone: the forwarder stops, and the root needs servers again.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"doh-upstream": nil, "doh-upstream-addresses": nil, "servers": []string{l.up.addr4}})
	x.apply()
	if _, err := os.Stat("/proc/" + pid); err == nil {
		t.Error("the forwarder is still running with no doh-upstream")
	}
}
