//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// The auth and control plane fixes, in the lab: the real flintwalld and flintwall-web
// with clients in other namespaces on both families. As in web_linux_test.go the expected results come
// from the policy each test states. Every refusal has its control.

// webCSRF logs in from a host and returns the cookie and the CSRF token of the page it lands on.
func webCSRF(t *testing.T, h *fwHost, base string) (cookie, csrf string) {
	t.Helper()
	code, ck := formLogin(h, base, "alice", webPW)
	if code != "303" || ck == "" {
		t.Fatalf("login at %s: %s", base, code)
	}
	_, page := get(h, base+"/login", "-H", "Cookie: "+ck) // the page without script; "/" is the interface now
	csrf = between(page, `name="csrf" value="`, `"`)
	if csrf == "" {
		t.Fatalf("no CSRF token on the page at %s", base)
	}
	return ck, csrf
}

// T-WEB-12 (A-1980): the root shell is not available from a web session unless the web service's
// web-shell is on, and it is off by default. Over both families: the terminal upgrade and the one-command
// action are refused with it off (and nothing is started), and with it on the same two requests work.
func TestWebShellIsOffByDefault(t *testing.T) {
	r := newWebRig(t, nil)
	b := r.b
	shellOpen := func(f family, ck, csrf string) string {
		c, _ := get(r.mgmt, webURL(r.mgmt.gw(f), 443, "/rest/system/shell/open?rows=24&cols=80"), "--http1.1", "-X", "POST",
			"-H", "Cookie: "+ck, "-H", "X-Flintwall-CSRF: "+csrf, "-H", "Sec-Fetch-Site: same-origin",
			"-H", "Connection: Upgrade", "-H", "Upgrade: flintwall-shell", "--max-time", "3")
		return c
	}
	command := func(f family, ck, csrf string) (string, string) {
		return get(r.mgmt, webURL(r.mgmt.gw(f), 443, "/rest/system/shell/action/command"), "-X", "POST",
			"-H", "Cookie: "+ck, "-H", "X-Flintwall-CSRF: "+csrf, "-H", "Sec-Fetch-Site: same-origin",
			"-H", "Content-Type: application/json", "-d", `{"command":"echo web-shell-ok"}`)
	}
	for _, f := range fams {
		name := f.pick("IPv4", "IPv6")
		ck, csrf := webCSRF(t, r.mgmt, webURL(r.mgmt.gw(f), 443, ""))
		if c := shellOpen(f, ck, csrf); c != "403" {
			t.Errorf("%s: a terminal from a web session with web-shell off: %s, want 403", name, c)
		}
		if c, body := command(f, ck, csrf); c != "403" || strings.Contains(body, "web-shell-ok") {
			t.Errorf("%s: a shell command from a web session with web-shell off: %s %q, want 403", name, c, body)
		}
	}
	for _, e := range b.Rows("/rest/system/logging/audit") {
		if ev := fmt.Sprint(e["event"]); ev == "shell.start" || ev == "shell.command" {
			t.Errorf("a shell was recorded as started with web-shell off: %v", e)
		}
	}
	x := b.Begin()
	x.Set("/system/service/web", "", obj{"web-shell": true})
	x.Commit()
	for _, f := range fams {
		name := f.pick("IPv4", "IPv6")
		ck, csrf := webCSRF(t, r.mgmt, webURL(r.mgmt.gw(f), 443, ""))
		if c := shellOpen(f, ck, csrf); c != "101" {
			t.Errorf("%s: control, a terminal with web-shell on: %s, want 101", name, c)
		}
		if c, body := command(f, ck, csrf); c != "200" || !strings.Contains(body, "web-shell-ok") {
			t.Errorf("%s: control, a shell command with web-shell on: %s %q", name, c, body)
		}
	}
}

// T-WEB-13 (A-1981): the API service's allowed-from and port hold a token. The web and API services share
// port 443 and the API narrows its sources to the first management host: a token from the second host,
// which the web service's whole zone lets through the firewall, is refused (deny), and the same token
// from the first works (control). Over IPv4 and IPv6. A token can't make sessions, and the user can still
// log in after it tried.
func TestAPIServiceAllowedFromHoldsTokens(t *testing.T) {
	var tok apiToken
	r := newWebRig(t, func(x *Tx, r *webRig) {
		tok = addToken(x, obj{"name": "mon", "user": "alice", "scope": []string{"/:read"},
			"allowed-from": []string{"10.0.0.0/8", "2001:db8::/32"}, "expires": "30d"})
		x.Set("/firewall/zone", r.ids["MGMT"], obj{"management": []string{"ssh", "web", "api"}})
		x.Set("/system/service/api", "", obj{"disabled": false, "force": true, "port": 443,
			"allowed-from": []string{r.mgmt.addr4 + "/32", r.mgmt.addr6 + "/128"}})
	})
	eventually(t, 60*time.Second, "the API service is running", func() bool {
		return r.b.Status("/system/service/api", "")["state"] == "running"
	})
	for _, f := range fams {
		name := f.pick("IPv4", "IPv6")
		bearer443 := func(h *fwHost, path string) string {
			c, _ := get(h, webURL(h.gw(f), 443, path), "-H", "Authorization: Bearer "+tok.value)
			return c
		}
		if c := bearer443(r.mgmt, "/rest/system/user"); c != "200" {
			t.Errorf("%s: control, the token from the API's allowed host: %s", name, c)
		}
		if c := bearer443(r.mgmt2, "/rest/system/user"); c != "401" {
			t.Errorf("%s: the token from a host outside the API's allowed-from: %s, want 401", name, c)
		}
		// A token can't make sessions, so it can't take the user's slots.
		made := 0
		for i := 0; i < 40; i++ {
			if c, _ := get(r.mgmt, webURL(r.mgmt.gw(f), 443, "/rest/session"), "-X", "POST", "-H", "Authorization: Bearer "+tok.value,
				"-H", "Content-Type: application/json", "-d", "{}"); c == "201" {
				made++
			}
		}
		if made != 0 {
			t.Errorf("%s: a token made %d sessions", name, made)
		}
		if code, ck := formLogin(r.mgmt, webURL(r.mgmt.gw(f), 443, ""), "alice", webPW); code != "303" || ck == "" {
			t.Errorf("%s: control, the user's login after the token's session requests: %s", name, code)
		}
	}
}

// T-WEB-14 (A-1981): with the services on separate ports, a token sent to the web port is refused, and
// the API port serves it. Over IPv4 and IPv6. The cookie on the API port stays refused (the existing
// control).
func TestTokenIsRefusedOnTheWebPort(t *testing.T) {
	var tok apiToken
	r := newWebRig(t, func(x *Tx, r *webRig) {
		tok = addToken(x, obj{"name": "mon", "user": "alice", "scope": []string{"/:read"},
			"allowed-from": []string{"10.0.0.0/8", "2001:db8::/32"}, "expires": "30d"})
		x.Set("/firewall/zone", r.ids["MGMT"], obj{"management": []string{"ssh", "web", "api"}})
		x.Set("/system/service/api", "", obj{"disabled": false, "force": true, "port": apiPort})
	})
	eventually(t, 60*time.Second, "the API service is running", func() bool {
		return r.b.Status("/system/service/api", "")["state"] == "running"
	})
	for _, f := range fams {
		name := f.pick("IPv4", "IPv6")
		if c, _ := get(r.mgmt, webURL(r.mgmt.gw(f), apiPort, "/rest/system/user"), "-H", "Authorization: Bearer "+tok.value); c != "200" {
			t.Errorf("%s: control, the token on the API's port: %s", name, c)
		}
		if c, _ := get(r.mgmt, webURL(r.mgmt.gw(f), 443, "/rest/system/user"), "-H", "Authorization: Bearer "+tok.value); c != "401" {
			t.Errorf("%s: the token on the web port: %s, want 401", name, c)
		}
	}
}

// T-WEB-15: the pages carry no inline style and the stylesheet is a file the policy allows.
func TestWebPagesUseAStylesheetFile(t *testing.T) {
	r := newWebRig(t, nil)
	for _, f := range fams {
		name := f.pick("IPv4", "IPv6")
		base := webURL(r.mgmt.gw(f), 443, "")
		c, page := get(r.mgmt, base+"/login")
		if c != "200" || strings.Contains(page, "<style") || !strings.Contains(page, `href="/page.css"`) {
			t.Errorf("%s: login page %s, inline style %v", name, c, strings.Contains(page, "<style"))
		}
		// "/" is the interface's bundle: a module script and a stylesheet file from /assets, no inline style
		// or script, and not the page without script (the control: that page has page.css, this one does not).
		c, index := get(r.mgmt, base+"/")
		if c != "200" || strings.Contains(index, "<style") || strings.Contains(index, "page.css") ||
			!strings.Contains(index, `<script type="module"`) || !strings.Contains(index, `href="/assets/`) {
			t.Errorf("%s: the interface's index %s: %s", name, c, index)
		}
		c, css := get(r.mgmt, base+"/page.css")
		if c != "200" || !strings.Contains(css, "prefers-color-scheme") {
			t.Errorf("%s: stylesheet %s", name, c)
		}
		for _, path := range []string{"/", "/login"} {
			out, _ := r.mgmt.ns.Try("curl", "-skI", "--max-time", "4", base+path)
			low := strings.ToLower(out)
			if strings.Contains(low, "unsafe-") {
				t.Errorf("%s: %s: the policy allows inline or eval: %s", name, path, out)
			}
			// the control: the header is there, so its absence of unsafe- means something
			if !strings.Contains(low, "content-security-policy: default-src 'self'") {
				t.Errorf("%s: %s: no strict policy header: %s", name, path, out)
			}
		}
	}
}

// T-WEB-16 (A-1982, A-1984): a login name that is no user name is refused before the core is asked and
// never reaches the audit log as sent, and a body that stalls is cut off by the web process after its
// deadline while a complete request is answered at once. The stall takes about two minutes.
func TestWebBoundsNamesAndStalledBodies(t *testing.T) {
	r := newWebRig(t, nil)
	b := r.b
	long := strings.Repeat("z", 7000)
	for _, f := range fams {
		name := f.pick("IPv4", "IPv6")
		if c, _ := formLogin(r.mgmt, webURL(r.mgmt.gw(f), 443, ""), long, "whatever"); c != "401" {
			t.Errorf("%s: a 7,000-byte name: %s, want 401", name, c)
		}
	}
	for _, e := range b.Rows("/rest/system/logging/audit") {
		if strings.Contains(fmt.Sprint(e), "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz") {
			t.Fatalf("the long name reached the audit log: %.200v", e)
		}
	}
	// Control: a real user still logs in on both families.
	for _, f := range fams {
		if c, ck := formLogin(r.mgmt, webURL(r.mgmt.gw(f), 443, ""), "alice", webPW); c != "303" || ck == "" {
			t.Errorf("%s: control, alice's login: %s", f.pick("IPv4", "IPv6"), c)
		}
	}
	// A body that sends 2 of 100 bytes and stops: the server must close the connection by itself.
	var wg sync.WaitGroup
	for _, f := range fams {
		f := f
		wg.Add(1)
		go func() {
			defer wg.Done()
			addr := fmt.Sprintf("%s:443", r.mgmt.gw(f))
			if f.v == 6 {
				addr = fmt.Sprintf("[%s]:443", r.mgmt.gw(f))
			}
			script := fmt.Sprintf(`F=/tmp/stall$$; mkfifo $F; (printf 'POST /login HTTP/1.1
Host: x
Content-Type: application/x-www-form-urlencoded
Content-Length: 100
Sec-Fetch-Site: same-origin

ab'; sleep 170) > $F & P=$!; timeout 170 openssl s_client -quiet -connect %s < $F >/dev/null 2>&1; kill $P 2>/dev/null; rm -f $F`, addr)
			start := time.Now()
			r.mgmt.ns.Try("sh", "-c", script)
			took := time.Since(start)
			if took < 90*time.Second || took > 150*time.Second {
				t.Errorf("%s: the stalled body was held for %v, want about 2 minutes", f.pick("IPv4", "IPv6"), took.Round(time.Second))
			}
		}()
	}
	wg.Wait()
}

// T-WEB-15 (E-WEB-9): the web and API services on one port must be named by the same zones. With
// MGMT naming both and OTHER naming neither, the commit is accepted (the control); with OTHER naming
// only api it is refused, as the firewall would open the shared port from OTHER to the web service
// too; with OTHER naming both, or the API on a port of its own, it is accepted again. The refusal is
// the schema's, so it does not depend on the family; the zones carry both.
func TestSharedPortNeedsTheSameZones(t *testing.T) {
	r := newWebRig(t, func(x *Tx, r *webRig) {
		addToken(x, obj{"name": "mon", "user": "alice", "scope": []string{"/:read"},
			"allowed-from": []string{"10.0.0.0/8", "2001:db8::/32"}, "expires": "30d"})
		x.Set("/firewall/zone", r.ids["MGMT"], obj{"management": []string{"ssh", "web", "api"}})
		x.Set("/system/service/api", "", obj{"disabled": false, "force": true, "port": 443})
	})
	eventually(t, 60*time.Second, "the API service is running", func() bool {
		return r.b.Status("/system/service/api", "")["state"] == "running"
	})
	x := r.b.Begin()
	x.Set("/firewall/zone", r.ids["OTHER"], obj{"management": []string{"ssh", "api"}})
	if rep := x.CommitRaw(); rep.Status == "applied" || !reportHas(rep, "E-WEB-9") {
		t.Errorf("api only on OTHER, on a shared port: %s\n%s", rep.Status, rep)
	}
	x.Discard()
	x = r.b.Begin()
	x.Set("/firewall/zone", r.ids["OTHER"], obj{"management": []string{"ssh", "web", "api"}})
	if rep := x.commitAcked(); rep.Status != "applied" {
		t.Errorf("both on OTHER: %s\n%s", rep.Status, rep)
	}
	x = r.b.Begin()
	x.Set("/firewall/zone", r.ids["OTHER"], obj{"management": []string{"ssh", "api"}})
	x.Set("/system/service/api", "", obj{"port": 8444})
	if rep := x.commitAcked(); rep.Status != "applied" || reportHas(rep, "E-WEB-9") {
		t.Errorf("api only on OTHER with the API on its own port: %s\n%s", rep.Status, rep)
	}
}
