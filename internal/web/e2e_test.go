package web_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/daemon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
	"flintwall.org/flintwall/internal/web"
)

func noCertRef(o schema.Object) *schema.Object {
	o.Fields = append([]schema.Field(nil), o.Fields...)
	for i := range o.Fields {
		if o.Fields[i].Name == "certificate" {
			o.Fields[i].Type = schema.String(64)
			o.Fields[i].Default = "management"
		}
	}
	return &o
}

// The web process against the real core: the browser's HTTPS request goes through flintwall-web's
// listeners (IPv4 and IPv6) and its checks to the core's web socket, where the engine checks the
// password and holds the session. Everything in the middle is the real code; only the peer uid, which
// the kernel gives on a box, is stood in for.
func TestWebProcessAgainstTheCore(t *testing.T) {
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{noCertRef(system.WebService), noCertRef(system.APIService)}})
	b.Options.LoginDir = filepath.Join(b.Dir, "login")
	b.Restart()
	root := testbox.Admin("root")
	const pw = "Pw-e2e-0123456789ab"
	c := b.Candidate(root)
	b.Add(root, c, system.UserPath, testbox.F{"name": "alice", "group": "full", "password": pw, "allowed-address": []any{"127.0.0.0/8", "::1/128"}})
	b.MustApply(root, c)

	srv, err := api.New(b.Engine, func(*http.Request) (commit.Actor, error) { return commit.Actor{}, io.EOF }, nil)
	if err != nil {
		t.Fatal(err)
	}
	sdir, _ := os.MkdirTemp("", "fw")
	t.Cleanup(func() { os.RemoveAll(sdir) })
	sock := filepath.Join(sdir, "w")
	wl, err := daemon.ListenUnix(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go api.Serve(ctx, wl, srv.WebHandler(api.WebOptions{UID: 990, PeerUID: func(*http.Request) (int, bool) { return 990, true },
		Challenge: func(tok string) (string, bool) { return tok + ".key", tok == "tok" }}))

	// The web process's directory: a certificate for the loopback addresses and its settings.
	dir := t.TempDir()
	writeCert(t, dir)
	set := web.Settings{WebEnabled: true, Hosts: []string{"fw.example.net", "127.0.0.1", "::1"}, TLSVersion: "1.2", LoginRate: 3, BoxName: "fw", HTTPRedirect: true, Port: 8443}
	data, _ := json.Marshal(set)
	os.WriteFile(filepath.Join(dir, web.SettingsFile), data, 0o600)

	l4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socks := map[int]net.Listener{1: l4}
	specs := []web.ListenerSpec{{FD: 1, Addr: "127.0.0.1", Port: 1, Kind: "https"}}
	targets := map[string]string{"IPv4": l4.Addr().String()}
	if l6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		socks[2] = l6
		specs = append(specs, web.ListenerSpec{FD: 2, Addr: "::1", Port: 1, Kind: "https"})
		targets["IPv6"] = l6.Addr().String()
	}
	rr, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socks[3] = rr
	specs = append(specs, web.ListenerSpec{FD: 3, Addr: "127.0.0.1", Port: 2, Kind: "redirect"})
	if _, err := web.Run(ctx, web.RunConfig{Listeners: specs, Dir: dir, Core: web.UnixCore(sock), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Open: func(s web.ListenerSpec) (net.Listener, error) { return socks[s.FD], nil }, ReportEv: time.Hour}); err != nil {
		t.Fatal(err)
	}

	for fam, addr := range targets {
		t.Run(fam, func(t *testing.T) {
			jar, _ := cookiejar.New(nil)
			cl := &http.Client{Jar: jar, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
				Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
				}}}
			host := "fw.example.net"
			do := func(method, path string, hdr map[string]string, body string) (int, string, *http.Response) {
				t.Helper()
				req, _ := http.NewRequest(method, "https://"+host+path, strings.NewReader(body))
				req.Host = host
				for k, v := range hdr {
					req.Header.Set(k, v)
				}
				if body != "" {
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
				resp, err := cl.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				bs, _ := io.ReadAll(resp.Body)
				return resp.StatusCode, string(bs), resp
			}
			origin := map[string]string{"Sec-Fetch-Site": "same-origin"}
			if code, body, _ := do("GET", "/login", nil, ""); code != 200 || !strings.Contains(body, "Log in") {
				t.Fatalf("login page: %d", code)
			}
			// Before a session: REST needs one.
			if code, _, _ := do("GET", "/rest/schema", nil, ""); code != 401 {
				t.Errorf("rest before login: %d", code)
			}
			// A wrong password and a wrong name fail alike.
			bad, body1, _ := do("POST", "/login", origin, "name=alice&password=wrong")
			bad2, body2, _ := do("POST", "/login", origin, "name=nobody&password=wrong")
			if bad != 401 || bad2 != 401 || body1 != body2 {
				t.Errorf("failed logins: %d %d same=%v", bad, bad2, body1 == body2)
			}
			// A cross-origin login is refused before anything is checked.
			if code, _, _ := do("POST", "/login", map[string]string{"Sec-Fetch-Site": "cross-site"}, "name=alice&password="+url.QueryEscape(pw)); code != 403 {
				t.Errorf("cross-site login: %d", code)
			}
			// The right password: a cookie and the signed-in page.
			code, _, resp := do("POST", "/login", origin, "name=alice&password="+url.QueryEscape(pw))
			if code != 303 {
				t.Fatalf("login: %d", code)
			}
			var tokenCookie *http.Cookie
			for _, ck := range resp.Cookies() {
				if ck.Name == web.CookieName {
					tokenCookie = ck
				}
			}
			if tokenCookie == nil || !tokenCookie.Secure || !tokenCookie.HttpOnly || tokenCookie.SameSite != http.SameSiteStrictMode || tokenCookie.Domain != "" || tokenCookie.MaxAge != 0 {
				t.Fatalf("cookie %+v", tokenCookie)
			}
			// The jar is for http; set the secure cookie by hand on the request.
			ck := map[string]string{"Cookie": web.CookieName + "=" + tokenCookie.Value}
			code, home, _ := do("GET", "/login", ck, "")
			if code != 200 || !strings.Contains(home, "signed in") || !strings.Contains(home, "alice") {
				t.Fatalf("home: %d\n%s", code, home)
			}
			// REST as the session: a read, then a write that needs the CSRF token.
			if code, _, _ := do("GET", "/rest/system/user", ck, ""); code != 200 {
				t.Errorf("REST read: %d", code)
			}
			csrf := csrfOf(t, home)
			post := func(c string, extra map[string]string) int {
				h := map[string]string{"Cookie": ck["Cookie"], "Content-Type": "application/json"}
				for k, v := range extra {
					h[k] = v
				}
				if c != "" {
					h[web.HeaderCSRF] = c
				}
				code, _, _ := do("POST", "/rest/candidate", h, "{}")
				return code
			}
			if c := post("", origin); c != 403 {
				t.Errorf("write without CSRF: %d", c)
			}
			if c := post(csrf, map[string]string{"Sec-Fetch-Site": "cross-site"}); c != 403 {
				t.Errorf("cross-site write: %d", c)
			}
			if c := post(csrf+"x", origin); c != 403 {
				t.Errorf("wrong CSRF: %d", c)
			}
			if c := post(csrf, origin); c != 201 {
				t.Errorf("write with the right token: %d", c)
			}
			// A body over 16 MiB is answered 413 E-BODY-2 as the core answers it, not as the core being down
			// (the web process cut the copy first). Both a declared length and a chunked body; a small body
			// to the same route is the control.
			bigPost := func(n int, chunked bool) (int, string) {
				h := map[string]string{"Cookie": ck["Cookie"], "Content-Type": "application/json", web.HeaderCSRF: csrf, "Sec-Fetch-Site": "same-origin"}
				payload := `{"file":"x.fwbak","data":"` + strings.Repeat("A", n) + `"}`
				var rd io.Reader = strings.NewReader(payload)
				if chunked {
					rd = struct{ io.Reader }{rd}
				}
				req, _ := http.NewRequest("POST", "https://"+host+"/rest/candidate", rd)
				req.Host = host
				for k, v := range h {
					req.Header.Set(k, v)
				}
				resp, err := cl.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				bs, _ := io.ReadAll(resp.Body)
				return resp.StatusCode, string(bs)
			}
			for _, chunked := range []bool{false, true} {
				if code, body := bigPost(17<<20, chunked); code != 413 || !strings.Contains(body, "E-BODY-2") {
					t.Errorf("17 MiB body (chunked %v): %d %.200s", chunked, code, body)
				}
				if code, body := bigPost(1<<10, chunked); code == 413 || code == 503 {
					t.Errorf("1 KiB body (chunked %v) refused as too big or the core down: %d %.200s", chunked, code, body)
				}
			}
			// A forged session id and channel in the request change nothing.
			if code, _, _ := do("GET", "/rest/system/user", map[string]string{"Cookie": ck["Cookie"], "X-Flintwall-Session": "forged", "X-Flintwall-Via": "console"}, ""); code != 200 {
				t.Errorf("a forged header broke a good request: %d", code)
			}
			// Killing the session from the core revokes the cookie at once.
			v, _ := b.Engine.WebSessionByToken(tokenCookie.Value)
			if err := b.Engine.KillSession(root, v.ID); err != nil {
				t.Fatal(err)
			}
			if code, _, _ := do("GET", "/rest/system/user", ck, ""); code != 401 {
				t.Errorf("after kill: %d", code)
			}
			if _, page, _ := do("GET", "/login", ck, ""); !strings.Contains(page, "session ended") {
				t.Errorf("after kill the page says:\n%s", page)
			}
			// Logout, from a new session.
			_, _, resp = do("POST", "/login", origin, "name=alice&password="+url.QueryEscape(pw))
			var c2 *http.Cookie
			for _, k := range resp.Cookies() {
				c2 = k
			}
			ck2 := map[string]string{"Cookie": web.CookieName + "=" + c2.Value}
			_, home2, _ := do("GET", "/login", ck2, "")
			if code, _, _ := do("POST", "/logout", map[string]string{"Cookie": ck2["Cookie"], "Sec-Fetch-Site": "same-origin"}, "csrf="+csrfOf(t, home2)); code != 200 {
				t.Errorf("logout: %d", code)
			}
			if code, _, _ := do("GET", "/rest/system/user", ck2, ""); code != 401 {
				t.Errorf("after logout: %d", code)
			}
			// The rate limit: three failures from this source, then even the right password is refused.
			for i := 0; i < 3; i++ {
				do("POST", "/login", origin, "name=alice&password=wrong"+string(rune('a'+i)))
			}
			if code, _, _ := do("POST", "/login", origin, "name=alice&password="+url.QueryEscape(pw)); code != 429 {
				t.Errorf("over the rate: %d", code)
			}
			// A host the box does not own, with the same socket.
			host = "evil.example"
			if code, _, _ := do("GET", "/", nil, ""); code != 421 {
				t.Errorf("unknown host: %d", code)
			}
		})
		// Each family starts its own rate window: the next sub-test would otherwise start refused.
		time.Sleep(10 * time.Millisecond)
	}
	// The plain socket redirects a known host and refuses the rest.
	req, _ := http.NewRequest("GET", "http://"+rr.Addr().String()+"/x?y=1", nil)
	req.Host = "fw.example.net"
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 301 || resp.Header.Get("Location") != "https://fw.example.net:8443/x?y=1" {
		t.Errorf("redirect: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	req.Host = "evil.example"
	resp, err = http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 421 {
		t.Errorf("unknown host on the redirect: %d", resp.StatusCode)
	}
	// ACME's token, from the core, over the same socket.
	req, _ = http.NewRequest("GET", "http://"+rr.Addr().String()+"/.well-known/acme-challenge/tok", nil)
	req.Host = "127.0.0.1"
	resp, err = http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "tok.key" {
		t.Errorf("challenge: %d %q", resp.StatusCode, body)
	}
}

func csrfOf(t *testing.T, page string) string {
	t.Helper()
	i := strings.Index(page, `name="csrf" value="`)
	if i < 0 {
		t.Fatalf("no CSRF field in:\n%s", page)
	}
	rest := page[i+len(`name="csrf" value="`):]
	return rest[:strings.Index(rest, `"`)]
}

func writeCert(t *testing.T, dir string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fw.example.net"}, DNSNames: []string{"fw.example.net"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	kb, _ := x509.MarshalECPrivateKey(key)
	os.WriteFile(filepath.Join(dir, web.CertFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(filepath.Join(dir, web.KeyFile), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
}
