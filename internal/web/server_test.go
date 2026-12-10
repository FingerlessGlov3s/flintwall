package web

import (
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	v4src = "192.0.2.10:50000"
	v6src = "[2001:db8:1::5]:50000"
)

// The Host check (A-1532): a name the box does not own is refused with 421 and counted, and each
// name it does own, in every spelling a browser uses, passes. The page it serves is the control.
func TestHostCheck(t *testing.T) {
	s, _ := testServer(t, nil)
	h := s.HTTPS()
	deny := []string{"evil.example", "[2001:db8::99]:8443", "192.0.2.99", "fw.example.net.evil.example", "", "fw.example.net@evil.example", "[2001:db8::1%25eth0]"}
	for _, host := range deny {
		rec := do(h, "GET", "/", host, v4src, nil, "")
		if rec.Code != 421 {
			t.Errorf("Host %q: %d, want 421", host, rec.Code)
		}
	}
	allow := []string{"fw.example.net", "FW.Example.Net:8443", "fw.example.net.", "192.0.2.1", "192.0.2.1:8443", "[2001:db8::1]:8443", "[2001:db8::1]", "extra.example.net", "[::ffff:192.0.2.1]:8443"}
	for _, host := range allow {
		if rec := do(h, "GET", "/", host, v4src, nil, ""); rec.Code != 200 {
			t.Errorf("Host %q: %d, want 200", host, rec.Code)
		}
	}
	if got := s.Counters.Host.Load(); got != int64(len(deny)) {
		t.Errorf("host refusals counted %d, want %d", got, len(deny))
	}
	// The same request from an IPv6 source takes the same path.
	if rec := do(h, "GET", "/", "evil.example", v6src, nil, ""); rec.Code != 421 {
		t.Errorf("IPv6 source, bad host: %d", rec.Code)
	}
	if rec := do(h, "GET", "/", "fw.example.net", v6src, nil, ""); rec.Code != 200 {
		t.Errorf("IPv6 source, good host: %d", rec.Code)
	}
}

// Every response carries the fixed headers, an error one too, and HSTS only when it is on; the
// cookie has exactly the attributes A-1532 gives it.
func TestHeadersAndCookie(t *testing.T) {
	s, fc := testServer(t, nil)
	h := s.HTTPS()
	for _, c := range []struct {
		what string
		host string
	}{{"page", "fw.example.net"}, {"421", "evil.example"}} {
		rec := do(h, "GET", "/", c.host, v4src, nil, "")
		for k, want := range map[string]string{"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cross-Origin-Opener-Policy": "same-origin",
			"Cross-Origin-Resource-Policy": "same-origin", "Cache-Control": "no-store",
			"Content-Security-Policy": "default-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"} {
			if got := rec.Header().Get(k); got != want {
				t.Errorf("%s: %s = %q, want %q", c.what, k, got, want)
			}
		}
		if rec.Header().Get("Permissions-Policy") == "" || !strings.Contains(rec.Header().Get("Permissions-Policy"), "camera=()") {
			t.Errorf("%s: no deny-all Permissions-Policy", c.what)
		}
		if rec.Header().Get("Strict-Transport-Security") != "" || rec.Header().Get("Server") != "" {
			t.Errorf("%s: HSTS or Server set: %v", c.what, rec.Header())
		}
	}
	s.Apply(Settings{WebEnabled: true, Hosts: []string{"fw.example.net"}, HSTS: true, HSTSMaxAge: 31536000})
	if got := do(s.HTTPS(), "GET", "/", "fw.example.net", v4src, nil, "").Header().Get("Strict-Transport-Security"); got != "max-age=31536000" {
		t.Errorf("HSTS = %q, want max-age only: never includeSubDomains or preload", got)
	}
	s.Apply(Settings{WebEnabled: true, Hosts: []string{"fw.example.net"}, HSTS: false, HSTSMaxAge: 31536000})
	if got := do(s.HTTPS(), "GET", "/", "fw.example.net", v4src, nil, "").Header().Get("Strict-Transport-Security"); got != "" {
		t.Errorf("HSTS off, header %q", got)
	}
	// The cookie.
	rec := do(h, "POST", "/login", "fw.example.net", v4src, map[string]string{"Sec-Fetch-Site": "same-origin"}, "name=admin&password=right")
	c := cookieOf(rec)
	if c == nil || rec.Code != 303 {
		t.Fatalf("login: %d, cookie %v", rec.Code, c)
	}
	raw := rec.Header().Get("Set-Cookie")
	if raw != "__Host-flintwall=tok1; Path=/; HttpOnly; Secure; SameSite=Strict" {
		t.Errorf("cookie = %q", raw)
	}
	if fc.loginReqs[0].Source != "192.0.2.10" {
		t.Errorf("source sent to the core: %q", fc.loginReqs[0].Source)
	}
}

// A cross-origin non-safe request is refused and counted; the same request from the page, with the
// session's token, goes through. Safe methods are not checked, as they change nothing.
func TestOriginAndCSRF(t *testing.T) {
	s, fc := testServer(t, nil)
	h := s.HTTPS()
	ck := map[string]string{"Cookie": "__Host-flintwall=tok1"}
	with := func(extra map[string]string) map[string]string {
		m := map[string]string{}
		for k, v := range ck {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	type tc struct {
		what string
		hdr  map[string]string
		want int
	}
	for _, c := range []tc{
		{"cross-site", with(map[string]string{"Sec-Fetch-Site": "cross-site", HeaderCSRF: "csrf1"}), 403},
		{"same-site", with(map[string]string{"Sec-Fetch-Site": "same-site", HeaderCSRF: "csrf1"}), 403},
		{"another origin, no fetch metadata", with(map[string]string{"Origin": "https://evil.example", HeaderCSRF: "csrf1"}), 403},
		{"same origin but no CSRF token", with(map[string]string{"Sec-Fetch-Site": "same-origin"}), 403},
		{"same origin with the token", with(map[string]string{"Sec-Fetch-Site": "same-origin", HeaderCSRF: "csrf1"}), 200},
		{"origin equal to the host", with(map[string]string{"Origin": "https://fw.example.net", HeaderCSRF: "csrf1"}), 200},
		{"typed in (none)", with(map[string]string{"Sec-Fetch-Site": "none", HeaderCSRF: "csrf1"}), 200},
	} {
		rec := do(h, "POST", "/rest/system/identity", "fw.example.net", v4src, c.hdr, `{}`)
		if rec.Code != c.want {
			t.Errorf("%s: %d, want %d", c.what, rec.Code, c.want)
		}
	}
	if got := s.Counters.Origin.Load(); got != 3 {
		t.Errorf("origin refusals = %d, want 3", got)
	}
	if got := s.Counters.CSRF.Load(); got != 1 {
		t.Errorf("csrf refusals = %d, want 1", got)
	}
	// A cross-site GET is not an origin refusal.
	if rec := do(h, "GET", "/rest/system/identity", "fw.example.net", v4src, with(map[string]string{"Sec-Fetch-Site": "cross-site"}), ""); rec.Code != 200 {
		t.Errorf("cross-site GET: %d", rec.Code)
	}
	// The CSRF header reaches the core for it to compare, and the session token goes in its own header.
	last := fc.seenHdr[len(fc.seenHdr)-1]
	if last.Get(HeaderToken) != "tok1" {
		t.Errorf("token not forwarded: %v", last)
	}
	// An upgrade needs an Origin that is ours.
	up := with(map[string]string{"Upgrade": "websocket", "Connection": "Upgrade", "Sec-Fetch-Site": "same-origin"})
	if rec := do(h, "GET", "/rest/stream", "fw.example.net", v4src, up, ""); rec.Code != 403 {
		t.Errorf("upgrade with no Origin: %d, want 403", rec.Code)
	}
	up["Origin"] = "https://fw.example.net"
	if rec := do(h, "GET", "/rest/stream", "fw.example.net", v4src, up, ""); rec.Code != 200 {
		t.Errorf("upgrade from our own origin: %d", rec.Code)
	}
}

// What a client may not say never reaches the core: its session, its channel, its source, and its
// own token headers. What the core is told about the source is the connection's, IPv4-mapped or not.
func TestProxyStripsWhatAClientMaySay(t *testing.T) {
	s, fc := testServer(t, nil)
	h := s.HTTPS()
	do(h, "GET", "/rest/status", "fw.example.net", "[::ffff:192.0.2.77]:5000", map[string]string{
		"Cookie": "__Host-flintwall=tok1", "X-Flintwall-Session": "forged", "X-Flintwall-Via": "console", HeaderSource: "203.0.113.5",
		HeaderBearer: "x", "X-Forwarded-For": "203.0.113.9", "Authorization": "", HeaderLocal: "forged"}, "")
	got := fc.seenHdr[0]
	for _, k := range []string{"X-Flintwall-Session", "X-Flintwall-Via", HeaderBearer, "X-Forwarded-For", "Cookie"} {
		if got.Get(k) != "" {
			t.Errorf("%s reached the core: %q", k, got.Get(k))
		}
	}
	if got.Get(HeaderSource) != "192.0.2.77" {
		t.Errorf("source = %q, want the unmapped connection address", got.Get(HeaderSource))
	}
	if got.Get(HeaderToken) != "tok1" {
		t.Errorf("token = %q", got.Get(HeaderToken))
	}
	// An unknown token is 401 and the cookie is cleared; the live one is the control above.
	rec := do(h, "GET", "/rest/status", "fw.example.net", v4src, map[string]string{"Cookie": "__Host-flintwall=dead"}, "")
	if rec.Code != 401 || cookieOf(rec) == nil || cookieOf(rec).MaxAge >= 0 {
		t.Errorf("dead token: %d, cookie %v", rec.Code, cookieOf(rec))
	}
	// No cookie at all: 401 without asking the core.
	n := len(fc.seen)
	if rec := do(h, "GET", "/rest/schema", "fw.example.net", v4src, nil, ""); rec.Code != 401 || len(fc.seen) != n {
		t.Errorf("no cookie: %d, core asked %d times", rec.Code, len(fc.seen)-n)
	}
}

// One credential at a time: a bearer token is the API's, only when the API is on, and a request
// with both a token and a cookie is refused. Bad tokens count toward the rate limit.
func TestBearerAndCookieDoNotMix(t *testing.T) {
	s, fc := testServer(t, func(set *Settings) { set.APIEnabled = true; set.LoginRate = 2 })
	h := s.HTTPS()
	if rec := do(h, "GET", "/rest/status", "fw.example.net", v4src, map[string]string{"Authorization": "Bearer goodtoken", "Cookie": "__Host-flintwall=tok1"}, ""); rec.Code != 400 {
		t.Errorf("both: %d, want 400", rec.Code)
	}
	if rec := do(h, "GET", "/rest/status", "fw.example.net", v4src, map[string]string{"Authorization": "Bearer goodtoken"}, ""); rec.Code != 200 {
		t.Errorf("good bearer: %d", rec.Code)
	}
	if got := fc.seenHdr[len(fc.seenHdr)-1].Get(HeaderBearer); got != "goodtoken" {
		t.Errorf("bearer forwarded as %q", got)
	}
	// A bearer token on a page is not the API's.
	if rec := do(h, "GET", "/", "fw.example.net", v4src, map[string]string{"Authorization": "Bearer goodtoken"}, ""); rec.Code != 401 {
		t.Errorf("bearer on a page: %d", rec.Code)
	}
	// Two bad tokens use up this source's two; the third is refused unchecked, even with a good token.
	for i := 0; i < 2; i++ {
		if rec := do(h, "GET", "/rest/status", "fw.example.net", v4src, map[string]string{"Authorization": "Bearer bad"}, ""); rec.Code != 401 {
			t.Errorf("bad token %d: %d", i, rec.Code)
		}
	}
	n := len(fc.seen)
	if rec := do(h, "GET", "/rest/status", "fw.example.net", v4src, map[string]string{"Authorization": "Bearer goodtoken"}, ""); rec.Code != 429 || len(fc.seen) != n {
		t.Errorf("over the rate: %d, core asked %d times", rec.Code, len(fc.seen)-n)
	}
	// Another source is not affected, over IPv6 too.
	if rec := do(h, "GET", "/rest/status", "fw.example.net", "[2001:db8:2::1]:5", map[string]string{"Authorization": "Bearer goodtoken"}, ""); rec.Code != 200 {
		t.Errorf("another source: %d", rec.Code)
	}
	// With the API off a bearer token gets nothing.
	s.Apply(Settings{WebEnabled: true, APIEnabled: false, Hosts: []string{"fw.example.net"}})
	if rec := do(h, "GET", "/rest/status", "fw.example.net", "[2001:db8:3::1]:5", map[string]string{"Authorization": "Bearer goodtoken"}, ""); rec.Code != 401 {
		t.Errorf("api off: %d", rec.Code)
	}
}

// The login rate (A-1533): the failures a source has made in a minute are counted, and past the
// limit the next attempt is refused with 429 before the core, and so its hash, is asked. Another
// source is not affected; an IPv6 source is counted by its /64.
func TestLoginRate(t *testing.T) {
	s, fc := testServer(t, nil) // LoginRate 3
	h := s.HTTPS()
	login := func(src, pw string) int {
		return do(h, "POST", "/login", "fw.example.net", src, map[string]string{"Sec-Fetch-Site": "same-origin"}, "name=admin&password="+pw).Code
	}
	for i := 0; i < 3; i++ {
		if c := login(v4src, "wrong"); c != 401 {
			t.Fatalf("failure %d: %d", i, c)
		}
	}
	before := fc.logins
	if c := login(v4src, "right"); c != 429 {
		t.Errorf("4th attempt: %d, want 429 even with the right password", c)
	}
	if fc.logins != before {
		t.Errorf("the core's hash ran for a refused attempt (%d checks)", fc.logins-before)
	}
	// The control: another IPv4 source logs in.
	if c := login("192.0.2.11:5", "right"); c != 303 {
		t.Errorf("another IPv4 source: %d", c)
	}
	// IPv6: failures from one /64 count together; another /64 is fine.
	for i := 0; i < 3; i++ {
		login("[2001:db8:1::5]:1", "wrong")
	}
	if c := login("[2001:db8:1::99]:1", "right"); c != 429 {
		t.Errorf("same /64: %d, want 429", c)
	}
	if c := login("[2001:db8:2::5]:1", "right"); c != 303 {
		t.Errorf("another /64: %d", c)
	}
	if s.Counters.Rate.Load() != 2 {
		t.Errorf("rate refusals counted %d", s.Counters.Rate.Load())
	}
	// A minute later the source may try again.
	later := time.Now().Add(2 * time.Minute)
	s.Now = func() time.Time { return later }
	if c := login(v4src, "right"); c != 303 {
		t.Errorf("after the window: %d", c)
	}
}

// A login that fails looks the same whatever the reason, and a success never carries the password
// onward as a header or a cookie.
func TestLoginFailsTheSameWay(t *testing.T) {
	s, _ := testServer(t, func(set *Settings) { set.LoginRate = 100; set.LoginBanner = "<b>Authorised use only</b>" })
	h := s.HTTPS()
	a := do(h, "POST", "/login", "fw.example.net", v4src, map[string]string{"Sec-Fetch-Site": "same-origin"}, "name=admin&password=wrong")
	b := do(h, "POST", "/login", "fw.example.net", v4src, map[string]string{"Sec-Fetch-Site": "same-origin"}, "name=nobody&password=wrong")
	if a.Code != 401 || b.Code != 401 || a.Body.String() != b.Body.String() {
		t.Errorf("a wrong password and a wrong name differ: %d %d", a.Code, b.Code)
	}
	if cookieOf(a) != nil {
		t.Error("a cookie on a failed login")
	}
	// The banner is shown, escaped.
	if !strings.Contains(a.Body.String(), "&lt;b&gt;Authorised use only&lt;/b&gt;") || strings.Contains(a.Body.String(), "<b>Authorised") {
		t.Errorf("the banner is not escaped:\n%s", a.Body.String())
	}
	if strings.Contains(a.Body.String(), "wrong") {
		t.Error("the page repeats the password")
	}
	// An empty password is not sent to the core.
	if c := do(h, "POST", "/login", "fw.example.net", v4src, map[string]string{"Sec-Fetch-Site": "same-origin"}, "name=admin&password=").Code; c != 401 {
		t.Errorf("empty password: %d", c)
	}
}

// The signed-in page, the second factor and logout, through the core's own answers.
func TestPagesFollowTheSession(t *testing.T) {
	s, fc := testServer(t, nil)
	h := s.HTTPS()
	ck := map[string]string{"Cookie": "__Host-flintwall=tok1", "Sec-Fetch-Site": "same-origin"}
	home := do(h, "GET", "/login", "fw.example.net", v4src, ck, "")
	if home.Code != 200 || !strings.Contains(home.Body.String(), "Open the web interface") || !strings.Contains(home.Body.String(), "admin") {
		t.Errorf("home:\n%s", home.Body.String())
	}
	// A second factor wanted: the code page, and nothing of the home page.
	fc.sf = "wanted"
	sf := do(h, "GET", "/login", "fw.example.net", v4src, ck, "")
	if !strings.Contains(sf.Body.String(), "Verification code") || strings.Contains(sf.Body.String(), "Open the web interface") {
		t.Errorf("second factor page:\n%s", sf.Body.String())
	}
	// A wrong code stays on the page, a right one goes home. The form's CSRF token is checked.
	fc.restCode = 401
	bad := do(h, "POST", "/second-factor", "fw.example.net", v4src, ck, "code=000000&csrf=csrf1")
	if bad.Code != 401 || !strings.Contains(bad.Body.String(), "not accepted") {
		t.Errorf("wrong code: %d", bad.Code)
	}
	fc.restCode = 200
	if ok := do(h, "POST", "/second-factor", "fw.example.net", v4src, ck, "code=123456&csrf=csrf1"); ok.Code != 303 {
		t.Errorf("right code: %d", ok.Code)
	}
	if noCSRF := do(h, "POST", "/second-factor", "fw.example.net", v4src, ck, "code=123456"); noCSRF.Code != 403 {
		t.Errorf("no CSRF on the form: %d", noCSRF.Code)
	}
	if wrong := do(h, "POST", "/second-factor", "fw.example.net", v4src, ck, "code=123456&csrf=other"); wrong.Code != 403 {
		t.Errorf("wrong CSRF on the form: %d", wrong.Code)
	}
	fc.sf = ""
	// Logout ends the session in the core and clears the cookie; the session is then gone.
	if out := do(h, "POST", "/logout", "fw.example.net", v4src, ck, "csrf=csrf1"); out.Code != 200 || fc.logouts != 1 || cookieOf(out) == nil || cookieOf(out).MaxAge >= 0 {
		t.Errorf("logout: %d, logouts %d", out.Code, fc.logouts)
	}
	gone := do(h, "GET", "/login", "fw.example.net", v4src, ck, "")
	if !strings.Contains(gone.Body.String(), "session ended") {
		t.Errorf("after logout:\n%s", gone.Body.String())
	}
}

// The core being down is said, and no page pretends otherwise.
func TestCoreDown(t *testing.T) {
	s, _ := testServer(t, nil)
	s.Core = &Core{RT: downRT{}}
	rec := do(s.HTTPS(), "GET", "/login", "fw.example.net", v4src, map[string]string{"Cookie": "__Host-flintwall=tok1"}, "")
	if rec.Code != 503 || !strings.Contains(rec.Body.String(), "SSH or the console") {
		t.Errorf("core down: %d\n%s", rec.Code, rec.Body.String())
	}
	if rec := do(s.HTTPS(), "GET", "/rest/status", "fw.example.net", v4src, map[string]string{"Cookie": "__Host-flintwall=tok1"}, ""); rec.Code != 503 {
		t.Errorf("rest with the core down: %d", rec.Code)
	}
}

// SECUSER-13: a socket only the API service uses refuses a session cookie, though the web service is
// on and the same process serves its own sockets. The controls: the shared socket takes the cookie, and
// the API-only socket still takes a bearer token, over IPv4 and IPv6 sources.
func TestAPIOnlySocketRefusesTheWebCookie(t *testing.T) {
	s, fc := testServer(t, func(set *Settings) { set.APIEnabled = true })
	shared, apiOnly := s.httpsHandler(false), s.httpsHandler(true)
	ck := map[string]string{"Cookie": "__Host-flintwall=tok1"}
	bearer := map[string]string{"Authorization": "Bearer goodtoken"}
	for _, src := range []string{v4src, v6src} {
		if rec := do(shared, "GET", "/rest/status", "fw.example.net", src, ck, ""); rec.Code != 200 {
			t.Errorf("%s: cookie on the shared socket: %d, want 200", src, rec.Code)
		}
		n := len(fc.seen)
		if rec := do(apiOnly, "GET", "/rest/status", "fw.example.net", src, ck, ""); rec.Code == 200 || len(fc.seen) != n {
			t.Errorf("%s: cookie on the API-only socket: %d, core asked %d times", src, rec.Code, len(fc.seen)-n)
		}
		if rec := do(apiOnly, "GET", "/", "fw.example.net", src, ck, ""); rec.Code != 404 {
			t.Errorf("%s: a page on the API-only socket: %d, want 404", src, rec.Code)
		}
		if rec := do(apiOnly, "GET", "/rest/status", "fw.example.net", src, bearer, ""); rec.Code != 200 {
			t.Errorf("%s: bearer on the API-only socket: %d, want 200", src, rec.Code)
		}
	}
}

// The cookie is cleared on a 401 and only then. A 403 from the core, such as a session that owes its
// second factor, leaves it, so a page that asked early is not logged out. Both families; the 401 is the control.
func TestCookieKeptOn403AndClearedOn401(t *testing.T) {
	s, fc := testServer(t, nil)
	h := s.HTTPS()
	ck := map[string]string{"Cookie": "__Host-flintwall=tok1"}
	for _, src := range []string{v4src, v6src} {
		fc.restCode, fc.restBody = 403, `{"code":"E-SECOND-FACTOR"}`
		rec := do(h, "GET", "/rest/status", "fw.example.net", src, ck, "")
		if rec.Code != 403 || cookieOf(rec) != nil {
			t.Errorf("a 403 from the core from %s: %d, cookie %v, want 403 and none touched", src, rec.Code, cookieOf(rec))
		}
		fc.restCode, fc.restBody = 401, `{"code":"E-SESSION"}`
		rec = do(h, "GET", "/rest/status", "fw.example.net", src, ck, "")
		if rec.Code != 401 || cookieOf(rec) == nil || cookieOf(rec).MaxAge >= 0 {
			t.Errorf("a 401 from the core from %s: %d, cookie %v, want it cleared", src, rec.Code, cookieOf(rec))
		}
	}
}

// A web session's WebSockets are counted for the session and not the source: one cookie may hold four,
// the fifth is turned away, and a second administrator behind the same address still gets theirs.
func TestSocketRoutesCountedPerSession(t *testing.T) {
	old := maxHeldOpen
	maxHeldOpen = 2
	defer func() { maxHeldOpen = old }()
	s, fc := testServer(t, nil)
	fc.live["tok2"] = true
	release := make(chan struct{})
	s.Core = &Core{RT: blockRT{release: release, next: handlerRT{fc}}}
	h := s.HTTPS()
	for _, src := range []string{v4src, v6src} {
		for _, route := range []string{"/rest/terminal", "/rest/events"} {
			var wg sync.WaitGroup
			codes := make(chan int, 16)
			hdr := func(tok string) map[string]string {
				return map[string]string{"Cookie": "__Host-flintwall=" + tok, "Upgrade": "websocket", "Origin": "https://fw.example.net", "Sec-Fetch-Site": "same-origin"}
			}
			run := func(tok string) {
				wg.Add(1)
				go func() {
					defer wg.Done()
					codes <- do(h, "GET", route, "fw.example.net", src, hdr(tok), "").Code
				}()
			}
			for i := 0; i < 5; i++ {
				run("tok1")
			}
			run("tok2")
			// The ones that were let in are blocked in the core; the turned-away ones answer at once.
			time.Sleep(300 * time.Millisecond)
			busy := 0
		drain:
			for {
				select {
				case c := <-codes:
					if c == 503 {
						busy++
					}
				default:
					break drain
				}
			}
			if busy != 1 {
				t.Errorf("%s from %s: %d turned away while 6 were asked (5 on one cookie, 1 on another), want exactly 1", route, src, busy)
			}
			close(release)
			wg.Wait()
			release = make(chan struct{})
			s.Core = &Core{RT: blockRT{release: release, next: handlerRT{fc}}}
			h = s.HTTPS()
		}
	}
}
