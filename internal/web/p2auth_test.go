package web

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// A socket only the web service uses refuses a bearer token, so the API service's port is not
// bypassed through the web port. Controls: the shared and the API-only sockets still take it, over IPv4
// and IPv6 sources.
func TestWebOnlySocketRefusesBearer(t *testing.T) {
	s, fc := testServer(t, func(set *Settings) { set.APIEnabled = true })
	bearer := map[string]string{"Authorization": "Bearer goodtoken"}
	for _, src := range []string{v4src, v6src} {
		n := len(fc.seen)
		if rec := do(s.httpsHandlerFor(false, true), "GET", "/rest/status", "fw.example.net", src, bearer, ""); rec.Code != 401 || len(fc.seen) != n {
			t.Errorf("%s: bearer on the web-only socket: %d, core asked %d times", src, rec.Code, len(fc.seen)-n)
		}
		for name, h := range map[string]http.Handler{"shared": s.httpsHandlerFor(false, false), "api-only": s.httpsHandlerFor(true, false)} {
			if rec := do(h, "GET", "/rest/status", "fw.example.net", src, bearer, ""); rec.Code != 200 {
				t.Errorf("%s: bearer on the %s socket: %d, want 200", src, name, rec.Code)
			}
		}
		ck := map[string]string{"Cookie": "__Host-flintwall=tok1"}
		if rec := do(s.httpsHandlerFor(false, true), "GET", "/rest/status", "fw.example.net", src, ck, ""); rec.Code != 200 {
			t.Errorf("%s: the web cookie on the web-only socket: %d", src, rec.Code)
		}
	}
}

// A name that cannot be a user's is refused in the web process, so the core never sees it. A
// 7,000-byte name, and a name with a character no user has. Control: a well-formed name reaches the core.
func TestLoginNameIsShapedBeforeTheCore(t *testing.T) {
	s, fc := testServer(t, func(set *Settings) { set.LoginRate = 100 })
	h := s.HTTPS()
	post := func(name string) int {
		body := "name=" + name + "&password=x"
		return do(h, "POST", "/login", "fw.example.net", v4src, nil, body).Code
	}
	for _, n := range []string{strings.Repeat("a", 7000), strings.Repeat("a", 33), "Admin", "ad%00min", "1abc", "a b"} {
		if c := post(n); c != 401 && c != 400 {
			t.Errorf("name %.20q: %d", n, c)
		}
	}
	if fc.logins != 0 {
		t.Errorf("the core was asked %d times about a name no user can have", fc.logins)
	}
	if post("admin") != 401 || fc.logins != 1 {
		t.Errorf("control: a well-formed name did not reach the core (%d)", fc.logins)
	}
}

// A body that stalls and a response that is not read are both cut off. Controls: a prompt
// request is answered, and a watch route is not held to the deadlines.
func TestGuardCutsStalledBodyAndReader(t *testing.T) {
	oldB, oldW := bodyTimeout, writeStall
	bodyTimeout, writeStall = 300*time.Millisecond, 300*time.Millisecond
	defer func() { bodyTimeout, writeStall = oldB, oldW }()
	bodyDone := make(chan error, 64)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/body", "/login", "/login/watch", "/rest/session/watch-body":
			_, err := io.Copy(io.Discard, r.Body)
			report(bodyDone, err)
			if err == nil {
				io.WriteString(w, "ok")
			}
		case "/big", "/rest/session/watch":
			buf := make([]byte, 1<<20)
			var err error
			for i := 0; i < 256 && err == nil; i++ {
				_, err = w.Write(buf)
			}
			report(bodyDone, err)
		}
	})
	for _, fam := range []struct{ network, addr string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		t.Run(fam.network, func(t *testing.T) {
			l, err := net.Listen(fam.network, fam.addr)
			if err != nil {
				t.Skip(err)
			}
			srv := &httptest.Server{Listener: l, Config: &http.Server{Handler: guard(h)}}
			srv.Start()
			// Every client connection is closed first, so a handler still blocked on a body or a write is
			// released and Close does not wait for it, whatever the test found (a mutation that stops the
			// cut must fail the test, not hang it).
			var conns []net.Conn
			defer func() {
				for _, c := range conns {
					c.Close()
				}
				srv.CloseClientConnections()
				srv.Close()
			}()
			dial := func() net.Conn {
				c, err := net.Dial(fam.network, l.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				conns = append(conns, c)
				return c
			}
			wait := func(what string) {
				t.Helper()
				select {
				case <-bodyDone:
				case <-time.After(5 * time.Second):
					t.Fatal(what + ": the handler did not finish")
				}
			}
			// A body that stops after 3 of 100 bytes.
			c := dial()
			fmt.Fprint(c, "POST /body HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nabc")
			select {
			case err := <-bodyDone:
				if err == nil {
					t.Error("a stalled body was read to its end")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("a stalled body held the handler for 3 seconds")
			}
			// Control: the whole body is answered.
			c2 := dial()
			c2.SetReadDeadline(time.Now().Add(5 * time.Second))
			fmt.Fprint(c2, "POST /body HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc")
			resp, err := http.ReadResponse(bufio.NewReader(c2), nil)
			if err != nil || resp.StatusCode != 200 {
				t.Errorf("control: a whole body: %v", err)
			}
			wait("control body")
			// A response nobody reads: the write gives up.
			c3 := dial()
			fmt.Fprint(c3, "GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
			select {
			case err := <-bodyDone:
				if err == nil {
					t.Error("256 MiB were written to a reader that never read")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("a response nobody read held the handler for 5 seconds")
			}
			// A watch route's response is not held to the write stall (it is held open by design): a reader that
			// does not read for three stall times has not cut it. Control for the cut above.
			c4 := dial()
			fmt.Fprint(c4, "GET /rest/session/watch HTTP/1.1\r\nHost: x\r\nCookie: __Host-flintwall=tok1\r\n\r\n")
			select {
			case <-bodyDone:
				t.Error("control: a held-open route was cut by the write stall")
			case <-time.After(900 * time.Millisecond):
			}
			c4.Close()
			wait("watch route")
			// A request that only says it is held open is not. Its stalled body is cut at the deadline
			// all the same, as the same stall on a plain /login was above, and so is its unread response.
			for _, line := range []string{
				"POST /login?stream=1 HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nabc",
				"POST /login HTTP/1.1\r\nHost: x\r\nUpgrade: x\r\nContent-Length: 100\r\n\r\nabc",
				"POST /login/watch HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nabc",
				"POST /rest/session/watch-body?stream=1 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer t\r\nContent-Length: 100\r\n\r\nabc",
			} {
				c5 := dial()
				fmt.Fprint(c5, line)
				select {
				case err := <-bodyDone:
					if err == nil {
						t.Errorf("%.40q: a stalled body was read to its end", line)
					}
				case <-time.After(3 * time.Second):
					t.Errorf("%.40q: a request that claims to be held open kept a stalled body for 3 seconds", line)
				}
			}
		})
	}
}

// One source can hold a sixteenth of the connections at most, whatever per-source is set to.
func TestPerSourceShareOfConnections(t *testing.T) {
	s, _ := testServer(t, func(set *Settings) { set.MaxConnections, set.PerSourceMax = 256, 32 })
	if got := s.ConnLimits().PerSource; got != 16 {
		t.Errorf("default 256 connections with 32 a source: %d a source, want 16", got)
	}
	s.Apply(Settings{WebEnabled: true, MaxConnections: 256, PerSourceMax: 4})
	if got := s.ConnLimits().PerSource; got != 4 {
		t.Errorf("control: a lower setting still applies: %d", got)
	}
}

// One source can't have more than maxInFlight requests waiting on the core; a busy login counts
// as a failure of the source. Controls: another source is served meanwhile, and a prompt request is.
func TestInFlightAndBusyLoginsAreBounded(t *testing.T) {
	old := maxInFlight
	maxInFlight = 4
	defer func() { maxInFlight = old }()
	s, fc := testServer(t, func(set *Settings) { set.LoginRate = 3 })
	release := make(chan struct{})
	s.Core = &Core{RT: blockRT{release: release, next: handlerRT{fc}}}
	h := s.HTTPS()
	ck := map[string]string{"Cookie": "__Host-flintwall=tok1"}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); do(h, "GET", "/rest/status", "fw.example.net", v6src, ck, "") }()
	}
	time.Sleep(200 * time.Millisecond)
	fifth := make(chan int, 1)
	go func() { fifth <- do(h, "GET", "/rest/status", "fw.example.net", "[2001:db8:1::99]:5000", ck, "").Code }()
	select {
	case code := <-fifth:
		if code != 503 {
			t.Errorf("a fifth request from one /64: %d, want 503", code)
		}
	case <-time.After(2 * time.Second):
		t.Error("a fifth request from one /64 was let through to wait on the core")
	}
	if rec := do(h, "GET", "/", "fw.example.net", v4src, nil, ""); rec.Code != 200 {
		t.Errorf("control: another source meanwhile: %d", rec.Code)
	}
	close(release)
	wg.Wait()
	if rec := do(h, "GET", "/rest/status", "fw.example.net", v6src, ck, ""); rec.Code != 200 {
		t.Errorf("control: after they finished: %d", rec.Code)
	}
	// A busy login counts against the source.
	s.Core = fc.core()
	fc.busy = true
	for i := 0; i < 3; i++ {
		do(h, "POST", "/login", "fw.example.net", v4src, nil, "name=admin&password=x")
	}
	fc.busy = false
	if rec := do(h, "POST", "/login", "fw.example.net", v4src, nil, "name=admin&password=right"); rec.Code != 429 {
		t.Errorf("after three busy answers the source was not limited: %d", rec.Code)
	}
	if rec := do(h, "POST", "/login", "fw.example.net", "192.0.2.77:1", nil, "name=admin&password=right"); rec.Code == 429 {
		t.Error("control: another source was limited")
	}
}

type blockRT struct {
	release chan struct{}
	next    http.RoundTripper
}

func (b blockRT) RoundTrip(r *http.Request) (*http.Response, error) {
	<-b.release
	return b.next.RoundTrip(r)
}

// A full failure table refuses a source it does not know instead of growing, and takes it back
// when the entries expire. Control: a known source is counted as before.
func TestRateTableFull(t *testing.T) {
	now := time.Now()
	r := NewRate(func() time.Time { return now })
	for i := 0; i < maxRateSources; i++ {
		r.fails[fmt.Sprint("k", i)] = []time.Time{now}
	}
	if !r.Blocked("new", 10) {
		t.Error("a source with no record was let in while the table was full")
	}
	r.Fail("new")
	if len(r.fails) > maxRateSources {
		t.Errorf("the table grew to %d", len(r.fails))
	}
	if r.Blocked("k5", 10) {
		t.Error("control: a known source below its limit was blocked")
	}
	now = now.Add(2 * time.Minute)
	if r.Blocked("new", 10) {
		t.Error("the table did not free its place when the entries expired")
	}
}

// The pages carry no inline style, which the policy would refuse, and the stylesheet is a file
// the policy allows. Control: the policy still has no unsafe-inline.
func TestPagesUseAStylesheetFile(t *testing.T) {
	s, _ := testServer(t, nil)
	h := s.HTTPS()
	for _, src := range []string{v4src, v6src} {
		rec := do(h, "GET", "/login", "fw.example.net", src, nil, "")
		if strings.Contains(rec.Body.String(), "<style") {
			t.Errorf("%s: the page has an inline style", src)
		}
		if !strings.Contains(rec.Body.String(), `href="/page.css"`) {
			t.Errorf("%s: the page does not link its stylesheet", src)
		}
		css := do(h, "GET", "/page.css", "fw.example.net", src, nil, "")
		if css.Code != 200 || !strings.HasPrefix(css.Header().Get("Content-Type"), "text/css") || !strings.Contains(css.Body.String(), "prefers-color-scheme:dark") {
			t.Errorf("%s: stylesheet: %d %q", src, css.Code, css.Header().Get("Content-Type"))
		}
		csp := rec.Header().Get("Content-Security-Policy")
		if strings.Contains(csp, "unsafe-inline") || !strings.Contains(csp, "default-src 'self'") {
			t.Errorf("policy: %s", csp)
		}
	}
}

// A link-local source keeps its zone through the web process, and a limit still counts it
// without the zone.
func TestRemoteSourceKeepsTheZone(t *testing.T) {
	a, ok := RemoteSource("[fe80::1%lan0]:443")
	if !ok || a.Zone() != "lan0" {
		t.Errorf("RemoteSource dropped the zone: %v", a)
	}
	if SourceKey(a, 64) != "fe80::/64" {
		t.Errorf("the key has the zone: %s", SourceKey(a, 64))
	}
	if b, _ := RemoteSource("[2001:db8::1]:1"); b != netip.MustParseAddr("2001:db8::1") {
		t.Errorf("control: a global address changed: %v", b)
	}
}

// Whether a request is held open is decided by its route, never by the client's word for it.
// Deny: stream=1, an Upgrade header, or a path ending in /watch or /attach on any other route, or on the
// right route with no credentials, is not held open. Controls: the routes that are, with a cookie or a
// bearer token.
func TestHeldOpenIsByRoute(t *testing.T) {
	cookie := map[string]string{"Cookie": "__Host-flintwall=tok1"}
	bearer := map[string]string{"Authorization": "Bearer t"}
	for _, c := range []struct {
		name, method, target string
		hdr                  map[string]string
		want                 bool
	}{
		{"login with stream=1", "POST", "/login?stream=1", nil, false},
		{"login with an upgrade", "POST", "/login", map[string]string{"Upgrade": "x"}, false},
		{"login path ending in watch", "POST", "/login/watch", nil, false},
		{"page path ending in attach", "GET", "/x/attach", cookie, false},
		{"an object read with stream=1", "GET", "/rest/system/user?stream=1", bearer, false},
		{"a bad token's streamed read", "GET", "/rest/x/watch", bearer, false},
		{"watch with no credentials", "GET", "/rest/session/watch", nil, false},
		{"the session route outside /rest/", "GET", "/session/watch", cookie, false},
		{"shell open outside /rest/", "POST", "/system/shell/open", cookie, false},
		{"watch as POST", "POST", "/rest/session/watch", cookie, false},
		{"an action without stream", "POST", "/rest/system/user/a/action/enrol-totp", bearer, false},
		{"terminal without the upgrade", "GET", "/rest/terminal", cookie, false},
		{"terminal with the upgrade and no credentials", "GET", "/rest/terminal", map[string]string{"Upgrade": "websocket"}, false},
		{"terminal with a bearer token", "GET", "/rest/terminal", map[string]string{"Upgrade": "websocket", "Authorization": "Bearer t"}, false},
		{"an object with the upgrade", "GET", "/rest/system/user", map[string]string{"Upgrade": "websocket", "Cookie": "__Host-flintwall=tok1"}, false},
		{"terminal as POST", "POST", "/rest/terminal", map[string]string{"Upgrade": "websocket", "Cookie": "__Host-flintwall=tok1"}, false},
		{"terminal", "GET", "/rest/terminal", map[string]string{"Upgrade": "websocket", "Cookie": "__Host-flintwall=tok1"}, true},
		{"events", "GET", "/rest/events", map[string]string{"Upgrade": "websocket", "Cookie": "__Host-flintwall=tok1"}, true},
		{"session watch, cookie", "GET", "/rest/session/watch", cookie, true},
		{"session watch, bearer", "GET", "/rest/session/watch/", bearer, true},
		{"session attach", "GET", "/rest/session/attach", cookie, true},
		{"shell open", "POST", "/rest/system/shell/open", cookie, true},
		{"streamed action", "POST", "/rest/system/user/a/action/enrol-totp?stream=1", bearer, true},
	} {
		r := httptest.NewRequest(c.method, c.target, nil)
		for k, v := range c.hdr {
			r.Header.Set(k, v)
		}
		if got := heldOpen(r); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// A source that makes its requests look held open is still held to a share, a smaller one. A burst of
// requests with stream=1 and a bad token is cut at the cap, over IPv4 and IPv6, and the same burst on a plain
// route is held to the ordinary cap. Control: another source is served meanwhile.
func TestHeldOpenLookalikesAreCounted(t *testing.T) {
	oldF, oldH := maxInFlight, maxHeldOpen
	maxInFlight, maxHeldOpen = 6, 2
	defer func() { maxInFlight, maxHeldOpen = oldF, oldH }()
	for _, fam := range []struct{ name, src, other string }{{"IPv4", v4src, v6src}, {"IPv6", v6src, v4src}} {
		t.Run(fam.name, func(t *testing.T) {
			s, fc := testServer(t, func(set *Settings) { set.APIEnabled = true; set.LoginRate = 1000 })
			release := make(chan struct{})
			s.Core = &Core{RT: blockRT{release: release, next: handlerRT{fc}}}
			h := s.HTTPS()
			bad := map[string]string{"Authorization": "Bearer badtoken"}
			var wg sync.WaitGroup
			codes := make(chan int, 16)
			for i := 0; i < 6; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					codes <- do(h, "POST", "/rest/system/user/a/action/x?stream=1", "fw.example.net", fam.src, bad, "").Code
				}()
			}
			time.Sleep(300 * time.Millisecond)
			close(release)
			wg.Wait()
			if rec := do(h, "GET", "/rest/status", "fw.example.net", fam.other, map[string]string{"Cookie": "__Host-flintwall=tok1"}, ""); rec.Code == 503 {
				t.Errorf("control: another source was refused: %d", rec.Code)
			}
			close(codes)
			busy := 0
			for c := range codes {
				if c == 503 {
					busy++
				}
			}
			if busy != 4 {
				t.Errorf("6 look-alike held-open requests with a cap of 2: %d refused as busy, want 4", busy)
			}
		})
	}
}

// A request with no body that takes longer than the body deadline to answer is not cancelled by
// it, on HTTP/1.1, where the server watches the connection while a handler runs. Control: a request with a
// body that stalls is still cut at the deadline (TestGuardCutsStalledBodyAndReader), and a body that is read
// whole leaves the connection usable for the next request.
func TestGuardDoesNotCancelALongRequestWithNoBody(t *testing.T) {
	old := bodyTimeout
	bodyTimeout = 200 * time.Millisecond
	defer func() { bodyTimeout = old }()
	for _, fam := range []struct{ network, addr string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		t.Run(fam.network, func(t *testing.T) {
			l, err := net.Listen(fam.network, fam.addr)
			if err != nil {
				t.Skip(err)
			}
			cancelled := make(chan bool, 4)
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-r.Context().Done():
					cancelled <- true
				case <-time.After(1200 * time.Millisecond):
					cancelled <- false
					io.WriteString(w, "done")
				}
			})
			srv := &httptest.Server{Listener: l, Config: &http.Server{Handler: guard(h)}}
			srv.Start()
			defer func() { srv.CloseClientConnections(); srv.Close() }()
			for _, method := range []string{"GET", "POST"} {
				resp, err := http.DefaultClient.Do(methodReq(t, method, srv.URL+"/rest/x/action/long"))
				if err != nil {
					t.Fatalf("%s: %v", method, err)
				}
				resp.Body.Close()
				if <-cancelled {
					t.Errorf("%s with no body: the handler's context was cancelled at the body deadline", method)
				}
			}
			// Control: the same connection carries a request with a whole body afterwards, so the deadline
			// of an earlier request was not left on it.
			resp, err := http.Post(srv.URL+"/rest/x/action/long", "text/plain", strings.NewReader("abc"))
			if err != nil {
				t.Fatalf("control: %v", err)
			}
			resp.Body.Close()
			if <-cancelled {
				t.Error("control: a request with a whole body was cancelled after its body was read")
			}
		})
	}
}

func methodReq(t *testing.T, method, url string) *http.Request {
	t.Helper()
	r, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// report passes a handler's result to the test without ever blocking the handler: a test that has stopped
// listening (it failed, or the mutation under a break check removed what it looks for) must not leave a
// handler stuck, which would hang the server's Close and the whole run.
func report(c chan error, err error) {
	select {
	case c <- err:
	default:
	}
}

// A stalled body that the handler answers (with a 400 after reading it, or at once without reading it, as a
// refused host or origin does) must still end the connection at the body deadline: the server's own read of what
// is left of the body runs under the deadline, which the guard must not have taken off. Control: a whole body
// leaves the connection open for another request.
func TestGuardClosesAStalledBodyThatIsAnswered(t *testing.T) {
	old := bodyTimeout
	bodyTimeout = 400 * time.Millisecond
	defer func() { bodyTimeout = old }()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/refused" {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		io.WriteString(w, "ok")
	})
	for _, fam := range []struct{ network, addr string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		t.Run(fam.network, func(t *testing.T) {
			l, err := net.Listen(fam.network, fam.addr)
			if err != nil {
				t.Skip(err)
			}
			srv := &httptest.Server{Listener: l, Config: &http.Server{Handler: guard(h)}}
			srv.Start()
			defer func() { srv.CloseClientConnections(); srv.Close() }()
			for _, path := range []string{"/login", "/refused"} {
				c, err := net.Dial(fam.network, l.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				start := time.Now()
				c.SetReadDeadline(time.Now().Add(5 * time.Second))
				fmt.Fprint(c, "POST "+path+" HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nab")
				all, err := io.ReadAll(c)
				took := time.Since(start)
				if err != nil {
					t.Fatalf("the connection was still open after %v: %v", took.Round(time.Millisecond), err)
				}
				if !strings.Contains(string(all), "400") {
					t.Errorf("the stalled body was answered with %.60q, want a 400", all)
				}
				if took < 300*time.Millisecond {
					t.Errorf("closed after %v, before the body deadline", took)
				}
			}
			// Control: a whole body is answered and the connection serves another request.
			c2, err := net.Dial(fam.network, l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c2.Close()
			c2.SetReadDeadline(time.Now().Add(5 * time.Second))
			br := bufio.NewReader(c2)
			for i := 0; i < 2; i++ {
				fmt.Fprint(c2, "POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc")
				resp, err := http.ReadResponse(br, nil)
				if err != nil || resp.StatusCode != 200 {
					t.Fatalf("control request %d: %v", i, err)
				}
				io.Copy(io.Discard, resp.Body)
			}
		})
	}
}

// A source that sends a different cookie value on each socket request is still held to its own number
// of sockets: the cookie's value is the client's own until the core has checked it. The same burst with one
// cookie is held to the session's share, and another source is served meanwhile. IPv4 and IPv6.
func TestSocketRequestsAreCountedPerSourceWhateverCookiesTheySend(t *testing.T) {
	oldS, oldP := maxSourceSockets, maxSessionSockets
	maxSourceSockets, maxSessionSockets = 5, 2
	defer func() { maxSourceSockets, maxSessionSockets = oldS, oldP }()
	for _, fam := range []struct{ name, src, other string }{{"IPv4", v4src, v6src}, {"IPv6", v6src, v4src}} {
		for _, c := range []struct {
			name    string
			cookies func(i int) string
			busy    int
		}{
			{"a new cookie each time", func(i int) string { return "__Host-flintwall=tok" + strconv.Itoa(i) }, 12 - 5},
			{"one cookie", func(int) string { return "__Host-flintwall=tok1" }, 12 - 2},
		} {
			t.Run(fam.name+" "+c.name, func(t *testing.T) {
				s, fc := testServer(t, func(set *Settings) { set.WebEnabled = true; set.LoginRate = 1000 })
				release := make(chan struct{})
				s.Core = &Core{RT: blockRT{release: release, next: handlerRT{fc}}}
				h := s.HTTPS()
				var wg sync.WaitGroup
				codes := make(chan int, 16)
				for i := 0; i < 12; i++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						codes <- do(h, "GET", "/rest/events", "fw.example.net", fam.src, map[string]string{
							"Cookie": c.cookies(i), "Upgrade": "websocket", "Connection": "Upgrade", "Origin": "https://fw.example.net"}, "").Code
					}()
				}
				time.Sleep(300 * time.Millisecond)
				close(release)
				wg.Wait()
				if rec := do(h, "GET", "/rest/status", "fw.example.net", fam.other, map[string]string{"Cookie": "__Host-flintwall=other"}, ""); rec.Code == 503 {
					t.Errorf("control: another source was refused: %d", rec.Code)
				}
				close(codes)
				busy := 0
				for code := range codes {
					if code == 503 {
						busy++
					}
				}
				if busy != c.busy {
					t.Errorf("12 socket requests: %d refused as busy, want %d", busy, c.busy)
				}
			})
		}
	}
}
