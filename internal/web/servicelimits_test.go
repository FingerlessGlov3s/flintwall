package web

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// A-1565: each service is held to its own values. The expected results come from the two settings given
// here, set to different numbers, so a test passes only if each request is held to its own service's.

// On one socket both services share, a bad bearer token (REST and /mcp together) is held to the API
// service's login-rate and a failed web login to the web service's, each counted apart: a source's bad
// tokens do not use up its web logins, nor its failed logins its tokens. Both families; the numbers are
// swapped once, so neither value can pass by coincidence.
func TestEachServiceItsOwnLoginRate(t *testing.T) {
	for _, swap := range []bool{false, true} {
		webRate, apiRate := 2, 4
		if swap {
			webRate, apiRate = 4, 2
		}
		s, _ := testServer(t, func(set *Settings) {
			set.APIEnabled, set.MCPEnabled = true, true
			set.LoginRate = webRate
			set.API.LoginRate = apiRate
		})
		h := s.HTTPS()
		for _, src := range []string{"192.0.2.10:5000", "[2001:db8::10]:5000"} {
			bad := map[string]string{"Authorization": "Bearer badtoken", "Sec-Fetch-Site": "same-origin"}
			var codes []int
			for i := 0; i < apiRate; i++ {
				path, method := "/rest/system/identity", "GET"
				if i%2 == 1 {
					path, method = MCPPath, "POST"
				}
				codes = append(codes, do(h, method, path, "fw.example.net", src, bad, "").Code)
			}
			for i, c := range codes {
				if c != 401 {
					t.Errorf("swap %v, %s: bad token %d of %d answered %d before the API's login-rate %d was used: %v", swap, src, i+1, apiRate, c, apiRate, codes)
				}
			}
			for _, path := range []string{"/rest/system/identity", MCPPath} {
				method := map[bool]string{true: "POST", false: "GET"}[path == MCPPath]
				rec := do(h, method, path, "fw.example.net", src, map[string]string{"Authorization": "Bearer goodtoken", "Sec-Fetch-Site": "same-origin"}, "")
				if rec.Code != 429 || rec.Header().Get("Retry-After") != "60" {
					t.Errorf("swap %v, %s: %s with a good token after the API's %d failures: %d Retry-After %q, want 429 and 60", swap, src, path, apiRate, rec.Code, rec.Header().Get("Retry-After"))
				}
			}
			// The same source's web logins are untouched by its bad tokens: webRate failures, then 429.
			var logins []int
			for i := 0; i < webRate+1; i++ {
				logins = append(logins, do(h, "POST", "/login", "fw.example.net", src, map[string]string{"Sec-Fetch-Site": "same-origin"}, "name=admin&password=wrong").Code)
			}
			for i, c := range logins {
				want := 401
				if i == webRate {
					want = 429
				}
				if c != want {
					t.Errorf("swap %v, %s: web login %d answered %d, want %d (web login-rate %d): %v", swap, src, i+1, c, want, webRate, logins)
				}
			}
		}
		// Control: a source that failed nothing is served on both paths.
		ok := map[string]string{"Authorization": "Bearer goodtoken", "Sec-Fetch-Site": "same-origin"}
		if rec := do(h, "GET", "/rest/system/identity", "fw.example.net", "192.0.2.11:5000", ok, ""); rec.Code != 200 {
			t.Errorf("swap %v: control, another source's good token on /rest/: %d", swap, rec.Code)
		}
		if rec := do(h, "POST", MCPPath, "fw.example.net", "[2001:db8:1::11]:5000", ok, ""); rec.Code != 200 {
			t.Errorf("swap %v: control, another source's good token on /mcp: %d", swap, rec.Code)
		}
		// Each refusal is counted for its own service.
		sv := s.Counters.Services()
		if sv["api"]["rate"] != 4 || sv["web"]["rate"] != 2 {
			t.Errorf("swap %v: per-service rate counters %v, want api 4 and web 2 (2 requests a family each)", swap, sv)
		}
	}
}

// A file with no API block gives the API the web service's values, as before each had its own: a short
// file still gives a safe process.
func TestAPIValuesDefaultToTheWebService(t *testing.T) {
	set := Settings{LoginRate: 7, MaxConnections: 100, PerSourceMax: 9, RequestLog: "all", TLSVersion: "1.3"}
	set.Defaults()
	if set.API.LoginRate != 7 || set.API.MaxConnections != 100 || set.API.PerSourceMax != 9 || set.API.RequestLog != "all" || set.API.TLSVersion != "1.3" {
		t.Errorf("the API's values with none given: %+v", set.API)
	}
	set = Settings{LoginRate: 7, API: ServiceValues{LoginRate: 3, TLSVersion: "1.2"}}
	set.Defaults()
	if set.API.LoginRate != 3 || set.LoginRate != 7 {
		t.Errorf("given values were replaced: web %d api %d", set.LoginRate, set.API.LoginRate)
	}
}

// The accept limits: a socket of one service takes its own; a socket both share takes the larger of the
// two (which service a connection is for is not known yet); with one service on, an unmarked socket is
// that service's alone.
func TestConnLimitsForEachSocket(t *testing.T) {
	s, _ := testServer(t, func(set *Settings) {
		set.APIEnabled = true
		set.MaxConnections, set.PerSourceMax = 64, 3
		set.API = ServiceValues{MaxConnections: 320, PerSourceMax: 10}
	})
	cases := map[string]ConnLimits{"web": {Max: 64, PerSource: 3}, "api": {Max: 320, PerSource: 10}, "": {Max: 320, PerSource: 10}}
	for svc, want := range cases {
		got := s.ConnLimitsFor(svc)
		if got.Max != want.Max || got.PerSource != want.PerSource {
			t.Errorf("%q: %+v, want %+v", svc, got, want)
		}
	}
	// The sixteenth rule holds each service's own: 64/16 = 4 is above 3, so 3; the API's 320/16 = 20 is above 10.
	s2, _ := testServer(t, func(set *Settings) {
		set.MaxConnections, set.PerSourceMax = 64, 30
		set.API = ServiceValues{MaxConnections: 320, PerSourceMax: 100}
	})
	if got := s2.ConnLimitsFor(""); got.Max != 64 || got.PerSource != 4 {
		t.Errorf("with the API off, an unmarked socket is the web service's: %+v, want 64 and 4", got)
	}
	if got := s2.ConnLimitsFor("api"); got.PerSource != 20 {
		t.Errorf("the API's per-source share: %d, want 20 (a sixteenth of 320)", got.PerSource)
	}
}

// On a shared socket the first request for a service counts the connection for it, against its own limits:
// over them it is refused, a connection already counted is not counted twice, the other service's are
// separate, and a closed connection gives its place back. Both families.
func TestSharedSocketClaimsPerService(t *testing.T) {
	for _, network := range []string{"tcp4", "tcp6"} {
		addr := map[string]string{"tcp4": "127.0.0.1:0", "tcp6": "[::1]:0"}[network]
		l, err := net.Listen(network, addr)
		if err != nil {
			t.Logf("no %s here: %v", network, err)
			continue
		}
		c := &Counters{}
		ll := serviceLimitListener(l, func() ConnLimits { return ConnLimits{Max: 10, PerSource: 10} }, c, "")
		var conns []*limitConn
		for i := 0; i < 4; i++ {
			d, err := net.Dial(network, l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			a, err := ll.Accept()
			if err != nil {
				t.Fatal(err)
			}
			conns = append(conns, a.(*limitConn))
		}
		// Per-source above max, so these hold by max-connections alone: every connection here is one source.
		api := ConnLimits{Max: 2, PerSource: 10}
		web := ConnLimits{Max: 3, PerSource: 10}
		if !conns[0].Claim("api", api) || !conns[1].Claim("api", api) {
			t.Fatalf("%s: the first two API connections were refused", network)
		}
		if !conns[0].Claim("api", api) {
			t.Errorf("%s: a connection already counted for the API was refused on its next request", network)
		}
		if conns[2].Claim("api", api) {
			t.Errorf("%s: a third API connection was taken over the API's max-connections of 2", network)
		}
		for i := 0; i < 3; i++ {
			if !conns[i].Claim("web", web) {
				t.Errorf("%s: control: web connection %d refused, the web service's own limit is 3", network, i+1)
			}
		}
		if conns[3].Claim("web", web) {
			t.Errorf("%s: a fourth web connection was taken over the web service's 3", network)
		}
		conns[0].Close()
		if !conns[2].Claim("api", api) {
			t.Errorf("%s: a closed API connection did not give its place back", network)
		}
		// A request on a closed connection counts it for nothing: it can never give the place back.
		conns[0].Claim("web", web)
		if !conns[3].Claim("web", web) {
			t.Errorf("%s: a claim on a closed connection took a web place for ever", network)
		}
		// Per source: every connection here is one source, so a per-source limit of 1 holds the second.
		one := ConnLimits{Max: 10, PerSource: 1}
		conns2 := conns[3]
		if conns2.Claim("api", one) {
			t.Errorf("%s: the per-source limit of 1 let a second API connection from one source in (one is open)", network)
		}
		l.Close()
	}
	// A socket of one service counted at accept: a claim there always passes.
	l, _ := net.Listen("tcp4", "127.0.0.1:0")
	ll := serviceLimitListener(l, func() ConnLimits { return ConnLimits{Max: 10, PerSource: 10} }, &Counters{}, "api")
	d, _ := net.Dial("tcp4", l.Addr().String())
	defer d.Close()
	a, _ := ll.Accept()
	if !a.(*limitConn).Claim("api", ConnLimits{Max: 0, PerSource: 0}) || !a.(*limitConn).Claim("web", ConnLimits{Max: 1, PerSource: 1}) {
		t.Error("a claim on a socket of one service was refused: it was counted at accept")
	}
	l.Close()
}

// stubClaimer says yes or no, and records what it was asked.
type stubClaimer struct {
	ok   bool
	asks []string
	lims []ConnLimits
}

func (c *stubClaimer) Claim(svc string, lim ConnLimits) bool {
	c.asks, c.lims = append(c.asks, svc), append(c.lims, lim)
	return c.ok
}

// The handler asks the connection to be counted for the request's own service, with that service's limits,
// only on a socket both services share, and answers 503 with Retry-After when it may not be.
func TestHandlerClaimsForTheRequestsService(t *testing.T) {
	s, _ := testServer(t, func(set *Settings) {
		set.APIEnabled, set.MCPEnabled = true, true
		set.MaxConnections, set.PerSourceMax = 64, 3
		set.API = ServiceValues{MaxConnections: 320, PerSourceMax: 10}
	})
	run := func(h http.Handler, cl *stubClaimer, method, path string, hdr map[string]string) int {
		r, _ := http.NewRequest(method, "https://fw.example.net"+path, nil)
		r.Host, r.RemoteAddr = "fw.example.net", "[2001:db8::10]:4000"
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		r = r.WithContext(context.WithValue(r.Context(), claimKey{}, cl))
		w := &recorder{h: http.Header{}}
		h.ServeHTTP(w, r)
		return w.code
	}
	shared := s.httpsHandlerFor(false, false)
	bearer := map[string]string{"Authorization": "Bearer goodtoken", "Sec-Fetch-Site": "same-origin"}
	for _, tc := range []struct {
		method, path string
		hdr          map[string]string
		svc          string
		lim          ConnLimits
	}{
		{"GET", "/rest/system/identity", bearer, "api", ConnLimits{Max: 320, PerSource: 10}},
		{"POST", MCPPath, bearer, "api", ConnLimits{Max: 320, PerSource: 10}},
		{"GET", "/login", nil, "web", ConnLimits{Max: 64, PerSource: 3}},
	} {
		yes := &stubClaimer{ok: true}
		if c := run(shared, yes, tc.method, tc.path, tc.hdr); c == 503 {
			t.Errorf("%s: refused though the claim passed", tc.path)
		}
		if len(yes.asks) != 1 || yes.asks[0] != tc.svc || yes.lims[0].Max != tc.lim.Max || yes.lims[0].PerSource != tc.lim.PerSource {
			t.Errorf("%s: asked %v with %+v, want %s with %+v", tc.path, yes.asks, yes.lims, tc.svc, tc.lim)
		}
		no := &stubClaimer{ok: false}
		if c := run(shared, no, tc.method, tc.path, tc.hdr); c != 503 {
			t.Errorf("%s: a full service answered %d, want 503", tc.path, c)
		}
	}
	// A socket of one service does not ask: it counted at accept.
	for _, h := range []http.Handler{s.httpsHandlerFor(true, false), s.httpsHandlerFor(false, true)} {
		no := &stubClaimer{ok: false}
		if c := run(h, no, "GET", "/rest/system/identity", bearer); c == 503 || len(no.asks) != 0 {
			t.Errorf("a socket of one service asked to claim: %d %v", c, no.asks)
		}
	}
	if sv := s.Counters.Services(); sv["api"]["connection-limit"] != 2 || sv["web"]["connection-limit"] != 1 {
		t.Errorf("per-service connection-limit counters: %v, want api 2 and web 1", sv)
	}
}

// recorder is a minimal ResponseWriter.
type recorder struct {
	h    http.Header
	code int
}

func (r *recorder) Header() http.Header { return r.h }
func (r *recorder) Write(b []byte) (int, error) {
	if r.code == 0 {
		r.code = 200
	}
	return len(b), nil
}
func (r *recorder) WriteHeader(c int) {
	if r.code == 0 {
		r.code = c
	}
}

// On separate ports each service's socket makes its own handshake: the API-only socket holds to the API's
// TLS version and serves the API's own certificate, the web-only one the web service's. Both families.
func TestEachSocketItsOwnHandshake(t *testing.T) {
	dir := t.TempDir()
	fc := newFakeCore()
	type pair struct{ web, api net.Listener }
	var pairs []pair
	for _, a := range []string{"127.0.0.1:0", "[::1]:0"} {
		w, err := net.Listen("tcp", a)
		if err != nil {
			continue
		}
		ap, _ := net.Listen("tcp", a)
		pairs = append(pairs, pair{w, ap})
	}
	socks := map[int]net.Listener{}
	var specs []ListenerSpec
	for i, p := range pairs {
		socks[10+2*i], socks[11+2*i] = p.web, p.api
		specs = append(specs, ListenerSpec{FD: 10 + 2*i, Addr: "127.0.0.1", Port: 1, Kind: "https", WebOnly: true},
			ListenerSpec{FD: 11 + 2*i, Addr: "127.0.0.1", Port: 2, Kind: "https", APIOnly: true})
	}
	testCert(t, dir, "web.example.net", "127.0.0.1", "::1")
	apiDir := t.TempDir()
	testCert(t, apiDir, "api.example.net", "127.0.0.1", "::1")
	for from, to := range map[string]string{CertFile: APICertFile, KeyFile: APIKeyFile} {
		b, _ := os.ReadFile(filepath.Join(apiDir, from))
		os.WriteFile(filepath.Join(dir, to), b, 0o600)
	}
	set := Settings{WebEnabled: true, APIEnabled: true, Hosts: []string{"fw.example.net", "127.0.0.1", "::1"}, TLSVersion: "1.2",
		API: ServiceValues{TLSVersion: "1.3", OwnCertificate: true}}
	b, _ := json.Marshal(set)
	os.WriteFile(filepath.Join(dir, SettingsFile), b, 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := Run(ctx, RunConfig{Listeners: specs, Open: func(s ListenerSpec) (net.Listener, error) { return socks[s.FD], nil },
		Dir: dir, Core: fc.core(), ReportEv: time.Hour}); err != nil {
		t.Fatal(err)
	}
	hs := func(addr string, maxVer uint16) (string, error) {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true, MaxVersion: maxVer, ServerName: "fw.example.net"})
		if err != nil {
			return "", err
		}
		defer c.Close()
		return c.ConnectionState().PeerCertificates[0].Subject.CommonName, nil
	}
	if len(pairs) < 2 {
		t.Log("no IPv6 loopback here: IPv4 only")
	}
	for _, p := range pairs {
		w, a := p.web.Addr().String(), p.api.Addr().String()
		if cn, err := hs(w, tls.VersionTLS12); err != nil || cn != "web.example.net" {
			t.Errorf("%s: the web socket with TLS 1.2: %q %v, want web.example.net", w, cn, err)
		}
		if _, err := hs(a, tls.VersionTLS12); err == nil {
			t.Errorf("%s: the API socket took a TLS 1.2 handshake; its tls-version is 1.3", a)
		}
		if cn, err := hs(a, tls.VersionTLS13); err != nil || cn != "api.example.net" {
			t.Errorf("%s: control, the API socket with TLS 1.3: %q %v, want the API's own certificate api.example.net", a, cn, err)
		}
	}
}

// logBuf collects log lines.
type logBuf struct {
	mu    sync.Mutex
	lines []string
}

func (b *logBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lines = append(b.lines, string(p))
	return len(p), nil
}

// Each service's request-log is its own (A-1565): with the web service's at none and the API's at all, a
// token's request is written, naming the service, and a page request is not; swapped, the other way round.
func TestRequestLogPerService(t *testing.T) {
	for _, swap := range []bool{false, true} {
		web, api := "none", "all"
		if swap {
			web, api = "all", "none"
		}
		s, _ := testServer(t, func(set *Settings) {
			set.APIEnabled = true
			set.RequestLog = web
			set.API.RequestLog = api
		})
		buf := &logBuf{}
		s.Log = slog.New(slog.NewTextHandler(buf, nil))
		h := s.HTTPS()
		do(h, "GET", "/rest/system/identity", "fw.example.net", "[2001:db8::10]:5000", map[string]string{"Authorization": "Bearer goodtoken"}, "")
		do(h, "GET", "/login", "fw.example.net", "192.0.2.10:5000", nil, "")
		joined := strings.Join(buf.lines, "")
		apiLogged := strings.Contains(joined, "service=api") && strings.Contains(joined, "/rest/system/identity")
		webLogged := strings.Contains(joined, "service=web") && strings.Contains(joined, "path=/login")
		if apiLogged != (api == "all") || webLogged != (web == "all") {
			t.Errorf("web %s, api %s: logged api %v, web %v:\n%s", web, api, apiLogged, webLogged, joined)
		}
	}
}

// A token the core holds to its request rate (429) is a good token: the web process does not count it as a
// bad one, so the source's login-rate is not spent by it and the token is served once the core serves it
// again (A-5711). The control: the same number of 401s does spend it.
func TestCoreTokenRateIsNotABadToken(t *testing.T) {
	for _, src := range []string{"192.0.2.10:5000", "[2001:db8::10]:5000"} {
		s, fc := testServer(t, func(set *Settings) { set.APIEnabled = true; set.API.LoginRate = 2 })
		h := s.HTTPS()
		tok := map[string]string{"Authorization": "Bearer goodtoken"}
		fc.mu.Lock()
		fc.restCode, fc.restBody = 429, `{"status":429}`
		fc.mu.Unlock()
		for i := 0; i < 4; i++ {
			if rec := do(h, "GET", "/rest/system/identity", "fw.example.net", src, tok, ""); rec.Code != 429 || strings.Contains(rec.Body.String(), "Too many bad tokens") {
				t.Fatalf("%s: the core's 429 was not passed on: %d %s", src, rec.Code, rec.Body)
			}
		}
		fc.mu.Lock()
		fc.restCode, fc.restBody = 200, `{"ok":true}`
		fc.mu.Unlock()
		if rec := do(h, "GET", "/rest/system/identity", "fw.example.net", src, tok, ""); rec.Code != 200 {
			t.Errorf("%s: after the core's rate refusals the token is held by the web process: %d %s", src, rec.Code, rec.Body)
		}
		// Control: two bad tokens do spend the API's login-rate of 2.
		for i := 0; i < 2; i++ {
			do(h, "GET", "/rest/system/identity", "fw.example.net", src, map[string]string{"Authorization": "Bearer bad"}, "")
		}
		if rec := do(h, "GET", "/rest/system/identity", "fw.example.net", src, tok, ""); rec.Code != 429 {
			t.Errorf("%s: control: after two bad tokens the source was not held: %d", src, rec.Code)
		}
	}
}

// The web service's sockets on both families share one connection count in the running process: with
// max-connections of 2, one connection on each family fills it and the next on either is closed at accept (the
// control is the first two, which are kept). It reads the wiring in Run, which the listener test does not.
func TestRunCountsAServiceAcrossItsSockets(t *testing.T) {
	dir := t.TempDir()
	testCert(t, dir, "fw.example.net", "127.0.0.1", "::1")
	fc := newFakeCore()
	socks := map[int]net.Listener{}
	var specs []ListenerSpec
	var addrs []string
	for i, a := range []string{"127.0.0.1:0", "[::1]:0"} {
		l, err := net.Listen("tcp", a)
		if err != nil {
			t.Skipf("no listener on %s: %v", a, err)
		}
		socks[20+i] = l
		addrs = append(addrs, l.Addr().String())
		specs = append(specs, ListenerSpec{FD: 20 + i, Addr: "127.0.0.1", Port: 1, Kind: "https", WebOnly: true})
	}
	set := Settings{WebEnabled: true, Hosts: []string{"fw.example.net", "127.0.0.1", "::1"}, TLSVersion: "1.2", MaxConnections: 2, PerSourceMax: 100, IPv6Prefix: 64}
	b, _ := json.Marshal(set)
	os.WriteFile(filepath.Join(dir, SettingsFile), b, 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := Run(ctx, RunConfig{Listeners: specs, Open: func(s ListenerSpec) (net.Listener, error) { return socks[s.FD], nil },
		Dir: dir, Core: fc.core(), ReportEv: time.Hour}); err != nil {
		t.Fatal(err)
	}
	kept := 0
	var open []net.Conn
	defer func() {
		for _, c := range open {
			c.Close()
		}
	}()
	for i, a := range []string{addrs[0], addrs[1], addrs[0], addrs[1]} {
		c, err := net.Dial("tcp", a)
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, c)
		time.Sleep(100 * time.Millisecond)
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, err = c.Read(make([]byte, 1))
		still := false
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			still = true
		}
		if still {
			kept++
		}
		if want := i < 2; still != want {
			t.Errorf("connection %d to %s: kept %v, want %v", i+1, a, still, want)
		}
	}
	if kept != 2 {
		t.Errorf("kept %d connections over both families, want the service's 2", kept)
	}
}
