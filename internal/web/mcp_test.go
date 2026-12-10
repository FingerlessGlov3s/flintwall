package web

import "testing"

// The MCP endpoint's mount (A-5601): /mcp exists only on an API listener while mcp is on. Off, or on a
// web-only socket, it is an ordinary 404 that never reaches the core, with a valid token too. The
// positive control is that the same token works on /rest/ and on /mcp once it is on.
func TestMCPIsAbsentUnlessOn(t *testing.T) {
	bearer := map[string]string{"Authorization": "Bearer goodtoken", "Sec-Fetch-Site": "none"}
	for _, src := range []string{v4src, v6src} {
		// mcp off: 404 even with a good token, while /rest/ answers.
		s, fc := testServer(t, func(set *Settings) { set.APIEnabled = true })
		shared := s.httpsHandler(false)
		if rec := do(shared, "GET", "/rest/status", "fw.example.net", src, bearer, ""); rec.Code != 200 {
			t.Fatalf("%s: control, /rest with the token: %d", src, rec.Code)
		}
		for _, m := range []string{"POST", "GET", "DELETE"} {
			if rec := do(shared, m, "/mcp", "fw.example.net", src, bearer, `{}`); rec.Code != 404 {
				t.Errorf("%s: mcp off, %s /mcp: %d, want 404", src, m, rec.Code)
			}
		}
		if rec := do(shared, "POST", "/mcp", "fw.example.net", src, map[string]string{"Cookie": "__Host-flintwall=tok1"}, `{}`); rec.Code != 404 {
			t.Errorf("%s: mcp off, cookie on /mcp: %d, want 404", src, rec.Code)
		}
		if len(fc.mcpHdr) != 0 {
			t.Errorf("%s: mcp off, the core was asked %d times", src, len(fc.mcpHdr))
		}

		// mcp on, API off: still absent.
		s, fc = testServer(t, func(set *Settings) { set.MCPEnabled = true })
		if rec := do(s.httpsHandler(false), "POST", "/mcp", "fw.example.net", src, bearer, `{}`); rec.Code != 404 || len(fc.mcpHdr) != 0 {
			t.Errorf("%s: mcp on with the API off: %d, core asked %d times", src, rec.Code, len(fc.mcpHdr))
		}

		// mcp on and API on: a web-only socket still has no /mcp, the others do.
		s, fc = testServer(t, func(set *Settings) { set.APIEnabled = true; set.MCPEnabled = true })
		if rec := do(s.httpsHandler(false), "POST", "/mcp", "fw.example.net", src, bearer, `{}`); rec.Code != 200 {
			t.Errorf("%s: mcp on, shared socket: %d, want 200", src, rec.Code)
		}
		if rec := do(s.httpsHandler(true), "POST", "/mcp", "fw.example.net", src, bearer, `{}`); rec.Code != 200 {
			t.Errorf("%s: mcp on, API-only socket: %d, want 200", src, rec.Code)
		}
		n := len(fc.mcpHdr)
		if rec := do(s.httpsHandlerFor(false, true), "POST", "/mcp", "fw.example.net", src, bearer, `{}`); rec.Code != 404 || len(fc.mcpHdr) != n {
			t.Errorf("%s: mcp on, web-only socket: %d, core asked %d times, want 404 and none", src, rec.Code, len(fc.mcpHdr)-n)
		}
		if got := fc.mcpHdr[0].Get(HeaderBearer); got != "goodtoken" {
			t.Errorf("%s: the core saw bearer %q", src, got)
		}
		if got := fc.mcpHdr[0].Get("Authorization"); got != "" {
			t.Errorf("%s: Authorization reached the core: %q", src, got)
		}
	}
}

// A bad or missing token on /mcp is a 401 that asks for a bearer token, a bad one counts toward the
// source's rate as on /rest/ (so the third try is refused unchecked, even with a good token), and a
// session cookie is no credential there.
func TestMCPAuthentication(t *testing.T) {
	for _, src := range []string{v4src, v6src} {
		s, fc := testServer(t, func(set *Settings) { set.APIEnabled = true; set.MCPEnabled = true; set.LoginRate = 2 })
		h := s.httpsHandler(false)
		rec := do(h, "POST", "/mcp", "fw.example.net", src, nil, `{}`)
		if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("%s: no token: %d, WWW-Authenticate %q", src, rec.Code, rec.Header().Get("WWW-Authenticate"))
		}
		rec = do(h, "POST", "/mcp", "fw.example.net", src, map[string]string{"Cookie": "__Host-flintwall=tok1"}, `{}`)
		if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != "Bearer" || len(fc.mcpHdr) != 0 {
			t.Errorf("%s: cookie only: %d, WWW-Authenticate %q, core asked %d times", src, rec.Code, rec.Header().Get("WWW-Authenticate"), len(fc.mcpHdr))
		}
		if rec := do(h, "POST", "/mcp", "fw.example.net", src, map[string]string{"Authorization": "Bearer goodtoken", "Cookie": "__Host-flintwall=tok1"}, `{}`); rec.Code != 400 {
			t.Errorf("%s: token and cookie: %d, want 400", src, rec.Code)
		}
		for i := 0; i < 2; i++ {
			rec := do(h, "POST", "/mcp", "fw.example.net", src, map[string]string{"Authorization": "Bearer bad"}, `{}`)
			if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Errorf("%s: bad token %d: %d, WWW-Authenticate %q", src, i, rec.Code, rec.Header().Get("WWW-Authenticate"))
			}
		}
		n := len(fc.mcpHdr)
		if rec := do(h, "POST", "/mcp", "fw.example.net", src, map[string]string{"Authorization": "Bearer goodtoken"}, `{}`); rec.Code != 429 || len(fc.mcpHdr) != n {
			t.Errorf("%s: over the rate: %d, core asked %d times", src, rec.Code, len(fc.mcpHdr)-n)
		}
		if got := s.Counters.Token.Load(); got != 2 {
			t.Errorf("%s: bad tokens counted %d, want 2", src, got)
		}
	}
}

// The Host and Origin checks cover /mcp: a name the box does not own is 421, a cross-site POST is 403,
// and the same request from the box's own origin gets through (the control).
func TestMCPHostAndOrigin(t *testing.T) {
	bearer := map[string]string{"Authorization": "Bearer goodtoken"}
	with := func(k, v string) map[string]string {
		return map[string]string{"Authorization": bearer["Authorization"], k: v}
	}
	for _, src := range []string{v4src, v6src} {
		s, fc := testServer(t, func(set *Settings) { set.APIEnabled = true; set.MCPEnabled = true })
		h := s.httpsHandler(false)
		if rec := do(h, "POST", "/mcp", "evil.example", src, bearer, `{}`); rec.Code != 421 {
			t.Errorf("%s: wrong Host: %d, want 421", src, rec.Code)
		}
		if rec := do(h, "POST", "/mcp", "fw.example.net", src, with("Origin", "https://evil.example"), `{}`); rec.Code != 403 {
			t.Errorf("%s: cross-origin POST: %d, want 403", src, rec.Code)
		}
		if rec := do(h, "POST", "/mcp", "fw.example.net", src, with("Sec-Fetch-Site", "cross-site"), `{}`); rec.Code != 403 {
			t.Errorf("%s: cross-site POST: %d, want 403", src, rec.Code)
		}
		if len(fc.mcpHdr) != 0 {
			t.Errorf("%s: a refused request reached the core", src)
		}
		if rec := do(h, "POST", "/mcp", "fw.example.net", src, with("Origin", "https://fw.example.net"), `{}`); rec.Code != 200 {
			t.Errorf("%s: own origin: %d, want 200", src, rec.Code)
		}
	}
}

// A bad token on /rest/ is a 401 that asks for a bearer token, as /mcp's does; a good one is served with no
// such header (the control). The header is the core's, passed through the web process. IPv4 and IPv6.
func TestRESTTokenRefusalAsksForBearer(t *testing.T) {
	for _, src := range []string{v4src, v6src} {
		s, _ := testServer(t, func(set *Settings) { set.APIEnabled = true; set.LoginRate = 100 })
		h := s.httpsHandler(false)
		rec := do(h, "GET", "/rest/system/user", "fw.example.net", src, map[string]string{"Authorization": "Bearer goodtoken"}, ``)
		if rec.Code == 401 || rec.Header().Get("WWW-Authenticate") != "" {
			t.Errorf("%s: control, the good token: %d, WWW-Authenticate %q", src, rec.Code, rec.Header().Get("WWW-Authenticate"))
		}
		rec = do(h, "GET", "/rest/system/user", "fw.example.net", src, map[string]string{"Authorization": "Bearer bad"}, ``)
		if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("%s: bad token: %d, WWW-Authenticate %q, want 401 and Bearer", src, rec.Code, rec.Header().Get("WWW-Authenticate"))
		}
	}
}
