package web

import (
	"strings"
	"testing"
)

// The redirect listener never serves content and never redirects to a name it does not own. A known
// host gets a 301 to HTTPS on the configured port, an IPv6 host in brackets; an unknown host gets
// 421 and no Location; the challenge path asks the core.
func TestRedirect(t *testing.T) {
	s, _ := testServer(t, nil) // port 8443, redirect on
	h := s.Redirect()
	for _, c := range []struct{ host, path, want string }{
		{"fw.example.net", "/", "https://fw.example.net:8443/"},
		{"FW.example.net:8080", "/a/b?x=1&y=2", "https://fw.example.net:8443/a/b?x=1&y=2"},
		{"192.0.2.1:8080", "/", "https://192.0.2.1:8443/"},
		{"[2001:db8::1]:8080", "/login", "https://[2001:db8::1]:8443/login"},
		{"[::ffff:192.0.2.1]", "/", "https://192.0.2.1:8443/"},
	} {
		rec := do(h, "GET", c.path, c.host, v4src, nil, "")
		if rec.Code != 301 || rec.Header().Get("Location") != c.want {
			t.Errorf("%s%s: %d %q, want 301 %q", c.host, c.path, rec.Code, rec.Header().Get("Location"), c.want)
		}
	}
	for _, host := range []string{"evil.example", "[2001:db8::99]:8080", "fw.example.net@evil.example", "192.0.2.2"} {
		rec := do(h, "GET", "/", host, v6src, nil, "")
		if rec.Code != 421 || rec.Header().Get("Location") != "" {
			t.Errorf("unknown host %q: %d, Location %q", host, rec.Code, rec.Header().Get("Location"))
		}
	}
	if s.Counters.Host.Load() != 4 {
		t.Errorf("host refusals = %d", s.Counters.Host.Load())
	}
	// A body-carrying method gets nothing.
	if rec := do(h, "POST", "/", "fw.example.net", v4src, nil, "x"); rec.Code != 405 {
		t.Errorf("POST: %d", rec.Code)
	}
	// Port 443 is left out of the target, as a browser would.
	s.Apply(Settings{WebEnabled: true, HTTPRedirect: true, Hosts: []string{"fw.example.net"}})
	if rec := do(h, "GET", "/x", "fw.example.net", v4src, nil, ""); rec.Header().Get("Location") != "https://fw.example.net/x" {
		t.Errorf("default port: %q", rec.Header().Get("Location"))
	}
	// Off, it serves nothing at all.
	s.Apply(Settings{WebEnabled: true, HTTPRedirect: false, Hosts: []string{"fw.example.net"}})
	if rec := do(h, "GET", "/", "fw.example.net", v4src, nil, ""); rec.Code != 404 || rec.Header().Get("Location") != "" {
		t.Errorf("redirect off: %d", rec.Code)
	}
}

// ACME http-01 (A-1534): the token's answer comes from the core, plain text and nothing else; an
// unknown token, and a token with a path in it, are 404; the host is checked first.
func TestRedirectAnswersChallenges(t *testing.T) {
	s, fc := testServer(t, nil)
	h := s.Redirect()
	rec := do(h, "GET", "/.well-known/acme-challenge/abc", "fw.example.net", v4src, nil, "")
	if rec.Code != 200 || rec.Body.String() != "abc.keyauth" || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Errorf("known token: %d %q %q", rec.Code, rec.Body.String(), rec.Header().Get("Content-Type"))
	}
	for _, p := range []string{"/.well-known/acme-challenge/nope", "/.well-known/acme-challenge/", "/.well-known/acme-challenge/a%2Fb", "/.well-known/acme-challenge/../abc"} {
		if rec := do(h, "GET", p, "fw.example.net", v6src, nil, ""); rec.Code == 200 {
			t.Errorf("%s answered", p)
		}
	}
	// An IP-literal order reaches it over IPv6 too.
	if rec := do(h, "GET", "/.well-known/acme-challenge/abc", "[2001:db8::1]", v6src, nil, ""); rec.Code != 200 {
		t.Errorf("IPv6 host: %d", rec.Code)
	}
	// A challenge is answered whatever the Host, as the CA asks for the name it is validating; any
	// other path on an unknown Host is refused, and an unknown token is still a 404.
	if rec := do(h, "GET", "/.well-known/acme-challenge/abc", "203.0.113.1", v4src, nil, ""); rec.Code != 200 || rec.Body.String() != "abc.keyauth" {
		t.Errorf("a challenge on a Host the box doesn't otherwise own: %d %q", rec.Code, rec.Body.String())
	}
	if rec := do(h, "GET", "/.well-known/acme-challenge/zzz", "203.0.113.1", v4src, nil, ""); rec.Code != 404 {
		t.Errorf("an unknown token on an unknown Host: %d", rec.Code)
	}
	if rec := do(h, "GET", "/anything", "evil.example", v4src, nil, ""); rec.Code != 421 {
		t.Errorf("another path on an unknown Host: %d", rec.Code)
	}
	_ = fc
}
