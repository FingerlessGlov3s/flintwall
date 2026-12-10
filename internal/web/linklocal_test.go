package web

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The box's own link-local addresses (A-5470). The Host list carries them as the recon gives them,
// with no zone; a browser on a link-local-only network names one with its own zone, raw or
// percent-encoded, or without one. Each spelling of an address the box holds passes. The controls:
// another link-local address, a name the box does not own, a zone on a global address and a zone
// that is not one are refused as before, IPv4 link-local the same way.
const ownLL, ownLL4 = "fe80::1", "169.254.7.1"

func llServer(t *testing.T) *Server {
	t.Helper()
	s, _ := testServer(t, func(set *Settings) { set.Hosts = append(set.Hosts, ownLL, ownLL4) })
	return s
}

// reqHost is a request with Host set as given, which may hold a raw '%' a URL cannot.
func reqHost(method, host, src string) *http.Request {
	r := httptest.NewRequest(method, "https://placeholder.invalid/", nil)
	r.Host = host
	r.RemoteAddr = src
	return r
}

func TestHostCheckLinkLocal(t *testing.T) {
	h := llServer(t).HTTPS()
	const llsrc = "[fe80::99]:50000"
	allow := []string{"[fe80::1]", "[fe80::1]:8443", "[fe80::1%25eth0]", "[fe80::1%25eth0]:8443", "[fe80::1%eth0]", "[fe80::1%eth0]:8443",
		"[FE80::1%25Ethernet.2]", "[fe80::1%2512]", "[fe80:0:0:0:0:0:0:1%25eth0]", "169.254.7.1", "169.254.7.1:8443"}
	deny := []string{"[fe80::2]", "[fe80::2%25eth0]", "[fe80::2%eth0]:8443", "evil.example", "evil.example%25eth0", "[2001:db8::1%25eth0]",
		"[fe80::1%25]", "[fe80::1%]", "[fe80::1%25eth0/x]", "[fe80::1%25eth%30]", "[fe80::1%25" + strings.Repeat("a", 65) + "]",
		"169.254.7.2", "169.254.7.1%25eth0", "[::ffff:169.254.7.1%25eth0]", "[ff02::1%25eth0]"}
	for _, src := range []string{llsrc, v4src} {
		for _, host := range allow {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, reqHost("GET", host, src))
			if rec.Code != 200 {
				t.Errorf("from %s, Host %q: %d, want 200", src, host, rec.Code)
			}
		}
		for _, host := range deny {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, reqHost("GET", host, src))
			if rec.Code != 421 {
				t.Errorf("from %s, Host %q: %d, want 421", src, host, rec.Code)
			}
		}
	}
	// Without the address in the list (the recon found none on the interface), every spelling is refused.
	s, _ := testServer(t, nil)
	for _, host := range []string{"[fe80::1]", "[fe80::1%25eth0]", "[fe80::1%eth0]", "169.254.7.1"} {
		rec := httptest.NewRecorder()
		s.HTTPS().ServeHTTP(rec, reqHost("GET", host, llsrc))
		if rec.Code != 421 {
			t.Errorf("not the box's, Host %q: %d, want 421", host, rec.Code)
		}
	}
}

// A write from the page opened by a link-local address passes the origin check: the URL parser hands
// the Origin's zone back decoded, the Host keeps it encoded. Another address's or zone's origin is refused,
// and a WebSocket upgrade the same.
func TestOriginLinkLocal(t *testing.T) {
	s := llServer(t)
	h := s.HTTPS()
	ck := "__Host-flintwall=tok1"
	for _, c := range []struct {
		host, origin string
		upgrade      bool
		ok           bool
	}{
		{"[fe80::1%25eth0]", "https://[fe80::1%25eth0]", false, true},
		{"[fe80::1%25eth0]:8443", "https://[fe80::1%25eth0]:8443", false, true},
		{"[fe80::1]", "https://[fe80::1]", false, true},
		{"[fe80::1%25eth0]", "https://[fe80::1%25eth0]", true, true},
		{"[fe80::1%25eth0]", "https://[fe80::1%25eth1]", false, false},
		{"[fe80::1%25eth0]", "https://[fe80::2%25eth0]", false, false},
		{"[fe80::1%25eth0]", "https://evil.example", false, false},
		{"[fe80::1%25eth0]", "https://evil.example", true, false},
		{"[fe80::1%25eth0]", "http://[fe80::1%25eth0]", false, false},
	} {
		r := reqHost("POST", c.host, "[fe80::99]:50000")
		r.URL.Path = "/rest/candidate"
		r.Header.Set("Origin", c.origin)
		r.Header.Set("Cookie", ck)
		r.Header.Set(HeaderCSRF, "csrf1")
		if c.upgrade {
			r.Method = "GET"
			r.Header.Set("Upgrade", "websocket")
		}
		if got := SameOrigin(r); got != c.ok {
			t.Errorf("Host %q Origin %q upgrade %v: same origin %v, want %v", c.host, c.origin, c.upgrade, got, c.ok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if refused := rec.Code == 403 && strings.Contains(rec.Body.String(), "did not come from this page"); refused == c.ok {
			t.Errorf("Host %q Origin %q upgrade %v: %d", c.host, c.origin, c.upgrade, rec.Code)
		}
	}
}

// The plain-HTTP redirect keeps the client's zone, percent-encoded, so the browser can follow it, and
// refuses an address that is not the box's.
func TestRedirectLinkLocal(t *testing.T) {
	h := llServer(t).Redirect()
	for host, want := range map[string]string{
		"[fe80::1%25eth0]":      "https://[fe80::1%25eth0]:8443/x",
		"[fe80::1%eth0]:8080":   "https://[fe80::1%25eth0]:8443/x",
		"[fe80::1]":             "https://[fe80::1]:8443/x",
		"169.254.7.1:8080":      "https://169.254.7.1:8443/x",
		"[fe80::2%25eth0]:8080": "",
	} {
		r := reqHost("GET", host, "[fe80::99]:50000")
		r.URL.Path = "/x"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if want == "" {
			if rec.Code != 421 || rec.Header().Get("Location") != "" {
				t.Errorf("Host %q: %d %q, want 421 and no Location", host, rec.Code, rec.Header().Get("Location"))
			}
			continue
		}
		if rec.Code != 301 || rec.Header().Get("Location") != want {
			t.Errorf("Host %q: %d %q, want 301 %q", host, rec.Code, rec.Header().Get("Location"), want)
		}
	}
}

// Over a real socket of each family, the HTTP server takes a Host with a zone in it (encoded and raw)
// and the check answers it, so nothing before the handler refuses the spelling a browser sends.
func TestLinkLocalHostOverSockets(t *testing.T) {
	s := llServer(t)
	for _, fam := range []struct{ net, addr string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		l, err := net.Listen(fam.net, fam.addr)
		if err != nil {
			if fam.net == "tcp6" {
				t.Logf("no IPv6 loopback here: %v (the IPv6 socket is unchecked)", err)
				continue
			}
			t.Fatal(err)
		}
		srv := &http.Server{Handler: s.HTTPS()}
		go srv.Serve(l)
		for host, want := range map[string]int{"[fe80::1%25eth0]": 200, "[fe80::1%eth0]": 200, "[fe80::1]": 200, "[fe80::2%25eth0]": 421, "evil.example": 421} {
			c, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			c.Write([]byte("GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"))
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Errorf("%s Host %q: %v", fam.net, host, err)
			} else {
				if resp.StatusCode != want {
					t.Errorf("%s Host %q: %d, want %d", fam.net, host, resp.StatusCode, want)
				}
				resp.Body.Close()
			}
			c.Close()
		}
		srv.Close()
	}
}

func TestNormalizeHostZones(t *testing.T) {
	for in, want := range map[string]string{
		"[fe80::1%25eth0]:443": "fe80::1", "[fe80::1%eth0]": "fe80::1", "fe80::1%eth0": "fe80::1", "[FE80::A%2512]": "fe80::a",
		"[2001:db8::1%25eth0]": "", "[fe80::1%25]": "", "[fe80::1%25a b]": "", "[::ffff:169.254.1.1%25eth0]": "", "[fe80::1%25e%2541]": "",
		"fw.example.net%25eth0": "", "[fe80::1]": "fe80::1", "169.254.7.1": "169.254.7.1",
	} {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}
