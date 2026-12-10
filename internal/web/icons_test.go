package web

import (
	"bytes"
	"strings"
	"testing"
)

// The site's icons are served for every page: with the right type and a day's cache, to GET and HEAD, on IPv4 and
// IPv6, whether or not the interface is built in, and are what the pages link. Controls: a path that is not an icon is
// not answered with one, a POST is refused, and the policy that allows them (default-src 'self') has no
// unsafe-inline.
func TestIconsAreServed(t *testing.T) {
	s, _ := testServer(t, nil)
	h := s.HTTPS()
	want := map[string]struct {
		ct    string
		magic []byte
	}{
		"/favicon.svg":          {"image/svg+xml", []byte("<svg")},
		"/favicon-32.png":       {"image/png", []byte("\x89PNG\r\n\x1a\n")},
		"/favicon.ico":          {"image/x-icon", []byte("\x00\x00\x01\x00")},
		"/apple-touch-icon.png": {"image/png", []byte("\x89PNG\r\n\x1a\n")},
	}
	for _, src := range []string{v4src, v6src} {
		for p, w := range want {
			rec := do(h, "GET", p, "fw.example.net", src, nil, "")
			if rec.Code != 200 || rec.Header().Get("Content-Type") != w.ct {
				t.Errorf("%s %s: %d %q", src, p, rec.Code, rec.Header().Get("Content-Type"))
			}
			if !bytes.HasPrefix(rec.Body.Bytes(), w.magic) {
				t.Errorf("%s %s: body starts %q", src, p, rec.Body.Bytes()[:8])
			}
			if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=86400" {
				t.Errorf("%s %s: Cache-Control %q", src, p, cc)
			}
			if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Errorf("%s %s: no nosniff", src, p)
			}
			head := do(h, "HEAD", p, "fw.example.net", src, nil, "")
			if head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("Content-Length") == "" {
				t.Errorf("%s HEAD %s: %d, %d body bytes", src, p, head.Code, head.Body.Len())
			}
		}
		if rec := do(h, "GET", "/favicon.png", "fw.example.net", src, nil, ""); rec.Code == 200 && strings.HasPrefix(rec.Header().Get("Content-Type"), "image/") {
			t.Errorf("%s: a path that is not an icon was answered with an image", src)
		}
		if rec := do(h, "POST", "/favicon.svg", "fw.example.net", src, nil, "x=1"); rec.Code == 200 {
			t.Errorf("%s: a POST to an icon was answered", src)
		}
		// Every page links them, and the policy allows same-origin images.
		for _, page := range []string{"/login", "/nowhere-at-all"} {
			rec := do(h, "GET", page, "fw.example.net", src, nil, "")
			for _, l := range []string{`href="/favicon.svg"`, `href="/favicon-32.png"`, `href="/favicon.ico"`, `href="/apple-touch-icon.png"`, `name="theme-color"`} {
				if !strings.Contains(rec.Body.String(), l) {
					t.Errorf("%s %s: no %s", src, page, l)
				}
			}
			csp := rec.Header().Get("Content-Security-Policy")
			if !strings.Contains(csp, "default-src 'self'") || strings.Contains(csp, "img-src") || strings.Contains(csp, "unsafe-inline") {
				t.Errorf("%s %s: policy %q", src, page, csp)
			}
		}
	}
}
