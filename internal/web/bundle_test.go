package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func bundleOf(files map[string]string) fstest.MapFS {
	m := fstest.MapFS{}
	for k, v := range files {
		m[k] = &fstest.MapFile{Data: []byte(v)}
	}
	return m
}

func get(t *testing.T, files fstest.MapFS, method, target string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, target, nil)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	if !serveBundle(rec, r, files) {
		rec.Code = -1 // not answered
	}
	return rec
}

// The bundle is served only when it holds a file besides its placeholder, so the pages the process renders
// stand until the interface is there.
func TestBundleNeedsMoreThanItsPlaceholder(t *testing.T) {
	placeholder := bundleOf(map[string]string{"index.html": "<p>soon</p>"})
	for _, p := range []string{"/", "/index.html", "/deep/link"} {
		if rec := get(t, placeholder, "GET", p, nil); rec.Code != -1 {
			t.Errorf("%s answered from a bundle that is only a placeholder: %d", p, rec.Code)
		}
	}
	live := bundleOf(map[string]string{"index.html": "<p>app</p>", "app.js": "x"})
	if rec := get(t, live, "GET", "/", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "app") {
		t.Errorf("/ with a live bundle: %d %q", rec.Code, rec.Body.String())
	}
}

// Content types by extension, deep links to index.html (and no file with an extension turned into a page),
// the server-rendered paths and /rest/ left alone, and HEAD without a body.
func TestBundleRoutes(t *testing.T) {
	b := bundleOf(map[string]string{"index.html": "<p>app</p>", "main.js": "js", "style.css": "css", "logo.svg": "<svg/>", "data.bin": "b"})
	for _, tc := range []struct {
		path, ct, body string
		code           int
	}{
		{"/", "text/html; charset=utf-8", "<p>app</p>", 200},
		{"/main.js", "text/javascript; charset=utf-8", "js", 200},
		{"/style.css", "text/css; charset=utf-8", "css", 200},
		{"/logo.svg", "image/svg+xml", "<svg/>", 200},
		{"/data.bin", "application/octet-stream", "b", 200},
		{"/firewall/rules", "text/html; charset=utf-8", "<p>app</p>", 200}, // a deep link
		{"/missing.js", "", "", -1},                                        // a file with an extension that is not there
		{"/login", "", "", -1},
		{"/logout", "", "", -1},
		{"/rest/system/user", "", "", -1},
		{"/rest", "", "", -1},
		{"/../etc/passwd", "text/html; charset=utf-8", "<p>app</p>", 200}, // cleaned to /etc/passwd, a deep link, never a file outside
	} {
		rec := get(t, b, "GET", tc.path, nil)
		if rec.Code != tc.code || (tc.code == 200 && (rec.Header().Get("Content-Type") != tc.ct || rec.Body.String() != tc.body)) {
			t.Errorf("%s: %d %q %q, want %d %q %q", tc.path, rec.Code, rec.Header().Get("Content-Type"), rec.Body.String(), tc.code, tc.ct, tc.body)
		}
	}
	if rec := get(t, b, "HEAD", "/main.js", nil); rec.Code != 200 || rec.Body.Len() != 0 {
		t.Errorf("HEAD: %d with %d body bytes", rec.Code, rec.Body.Len())
	}
	if rec := get(t, b, "POST", "/main.js", nil); rec.Code != -1 {
		t.Errorf("POST was answered: %d", rec.Code)
	}
}

// A file whose name holds a content hash is cached for a year; the others are not given a lifetime here.
func TestBundleCacheByHash(t *testing.T) {
	b := bundleOf(map[string]string{"index.html": "x", "app.0123abcd.js": "js", "app.js": "js", "app.xyz.js": "js", "app.0123abc.js": "js", "app.0123ABCD.js": "js"})
	for path, immutable := range map[string]bool{"/app.0123abcd.js": true, "/app.js": false, "/app.xyz.js": false, "/app.0123abc.js": false, "/app.0123ABCD.js": false} {
		rec := get(t, b, "GET", path, nil)
		cc := rec.Header().Get("Cache-Control")
		if (cc == "public, max-age=31536000, immutable") != immutable {
			t.Errorf("%s: Cache-Control %q, want immutable=%v", path, cc, immutable)
		}
	}
}

// A copy compressed at build is sent as it is to a client that accepts it, with Vary, and the plain file
// to one that does not (the control); nothing is compressed at run time.
func TestBundlePrecompressed(t *testing.T) {
	b := bundleOf(map[string]string{"index.html": "x", "app.js": "plain", "app.js.br": "BROTLI", "app.js.gz": "GZIP", "only.css": "css", "only.css.gz": "GZ"})
	for _, tc := range []struct{ accept, path, body, enc string }{
		{"br, gzip", "/app.js", "BROTLI", "br"},
		{"gzip", "/app.js", "GZIP", "gzip"},
		{"gzip;q=0, deflate", "/app.js", "plain", ""},
		{"", "/app.js", "plain", ""},
		{"identity", "/app.js", "plain", ""},
		{"gzip", "/only.css", "GZ", "gzip"},
		{"br", "/only.css", "css", ""},
	} {
		rec := get(t, b, "GET", tc.path, map[string]string{"Accept-Encoding": tc.accept})
		if rec.Body.String() != tc.body || rec.Header().Get("Content-Encoding") != tc.enc {
			t.Errorf("Accept-Encoding %q on %s: %q encoded %q, want %q %q", tc.accept, tc.path, rec.Body.String(), rec.Header().Get("Content-Encoding"), tc.body, tc.enc)
		}
		if !strings.Contains(rec.Header().Get("Vary"), "Accept-Encoding") {
			t.Errorf("%s with Accept-Encoding %q has no Vary", tc.path, tc.accept)
		}
		if ct := rec.Header().Get("Content-Type"); strings.Contains(ct, "gzip") || strings.Contains(ct, "x-br") {
			t.Errorf("the compressed copy's type leaked: %q", ct)
		}
	}
	// A file with no compressed copy has no Vary.
	if rec := get(t, b, "GET", "/index.html", map[string]string{"Accept-Encoding": "br"}); rec.Header().Get("Vary") != "" {
		t.Errorf("Vary on a file with no compressed copy: %q", rec.Header().Get("Vary"))
	}
}

// Through the server: the Host check still covers the bundle, the process's own pages keep /login, and the
// security headers are on the bundle's files.
func TestBundleThroughTheServer(t *testing.T) {
	old := uiFiles
	defer func() { uiFiles = old }()
	uiFiles = bundleOf(map[string]string{"index.html": "<p>app</p>", "app.0123abcd.js": "js"})
	s, _ := testServer(t, nil)
	h := s.HTTPS()
	for _, src := range []string{v4src, v6src} {
		rec := do(h, "GET", "/", "fw.example.net", src, nil, "")
		if rec.Code != 200 || rec.Body.String() != "<p>app</p>" {
			t.Errorf("/ from %s: %d %q", src, rec.Code, rec.Body.String())
		}
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "connect-src 'self'") {
			t.Errorf("the Content-Security-Policy has no connect-src: %q", csp)
		}
		rec = do(h, "GET", "/app.0123abcd.js", "fw.example.net", src, nil, "")
		if rec.Code != 200 || !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("a hashed file from %s: %d %v", src, rec.Code, rec.Header())
		}
		if rec := do(h, "GET", "/login", "fw.example.net", src, nil, ""); !strings.Contains(rec.Body.String(), "Log in") {
			t.Errorf("/login is not the process's own page from %s: %q", src, rec.Body.String())
		}
		if rec := do(h, "GET", "/", "evil.example", src, nil, ""); rec.Code != http.StatusMisdirectedRequest {
			t.Errorf("the Host check on the bundle: %d", rec.Code)
		}
	}
}
