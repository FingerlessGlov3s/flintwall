package web

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// The web interface's login (A-4243): a JSON body is answered in JSON, with one message and one reason for every
// refused name, password, address and lockout, a cookie only on success, and the same origin and rate checks as
// the form. Over IPv4 and IPv6, with an IPv6 literal as the Host and the Origin.
func TestLoginAnswersJSON(t *testing.T) {
	for _, tc := range []struct{ src, host string }{{v4src, "192.0.2.1:8443"}, {v6src, "[2001:db8::1]:8443"}} {
		s, fc := testServer(t, func(set *Settings) { set.LoginRate = 6 })
		h := s.HTTPS()
		post := func(body string, hdr map[string]string) (int, map[string]string, *http.Cookie, string) {
			t.Helper()
			all := map[string]string{"Content-Type": "application/json", "Sec-Fetch-Site": "same-origin"}
			for k, v := range hdr {
				all[k] = v
			}
			rec := do(h, "POST", "/login", tc.host, tc.src, all, body)
			var out map[string]string
			json.Unmarshal(rec.Body.Bytes(), &out)
			return rec.Code, out, cookieOf(rec), rec.Header().Get("Content-Type")
		}
		code, wrong, ck, ct := post(`{"name":"admin","password":"wrong"}`, nil)
		if code != 401 || wrong["reason"] != "failed" || ck != nil || ct != "application/json" {
			t.Errorf("%s: a wrong password: %d %v cookie %v type %q", tc.src, code, wrong, ck, ct)
		}
		code, nobody, _, _ := post(`{"name":"nobody","password":"wrong"}`, nil)
		if code != 401 || nobody["error"] != wrong["error"] || nobody["reason"] != wrong["reason"] {
			t.Errorf("%s: an unknown user is told something else: %d %v against %v", tc.src, code, nobody, wrong)
		}
		if code, out, _, _ := post(`{"name":"Bad Name!","password":"x"}`, nil); code != 401 || out["error"] != wrong["error"] {
			t.Errorf("%s: a name no user could have: %d %v", tc.src, code, out)
		}
		// Control: the right password gets a JSON answer and the cookie, not a redirect.
		code, ok, ck, _ := post(`{"name":"admin","password":"right"}`, nil)
		if code != 200 || ok["reason"] != "" || ck == nil || !ck.Secure || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
			t.Errorf("%s: the right password: %d %v cookie %+v", tc.src, code, ok, ck)
		}
		// The origin check covers it, by Fetch Metadata and, where a browser sends none, by an Origin that must be
		// the Host itself, an IPv6 literal included.
		if code, _, _, _ := post(`{"name":"admin","password":"right"}`, map[string]string{"Sec-Fetch-Site": "cross-site"}); code != 403 {
			t.Errorf("%s: a cross-site login: %d", tc.src, code)
		}
		if code, _, _, _ := post(`{"name":"admin","password":"right"}`, map[string]string{"Sec-Fetch-Site": "", "Origin": "https://" + tc.host}); code != 200 {
			t.Errorf("%s: an Origin that is the Host: %d", tc.src, code)
		}
		other := strings.Replace(strings.Replace(tc.host, "2001:db8::1", "2001:db8::2", 1), "192.0.2.1", "192.0.2.2", 1)
		if code, _, _, _ := post(`{"name":"admin","password":"right"}`, map[string]string{"Sec-Fetch-Site": "", "Origin": "https://" + other}); code != 403 {
			t.Errorf("%s: an Origin of another address (%s): %d", tc.src, other, code)
		}
		// Busy, then the rate limit: both said in JSON, with their reasons.
		fc.busy = true
		if code, out, _, _ := post(`{"name":"admin","password":"right"}`, nil); code != 503 || out["reason"] != "busy" {
			t.Errorf("%s: busy: %d %v", tc.src, code, out)
		}
		fc.busy = false
		// Three failures so far, and the busy answer counts too: two more reach the rate of six.
		for i := 0; i < 2; i++ {
			post(`{"name":"admin","password":"wrong"}`, nil)
		}
		if code, out, _, _ := post(`{"name":"admin","password":"right"}`, nil); code != 429 || out["reason"] != "rate" {
			t.Errorf("%s: over the rate: %d %v", tc.src, code, out)
		}
	}
	// The core down: said as such, with no cookie.
	s, _ := testServer(t, nil)
	s.Core = &Core{RT: downRT{}}
	rec := do(s.HTTPS(), "POST", "/login", "fw.example.net", v6src, map[string]string{"Content-Type": "application/json", "Sec-Fetch-Site": "same-origin"}, `{"name":"admin","password":"right"}`)
	if rec.Code != 503 || !strings.Contains(rec.Body.String(), `"reason":"core-down"`) || cookieOf(rec) != nil {
		t.Errorf("core down: %d %s", rec.Code, rec.Body.String())
	}
	// Control: the form still gets the page and its redirect.
	s2, _ := testServer(t, nil)
	if rec := do(s2.HTTPS(), "POST", "/login", "fw.example.net", v4src, map[string]string{"Sec-Fetch-Site": "same-origin"}, "name=admin&password=right"); rec.Code != 303 {
		t.Errorf("the form login: %d", rec.Code)
	}
}

// /login-info: the box's name, the banner, whether the core answers and the box's clock, before any login, for
// either family and an IPv6 literal Host; nothing about users. The bundle never answers it, and the Host check
// covers it.
func TestLoginInfo(t *testing.T) {
	s, _ := testServer(t, func(set *Settings) { set.LoginBanner = "Authorised use only <b>x</b>" })
	for _, tc := range []struct{ src, host string }{{v4src, "fw.example.net"}, {v6src, "[2001:db8::1]:8443"}, {v6src, "[2001:db8::1]"}} {
		rec := do(s.HTTPS(), "GET", "/login-info", tc.host, tc.src, nil, "")
		var out map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
			t.Fatalf("%s %s: %d %s", tc.src, tc.host, rec.Code, rec.Body.String())
		}
		if out["box"] != "fw" || out["banner"] != "Authorised use only <b>x</b>" || out["core"] != "up" || out["time"] == "" || len(out) != 4 {
			t.Errorf("%s %s: %v", tc.src, tc.host, out)
		}
		if rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: the security headers are missing: %v", tc.src, rec.Header())
		}
	}
	if rec := do(s.HTTPS(), "GET", "/login-info", "[2001:db8::99]", v6src, nil, ""); rec.Code != http.StatusMisdirectedRequest {
		t.Errorf("an IPv6 literal the box doesn't own: %d", rec.Code)
	}
	s.Core = &Core{RT: downRT{}}
	rec := do(s.HTTPS(), "GET", "/login-info", "fw.example.net", v4src, nil, "")
	if !strings.Contains(rec.Body.String(), `"core":"down"`) {
		t.Errorf("core down: %s", rec.Body.String())
	}
}

var (
	scriptTag = regexp.MustCompile(`(?is)<script\b[^>]*>`)
	refAttr   = regexp.MustCompile(`(?i)\b(?:src|href)="([^"]+)"`)
)

// The embedded bundle is the built interface: live, its page served at / and at a deep link with the strict
// policy, with no inline script, style or handler the policy would refuse, every file it names present and
// served with its type and a year's cache, and each compressed copy the same bytes as its file.
func TestEmbeddedUIBundle(t *testing.T) {
	if !bundleLive(uiFiles) {
		t.Fatal("the embedded bundle is only a placeholder: build the UI (ui/scripts/build.mjs)")
	}
	index, err := fs.ReadFile(uiFiles, "index.html")
	if err != nil {
		t.Fatal(err)
	}
	page := string(index)
	for _, tag := range scriptTag.FindAllString(page, -1) {
		if !strings.Contains(tag, ` src="`) {
			t.Errorf("an inline script: %s", tag)
		}
	}
	for _, bad := range []string{"<style", " style=", " onload=", " onerror=", " onclick=", "javascript:"} {
		if strings.Contains(strings.ToLower(page), bad) {
			t.Errorf("index.html holds %q, which the policy refuses", bad)
		}
	}
	s, _ := testServer(t, nil)
	h := s.HTTPS()
	for _, src := range []string{v4src, v6src} {
		for _, p := range []string{"/", "/firewall/rules"} {
			rec := do(h, "GET", p, "[2001:db8::1]:8443", src, nil, "")
			csp := rec.Header().Get("Content-Security-Policy")
			if rec.Code != 200 || rec.Body.String() != page || !strings.Contains(csp, "default-src 'self'") || strings.Contains(csp, "unsafe") {
				t.Errorf("%s %s: %d, policy %q", src, p, rec.Code, csp)
			}
		}
	}
	refs := refAttr.FindAllStringSubmatch(page, -1)
	if len(refs) < 2 {
		t.Fatalf("index.html names %d files", len(refs))
	}
	for _, m := range refs {
		ref := m[1]
		if ref == "/login" {
			continue // the page without script, the noscript link
		}
		if ct, ok := iconTypes[ref]; ok {
			// The site's icons, served by the process itself and not part of the bundle (icons.go).
			if rec := do(h, "GET", ref, "fw.example.net", v4src, nil, ""); rec.Code != 200 || rec.Header().Get("Content-Type") != ct {
				t.Errorf("%s: %d %q", ref, rec.Code, rec.Header().Get("Content-Type"))
			}
			continue
		}
		if !strings.HasPrefix(ref, "/assets/") {
			t.Errorf("index.html names %q, outside the bundle's assets", ref)
			continue
		}
		body, err := fs.ReadFile(uiFiles, strings.TrimPrefix(ref, "/"))
		if err != nil {
			t.Errorf("%s is named but not in the bundle", ref)
			continue
		}
		rec := do(h, "GET", ref, "fw.example.net", v4src, nil, "")
		want := map[string]string{".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8"}[ref[strings.LastIndex(ref, "."):]]
		if rec.Code != 200 || rec.Header().Get("Content-Type") != want || !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") || !bytes.Equal(rec.Body.Bytes(), body) {
			t.Errorf("%s: %d %q %q", ref, rec.Code, rec.Header().Get("Content-Type"), rec.Header().Get("Cache-Control"))
		}
		// A file whose compressed copies would be no smaller than it (a chunk of a few dozen bytes) has none, and is
		// sent as it is: held to that by compressing it here, so a copy lost by accident is still found.
		if _, err := fs.Stat(uiFiles, strings.TrimPrefix(ref, "/")+".gz"); err != nil {
			var zb bytes.Buffer
			zw, _ := gzip.NewWriterLevel(&zb, gzip.BestCompression)
			zw.Write(body)
			zw.Close()
			_, brErr := fs.Stat(uiFiles, strings.TrimPrefix(ref, "/")+".br")
			plainSent := do(h, "GET", ref, "fw.example.net", v6src, map[string]string{"Accept-Encoding": "gzip, br"}, "")
			if zb.Len() < len(body) || brErr == nil || plainSent.Header().Get("Content-Encoding") != "" || !bytes.Equal(plainSent.Body.Bytes(), body) {
				t.Errorf("%s: no gzip copy, though one would be smaller (%d of %d bytes), or the file is not sent as it is", ref, zb.Len(), len(body))
			}
			continue
		}
		gz := do(h, "GET", ref, "fw.example.net", v6src, map[string]string{"Accept-Encoding": "gzip"}, "")
		zr, err := gzip.NewReader(gz.Body)
		if err != nil || gz.Header().Get("Content-Encoding") != "gzip" {
			t.Errorf("%s: no gzip copy served: %v %q", ref, err, gz.Header().Get("Content-Encoding"))
			continue
		}
		plain, _ := io.ReadAll(zr)
		if !bytes.Equal(plain, body) {
			t.Errorf("%s: the gzip copy is not the file", ref)
		}
		if _, err := fs.Stat(uiFiles, strings.TrimPrefix(ref, "/")+".br"); err != nil && len(body) < 1024 {
			continue // brotli's own overhead is more than a small file saves (the build writes no copy that is larger)
		}
		if br := do(h, "GET", ref, "fw.example.net", v4src, map[string]string{"Accept-Encoding": "br"}, ""); br.Header().Get("Content-Encoding") != "br" || br.Body.Len() == 0 || br.Body.Len() >= len(body) {
			t.Errorf("%s: the brotli copy: %q, %d bytes of %d", ref, br.Header().Get("Content-Encoding"), br.Body.Len(), len(body))
		}
	}
}
