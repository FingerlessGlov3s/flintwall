package web

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The docs site on the box (A-4373), served from a directory the way the image holds it: DocsRoot/<version>/.

const docsV = "1.0.0"

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.Bytes()
}

// docsRoot makes a root holding one site, and a secret beside it that nothing under /docs may ever return.
func docsRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	site := filepath.Join(root, docsV)
	put := func(name string, data []byte) {
		p := filepath.Join(site, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("index.html", []byte("<h1>home</h1>"))
	put("style.css", []byte("body{}"))
	put("style.css.gz", gz(t, "body{}"))
	put("reference/index.html", []byte("<h1>reference</h1>"))
	put("reference/objects/firewall/rule/index.html", []byte("<h1>rule</h1>"))
	put("search/index.html", []byte("<h1>search</h1>"))
	put("pagefind/wasm.en.pagefind", []byte("\x00asm"))
	put("packed/index.html.gz", gz(t, "<h1>packed</h1>"))
	put("packed/note.txt.gz", gz(t, "hello world"))
	put("packed/note.txt.br", []byte("BR"))
	put("emptyz/readme.txt", []byte("x"))
	put("pagefind/pagefind-worker.js", []byte("self.x=1"))
	put("pagefind/pagefind.js", []byte("x=1"))
	put("empty/readme.txt", []byte("x"))
	if err := os.WriteFile(filepath.Join(root, "secret.txt"), []byte("SECRET"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func docsServer(t *testing.T) (http.Handler, *fakeCore, *Server) {
	t.Helper()
	old := uiFiles
	t.Cleanup(func() { uiFiles = old })
	uiFiles = bundleOf(map[string]string{"index.html": "<p>app</p>", "app.js": "js"})
	s, fc := testServer(t, nil)
	s.Docs = OpenDocs(docsRoot(t))
	if s.Docs == nil {
		t.Fatal("the test site was not found")
	}
	return s.HTTPS(), fc, s
}

func docsGet(h http.Handler, src, target string, hdr map[string]string, session bool) *struct {
	Code int
	Body string
	H    http.Header
} {
	if hdr == nil {
		hdr = map[string]string{}
	}
	if session {
		hdr["Cookie"] = CookieName + "=tok1"
	}
	rec := do(h, "GET", target, "fw.example.net", src, hdr, "")
	return &struct {
		Code int
		Body string
		H    http.Header
	}{rec.Code, rec.Body.String(), rec.Header()}
}

func TestOpenDocsFindsExactlyOneSite(t *testing.T) {
	mk := func(dirs map[string]bool) string { // name -> has index.html
		root := t.TempDir()
		for n, idx := range dirs {
			os.MkdirAll(filepath.Join(root, n), 0o755)
			if idx {
				os.WriteFile(filepath.Join(root, n, "index.html"), []byte("x"), 0o644)
			}
		}
		return root
	}
	if d := OpenDocs(mk(map[string]bool{"1.0.0": true})); d == nil || d.Version != "1.0.0" { // the control
		t.Fatalf("one site: %+v", d)
	}
	for name, root := range map[string]string{
		"no root":       filepath.Join(t.TempDir(), "absent"),
		"empty":         mk(nil),
		"no index":      mk(map[string]bool{"1.0.0": false}),
		"two versions":  mk(map[string]bool{"1.0.0": true, "1.1.0": true}),
		"a bad name":    mk(map[string]bool{"..x y": true}),
		"a leading dot": mk(map[string]bool{".hidden": true}),
		"a name with ;": mk(map[string]bool{"1.0;rm": true}),
	} {
		if d := OpenDocs(root); d != nil {
			t.Errorf("%s: found %+v", name, d)
		}
	}
}

func TestDocsServed(t *testing.T) {
	h, _, _ := docsServer(t)
	for _, src := range []string{v4src, v6src} {
		for _, tc := range []struct {
			target string
			code   int
			ct     string
			body   string
			loc    string
		}{
			{"/docs", 302, "", "", "/docs/" + docsV + "/"},
			{"/docs/", 302, "", "", "/docs/" + docsV + "/"},
			{"/docs/" + docsV + "/", 200, "text/html; charset=utf-8", "<h1>home</h1>", ""},
			{"/docs/" + docsV + "/reference/", 200, "text/html; charset=utf-8", "<h1>reference</h1>", ""},
			{"/docs/" + docsV + "/reference", 301, "", "", "/docs/" + docsV + "/reference/"},
			{"/docs/" + docsV + "/style.css", 200, "text/css; charset=utf-8", "body{}", ""},
			{"/docs/" + docsV + "/pagefind/wasm.en.pagefind", 200, "application/octet-stream", "\x00asm", ""},
			// Kept only compressed: unpacked for a client that takes no coding.
			{"/docs/" + docsV + "/packed/", 200, "text/html; charset=utf-8", "<h1>packed</h1>", ""},
			{"/docs/" + docsV + "/packed/note.txt", 200, "text/plain; charset=utf-8", "hello world", ""},
			{"/docs/" + docsV + "/packed", 301, "", "", "/docs/" + docsV + "/packed/"},
			{"/docs/" + docsV + "/packed/gone.txt", 404, "", "", ""},
			{"/docs/" + docsV + "/nothing/", 404, "", "", ""},
			{"/docs/" + docsV + "/nothing.html", 404, "", "", ""},
			{"/docs/" + docsV + "/empty/", 404, "", "", ""}, // a directory with no index is not listed
			{"/docs/" + docsV + "/empty", 404, "", "", ""},
			// Another version, a page this one has: this box's own. A page it hasn't: the interface's.
			{"/docs/0.9.0/reference/", 302, "", "", "/docs/" + docsV + "/reference/"},
			{"/docs/development/reference/objects/firewall/rule/", 302, "", "", "/docs/" + docsV + "/reference/objects/firewall/rule/"},
			{"/docs/0.9.0/nope/", 200, "text/html; charset=utf-8", "<p>app</p>", ""},
			// An object the site doesn't have (an addon's) is the interface's page, drawn from the schema.
			{"/docs/" + docsV + "/reference/objects/addon/thing/", 200, "text/html; charset=utf-8", "<p>app</p>", ""},
		} {
			r := docsGet(h, src, tc.target, nil, true)
			if r.Code != tc.code || (tc.ct != "" && r.H.Get("Content-Type") != tc.ct) || (tc.code == 200 && r.Body != tc.body) ||
				(tc.loc != "" && r.H.Get("Location") != tc.loc) {
				t.Errorf("%s %s: %d %q %q loc %q, want %d %q %q %q", src, tc.target, r.Code, r.H.Get("Content-Type"), r.Body, r.H.Get("Location"), tc.code, tc.ct, tc.body, tc.loc)
			}
		}
	}
}

func TestDocsCacheHeadersAndEncodings(t *testing.T) {
	h, _, _ := docsServer(t)
	r := docsGet(h, v4src, "/docs/"+docsV+"/style.css", map[string]string{"Accept-Encoding": "gzip"}, true)
	if r.H.Get("Content-Encoding") != "gzip" || r.H.Get("Content-Type") != "text/css; charset=utf-8" || !strings.Contains(r.H.Get("Vary"), "Accept-Encoding") {
		t.Errorf("gzip copy: %v", r.H)
	}
	if cc := r.H.Get("Cache-Control"); cc != "private, max-age=3600" {
		t.Errorf("cache-control %q", cc)
	}
	zr, err := gzip.NewReader(strings.NewReader(r.Body))
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	b.ReadFrom(zr)
	if b.String() != "body{}" {
		t.Errorf("gzip body %q", b.String())
	}
	// Control: a client that takes no coding gets the file as it is.
	if r := docsGet(h, v4src, "/docs/"+docsV+"/style.css", nil, true); r.Body != "body{}" || r.H.Get("Content-Encoding") != "" {
		t.Errorf("plain copy: %q %v", r.Body, r.H)
	}
	// A page kept only compressed: gzip as it is for a client that takes it, brotli when there is one, and a range over
	// the unpacked bytes for a client that takes none.
	r = docsGet(h, v4src, "/docs/"+docsV+"/packed/note.txt", map[string]string{"Accept-Encoding": "gzip"}, true)
	if r.H.Get("Content-Encoding") != "gzip" || r.Body != string(gz(t, "hello world")) {
		t.Errorf("a packed file for a client that takes gzip: %v %q", r.H, r.Body)
	}
	r = docsGet(h, v4src, "/docs/"+docsV+"/packed/note.txt", map[string]string{"Accept-Encoding": "br, gzip"}, true)
	if r.H.Get("Content-Encoding") != "br" || r.Body != "BR" {
		t.Errorf("a packed file for a client that takes brotli: %v %q", r.H, r.Body)
	}
	rec0 := do(h, "GET", "/docs/"+docsV+"/packed/note.txt", "fw.example.net", v6src, map[string]string{"Cookie": CookieName + "=tok1", "Range": "bytes=6-10"}, "")
	if rec0.Code != 206 || rec0.Body.String() != "world" || rec0.Header().Get("Content-Encoding") != "" {
		t.Errorf("a range of a packed file: %d %q %v", rec0.Code, rec0.Body.String(), rec0.Header())
	}
	// HEAD has no body; a range is answered with 206 and the range.
	rec := do(h, "HEAD", "/docs/"+docsV+"/", "fw.example.net", v4src, map[string]string{"Cookie": CookieName + "=tok1"}, "")
	if rec.Code != 200 || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") != "13" {
		t.Errorf("HEAD: %d %d %v", rec.Code, rec.Body.Len(), rec.Header())
	}
	rec = do(h, "GET", "/docs/"+docsV+"/", "fw.example.net", v6src, map[string]string{"Cookie": CookieName + "=tok1", "Range": "bytes=4-5"}, "")
	if rec.Code != 206 || rec.Body.String() != "ho" || rec.Header().Get("Content-Range") != "bytes 4-5/13" {
		t.Errorf("range: %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}
	// Other methods are refused, with Allow.
	for _, m := range []string{"POST", "PUT", "DELETE"} {
		rec := do(h, m, "/docs/"+docsV+"/", "fw.example.net", v4src, map[string]string{"Cookie": CookieName + "=tok1", "Origin": "https://fw.example.net", "Sec-Fetch-Site": "same-origin"}, "x=1")
		if rec.Code != 405 || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s: %d %v", m, rec.Code, rec.Header())
		}
	}
}

// The policy: the box's own on every page, and for the search page only, the one extra word its WebAssembly needs.
func TestDocsPolicy(t *testing.T) {
	h, _, _ := docsServer(t)
	strict := docsGet(h, v4src, "/docs/"+docsV+"/", nil, true).H.Get("Content-Security-Policy")
	if !strings.Contains(strict, "default-src 'self'") || strings.Contains(strict, "wasm-unsafe-eval") || strings.Contains(strict, "unsafe-inline") {
		t.Errorf("a docs page's policy: %q", strict)
	}
	if other := docsGet(h, v4src, "/login", nil, false).H.Get("Content-Security-Policy"); other != strict {
		t.Errorf("a docs page does not carry the box's policy:\n docs  %q\n login %q", strict, other)
	}
	search := docsGet(h, v6src, "/docs/"+docsV+"/search/", nil, true).H.Get("Content-Security-Policy")
	if !strings.Contains(search, "script-src 'self' 'wasm-unsafe-eval'") || strings.Contains(search, "'unsafe-eval'") || strings.Contains(search, "unsafe-inline") || strings.Contains(search, "https:") {
		t.Errorf("the search page's policy: %q", search)
	}
	// The worker takes the policy of its own script, so its file has the word too; the other search files do not.
	worker := docsGet(h, v4src, "/docs/"+docsV+"/pagefind/pagefind-worker.js", nil, true).H.Get("Content-Security-Policy")
	if !strings.Contains(worker, "script-src 'self' 'wasm-unsafe-eval'") || strings.Contains(worker, "'unsafe-eval'") || strings.Contains(worker, "unsafe-inline") {
		t.Errorf("the search worker's policy: %q", worker)
	}
	if other := docsGet(h, v4src, "/docs/"+docsV+"/pagefind/pagefind.js", nil, true).H.Get("Content-Security-Policy"); other != strict {
		t.Errorf("another search file has more than the box's policy: %q", other)
	}
	// The page may draw its icon from a data: image and nothing is wider than that.
	if !strings.Contains(search, "img-src 'self' data:") || strings.Contains(search, "img-src *") {
		t.Errorf("the search page's image rule: %q", search)
	}
	for _, k := range []string{"X-Content-Type-Options", "Referrer-Policy", "Cross-Origin-Resource-Policy"} {
		if docsGet(h, v4src, "/docs/"+docsV+"/", nil, true).H.Get(k) == "" {
			t.Errorf("%s is missing on a docs page", k)
		}
	}
}

// A docs page needs a session that is whole: none, a dead one, and one that still owes its second factor are each sent
// to log in, and what the site holds is not in the answer. The control is the same request with a good session.
func TestDocsNeedASession(t *testing.T) {
	h, fc, _ := docsServer(t)
	for _, target := range []string{"/docs", "/docs/", "/docs/" + docsV + "/", "/docs/" + docsV + "/style.css", "/docs/0.9.0/reference/"} {
		if r := docsGet(h, v4src, target, nil, true); r.Code == 303 {
			t.Errorf("%s with a session: sent to log in", target)
		}
		for name, hdr := range map[string]map[string]string{"no cookie": nil, "dead": {"Cookie": CookieName + "=dead"}} {
			r := docsGet(h, v4src, target, hdr, false)
			if r.Code != 303 || r.H.Get("Location") != "/login" || strings.Contains(r.Body, "home") || strings.Contains(r.H.Get("Location"), docsV) {
				t.Errorf("%s, %s: %d %q to %q", target, name, r.Code, r.Body, r.H.Get("Location"))
			}
		}
	}
	fc.mu.Lock()
	fc.sf = "wanted"
	fc.mu.Unlock()
	if r := docsGet(h, v4src, "/docs/"+docsV+"/", nil, true); r.Code != 303 {
		t.Errorf("a session owing its second factor: %d", r.Code)
	}
}

func TestDocsCoreDown(t *testing.T) {
	_, _, s := docsServer(t)
	s.Core = &Core{RT: downRT{}}
	r := docsGet(s.HTTPS(), v4src, "/docs/"+docsV+"/", nil, true)
	if r.Code != 503 || strings.Contains(r.Body, "home") {
		t.Errorf("core down: %d %q", r.Code, r.Body)
	}
}

// No site on the image: /docs/... is the interface's (its own reference page), as before.
func TestDocsAbsent(t *testing.T) {
	h, _, s := docsServer(t)
	s.Docs = nil
	for _, target := range []string{"/docs/", "/docs/" + docsV + "/reference/objects/firewall/rule/"} {
		if r := docsGet(h, v4src, target, nil, true); r.Code != 200 || r.Body != "<p>app</p>" {
			t.Errorf("%s with no site: %d %q", target, r.Code, r.Body)
		}
	}
}

// Nothing outside the site is ever answered: every way of writing a path out of it is refused, with the secret that sits
// beside it in the root as the bait (and a control that the bait is there and the same path style, kept inside, works).
func TestDocsPathTraversal(t *testing.T) {
	h, _, _ := docsServer(t)
	base := "/docs/" + docsV + "/"
	for _, p := range []string{
		base + "../secret.txt", base + "..%2fsecret.txt", base + "%2e%2e/secret.txt", base + "%2e%2e%2fsecret.txt", base + "..%5csecret.txt",
		base + "..\\secret.txt", base + "reference/../../secret.txt", base + "reference/%2e%2e/%2e%2e/secret.txt", base + "%00", base + "style.css%00.png",
		"/docs/../secret.txt", "/docs//" + docsV + "/index.html", base + "/style.css", base + "./style.css", base + "reference/./", base + "reference//",
		"/docs/..%2f" + docsV + "/style.css", "/docs/%2e%2e/etc/passwd", base + "%2e", base + "..", base + "../",
	} {
		r := docsGet(h, v4src, p, nil, true)
		if strings.Contains(r.Body, "SECRET") || strings.Contains(r.Body, "root:") {
			t.Errorf("%s: answered with the secret", p)
		}
		if r.Code == 200 && r.Body != "<p>app</p>" {
			t.Errorf("%s: answered %d %q, want a refusal or the interface's own page", p, r.Code, r.Body)
		}
	}
	// Controls: the clean forms of the same paths are answered, so the refusals above are the check and not a dead server.
	for p, want := range map[string]string{base + "style.css": "body{}", base + "reference/": "<h1>reference</h1>", base: "<h1>home</h1>"} {
		if r := docsGet(h, v4src, p, nil, true); r.Code != 200 || r.Body != want {
			t.Errorf("control %s: %d %q", p, r.Code, r.Body)
		}
	}
}
