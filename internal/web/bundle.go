package web

import (
	"bytes"
	"compress/gzip"
	"embed"
	"io"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"
)

// zeroTime is no modification time: the files are the binary's own and cached by name.
var zeroTime time.Time

// The interface's files. They are built into the binary from ui/, which holds only a placeholder
// until the interface is built, and served here with no work at run time: the content type comes from the
// extension, a file whose name holds a content hash is cached for a year, and a copy compressed at build
// (.br, .gz) is sent as it is to a client that accepts it. The process compresses nothing itself.

//go:embed all:ui
var uiEmbedded embed.FS

// uiFiles is the interface's files, a variable so a test can put its own in.
var uiFiles fs.FS = mustSub(uiEmbedded, "ui")

func mustSub(f fs.FS, dir string) fs.FS {
	s, err := fs.Sub(f, dir)
	if err != nil {
		panic(err)
	}
	return s
}

// serverRendered are the paths the process answers itself: the login, the second-factor and enrolment pages and
// their posts, the pages' stylesheet, and the web interface's login facts. The bundle never answers them.
var serverRendered = map[string]bool{"/login": true, "/logout": true, "/second-factor": true, "/enrol": true, "/confirm": true, "/page.css": true, "/favicon.svg": true, "/favicon-32.png": true, "/favicon.ico": true, "/apple-touch-icon.png": true, "/login-info": true}

// bundleLive says the interface is there: the bundle holds a file besides its placeholder index.html. Until
// it does, nothing is served from it and the process's own pages stand as they were.
func bundleLive(files fs.FS) bool {
	live := false
	fs.WalkDir(files, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && p != "index.html" {
			live = true
			return fs.SkipAll
		}
		return nil
	})
	return live
}

// hashedName matches a file name that holds a content hash: name.<8 or more hex digits>.ext.
var hashedName = regexp.MustCompile(`\.[0-9a-f]{8,}\.[a-z0-9]+$`)

var contentTypes = map[string]string{
	".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8", ".json": "application/json", ".map": "application/json", ".svg": "image/svg+xml",
	".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp", ".ico": "image/x-icon",
	".woff": "font/woff", ".woff2": "font/woff2", ".ttf": "font/ttf", ".txt": "text/plain; charset=utf-8", ".wasm": "application/wasm",
	".webmanifest": "application/manifest+json",
}

// serveBundle answers a GET or HEAD from the bundle, and reports whether it did. A path with no file and no
// extension is a deep link into the interface and gets index.html; a path with an extension and no file is
// a 404, so a missing script is never answered with a page.
func serveBundle(w http.ResponseWriter, r *http.Request, files fs.FS) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	p := path.Clean("/" + r.URL.Path)
	if strings.HasPrefix(p, "/rest/") || p == "/rest" || serverRendered[p] || !bundleLive(files) {
		return false
	}
	name := strings.TrimPrefix(p, "/")
	if name == "" {
		name = "index.html"
	}
	if !fs.ValidPath(name) {
		return false
	}
	if fi, err := fs.Stat(files, name); err != nil || fi.IsDir() {
		if path.Ext(name) != "" {
			return false
		}
		name = "index.html"
	}
	return serveFile(w, r, files, name, hashedName.MatchString(name))
}

// maxUnpacked is the most a compressed-only file may unpack to: a docs page is about 100 KB, and a file past this is a fault.
const maxUnpacked = 8 << 20

// serveFile answers a GET or HEAD with the file name from files, sent in a pre-compressed copy (name.br, name.gz)
// when the client accepts one, and reports whether it did. immutable marks a file cached for a year.
func serveFile(w http.ResponseWriter, r *http.Request, files fs.FS, name string, immutable bool) bool {
	ct := contentTypes[strings.ToLower(path.Ext(name))]
	if ct == "" {
		ct = "application/octet-stream"
	}
	open, encoding := name, ""
	accept := r.Header.Get("Accept-Encoding")
	for _, enc := range []struct{ token, ext string }{{"br", ".br"}, {"gzip", ".gz"}} {
		if _, err := fs.Stat(files, name+enc.ext); err == nil {
			w.Header().Add("Vary", "Accept-Encoding")
			if open == name && acceptsEncoding(accept, enc.token) {
				open, encoding = name+enc.ext, enc.token
			}
		}
	}
	var rs io.ReadSeeker
	if _, err := fs.Stat(files, open); err != nil && open == name {
		// Kept only compressed (the docs site is): a client that takes no coding gets the page unpacked. A file that is
		// held both ways is sent as it is.
		z, err := files.Open(name + ".gz")
		if err != nil {
			return false
		}
		defer z.Close()
		zr, err := gzip.NewReader(z)
		if err != nil {
			return false
		}
		data, err := io.ReadAll(io.LimitReader(zr, maxUnpacked+1))
		if err != nil || len(data) > maxUnpacked {
			return false
		}
		rs = bytes.NewReader(data)
	} else {
		f, err := files.Open(open)
		if err != nil {
			return false
		}
		defer f.Close()
		var ok bool
		if rs, ok = f.(io.ReadSeeker); !ok {
			return false
		}
	}
	w.Header().Set("Content-Type", ct)
	if encoding != "" {
		w.Header().Set("Content-Encoding", encoding)
	}
	if immutable {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	http.ServeContent(w, r, "", zeroTime, rs)
	return true
}

// acceptsEncoding says whether an Accept-Encoding header lists a coding with a non-zero weight.
func acceptsEncoding(header, token string) bool {
	for _, part := range strings.Split(header, ",") {
		coding, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(coding), token) {
			continue
		}
		if q, ok := strings.CutPrefix(strings.ReplaceAll(strings.TrimSpace(params), " ", ""), "q="); ok {
			if q == "0" || q == "0." || q == "0.0" || q == "0.00" || q == "0.000" {
				return false
			}
		}
		return true
	}
	return false
}
