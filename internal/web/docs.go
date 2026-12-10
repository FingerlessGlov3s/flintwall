package web

import (
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
)

// The box's own copy of the Flintwall documentation (A-4373). The image build puts the docs site, built for this
// version, under DocsRoot/<version>/, read-only like the rest of the image, and the process serves it at
// /docs/<version>/ on the address the page was loaded from, so a help link works with no outside name and no internet.
// Nothing here is written or generated at run time. With no site there (an image built without one), nothing is
// answered here and /docs/... falls through to the interface's own reference page, drawn from the box's schema.
//
// The docs need a session, as every other page does: the path holds the box's version, which no page may tell
// someone who has not logged in. The pages themselves hold nothing of this box (a repo test reads the built site for
// an address, a name and a path).

// DocsRoot is where the image keeps the docs site, one directory per version (one in an image).
const DocsRoot = "/usr/share/flintwall/docs"

// docsVersion is a version's directory name: the interface builds links with the same shape (ui/src/docs/docs.ts).
var docsVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)

// Docs is the site on this box.
type Docs struct {
	Files   fs.FS
	Version string
}

// OpenDocs finds the site under root: exactly one directory named like a version, holding an index.html. Anything
// else (no directory, two of them, no index) is no site, and the box answers with its own reference page instead.
func OpenDocs(root string) *Docs {
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var found *Docs
	for _, e := range ents {
		if !e.IsDir() || !docsVersion.MatchString(e.Name()) {
			continue
		}
		f := os.DirFS(path.Join(root, e.Name()))
		if !storedFile(f, "index.html") {
			continue
		}
		if found != nil {
			return nil
		}
		found = &Docs{Files: f, Version: e.Name()}
	}
	return found
}

// The search is the one thing that needs more than the box's own policy. Its index runs as WebAssembly in a worker, which
// a policy without 'wasm-unsafe-eval' refuses, and a worker takes the policy of its own script's response, so the worker's
// file carries the word as well as the page that starts it; the page also draws the search box's icon from a data: image.
// Each allows that and nothing else (no 'unsafe-eval', no 'unsafe-inline'); every other docs page has the box's policy.
const (
	searchPageCSP   = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
	searchWorkerCSP = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)

// docsPolicy is the policy a file of the site needs beyond the box's own, or "".
func docsPolicy(file string) string {
	switch file {
	case "search/index.html":
		return searchPageCSP
	case "pagefind/pagefind-worker.js":
		return searchWorkerCSP
	}
	return ""
}

// serveDocs answers /docs and what is under it, and reports whether it did; false leaves the request to the
// interface's bundle.
func (s *Server) serveDocs(w http.ResponseWriter, r *http.Request, cookie *http.Cookie) bool {
	d := s.Docs
	p := r.URL.Path
	if d == nil || (p != "/docs" && !strings.HasPrefix(p, "/docs/")) {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		plain(w, http.StatusMethodNotAllowed, "Not allowed", "This page can only be read.")
		return true
	}
	// A path that is not already clean (a dot segment, a doubled slash, a backslash or a NUL) is refused, not
	// tidied: nothing that names a place outside the site is answered, whatever it resolves to.
	if strings.ContainsAny(p, "\\\x00") || path.Clean(p) != strings.TrimSuffix(p, "/") && p != "/docs/" {
		plain(w, http.StatusNotFound, "Not found", "There is nothing here.")
		return true
	}
	// The session first: a visitor with none is sent to log in, and what the site holds is not told to them.
	if cookie == nil || cookie.Value == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return true
	}
	v, ok, err := s.Core.Session(r.Context(), cookie.Value)
	if err != nil {
		plain(w, http.StatusServiceUnavailable, "Not available", "The box's core isn't running: use SSH or the console.")
		return true
	}
	if !ok || v.SecondFactor != "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return true
	}
	rest := strings.TrimPrefix(strings.TrimPrefix(p, "/docs"), "/")
	if rest == "" {
		http.Redirect(w, r, "/docs/"+d.Version+"/", http.StatusFound)
		return true
	}
	ver, sub, _ := strings.Cut(rest, "/")
	if ver != d.Version {
		// Another version's link (a page of an older or newer box, or a name the interface made up): this box's
		// own page of the same path if it has one, else what the interface draws from the schema.
		if sub != "" && docsVersion.MatchString(ver) && d.has(sub) {
			http.Redirect(w, r, "/docs/"+d.Version+"/"+(&url.URL{Path: sub}).EscapedPath(), http.StatusFound)
			return true
		}
		return false
	}
	name := strings.TrimSuffix(sub, "/")
	isDir := sub == "" || strings.HasSuffix(sub, "/")
	if name != "" && !fs.ValidPath(name) {
		plain(w, http.StatusNotFound, "Not found", "There is nothing here.")
		return true
	}
	file := name
	if fi, err := fs.Stat(d.Files, orDot(name)); err == nil && fi.IsDir() {
		if !storedFile(d.Files, path.Join(name, "index.html")) {
			// A directory is never listed, and with no page of its own it is not there.
			plain(w, http.StatusNotFound, "Not found", "There is no such page in these docs.")
			return true
		}
		if !isDir {
			// A directory without its slash: the page's relative links need it.
			u := r.URL.Path + "/"
			if r.URL.RawQuery != "" {
				u += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, u, http.StatusMovedPermanently)
			return true
		}
		file = path.Join(name, "index.html")
	} else if isDir && sub != "" {
		file = ""
	}
	if file != "" {
		if storedFile(d.Files, file) && s.sendDocs(w, r, file) {
			return true
		}
	}
	// Under the site and not there. An object's reference page the site does not have (an addon's) is the
	// interface's page, drawn from the schema; anything else is a plain 404.
	if strings.HasPrefix(sub, "reference/objects/") {
		return false
	}
	plain(w, http.StatusNotFound, "Not found", "There is no such page in these docs.")
	return true
}

// storedFile says whether the site holds name: as it is, or only as its gzip copy (the image build keeps the pages
// compressed alone, as a page is a sixth of its size that way, and the process unpacks one for a client that takes no
// coding).
func storedFile(f fs.FS, name string) bool {
	if fi, err := fs.Stat(f, name); err == nil {
		return !fi.IsDir()
	}
	fi, err := fs.Stat(f, name+".gz")
	return err == nil && !fi.IsDir()
}

func orDot(s string) string {
	if s == "" {
		return "."
	}
	return s
}

// has says whether the site has a page or file at sub (a path with or without its trailing slash).
func (d *Docs) has(sub string) bool {
	name := strings.TrimSuffix(sub, "/")
	if name == "" || !fs.ValidPath(name) {
		return false
	}
	if fi, err := fs.Stat(d.Files, name); err == nil && fi.IsDir() {
		return storedFile(d.Files, path.Join(name, "index.html"))
	}
	return storedFile(d.Files, name)
}

// sendDocs sends one file of the site: the same pre-compressed copies as the interface's files, cached privately for
// an hour (the files change only with an update, and the session is the box's), and the policy the page needs.
func (s *Server) sendDocs(w http.ResponseWriter, r *http.Request, file string) bool {
	h := w.Header()
	h.Set("Cache-Control", "private, max-age=3600")
	if csp := docsPolicy(file); csp != "" {
		h.Set("Content-Security-Policy", csp)
	}
	if !serveFile(w, r, s.Docs.Files, file, false) {
		h.Del("Cache-Control")
		h.Del("Content-Security-Policy")
		return false
	}
	return true
}
