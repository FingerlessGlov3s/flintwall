package web

import (
	"compress/gzip"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// Compression of the core's answers (A-4383). The biggest reads, the schema (2.6 MB) and the log pages, are JSON that
// shrinks to a tenth, so a GET whose client accepts gzip is answered gzipped when the core's answer is a finished JSON
// document of a size worth it. Never compressed: a websocket or any upgrade, a streamed or held-open answer (NDJSON,
// event streams, shell and capture sockets), a ranged read, a download, an answer that already has an encoding, and
// anything under /rest/session (it speaks of the session itself). BREACH needs a secret in the same compressed body as
// text the attacker chooses; no REST body carries the session cookie or the CSRF token (the token travels in the login
// answer and the page, neither compressed here), and secrets of the configuration are never read back. The decision is
// in 14-decisions.md.

// minCompress is the smallest answer worth compressing: under it the gzip header and a CPU slice cost more than they save.
const minCompress = 1024

var gzipPool = sync.Pool{New: func() any { w, _ := gzip.NewWriterLevel(nil, 4); return w }}

// acceptsGzip reports whether an Accept-Encoding header allows gzip (a q of 0 refuses it).
func acceptsGzip(h string) bool {
	for _, part := range strings.Split(h, ",") {
		tok, q, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(tok), "gzip") {
			continue
		}
		q = strings.TrimSpace(q)
		if v, ok := strings.CutPrefix(strings.ToLower(q), "q="); ok {
			if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && f <= 0 {
				return false
			}
		}
		return true
	}
	return false
}

// compressible is whether a request may be answered compressed at all, before the answer is seen.
func compressible(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if r.Header.Get("Upgrade") != "" || r.Header.Get("Range") != "" || heldOpen(r) {
		return false
	}
	if strings.HasPrefix(r.URL.Path, "/rest/session") {
		return false
	}
	return acceptsGzip(r.Header.Get("Accept-Encoding"))
}

// gzipWriter compresses what the core sends when the answer qualifies. The type and status decide as the header goes
// out; an answer with no length is held until minCompress bytes are in (or it ends, or is flushed), so a small one goes
// out plain.
type gzipWriter struct {
	http.ResponseWriter
	gz      *gzip.Writer
	decided bool
	pending bool   // eligible, header and first bytes held until the size is known
	code    int    // the held status
	held    []byte // the held bytes
}

func (w *gzipWriter) WriteHeader(c int) {
	if w.decided {
		w.ResponseWriter.WriteHeader(c)
		return
	}
	w.decided = true
	h := w.Header()
	ct := h.Get("Content-Type")
	n, _ := strconv.Atoi(h.Get("Content-Length"))
	ok := c == http.StatusOK &&
		(ct == "application/json" || strings.HasPrefix(ct, "application/json;")) &&
		h.Get("Content-Encoding") == "" && h.Get("Content-Range") == "" && h.Get("Content-Disposition") == "" &&
		(h.Get("Content-Length") == "" || n >= minCompress)
	switch {
	case ok && h.Get("Content-Length") == "":
		w.pending, w.code = true, c
	case ok:
		w.start(c)
	default:
		w.ResponseWriter.WriteHeader(c)
	}
}

// start sends the header of a compressed answer.
func (w *gzipWriter) start(c int) {
	h := w.Header()
	h.Add("Vary", "Accept-Encoding")
	h.Set("Content-Encoding", "gzip")
	h.Del("Content-Length")
	gz := gzipPool.Get().(*gzip.Writer)
	gz.Reset(w.ResponseWriter)
	w.gz = gz
	w.ResponseWriter.WriteHeader(c)
}

// release settles a held answer: compressed when it has grown to the minimum, plain when it ended smaller (final).
func (w *gzipWriter) release(compress bool) {
	if !w.pending {
		return
	}
	w.pending = false
	if compress {
		w.start(w.code)
		w.gz.Write(w.held)
	} else {
		w.ResponseWriter.WriteHeader(w.code)
		w.ResponseWriter.Write(w.held)
	}
	w.held = nil
}

func (w *gzipWriter) Write(b []byte) (int, error) {
	if !w.decided {
		w.WriteHeader(http.StatusOK)
	}
	if w.pending {
		w.held = append(w.held, b...)
		if len(w.held) >= minCompress {
			w.release(true)
		}
		return len(b), nil
	}
	if w.gz != nil {
		return w.gz.Write(b)
	}
	return w.ResponseWriter.Write(b)
}

func (w *gzipWriter) Flush() {
	// The proxy flushes after every write of an answer with no length. A held answer stays held (these are finished
	// documents, not streams, and anything held is under the minimum); it settles when it grows or ends.
	if w.pending {
		return
	}
	if w.gz != nil {
		w.gz.Flush()
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Close ends the answer: a held one smaller than the minimum goes out plain; the gzip stream is ended and given back.
func (w *gzipWriter) Close() {
	w.release(false)
	if w.gz != nil {
		w.gz.Close()
		gzipPool.Put(w.gz)
		w.gz = nil
	}
}

func (w *gzipWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
