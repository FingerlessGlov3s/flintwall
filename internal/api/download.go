package api

import (
	"errors"
	"io"
	"net/http"
	"strconv"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
)

func init() { extraRoutes["download"] = onDownload }

// downloadBuf is how much one read of a file is: the core never holds more of it than this (A-3499).
const downloadBuf = 64 << 10

// onDownload is GET /rest/download/<ticket>: the file an action with a file result made, streamed.
func onDownload(s *Server, w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string) {
	if len(rest) != 1 || r.Method != http.MethodGet {
		if len(rest) == 1 {
			methodNotAllowed(w, r)
			return
		}
		writeFileGone(w, r)
		return
	}
	f, err := s.e.TakeDownload(a, rest[0])
	if err != nil {
		writeFileGone(w, r)
		return
	}
	rc, err := f.Open()
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, schema.Problem{Severity: schema.SevError, Code: "E-FILE-2", Rule: "file", Message: "the file can't be read: " + err.Error()})
		return
	}
	defer rc.Close()
	h := w.Header()
	h.Set("Content-Type", f.ContentType)
	h.Set("Content-Length", strconv.FormatInt(f.Size, 10))
	h.Set("Content-Disposition", `attachment; filename="`+f.Name+`"`)
	if f.SHA256 != "" {
		h.Set("X-Content-SHA256", f.SHA256)
	}
	h.Set("Cache-Control", "no-store")
	n, cerr := io.CopyBuffer(w, io.LimitReader(rc, f.Size), make([]byte, downloadBuf))
	outcome := "success"
	if cerr == nil && n != f.Size {
		cerr = errors.New("short")
	}
	if cerr != nil {
		outcome = "failed"
	}
	s.e.AuditDownload(a, f.Name, f.Size, n, outcome)
	if cerr != nil {
		// The length was promised, so a short or failed copy ends the connection rather than end cleanly.
		panic(http.ErrAbortHandler)
	}
}

func writeFileGone(w http.ResponseWriter, r *http.Request) {
	writeProblem(w, http.StatusNotFound, schema.Problem{Severity: schema.SevError, Code: "E-FILE-1", Rule: "file", Path: r.URL.Path, Message: "no such download: it may have been fetched, have expired, or belong to another session"})
}
