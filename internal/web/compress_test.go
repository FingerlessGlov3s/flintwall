package web

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"
)

// The REST answers are compressed when the client accepts it and the answer is a finished JSON document worth it,
// and in no other case (A-4383). Every refusal has its positive control: the same request that is compressed.
func TestRESTAnswersAreCompressedOnlyWhereSafe(t *testing.T) {
	s, fc := testServer(t, func(st *Settings) { st.APIEnabled = true })
	h := s.HTTPS()
	big := `{"schema":"` + strings.Repeat("abcdefgh", 4000) + `"}`
	cookie := map[string]string{"Cookie": "__Host-flintwall=tok1", "Accept-Encoding": "gzip, br"}
	with := func(extra map[string]string) map[string]string {
		m := map[string]string{}
		for k, v := range cookie {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	for _, src := range []string{v4src, "[2001:db8:2::1]:5"} {
		fc.restBody, fc.restType = big, "application/json"
		rec := do(h, "GET", "/rest/schema", "fw.example.net", src, cookie, "")
		if rec.Code != 200 || rec.Header().Get("Content-Encoding") != "gzip" || rec.Header().Get("Vary") != "Accept-Encoding" {
			t.Fatalf("%s: the control: %d %v", src, rec.Code, rec.Header())
		}
		zr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(zr)
		if string(got) != big {
			t.Fatalf("%s: the body did not survive: %d bytes, want %d", src, len(got), len(big))
		}
		if rec.Body.Len() > len(big)/4 {
			t.Fatalf("%s: %d bytes on the wire for %d: not compressed", src, rec.Body.Len(), len(big))
		}
		// The bearer path is the same proxy.
		rec = do(h, "GET", "/rest/schema", "fw.example.net", src, map[string]string{"Authorization": "Bearer goodtoken", "Accept-Encoding": "gzip"}, "")
		if rec.Header().Get("Content-Encoding") != "gzip" {
			t.Fatalf("%s: a bearer read was not compressed", src)
		}
		cases := []struct {
			name string
			hdr  map[string]string
			typ  string
			body string
			path string
			meth string
			code int
		}{
			{"the client does not accept gzip", with(map[string]string{"Accept-Encoding": "br"}), "application/json", big, "/rest/schema", "GET", 200},
			{"the client refuses gzip with q=0", with(map[string]string{"Accept-Encoding": "gzip;q=0, br"}), "application/json", big, "/rest/schema", "GET", 200},
			{"a small answer", with(nil), "application/json", `{"ok":true}`, "/rest/status", "GET", 200},
			{"a stream is not a finished document", with(nil), "application/x-ndjson", big, "/rest/schema", "GET", 200},
			{"a download is not JSON", with(nil), "application/octet-stream", big, "/rest/schema", "GET", 200},
			{"an event stream", with(nil), "text/event-stream", big, "/rest/schema", "GET", 200},
			{"the session's own answers", with(nil), "application/json", big, "/rest/session", "GET", 200},
			{"a ranged read", with(map[string]string{"Range": "bytes=0-99"}), "application/json", big, "/rest/schema", "GET", 200},
			{"a write", with(map[string]string{"X-Flintwall-CSRF": "csrf1"}), "application/json", big, "/rest/system/identity", "POST", 200},
			{"an error status", with(nil), "application/json", big, "/rest/schema", "GET", 500},
		}
		for _, c := range cases {
			fc.restBody, fc.restType, fc.restCode = c.body, c.typ, c.code
			rec := do(h, c.meth, c.path, "fw.example.net", src, c.hdr, "")
			if ce := rec.Header().Get("Content-Encoding"); ce != "" {
				t.Errorf("%s: %s: compressed (%s)", src, c.name, ce)
			}
			if rec.Body.String() != c.body {
				t.Errorf("%s: %s: the body was changed", src, c.name)
			}
		}
		fc.restCode = 200
	}
}

func TestAcceptsGzip(t *testing.T) {
	for h, want := range map[string]bool{"gzip": true, "GZIP": true, "br, gzip;q=0.5": true, "gzip;q=0": false, "gzip; q=0.0": false, "identity": false, "": false, "gzipped": false, "deflate, br": false} {
		if acceptsGzip(h) != want {
			t.Errorf("%q: got %v", h, !want)
		}
	}
}
