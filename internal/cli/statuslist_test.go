package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"flintwall.org/flintwall/internal/testbox"
)

// statusCounter counts the status requests the CLI makes: a row's /status, and a listing's
// ?view=status.
type statusCounter struct {
	mu            sync.Mutex
	rows, listing int
}

func (s *statusCounter) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/status"):
			s.rows++
		case r.URL.Query().Get("view") == "status":
			s.listing++
		}
		s.mu.Unlock()
		h.ServeHTTP(w, r)
	})
}

func (s *statusCounter) reset() {
	s.mu.Lock()
	s.rows, s.listing = 0, 0
	s.mu.Unlock()
}

// A-2930: print status, a where on a status field and a where that picks rows for a
// command each read the path's status in one request, not one a row, and still show each row's
// own status. Expected values are the fake kernel's, by route: two of each family, one of them
// taken out of the kernel. The control is a print with no status, which asks for none.
func TestStatusIsReadOnceForAListing(t *testing.T) {
	cnt := &statusCounter{}
	f := newFixtureWrapped(t, testbox.With{}, cnt.wrap)
	s := f.session()
	s.ok("/test/link add name=wan0")
	s.ok("/test/tunnel add name=tun0 parent=wan0")
	dsts := []string{"192.0.2.0/24", "198.51.100.0/24", "2001:db8:1::/48", "2001:db8:2::/48"}
	for _, d := range dsts {
		s.ok("/test/route add dst=" + d + " via=tun0")
	}
	s.ok("/commit message=base")
	if err := f.Kernel.Do("delete", "route/2001:db8:2::/48", nil); err != nil {
		t.Fatal(err)
	}

	cnt.reset()
	s.ok("/test/route print")
	if cnt.rows+cnt.listing != 0 {
		t.Errorf("control, a print with no status: %d row and %d listing requests", cnt.rows, cnt.listing)
	}

	cnt.reset()
	out := s.ok("/test/route print status")
	if cnt.rows != 0 || cnt.listing != 1 {
		t.Errorf("print status of %d rows: %d row and %d listing requests, want 0 and 1", len(dsts), cnt.rows, cnt.listing)
	}
	for _, line := range strings.Split(out, "\n") {
		for _, d := range dsts {
			if !strings.Contains(line, d) {
				continue
			}
			want := "yes"
			if d == "2001:db8:2::/48" {
				want = "no"
			}
			if !strings.Contains(line, want) {
				t.Errorf("%s: %q, want active %s", d, line, want)
			}
		}
	}

	cnt.reset()
	if got := s.ok("/test/route print count-only where active=yes"); strings.TrimSpace(got) != strconv.Itoa(len(dsts)-1) {
		t.Errorf("where active=yes: %q, want %d", got, len(dsts)-1)
	}
	if got := s.ok("/test/route print count-only where active=no"); strings.TrimSpace(got) != "1" {
		t.Errorf("where active=no: %q, want 1", got)
	}
	if cnt.rows != 0 || cnt.listing != 2 {
		t.Errorf("two prints with a where on status: %d row and %d listing requests, want 0 and 2", cnt.rows, cnt.listing)
	}

	cnt.reset()
	s.ok("/test/route disable where active=no")
	if cnt.rows != 0 || cnt.listing != 1 {
		t.Errorf("a command's where on status: %d row and %d listing requests, want 0 and 1", cnt.rows, cnt.listing)
	}
	if got := s.ok("/test/route print count-only where disabled=yes"); strings.TrimSpace(got) != "1" {
		t.Errorf("the where picked %q rows, want the one inactive route", got)
	}
}

// A status listing that fails, or whose rows come back with problems, is said. A where on a
// status field then refuses instead of reading every row as having no value, and print status shows
// its rows with a notice. Expected values are the fake kernel's: of four routes one is out of it.
// The controls are the same commands against a listing that works.
func TestAFailedStatusListingIsSaid(t *testing.T) {
	const (
		healthy = iota
		fails
		problems
	)
	var mode atomic.Int32
	wrap := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("view") != "status" || mode.Load() == healthy {
				h.ServeHTTP(w, r)
				return
			}
			if mode.Load() == fails {
				http.Error(w, `{"problems":[{"severity":"error","code":"E-TEST","message":"the kernel read failed"}]}`, http.StatusInternalServerError)
				return
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			var doc struct {
				Rows []map[string]any `json:"rows"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Errorf("the listing: %v", err)
			}
			for _, row := range doc.Rows {
				delete(row, "status")
				row["problems"] = []map[string]any{{"severity": "error", "code": "E-TEST", "rule": "test", "message": "the kernel read failed"}}
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(doc)
		})
	}
	f := newFixtureWrapped(t, testbox.With{}, wrap)
	s := f.session()
	s.ok("/test/link add name=wan0")
	s.ok("/test/tunnel add name=tun0 parent=wan0")
	for _, d := range []string{"192.0.2.0/24", "198.51.100.0/24", "2001:db8:1::/48", "2001:db8:2::/48"} {
		s.ok("/test/route add dst=" + d + " via=tun0")
	}
	s.ok("/commit message=base")
	if err := f.Kernel.Do("delete", "route/2001:db8:2::/48", nil); err != nil {
		t.Fatal(err)
	}
	disabled := func() string { return strings.TrimSpace(s.ok("/test/route print count-only where disabled=yes")) }

	// Control: a working listing selects the one inactive route, and says nothing.
	mode.Store(healthy)
	s.errb.Reset()
	s.ok("/test/route disable where active!=yes")
	if got := disabled(); got != "1" {
		t.Fatalf("control: %s routes disabled by where active!=yes, want 1", got)
	}
	s.ok("/test/route enable where disabled=yes")
	s.ok("/test/route print status")
	if s.errb.Len() != 0 {
		t.Errorf("control: a working listing printed a notice: %q", s.errb.String())
	}

	for _, m := range []struct {
		name string
		mode int32
	}{{"the listing's request fails", fails}, {"each row comes back with problems", problems}} {
		mode.Store(m.mode)
		s.errb.Reset()
		// The deny: a where on status must refuse, and stage nothing.
		for _, line := range []string{"/test/route disable where active!=yes", "/test/route print where active!=yes", "/test/route print count-only where active!=yes"} {
			code, msg := s.code(line)
			if code == ExitOK || !strings.Contains(msg, "could not be read") {
				t.Errorf("%s: %s: exit %d, %q; want a refusal that says the status could not be read", m.name, line, code, msg)
			}
		}
		if got := disabled(); got != "0" {
			t.Errorf("%s: %s routes were disabled by a where on a status nobody read", m.name, got)
		}
		// print status still shows the rows, with a notice.
		out := s.ok("/test/route print status")
		if !strings.Contains(out, "192.0.2.0/24") {
			t.Errorf("%s: print status lost the rows: %q", m.name, out)
		}
		if !strings.Contains(s.errb.String(), "could not be read") {
			t.Errorf("%s: print status said nothing: %q", m.name, s.errb.String())
		}
		// A print with no status asks for none, so it is not troubled.
		s.errb.Reset()
		s.ok("/test/route print")
		if s.errb.Len() != 0 {
			t.Errorf("%s: a print with no status printed a notice: %q", m.name, s.errb.String())
		}
	}
}
