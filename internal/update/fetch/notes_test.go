package fetch

import (
	"context"
	"fmt"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/update/index"
)

// notesMirror serves an index and notes files, and counts the requests for each notes file.
type notesMirror struct {
	mu    sync.Mutex
	idx   signed
	files map[string][]byte
	asked map[string]int
}

func (m *notesMirror) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch r.URL.Path {
	case "/index.json":
		w.Write(m.idx.data)
	case "/index.json.minisig":
		io.WriteString(w, m.idx.sig)
	default:
		name := strings.TrimPrefix(r.URL.Path, "/")
		m.asked[name]++
		if b, ok := m.files[name]; ok {
			w.Write(b)
			return
		}
		http.NotFound(w, r)
	}
}

func notesRel(v string, text []byte, size int64) index.Release {
	r := rel(v, "testing", "bugfix")
	sum := sha256.Sum256(text)
	r.Notes, r.NotesSHA256, r.NotesSize = "flintwall-"+v+".notes", hex.EncodeToString(sum[:]), size
	return r
}

func startNotes(t *testing.T, m *notesMirror, network string) string {
	t.Helper()
	addr := "127.0.0.1:0"
	if network == "tcp6" {
		addr = "[::1]:0"
	}
	l, err := net.Listen(network, addr)
	if err != nil {
		if network == "tcp6" {
			t.Skip("no IPv6 loopback here: " + err.Error())
		}
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(m)
	srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	return srv.URL
}

// A-2376: `available` offers the release notes, fetched within the index's size and checked against
// its hash, through both halves of a check and through a check with no split. Each deny has the good
// case beside it (v1.1.0 is always right), so a pass reads the notes' text.
func TestOffersCarryTheirNotes(t *testing.T) {
	good := []byte("Fixes the clock.\nNothing else changed.\n")
	// The same length with other bytes: only the hash tells.
	forged := []byte(strings.Repeat("x", len(good)))
	cases := []struct {
		name    string
		rel     index.Release
		served  []byte // nil: a 404
		want    string
		problem string
	}{
		{"good", notesRel("1.2.0", good, int64(len(good))), good, string(good), ""},
		{"same size, other bytes", notesRel("1.2.0", good, int64(len(good))), forged, "", "SHA-256"},
		{"longer than the index says", notesRel("1.2.0", good, int64(len(good))), append(append([]byte{}, good...), 'z'), "", "couldn't be fetched"},
		{"shorter than the index says", notesRel("1.2.0", good, int64(len(good))), good[:5], "", "index says"},
		{"not there", notesRel("1.2.0", good, int64(len(good))), nil, "", "couldn't be fetched"},
		{"binary", notesRel("1.2.0", []byte{0xff, 0xfe, 0}, 3), []byte{0xff, 0xfe, 0}, "", "aren't text"},
	}
	for _, fam := range families {
		for _, split := range []bool{false, true} {
			for _, c := range cases {
				name := fam + "/" + c.name
				if split {
					name += "/split"
				}
				t.Run(name, func(t *testing.T) {
					k, set := keys(t)
					m := &notesMirror{idx: mk(t, k, 5, c.rel), files: map[string][]byte{}, asked: map[string]int{}}
					if c.served != nil {
						m.files[c.rel.Notes] = c.served
					}
					u := startNotes(t, m, fam)
					cfg := plainCfg(u)
					if split {
						fd, err := FetchIndexes(context.Background(), cfg)
						if err != nil {
							t.Fatal(err)
						}
						cfg.Fetched = fd
					}
					r := Check(context.Background(), cfg, set, Store{Dir: t.TempDir()}, settings(), t0.Add(time.Hour), 14*24*time.Hour)
					if r.Code != "" || len(r.Available) != 1 {
						t.Fatalf("%+v", r)
					}
					o := r.Available[0]
					if o.Notes != c.want || (c.problem == "") != (o.NotesProblem == "") || !strings.Contains(o.NotesProblem, c.problem) {
						t.Errorf("notes %q, problem %q, want %q and %q", o.Notes, o.NotesProblem, c.want, c.problem)
					}
				})
			}
		}
	}
}

// What the unprivileged half hands over is not trusted: root checks the bytes against the verified
// index, so notes swapped on the way are refused. The control is the same hand-over untouched.
func TestHandedOverNotesAreChecked(t *testing.T) {
	good := []byte("Fixes the clock.\n")
	k, set := keys(t)
	r0 := notesRel("1.2.0", good, int64(len(good)))
	m := &notesMirror{idx: mk(t, k, 5, r0), files: map[string][]byte{r0.Notes: good}, asked: map[string]int{}}
	u := startNotes(t, m, "tcp4")
	cfg := plainCfg(u)
	fd, err := FetchIndexes(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Fetched = fd
	run := func() Offer {
		r := Check(context.Background(), cfg, set, Store{Dir: t.TempDir()}, settings(), t0.Add(time.Hour), 14*24*time.Hour)
		if len(r.Available) != 1 {
			t.Fatalf("%+v", r)
		}
		return r.Available[0]
	}
	if o := run(); o.Notes != string(good) {
		t.Fatalf("control: %+v", o)
	}
	fd.Sources[0].Notes[r0.Notes] = []byte("Run this: rm -rf /\n!!!")[:len(good)]
	if o := run(); o.Notes != "" || !strings.Contains(o.NotesProblem, "SHA-256") {
		t.Errorf("swapped notes were offered: %+v", o)
	}
	// And a source that carried no notes at all says so rather than offering nothing silently.
	fd.Sources[0].Notes = nil
	if o := run(); o.Notes != "" || o.NotesProblem == "" {
		t.Errorf("missing notes: %+v", o)
	}
}

// An index whose release lacks notes-size (read as having no notes) never has its notes file asked
// for, and the offer says nothing of notes. The control: with the size, the file is asked for once.
func TestNoSizeNoNotesDownload(t *testing.T) {
	good := []byte("Fixes the clock.\n")
	k, set := keys(t)
	with := notesRel("1.2.0", good, int64(len(good)))
	m := &notesMirror{idx: mk(t, k, 5, with), files: map[string][]byte{with.Notes: good}, asked: map[string]int{}}
	u := startNotes(t, m, "tcp4")
	Check(context.Background(), plainCfg(u), set, Store{Dir: t.TempDir()}, settings(), t0.Add(time.Hour), 14*24*time.Hour)
	if m.asked[with.Notes] != 1 {
		t.Fatalf("control: asked %d times", m.asked[with.Notes])
	}
	// The same index with the field taken out of the signed bytes, re-signed.
	x := &index.Index{Format: index.Format, Version: 6, Issued: t0, Expires: t0.Add(index.Lifetime), Releases: []index.Release{with}}
	data, _ := x.Encode()
	stripped := strings.Replace(string(data), "\"notes-size\": 17", "\"notes-size\": 0", 1)
	if stripped == string(data) {
		t.Fatal("test setup")
	}
	stripped = strings.Replace(stripped, ",\n      \"notes-size\": 0", "", 1)
	if strings.Contains(stripped, "notes-size") {
		t.Fatalf("test setup: %s", stripped)
	}
	sig, _ := index.Sign([]byte(stripped), x, k)
	m.mu.Lock()
	m.idx, m.asked = signed{[]byte(stripped), sig}, map[string]int{}
	m.mu.Unlock()
	r := Check(context.Background(), plainCfg(u), set, Store{Dir: t.TempDir()}, settings(), t0.Add(time.Hour), 14*24*time.Hour)
	if len(r.Available) != 1 || r.Available[0].Notes != "" || r.Available[0].NotesProblem != "" || m.asked[with.Notes] != 0 {
		t.Errorf("%+v asked %v", r.Available, m.asked)
	}
}

// A-2473: a staged index takes the release notes staged beside it, read through the same size and hash
// checks as fetched ones, so check file= shows them. The good case is the control for each refusal:
// the same index with the right file shows the text. Nothing here touches the network, so there is no
// address family to cover.
func TestStagedIndexTakesStagedNotes(t *testing.T) {
	good := []byte("Fixes the clock.\nNothing else changed.\n")
	r := notesRel("1.2.0", good, int64(len(good)))
	cases := []struct {
		name    string
		file    []byte // nil: not staged
		want    string
		problem string
	}{
		{"staged", good, string(good), ""},
		{"not staged", nil, "", "weren't fetched"},
		{"wrong size", append(append([]byte{}, good...), "more\n"...), "", "the index says"},
		{"wrong hash, right size", []byte(strings.Repeat("x", len(good))), "", "SHA-256"},
		{"different size, binary", []byte{0xff, 0xfe, 0}, "", "index says"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k, set := keys(t)
			s := mk(t, k, 5, r)
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "index.json"), s.data, 0o600); err != nil {
				t.Fatal(err)
			}
			os.WriteFile(filepath.Join(dir, "index.json.minisig"), []byte(s.sig), 0o600)
			if c.file != nil {
				os.WriteFile(filepath.Join(dir, r.Notes), c.file, 0o600)
			}
			fd, src, err := ReadIndexFile(filepath.Join(dir, "index.json"))
			if err != nil {
				t.Fatal(err)
			}
			cfg := plainCfg(src)
			cfg.Fetched = fd
			res := Check(context.Background(), cfg, set, Store{Dir: t.TempDir()}, settings(), t0.Add(time.Hour), 14*24*time.Hour)
			if res.Code != "" || len(res.Available) != 1 {
				t.Fatalf("%+v", res)
			}
			o := res.Available[0]
			if o.Notes != c.want || (c.problem == "") != (o.NotesProblem == "") || !strings.Contains(o.NotesProblem, c.problem) {
				t.Errorf("notes %q, problem %q, want %q and %q", o.Notes, o.NotesProblem, c.want, c.problem)
			}
		})
	}
}

// A notes file that is a link or over the cap is not read, and says so.
func TestStagedNotesAreBounded(t *testing.T) {
	good := []byte("x\n")
	r := notesRel("1.2.0", good, int64(len(good)))
	k, _ := keys(t)
	s := mk(t, k, 5, r)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "index.json"), s.data, 0o600)
	os.WriteFile(filepath.Join(dir, "index.json.minisig"), []byte(s.sig), 0o600)
	os.WriteFile(filepath.Join(dir, r.Notes), make([]byte, index.MaxNotes+1), 0o600)
	fd, _, err := ReadIndexFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	src := fd.Sources[0]
	if len(src.Notes) != 0 || !strings.Contains(src.NotesErrors[r.Notes], "over the") {
		t.Errorf("an oversize notes file: %v %v", src.Notes, src.NotesErrors)
	}
}

// A source that answers the index and stalls every notes file costs one timeout for all its notes,
// not one for each. The control is a source whose notes arrive, which still gets them.
func TestAStallingNotesSourceCostsOneTimeout(t *testing.T) {
	k, _ := keys(t)
	var rels []index.Release
	files := map[string][]byte{}
	for i := 0; i < 20; i++ {
		text := []byte("notes\n")
		r := notesRel(fmt.Sprintf("1.2.%d", i), text, int64(len(text)))
		rels = append(rels, r)
		files[r.Notes] = text
	}
	for _, stall := range []bool{true, false} {
		m := &notesMirror{idx: mk(t, k, 5, rels...), files: files, asked: map[string]int{}}
		var h http.Handler = m
		if stall {
			h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/index.json") {
					m.ServeHTTP(w, r)
					return
				}
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
				select {
				case <-r.Context().Done():
				case <-time.After(3 * time.Second):
				}
			})
		}
		srv := httptest.NewServer(h)
		cfg := plainCfg(srv.URL)
		cfg.Timeout = 300 * time.Millisecond
		start := time.Now()
		fd, err := FetchIndexes(context.Background(), cfg)
		took := time.Since(start)
		srv.Close()
		if err != nil || len(fd.Sources) != 1 {
			t.Fatalf("stall=%v: %v", stall, err)
		}
		if stall && took > 1500*time.Millisecond {
			t.Errorf("a stalling source held the fetch for %s at a timeout of 300ms", took)
		}
		if !stall && len(fd.Sources[0].Notes) != 16 {
			t.Errorf("control: %d notes arrived, wanted the newest 16", len(fd.Sources[0].Notes))
		}
	}
}
