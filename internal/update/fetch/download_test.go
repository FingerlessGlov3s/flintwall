package fetch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// payload is a release file's stand-in: the download never opens it as a release.
func payload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/251)
	}
	return b
}

func entryFor(b []byte) Entry {
	s := sha256.Sum256(b)
	return Entry{Version: "1.1.0", Channel: "testing", File: "flintwall-1.1.0-x86_64.fwi", Size: int64(len(b)), SHA256: hex.EncodeToString(s[:])}
}

// srv serves h on the family given, skipping IPv6 where there is none.
func srv(t *testing.T, fam string, h http.Handler) string {
	t.Helper()
	addr := "127.0.0.1:0"
	if fam == "tcp6" {
		addr = "[::1]:0"
	}
	l, err := net.Listen(fam, addr)
	if err != nil {
		if fam == "tcp6" {
			t.Skip("no IPv6 loopback here: " + err.Error())
		}
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(h)
	s.Listener.Close()
	s.Listener = l
	s.Start()
	t.Cleanup(s.Close)
	return s.URL
}

// honest serves the body with range support, recording the Range header of each request.
type honest struct {
	body []byte
	mu   sync.Mutex
	seen []string
}

func (h *honest) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	h.seen = append(h.seen, r.Header.Get("Range"))
	h.mu.Unlock()
	if !strings.HasSuffix(r.URL.Path, ".fwi") {
		http.NotFound(w, r)
		return
	}
	http.ServeContent(w, r, "x", time.Time{}, bytes.NewReader(h.body))
}

func (h *honest) ranges() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.seen...)
}

func dlCfg(t *testing.T, e Entry, srcs ...string) DownloadConfig {
	return DownloadConfig{Config: Config{Sources: srcs, Timeout: 5 * time.Second}, Entry: e, Dir: t.TempDir()}
}

func fileOf(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	e, ok := err.(*Error)
	if !ok || e.Code != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}

// The control for every refusal below: an honest source's file downloads, checks and lands.
func TestDownloadHonest(t *testing.T) {
	for _, fam := range families {
		t.Run(fam, func(t *testing.T) {
			body := payload(300_000)
			h := &honest{body: body}
			cfg := dlCfg(t, entryFor(body), srv(t, fam, h))
			var last Progress
			cfg.Progress = func(p Progress) { last = p }
			res, err := Download(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(fileOf(t, res.Path), body) || res.Resumed != 0 || res.Bytes != int64(len(body)) {
				t.Fatalf("%+v", res)
			}
			if _, err := os.Stat(PartPath(cfg.Dir, cfg.Entry)); !os.IsNotExist(err) {
				t.Fatal("the partial file is still there")
			}
			if last.Done != last.Total || last.Total != int64(len(body)) || last.File != cfg.Entry.File {
				t.Fatalf("progress ended at %+v", last)
			}
			// The same download again finds the file finished and asks for nothing.
			again, err := Download(context.Background(), cfg)
			if err != nil || again.Source != "already downloaded" || len(h.ranges()) != 1 {
				t.Fatalf("%+v %v %v", again, err, h.ranges())
			}
		})
	}
}

func TestDownloadResumesByRange(t *testing.T) {
	for _, fam := range families {
		t.Run(fam, func(t *testing.T) {
			body := payload(200_000)
			h := &honest{body: body}
			cfg := dlCfg(t, entryFor(body), srv(t, fam, h))
			cut := 80_000
			if err := os.WriteFile(PartPath(cfg.Dir, cfg.Entry), body[:cut], 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := Download(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(fileOf(t, res.Path), body) || res.Resumed != int64(cut) || !res.Ranged || res.Bytes != int64(len(body)-cut) {
				t.Fatalf("%+v", res)
			}
			if r := h.ranges(); len(r) != 1 || r[0] != fmt.Sprintf("bytes=%d-", cut) {
				t.Fatalf("the server saw %q", r)
			}
		})
	}
}

// A partial that is wrong in its first bytes is never installed: the resume trusts nothing, because the
// hash covers every byte. The honest source is then asked again from the start, so the file
// that lands is right; a source whose own bytes are wrong still ends in a hash mismatch and a deletion.
func TestDownloadPartialWithWrongBytesIsRefused(t *testing.T) {
	for _, fam := range families {
		t.Run(fam, func(t *testing.T) {
			body := payload(100_000)
			bad := append([]byte(nil), body[:30_000]...)
			bad[5] ^= 0xff
			// The honest source is asked from the start and the file is right.
			cfg := dlCfg(t, entryFor(body), srv(t, fam, &honest{body: body}))
			if err := os.WriteFile(PartPath(cfg.Dir, cfg.Entry), bad, 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := Download(context.Background(), cfg)
			if err != nil || !bytes.Equal(fileOf(t, res.Path), body) {
				t.Fatalf("%+v %v", res, err)
			}
			// A source that serves wrong bytes itself is still refused, and nothing is kept.
			wrong := append([]byte(nil), body...)
			wrong[77_000] ^= 1
			cfg2 := dlCfg(t, entryFor(body), srv(t, fam, &honest{body: wrong}))
			if err := os.WriteFile(PartPath(cfg2.Dir, cfg2.Entry), bad, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err = Download(context.Background(), cfg2)
			wantCode(t, err, ErrDownload)
			if _, e := os.Stat(PartPath(cfg2.Dir, cfg2.Entry)); !os.IsNotExist(e) {
				t.Fatal("wrong bytes were kept")
			}
			if _, e := os.Stat(filepath.Join(cfg2.Dir, cfg2.Entry.File)); !os.IsNotExist(e) {
				t.Fatal("a file with wrong bytes was finished")
			}
		})
	}
}

func TestDownloadSourceIgnoresRange(t *testing.T) {
	for _, fam := range families {
		t.Run(fam, func(t *testing.T) {
			body := payload(120_000)
			var ranged atomic.Int32
			u := srv(t, fam, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Range") != "" {
					ranged.Add(1)
				}
				w.Header().Set("Content-Length", fmt.Sprint(len(body)))
				w.Write(body) // a 200 to whatever was asked
			}))
			cfg := dlCfg(t, entryFor(body), u)
			if err := os.WriteFile(PartPath(cfg.Dir, cfg.Entry), body[:50_000], 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := Download(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if ranged.Load() != 1 || res.Resumed != 0 || res.Ranged || !bytes.Equal(fileOf(t, res.Path), body) {
				t.Fatalf("ranged %d, %+v", ranged.Load(), res)
			}
		})
	}
}

func TestDownloadBadRanges(t *testing.T) {
	body := payload(100_000)
	e := entryFor(body)
	for _, tc := range []struct {
		name, header string
	}{
		{"starts elsewhere", "bytes 10-99999/100000"},
		{"ends early", "bytes 40000-90000/100000"},
		{"another total", "bytes 40000-99999/100001"},
		{"no total", "bytes 40000-99999/*"},
		{"not bytes", "items 40000-99999/100000"},
	} {
		for _, fam := range families {
			t.Run(tc.name+"/"+fam, func(t *testing.T) {
				u := srv(t, fam, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Range", tc.header)
					w.WriteHeader(http.StatusPartialContent)
					w.Write(body[40_000:])
				}))
				cfg := dlCfg(t, e, u)
				if err := os.WriteFile(PartPath(cfg.Dir, e), body[:40_000], 0o600); err != nil {
					t.Fatal(err)
				}
				_, err := Download(context.Background(), cfg)
				wantCode(t, err, ErrDownload)
				// What was there is still right and stays for the next source.
				if got := fileOf(t, PartPath(cfg.Dir, e)); !bytes.Equal(got, body[:40_000]) {
					t.Fatalf("the partial changed to %d bytes", len(got))
				}
			})
		}
	}
}

func TestDownloadMoreThanPromised(t *testing.T) {
	for _, fam := range families {
		t.Run(fam, func(t *testing.T) {
			body := payload(100_000)
			long := append(append([]byte(nil), body...), payload(5000)...)
			u := srv(t, fam, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Write(long) // chunked: no Content-Length to refuse up front
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
			}))
			cfg := dlCfg(t, entryFor(body), u)
			_, err := Download(context.Background(), cfg)
			wantCode(t, err, ErrDownload)
			if !strings.Contains(err.Error(), "more than") {
				t.Fatal(err)
			}
			if _, e := os.Stat(PartPath(cfg.Dir, cfg.Entry)); !os.IsNotExist(e) {
				t.Fatal("bytes from a source that sent too many were kept")
			}
			// And one that says so in its length is refused before a byte is read.
			u2 := srv(t, fam, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", fmt.Sprint(len(long)))
				w.Write(long)
			}))
			_, err = Download(context.Background(), dlCfg(t, entryFor(body), u2))
			wantCode(t, err, ErrDownload)
			if !strings.Contains(err.Error(), "says it is") {
				t.Fatalf("a long Content-Length was not refused up front: %v", err)
			}
		})
	}
}

func TestDownloadShortBodyIsKeptThenResumed(t *testing.T) {
	for _, fam := range families {
		t.Run(fam, func(t *testing.T) {
			body := payload(150_000)
			e := entryFor(body)
			cut := &cutter{body: body, cutAt: 60_000}
			u1 := srv(t, fam, cut)
			cfg := dlCfg(t, e, u1)
			_, err := Download(context.Background(), cfg)
			wantCode(t, err, ErrDownload)
			if got := fileOf(t, PartPath(cfg.Dir, e)); len(got) != 60_000 || !bytes.Equal(got, body[:60_000]) {
				t.Fatalf("kept %d bytes", len(got))
			}
			// A source that ends cleanly, chunked, short of the size is as short: kept, and an error.
			clean := srv(t, fam, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body[:20_000]) }))
			c2 := dlCfg(t, e, clean)
			_, err = Download(context.Background(), c2)
			wantCode(t, err, ErrDownload)
			if !strings.Contains(err.Error(), "of 150000 bytes") {
				t.Fatalf("a clean short end: %v", err)
			}
			// The honest source finishes it from there.
			h := &honest{body: body}
			cfg.Config.Sources = []string{srv(t, fam, h)}
			res, err := Download(context.Background(), cfg)
			if err != nil || res.Resumed != 60_000 || !bytes.Equal(fileOf(t, res.Path), body) {
				t.Fatalf("%+v %v", res, err)
			}
			if r := h.ranges(); len(r) != 1 || r[0] != "bytes=60000-" {
				t.Fatalf("%q", r)
			}
		})
	}
}

// cutter sends cutAt bytes of the file and drops the connection.
type cutter struct {
	body  []byte
	cutAt int
}

func (c *cutter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Length", fmt.Sprint(len(c.body)))
	w.Write(c.body[:c.cutAt])
	w.(http.Flusher).Flush()
	conn, _, _ := w.(http.Hijacker).Hijack()
	conn.Close()
}

func TestDownloadWrongBytesAndTheNextSource(t *testing.T) {
	for _, fam := range families {
		t.Run(fam, func(t *testing.T) {
			body := payload(90_000)
			wrong := append([]byte(nil), body...)
			wrong[44_444] ^= 1 // the same length, one byte changed
			bad := srv(t, fam, &honest{body: wrong})
			h := &honest{body: body}
			good := srv(t, fam, h)
			cfg := dlCfg(t, entryFor(body), bad)
			_, err := Download(context.Background(), cfg)
			wantCode(t, err, ErrDownload)
			if !strings.Contains(err.Error(), "hash to") {
				t.Fatal(err)
			}
			entries, _ := os.ReadDir(cfg.Dir)
			if len(entries) != 0 {
				t.Fatalf("left %d files after a hash mismatch", len(entries))
			}
			// With the honest source second, the first is passed over and the file lands.
			cfg.Config.Sources = []string{bad, good}
			res, err := Download(context.Background(), cfg)
			if err != nil || !bytes.Equal(fileOf(t, res.Path), body) || !strings.HasPrefix(res.Source, good[:len("http://")]) || !strings.Contains(res.Source, strings.TrimPrefix(good, "http://")) {
				t.Fatalf("%+v %v", res, err)
			}
		})
	}
}

func TestDownloadRefusesAnEntryThatCouldHurt(t *testing.T) {
	body := payload(1000)
	good := entryFor(body)
	for name, tc := range map[string]struct {
		mut  func(*Entry)
		want string
	}{
		"path in the name": {func(e *Entry) { e.File = "../../etc/x.fwi" }, "isn't a release file's name"},
		"slash":            {func(e *Entry) { e.File = "a/b.fwi" }, "isn't a release file's name"},
		"not a release":    {func(e *Entry) { e.File = "x.sh" }, "isn't a release file's name"},
		"no hash":          {func(e *Entry) { e.SHA256 = "" }, "no SHA-256"},
		"short hash":       {func(e *Entry) { e.SHA256 = "abcd" }, "no SHA-256"},
		"no size":          {func(e *Entry) { e.Size = 0 }, "size"},
		"huge size":        {func(e *Entry) { e.Size = 1 << 40 }, "size"},
	} {
		e := good
		tc.mut(&e)
		_, err := Download(context.Background(), dlCfg(t, e, "http://192.0.2.1/"))
		wantCode(t, err, ErrDownload)
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The unmodified entry is not refused for what it is: only for the address not answering.
	cfg := dlCfg(t, good, srv(t, "tcp4", &honest{body: body}))
	if _, err := Download(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
}

func TestDownloadStalledSourceIsGivenUp(t *testing.T) {
	for _, fam := range families {
		t.Run(fam, func(t *testing.T) {
			body := payload(100_000)
			release := make(chan struct{})
			u := srv(t, fam, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", fmt.Sprint(len(body)))
				w.Write(body[:20_000])
				w.(http.Flusher).Flush()
				<-release
			}))
			t.Cleanup(func() { close(release) })
			cfg := dlCfg(t, entryFor(body), u)
			cfg.Stall = 300 * time.Millisecond
			// The context bounds a Download that waits on for ever, so the failure is a test failure
			// and not a hang; a stall noticed takes 300ms, far under the 2s allowed.
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			start := time.Now()
			_, err := Download(ctx, cfg)
			if time.Since(start) > 2*time.Second {
				t.Fatalf("the stall was not noticed (%v)", err)
			}
			wantCode(t, err, ErrDownload)
			if got := fileOf(t, PartPath(cfg.Dir, cfg.Entry)); len(got) == 0 || !bytes.Equal(got, body[:len(got)]) {
				t.Fatalf("kept %d bytes", len(got))
			}
		})
	}
}

func TestDownloadCancelKeepsThePartial(t *testing.T) {
	body := payload(100_000)
	release := make(chan struct{})
	u := srv(t, "tcp4", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		w.Write(body[:30_000])
		w.(http.Flusher).Flush()
		<-release
	}))
	t.Cleanup(func() { close(release) })
	cfg := dlCfg(t, entryFor(body), u)
	ctx, cancel := context.WithCancel(context.Background())
	cfg.Progress = func(p Progress) {
		if p.Done >= 30_000 {
			cancel()
		}
	}
	// The progress callback fires at the start and about once a second, so cancel from a timer too.
	time.AfterFunc(300*time.Millisecond, cancel)
	_, err := Download(ctx, cfg)
	wantCode(t, err, ErrDownload)
	if got := fileOf(t, PartPath(cfg.Dir, cfg.Entry)); len(got) != 30_000 {
		t.Fatalf("kept %d bytes", len(got))
	}
}

// The rate: a fake clock and sleep, so the time asked for is exact and the test is fast. 1 MiB at
// 8 Mbit/s is one second (and a bit, for the bytes of a final read).
func TestDownloadRateIsHeld(t *testing.T) {
	for _, fam := range families {
		t.Run(fam, func(t *testing.T) {
			body := payload(1 << 20)
			u := srv(t, fam, &honest{body: body})
			slept := func(rate int64) time.Duration {
				cfg := dlCfg(t, entryFor(body), u)
				cfg.RateBps = rate
				var total time.Duration
				var now time.Time = time.Unix(1_800_000_000, 0)
				cfg.Now = func() time.Time { return now }
				cfg.Sleep = func(_ context.Context, d time.Duration) error { total += d; now = now.Add(d); return nil }
				if _, err := Download(context.Background(), cfg); err != nil {
					t.Fatal(err)
				}
				return total
			}
			if d := slept(8_000_000); d < 900*time.Millisecond || d > 1100*time.Millisecond {
				t.Fatalf("1 MiB at 8 Mbit/s waited %v, want about 1.05s", d)
			}
			if d := slept(16_000_000); d < 450*time.Millisecond || d > 600*time.Millisecond {
				t.Fatalf("at 16 Mbit/s waited %v, want about half", d)
			}
			// The control: no rate, no waiting.
			if d := slept(0); d != 0 {
				t.Fatalf("unlimited waited %v", d)
			}
		})
	}
}

// And once with the real clock, so the sleeping itself is exercised.
func TestDownloadRateInRealTime(t *testing.T) {
	body := payload(256 << 10)
	u := srv(t, "tcp4", &honest{body: body})
	run := func(rate int64) time.Duration {
		cfg := dlCfg(t, entryFor(body), u)
		cfg.RateBps = rate
		start := time.Now()
		if _, err := Download(context.Background(), cfg); err != nil {
			t.Fatal(err)
		}
		return time.Since(start)
	}
	slow, fast := run(2_000_000), run(0) // 256 KiB at 250 kB/s is about 1.05 s
	if slow < 900*time.Millisecond {
		t.Fatalf("limited run took %v", slow)
	}
	if fast > slow/2 {
		t.Fatalf("unlimited took %v, limited %v", fast, slow)
	}
}

// A redirect from https to plain http is refused, and one that stays on https goes through.
func TestDownloadRedirects(t *testing.T) {
	body := payload(50_000)
	plain := httptest.NewServer(&honest{body: body})
	t.Cleanup(plain.Close)
	tlsGood := httptest.NewTLSServer(&honest{body: body})
	t.Cleanup(tlsGood.Close)
	toPlain := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(toPlain.Close)
	toTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, tlsGood.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(toTLS.Close)
	pemOf := caPEM(tlsGood)
	run := func(src string) error {
		cfg := dlCfg(t, entryFor(body), src)
		cfg.Config.SourceCA = pemOf
		_, err := Download(context.Background(), cfg)
		return err
	}
	if err := run(toTLS.URL); err != nil {
		t.Fatalf("a redirect within https: %v", err)
	}
	err := run(toPlain.URL)
	wantCode(t, err, ErrDownload)
	if !strings.Contains(err.Error(), "https to plain http") {
		t.Fatal(err)
	}
}

// Through an HTTP proxy, with the source on the other family from the proxy.
func TestDownloadThroughAProxy(t *testing.T) {
	body := payload(70_000)
	for _, tc := range []struct{ proxyFam, srcFam string }{{"tcp4", "tcp6"}, {"tcp6", "tcp4"}, {"tcp4", "tcp4"}, {"tcp6", "tcp6"}} {
		t.Run(tc.proxyFam+"-"+tc.srcFam, func(t *testing.T) {
			var via atomic.Int32
			p := srv(t, tc.proxyFam, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !r.URL.IsAbs() {
					http.Error(w, "not a proxy request", 400)
					return
				}
				via.Add(1)
				resp, err := http.DefaultTransport.RoundTrip(r)
				if err != nil {
					http.Error(w, err.Error(), 502)
					return
				}
				defer resp.Body.Close()
				for k, v := range resp.Header {
					w.Header()[k] = v
				}
				w.WriteHeader(resp.StatusCode)
				io.Copy(w, resp.Body)
			}))
			src := srv(t, tc.srcFam, &honest{body: body})
			cfg := dlCfg(t, entryFor(body), src)
			cfg.Config.Proxy = p
			res, err := Download(context.Background(), cfg)
			if err != nil || via.Load() != 1 || !bytes.Equal(fileOf(t, res.Path), body) {
				t.Fatalf("%v, through the proxy %d times", err, via.Load())
			}
		})
	}
}

// A name with both families, the server on one only: the dial goes to the family that answers.
func TestDownloadByNameOnEitherFamilyAlone(t *testing.T) {
	body := payload(40_000)
	for _, fam := range families {
		t.Run(fam, func(t *testing.T) {
			u := srv(t, fam, &honest{body: body})
			_, port, _ := net.SplitHostPort(strings.TrimPrefix(u, "http://"))
			addrs, err := net.LookupHost("localhost")
			if err != nil || len(addrs) == 0 {
				t.Skip("no name for the loopback here")
			}
			have4, have6 := false, false
			for _, a := range addrs {
				if strings.Contains(a, ":") {
					have6 = true
				} else {
					have4 = true
				}
			}
			if !have4 || !have6 {
				t.Skip("localhost has only one family here: " + strings.Join(addrs, ","))
			}
			cfg := dlCfg(t, entryFor(body), "http://localhost:"+port)
			res, err := Download(context.Background(), cfg)
			if err != nil || !bytes.Equal(fileOf(t, res.Path), body) {
				t.Fatalf("the family that answers was not reached: %v", err)
			}
		})
	}
}

// Control for the one above: a source nobody answers on fails, with every address tried.
func TestDownloadNobodyAnswering(t *testing.T) {
	l, _ := net.Listen("tcp4", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	body := payload(1000)
	_, err := Download(context.Background(), dlCfg(t, entryFor(body), "http://"+addr))
	wantCode(t, err, ErrDownload)
}

func TestParseContentRange(t *testing.T) {
	s, e, tot, err := parseContentRange("bytes 5-9/20")
	if err != nil || s != 5 || e != 9 || tot != 20 {
		t.Fatal(s, e, tot, err)
	}
	for _, bad := range []string{"", "bytes", "bytes 5-9", "bytes 9-5/20", "bytes 5-20/20", "bytes -1-5/20", "bytes a-b/c", "bytes 5-9/*"} {
		if _, _, _, err := parseContentRange(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// A file:// source stands for a staged index and is allowed only beside the fetched set it names;
// anywhere else it is no source (a check never reads a path it was handed).
func TestFileSourceOnlyWithTheFetchedSet(t *testing.T) {
	dir := t.TempDir()
	idx := filepath.Join(dir, "index.json")
	os.WriteFile(idx, []byte("{}"), 0o600)
	os.WriteFile(idx+".minisig", []byte("sig"), 0o600)
	fd, src, err := ReadIndexFile(idx)
	if err != nil || src != "file:///index.json" || len(fd.Sources) != 1 || fd.Sources[0].URL != src {
		t.Fatalf("%v %v %+v", src, err, fd)
	}
	if _, _, err := (Config{Sources: []string{src}, Fetched: fd}).sources(); err != nil {
		t.Fatalf("beside its fetched set: %v", err)
	}
	if _, _, err := (Config{Sources: []string{src}}).sources(); err == nil {
		t.Fatal("a file source with no fetched set was accepted")
	}
	// A missing signature, and an oversize index.
	os.Remove(idx + ".minisig")
	if _, _, err := ReadIndexFile(idx); err == nil {
		t.Error("a missing signature was accepted")
	}
	os.WriteFile(idx+".minisig", []byte("sig"), 0o600)
	os.WriteFile(idx, make([]byte, MaxIndex+1), 0o600)
	if _, _, err := ReadIndexFile(idx); err == nil || !strings.Contains(err.Error(), "over") {
		t.Errorf("an oversize index: %v", err)
	}
}

// The stall timer ran through the rate limiter's own sleep, so at a low download-rate a
// source that was sending as fast as it was let to was cut off as stalled, and every try ended after one
// read. The wait below is longer than the stall allowed, and the source is never silent.
func TestDownloadLowRateIsNotAStall(t *testing.T) {
	for _, fam := range families {
		t.Run(fam, func(t *testing.T) {
			body := payload(100_000)
			u := srv(t, fam, &honest{body: body})
			cfg := dlCfg(t, entryFor(body), u)
			cfg.RateBps = 900_000 // about 112 kB/s: a 32 KiB read is paid for with about 0.3 s of waiting
			cfg.Stall = 100 * time.Millisecond
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if _, err := Download(ctx, cfg); err != nil {
				t.Fatalf("a download held to a low rate was cut off as stalled: %v", err)
			}
		})
	}
}

// A source that sends wrong bytes and drops the connection leaves a partial file, and the next
// source resumes from it. The honest source's file then fails its hash. It is now asked again from the
// start, so one bad mirror does not defeat the honest ones. The control is the honest source alone.
func TestDownloadAHonestSourceAfterABadOneThatDropped(t *testing.T) {
	for _, fam := range families {
		t.Run(fam, func(t *testing.T) {
			body := payload(90_000)
			wrong := append([]byte(nil), body...)
			for i := 0; i < 1000; i++ {
				wrong[i] ^= 0x5a
			}
			bad := srv(t, fam, &cutter{body: wrong, cutAt: 1000})
			h := &honest{body: body}
			good := srv(t, fam, h)
			// Control: the honest source on its own.
			alone := dlCfg(t, entryFor(body), good)
			if res, err := Download(context.Background(), alone); err != nil || !bytes.Equal(fileOf(t, res.Path), body) {
				t.Fatalf("control: %+v %v", res, err)
			}
			for try := 0; try < 3; try++ {
				cfg := dlCfg(t, entryFor(body), bad, good)
				res, err := Download(context.Background(), cfg)
				if err != nil || !bytes.Equal(fileOf(t, res.Path), body) {
					t.Fatalf("try %d: %+v %v", try, res, err)
				}
			}
		})
	}
}
