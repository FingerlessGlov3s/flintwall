package fetch

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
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

	"flintwall.org/flintwall/internal/update/index"
	"flintwall.org/flintwall/internal/update/sign"
	"flintwall.org/flintwall/internal/update/trust"
)

var t0 = time.Date(2026, 11, 7, 0, 0, 0, 0, time.UTC)

func rel(v, channel, severity string) index.Release {
	return index.Release{Version: v, Channel: channel, Arch: "x86_64", Counter: 1, Severity: severity, Alpine: "v3.24", Released: t0,
		File: "flintwall-" + v + "-x86_64.fwi", Size: 100, SHA256: strings.Repeat("a", 64)}
}

type signed struct {
	data []byte
	sig  string
}

func mk(t *testing.T, k sign.SecretKey, version int64, rs ...index.Release) signed {
	t.Helper()
	x := &index.Index{Format: index.Format, Version: version, Issued: t0, Expires: t0.Add(index.Lifetime), Releases: rs}
	data, err := x.Encode()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := index.Sign(data, x, k)
	if err != nil {
		t.Fatal(err)
	}
	return signed{data, sig}
}

func keys(t *testing.T) (sign.SecretKey, *trust.Set) {
	k, _ := sign.Generate()
	return k, trust.New([]trust.Key{{Public: k.Public(), Roles: []string{trust.RoleIndex}, Source: "image"}})
}

// mirror serves one signed index at /index.json, and records what the box sent.
type mirror struct {
	mu   sync.Mutex
	cur  signed
	hits atomic.Int32
	hdrs []http.Header
	srv  *httptest.Server
}

func (m *mirror) set(s signed) { m.mu.Lock(); m.cur = s; m.mu.Unlock() }

func (m *mirror) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.hits.Add(1)
		m.mu.Lock()
		cur := m.cur
		m.hdrs = append(m.hdrs, r.Header.Clone())
		m.mu.Unlock()
		switch r.URL.Path {
		case "/index.json":
			w.Write(cur.data)
		case "/index.json.minisig":
			io.WriteString(w, cur.sig)
		default:
			http.NotFound(w, r)
		}
	})
}

// start serves on the family given: tcp4 or tcp6. IPv6 is skipped where the host has none.
func start(t *testing.T, m *mirror, network string, tlsOn bool) string {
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
	m.srv = httptest.NewUnstartedServer(m.Handler())
	m.srv.Listener.Close()
	m.srv.Listener = l
	if tlsOn {
		m.srv.StartTLS()
	} else {
		m.srv.Start()
	}
	t.Cleanup(m.srv.Close)
	return m.srv.URL
}

func caPEM(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

// otherCA is a CA certificate that isn't the test servers' (httptest gives every server the same).
func otherCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func plainCfg(srcs ...string) Config { return Config{Sources: srcs, Timeout: 5 * time.Second} }

func settings() Settings {
	return Settings{Channel: "testing", Version: "1.0.0", Arch: "x86_64"}
}

func codeOf(r *Result) string { return r.Code }

var families = []string{"tcp4", "tcp6"}

// The control for everything below: a good index over each family is fetched, verified, kept and
// offered, and the request carries one fixed User-Agent and nothing else about the box.
func TestCheckOffersAndKeeps(t *testing.T) {
	for _, fam := range families {
		t.Run(fam, func(t *testing.T) {
			k, set := keys(t)
			m := &mirror{cur: mk(t, k, 5, rel("1.1.0", "testing", "security"), rel("0.9.0", "testing", "bugfix"))}
			u := start(t, m, fam, false)
			st := Store{Dir: t.TempDir()}
			r := Check(context.Background(), plainCfg(u), set, st, settings(), t0.Add(time.Hour), 14*24*time.Hour)
			if r.Code != "" || r.Err() != nil {
				t.Fatalf("%+v", r)
			}
			if len(r.Available) != 1 || r.Available[0].Version != "1.1.0" || r.Available[0].Status != "available" || r.Available[0].Urgency != index.Warning {
				t.Errorf("available: %+v", r.Available)
			}
			if r.Index == nil || r.Index.Version != 5 || r.Index.Expired {
				t.Errorf("index: %+v", r.Index)
			}
			if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "plain http") {
				t.Errorf("http should warn: %v", r.Warnings)
			}
			l, err := st.Load()
			if err != nil || l == nil || l.Version != 5 || !bytes.Equal(l.Data, m.cur.data) {
				t.Errorf("kept: %+v %v", l, err)
			}
			cr, _ := st.LoadCheck()
			if cr == nil || !cr.OK || cr.Version != 5 {
				t.Errorf("check record: %+v", cr)
			}
			for _, h := range m.hdrs {
				if h.Get("User-Agent") != UserAgent {
					t.Errorf("User-Agent %q", h.Get("User-Agent"))
				}
				for name := range h {
					switch http.CanonicalHeaderKey(name) {
					case "User-Agent", "Accept-Encoding", "Host", "Connection":
					default:
						t.Errorf("a header the box wasn't to send: %s", name)
					}
				}
			}
			ents, _ := os.ReadDir(st.Dir)
			for _, e := range ents {
				if strings.HasPrefix(e.Name(), ".tmp-") {
					t.Errorf("a temporary file left: %s", e.Name())
				}
			}
		})
	}
}

// Deny: an index whose version goes down is refused; the same or a newer one is accepted. Each
// family, since the kernel path differs.
func TestRollbackRefused(t *testing.T) {
	for _, fam := range families {
		t.Run(fam, func(t *testing.T) {
			k, set := keys(t)
			m := &mirror{cur: mk(t, k, 5, rel("1.1.0", "testing", "bugfix"))}
			u := start(t, m, fam, false)
			st := Store{Dir: t.TempDir()}
			now := t0.Add(time.Hour)
			run := func() *Result {
				return Check(context.Background(), plainCfg(u), set, st, settings(), now, 14*24*time.Hour)
			}
			if r := run(); r.Code != "" {
				t.Fatalf("v5: %+v", r)
			}
			m.set(mk(t, k, 4, rel("1.2.0", "testing", "bugfix")))
			r := run()
			if codeOf(r) != index.ErrOld || len(r.Available) != 0 {
				t.Errorf("v4 after v5 should be refused: %+v", r)
			}
			if l, _ := st.Load(); l.Version != 5 {
				t.Errorf("the kept version went down to %d", l.Version)
			}
			cr, _ := st.LoadCheck()
			if cr == nil || cr.OK || cr.Code != index.ErrOld {
				t.Errorf("the failed check should be recorded: %+v", cr)
			}
			// Controls: the same version again, then a newer one.
			m.set(mk(t, k, 5, rel("1.1.0", "testing", "bugfix")))
			// (same version, same contents: re-signing gives the same bytes)
			if r := run(); r.Code != "" {
				t.Errorf("v5 again: %+v", r)
			}
			m.set(mk(t, k, 6, rel("1.3.0", "testing", "bugfix")))
			if r := run(); r.Code != "" || len(r.Available) != 1 || r.Available[0].Version != "1.3.0" {
				t.Errorf("v6: %+v", r)
			}
			if l, _ := st.Load(); l.Version != 6 {
				t.Errorf("kept %d, want 6", l.Version)
			}
			// The same version with other contents is refused.
			m.set(mk(t, k, 6, rel("1.4.0", "testing", "bugfix")))
			if r := run(); codeOf(r) != index.ErrOld {
				t.Errorf("v6 with other contents: %+v", r)
			}
		})
	}
}

// Deny: an expired index is refused, nothing is offered, and it is still kept for rollback
// protection. Control: the same index a moment before its expiry offers.
func TestExpiredRefused(t *testing.T) {
	k, set := keys(t)
	m := &mirror{cur: mk(t, k, 5, rel("1.1.0", "testing", "security"))}
	u := start(t, m, "tcp4", false)
	st := Store{Dir: t.TempDir()}
	exp := t0.Add(index.Lifetime)
	r := Check(context.Background(), plainCfg(u), set, st, settings(), exp.Add(-time.Second), 14*24*time.Hour)
	if r.Code != "" || len(r.Available) != 1 || r.Index.Expired {
		t.Fatalf("control: %+v", r)
	}
	st2 := Store{Dir: t.TempDir()}
	r = Check(context.Background(), plainCfg(u), set, st2, settings(), exp, 14*24*time.Hour)
	if r.Code != ErrExpired || len(r.Available) != 0 || r.Index == nil || !r.Index.Expired || r.Err() == nil {
		t.Errorf("expired: %+v", r)
	}
	if l, _ := st2.Load(); l == nil || l.Version != 5 {
		t.Errorf("an expired index is still kept for the version: %+v", l)
	}
	if cr, _ := st2.LoadCheck(); cr == nil || cr.OK || cr.Code != ErrExpired {
		t.Errorf("check record: %+v", cr)
	}
	// An index issued in the future is flagged but not refused.
	r = Check(context.Background(), plainCfg(u), set, Store{Dir: t.TempDir()}, settings(), t0.Add(-48*time.Hour), 14*24*time.Hour)
	if r.Code != "" || !r.Index.FromFuture || len(r.Warnings) < 2 {
		t.Errorf("future: %+v", r)
	}
}

// Deny: a signature by a key the box doesn't trust, and a changed index, are refused. Control:
// the real pair passes.
func TestBadSignatureRefused(t *testing.T) {
	k, set := keys(t)
	other, _ := sign.Generate()
	good := mk(t, k, 5, rel("1.1.0", "testing", "bugfix"))
	m := &mirror{cur: good}
	u := start(t, m, "tcp4", false)
	run := func() *Result {
		return Check(context.Background(), plainCfg(u), set, Store{Dir: t.TempDir()}, settings(), t0.Add(time.Hour), 14*24*time.Hour)
	}
	if r := run(); r.Code != "" {
		t.Fatalf("control: %+v", r)
	}
	m.set(mk(t, other, 5, rel("1.1.0", "testing", "bugfix")))
	if r := run(); r.Code != index.ErrSig || len(r.Available) != 0 {
		t.Errorf("untrusted key: %+v", r)
	}
	// Good signature over other bytes: a mirror changing the index.
	tampered := signed{bytes.Replace(good.data, []byte("1.1.0"), []byte("1.9.0"), 1), good.sig}
	m.set(tampered)
	if r := run(); r.Code != index.ErrSig {
		t.Errorf("tampered: %+v", r)
	}
	m.set(signed{good.data, "not a signature"})
	if r := run(); r.Code != index.ErrSig {
		t.Errorf("garbage signature: %+v", r)
	}
	// The key trusted for images only may not sign the index.
	imgOnly := trust.New([]trust.Key{{Public: k.Public(), Roles: []string{trust.RoleImage}, Channels: []string{"testing"}, Source: "image"}})
	m.set(good)
	if r := Check(context.Background(), plainCfg(u), imgOnly, Store{Dir: t.TempDir()}, settings(), t0.Add(time.Hour), 14*24*time.Hour); r.Code != index.ErrSig {
		t.Errorf("wrong role: %+v", r)
	}
}

// Deny: an index over the cap is refused, not truncated. Control: the same index under the cap.
func TestOversizedRefused(t *testing.T) {
	k, set := keys(t)
	s := mk(t, k, 5, rel("1.1.0", "testing", "bugfix"))
	m := &mirror{cur: s}
	u := start(t, m, "tcp4", false)
	cfg := plainCfg(u)
	cfg.MaxBytes = int64(len(s.data))
	if r := Check(context.Background(), cfg, set, Store{Dir: t.TempDir()}, settings(), t0.Add(time.Hour), 14*24*time.Hour); r.Code != "" {
		t.Fatalf("at the cap: %+v", r)
	}
	cfg.MaxBytes = int64(len(s.data)) - 1
	r := Check(context.Background(), cfg, set, Store{Dir: t.TempDir()}, settings(), t0.Add(time.Hour), 14*24*time.Hour)
	if r.Code != ErrFetch || !strings.Contains(r.Error, "bytes") {
		t.Errorf("over the cap: %+v", r)
	}
	// A server that doesn't say its length and never stops is cut at the cap too.
	inf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		chunk := bytes.Repeat([]byte("x"), 4096)
		for i := 0; i < 1000; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer inf.Close()
	cfg = plainCfg(inf.URL)
	cfg.MaxBytes = 10000
	r = Check(context.Background(), cfg, set, Store{Dir: t.TempDir()}, settings(), t0.Add(time.Hour), 14*24*time.Hour)
	if r.Code != ErrFetch || !strings.Contains(r.Error, "over the 10000") {
		t.Errorf("endless body: %+v", r)
	}
}

// Several sources: the newest valid index wins whichever order they are in, and a source that is
// down, stale or forged doesn't hide it.
func TestSeveralSources(t *testing.T) {
	k, set := keys(t)
	other, _ := sign.Generate()
	old := &mirror{cur: mk(t, k, 3, rel("1.0.5", "testing", "bugfix"))}
	newer := &mirror{cur: mk(t, k, 5, rel("1.1.0", "testing", "security"))}
	forged := &mirror{cur: mk(t, other, 9, rel("9.9.9", "testing", "feature"))}
	uo, un, uf := start(t, old, "tcp4", false), start(t, newer, "tcp6", false), start(t, forged, "tcp4", false)
	dead := "http://127.0.0.1:1"
	now := t0.Add(time.Hour)
	for _, order := range [][]string{{uo, un}, {un, uo}, {dead, uf, uo, un}, {uf, un}} {
		st := Store{Dir: t.TempDir()}
		r := Check(context.Background(), plainCfg(order...), set, st, settings(), now, 14*24*time.Hour)
		if r.Code != "" || r.Index.Version != 5 || len(r.Available) != 1 || r.Available[0].Version != "1.1.0" {
			t.Errorf("%v: %+v", order, r)
		}
		if len(r.Sources) != len(order) {
			t.Errorf("each source is reported: %+v", r.Sources)
		}
	}
	// Control: only the stale source gives the stale index.
	r := Check(context.Background(), plainCfg(uo), set, Store{Dir: t.TempDir()}, settings(), now, 14*24*time.Hour)
	if r.Code != "" || r.Index.Version != 3 {
		t.Errorf("stale alone: %+v", r)
	}
	// After the newer was kept, the stale source alone is a rollback, and the newer one still wins beside it.
	st := Store{Dir: t.TempDir()}
	Check(context.Background(), plainCfg(un), set, st, settings(), now, 14*24*time.Hour)
	r = Check(context.Background(), plainCfg(uo), set, st, settings(), now, 14*24*time.Hour)
	if r.Code != index.ErrOld {
		t.Errorf("stale alone after v5: %+v", r)
	}
	r = Check(context.Background(), plainCfg(uo, un), set, st, settings(), now, 14*24*time.Hour)
	if r.Code != "" || r.Index.Version != 5 || r.Sources[0].Code != index.ErrOld || !r.Sources[1].OK {
		t.Errorf("stale first, newer second: %+v", r)
	}
	// All sources down: ErrFetch, and the kept record is untouched.
	r = Check(context.Background(), plainCfg(dead), set, st, settings(), now, 14*24*time.Hour)
	if r.Code != ErrFetch {
		t.Errorf("down: %+v", r)
	}
	if l, _ := st.Load(); l.Version != 5 {
		t.Errorf("kept: %+v", l)
	}
}

// source-ca: a private mirror's certificate must chain to it. Deny: no CA, and another CA.
// Control: its own CA.
func TestSourceCA(t *testing.T) {
	for _, fam := range families {
		t.Run(fam, func(t *testing.T) {
			k, set := keys(t)
			m := &mirror{cur: mk(t, k, 5, rel("1.1.0", "testing", "bugfix"))}
			u := start(t, m, fam, true)
			decoy := otherCA(t)
			now := t0.Add(time.Hour)
			run := func(ca []byte) *Result {
				c := plainCfg(u)
				c.SourceCA = ca
				return Check(context.Background(), c, set, Store{Dir: t.TempDir()}, settings(), now, 14*24*time.Hour)
			}
			if r := run(caPEM(m.srv)); r.Code != "" || len(r.Available) != 1 || len(r.Warnings) != 0 {
				t.Fatalf("its own CA: %+v", r)
			}
			if r := run(nil); r.Code != ErrFetch || !strings.Contains(r.Error, "certificate") {
				t.Errorf("no CA: %+v", r)
			}
			if r := run(decoy); r.Code != ErrFetch || !strings.Contains(r.Error, "certificate") {
				t.Errorf("another CA: %+v", r)
			}
			if r := run([]byte("not a pem")); r.Code != ErrConfig {
				t.Errorf("garbage CA: %+v", r)
			}
		})
	}
}

// connectProxy is a minimal CONNECT proxy that wants a password.
type connectProxy struct {
	user, pass string
	connects   atomic.Int32
	denied     atomic.Int32
	targets    []string
	mu         sync.Mutex
}

func (p *connectProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
		return
	}
	u, pw, ok := r.BasicAuth()
	if h := r.Header.Get("Proxy-Authorization"); h != "" && !ok {
		req := &http.Request{Header: http.Header{"Authorization": {h}}}
		u, pw, ok = req.BasicAuth()
	}
	if !ok || u != p.user || pw != p.pass {
		p.denied.Add(1)
		w.Header().Set("Proxy-Authenticate", `Basic realm="p"`)
		http.Error(w, "proxy auth", http.StatusProxyAuthRequired)
		return
	}
	p.connects.Add(1)
	p.mu.Lock()
	p.targets = append(p.targets, r.Host)
	p.mu.Unlock()
	up, err := net.Dial("tcp", r.Host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	hj := w.(http.Hijacker)
	c, _, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}
	io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
	go func() { io.Copy(up, c); up.Close() }()
	go func() { io.Copy(c, up); c.Close() }()
}

func TestProxy(t *testing.T) {
	for _, fam := range families {
		t.Run(fam, func(t *testing.T) {
			k, set := keys(t)
			m := &mirror{cur: mk(t, k, 5, rel("1.1.0", "testing", "bugfix"))}
			u := start(t, m, fam, true)
			p := &connectProxy{user: "box", pass: "s3cret-value"}
			ps := httptest.NewServer(p)
			defer ps.Close()
			now := t0.Add(time.Hour)
			run := func(proxy, pw string) *Result {
				c := plainCfg(u)
				c.SourceCA = caPEM(m.srv)
				c.Proxy, c.ProxyPassword = proxy, pw
				return Check(context.Background(), c, set, Store{Dir: t.TempDir()}, settings(), now, 14*24*time.Hour)
			}
			pu := strings.Replace(ps.URL, "http://", "http://box@", 1)
			// Deny: no password, a wrong one, and a proxy that isn't there.
			if r := run(pu, ""); r.Code != ErrFetch {
				t.Errorf("no password: %+v", r)
			}
			if r := run(pu, "wrong"); r.Code != ErrFetch || strings.Contains(r.Error, "wrong") {
				t.Errorf("wrong password: %+v", r)
			}
			if p.connects.Load() != 0 || p.denied.Load() == 0 {
				t.Errorf("the proxy should have denied and tunnelled nothing: %d %d", p.connects.Load(), p.denied.Load())
			}
			if r := run("http://127.0.0.1:1", "x"); r.Code != ErrFetch {
				t.Errorf("no proxy: %+v", r)
			}
			// Control: the right password goes through a CONNECT to the mirror, and the password
			// is in nothing the check prints.
			r := run(pu, "s3cret-value")
			if r.Code != "" || len(r.Available) != 1 {
				t.Fatalf("with the password: %+v", r)
			}
			if p.connects.Load() == 0 {
				t.Error("the fetch didn't go through the proxy")
			}
			p.mu.Lock()
			for _, tg := range p.targets {
				if tg != m.srv.Listener.Addr().String() {
					t.Errorf("CONNECT to %q, want %q", tg, m.srv.Listener.Addr())
				}
			}
			p.mu.Unlock()
			if strings.Contains(fmt.Sprintf("%+v", r), "s3cret-value") {
				t.Error("the password is in the result")
			}
			if r := run("ftp://x", ""); r.Code != ErrConfig {
				t.Errorf("a proxy that isn't http: %+v", r)
			}
		})
	}
}

func TestConfigAndChannel(t *testing.T) {
	k, set := keys(t)
	m := &mirror{cur: mk(t, k, 5, rel("1.1.0", "testing", "bugfix"))}
	u := start(t, m, "tcp4", false)
	now := t0.Add(time.Hour)
	run := func(c Config, s Settings) *Result {
		return Check(context.Background(), c, set, Store{Dir: t.TempDir()}, s, now, 14*24*time.Hour)
	}
	if r := run(plainCfg(u), settings()); r.Code != "" {
		t.Fatalf("control: %+v", r)
	}
	var nine []string
	for i := 0; i < 9; i++ {
		nine = append(nine, fmt.Sprintf("%s/m%d", u, i))
	}
	for name, c := range map[string]Config{
		"none": plainCfg(), "nine": plainCfg(nine...), "ftp": plainCfg("ftp://x/y"), "no host": plainCfg("https:///x"),
		"query": plainCfg(u + "?a=b"), "twice": plainCfg(u, u), "bare": plainCfg("example.invalid"),
	} {
		if r := run(c, settings()); r.Code != ErrConfig {
			t.Errorf("%s: %+v", name, r)
		}
	}
	eight := nine[:8]
	if r := run(plainCfg(eight...), settings()); r.Code == ErrConfig {
		t.Errorf("eight sources are allowed: %+v", r)
	}
	// Channel off fetches nothing.
	before := m.hits.Load()
	s := settings()
	s.Channel = "off"
	if r := run(plainCfg(u), s); r.Code != "" || len(r.Available) != 0 || m.hits.Load() != before {
		t.Errorf("off: %+v hits %d->%d", r, before, m.hits.Load())
	}
	s.Channel = "beta"
	if r := run(plainCfg(u), s); r.Code != ErrConfig {
		t.Errorf("beta: %+v", r)
	}
}

// Channel, skip, hold-below and the security floor decide what's offered, from an independent
// table. Controls are the unfiltered rows.
func TestOffersHonourSettings(t *testing.T) {
	k, set := keys(t)
	m := &mirror{cur: mk(t, k, 7,
		rel("1.1.0", "stable", "bugfix"), rel("1.2.0", "testing", "bugfix"), rel("1.3.0", "stable", "security"), rel("0.8.0", "stable", "bugfix"))}
	u := start(t, m, "tcp4", false)
	now := t0.Add(time.Hour)
	type row struct {
		name  string
		s     Settings
		want  string // version:status, comma-separated, newest first
		refus string
	}
	base := settings()
	with := func(f func(*Settings)) Settings { s := base; f(&s); return s }
	for _, c := range []row{
		{"testing sees both", base, "1.3.0:available,1.2.0:available,1.1.0:available", ""},
		{"stable only", with(func(s *Settings) { s.Channel = "stable" }), "1.3.0:available,1.1.0:available", ""},
		{"skip", with(func(s *Settings) { s.Skip = "1.2.0" }), "1.3.0:available,1.2.0:skipped,1.1.0:available", ""},
		{"hold below", with(func(s *Settings) { s.HoldBelow = "1.2.0" }), "1.3.0:held,1.2.0:held,1.1.0:available", ""},
		{"running newer", with(func(s *Settings) { s.Version = "1.2.0" }), "1.3.0:available", ""},
		{"other arch", with(func(s *Settings) { s.Arch = "aarch64" }), "", ""},
		{"floor above a release", with(func(s *Settings) { s.Version = "0.5.0"; s.Floor = "1.1.0" }), "1.3.0:available,1.2.0:available,1.1.0:available", "0.8.0"},
		{"floor at the running", with(func(s *Settings) { s.Floor = "1.0.0" }), "1.3.0:available,1.2.0:available,1.1.0:available", ""},
	} {
		r := Check(context.Background(), plainCfg(u), set, Store{Dir: t.TempDir()}, c.s, now, 14*24*time.Hour)
		if r.Code != "" {
			t.Errorf("%s: %+v", c.name, r)
			continue
		}
		var got []string
		for _, o := range r.Available {
			got = append(got, o.Version+":"+o.Status)
		}
		if strings.Join(got, ",") != c.want {
			t.Errorf("%s: got %v, want %s", c.name, got, c.want)
		}
		var ref []string
		for _, x := range r.Refused {
			if x.Code != "E-UPDATE-FLOOR" {
				t.Errorf("%s: %+v", c.name, x)
			}
			ref = append(ref, x.Version)
		}
		if strings.Join(ref, ",") != c.refus {
			t.Errorf("%s: refused %v, want %s", c.name, ref, c.refus)
		}
	}
}

// The kept record fails closed: a damaged one is an error, not none. Control: none is fine.
func TestStateFailsClosed(t *testing.T) {
	k, set := keys(t)
	m := &mirror{cur: mk(t, k, 5, rel("1.1.0", "testing", "bugfix"))}
	u := start(t, m, "tcp4", false)
	now := t0.Add(time.Hour)
	d := t.TempDir()
	st := Store{Dir: d}
	if r := Check(context.Background(), plainCfg(u), set, st, settings(), now, 14*24*time.Hour); r.Code != "" {
		t.Fatalf("control: %+v", r)
	}
	f := filepath.Join(d, lastFile)
	good, _ := os.ReadFile(f)
	for name, content := range map[string]string{"garbage": "{{", "empty": "", "version mismatch": strings.Replace(string(good), `"version": 5`, `"version": 9`, 1), "zero": `{"version":0}`} {
		os.WriteFile(f, []byte(content), 0o600)
		r := Check(context.Background(), plainCfg(u), set, st, settings(), now, 14*24*time.Hour)
		if r.Code != ErrState || len(r.Available) != 0 {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// The state can't be written: the check fails rather than offer on a protection it can't keep.
	blocker := filepath.Join(t.TempDir(), "file")
	os.WriteFile(blocker, []byte("x"), 0o600)
	r := Check(context.Background(), plainCfg(u), set, Store{Dir: filepath.Join(blocker, "sub")}, settings(), now, 14*24*time.Hour)
	if r.Code != ErrState {
		t.Errorf("unwritable: %+v", r)
	}
}

// A redirect from https to http is refused; control: https to https.
func TestRedirectDowngradeRefused(t *testing.T) {
	k, set := keys(t)
	m := &mirror{cur: mk(t, k, 5, rel("1.1.0", "testing", "bugfix"))}
	plain := start(t, m, "tcp4", false)
	sec := &mirror{cur: m.cur}
	secURL := start(t, sec, "tcp4", true)
	to := func(target string) *httptest.Server {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target+r.URL.Path, http.StatusFound)
		}))
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	down, same := to(plain), to(secURL)
	pool := append(caPEM(down), caPEM(sec.srv)...)
	now := t0.Add(time.Hour)
	c := plainCfg(same.URL)
	c.SourceCA = append(pool, caPEM(same)...)
	if r := Check(context.Background(), c, set, Store{Dir: t.TempDir()}, settings(), now, 14*24*time.Hour); r.Code != "" {
		t.Fatalf("https to https: %+v", r)
	}
	c = plainCfg(down.URL)
	c.SourceCA = append(pool, caPEM(down)...)
	if r := Check(context.Background(), c, set, Store{Dir: t.TempDir()}, settings(), now, 14*24*time.Hour); r.Code != ErrFetch || !strings.Contains(r.Error, "plain http") {
		t.Errorf("https to http: %+v", r)
	}
}

// A slow source is cut at the timeout and the next one is tried.
func TestTimeout(t *testing.T) {
	k, set := keys(t)
	m := &mirror{cur: mk(t, k, 5, rel("1.1.0", "testing", "bugfix"))}
	u := start(t, m, "tcp4", false)
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer slow.Close()
	defer close(release)
	c := plainCfg(slow.URL, u)
	c.Timeout = 300 * time.Millisecond
	start := time.Now()
	r := Check(context.Background(), c, set, Store{Dir: t.TempDir()}, settings(), t0.Add(time.Hour), 14*24*time.Hour)
	if r.Code != "" || r.Index.Version != 5 || r.Sources[0].OK || time.Since(start) > 5*time.Second {
		t.Errorf("%+v after %s", r, time.Since(start))
	}
}

// The check's record keeps what the last check that worked offered, across a failed one (the core
// raises a security release's alarm from it while the network is down), for the same channel only.
// Control: a good check replaces them. Each family.
func TestFailedCheckKeepsTheLastOffers(t *testing.T) {
	for _, fam := range families {
		t.Run(fam, func(t *testing.T) {
			k, set := keys(t)
			m := &mirror{cur: mk(t, k, 5, rel("1.1.0", "testing", "security"))}
			u := start(t, m, fam, false)
			st := Store{Dir: t.TempDir()}
			now := t0.Add(time.Hour)
			run := func(channel string) *Result {
				s := settings()
				s.Channel = channel
				return Check(context.Background(), plainCfg(u), set, st, s, now, 14*24*time.Hour)
			}
			if r := run("testing"); r.Code != "" {
				t.Fatalf("%+v", r)
			}
			cr, _ := st.LoadCheck()
			if cr == nil || !cr.OK || cr.Channel != "testing" || len(cr.Available) != 1 || cr.Available[0].Version != "1.1.0" {
				t.Fatalf("a good check's record: %+v", cr)
			}
			// A rollback is refused, and the record still knows 1.1.0, with the failure on top.
			m.set(mk(t, k, 4, rel("1.2.0", "testing", "bugfix")))
			if r := run("testing"); codeOf(r) != index.ErrOld {
				t.Fatalf("v4: %+v", r)
			}
			cr, _ = st.LoadCheck()
			if cr == nil || cr.OK || cr.Code != index.ErrOld || len(cr.Available) != 1 || cr.Available[0].Version != "1.1.0" {
				t.Errorf("after a failed check: %+v", cr)
			}
			// Another channel does not inherit them.
			if r := run("stable"); r.Code == "" {
				t.Fatalf("stable should fail here: %+v", r)
			}
			cr, _ = st.LoadCheck()
			if cr == nil || cr.Channel != "stable" || len(cr.Available) != 0 {
				t.Errorf("the other channel's record carries %+v", cr)
			}
			// Control: a good check replaces them.
			m.set(mk(t, k, 6, rel("1.3.0", "testing", "bugfix")))
			if r := run("testing"); r.Code != "" {
				t.Fatalf("v6: %+v", r)
			}
			cr, _ = st.LoadCheck()
			if cr == nil || !cr.OK || len(cr.Available) != 1 || cr.Available[0].Version != "1.3.0" {
				t.Errorf("after a good check: %+v", cr)
			}
			// An expired index offers nothing in the result, and the record keeps the earlier offers
			// with the expiry on top.
			late := t0.Add(30 * 24 * time.Hour)
			s := settings()
			r := Check(context.Background(), plainCfg(u), set, st, s, late, 14*24*time.Hour)
			if r.Code != ErrExpired || len(r.Available) != 0 {
				t.Fatalf("expired: %+v", r)
			}
			cr, _ = st.LoadCheck()
			if cr == nil || cr.OK || cr.Code != ErrExpired || len(cr.Available) != 1 {
				t.Errorf("expired record: %+v", cr)
			}
		})
	}
}
