package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// handlerRT lets the web process talk to a handler in-process, as it would to the core's socket.
type handlerRT struct{ h http.Handler }

func (t handlerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	t.h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

// fakeCore is a stand-in for the core's web socket. It records what it was asked and answers from
// its fields. Its password check is a stand-in that counts, so a test can see whether one ran.
type fakeCore struct {
	mu        sync.Mutex
	logins    int
	loginReqs []LoginRequest
	good      map[string]string // name -> password
	sf        string
	seen      []*http.Request
	seenHdr   []http.Header
	mcpHdr    []http.Header // the headers of each request that reached the core's /mcp
	restBody  string
	restCode  int
	restType  string // the Content-Type the core gives a REST answer; none by default
	session   SessionView
	live      map[string]bool
	acme      map[string]string
	logouts   int
	reports   []Report
	busy      bool // the login check answers 503, as when its places are all taken
	full      bool // a good login is answered 409, as when the session table is full (A-4353)
}

func newFakeCore() *fakeCore {
	return &fakeCore{good: map[string]string{"admin": "right"}, live: map[string]bool{"tok1": true}, acme: map[string]string{"abc": "abc.keyauth"},
		restCode: 200, restBody: `{"ok":true}`,
		session: SessionView{User: "admin", Source: "192.0.2.10", CSRF: "csrf1", Started: time.Unix(1700000000, 0), Expires: time.Unix(1700040000, 0)}}
}

func (f *fakeCore) core() *Core { return &Core{RT: handlerRT{f}} }

func (f *fakeCore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.URL.Path == "/web/login":
		var lr LoginRequest
		json.NewDecoder(r.Body).Decode(&lr)
		f.logins++
		if f.busy {
			w.WriteHeader(503)
			return
		}
		f.loginReqs = append(f.loginReqs, lr)
		if pw, ok := f.good[lr.Name]; ok && pw == lr.Password && f.full {
			w.WriteHeader(409)
			return
		}
		if pw, ok := f.good[lr.Name]; ok && pw == lr.Password {
			json.NewEncoder(w).Encode(LoginResult{Token: "tok1", CSRF: "csrf1", SecondFactor: f.sf})
			return
		}
		w.WriteHeader(401)
	case r.URL.Path == "/web/logout":
		f.logouts++
		delete(f.live, r.Header.Get(HeaderToken))
	case r.URL.Path == "/web/session":
		if !f.live[r.Header.Get(HeaderToken)] {
			w.WriteHeader(401)
			return
		}
		v := f.session
		v.SecondFactor = f.sf
		json.NewEncoder(w).Encode(v)
	case strings.HasPrefix(r.URL.Path, "/web/acme/"):
		if resp, ok := f.acme[strings.TrimPrefix(r.URL.Path, "/web/acme/")]; ok {
			json.NewEncoder(w).Encode(map[string]string{"response": resp})
			return
		}
		w.WriteHeader(404)
	case r.URL.Path == "/web/report":
		var rep Report
		json.NewDecoder(r.Body).Decode(&rep)
		f.reports = append(f.reports, rep)
	case r.URL.Path == "/mcp":
		f.mcpHdr = append(f.mcpHdr, r.Header.Clone())
		if r.Header.Get(HeaderBearer) != "goodtoken" {
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(200)
	case strings.HasPrefix(r.URL.Path, "/rest/"):
		f.seen = append(f.seen, r)
		f.seenHdr = append(f.seenHdr, r.Header.Clone())
		if r.Header.Get(HeaderBearer) != "" && r.Header.Get(HeaderBearer) != "goodtoken" {
			w.Header().Set("WWW-Authenticate", "Bearer") // as the core's REST 401 does
			w.WriteHeader(401)
			return
		}
		if r.Header.Get(HeaderToken) != "" && !f.live[r.Header.Get(HeaderToken)] {
			w.WriteHeader(401)
			return
		}
		if f.restType != "" {
			w.Header().Set("Content-Type", f.restType)
		}
		w.WriteHeader(f.restCode)
		io.WriteString(w, f.restBody)
	default:
		w.WriteHeader(404)
	}
}

// testServer is a Server with the core faked and settings that allow 192.0.2.1 and fw.example.net.
func testServer(t *testing.T, mut func(*Settings)) (*Server, *fakeCore) {
	t.Helper()
	fc := newFakeCore()
	s := NewServer(fc.core(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	set := Settings{WebEnabled: true, Hosts: []string{"fw.example.net", "192.0.2.1", "2001:db8::1", "extra.example.net"}, Port: 8443, HTTPPort: 8080, HTTPRedirect: true,
		LoginRate: 3, BoxName: "fw"}
	if mut != nil {
		mut(&set)
	}
	s.Apply(set)
	return s, fc
}

// do runs one request through a handler as if from src.
func do(h http.Handler, method, target, host, src string, hdr map[string]string, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://"+host+target, strings.NewReader(body))
	r.Host = host
	r.RemoteAddr = src
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	if body != "" && r.Header.Get("Content-Type") == "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func cookieOf(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == CookieName {
			return c
		}
	}
	return nil
}

// testCert makes a self-signed certificate for a name and an address, and writes it to dir.
func testCert(t *testing.T, dir, name string, ips ...string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, ip := range ips {
		tpl.IPAddresses = append(tpl.IPAddresses, net.ParseIP(ip))
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	certFile, keyFile = filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile)
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	return
}

// downRT is a core that cannot be reached.
type downRT struct{}

func (downRT) RoundTrip(*http.Request) (*http.Response, error) { return nil, io.ErrClosedPipe }
