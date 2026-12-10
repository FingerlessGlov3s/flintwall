package web

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ListenerSpec is one socket the core handed over: the file descriptor, the address it is bound to,
// and what it serves. The core binds, one socket per address and family, so this process needs no
// privilege to hold a low port (A-1531).
type ListenerSpec struct {
	FD   int    `json:"fd"`
	Addr string `json:"addr"`
	Port int    `json:"port"`
	Kind string `json:"kind"` // https or redirect
	// APIOnly marks a socket only the API service uses: it answers bearer requests and refuses a
	// session cookie (SECUSER-13). Left out, the socket serves both services.
	APIOnly bool `json:"api-only,omitempty"`
	// WebOnly marks a socket only the web service uses: a bearer token is refused on it, so the API
	// service's port, zones and allowed-from cannot be bypassed through the web port.
	WebOnly bool `json:"web-only,omitempty"`
}

// The constants of A-1533: the handshake and the headers get 10 seconds, an idle connection 2
// minutes, headers 64 KiB, a body 16 MiB, and HTTP/2 100 streams.
const (
	handshakeTimeout  = 10 * time.Second
	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 2 * time.Minute
	maxHeaderBytes    = 64 << 10
	maxBody           = 16 << 20
	maxStreams        = 100
)

// A request's body has bodyTimeout from its headers to arrive whole, and a response whose reader stops
// has writeStall to take the next write. They are variables so a test can shorten them. The
// routes that are held open, a watch, an attach, a stream, a relay and an upgrade, are not held to them.
var (
	// An HTTP/2 connection that has said nothing for h2PingAfter is pinged, and one that doesn't answer
	// within h2PingWait is closed, so a browser that went away without a word (a dropped network, a laptop
	// shut) ends its requests, and a tool run it was watching ends with them, as an SSH session's would
	// (A-4914). Variables so a test can shorten them.
	h2PingAfter = 30 * time.Second
	h2PingWait  = 15 * time.Second
	bodyTimeout = 2 * time.Minute
	writeStall  = 30 * time.Second
)

// perSourceShare is how many of the total connections one source may hold at most: a sixteenth, so the
// default 256 cannot be held by eight sources. per-source-max-connections can only lower it.
const perSourceShare = 16

// Files in the web directory, which is a tmpfs the core writes and only flintweb reads.
const (
	CertFile     = "cert.pem"
	KeyFile      = "key.pem"
	SettingsFile = "settings.json"
	// APICertFile and APIKeyFile are the API's own certificate and key, written only while it serves one of
	// its own on its own sockets (ServiceValues.OwnCertificate, A-1565).
	APICertFile = "api-cert.pem"
	APIKeyFile  = "api-key.pem"
)

// RunConfig is what Run needs.
type RunConfig struct {
	Listeners []ListenerSpec
	// Open turns a spec into a listener: the real one takes the inherited file, a test binds.
	Open func(ListenerSpec) (net.Listener, error)
	Dir  string // the tmpfs: cert.pem, key.pem and settings.json
	// DocsDir is where the docs site is (the image's DocsRoot); empty serves none.
	DocsDir  string
	Core     *Core
	Log      *slog.Logger
	ReportEv time.Duration
	// Reload is signalled for a SIGHUP.
	Reload <-chan struct{}
}

// Runner is a running web process.
type Runner struct {
	Server *Server
	Certs  *CertStore
	// APICerts is the API's own certificate, served on its own sockets while it has one (A-1565).
	APICerts *CertStore
	cfg      RunConfig
	tlsCfg   atomic.Pointer[tls.Config]
	// apiTLS is the handshake an API-only socket makes: the API service's own TLS settings and certificate.
	apiTLS     atomic.Pointer[tls.Config]
	certErr    atomic.Pointer[string]
	apiCertErr atomic.Pointer[string]
	mu         sync.Mutex
	listening  []string
}

// Reload reads the settings and the certificate again. A certificate that does not load, or whose
// key does not match, leaves the one being served and is reported; settings that do not parse leave
// the ones in force (don't disturb what didn't change).
func (r *Runner) Reload() error {
	var errs []string
	if data, err := os.ReadFile(filepath.Join(r.cfg.Dir, SettingsFile)); err != nil {
		errs = append(errs, "settings: "+err.Error())
	} else {
		var s Settings
		if err := json.Unmarshal(data, &s); err != nil {
			errs = append(errs, "settings: "+err.Error())
		} else {
			s.Defaults()
			apiStore := r.Certs
			if s.API.OwnCertificate {
				apiStore = r.APICerts
			}
			tc, err := NewTLSConfig(TLSOptions{Version: s.TLSVersion, Ciphers: s.TLSCiphers, Curves: s.TLSCurves}, r.Certs)
			var atc *tls.Config
			if err == nil {
				atc, err = NewTLSConfig(TLSOptions{Version: s.API.TLSVersion, Ciphers: s.API.TLSCiphers, Curves: s.API.TLSCurves}, apiStore)
			}
			if err != nil {
				errs = append(errs, "settings: "+err.Error())
			} else {
				r.tlsCfg.Store(tc)
				r.apiTLS.Store(atc)
				r.Server.Apply(s)
			}
		}
	}
	if err := r.Certs.Load(filepath.Join(r.cfg.Dir, CertFile), filepath.Join(r.cfg.Dir, KeyFile)); err != nil {
		msg := "certificate: " + err.Error()
		r.certErr.Store(&msg)
		errs = append(errs, msg)
	} else {
		r.certErr.Store(nil)
	}
	// The API's own pair, while it has one: a pair that does not load leaves the one served (none, the first
	// time, so its sockets complete no handshake: nothing is served without a certificate).
	r.apiCertErr.Store(nil)
	if r.Server.Settings().API.OwnCertificate {
		if err := r.APICerts.Load(filepath.Join(r.cfg.Dir, APICertFile), filepath.Join(r.cfg.Dir, APIKeyFile)); err != nil {
			msg := "the API's certificate: " + err.Error()
			r.apiCertErr.Store(&msg)
			errs = append(errs, msg)
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// handshakeLog counts the TLS handshake failures http.Server reports through its error log.
type handshakeLog struct {
	c   *Counters
	log *slog.Logger
}

func (h handshakeLog) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "TLS handshake error") {
		h.c.Handshake.Add(1)
	}
	return len(p), nil
}

// deadlineListener gives a new connection the handshake time. http.Server clears it once a request
// has begun (ConnState), so a connection that never finishes its handshake is closed.
type deadlineListener struct{ net.Listener }

func (l deadlineListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		c.SetDeadline(time.Now().Add(handshakeTimeout))
	}
	return c, err
}

// Run serves until ctx ends. A socket that cannot be opened is a fatal error, as the core opened it.
func Run(ctx context.Context, cfg RunConfig) (*Runner, error) {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.ReportEv == 0 {
		cfg.ReportEv = 10 * time.Second
	}
	r := &Runner{cfg: cfg, Certs: &CertStore{}, APICerts: &CertStore{}, Server: NewServer(cfg.Core, cfg.Log)}
	if cfg.DocsDir != "" {
		r.Server.Docs = OpenDocs(cfg.DocsDir)
	}
	// Safe until the first reload: nothing allowed, and a handshake finds no certificate.
	tc, _ := NewTLSConfig(TLSOptions{Version: "1.2"}, r.Certs)
	r.tlsCfg.Store(tc)
	r.apiTLS.Store(tc)
	if err := r.Reload(); err != nil {
		cfg.Log.Error("web: first load", "error", err)
	}
	var servers []*http.Server
	var wg sync.WaitGroup
	tables := map[string]*connTable{} // by service ("" for the sockets both share)
	for _, spec := range cfg.Listeners {
		l, err := cfg.Open(spec)
		if err != nil {
			return nil, fmt.Errorf("listener %s:%d: %w", spec.Addr, spec.Port, err)
		}
		r.mu.Lock()
		r.listening = append(r.listening, net.JoinHostPort(spec.Addr, fmt.Sprint(spec.Port))+" "+spec.Kind)
		r.mu.Unlock()
		srv := &http.Server{
			ReadHeaderTimeout: readHeaderTimeout,
			IdleTimeout:       idleTimeout,
			MaxHeaderBytes:    maxHeaderBytes,
			ErrorLog:          log.New(handshakeLog{r.Server.Counters, cfg.Log}, "", 0),
			HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: maxStreams, SendPingTimeout: h2PingAfter, PingTimeout: h2PingWait},
			ConnState: func(c net.Conn, st http.ConnState) {
				if st == http.StateActive {
					c.SetDeadline(time.Time{})
				}
			},
			// The connection's limiter, so a request on a socket both services share can be counted for its
			// own service (A-1565).
			ConnContext: func(ctx context.Context, c net.Conn) context.Context {
				if cl := connClaimer(c); cl != nil {
					return context.WithValue(ctx, claimKey{}, cl)
				}
				return ctx
			},
		}
		// Each socket is held to its own service's limits and handshake: an API-only socket to the API
		// service's, a web-only one to the web service's, and one both share to the larger limits of the two at
		// accept and to each request's own service after, with the one handshake the commit makes them agree
		// on (E-WEB-13, A-1565).
		svc, tlsFor := "", r.tlsCfg.Load
		switch {
		case spec.APIOnly:
			svc, tlsFor = "api", r.apiTLS.Load
		case spec.WebOnly, spec.Kind == "redirect":
			svc = "web"
		}
		limitSvc := svc
		if tables[svc] == nil {
			tables[svc] = newConnTable() // one count for the service's sockets, whatever their family
		}
		limited := sharedLimitListener(deadlineListener{l}, func() ConnLimits { return r.Server.ConnLimitsFor(limitSvc) }, r.Server.Counters, svc, tables[svc])
		switch spec.Kind {
		case "https":
			srv.Handler = guard(r.Server.httpsHandlerFor(spec.APIOnly, spec.WebOnly))
			l = TLSListener(limited, tlsFor)
		case "redirect":
			srv.Handler = guard(r.Server.Redirect())
			l = limited
		default:
			return nil, fmt.Errorf("listener kind %q", spec.Kind)
		}
		servers = append(servers, srv)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				cfg.Log.Error("web: serve", "error", err)
			}
		}()
	}
	go func() {
		t := time.NewTicker(cfg.ReportEv)
		defer t.Stop()
		for {
			r.report(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case <-cfg.Reload:
				if err := r.Reload(); err != nil {
					cfg.Log.Error("web: reload", "error", err)
				}
			}
		}
	}()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, s := range servers {
			if s.Shutdown(sctx) != nil {
				s.Close()
			}
		}
	}()
	return r, nil
}

func (r *Runner) report(ctx context.Context) {
	rep := Report{Counters: r.Server.Counters.Snapshot(), Services: r.Server.Counters.Services(), Cert: r.Certs.Info()}
	if e := r.certErr.Load(); e != nil {
		rep.CertError = *e
	}
	if r.Server.Settings().API.OwnCertificate {
		rep.APICert = r.APICerts.Info()
		if e := r.apiCertErr.Load(); e != nil {
			rep.APICertError = *e
		}
	}
	r.mu.Lock()
	rep.Listening = append([]string(nil), r.listening...)
	r.mu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_ = r.cfg.Core.Report(cctx, rep)
}

// heldOpen says a request is on a route that is held open by design: its response is not held to the
// write stall, and it is counted against its own, smaller, per-source number. It is decided from the
// route the request asks for and not from what the client says about it: a query of stream=1, an Upgrade
// header or a path ending in /watch means nothing on any other route, and a request with no credentials
// holds nothing open, as the core refuses it at once. The routes are the session's watch and
// attach, the shell's open, and an action asked to stream, all under /rest/.
func heldOpen(r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/rest/") {
		return false
	}
	if r.Header.Get("Authorization") == "" {
		if _, err := r.Cookie(CookieName); err != nil {
			return false
		}
	}
	segs := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/rest/"), "/"), "/")
	switch r.Method {
	case http.MethodGet:
		if socketRoute(r) != "" {
			return true
		}
		return len(segs) == 2 && segs[0] == "session" && (segs[1] == "watch" || segs[1] == "attach")
	case http.MethodPost:
		if len(segs) == 3 && segs[0] == "system" && segs[1] == "shell" && segs[2] == "open" {
			return true
		}
		return len(segs) >= 3 && segs[len(segs)-2] == "action" && r.URL.Query().Get("stream") == "1"
	}
	return false
}

// maxSessionSockets is how many event sockets, and how many terminals, one web session may hold open.
var maxSessionSockets = 4

// socketRoute is "events" or "terminal" for a request that asks for one of the interface's WebSockets with a
// session cookie, and "" for anything else. It is decided from the route and the method, and the upgrade
// the route needs: another route with an Upgrade header is nothing special.
func socketRoute(r *http.Request) string {
	if r.Method != http.MethodGet || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || r.Header.Get("Authorization") != "" {
		return ""
	}
	if c, err := r.Cookie(CookieName); err != nil || c.Value == "" {
		return ""
	}
	switch strings.Trim(r.URL.Path, "/") {
	case "rest/events":
		return "events"
	case "rest/terminal":
		return "terminal"
	}
	return ""
}

// guard caps a request's body and gives it its deadlines: the body has bodyTimeout from its headers,
// and each write of the response has writeStall, so a client that sends a body a byte at a time or never
// reads its answer does not hold a connection for ever. The body deadline is for every request that has
// a body, held open or not, as no held-open route takes a slow one; the write stall is for the rest. A
// request with no body is given no deadline to read, and one that is given one has it taken off when the
// handler returns as well as at the body's end, so a request that runs long is not cancelled by it.
func guard(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > maxBody {
			// Said at once, with no body read: the core is not asked.
			bodyTooBig(w)
			return
		}
		hasBody := r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		rc := http.NewResponseController(w)
		if hasBody && rc.SetReadDeadline(time.Now().Add(bodyTimeout)) == nil {
			r.Body = &clearingBody{ReadCloser: r.Body, clear: func() { rc.SetReadDeadline(time.Time{}) }}
			// A held-open route (the shell's upgrade takes the connection over) keeps no body deadline when its
			// handler returns. Any other request keeps it: if its body was not read to the end, the server's own
			// read of what is left of it, before it closes the request, runs under it. With it taken off that read
			// waits on a stalled client for as long as it likes (the lab saw 170 seconds held, not 120).
			if heldOpen(r) {
				defer rc.SetReadDeadline(time.Time{})
			}
		}
		if !heldOpen(r) {
			w = &stallWriter{ResponseWriter: w, rc: rc}
		}
		h.ServeHTTP(w, r)
	})
}

// clearingBody clears the read deadline when the body has been read to its end, so a connection that is
// kept for the next request is not cut off by it.
type clearingBody struct {
	io.ReadCloser
	clear func()
	once  sync.Once
}

func (b *clearingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.once.Do(b.clear)
	}
	return n, err
}

// stallWriter gives every write of a response writeStall to complete.
type stallWriter struct {
	http.ResponseWriter
	rc *http.ResponseController
}

func (w *stallWriter) Write(b []byte) (int, error) {
	w.rc.SetWriteDeadline(time.Now().Add(writeStall))
	return w.ResponseWriter.Write(b)
}

func (w *stallWriter) WriteHeader(c int) {
	w.rc.SetWriteDeadline(time.Now().Add(writeStall))
	w.ResponseWriter.WriteHeader(c)
}

func (w *stallWriter) Flush() { w.rc.Flush() }

func (w *stallWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// ExitSandbox is the exit status of a web process that could not hold itself down (seccomp and Landlock): the
// core reads it and raises the web-sandbox alarm, instead of the process serving unconfined.
const ExitSandbox = 78
