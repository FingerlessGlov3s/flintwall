package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"
)

// MCPPath is the one path the MCP endpoint answers on.
const MCPPath = "/mcp"

// Settings is what the core tells the web process to apply, in settings.json beside the certificate.
// It is read at start and again on SIGHUP, so a changed setting needs no restart (A-1531). Only a
// changed set of listeners does.
type Settings struct {
	WebEnabled bool `json:"web-enabled"`
	APIEnabled bool `json:"api-enabled"`
	// MCPEnabled serves the MCP endpoint at MCPPath on the API listener (A-5601).
	MCPEnabled bool `json:"mcp-enabled"`
	Port       int  `json:"port"`
	// APIPort is the API service's port, which can differ from Port.
	APIPort  int `json:"api-port"`
	HTTPPort int `json:"http-port"`
	// HTTPRedirect says the plain listener redirects and answers challenges.
	HTTPRedirect bool     `json:"http-redirect"`
	TLSVersion   string   `json:"tls-version"`
	TLSCiphers   []string `json:"tls-ciphers"`
	TLSCurves    []string `json:"tls-curves"`
	HSTS         bool     `json:"hsts"`
	HSTSMaxAge   int      `json:"hsts-max-age"`
	// Hosts is every name and address the Host check accepts: the core works it out from the identity,
	// the certificate, the listening addresses, the allowed zones and allowed-hosts.
	Hosts            []string `json:"hosts"`
	MaxConnections   int      `json:"max-connections"`
	PerSourceMax     int      `json:"per-source-max-connections"`
	LoginRate        int      `json:"login-rate"`
	IPv6Prefix       int      `json:"ipv6-prefix"`
	RequestLog       string   `json:"request-log"`
	LoginBanner      string   `json:"login-banner"`
	BoxName          string   `json:"box-name"`
	SessionLifetimeS int      `json:"session-lifetime"`
	// API is the API service's own values (A-1565). The top-level TLS, limit and log fields are the web
	// service's; a request to the API (a bearer token, /mcp, anything on an API-only socket) is held to
	// these, and an API-only socket's handshake to the API's TLS settings and certificate.
	API ServiceValues `json:"api"`
}

// ServiceValues are the values each service has its own of (A-1565): its TLS settings, its limits and its
// request log.
type ServiceValues struct {
	TLSVersion     string   `json:"tls-version"`
	TLSCiphers     []string `json:"tls-ciphers"`
	TLSCurves      []string `json:"tls-curves"`
	MaxConnections int      `json:"max-connections"`
	PerSourceMax   int      `json:"per-source-max-connections"`
	LoginRate      int      `json:"login-rate"`
	RequestLog     string   `json:"request-log"`
	// OwnCertificate says the API serves a certificate of its own (APICertFile, APIKeyFile) on its own
	// sockets, because its certificate differs from the web service's. Never on a shared socket, where one
	// handshake serves both and the commit makes the two agree (E-WEB-13).
	OwnCertificate bool `json:"own-certificate,omitempty"`
}

// Web is the web service's values, from the top-level fields.
func (s Settings) Web() ServiceValues {
	return ServiceValues{TLSVersion: s.TLSVersion, TLSCiphers: s.TLSCiphers, TLSCurves: s.TLSCurves, MaxConnections: s.MaxConnections,
		PerSourceMax: s.PerSourceMax, LoginRate: s.LoginRate, RequestLog: s.RequestLog}
}

// Values is a service's values: "api" is the API's, anything else the web service's.
func (s Settings) Values(svc string) ServiceValues {
	if svc == "api" {
		return s.API
	}
	return s.Web()
}

// Defaults fills what a settings file leaves unset with the catalogue's defaults, so a short file
// still gives a safe process. The API's values that a file leaves out are the web service's, as they were
// before each service had its own: the core always writes both.
func (s *Settings) Defaults() {
	s.webDefaults()
	a := &s.API
	if a.TLSVersion == "" {
		a.TLSVersion, a.TLSCiphers, a.TLSCurves = s.TLSVersion, s.TLSCiphers, s.TLSCurves
	}
	if a.MaxConnections == 0 {
		a.MaxConnections = s.MaxConnections
	}
	if a.PerSourceMax == 0 {
		a.PerSourceMax = s.PerSourceMax
	}
	if a.LoginRate == 0 {
		a.LoginRate = s.LoginRate
	}
	if a.RequestLog == "" {
		a.RequestLog = s.RequestLog
	}
}

func (s *Settings) webDefaults() {
	if s.Port == 0 {
		s.Port = 443
	}
	if s.HTTPPort == 0 {
		s.HTTPPort = 80
	}
	if s.TLSVersion == "" {
		s.TLSVersion = "1.2"
	}
	if s.MaxConnections == 0 {
		s.MaxConnections = 256
	}
	if s.PerSourceMax == 0 {
		s.PerSourceMax = 32
	}
	if s.LoginRate == 0 {
		s.LoginRate = 10
	}
	if s.IPv6Prefix == 0 {
		s.IPv6Prefix = 64
	}
	if s.RequestLog == "" {
		s.RequestLog = "refused"
	}
}

// LoginRequest is what the web process sends to be checked. The core, not this process, checks the
// password (A-1560).
type LoginRequest struct {
	Name     string `json:"name"`
	Password string `json:"password"`
	Source   string `json:"source"`
	Local    string `json:"local"`
}

// LoginResult is what the core gives back for a good login.
type LoginResult struct {
	Token        string `json:"token"`
	CSRF         string `json:"csrf"`
	SecondFactor string `json:"second-factor,omitempty"`
}

// SessionView is what the signed-in page shows about its session.
type SessionView struct {
	User         string    `json:"user"`
	Source       string    `json:"source"`
	Started      time.Time `json:"started"`
	Expires      time.Time `json:"expires"`
	CSRF         string    `json:"csrf"`
	SecondFactor string    `json:"second-factor,omitempty"`
}

// Report is what the process tells the core about itself: counters, and the certificate it serves
// or why it cannot.
type Report struct {
	Counters map[string]int64 `json:"counters"`
	// Services is each service's own refusals, over its login-rate and its connection limits (A-1565).
	Services  map[string]map[string]int64 `json:"services,omitempty"`
	Cert      *CertInfo                   `json:"certificate,omitempty"`
	CertError string                      `json:"certificate-error,omitempty"`
	// APICert and APICertError are the API's own certificate, while it serves one (A-1565).
	APICert      *CertInfo `json:"api-certificate,omitempty"`
	APICertError string    `json:"api-certificate-error,omitempty"`
	Listening    []string  `json:"listening,omitempty"`
}

// ErrLoginFailed is every refusal a login gets, whatever the reason: a wrong name, a wrong password,
// a lockout and a source outside allowed-from look the same to the client.
var ErrLoginFailed = errors.New("login failed")

// ErrSessionsFull is a login the core accepted the credentials of and refused only for a full session table (A-4353).
var ErrSessionsFull = errors.New("the web sessions are full")

// ErrBusy is returned when the core's password checks are all in use.
var ErrBusy = errors.New("busy")

// ErrCoreDown is returned when the core cannot be reached.
var ErrCoreDown = errors.New("the core is not answering")

// Core is the web process's connection to the core's web socket.
type Core struct {
	RT      http.RoundTripper
	Timeout time.Duration
}

// UnixCore dials the core's web socket.
func UnixCore(path string) *Core {
	return &Core{RT: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     time.Minute,
	}}
}

func (c *Core) do(ctx context.Context, method, path string, body any, hdr http.Header, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	to := c.Timeout
	if to == 0 {
		to = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://core"+path, rd)
	if err != nil {
		return 0, err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.RT.RoundTrip(req)
	if err != nil {
		return 0, ErrCoreDown
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if out != nil && resp.StatusCode/100 == 2 {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

// Login asks the core to check a login.
func (c *Core) Login(ctx context.Context, r LoginRequest) (*LoginResult, error) {
	var out LoginResult
	st, err := c.do(ctx, http.MethodPost, "/web/login", r, nil, &out)
	switch {
	case err != nil:
		return nil, err
	case st == http.StatusOK && out.Token != "":
		return &out, nil
	case st == http.StatusServiceUnavailable:
		return nil, ErrBusy
	case st == http.StatusConflict:
		return nil, ErrSessionsFull
	}
	return nil, ErrLoginFailed
}

// Logout ends a session.
func (c *Core) Logout(ctx context.Context, token string) error {
	h := http.Header{HeaderToken: {token}}
	_, err := c.do(ctx, http.MethodPost, "/web/logout", nil, h, nil)
	return err
}

// Session reads the session behind a token. ok is false if there is none.
func (c *Core) Session(ctx context.Context, token string) (*SessionView, bool, error) {
	var v SessionView
	h := http.Header{HeaderToken: {token}}
	st, err := c.do(ctx, http.MethodGet, "/web/session", nil, h, &v)
	if err != nil {
		return nil, false, err
	}
	return &v, st == http.StatusOK, nil
}

// ACME asks the core for the response to an http-01 challenge token.
func (c *Core) ACME(ctx context.Context, token string) (string, bool) {
	var out struct {
		Response string `json:"response"`
	}
	st, err := c.do(ctx, http.MethodGet, "/web/acme/"+url.PathEscape(token), nil, nil, &out)
	return out.Response, err == nil && st == http.StatusOK && out.Response != ""
}

// Report sends the process's state.
func (c *Core) Report(ctx context.Context, r Report) error {
	_, err := c.do(ctx, http.MethodPost, "/web/report", r, nil, nil)
	return err
}

// Proxy is a reverse proxy to the core for /rest/ requests. The caller has already removed what a
// client must not say and added what the process vouches for. Held requests, such as an attach,
// flush as they go.
func (c *Core) Proxy() *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = "core"
			pr.Out.Host = "core"
		},
		Transport:     c.RT,
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// A body over the limit stops the copy to the core: that is the client's refusal, not the core's silence.
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				bodyTooBig(w)
				return
			}
			http.Error(w, "the core is not answering: use SSH or the console", http.StatusServiceUnavailable)
		},
	}
}

// bodyTooBig answers a request body over the limit the way the core does (413, E-BODY-2), so a client
// reads the same refusal whether the web process or the core noticed first.
func bodyTooBig(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusRequestEntityTooLarge)
	io.WriteString(w, `{"type":"about:blank","title":"Request Entity Too Large","status":413,"errors":[{"severity":"error","code":"E-BODY-2","rule":"body-size","message":"the request body is more than 16 MiB: send a file in chunks"}]}`+"\n")
}

// Rest calls one of the core's own /rest/ endpoints for a session, as a page does for the second
// factor. It returns the status and the JSON object answered.
func (c *Core) Rest(ctx context.Context, token, csrf, source, method, path string, body any) (int, map[string]any) {
	h := http.Header{HeaderToken: {token}, HeaderCSRF: {csrf}, HeaderSource: {source}}
	var out map[string]any
	st, err := c.do(ctx, method, path, body, h, &out)
	if err != nil {
		return 0, nil
	}
	return st, out
}
