// Package web is the core's side of the web and API services (A-1531): it binds the listening
// sockets, one per address and family, writes the certificate and settings where the web process
// reads them, starts and supervises that process, and reports on it. The process itself is
// flintwall-web (internal/web), which holds no secret; this is the part that does.
package web

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/certificate"
	"flintwall.org/flintwall/internal/safefs"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/liveaddr"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/system"
	webproc "flintwall.org/flintwall/internal/web"
	"flintwall.org/flintwall/internal/web/tlsopts"
)

// Options says where things are and how to reach the outside world, so a test can stand in for each.
type Options struct {
	// Dir is the tmpfs the web process reads: cert.pem, key.pem and settings.json. 0700, flintweb's.
	Dir string
	// Binary is flintwall-web. Empty runs nothing, as in a build without the image.
	Binary string
	// Sock is the core's web socket, which the process dials.
	Sock string
	// UID and GID are the web process's account. Negative leaves files and the process as the core's
	// own, for tests that are not root.
	UID, GID int
	// AliasPrefixes is what a firewall alias holds now, as prefixes, so effective-prefixes shows the
	// prefixes in force and not an alias's name. Nil leaves the names as written.
	AliasPrefixes func(c *schema.Config, name string) []string
	// Secrets resolves the certificate's key, only as it is written for the process.
	Secrets interface {
		Get(ref string) ([]byte, error)
	}
	Log *slog.Logger
	Now func() time.Time
	// After is the supervisor's pause before a restart. Nil is time.After.
	After func(time.Duration) <-chan time.Time
	// Start starts the process. Nil runs Binary.
	Start func(ProcSpec) (Proc, error)
	// Listen binds a socket. Nil is net.Listen.
	Listen func(network, address string) (net.Listener, error)
	// InterfaceAddrs is an interface's addresses now, and HasAddr whether a literal address can be
	// bound now. Nil reads the kernel through sshd's own helpers, wired by the daemon.
	InterfaceAddrs func(name string) []netip.Addr
	HasAddr        func(netip.Addr) bool
	// LinkLocalAddrs is an interface's own link-local addresses now, without a zone, for the Host check
	// alone: a browser on a link-local-only network opens the interface by one of them (A-5470). Nil is none.
	LinkLocalAddrs func(name string) []netip.Addr
	// Sessions is the live web sessions.
	Sessions func() int
	// TokenRateLimited is the requests the core refused for the per-token request rate, all tokens (A-5711).
	// Nil leaves the api service's refused-token-rate out. SetTokenRateLimited sets it later, once the engine
	// that keeps it exists.
	TokenRateLimited func() int64
}

// SetTokenRateLimited gives the subsystem the count of requests refused for the per-token request rate.
func (s *Subsystem) SetTokenRateLimited(f func() int64) {
	s.mu.Lock()
	s.o.TokenRateLimited = f
	s.mu.Unlock()
}

// ProcSpec is a process to run.
type ProcSpec struct {
	Binary   string
	Env      []string
	Files    []*os.File // inherited from fd 3
	UID, GID int
}

// Proc is a running web process.
type Proc interface {
	PID() int
	// Reload asks it to read its settings and certificate again (SIGHUP).
	Reload() error
	Stop()
	Done() <-chan struct{}
}

// Listener is one socket wanted.
type Listener struct {
	Addr string `json:"addr"`
	Port int    `json:"port"`
	Kind string `json:"kind"` // https or redirect
	// APIOnly is a listener only the API service uses: a web session cookie is refused on it, so closing
	// the web service's port closes its sessions to a reach through the API's (SECUSER-13). A socket both
	// services share is not API-only.
	APIOnly bool `json:"api-only,omitempty"`
	// WebOnly is a listener only the web service uses: a bearer token is refused on it, so the API
	// service's port, zones and allowed-from are not bypassed through the web port. A socket both
	// services share is not web-only.
	WebOnly bool `json:"web-only,omitempty"`
}

func (l Listener) key() string {
	k := l.Kind + " " + net.JoinHostPort(l.Addr, strconv.Itoa(l.Port))
	if l.APIOnly {
		k += " api-only"
	}
	if l.WebOnly {
		k += " web-only"
	}
	return k
}

// socketKey is the socket's own key: the same address and port is one socket however it is used.
func (l Listener) socketKey() string { return l.Kind + " " + net.JoinHostPort(l.Addr, strconv.Itoa(l.Port)) }

func (l Listener) network() string {
	if a, err := netip.ParseAddr(l.Addr); err == nil && a.Is6() {
		return "tcp6"
	}
	return "tcp4"
}

// Desired is what the config asks for.
type Desired struct {
	Any       bool
	Listeners []Listener
	Settings  webproc.Settings
	Cert      string // the chain, PEM
	KeyRef    string // the key's secret reference
	CertName  string
	Services  map[string]*svc
	Alerts    []recon.Alert

	// APICert, APIKeyRef and APICertName are the API's own certificate, while it serves one on its own
	// sockets because its certificate differs from the web service's (Settings.API.OwnCertificate, A-1565).
	APICert, APIKeyRef, APICertName string
}

type svc struct {
	Name      string
	Enabled   bool
	Port      int
	Listen    []string
	Family    string
	Allowed   []string
	Zones     []string
	Listeners []Listener
	Absent    []string
	Nothing   bool
}

// Actual is what is there.
type Actual struct {
	Running   bool
	PID       int
	Listeners []string
	Files     map[string]string // file name -> SHA-256, of what the process would read
}

// Subsystem is the web and API services.
type Subsystem struct {
	o Options

	// startMu holds one start, restart or stop of the process at a time. A start takes the old process out and puts
	// the new one in with the bind and the start between, and two of them (the supervisor after a death, a pass
	// that finds the process gone, the restart action) inside that window each started a process on the same
	// sockets: the first was in nobody's hands, and went on listening after the service was turned off.
	startMu sync.Mutex

	mu        sync.Mutex
	socks     map[string]net.Listener // key -> bound socket, held across process restarts
	proc      Proc
	procKeys  []string // listener keys the running process was given
	retired   []Proc    // processes a restart told to stop, which a core stop also waits for
	started   time.Time
	downSince time.Time
	restarts  int
	backoff   time.Duration
	last      *Desired // the last applied, for the supervisor's restart
	startErr  string
	// sandbox is set when the process last ended because it could not hold itself down (webproc.ExitSandbox).
	sandbox string
	report    webproc.Report
	reportAt  time.Time
	closed    bool
	certErr   string
	custom    bool // Start was given: a test runs no real program
}

// New makes the subsystem.
func New(o Options) *Subsystem {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.After == nil {
		o.After = time.After
	}
	if o.Listen == nil {
		o.Listen = net.Listen
	}
	if o.InterfaceAddrs == nil {
		o.InterfaceAddrs = func(string) []netip.Addr { return nil }
	}
	if o.LinkLocalAddrs == nil {
		o.LinkLocalAddrs = func(string) []netip.Addr { return nil }
	}
	if o.HasAddr == nil {
		o.HasAddr = func(netip.Addr) bool { return true }
	}
	if o.Sessions == nil {
		o.Sessions = func() int { return 0 }
	}
	custom := o.Start != nil
	if o.Start == nil {
		o.Start = startProcess
	}
	return &Subsystem{o: o, custom: custom, socks: map[string]net.Listener{}, backoff: time.Second}
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "web" }

// DependsOn implements recon.Subsystem: addresses first, to bind them, and the certificate.
func (s *Subsystem) DependsOn() []string { return []string{"addresses", "certificate"} }

func strs(v schema.Value) []string {
	var out []string
	for _, it := range v.Items() {
		out = append(out, it.Str())
	}
	return out
}

// listenAddrs turns listen-address into the addresses to bind, and names those a literal address
// the box cannot bind now (absent), as sshd does.
func (s *Subsystem) listenAddrs(items []string) (out []netip.Addr, absent []string) {
	for _, it := range items {
		if a, err := netip.ParseAddr(it); err == nil {
			a = a.Unmap()
			if s.o.HasAddr(a) {
				out = append(out, a)
			} else {
				absent = append(absent, it)
			}
			continue
		}
		out = append(out, s.o.InterfaceAddrs(it)...)
	}
	return out, absent
}

func familyOK(family string, a netip.Addr) bool {
	switch family {
	case "inet":
		return a.Is4()
	case "inet6":
		return a.Is6()
	}
	return true
}

func (s *Subsystem) service(e *schema.Effective, name, path string) *svc {
	rows := e.Rows(path)
	if len(rows) == 0 {
		return nil
	}
	r := rows[0]
	v := &svc{Name: name, Enabled: !r.Get("disabled").Bool(), Port: int(r.Get("port").Int()), Listen: strs(r.Get("listen-address")),
		Family: r.Get("address-family").Str(), Allowed: strs(r.Get("allowed-from"))}
	for _, z := range e.Rows(fwschema.ZonePath) {
		if z.Enabled() && fwschema.ZoneManages(z, name) {
			v.Zones = append(v.Zones, z.Get("name").Str())
		}
	}
	return v
}

// sockets are the addresses a service binds: the wildcards of each family wanted when listen-address
// is empty, and otherwise the addresses it names or follows. One socket a family, so each family is
// its own truth and V6ONLY holds.
func (s *Subsystem) sockets(v *svc) (addrs []netip.Addr) {
	if len(v.Listen) == 0 {
		if v.Family != "inet6" {
			addrs = append(addrs, netip.IPv4Unspecified())
		}
		if v.Family != "inet" {
			addrs = append(addrs, netip.IPv6Unspecified())
		}
		return addrs
	}
	got, absent := s.listenAddrs(v.Listen)
	v.Absent = absent
	for _, a := range got {
		if familyOK(v.Family, a) && !a.IsLinkLocalUnicast() && !slices.Contains(addrs, a) {
			addrs = append(addrs, a)
		}
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
	v.Nothing = len(addrs) == 0
	return addrs
}

// Desired implements recon.Subsystem.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	d := Desired{Services: map[string]*svc{}}
	if e.Registry == nil || e.Registry.Object(system.WebServicePath) == nil {
		return d, nil
	}
	web := s.service(e, "web", system.WebServicePath)
	var api *svc
	if e.Registry.Object(system.APIServicePath) != nil {
		api = s.service(e, "api", system.APIServicePath)
	}
	for _, v := range []*svc{web, api} {
		if v != nil {
			d.Services[v.Name] = v
		}
	}
	first := web // the service whose process-wide settings apply
	if !web.Enabled && api != nil && api.Enabled {
		first = api
	}
	d.Any = web.Enabled || api != nil && api.Enabled
	var seen = map[string]bool{}
	add := func(l Listener) {
		if !seen[l.key()] {
			seen[l.key()] = true
			d.Listeners = append(d.Listeners, l)
		}
	}
	// Which services use each socket, so a socket one service alone uses is marked, and one both use is not.
	users := map[string]map[string]bool{}
	for _, v := range []*svc{web, api} {
		if v == nil || !v.Enabled {
			continue
		}
		for _, a := range s.sockets(v) {
			k := Listener{Addr: a.String(), Port: v.Port, Kind: "https"}.key()
			if users[k] == nil {
				users[k] = map[string]bool{}
			}
			users[k][v.Name] = true
		}
	}
	for _, v := range []*svc{web, api} {
		if v == nil || !v.Enabled {
			continue
		}
		for _, a := range s.sockets(v) {
			l := Listener{Addr: a.String(), Port: v.Port, Kind: "https"}
			if u := users[l.key()]; len(u) == 1 {
				l.APIOnly = v.Name == "api"
				// With the API service off nothing takes a token anyway, so the mark would only restart the process.
				l.WebOnly = v.Name == "web" && api != nil && api.Enabled
			}
			v.Listeners = append(v.Listeners, l)
			add(l)
		}
	}
	rows := e.Rows(system.WebServicePath)
	r := rows[0]
	if web.Enabled && r.Get("http-redirect").Bool() {
		for _, a := range s.sockets(web) {
			add(Listener{Addr: a.String(), Port: int(r.Get("http-port").Int()), Kind: "redirect"})
		}
	}
	sort.Slice(d.Listeners, func(i, j int) bool { return d.Listeners[i].key() < d.Listeners[j].key() })
	d.Settings = s.settings(e, web, api, first)
	d.Cert, d.KeyRef, d.CertName = s.certificate(e, first)
	// The API's own certificate, when both are on, on separate ports, and its certificate is not the web
	// service's: each serves its own (A-1565). On a shared port one handshake serves both, and the commit makes
	// them agree (E-WEB-13).
	if web.Enabled && api != nil && api.Enabled && api.Port != web.Port {
		chain, ref, name := s.certificate(e, api)
		if chain != d.Cert || ref != d.KeyRef {
			d.Settings.API.OwnCertificate = true
			d.APICert, d.APIKeyRef, d.APICertName = chain, ref, name
		}
	}
	d.Alerts = alertsFor(d)
	return d, nil
}

// settings is the web process's settings. Each service has its own TLS settings, limits and request log
// (A-1565): the top-level fields are the service that is on (the web service's while it is), and API those
// of the API service. On a shared port the commit makes their certificate and TLS settings agree (E-WEB-13).
func (s *Subsystem) settings(e *schema.Effective, web, api, first *svc) webproc.Settings {
	path := system.WebServicePath
	if first == api {
		path = system.APIServicePath
	}
	r := e.Rows(path)[0]
	wr := e.Rows(system.WebServicePath)[0]
	ar := r
	if rows := e.Rows(system.APIServicePath); len(rows) > 0 {
		ar = rows[0]
	}
	set := webproc.Settings{
		WebEnabled: web.Enabled, APIEnabled: api != nil && api.Enabled,
		Port: web.Port, APIPort: apiPort(api), HTTPPort: int(wr.Get("http-port").Int()), HTTPRedirect: web.Enabled && wr.Get("http-redirect").Bool(),
		TLSVersion: r.Get("tls-version").Str(), TLSCiphers: strs(r.Get("tls-ciphers")), TLSCurves: strs(r.Get("tls-curves")),
		HSTS: web.Enabled && wr.Get("hsts").Bool(), MaxConnections: int(r.Get("max-connections").Int()),
		PerSourceMax: int(r.Get("per-source-max-connections").Int()), LoginRate: int(r.Get("login-rate").Int()),
		RequestLog: r.Get("request-log").Str(), SessionLifetimeS: 0,
		API: webproc.ServiceValues{TLSVersion: ar.Get("tls-version").Str(), TLSCiphers: strs(ar.Get("tls-ciphers")), TLSCurves: strs(ar.Get("tls-curves")),
			MaxConnections: int(ar.Get("max-connections").Int()), PerSourceMax: int(ar.Get("per-source-max-connections").Int()),
			LoginRate: int(ar.Get("login-rate").Int()), RequestLog: ar.Get("request-log").Str()},
	}
	// mcp is the api service's own setting, whichever service's row the shared limits came from.
	if ar := e.Rows(system.APIServicePath); len(ar) > 0 {
		set.MCPEnabled = set.APIEnabled && ar[0].Get("mcp").Bool()
	}
	if d, err := schema.ParseDuration(wr.Get("hsts-max-age").Str()); err == nil {
		set.HSTSMaxAge = int(d.Seconds())
	}
	if d, err := schema.ParseDuration(wr.Get("session-lifetime").Str()); err == nil {
		set.SessionLifetimeS = int(d.Seconds())
	}
	if us := e.Rows("/system/user/settings"); len(us) > 0 {
		set.IPv6Prefix = int(us[0].Get("lockout-ipv6-prefix").Int())
	}
	if id := e.Rows("/system/identity"); len(id) > 0 {
		set.BoxName = id[0].Get("name").Str()
	}
	if n := e.Rows("/system/note"); len(n) > 0 {
		set.LoginBanner = n[0].Get("login-banner").Str()
	}
	set.Hosts = s.hosts(e, web, api, strs(wr.Get("allowed-hosts")))
	return set
}

// hosts are the names and addresses the Host check accepts (A-1532): the box's own names, the
// certificate's, every address it listens on, every address on the interfaces of the zones that
// reach it (their link-local ones too, A-5470), loopback, and allowed-hosts.
func (s *Subsystem) hosts(e *schema.Effective, web, api *svc, extra []string) []string {
	set := map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true}
	add := func(h string) {
		if h = webproc.NormalizeHost(h); h != "" {
			set[h] = true
		}
	}
	if id := e.Rows("/system/identity"); len(id) > 0 {
		name := id[0].Get("name").Str()
		add(name)
		if dom := id[0].Get("domain").Str(); dom != "" && name != "" {
			add(name + "." + dom)
		}
	}
	for _, n := range extra {
		add(n)
	}
	ifaces := map[string]bool{}
	for _, v := range []*svc{web, api} {
		if v == nil || !v.Enabled {
			continue
		}
		for _, l := range v.Listeners {
			if a, err := netip.ParseAddr(l.Addr); err == nil && !a.IsUnspecified() {
				add(l.Addr)
			}
		}
		for _, z := range e.Rows(fwschema.ZonePath) {
			if z.Enabled() && fwschema.ZoneManages(z, v.Name) {
				for _, it := range z.Get("interfaces").Items() {
					ifaces[it.Str()] = true
				}
			}
		}
	}
	for name := range ifaces {
		for _, a := range s.o.InterfaceAddrs(name) {
			add(a.String())
		}
		// The interface's own link-local addresses, which a Host names with or without the client's zone
		// (A-5470). Only these: a link-local address the box does not hold is refused like any other.
		for _, a := range s.o.LinkLocalAddrs(name) {
			if a.IsLinkLocalUnicast() {
				add(a.WithZone("").String())
			}
		}
	}
	for name := range ifaces {
		for _, pr := range liveaddr.Prefixes(e, name) {
			add(pr.Addr().String())
		}
	}
	if m := e.Rows(system.MgmtCertPath); len(m) > 0 {
		for _, n := range certificate.MgmtNames(e, nil) {
			add(n)
		}
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// certificate resolves the certificate the services serve: management is the box CA's leaf, and
// anything else is a /system/certificate row with its key. Empty is no usable certificate.
func (s *Subsystem) certificate(e *schema.Effective, v *svc) (chain, keyRef, name string) {
	path := system.WebServicePath
	if v != nil && v.Name == "api" {
		path = system.APIServicePath
	}
	ref := e.Rows(path)[0].Get("certificate").Str()
	if ref == system.Management || ref == "" {
		if e.Registry.Object(system.MgmtCertPath) != nil {
			if m := e.Rows(system.MgmtCertPath); len(m) > 0 {
				return m[0].Get("certificate").Str(), m[0].Get("private-key").Str(), system.Management
			}
		}
		return "", "", system.Management
	}
	if r, ok := e.Row(system.CertPath, ref); ok && r.Enabled() && !r.Get("trusted").Bool() {
		return r.Get("certificate").Str(), r.Get("private-key").Str(), r.Get("name").Str()
	}
	return "", "", ref
}

// alertsFor are the conditions the config alone shows: a service with an address it can't bind,
// one that listens on nothing, and no certificate to serve.
func alertsFor(d Desired) []recon.Alert {
	var out []recon.Alert
	for _, name := range []string{"web", "api"} {
		v := d.Services[name]
		if v == nil || !v.Enabled {
			continue
		}
		if len(v.Absent) > 0 {
			out = append(out, kindAlert(name, "listen-address-absent", "listen-address names "+strings.Join(v.Absent, ", ")+", which is not on the box"))
		}
		if v.Nothing {
			out = append(out, kindAlert(name, "listen-nothing", "listen-address names nothing the box can bind now, so the "+name+" service listens on nothing"))
		}
	}
	if d.Any && d.Cert == "" {
		out = append(out, kindAlert("web", "certificate-unusable", "there is no certificate to serve, so nothing is served: the certificate setting names none the box has"))
	}
	if d.Settings.API.OwnCertificate && d.APICert == "" {
		out = append(out, kindAlert("api", "certificate-unusable", "the api service's certificate names none the box has, so its own sockets complete no handshake"))
	}
	return out
}

// kindAlert is an alert of one of the services' kinds. The kinds are written out so the list of
// alarms can be checked against the code.
func kindAlert(svc, what, detail string) recon.Alert {
	switch svc + "-" + what {
	case "web-listen-address-absent":
		return recon.Alert{Kind: "web-listen-address-absent", Detail: detail}
	case "web-listen-nothing":
		return recon.Alert{Kind: "web-listen-nothing", Detail: detail}
	case "web-certificate-unusable":
		return recon.Alert{Kind: "web-certificate-unusable", Detail: detail}
	case "web-sandbox":
		return recon.Alert{Kind: "web-sandbox", Detail: detail}
	case "web-not-running":
		return recon.Alert{Kind: "web-not-running", Detail: detail}
	case "api-listen-address-absent":
		return recon.Alert{Kind: "api-listen-address-absent", Detail: detail}
	case "api-listen-nothing":
		return recon.Alert{Kind: "api-listen-nothing", Detail: detail}
	case "api-certificate-unusable":
		return recon.Alert{Kind: "api-certificate-unusable", Detail: detail}
	}
	return recon.Alert{Kind: "api-not-running", Detail: detail}
}

// Actual implements recon.Subsystem.
func (s *Subsystem) Actual(context.Context) (recon.State, error) {
	a := Actual{Files: map[string]string{}}
	s.mu.Lock()
	if s.proc != nil {
		select {
		case <-s.proc.Done():
		default:
			a.Running, a.PID = true, s.proc.PID()
			a.Listeners = append([]string(nil), s.procKeys...)
		}
	}
	s.mu.Unlock()
	for _, f := range []string{webproc.CertFile, webproc.KeyFile, webproc.SettingsFile, webproc.APICertFile} {
		// By safefs: the directory is the web account's, so a name there may be a link, a FIFO or
		// an endless file.
		if b, err := safefs.ReadFile(filepath.Join(s.o.Dir, f), maxWebFile); err == nil {
			sum := sha256.Sum256(b)
			a.Files[f] = hex.EncodeToString(sum[:])
		}
	}
	return a, nil
}

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// settingsJSON is the settings file's bytes.
func (d Desired) settingsJSON() []byte {
	b, _ := json.MarshalIndent(d.Settings, "", " ")
	return b
}

// Plan implements recon.Subsystem: stop when nothing is enabled or there is nothing to serve with; start
// or restart only when the set of sockets changed; and for anything else that changed, write the
// files and signal, which leaves open connections alone.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d, _ := desired.(Desired)
	a, _ := actual.(Actual)
	if !d.Any || d.Cert == "" {
		if a.Running || len(s.heldKeys()) > 0 {
			why := "neither service is enabled"
			if d.Any {
				why = "there is no certificate to serve, and nothing is served without one"
			}
			return []recon.Op{{Kind: "stop", Object: "flintwall-web", Detail: why, Impact: schema.Restart, Data: d}}
		}
		return nil
	}
	want := make([]string, len(d.Listeners))
	for i, l := range d.Listeners {
		want[i] = l.key()
	}
	var ops []recon.Op
	switch {
	case !a.Running:
		op := recon.Op{Kind: "start", Object: "flintwall-web", Detail: "listening on " + strings.Join(want, ", "), Impact: schema.Restart, Data: d}
		s.mu.Lock()
		first := s.started.IsZero()
		s.mu.Unlock()
		if first {
			// The process has not run since the core started: its first start is the core starting, not something
			// undone by hand. The first pass after the boot's restore logged it as drift.
			// A process gone after it ran is still drift.
			op.Follows = "the web service's first start since the core started"
		}
		ops = append(ops, op)
	case !slices.Equal(want, a.Listeners):
		ops = append(ops, recon.Op{Kind: "restart", Object: "flintwall-web", Detail: "the listeners changed: " + strings.Join(want, ", "), Impact: schema.Restart, Data: d})
	default:
		var changed []string
		if a.Files[webproc.SettingsFile] != hashOf(d.settingsJSON()) {
			changed = append(changed, "settings")
		}
		if a.Files[webproc.CertFile] != hashOf([]byte(d.Cert)) {
			changed = append(changed, "certificate")
		}
		if a.Files[webproc.APICertFile] != d.apiCertHash() {
			changed = append(changed, "the API's certificate")
		}
		if len(changed) > 0 {
			op := recon.Op{Kind: "reload", Object: "flintwall-web", Detail: strings.Join(changed, " and ") + " changed", Impact: schema.Live, Data: d}
			if s.filesAsLastWritten(a) {
				// The files are what the core last wrote: what moved is what the core gives the process, such as
				// the addresses it answers for once a lease or a late address comes in after the start, or a
				// renewed certificate. That follows the box, not something undone by hand (A-5492). Files that differ from what was written are still drift.
				op.Follows = "what the web service is given changed since its files were written, not the files"
			}
			ops = append(ops, op)
		}
	}
	return ops
}

// filesAsLastWritten says whether the settings and certificate files read are the ones the core last wrote
// (A-5492). Nothing written yet is no.
func (s *Subsystem) filesAsLastWritten(a Actual) bool {
	s.mu.Lock()
	last := s.last
	s.mu.Unlock()
	if last == nil {
		return false
	}
	return a.Files[webproc.SettingsFile] == hashOf(last.settingsJSON()) && a.Files[webproc.CertFile] == hashOf([]byte(last.Cert)) &&
		a.Files[webproc.APICertFile] == last.apiCertHash()
}

// apiCertHash is the hash of the API's own certificate file as it should be: none while the API has none.
func (d Desired) apiCertHash() string {
	if !d.Settings.API.OwnCertificate || d.APICert == "" {
		return ""
	}
	return hashOf([]byte(d.APICert))
}

// Check implements recon.Subsystem.
func (s *Subsystem) Check(context.Context, []recon.Op) error { return nil }

func (s *Subsystem) heldKeys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for k := range s.socks {
		out = append(out, k)
	}
	return out
}

// Apply implements recon.Subsystem.
func (s *Subsystem) Apply(ctx context.Context, ops []recon.Op) error {
	var errs []error
	for _, op := range ops {
		d := op.Data.(Desired)
		var err error
		switch op.Kind {
		case "stop":
			s.stop()
		case "start", "restart":
			err = s.startWith(d)
		case "reload":
			err = s.reload(d)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("web %s: %w", op.Kind, err))
		}
	}
	return errors.Join(errs...)
}

// maxWebFile bounds what the core reads back from the web process's directory: a certificate chain,
// a key or the settings are far under it, and the process that owns the directory could put anything
// there.
const maxWebFile = 1 << 20

// writeFile puts a file in the web process's directory through safefs: the directory is the web
// account's, so a link planted at the name is replaced and never followed, the owner and mode are set
// on the open descriptor, and nothing is chmodded by path.
func (s *Subsystem) writeFile(name string, data []byte) error {
	uid, gid := -1, -1
	if s.o.UID >= 0 {
		uid, gid = s.o.UID, s.o.GID
	}
	if err := safefs.MkdirOwned(s.o.Dir, 0o700, uid, gid); err != nil {
		return err
	}
	return safefs.WriteFile(filepath.Join(s.o.Dir, name), data, 0o400, uid, gid)
}

// writeFiles puts the certificate, key and settings where the process reads them. The key is read
// from the secret store here and goes nowhere else.
func (s *Subsystem) writeFiles(d Desired) error {
	if s.o.Secrets == nil {
		return errors.New("no secret store to read the certificate's key from")
	}
	key, err := s.o.Secrets.Get(d.KeyRef)
	if err != nil {
		return fmt.Errorf("the certificate's key: %w", err)
	}
	defer clear(key)
	if err := s.writeFile(webproc.KeyFile, key); err != nil {
		return err
	}
	if err := s.writeFile(webproc.CertFile, []byte(d.Cert)); err != nil {
		return err
	}
	if err := s.writeAPICert(d); err != nil {
		return err
	}
	return s.writeFile(webproc.SettingsFile, d.settingsJSON())
}

// writeAPICert puts the API's own certificate and key beside the web service's while it has one, and
// removes them while it has none, so no key is left where the process can read it for nothing (A-1565).
func (s *Subsystem) writeAPICert(d Desired) error {
	if !d.Settings.API.OwnCertificate || d.APICert == "" {
		for _, f := range []string{webproc.APIKeyFile, webproc.APICertFile} {
			if err := os.Remove(filepath.Join(s.o.Dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		return nil
	}
	key, err := s.o.Secrets.Get(d.APIKeyRef)
	if err != nil {
		return fmt.Errorf("the api service's certificate key: %w", err)
	}
	defer clear(key)
	if err := s.writeFile(webproc.APIKeyFile, key); err != nil {
		return err
	}
	return s.writeFile(webproc.APICertFile, []byte(d.APICert))
}

// bind opens the sockets wanted that are not yet open, and closes those no longer wanted. A socket
// that cannot be bound is left out and named, and the rest are served.
func (s *Subsystem) bind(d Desired) (keys []string, files []*os.File, specs []webproc.ListenerSpec, failed []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	want := map[string]bool{}
	for _, l := range d.Listeners {
		want[l.socketKey()] = true
	}
	for k, l := range s.socks {
		if !want[k] {
			l.Close()
			delete(s.socks, k)
		}
	}
	fd := 3
	for _, l := range d.Listeners {
		k := l.socketKey()
		sock, ok := s.socks[k]
		if !ok {
			var err error
			sock, err = s.o.Listen(l.network(), net.JoinHostPort(l.Addr, strconv.Itoa(l.Port)))
			if err != nil {
				failed = append(failed, k+": "+err.Error())
				continue
			}
			s.socks[k] = sock
		}
		tl, ok := sock.(*net.TCPListener)
		if !ok {
			failed = append(failed, k+": not a TCP socket")
			continue
		}
		f, err := tl.File()
		if err != nil {
			failed = append(failed, k+": "+err.Error())
			continue
		}
		files = append(files, f)
		specs = append(specs, webproc.ListenerSpec{FD: fd, Addr: l.Addr, Port: l.Port, Kind: l.Kind, APIOnly: l.APIOnly, WebOnly: l.WebOnly})
		// The process is recorded under the listener's own key, API-only mark included: the plan compares it
		// with the desired listeners' keys, and a key without the mark is a change on every pass, a restart
		// of the process every two seconds.
		keys = append(keys, l.key())
		fd++
	}
	return keys, files, specs, failed
}

// startWith writes the files, binds the sockets and starts (or restarts) the process.
func (s *Subsystem) startWith(d Desired) error {
	s.startMu.Lock()
	defer s.startMu.Unlock()
	if s.o.Binary == "" && !s.custom {
		return errors.New("no flintwall-web program is installed")
	}
	if err := s.writeFiles(d); err != nil {
		s.mu.Lock()
		s.certErr = err.Error()
		s.mu.Unlock()
		return err
	}
	s.mu.Lock()
	s.certErr = ""
	old := s.proc
	s.proc = nil
	s.mu.Unlock()
	if old != nil {
		old.Stop()
		s.retire(old)
	}
	keys, files, specs, failed := s.bind(d)
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	if len(specs) == 0 {
		s.mu.Lock()
		s.startErr = "no socket could be bound: " + strings.Join(failed, "; ")
		s.mu.Unlock()
		if len(d.Listeners) == 0 {
			return nil
		}
		return errors.New(s.startErr)
	}
	manifest, _ := json.Marshal(specs)
	p, err := s.o.Start(ProcSpec{Binary: s.o.Binary, Files: files, UID: s.o.UID, GID: s.o.GID,
		Env: []string{"FLINTWALL_WEB_LISTENERS=" + string(manifest), "FLINTWALL_WEB_DIR=" + s.o.Dir, "FLINTWALL_WEB_SOCK=" + s.o.Sock}})
	if err != nil {
		s.mu.Lock()
		s.startErr = err.Error()
		if s.downSince.IsZero() {
			s.downSince = s.o.Now()
		}
		s.mu.Unlock()
		return err
	}
	s.mu.Lock()
	s.proc, s.procKeys, s.started, s.startErr, s.downSince = p, keys, s.o.Now(), "", time.Time{}
	dd := d
	s.last = &dd
	s.mu.Unlock()
	if len(failed) > 0 {
		s.o.Log.Warn("web: some sockets could not be bound", "failed", failed)
	}
	go s.watch(p)
	return nil
}

// watch restarts the process when it exits, after a pause that doubles from a second to a minute and
// starts over once a run lasts a minute. Sessions are the core's, so a restart logs nobody out. It
// never gives up while the service is on, and ends when the process is replaced, or stopped.
func (s *Subsystem) watch(p Proc) {
	<-p.Done()
	if ec, ok := p.(interface{ ExitCode() int }); ok && ec.ExitCode() == webproc.ExitSandbox {
		s.mu.Lock()
		s.sandbox = "flintwall-web could not hold itself down (seccomp and Landlock), so it did not start: the kernel is older than the web process needs, or refused it. The web service and API are off until it can"
		s.mu.Unlock()
	}
	for {
		s.mu.Lock()
		if s.closed || s.last == nil || (s.proc != nil && s.proc != p) {
			s.mu.Unlock()
			return
		}
		if s.o.Now().Sub(s.started) > time.Minute {
			s.backoff = time.Second
			s.sandbox = ""
		}
		wait := s.backoff
		s.backoff = min(s.backoff*2, time.Minute)
		if s.downSince.IsZero() {
			s.downSince = s.o.Now()
		}
		s.restarts++
		s.mu.Unlock()
		<-s.o.After(wait)
		s.mu.Lock()
		if s.closed || s.last == nil || (s.proc != nil && s.proc != p) {
			s.mu.Unlock()
			return
		}
		d := *s.last
		s.mu.Unlock()
		err := s.startWith(d)
		if err == nil {
			return
		}
		s.o.Log.Error("web: restart failed", "error", err)
	}
}

func (s *Subsystem) reload(d Desired) error {
	if err := s.writeFiles(d); err != nil {
		s.mu.Lock()
		s.certErr = err.Error()
		s.mu.Unlock()
		return err
	}
	s.mu.Lock()
	p := s.proc
	s.certErr = ""
	dd := d
	s.last = &dd
	s.mu.Unlock()
	if p == nil {
		return errors.New("the web process is not running")
	}
	return p.Reload()
}

// retire remembers a process that was told to stop by a restart, so a core stop can wait for it too: it may still hold
// a listening socket after the restart has gone on to start its successor.
func (s *Subsystem) retire(p Proc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	live := s.retired[:0]
	for _, q := range s.retired {
		select {
		case <-q.Done():
		default:
			live = append(live, q)
		}
	}
	s.retired = append(live, p)
}

// stop ends the process and closes every socket: nothing is served. It returns the process it stopped, taken under the
// start lock, so a restart in flight has finished and the process returned is the one that was running.
func (s *Subsystem) stop() Proc {
	s.startMu.Lock()
	defer s.startMu.Unlock()
	s.mu.Lock()
	p := s.proc
	s.proc, s.procKeys, s.last, s.downSince = nil, nil, nil, time.Time{}
	for k, l := range s.socks {
		l.Close()
		delete(s.socks, k)
	}
	s.mu.Unlock()
	if p != nil {
		p.Stop()
	}
	return p
}

// Close stops the process and the supervisor.
func (s *Subsystem) Close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.stop()
}

// CloseAndWait is Close, waiting up to wait for the process to be gone: when the core stops, the web process and its
// listening sockets are gone before the core's stop returns, so nothing answers on the web port once the core has
// stopped (A-4354; OS test 13 read a listener there just after stopping the core). Pdeathsig remains for a crash.
func (s *Subsystem) CloseAndWait(wait time.Duration) bool {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	// The process to wait for is the one stop took under the start lock, not one seen before it: a restart in flight
	// when the core is told to stop has started a successor by then, and the one seen earlier is gone or none.
	p := s.stop()
	s.mu.Lock()
	wants := append([]Proc(nil), s.retired...)
	s.mu.Unlock()
	if p != nil {
		wants = append(wants, p)
	}
	deadline := time.After(wait)
	for _, q := range wants {
		select {
		case <-q.Done():
		case <-deadline:
			return false
		}
	}
	return true
}

// Verify implements recon.Subsystem.
func (s *Subsystem) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	d, _ := desired.(Desired)
	a, _ := s.Actual(ctx)
	act := a.(Actual)
	var out []recon.Drift
	if d.Any && d.Cert != "" && len(d.Listeners) > 0 && !act.Running && s.o.Binary != "" {
		out = append(out, recon.Drift{Object: "flintwall-web", Field: "running", Want: "yes", Got: "no"})
	}
	return out
}

// Report takes the web process's report.
func (s *Subsystem) Report(data json.RawMessage) {
	var r webproc.Report
	if json.Unmarshal(data, &r) != nil {
		return
	}
	s.mu.Lock()
	s.report, s.reportAt = r, s.o.Now()
	s.mu.Unlock()
}

// Alerts implements recon.Alerter.
func (s *Subsystem) Alerts(_ context.Context, st recon.State) []recon.Alert {
	d, ok := st.(Desired)
	if !ok {
		return nil
	}
	out := append([]recon.Alert(nil), d.Alerts...)
	if !d.Any {
		return out
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sandbox != "" {
		out = append(out, kindAlert("web", "sandbox", s.sandbox))
	}
	if d.Cert != "" && s.o.Binary != "" {
		if !s.downSince.IsZero() && s.o.Now().Sub(s.downSince) >= 10*time.Second {
			detail := "flintwall-web is not running, though a service is enabled"
			if s.startErr != "" {
				detail += ": its last start failed: " + s.startErr
			} else {
				detail += ": it restarts shortly"
			}
			out = append(out, kindAlert("web", "not-running", detail))
		}
		if s.certErr != "" {
			out = append(out, kindAlert("web", "certificate-unusable", "the certificate could not be put where the web process reads it: "+s.certErr))
		}
		if s.report.CertError != "" {
			out = append(out, kindAlert("web", "certificate-unusable", "the web process could not load the certificate and is serving the old one: "+s.report.CertError))
		}
		if d.Settings.API.OwnCertificate && s.report.APICertError != "" {
			out = append(out, kindAlert("api", "certificate-unusable", "the web process could not load the api service's own certificate, so it serves the one it had, or none: "+s.report.APICertError))
		}
	}
	return out
}

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string {
	return []string{system.WebServicePath, system.APIServicePath}
}

// certInfo parses the first certificate of a chain, for the status.
func certInfo(chain string) (names []string, fp, notAfter string) {
	blk, _ := pem.Decode([]byte(chain))
	if blk == nil {
		return nil, "", ""
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, "", ""
	}
	names = append(names, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	sum := sha256.Sum256(c.Raw)
	return names, hex.EncodeToString(sum[:]), c.NotAfter.UTC().Format(time.RFC3339)
}

// effectivePrefixes is allowed-from as prefixes: each alias's name is what it holds now. A list that would
// not fit the status field (4096) is shown as the names written, which the help says.
func (s *Subsystem) effectivePrefixes(c *schema.Config, from []string) []string {
	if s.o.AliasPrefixes == nil {
		return from
	}
	var out []string
	for _, it := range from {
		if _, err := netip.ParsePrefix(it); err == nil {
			out = append(out, it)
			continue
		}
		out = append(out, s.o.AliasPrefixes(c, it)...)
	}
	if len(out) > 4096 {
		return from
	}
	return out
}

func nonNilStrings(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// Status implements recon.StatusSource: what the kernel and the process really have.
func (s *Subsystem) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	name := "web"
	if row.Path() == system.APIServicePath {
		name = "api"
	}
	port := int(row.Get("port").Int())
	enabled := !row.Get("disabled").Bool()
	out := map[string]any{"state": "disabled", "listening-on": []string{}, "allowed-zones": []string{}, "effective-prefixes": []string{},
		"effective-ciphers": []string{}, "effective-curves": []string{},
		"urls": []string{}}
	if name == "web" {
		out["active-sessions"] = s.o.Sessions()
		out["effective-hosts"] = []string{}
	}
	var zones []string
	for _, z := range row.Effective().Rows(fwschema.ZonePath) {
		if z.Enabled() && fwschema.ZoneManages(z, name) {
			zones = append(zones, z.Get("name").Str())
		}
	}
	if zones != nil {
		out["allowed-zones"] = zones
	}
	if from := strs(row.Get("allowed-from")); len(from) > 0 {
		out["effective-prefixes"] = s.effectivePrefixes(row.Effective().Config, from)
	} else if len(zones) > 0 {
		out["effective-prefixes"] = []string{"the whole of " + strings.Join(zones, ", ")}
	}
	// What the TLS stack will really offer: Go's own defaults unless the setting narrows them.
	ciphers := strs(row.Get("tls-ciphers"))
	if len(ciphers) == 0 {
		ciphers = tlsopts.SuiteNames()
	}
	out["effective-ciphers"] = ciphers
	curves := strs(row.Get("tls-curves"))
	if len(curves) == 0 {
		curves = tlsopts.CurveNames()
	}
	out["effective-curves"] = curves
	if !enabled {
		return out, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	running := false
	if s.proc != nil {
		select {
		case <-s.proc.Done():
		default:
			running = true
		}
	}
	switch {
	case running:
		out["state"] = "running"
		if !s.started.IsZero() && s.o.Now().Sub(s.started) < 2*time.Second {
			out["state"] = "starting"
		}
	default:
		out["state"] = "failed"
	}
	var listening, urls []string
	for k := range s.socks {
		kind, hostport, _ := strings.Cut(k, " ")
		h, p, err := net.SplitHostPort(hostport)
		if err != nil || kind != "https" || p != strconv.Itoa(port) {
			continue
		}
		listening = append(listening, hostport)
		if a, err := netip.ParseAddr(h); err == nil && !a.IsUnspecified() {
			urls = append(urls, "https://"+hostport+"/")
		}
	}
	sort.Strings(listening)
	if s.last != nil {
		if hn := s.last.Settings.BoxName; hn != "" && running {
			u := "https://" + hn
			if port != 443 {
				u += ":" + strconv.Itoa(port)
			}
			urls = append(urls, u+"/")
		}
		if name == "web" {
			out["effective-hosts"] = s.last.Settings.Hosts
		}
		chain, cname := s.last.Cert, s.last.CertName
		if name == "api" && s.last.Settings.API.OwnCertificate {
			chain, cname = s.last.APICert, s.last.APICertName
		}
		names, fp, na := certInfo(chain)
		if fp != "" {
			out["certificate-name"], out["certificate-fingerprint"], out["certificate-names"] = cname, fp, nonNilStrings(names)
			out["certificate-expires-at"] = na
		}
		for k, v := range appliedValues(s.last, name) {
			out[k] = v
		}
	}
	sort.Strings(urls)
	if listening != nil {
		out["listening-on"] = listening
	}
	if len(urls) > 0 {
		out["urls"] = urls
	}
	// Each counter the process reported is a field of its own; none is said before it has reported.
	for k, n := range s.report.Counters {
		out["refused-"+k] = n
	}
	// The refusals the service's own limits made, where the process counts them apart (A-1565).
	for k, n := range s.report.Services[name] {
		out["refused-"+k] = n
	}
	if name == "api" && s.o.TokenRateLimited != nil {
		out["refused-token-rate"] = s.o.TokenRateLimited()
	}
	out["restarts"] = s.restarts
	if s.proc != nil {
		out["pid"], out["started-at"] = s.proc.PID(), s.started
		if s.o.UID >= 0 {
			out["uid"] = s.o.UID
		}
	}
	return out, nil
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string {
	return []string{system.WebServicePath, system.APIServicePath}
}

// Action implements recon.ActionSource: restart restarts the process, keeping sockets and sessions.
func (s *Subsystem) Action(ctx context.Context, path, name string, _ *schema.EffRow, _ string, _ map[string]any) (map[string]any, error) {
	if name != "restart" {
		return nil, recon.ErrNoAction
	}
	s.mu.Lock()
	d := s.last
	s.mu.Unlock()
	if d == nil {
		return nil, recon.Unavailable("E-WEB-11", "the web process is not running: enable a service first")
	}
	if err := s.startWith(*d); err != nil {
		return nil, err
	}
	return map[string]any{"restarted": true}, nil
}

// sharesWith is the other service when the two share their sockets (both on, on one port; E-WEB-5 makes
// their addresses agree), and "" otherwise.
func sharesWith(d *Desired, name string) string {
	other := "api"
	if name == "api" {
		other = "web"
	}
	a, b := d.Services[name], d.Services[other]
	if a != nil && b != nil && a.Enabled && b.Enabled && a.Port == b.Port {
		return other
	}
	return ""
}

// appliedValues are the values that hold a service's sockets and requests, as the web process was given them
// (A-1565): its own limits and log, the handshake's version, and on a socket both share, the larger limits
// taken at accept.
func appliedValues(d *Desired, name string) map[string]any {
	set := d.Settings
	// The API's are its own; the top-level ones are the web service's while it is on, which is when its status
	// gets this far.
	vals := set.Values(name)
	own := webproc.ServiceConnLimits(vals, set.IPv6Prefix)
	acc := own
	tls := vals.TLSVersion
	out := map[string]any{}
	if other := sharesWith(d, name); other != "" {
		o := webproc.ServiceConnLimits(set.Values(other), set.IPv6Prefix)
		acc = webproc.ConnLimits{Max: max(own.Max, o.Max), PerSource: max(own.PerSource, o.PerSource)}
		tls = set.TLSVersion // one handshake, the web service's settings, which the commit made the API's agree with
		out["shared-with"] = other
	}
	out["effective-tls-version"] = tls
	out["effective-max-connections"], out["effective-per-source-max-connections"] = own.Max, own.PerSource
	out["accept-max-connections"], out["accept-per-source-max-connections"] = acc.Max, acc.PerSource
	out["effective-login-rate"], out["effective-request-log"] = vals.LoginRate, vals.RequestLog
	return out
}

func apiPort(api *svc) int {
	if api == nil {
		return 0
	}
	return api.Port
}
