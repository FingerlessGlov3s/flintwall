package web

import (
	"context"
	"errors"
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
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/statuscheck"
	"flintwall.org/flintwall/internal/schema/system"
	webproc "flintwall.org/flintwall/internal/web"
)

type fakeProc struct {
	pid     int
	done    chan struct{}
	once    sync.Once
	reloads int
	spec    ProcSpec
}

func (p *fakeProc) PID() int              { return p.pid }
func (p *fakeProc) Done() <-chan struct{} { return p.done }
func (p *fakeProc) Reload() error         { p.reloads++; return nil }
func (p *fakeProc) Stop()                 { p.once.Do(func() { close(p.done) }) }
func (p *fakeProc) die()                  { p.Stop() }

// exitProc is a process that says how it ended, as the real one does.
type exitProc struct {
	*fakeProc
	code int
}

func (p *exitProc) ExitCode() int { return p.code }

type fakeSecrets map[string][]byte

func (f fakeSecrets) Get(ref string) ([]byte, error) {
	if b, ok := f[ref]; ok {
		return append([]byte(nil), b...), nil
	}
	return nil, os.ErrNotExist
}

type rig struct {
	t       *testing.T
	s       *Subsystem
	dir     string
	procs   []*fakeProc
	mu      sync.Mutex
	pauses  []time.Duration
	after   chan time.Time
	now     time.Time
	taken   map[string]bool // addresses "in use" so a bind fails
	certA   string
	keyA    string
	reg     *schema.Registry
	rows    map[string]map[string]any
	hasAddr map[netip.Addr]bool
}

func mkCert(t *testing.T, name string, ips ...string) (certPEM, keyPEM string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	for _, ip := range ips {
		tpl.IPAddresses = append(tpl.IPAddresses, net.ParseIP(ip))
	}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	kb, _ := x509.MarshalECPrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}))
}

func newRig(t *testing.T) *rig {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, dir: filepath.Join(t.TempDir(), "web"), reg: reg, now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), taken: map[string]bool{},
		after: make(chan time.Time, 16), hasAddr: map[netip.Addr]bool{}}
	r.certA, r.keyA = mkCert(t, "fw.example.net", "192.0.2.1", "2001:db8::1")
	r.s = New(Options{Dir: r.dir, Binary: "x", Sock: "/run/x.sock", UID: -1, GID: -1,
		Secrets: fakeSecrets{"key-a": []byte(r.keyA), "key-b": []byte("key b")},
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:     func() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.now },
		After: func(d time.Duration) <-chan time.Time {
			r.mu.Lock()
			r.pauses = append(r.pauses, d)
			r.mu.Unlock()
			return r.after
		},
		Start: func(spec ProcSpec) (Proc, error) {
			p := &fakeProc{pid: 100 + len(r.procs), done: make(chan struct{}), spec: spec}
			r.mu.Lock()
			r.procs = append(r.procs, p)
			r.mu.Unlock()
			return p, nil
		},
		Listen: func(network, addr string) (net.Listener, error) {
			if r.taken[addr] {
				return nil, &net.OpError{Op: "listen", Err: io.ErrClosedPipe}
			}
			return net.Listen(network, strings.Replace(addr, strconv.Itoa(portOf(addr)), "0", 1))
		},
		HasAddr: func(a netip.Addr) bool { return r.hasAddr[a] },
		LinkLocalAddrs: func(name string) []netip.Addr {
			switch name {
			case "lan0":
				return []netip.Addr{netip.MustParseAddr("fe80::1"), netip.MustParseAddr("169.254.7.1"), netip.MustParseAddr("fe80::5%lan0"), netip.MustParseAddr("2001:db8::42")}
			case "wan0":
				return []netip.Addr{netip.MustParseAddr("fe80::9")}
			}
			return nil
		},
		InterfaceAddrs: func(name string) []netip.Addr {
			if name == "lan0" {
				return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}
			}
			return nil
		}})
	r.rows = map[string]map[string]any{}
	r.hasAddr[netip.MustParseAddr("192.0.2.1")] = true
	r.hasAddr[netip.MustParseAddr("2001:db8::1")] = true
	t.Cleanup(r.s.Close)
	return r
}

func portOf(addr string) int {
	_, p, _ := net.SplitHostPort(addr)
	n, _ := strconv.Atoi(p)
	return n
}

func (r *rig) set(path string, f map[string]any) { r.rows[path] = f }

func (r *rig) eff(cert string) *schema.Effective {
	r.t.Helper()
	b := schema.EmptyConfig().Edit()
	put := func(path, id string, f map[string]any) {
		o := r.reg.Object(path)
		row := schema.NewRow(id, "")
		for k, v := range f {
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				r.t.Fatalf("%s %s: %v", path, k, err)
			}
			row = row.With(k, val)
		}
		b.Put(path, row)
	}
	put(fwschema.ZonePath, schema.NewID(), map[string]any{"name": "MGMT", "interfaces": []any{"lan0"}, "management": []any{"web", "api"}})
	for path, f := range r.rows {
		put(path, schema.SingletonID, f)
	}
	e := &schema.Effective{Registry: r.reg, Config: b.Done()}
	if cert != "" {
		key := schema.RowKey{Path: system.MgmtCertPath, ID: schema.SingletonID}
		cv, _ := schema.Text(1 << 17).Normalize(cert)
		pk, _ := schema.String(64).Normalize("key-a")
		e.Dynamic = schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{key: {"certificate": {Value: cv, Owner: "test"}, "private-key": {Value: pk, Owner: "test"}}}}
	}
	return e
}

func (r *rig) desired(cert string) Desired {
	r.t.Helper()
	st, err := r.s.Desired(r.eff(cert))
	if err != nil {
		r.t.Fatal(err)
	}
	return st.(Desired)
}

func (r *rig) apply(d Desired) error {
	r.t.Helper()
	a, _ := r.s.Actual(context.Background())
	ops := r.s.Plan(d, a)
	return r.s.Apply(context.Background(), ops)
}

func kinds(ops []recon.Op) []string {
	var out []string
	for _, o := range ops {
		out = append(out, o.Kind)
	}
	return out
}

func listenerKeys(d Desired) []string {
	var out []string
	for _, l := range d.Listeners {
		out = append(out, l.key())
	}
	return out
}

// The sockets wanted (A-1531): with no listen-address, a wildcard for each family wanted, so each
// family is its own socket; with addresses, one each, by family; an interface's name follows its
// addresses; a literal address the box does not have is named and left out.
func TestDesiredListeners(t *testing.T) {
	cases := []struct {
		what   string
		web    map[string]any
		api    map[string]any
		want   []string
		alerts []string
	}{
		{"default: both families, wildcard", nil, nil, []string{"https 0.0.0.0:443", "https [::]:443"}, nil},
		{"inet only", map[string]any{"address-family": "inet"}, nil, []string{"https 0.0.0.0:443"}, nil},
		{"inet6 only", map[string]any{"address-family": "inet6"}, nil, []string{"https [::]:443"}, nil},
		{"another port", map[string]any{"port": 8443}, nil, []string{"https 0.0.0.0:8443", "https [::]:8443"}, nil},
		{"addresses of both families", map[string]any{"listen-address": []any{"192.0.2.1", "2001:db8::1"}}, nil, []string{"https 192.0.2.1:443", "https [2001:db8::1]:443"}, nil},
		{"an interface follows its addresses", map[string]any{"listen-address": []any{"lan0"}}, nil, []string{"https 192.0.2.1:443", "https [2001:db8::1]:443"}, nil},
		{"an IPv6 address with inet", map[string]any{"listen-address": []any{"192.0.2.1", "2001:db8::1"}, "address-family": "inet"}, nil, []string{"https 192.0.2.1:443"}, nil},
		{"an address the box has not", map[string]any{"listen-address": []any{"192.0.2.1", "192.0.2.99"}}, nil, []string{"https 192.0.2.1:443"}, []string{"web-listen-address-absent"}},
		{"nothing bindable", map[string]any{"listen-address": []any{"192.0.2.99"}}, nil, nil, []string{"web-listen-address-absent", "web-listen-nothing"}},
		{"the redirect, both families", map[string]any{"http-redirect": true}, nil, []string{"https 0.0.0.0:443", "https [::]:443", "redirect 0.0.0.0:80", "redirect [::]:80"}, nil},
		{"the redirect on its port and the HTTPS on its own", map[string]any{"http-redirect": true, "http-port": 8080, "port": 8443, "address-family": "inet6"}, nil, []string{"https [::]:8443", "redirect [::]:8080"}, nil},
		{"web off", map[string]any{"disabled": true}, nil, nil, nil},
		{"api sharing web's port is one socket each family", nil, map[string]any{"disabled": false, "force": true}, []string{"https 0.0.0.0:443", "https [::]:443"}, nil},
		{"api on its own port", nil, map[string]any{"disabled": false, "force": true, "port": 8444}, []string{"https 0.0.0.0:443 web-only", "https 0.0.0.0:8444 api-only", "https [::]:443 web-only", "https [::]:8444 api-only"}, nil},
		{"only the api", map[string]any{"disabled": true}, map[string]any{"disabled": false, "force": true, "port": 8444, "address-family": "inet6"}, []string{"https [::]:8444 api-only"}, nil},
	}
	for _, c := range cases {
		r := newRig(t)
		if c.web != nil {
			r.set(system.WebServicePath, c.web)
		}
		if c.api != nil {
			r.set(system.APIServicePath, c.api)
		}
		d := r.desired(r.certA)
		if got := listenerKeys(d); !slices.Equal(got, c.want) {
			t.Errorf("%s:\n got %v\nwant %v", c.what, got, c.want)
		}
		var kinds []string
		for _, a := range r.alerts(d) {
			kinds = append(kinds, a.Kind)
		}
		slices.Sort(kinds)
		if !slices.Equal(kinds, c.alerts) {
			t.Errorf("%s: alerts %v, want %v", c.what, kinds, c.alerts)
		}
	}
}

func (r *rig) alerts(d Desired) []recon.Alert { return r.s.Alerts(context.Background(), d) }

// The settings the process is given: the TLS options, the limits and the Host check's names, which
// are the box's own names and addresses and allowed-hosts, in any spelling.
func TestDesiredSettings(t *testing.T) {
	r := newRig(t)
	r.set("/system/identity", map[string]any{"name": "FW1"})
	r.set(system.WebServicePath, map[string]any{"tls-version": "1.3", "hsts": true, "hsts-max-age": "10m", "allowed-hosts": []any{"Alias.Example.Net", "2001:db8::77"},
		"max-connections": 10, "per-source-max-connections": 3, "login-rate": 4, "request-log": "all", "session-lifetime": "2h", "http-redirect": true})
	d := r.desired(r.certA)
	s := d.Settings
	if s.TLSVersion != "1.3" || !s.HSTS || s.HSTSMaxAge != 600 || s.MaxConnections != 10 || s.PerSourceMax != 3 || s.LoginRate != 4 || s.RequestLog != "all" || s.SessionLifetimeS != 7200 || !s.HTTPRedirect || !s.WebEnabled || s.APIEnabled {
		t.Errorf("settings %+v", s)
	}
	for _, want := range []string{"fw1", "alias.example.net", "2001:db8::77", "192.0.2.1", "2001:db8::1", "localhost", "127.0.0.1", "::1"} {
		if !slices.Contains(s.Hosts, want) {
			t.Errorf("host %q is not accepted: %v", want, s.Hosts)
		}
	}
	for _, bad := range []string{"evil.example", "192.0.2.99", "2001:db8::99"} {
		if slices.Contains(s.Hosts, bad) {
			t.Errorf("host %q is accepted", bad)
		}
	}
	// HSTS is the web service's, so it is off when web is.
	r.set(system.WebServicePath, map[string]any{"disabled": true, "hsts": true})
	r.set(system.APIServicePath, map[string]any{"disabled": false, "force": true})
	if s := r.desired(r.certA).Settings; s.HSTS || s.WebEnabled || !s.APIEnabled {
		t.Errorf("web off, api on: %+v", s)
	} else if s.MCPEnabled {
		t.Errorf("mcp is off by default but the process is told it is on: %+v", s)
	}
	// mcp is the api service's setting, whichever service's row the shared limits come from.
	r.set(system.APIServicePath, map[string]any{"disabled": false, "force": true, "mcp": true})
	if s := r.desired(r.certA).Settings; !s.MCPEnabled || !s.APIEnabled {
		t.Errorf("api on with mcp, web off: %+v", s)
	}
	r.set(system.WebServicePath, map[string]any{"disabled": false})
	if s := r.desired(r.certA).Settings; !s.MCPEnabled || !s.WebEnabled {
		t.Errorf("api on with mcp, web on: %+v", s)
	}
	// With the API service off the endpoint is never served, whatever mcp says.
	r.set(system.APIServicePath, map[string]any{"disabled": true, "mcp": true})
	if s := r.desired(r.certA).Settings; s.MCPEnabled {
		t.Errorf("mcp on with the api service off: %+v", s)
	}
}

// The Host check takes the link-local addresses of the interfaces whose zones reach the service, without a
// zone (A-5470), and nothing else that source gives (a global address there is not taken), and no other interface's: wan0 is in no zone that manages the web service, so its link-local
// address is the control. With the service's zone gone, lan0's go too.
func TestDesiredHostsLinkLocal(t *testing.T) {
	r := newRig(t)
	hs := r.desired(r.certA).Settings.Hosts
	for _, want := range []string{"fe80::1", "169.254.7.1", "fe80::5"} {
		if !slices.Contains(hs, want) {
			t.Errorf("own link-local %q is not accepted: %v", want, hs)
		}
	}
	for _, bad := range []string{"fe80::9", "fe80::5%lan0", "fe80::2", "2001:db8::42"} {
		if slices.Contains(hs, bad) {
			t.Errorf("%q is accepted: %v", bad, hs)
		}
	}
	// The service off: nothing of lan0's.
	r.set(system.WebServicePath, map[string]any{"disabled": true})
	for _, h := range r.desired(r.certA).Settings.Hosts {
		if strings.HasPrefix(h, "fe80:") || strings.HasPrefix(h, "169.254.") {
			t.Errorf("web off, link-local %q still accepted", h)
		}
	}
}

// Starting: the certificate, key and settings are written where the process reads them (the key
// from the secret store, 0400), each family has its own socket handed over in order, and the same
// config again plans nothing.
func TestStartWritesFilesAndHandsOverSockets(t *testing.T) {
	r := newRig(t)
	d := r.desired(r.certA)
	if err := r.apply(d); err != nil {
		t.Fatal(err)
	}
	if len(r.procs) != 1 {
		t.Fatalf("%d processes", len(r.procs))
	}
	spec := r.procs[0].spec
	if len(spec.Files) != 2 {
		t.Fatalf("%d sockets handed over, want one a family", len(spec.Files))
	}
	var env string
	for _, e := range spec.Env {
		if strings.HasPrefix(e, "FLINTWALL_WEB_LISTENERS=") {
			env = strings.TrimPrefix(e, "FLINTWALL_WEB_LISTENERS=")
		}
	}
	var specs []webproc.ListenerSpec
	if err := json.Unmarshal([]byte(env), &specs); err != nil || len(specs) != 2 {
		t.Fatalf("manifest %q: %v", env, err)
	}
	if specs[0].FD != 3 || specs[1].FD != 4 || specs[0].Addr != "0.0.0.0" || specs[1].Addr != "::" || specs[0].Kind != "https" {
		t.Errorf("manifest %+v", specs)
	}
	for _, f := range []string{webproc.CertFile, webproc.KeyFile, webproc.SettingsFile} {
		st, err := os.Stat(filepath.Join(r.dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s is readable by others: %v", f, st.Mode())
		}
	}
	if b, _ := os.ReadFile(filepath.Join(r.dir, webproc.KeyFile)); string(b) != r.keyA {
		t.Error("the key written is not the secret store's")
	}
	if b, _ := os.ReadFile(filepath.Join(r.dir, webproc.CertFile)); string(b) != r.certA {
		t.Error("the certificate written is not the config's")
	}
	// Nothing changed: nothing planned (don't disturb what didn't change).
	a, _ := r.s.Actual(context.Background())
	if ops := r.s.Plan(r.desired(r.certA), a); len(ops) != 0 {
		t.Errorf("a second plan: %v", kinds(ops))
	}
}

// A changed setting or certificate is a reload (a signal, the same process); a changed set of
// sockets is a restart; no certificate stops the process and closes the sockets, so nothing is
// served, never plain HTTP.
func TestReloadRestartAndStop(t *testing.T) {
	r := newRig(t)
	r.apply(r.desired(r.certA))
	p0 := r.procs[0]
	// A setting.
	r.set(system.WebServicePath, map[string]any{"tls-version": "1.3"})
	a, _ := r.s.Actual(context.Background())
	if ks := kinds(r.s.Plan(r.desired(r.certA), a)); !slices.Equal(ks, []string{"reload"}) {
		t.Fatalf("a setting: %v", ks)
	}
	r.apply(r.desired(r.certA))
	if len(r.procs) != 1 || p0.reloads != 1 {
		t.Errorf("after a setting: %d processes, %d reloads", len(r.procs), p0.reloads)
	}
	// A new certificate.
	certB, _ := mkCert(t, "other.example.net", "192.0.2.1")
	a, _ = r.s.Actual(context.Background())
	if ks := kinds(r.s.Plan(r.desired(certB), a)); !slices.Equal(ks, []string{"reload"}) {
		t.Fatalf("a certificate: %v", ks)
	}
	r.apply(r.desired(certB))
	if b, _ := os.ReadFile(filepath.Join(r.dir, webproc.CertFile)); string(b) != certB {
		t.Error("the new certificate was not written")
	}
	if len(r.procs) != 1 || p0.reloads != 2 {
		t.Errorf("after a certificate: %d processes, %d reloads", len(r.procs), p0.reloads)
	}
	// The sockets change: a restart, with a new process.
	r.set(system.WebServicePath, map[string]any{"tls-version": "1.3", "port": 8443})
	a, _ = r.s.Actual(context.Background())
	if ks := kinds(r.s.Plan(r.desired(certB), a)); !slices.Equal(ks, []string{"restart"}) {
		t.Fatalf("a port: %v", ks)
	}
	r.apply(r.desired(certB))
	if len(r.procs) != 2 {
		t.Errorf("a restart made %d processes", len(r.procs))
	}
	select {
	case <-p0.done:
	default:
		t.Error("the old process was left running")
	}
	// No certificate: stop, and every socket is closed.
	held := r.s.heldKeys()
	if len(held) == 0 {
		t.Fatal("no sockets held")
	}
	a, _ = r.s.Actual(context.Background())
	if ks := kinds(r.s.Plan(r.desired(""), a)); !slices.Equal(ks, []string{"stop"}) {
		t.Fatalf("no certificate: %v", ks)
	}
	r.apply(r.desired(""))
	if len(r.s.heldKeys()) != 0 {
		t.Error("sockets are still open with nothing to serve")
	}
	var kinds2 []string
	for _, al := range r.alerts(r.desired("")) {
		kinds2 = append(kinds2, al.Kind)
	}
	if !slices.Contains(kinds2, "web-certificate-unusable") {
		t.Errorf("alerts %v", kinds2)
	}
	// And nothing at all when both services are off.
	r.set(system.WebServicePath, map[string]any{"disabled": true})
	a, _ = r.s.Actual(context.Background())
	if ks := kinds(r.s.Plan(r.desired(r.certA), a)); len(ks) != 0 {
		t.Errorf("both off, nothing running: %v", ks)
	}
}

// Each family is its own socket with IPV6_V6ONLY: binding the IPv4 wildcard and the IPv6 wildcard of
// one port both succeed (they would clash on a dual-stack socket), an IPv4 client reaches only the
// IPv4 socket, and an IPv4-mapped address on the IPv6 socket is not served as IPv4.
func TestWildcardSocketsAreV6Only(t *testing.T) {
	probe, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 here")
	}
	probe.Close()
	port := func() int {
		l, _ := net.Listen("tcp4", "127.0.0.1:0")
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}()
	s := New(Options{Dir: t.TempDir(), Binary: "x", UID: -1, GID: -1, Secrets: fakeSecrets{"k": []byte("k")}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Start: func(ProcSpec) (Proc, error) { return &fakeProc{done: make(chan struct{})}, nil }})
	defer s.Close()
	d := Desired{Any: true, Cert: "x", KeyRef: "k", Listeners: []Listener{{Addr: "0.0.0.0", Port: port, Kind: "https"}, {Addr: "::", Port: port, Kind: "https"}}}
	keys, files, _, failed := s.bind(d)
	for _, f := range files {
		defer f.Close()
	}
	if len(failed) > 0 || len(keys) != 2 {
		t.Fatalf("binding both wildcards of one port: %v %v", keys, failed)
	}
	// Accept on each and see who arrives where.
	got := map[string]string{}
	var mu sync.Mutex
	for k, l := range s.socks {
		go func() {
			c, err := l.Accept()
			if err == nil {
				mu.Lock()
				got[k] = c.RemoteAddr().String()
				mu.Unlock()
				c.Close()
			}
		}()
	}
	c4, err := net.Dial("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	c4.Close()
	c6, err := net.Dial("tcp6", net.JoinHostPort("::1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	c6.Close()
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if !strings.HasPrefix(got["https 0.0.0.0:"+strconv.Itoa(port)], "127.0.0.1:") || !strings.HasPrefix(got["https [::]:"+strconv.Itoa(port)], "[::1]:") {
		t.Errorf("who reached which socket: %v", got)
	}
}

// A socket that cannot be bound is left out and the rest are served; none at all is an error with
// the reason; and a failure of one family leaves the other serving.
func TestPartialBind(t *testing.T) {
	r := newRig(t)
	r.taken["[::]:443"] = true
	if err := r.apply(r.desired(r.certA)); err != nil {
		t.Fatal(err)
	}
	if len(r.procs) != 1 || len(r.procs[0].spec.Files) != 1 {
		t.Fatalf("with IPv6 taken: %d processes, %d sockets", len(r.procs), len(r.procs[0].spec.Files))
	}
	r2 := newRig(t)
	r2.taken["[::]:443"], r2.taken["0.0.0.0:443"] = true, true
	err := r2.apply(r2.desired(r2.certA))
	if err == nil || !strings.Contains(err.Error(), "no socket could be bound") {
		t.Errorf("nothing bindable: %v", err)
	}
	if len(r2.procs) != 0 {
		t.Error("a process was started with no sockets")
	}
}

// The supervisor (T-WEB-8's unit half): a process that exits is started again after one second,
// then two, then four, up to a minute; web-not-running is raised once it has been down ten seconds
// and is gone when it is up; sessions are the core's, so none of this touches them.
func TestSupervisorRestartsWithBackoff(t *testing.T) {
	r := newRig(t)
	d := r.desired(r.certA)
	r.apply(d)
	waitProcs := func(n int) {
		t.Helper()
		for i := 0; i < 200; i++ {
			r.mu.Lock()
			c := len(r.procs)
			r.mu.Unlock()
			if c >= n {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("only %d processes after waiting", len(r.procs))
	}
	r.procs[0].die()
	for i := 0; i < 3; i++ {
		// The pause is waited on; release it and the next start happens.
		time.Sleep(50 * time.Millisecond)
		r.after <- time.Now()
		waitProcs(i + 2)
		r.procs[len(r.procs)-1].die()
	}
	time.Sleep(100 * time.Millisecond) // the supervisor notes the last exit
	r.mu.Lock()
	pauses := append([]time.Duration(nil), r.pauses...)
	r.mu.Unlock()
	if len(pauses) < 3 || pauses[0] != time.Second || pauses[1] != 2*time.Second || pauses[2] != 4*time.Second {
		t.Errorf("pauses %v, want 1s 2s 4s", pauses)
	}
	// Down for ten seconds: the alarm.
	has := func() bool {
		for _, a := range r.alerts(d) {
			if a.Kind == "web-not-running" {
				return true
			}
		}
		return false
	}
	if has() {
		t.Error("alarm before ten seconds")
	}
	r.mu.Lock()
	r.now = r.now.Add(11 * time.Second)
	r.mu.Unlock()
	if !has() {
		t.Error("no alarm after ten seconds down")
	}
	r.after <- time.Now()
	waitProcs(5)
	time.Sleep(50 * time.Millisecond)
	if has() {
		t.Error("the alarm stands though the process is up")
	}
}

// Status is the kernel's truth: state from the process, listening-on per family from the sockets, urls
// with IPv6 in brackets, the certificate in use, and the defaults Go will really offer when the
// settings leave them empty.
func TestStatus(t *testing.T) {
	r := newRig(t)
	r.set("/system/identity", map[string]any{"name": "fw1"})
	row := func(path string) schema.EffRow {
		e := r.eff(r.certA)
		return e.Rows(path)[0]
	}
	st, _ := r.s.Status(context.Background(), row(system.WebServicePath))
	if st["state"] != "running" && st["state"] != "failed" {
		t.Fatal(st["state"])
	}
	if st["state"] != "failed" {
		t.Errorf("before start: %v", st["state"])
	}
	r.apply(r.desired(r.certA))
	st, _ = r.s.Status(context.Background(), row(system.WebServicePath))
	if st["state"] != "running" && st["state"] != "starting" {
		t.Errorf("state %v", st["state"])
	}
	ls, _ := st["listening-on"].([]string)
	if len(ls) != 2 {
		t.Errorf("listening-on %v: one socket a family", ls)
	}
	if fp, _ := st["certificate-fingerprint"].(string); len(fp) != 64 || !slices.Contains(st["certificate-names"].([]string), "fw.example.net") {
		t.Errorf("certificate fingerprint %q names %v", fp, st["certificate-names"])
	}
	if n := len(st["effective-ciphers"].([]string)); n < 5 {
		t.Errorf("effective-ciphers has %d: Go's defaults", n)
	}
	if !slices.Contains(st["effective-curves"].([]string), "X25519MLKEM768") {
		t.Errorf("effective-curves %v", st["effective-curves"])
	}
	if hs, _ := st["effective-hosts"].([]string); !slices.Contains(hs, "fw1") {
		t.Errorf("effective-hosts %v", hs)
	}
	// Every value is held to the type the object declares, the process's own among them (A-3593): a
	// process the core runs has an id, a start time and a restart count of its own.
	seen := statuscheck.Check(t, r.eff(r.certA).Registry.Object(system.WebServicePath), st)
	for _, k := range []string{"pid", "started-at", "restarts", "state"} {
		if !slices.Contains(seen, k) {
			t.Errorf("%s was not in the status: %v", k, seen)
		}
	}
	// Narrowed settings are what is shown.
	r.set(system.WebServicePath, map[string]any{"tls-curves": []any{"X25519"}, "tls-ciphers": []any{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}})
	st, _ = r.s.Status(context.Background(), row(system.WebServicePath))
	if got := st["effective-curves"].([]string); !slices.Equal(got, []string{"X25519"}) {
		t.Errorf("curves %v", got)
	}
	// The API is off: disabled, and says so.
	st, _ = r.s.Status(context.Background(), row(system.APIServicePath))
	if st["state"] != "disabled" {
		t.Errorf("api state %v", st["state"])
	}
	if _, has := st["active-sessions"]; has {
		t.Error("the API shows sessions")
	}
	// A process report's counters are shown.
	r.s.Report(json.RawMessage(`{"counters":{"host":3,"rate":1}}`))
	st, _ = r.s.Status(context.Background(), row(system.WebServicePath))
	if st["refused-host"] != int64(3) || st["refused-rate"] != int64(1) {
		t.Errorf("refused counters %v %v", st["refused-host"], st["refused-rate"])
	}
	if _, has := st["refused-origin"]; has {
		t.Error("a counter the process did not report is said as 0")
	}
	if p, _ := st["pid"].(int); p <= 0 {
		t.Errorf("pid %v", st["pid"])
	}
}

// The restart action starts the process again over the same sockets, and refuses while nothing runs.
func TestRestartAction(t *testing.T) {
	r := newRig(t)
	var u *recon.UnavailableError
	if _, err := r.s.Action(context.Background(), system.WebServicePath, "restart", nil, "", nil); !errors.As(err, &u) || u.Code != "E-WEB-11" {
		t.Errorf("restart with nothing running: %#v", err)
	}
	if _, err := r.s.Action(context.Background(), system.WebServicePath, "nope", nil, "", nil); err != recon.ErrNoAction {
		t.Errorf("an unknown action: %v", err)
	}
	r.apply(r.desired(r.certA))
	if _, err := r.s.Action(context.Background(), system.WebServicePath, "restart", nil, "", nil); err != nil {
		t.Fatal(err)
	}
	if len(r.procs) != 2 {
		t.Errorf("%d processes after restart", len(r.procs))
	}
}

// A bad key in the store fails the start and is said; the old process, if any, is not disturbed by a
// failed reload.
func TestMissingKeyFailsTheWrite(t *testing.T) {
	r := newRig(t)
	d := r.desired(r.certA)
	d.KeyRef = "no-such-key"
	if err := r.apply(d); err == nil || !strings.Contains(err.Error(), "key") {
		t.Errorf("a missing key: %v", err)
	}
	if len(r.procs) != 0 {
		t.Error("a process was started with no key")
	}
	good := r.desired(r.certA)
	r.apply(good)
	bad := good
	bad.KeyRef = "no-such-key"
	bad.Settings.Port = 9999
	a, _ := r.s.Actual(context.Background())
	if err := r.s.Apply(context.Background(), r.s.Plan(bad, a)); err == nil {
		t.Error("a reload with no key was accepted")
	}
	if len(r.procs) != 1 {
		t.Error("a failed reload restarted the process")
	}
	select {
	case <-r.procs[0].done:
		t.Error("a failed reload stopped the process")
	default:
	}
	var found bool
	for _, a := range r.alerts(good) {
		found = found || a.Kind == "web-certificate-unusable"
	}
	if !found {
		t.Error("no alarm for the certificate that could not be put in place")
	}
}

// A running process with an API-only socket is not a change: the plan on the same wanted state is empty,
// on both families, and a restart is planned only when the mark itself changes. Before the fix the process
// was recorded without the mark, so the plan found "the listeners changed" on every pass and the web
// process was restarted every two seconds. The control is the API sharing the web service's own socket.
func TestAPIOnlySocketIsSteady(t *testing.T) {
	for _, fam := range []string{"inet", "inet6", "any"} {
		r := newRig(t)
		r.set(system.WebServicePath, map[string]any{"address-family": fam})
		r.set(system.APIServicePath, map[string]any{"disabled": false, "force": true, "port": 8444, "address-family": fam})
		d := r.desired(r.certA)
		apiOnly := 0
		for _, l := range d.Listeners {
			if l.APIOnly {
				apiOnly++
			}
		}
		if apiOnly == 0 {
			t.Fatalf("%q: no API-only listener wanted: %+v", fam, d.Listeners)
		}
		r.apply(d)
		a, _ := r.s.Actual(context.Background())
		if ks := kinds(r.s.Plan(d, a)); len(ks) != 0 {
			t.Errorf("%q: a steady API-only socket plans %v", fam, ks)
		}
		// The same socket shared with the web service: still steady, and the mark change is a restart.
		r.set(system.APIServicePath, map[string]any{"disabled": false, "force": true, "port": 443, "address-family": fam})
		d2 := r.desired(r.certA)
		if ks := kinds(r.s.Plan(d2, a)); !slices.Equal(ks, []string{"restart"}) {
			t.Errorf("%q: the API moving onto the web socket plans %v, want a restart", fam, ks)
		}
		r.apply(d2)
		a, _ = r.s.Actual(context.Background())
		if ks := kinds(r.s.Plan(d2, a)); len(ks) != 0 {
			t.Errorf("%q: a shared socket plans %v", fam, ks)
		}
	}
}

// A web process that ends with the sandbox's exit status raises web-sandbox, which stands while it keeps ending so
// and is not raised for a process that ends any other way (the control).
func TestSandboxExitRaisesAlarm(t *testing.T) {
	for _, tc := range []struct {
		code int
		want bool
	}{{webproc.ExitSandbox, true}, {1, false}, {0, false}} {
		r := newRig(t)
		d := r.desired(r.certA)
		r.apply(d)
		r.mu.Lock()
		fp := r.procs[0]
		r.mu.Unlock()
		p := &exitProc{fakeProc: fp, code: tc.code}
		go r.s.watch(p)
		fp.die()
		time.Sleep(200 * time.Millisecond)
		got := false
		for _, a := range r.alerts(d) {
			if a.Kind == "web-sandbox" {
				got = true
			}
		}
		if got != tc.want {
			t.Errorf("exit status %d: web-sandbox raised = %v, want %v", tc.code, got, tc.want)
		}
	}
}
