package dns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/dhcpd"
	"flintwall.org/flintwall/internal/safefs"
	"flintwall.org/flintwall/internal/schema"
	dnss "flintwall.org/flintwall/internal/schema/dns"
)

// Options say where unbound and its files are.
type Options struct {
	Paths
	Unbound, Control, Checkconf string
	// RootKey is the packaged root trust anchor, copied once to Paths.Anchor, which unbound keeps
	// current there (RFC 5011): the packaged file is on the read-only root.
	RootKey string
	// ResolvConf, if set, is written with the box's own resolvers: unbound on loopback while it runs,
	// or the servers it would ask when it doesn't.
	ResolvConf string
	// Exec runs a program. Tests replace it.
	Exec func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)
	// CheckExec runs unbound-checkconf. By default it runs as User, the resolver's account, so the
	// check reads no more than the resolver does (A-2060); tests that replace Exec and not this one
	// get Exec.
	CheckExec func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)
	Now       func() time.Time
	// Secrets resolves the service certificate's key, only as it's written into the chroot.
	Secrets interface {
		Get(ref string) ([]byte, error)
	}
	// Self is the program the DoH forwarder runs as, `Self doh-forwarder -config FILE`: flintwalld
	// itself, unless set.
	Self string
	// Leases is the DHCP lease table, for the names leases get (A-421). Neighbours is the IPv6
	// neighbour table, KernelNeighbours unless set.
	Leases func() []dhcpd.Lease
	// LeasesGen, when set, says the table has not changed while it returns the same number: the
	// registrar then reuses its last answer instead of computing every record again.
	LeasesGen  func() uint64
	Neighbours func() []Neigh
	// Log, if set, says what the registrar did.
	Log *slog.Logger
	// ViewDir holds each resolver view's unbound, a directory each by name (A-716). Dir + "-view" unless set.
	ViewDir string
}

// Subsystem is /ip/dns.
type Subsystem struct {
	o  Options
	mu sync.Mutex
	// last is how the running config was last applied, and when.
	last     string
	prev     map[string]float64
	prevTime time.Time
	// lview is the last read of unbound's local zones and data, shared by a page of rows' status.
	lview *localView
	// azones is the last read of unbound's authoritative zones (the blocklist feeds' RPZ zones),
	// shared by a page of feed rows' status.
	azones authZones
	// listenMissed is what the last good read said of the listen addresses the box does not hold.
	listenMissed []string
	// lfc is the registrar's last answer, kept while its inputs have not moved.
	lfc leaseFileCache
	// dyn and uses are what WAN clients learned, and what the running config made of them.
	dyn  []DynServer
	uses []DynUse
	// applied is the config last applied or verified, for status.
	applied Rendered
	// bl is the blocklists' feeds.
	bl blocklists
	// lmu holds the lease records' file and the reload that reads them. names is what the registrar
	// decided for the running config, and track the neighbour table's history.
	// leaseStale says unbound may not hold what leases.conf says, as the last write or reload of it
	// failed, so the next pass reloads even if the file looks right.
	lmu        sync.Mutex
	names      NameState
	track      *neighTracker
	kick       chan struct{}
	leaseStale bool
	// sources are the DHCPv6 leases' link-layer sources (A-531), and unverified what the log has
	// said about the ones refused a name.
	sources    *sourceTracker
	unverified map[string]bool
	// views are the views as last applied or verified, for status.
	views []ViewRendered
}

// New builds the subsystem.
func New(o Options) *Subsystem {
	if o.Exec == nil {
		if o.CheckExec == nil {
			o.CheckExec = execAs(o.User)
		}
		o.Exec = func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			if stdin != nil {
				cmd.Stdin = bytes.NewReader(stdin)
			}
			return cmd.CombinedOutput()
		}
	}
	if o.CheckExec == nil {
		o.CheckExec = o.Exec
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	for p, d := range map[*string]string{&o.Unbound: "unbound", &o.Control: "unbound-control", &o.Checkconf: "unbound-checkconf"} {
		if *p == "" {
			*p = d
		}
	}
	if o.Neighbours == nil {
		o.Neighbours = KernelNeighbours
	}
	return &Subsystem{o: o, track: newNeighTracker(o.NeighFile()), sources: newSourceTracker(o.SourcesFile()), kick: make(chan struct{}, 1),
		unverified: map[string]bool{}}
}

// LeasesChanged says the lease table changed, so the records follow at once.
func (s *Subsystem) LeasesChanged() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// skipOf are the zone names of the main config's zone list, "name. type" each.
func skipOf(zones []string) map[string]bool {
	skip := map[string]bool{}
	for _, z := range zones {
		if f := strings.Fields(z); len(f) > 0 {
			skip[f[0]] = true
		}
	}
	return skip
}

// leaseFile is the registrar's output for a config now. forget is for the registrar's own pass,
// with the running config.
func (s *Subsystem) leaseFile(e *schema.Effective, zones []string, forget bool) LeaseFile {
	neigh := s.o.Neighbours()
	now := s.o.Now()
	key := lfKey{e: e, zones: strings.Join(zones, "|"), nd: neighDigest(neigh)}
	if s.o.LeasesGen != nil {
		key.gen = s.o.LeasesGen()
		if lf, ok := s.lfc.get(key, now, forget); ok {
			return lf
		}
	}
	skip := skipOf(zones)
	var leases []dhcpd.Lease
	if s.o.Leases != nil {
		leases = s.o.Leases()
	}
	lf := compute(nameInputs{E: e, Leases: leases, Neigh: neigh, Track: s.track, Sources: s.sources, Forget: forget, Now: now, Skip: skip})
	if s.o.LeasesGen != nil {
		s.lfc.put(key, now, forget, nextLeaseChange(leases, now), lf)
	}
	return lf
}

// Desired is the config to run.
type Desired struct {
	Rendered
	// Learned is what WAN clients learned, as the dynamic layer had it.
	Learned []DynServer
	// Views are the resolver views' unbounds.
	Views []ViewRendered
}

// Actual is what's there: whether unbound answers on its control socket, the config file it runs
// from, and the start key it was started with.
type Actual struct {
	Running  bool
	PID      int
	Config   string
	Leases   string
	StartKey string
	// Resolv is the box's own resolv.conf, when the core writes it.
	Resolv string
	// DoH is the forwarder's config file, and DoHPID its process while it runs.
	DoH    string
	DoHPID int
	// Views are the view directories found, by name.
	Views map[string]ViewActual
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "dns" }

// DependsOn implements recon.Subsystem: addresses come first, so unbound can bind them.
func (s *Subsystem) DependsOn() []string { return []string{"addresses"} }

// Desired implements recon.Subsystem.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	dyn := DynamicServers(e)
	cert, key := serviceCert(e)
	r := Render(e.Config, s.o.Paths, s.o.Now(), Inputs{Dyn: dyn, Cert: cert, Key: key, Feeds: s.feedInputs(), Own: OwnPrefixes(e), Eff: e})
	lf := s.leaseFile(e, r.declared(), false)
	r.Leases, r.Names, r.eff = lf.Text, lf.State, e
	return Desired{Rendered: r, Learned: dyn, Views: RenderViews(e, s.viewPaths, s.o.Now())}, nil
}

// serviceCert is the chain and key reference service-certificate names, as the effective config
// has them: a certificate the core makes reaches its row through the dynamic layer.
func serviceCert(e *schema.Effective) (chain, key string) {
	s := dnss.Settings(e.Config)
	g := func(n string) schema.Value { return dnss.Get(&dnss.Resolver, s, n) }
	if !g("dot-server").Bool() && !g("doh-server").Bool() || e.Registry == nil {
		return "", ""
	}
	if ref := g("service-certificate").Str(); ref == "management" {
		if e.Registry.Object("/system/certificate/management") != nil {
			if m := e.Rows("/system/certificate/management"); len(m) > 0 {
				return m[0].Get("certificate").Str(), m[0].Get("private-key").Str()
			}
		}
	} else if r, ok := e.Row("/system/certificate", ref); ok && r.Enabled() {
		return r.Get("certificate").Str(), r.Get("private-key").Str()
	}
	return "", ""
}

func (s *Subsystem) control(ctx context.Context, stdin []byte, args ...string) (string, error) {
	out, err := s.o.Exec(ctx, stdin, s.o.Control, append([]string{"-c", s.o.Config()}, args...)...)
	return string(out), err
}

func (s *Subsystem) startKeyFile() string { return filepath.Join(s.o.Dir, "start.key") }

// Actual implements recon.Subsystem.
func (s *Subsystem) Actual(ctx context.Context) (recon.State, error) {
	var a Actual
	if b, err := os.ReadFile(s.o.Config()); err == nil {
		a.Config = string(b)
	}
	if b, err := os.ReadFile(s.startKeyFile()); err == nil {
		a.StartKey = string(b)
	}
	if b, err := os.ReadFile(s.o.LeaseFile()); err == nil {
		a.Leases = string(b)
	}
	if s.o.ResolvConf != "" {
		if b, err := os.ReadFile(s.o.ResolvConf); err == nil {
			a.Resolv = string(b)
		}
	}
	if out, err := s.control(ctx, nil, "status"); err == nil {
		a.Running = true
		if m := pidRE.FindStringSubmatch(out); m != nil {
			a.PID, _ = strconv.Atoi(m[1])
		}
		// What unbound took, not only what was written for it (A-951).
		a.Config, a.Leases = takenOr(s.o.Dir, a.PID, a.Config, a.Leases)
	}
	a.DoH, a.DoHPID = s.dohActual()
	a.Views = s.viewsActual(ctx)
	return a, nil
}

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(Desired)
	a, _ := actual.(Actual)
	before, after := planViews(d.Views, a.Views)
	return append(append(before, s.planDoH(d, a, s.planUnbound(d, a))...), after...)
}

func (s *Subsystem) planUnbound(d Desired, a Actual) []recon.Op {
	switch {
	case !d.Enabled && a.Running:
		return []recon.Op{{Kind: "stop", Object: "unbound", Detail: "disabled=yes: no listener and no lease names, and the box's own lookups go to " + resolversSaid(d.Resolvers), Impact: schema.Restart, Data: d.Rendered}}
	case !d.Enabled:
		// The box is only a DNS client (A-530): its own lookups follow the servers configured or
		// learned, as they change.
		if s.o.ResolvConf != "" && a.Resolv != resolvText(false, d.Resolvers) {
			return []recon.Op{{Kind: "resolv", Object: "resolv.conf", Detail: "the box's own lookups go to " + resolversSaid(d.Resolvers), Impact: schema.Live, Data: d.Rendered}}
		}
		return nil
	case !a.Running:
		return []recon.Op{{Kind: "start", Object: "unbound", Impact: schema.Restart, Data: d.Rendered}}
	case a.StartKey != d.StartKey:
		return []recon.Op{{Kind: "restart", Object: "unbound", Detail: "listening, ports, the user or the TLS bundle changed, which fast_reload can't do: answers stop for a moment and the cache empties", Impact: schema.Restart, Data: d.Rendered}}
	case a.Config != d.Text:
		return []recon.Op{{Kind: "reload", Object: "unbound", Detail: "fast_reload: answers carry on and the cache stays", Impact: schema.Live, Data: d.Rendered}}
	case a.Leases != d.Leases:
		return []recon.Op{{Kind: "reload", Object: "unbound", Detail: "lease names changed: fast_reload, answers carry on and the cache stays", Impact: schema.Live, Data: d.Rendered}}
	}
	return nil
}

// Check implements recon.Subsystem: unbound-checkconf reads what would be written. The lease
// records it reads are a copy of their own, so a commit that goes no further leaves the running
// ones as they were.
func (s *Subsystem) Check(ctx context.Context, ops []recon.Op) error {
	s.lmu.Lock()
	defer s.lmu.Unlock()
	for _, o := range ops {
		if v, ok := o.Data.(viewOp); ok {
			if o.Kind != "view-stop" {
				if err := s.checkView(ctx, v.ViewRendered); err != nil {
					return err
				}
			}
			continue
		}
		r, ok := o.Data.(Rendered)
		if !ok {
			continue
		}
		if err := s.dirs(r); err != nil {
			return err
		}
		// Inside the chroot, as unbound-checkconf wants the config there.
		leases, err := s.checkFile("check-*.leases", r.Leases)
		if err != nil {
			return err
		}
		name, err := s.checkFile("check-*.conf", strings.Replace(r.Text, includeLine(s.o.LeaseFile()), includeLine(leases), 1))
		if err != nil {
			os.Remove(leases)
			return err
		}
		out, err := s.o.CheckExec(ctx, nil, s.o.Checkconf, name)
		os.Remove(name)
		os.Remove(leases)
		if err != nil {
			return &checkconfError{what: "the config", out: strings.TrimSpace(strings.ReplaceAll(string(out), name, "unbound.conf")), err: err}
		}
	}
	return nil
}

// prepare writes the config, after dirs.
// dirs makes the chroot (A-252): the directory, the trust anchor if it isn't there, which unbound then
// keeps current itself, and the TLS bundle, copied in at each apply. unbound-checkconf needs them too.
func (s *Subsystem) dirs(r Rendered) error {
	if err := os.MkdirAll(s.o.Dir, 0o755); err != nil {
		return err
	}
	os.Chmod(s.o.Dir, 0o755)
	uid, gid := -1, -1
	if s.o.User != "" {
		if u, err := user.Lookup(s.o.User); err == nil {
			uid, _ = strconv.Atoi(u.Uid)
			gid, _ = strconv.Atoi(u.Gid)
		}
	}
	if err := writeAnchor(s.o.Paths, s.o.RootKey, uid, gid); err != nil {
		return err
	}
	if err := s.writeZones(r); err != nil {
		return err
	}
	if err := s.serviceFiles(r); err != nil {
		return err
	}
	if r.Bundle != "" {
		b, err := readBundle(r.Bundle)
		if err != nil {
			return fmt.Errorf("the TLS bundle: %w", err)
		}
		if r.BundleExtra != "" {
			// The trusted rows after the bundle (/ip/dns trusted-certs).
			if len(b) > 0 && b[len(b)-1] != '\n' {
				b = append(b, '\n')
			}
			b = append(b, r.BundleExtra...)
		}
		if err := os.MkdirAll(filepath.Dir(s.o.Bundle()), 0o755); err != nil {
			return err
		}
		if err := writeAtomic(s.o.Bundle(), b); err != nil {
			return err
		}
	}
	return nil
}

// serviceFiles writes DoT's and DoH's certificate and key into the chroot, the key resolved from
// the secret store only now, readable by unbound alone. unbound-checkconf reads them too.
func (s *Subsystem) serviceFiles(r Rendered) error {
	if r.ServiceKey == "" {
		os.Remove(s.o.ServiceKey())
		os.Remove(s.o.ServiceCert())
		return nil
	}
	if s.o.Secrets == nil {
		return errors.New("DNS over TLS and HTTPS need the secret store, for the certificate's key")
	}
	key, err := s.o.Secrets.Get(r.ServiceKey)
	if err != nil {
		return errors.New("the service certificate's key can't be read from the secret store")
	}
	if err := os.MkdirAll(filepath.Dir(s.o.ServiceKey()), 0o755); err != nil {
		return err
	}
	uid, gid := -1, -1
	if s.o.User != "" {
		if u, err := user.Lookup(s.o.User); err == nil {
			uid, _ = strconv.Atoi(u.Uid)
			gid, _ = strconv.Atoi(u.Gid)
		}
	}
	if err := safefs.WriteFile(s.o.ServiceKey(), key, 0o400, uid, gid); err != nil {
		return err
	}
	return writeAtomic(s.o.ServiceCert(), []byte(r.ServiceCert))
}

// writeAnchor makes the trust anchor's directory unbound's, and writes the packaged anchor there if
// no anchor is: unbound keeps it current itself (RFC 5011). The directory is unbound's user's, so a
// name in it is never followed: what is not a regular file there is replaced, and the owner is set on
// the descriptor (A-1960).
func writeAnchor(p Paths, rootKey string, uid, gid int) error {
	if err := safefs.MkdirOwned(filepath.Dir(p.Anchor()), 0o755, uid, gid); err != nil {
		return err
	}
	if fi, err := os.Lstat(p.Anchor()); (err == nil && fi.Mode().IsRegular()) || rootKey == "" {
		return nil
	}
	b, err := os.ReadFile(rootKey)
	if err != nil {
		return fmt.Errorf("the root trust anchor: %w", err)
	}
	return safefs.WriteFile(p.Anchor(), b, 0o644, uid, gid)
}

func (s *Subsystem) prepare(r Rendered) error {
	if err := s.dirs(r); err != nil {
		return err
	}
	if err := writeAtomic(s.o.LeaseFile(), []byte(r.Leases)); err != nil {
		return err
	}
	return writeAtomic(s.o.Config(), []byte(r.Text))
}

// withLeases makes a config's lease records what the tables say now, not when the commit was
// planned, so applying it never puts back a lease that ended in between.
func (s *Subsystem) withLeases(r Rendered) Rendered {
	if r.eff != nil && r.Enabled {
		lf := s.leaseFile(r.eff, r.declared(), false)
		r.Leases, r.Names = lf.Text, lf.State
	}
	return r
}

func writeAtomic(name string, b []byte) error {
	tmp := name + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, name)
}

func (s *Subsystem) start(ctx context.Context, r Rendered) error {
	if out, err := s.o.Exec(ctx, nil, s.o.Unbound, "-c", s.o.Config()); err != nil {
		return fmt.Errorf("unbound didn't start: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if err := os.WriteFile(s.startKeyFile(), []byte(r.StartKey), 0o644); err != nil {
		return err
	}
	for i := 0; i < 100; i++ {
		if _, err := s.control(ctx, nil, "status"); err == nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("unbound started, and its control socket never answered")
}

func (s *Subsystem) stop(ctx context.Context) error {
	pid := 0
	if b, err := os.ReadFile(s.o.PID()); err == nil {
		pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	if out, err := s.control(ctx, nil, "stop"); err != nil {
		return fmt.Errorf("unbound-control stop: %v: %s", err, strings.TrimSpace(out))
	}
	// It has gone when its process has, so a start after this can bind the same ports.
	for i := 0; i < 100 && pid > 0; i++ {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	os.Remove(s.startKeyFile())
	return nil
}

func (s *Subsystem) noted(what string) {
	s.mu.Lock()
	s.last = what + " at " + s.o.Now().UTC().Format(time.RFC3339)
	s.mu.Unlock()
}

// Apply implements recon.Subsystem. It holds the lease records' lock, so the registrar's own reload
// never runs beside a commit's.
func (s *Subsystem) Apply(ctx context.Context, ops []recon.Op) error {
	s.lmu.Lock()
	defer s.lmu.Unlock()
	for _, o := range ops {
		var err error
		switch o.Kind {
		case "view-stop", "view-start", "view-reload":
			err = s.applyView(ctx, o)
		case "doh-start":
			r := o.Data.(dohOp).Rendered
			if err = s.dirs(r); err == nil {
				err = s.startDoH(ctx, r.DoH)
			}
		case "doh-stop":
			s.stopDoH()
			os.Remove(s.o.DoHFile())
		case "stop":
			if r, ok := o.Data.(Rendered); ok {
				s.noteRendered(r)
			}
			err = s.stop(ctx)
			os.Remove(appliedFile(s.o.Dir))
			s.noted("stop")
		case "resolv":
			s.noteRendered(o.Data.(Rendered))
		case "start":
			r := s.withLeases(o.Data.(Rendered))
			s.noteRendered(r)
			if err = s.prepare(r); err == nil {
				err = s.start(ctx, r)
				s.noted("start")
			}
		case "restart":
			r := s.withLeases(o.Data.(Rendered))
			s.noteRendered(r)
			if err = s.prepare(r); err == nil {
				if err = s.stop(ctx); err == nil {
					err = s.start(ctx, r)
					s.noted("restart")
				}
			}
		case "reload":
			r := s.withLeases(o.Data.(Rendered))
			s.noteRendered(r)
			if err = s.keepTaken(ctx, s.o.Paths); err != nil {
				break
			}
			if err = s.prepare(r); err != nil {
				break
			}
			out, cerr := s.control(ctx, nil, "fast_reload", "+v")
			switch {
			case strings.Contains(out, "not compatible with fast_reload"):
				// unbound says what it can't change. The plan said fast_reload, so this is said, and
				// done the way that works.
				if err = s.stop(ctx); err == nil {
					err = s.start(ctx, r)
					s.noted("restart, as fast_reload refused: " + lastLine(out))
				}
			case cerr != nil || !strings.Contains(out, "ok"):
				err = fmt.Errorf("fast_reload: %v: %s", cerr, strings.TrimSpace(out))
			default:
				s.noted("fast_reload")
			}
		}
		// Recorded as applied only now unbound has taken it (A-951): a refusal leaves the record as
		// it was, so the next pass plans the same again, and Verify shows the difference.
		if err == nil && (o.Kind == "start" || o.Kind == "restart" || o.Kind == "reload") {
			err = s.recordTaken(ctx, s.o.Paths)
		}
		if err != nil {
			if o.Kind != "doh-start" && o.Kind != "doh-stop" && !strings.HasPrefix(o.Kind, "view-") {
				s.leaseStale = true
			}
			return err
		}
		if o.Kind == "start" || o.Kind == "restart" || o.Kind == "reload" {
			s.leaseStale = false
		}
	}
	return s.writeResolvConf(ctx)
}

func lastLine(s string) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	return l[len(l)-1]
}

// writeResolvConf points the box's own lookups at unbound on loopback while it runs, and at the
// servers it would ask when it doesn't.
func (s *Subsystem) writeResolvConf(ctx context.Context) error {
	if s.o.ResolvConf == "" {
		return nil
	}
	_, err := s.control(ctx, nil, "status")
	s.mu.Lock()
	servers := s.applied.Resolvers
	s.mu.Unlock()
	return writeAtomic(s.o.ResolvConf, []byte(resolvText(err == nil, servers)))
}

// resolvText is the box's resolv.conf: unbound on loopback while it runs, or else the servers it
// would ask, configured and learned, over plain DNS.
func resolvText(running bool, servers []string) string {
	var b strings.Builder
	b.WriteString("# Written by flintwalld from /ip/dns\n")
	if running {
		b.WriteString("nameserver 127.0.0.1\nnameserver ::1\n")
		return b.String()
	}
	for _, a := range servers {
		b.WriteString("nameserver " + a + "\n")
	}
	return b.String()
}

func resolversSaid(servers []string) string {
	if len(servers) == 0 {
		return "no server, as none is configured or learned"
	}
	return strings.Join(servers, ", ")
}

// Verify implements recon.Subsystem: running or not as asked, the config as unbound took it (A-951),
// and the forwards and local zones unbound lists as the config has them.
func (s *Subsystem) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	d := desired.(Desired)
	s.noteRendered(d.Rendered)
	a, _ := s.Actual(ctx)
	act := a.(Actual)
	var out []recon.Drift
	s.mu.Lock()
	s.views = d.Views
	s.mu.Unlock()
	out = append(out, s.verifyViews(ctx, d.Views)...)
	if act.Running != d.Enabled {
		out = append(out, recon.Drift{Object: "unbound", Field: "running", Want: strconv.FormatBool(d.Enabled), Got: strconv.FormatBool(act.Running)})
	}
	if !d.Enabled || !act.Running {
		return out
	}
	if act.Config != d.Text {
		out = append(out, recon.Drift{Object: "unbound", Field: "config", Want: "as /ip/dns says", Got: "changed"})
	}
	if text, err := s.control(ctx, nil, "list_forwards"); err == nil {
		got := forwardZones(text)
		for _, z := range d.Forwards {
			if !slices.Contains(got, z) {
				out = append(out, recon.Drift{Object: "forward " + z, Want: "listed", Got: "missing"})
			}
		}
	}
	if text, err := s.control(ctx, nil, "list_local_zones"); err == nil {
		for _, z := range d.Zones {
			if !strings.Contains(text, z+"\n") {
				out = append(out, recon.Drift{Object: "local-zone " + z, Want: "listed", Got: "missing"})
			}
		}
	}
	return out
}

func forwardZones(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if f := strings.Fields(l); len(f) >= 3 && f[2] == "forward" {
			out = append(out, f[0])
		}
	}
	return out
}

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string {
	return []string{dnss.Path, dnss.StaticPath, dnss.ForwardPath, dnss.AccessPath, dnss.BlocklistPath, dnss.ViewPath}
}
