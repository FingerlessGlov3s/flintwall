package dns

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/liveaddr"
	"flintwall.org/flintwall/internal/schema/system"
	dnss "flintwall.org/flintwall/internal/schema/dns"
)

// Resolver views (A-331, A-716): each enabled /ip/dns/view is an unbound of its own, chrooted in a
// directory under Options.ViewDir, listening on its zone's addresses, forwarding only to its own and
// published servers, and sending only from its outgoing interface's addresses. unbound 1.25.2's
// view: clause can't forward or pick a source address, so one unbound can't do this.
//
// They're the dns subsystem's, not a subsystem of their own, so one Apply orders them around the
// main unbound: a view that goes stops before the main one takes its addresses back, and a view
// that comes starts after the main one has let them go.

// ViewServer is one upstream of a view, and where it came from.
type ViewServer struct {
	Server string `json:"server"`
	From   string `json:"from"`
}

// ViewRendered is one view's unbound.
type ViewRendered struct {
	Name string
	Dir  string
	// Run says it's to run. Waiting is why not, when the row is there and enabled.
	Run     bool
	Waiting string
	Text    string
	// StartKey is what fast_reload can't change: listening, sending, the user and the TLS bundle.
	StartKey string
	Listen   []string
	Outgoing []string
	Servers  []ViewServer
	Refused  []string
	IPv6     string
	// Bundle is the TLS bundle to copy in, and BundleExtra the trusted rows after it.
	Bundle, BundleExtra string
}

// ViewDir is where views' directories are, one each by name.
func (o Options) viewDir() string {
	if o.ViewDir != "" {
		return o.ViewDir
	}
	return o.Dir + "-view"
}

// viewPaths are one view's files: its own chroot, config, pid file and control socket.
func (s *Subsystem) viewPaths(name string) Paths {
	return Paths{Dir: filepath.Join(s.o.viewDir(), name), User: s.o.User, CertBundle: s.o.CertBundle}
}

// effAddrs are the addresses /ip/address gives an interface in the effective config, configured or
// published, such as a VPN tunnel's. A row taken from a pool counts once the pool has its piece:
// before that it holds only a host part, which is not an address.
func effAddrs(e *schema.Effective, ifname string) []netip.Prefix {
	return liveaddr.Prefixes(e, ifname)
}

// RenderViews is every view's unbound: the enabled rows of /ip/dns/view, each with the addresses
// and servers the effective config has now.
func RenderViews(e *schema.Effective, paths func(string) Paths, now time.Time) []ViewRendered {
	if e == nil || e.Config == nil {
		return nil
	}
	var out []ViewRendered
	for _, v := range dnss.Views(e.Config) {
		out = append(out, RenderView(e, v, paths(v.Get("name").Str()), now))
	}
	return out
}

// RenderView is one view's unbound. It runs only with somewhere to listen, somewhere to send from
// and a server to ask: otherwise the zone's lookups fail, as the main unbound has left the zone,
// rather than going anywhere else.
func RenderView(e *schema.Effective, v schema.Row, p Paths, now time.Time) ViewRendered {
	c := e.Config
	s := dnss.Settings(c)
	get := func(n string) schema.Value { return dnss.Get(&dnss.Resolver, s, n) }
	vget := func(n string) schema.Value { return dnss.Get(&dnss.View, v, n) }
	out := ViewRendered{Name: vget("name").Str(), Dir: p.Dir}
	zone, outIf := vget("zone").Str(), vget("outgoing-interface").Str()

	var allow []string
	hasV6 := false
	for _, i := range dnss.ZoneInterfaces(c, zone) {
		for _, a := range effAddrs(e, i) {
			out.Listen = append(out.Listen, a.Addr().String())
			if m := a.Masked().String(); !slices.Contains(allow, m) {
				allow = append(allow, m)
			}
			hasV6 = hasV6 || a.Addr().Is6() && !a.Addr().IsLinkLocalUnicast()
		}
	}
	slices.Sort(allow)
	have := map[bool]bool{} // by Is4
	for _, a := range effAddrs(e, outIf) {
		out.Outgoing = append(out.Outgoing, a.Addr().String())
		have[a.Addr().Is4()] = true
	}
	switch {
	case !hasV6:
		out.IPv6 = "ok: the zone has no IPv6"
	case have[false]:
		out.IPv6 = "ok: " + outIf + " has IPv6"
	default:
		out.IPv6 = "zone " + zone + " has IPv6, and " + outIf + " has none, so the zone's IPv6 has no way out but the blackhole"
	}

	// Servers: its own, then the published ones. One of a family the outgoing interface has no
	// address of has no way out, and with use-tls one with no TLS name can't be checked.
	tls := vget("use-tls").Bool()
	add := func(in, from string) {
		sv, err := dnss.ParseServer(in)
		switch {
		case err != nil:
			out.Refused = append(out.Refused, in+": "+err.Error())
		case !have[sv.Addr.Is4()]:
			out.Refused = append(out.Refused, in+" ("+from+"): "+outIf+" has no "+map[bool]string{true: "IPv4", false: "IPv6"}[sv.Addr.Is4()]+" address to ask it from")
		case tls && sv.TLSName == "":
			out.Refused = append(out.Refused, in+" ("+from+"): no #tls-name, and use-tls is on")
		default:
			addr := serverAddr(in, tls)
			if !slices.ContainsFunc(out.Servers, func(x ViewServer) bool { return x.Server == addr }) {
				out.Servers = append(out.Servers, ViewServer{Server: addr, From: from})
			}
		}
	}
	for _, it := range vget("servers").Items() {
		add(it.Str(), "servers")
	}
	if vget("use-published").Bool() && e.Registry != nil && e.Registry.Object(dnss.ViewServerPath) != nil {
		for _, r := range e.Rows(dnss.ViewServerPath) {
			if r.Get("disabled").Bool() || r.Get("view").Str() != v.ID {
				continue
			}
			from := "published"
			if r.Owner != "" {
				from = "published by " + r.Owner
			}
			if d := r.Get("description").Str(); d != "" {
				from += ": " + d
			}
			add(r.Get("address").Str(), from)
		}
	}

	switch {
	case get("disabled").Bool():
		out.Waiting = "/ip/dns has disabled=yes"
	case len(out.Listen) == 0:
		out.Waiting = "zone " + zone + "'s interfaces have no addresses to listen on"
	case len(out.Outgoing) == 0:
		out.Waiting = outIf + " has no address to send from"
	case len(out.Servers) == 0:
		out.Waiting = "no servers: none of its own, and none published that it can use"
	}
	out.Run = out.Waiting == ""

	var start, b strings.Builder
	sline := func(f string, a ...any) { fmt.Fprintf(&start, "\t"+f+"\n", a...) }
	line := func(f string, a ...any) { fmt.Fprintf(&b, "\t"+f+"\n", a...) }
	sline("username: %q", p.User)
	sline("chroot: %q", p.Dir)
	sline("directory: %q", p.Dir)
	sline("pidfile: %q", p.PID())
	sline("do-daemonize: yes")
	// An IPv6 address is tentative for a second or more after it is added, and a tentative address
	// cannot be bound: with freebind unbound starts on it and answers once it is usable.
	sline("ip-freebind: yes")
	sline("use-syslog: yes")
	for _, a := range out.Listen {
		sline("interface: %s", a)
	}
	sline("port: %d", get("port").Int())
	for _, a := range out.Outgoing {
		sline("outgoing-interface: %s", a)
	}
	// A family it has no address of is off for sending, so unbound never picks a source the route
	// would choose.
	if !have[true] {
		sline("do-ip4: no")
	}
	if !have[false] {
		sline("do-ip6: no")
	}
	if tls {
		bundle := get("tls-cert-bundle").Str()
		if bundle == "system" {
			bundle = p.CertBundle
		}
		var extra strings.Builder
		for _, it := range get("trusted-certs").Items() {
			if r, ok := c.Row("/system/certificate", it.Str()); ok && system.TrustedPEM(r) != "" {
				extra.WriteString(system.TrustedPEM(r)) // the main resolver's rule: enabled and marked trusted
			}
		}
		if extra.Len() > 0 {
			out.BundleExtra = extra.String()
			sum := sha256.Sum256([]byte(out.BundleExtra))
			sline("# trusted rows %s", hex.EncodeToString(sum[:8]))
		}
		if bundle != "" {
			out.Bundle = bundle
			sline("tls-cert-bundle: %q", p.Bundle())
			sline("# bundle from %s", bundle)
		}
	}
	out.StartKey = start.String()

	fmt.Fprintf(&b, "# Written by flintwalld from /ip/dns/view %s. A change here is drift, and is put back.\nserver:\n", out.Name)
	b.WriteString(start.String())
	line("verbosity: 1")
	for _, a := range allow {
		line("access-control: %s allow", a)
	}
	if vget("dnssec").Bool() {
		line("module-config: \"validator iterator\"")
		line("auto-trust-anchor-file: %q", p.Anchor())
		for _, it := range get("trust-anchors").Items() {
			line("trust-anchor: %q", it.Str())
		}
		for _, it := range get("dnssec-insecure-domains").Items() {
			if in, err := dnss.ParseInsecure(it.Str()); err == nil && (in.Until.IsZero() || now.Before(in.Until)) {
				line("domain-insecure: %q", fqdn(in.Domain))
			}
		}
	} else {
		line("module-config: \"iterator\"")
	}
	line("msg-cache-size: %d", get("cache-size").Int())
	line("rrset-cache-size: %d", get("rrset-cache-size").Int())
	line("cache-min-ttl: %d", seconds(get("cache-min-ttl")))
	line("cache-max-ttl: %d", seconds(get("cache-max-ttl")))
	line("cache-max-negative-ttl: %d", seconds(get("cache-max-negative-ttl")))
	line("prefetch: %s", yn(get("prefetch").Bool()))
	line("serve-expired: %s", yn(get("serve-expired").Bool()))
	line("minimal-responses: %s", yn(get("minimal-responses").Bool()))
	line("qname-minimisation: %s", yn(get("qname-minimisation").Bool()))
	line("edns-buffer-size: %d", get("edns-buffer-size").Int())
	line("max-udp-size: %d", get("max-udp-packet-size").Int())
	line("hide-identity: %s", yn(get("hide-identity").Bool()))
	line("hide-version: %s", yn(get("hide-version").Bool()))
	line("log-queries: %s", yn(get("log-queries").Bool()))
	line("log-servfail: %s", yn(get("log-servfail").Bool()))
	line("tcp-upstream: %s", yn(vget("tcp-upstream").Bool()))
	renderRebind(get, line, OwnPrefixes(e), NAT64Prefixes(e, get("dns64-prefix").Str()))
	if vget("local-records").Bool() {
		statics := enabled(c.Rows(dnss.StaticPath))
		slices.SortStableFunc(statics, func(a, b schema.Row) int { return strings.Compare(a.ID, b.ID) })
		var zones, data []string
		for _, r := range statics {
			lines, _ := StaticLines(r, e)
			for _, l := range lines {
				if strings.HasPrefix(l, "local-zone:") {
					zones = append(zones, l)
				} else {
					data = append(data, l)
				}
			}
		}
		for _, l := range append(zones, data...) {
			line("%s", l)
		}
	}
	b.WriteString("remote-control:\n")
	line("control-enable: yes")
	line("control-interface: %q", p.Control())
	line("control-use-cert: no")
	// The one forward, and nothing after it: a forward-zone is a top-level clause in unbound's
	// grammar, so it's this instance's alone because this instance is the view's alone.
	if len(out.Servers) > 0 {
		b.WriteString("forward-zone:\n")
		line("name: \".\"")
		for _, sv := range out.Servers {
			line("forward-addr: %s", sv.Server)
		}
		line("forward-tls-upstream: %s", yn(tls))
	}
	out.Text = b.String()
	return out
}

// ViewActual is one view's unbound as it is: from its directory and its control socket.
type ViewActual struct {
	Name     string
	Running  bool
	PID      int
	Config   string
	StartKey string
}

// viewsActual reads every view directory there is, so one whose row has gone is found and stopped.
func (s *Subsystem) viewsActual(ctx context.Context) map[string]ViewActual {
	out := map[string]ViewActual{}
	ents, err := os.ReadDir(s.o.viewDir())
	if err != nil {
		return out
	}
	for _, d := range ents {
		if !d.IsDir() {
			continue
		}
		p := s.viewPaths(d.Name())
		a := ViewActual{Name: d.Name()}
		if b, err := os.ReadFile(p.Config()); err == nil {
			a.Config = string(b)
		}
		if b, err := os.ReadFile(filepath.Join(p.Dir, "start.key")); err == nil {
			a.StartKey = string(b)
		}
		if out, err := s.viewControl(ctx, p, "status"); err == nil {
			a.Running = true
			if m := pidRE.FindStringSubmatch(out); m != nil {
				a.PID, _ = strconv.Atoi(m[1])
			}
			a.Config, _ = takenOr(p.Dir, a.PID, a.Config, "")
		}
		out[d.Name()] = a
	}
	return out
}

func (s *Subsystem) viewControl(ctx context.Context, p Paths, args ...string) (string, error) {
	out, err := s.o.Exec(ctx, nil, s.o.Control, append([]string{"-c", p.Config()}, args...)...)
	return string(out), err
}

// viewOp is a view's op: what to run, and for a stop, whether its directory goes too.
type viewOp struct {
	ViewRendered
	Remove bool
}

// planViews are the views' ops, split into those that go before the main unbound's (stops) and
// those after (starts, restarts and reloads), so an address is let go before it's taken.
func planViews(want []ViewRendered, have map[string]ViewActual) (before, after []recon.Op) {
	wanted := map[string]bool{}
	for _, v := range want {
		wanted[v.Name] = true
		a := have[v.Name]
		switch {
		case !v.Run && a.Running:
			before = append(before, recon.Op{Kind: "view-stop", Object: "view " + v.Name, Detail: v.Waiting + ": its zone's lookups fail rather than going elsewhere", Impact: schema.Restart, Data: viewOp{ViewRendered: v}})
		case !v.Run:
		case !a.Running:
			after = append(after, recon.Op{Kind: "view-start", Object: "view " + v.Name, Impact: schema.Restart, Data: viewOp{ViewRendered: v}})
		case a.StartKey != v.StartKey:
			// What it listens on goes before the main unbound might take it, and comes after.
			before = append(before, recon.Op{Kind: "view-stop", Object: "view " + v.Name, Detail: "to restart: what it listens on or sends from changed", Impact: schema.Restart, Data: viewOp{ViewRendered: v}})
			after = append(after, recon.Op{Kind: "view-start", Object: "view " + v.Name, Detail: "its zone's answers stop for a moment and its cache empties", Impact: schema.Restart, Data: viewOp{ViewRendered: v}})
		case a.Config != v.Text:
			after = append(after, recon.Op{Kind: "view-reload", Object: "view " + v.Name, Detail: "fast_reload: answers carry on", Impact: schema.Live, Data: viewOp{ViewRendered: v}})
		}
	}
	var gone []string
	for n := range have {
		if !wanted[n] {
			gone = append(gone, n)
		}
	}
	slices.Sort(gone)
	for _, n := range gone {
		before = append(before, recon.Op{Kind: "view-stop", Object: "view " + n, Detail: "its row is gone or disabled: the main resolver answers the zone again", Impact: schema.Restart, Data: viewOp{ViewRendered: ViewRendered{Name: n}, Remove: true}})
	}
	return before, after
}

// prepareView makes a view's chroot: the directory, the root's trust anchor, the TLS bundle and the
// config. unbound-checkconf needs them too.
func (s *Subsystem) prepareView(v ViewRendered, write bool) error {
	p := s.viewPaths(v.Name)
	if err := os.MkdirAll(p.Dir, 0o755); err != nil {
		return err
	}
	uid, gid := s.unboundIDs()
	if err := writeAnchor(p, s.o.RootKey, uid, gid); err != nil {
		return err
	}
	if v.Bundle != "" {
		b, err := readBundle(v.Bundle)
		if err != nil {
			return fmt.Errorf("the TLS bundle: %w", err)
		}
		if v.BundleExtra != "" {
			if len(b) > 0 && b[len(b)-1] != '\n' {
				b = append(b, '\n')
			}
			b = append(b, v.BundleExtra...)
		}
		if err := os.MkdirAll(filepath.Dir(p.Bundle()), 0o755); err != nil {
			return err
		}
		if err := writeAtomic(p.Bundle(), b); err != nil {
			return err
		}
	}
	if write {
		return writeAtomic(p.Config(), []byte(v.Text))
	}
	return nil
}

// checkView runs unbound-checkconf on a view's config, inside its chroot.
func (s *Subsystem) checkView(ctx context.Context, v ViewRendered) error {
	if err := s.prepareView(v, false); err != nil {
		return err
	}
	name, err := s.checkFileIn(v.Dir, "check-*.conf", v.Text)
	if err != nil {
		return err
	}
	out, err := s.o.CheckExec(ctx, nil, s.o.Checkconf, name)
	os.Remove(name)
	if err != nil {
		return &checkconfError{what: "view " + v.Name + "'s config", out: strings.TrimSpace(strings.ReplaceAll(string(out), name, "unbound.conf")), err: err}
	}
	return nil
}

func (s *Subsystem) startView(ctx context.Context, v ViewRendered) error {
	if err := s.prepareView(v, true); err != nil {
		return err
	}
	p := s.viewPaths(v.Name)
	if out, err := s.o.Exec(ctx, nil, s.o.Unbound, "-c", p.Config()); err != nil {
		return fmt.Errorf("view %s's unbound didn't start: %v: %s", v.Name, err, strings.TrimSpace(string(out)))
	}
	if err := os.WriteFile(filepath.Join(p.Dir, "start.key"), []byte(v.StartKey), 0o644); err != nil {
		return err
	}
	for i := 0; i < 100; i++ {
		if _, err := s.viewControl(ctx, p, "status"); err == nil {
			return s.recordTaken(ctx, p)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("view %s's unbound started, and its control socket never answered", v.Name)
}

func (s *Subsystem) stopView(ctx context.Context, name string, remove bool) error {
	p := s.viewPaths(name)
	pid := 0
	if b, err := os.ReadFile(p.PID()); err == nil {
		pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	if _, err := s.viewControl(ctx, p, "status"); err == nil {
		if out, err := s.viewControl(ctx, p, "stop"); err != nil {
			return fmt.Errorf("view %s: unbound-control stop: %v: %s", name, err, strings.TrimSpace(out))
		}
		for i := 0; i < 100 && pid > 0; i++ {
			if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	os.Remove(filepath.Join(p.Dir, "start.key"))
	os.Remove(appliedFile(p.Dir))
	if remove {
		return os.RemoveAll(p.Dir)
	}
	return nil
}

func (s *Subsystem) applyView(ctx context.Context, o recon.Op) error {
	v := o.Data.(viewOp)
	switch o.Kind {
	case "view-stop":
		return s.stopView(ctx, v.Name, v.Remove)
	case "view-start":
		return s.startView(ctx, v.ViewRendered)
	case "view-reload":
		p := s.viewPaths(v.Name)
		if err := s.keepTaken(ctx, p); err != nil {
			return err
		}
		if err := s.prepareView(v.ViewRendered, true); err != nil {
			return err
		}
		out, err := s.viewControl(ctx, p, "fast_reload", "+v")
		switch {
		case strings.Contains(out, "not compatible with fast_reload"):
			if err := s.stopView(ctx, v.Name, false); err != nil {
				return err
			}
			return s.startView(ctx, v.ViewRendered)
		case err != nil || !strings.Contains(out, "ok"):
			return fmt.Errorf("view %s: fast_reload: %v: %s", v.Name, err, strings.TrimSpace(out))
		}
		// Recorded only now this view's unbound has taken it (A-951).
		return s.recordTaken(ctx, p)
	}
	return nil
}

// verifyViews: each view runs as asked, with the config written for it taken (A-951).
func (s *Subsystem) verifyViews(ctx context.Context, want []ViewRendered) []recon.Drift {
	have := s.viewsActual(ctx)
	var out []recon.Drift
	for _, v := range want {
		a := have[v.Name]
		if a.Running != v.Run {
			out = append(out, recon.Drift{Object: "view " + v.Name, Field: "running", Want: strconv.FormatBool(v.Run), Got: strconv.FormatBool(a.Running)})
			continue
		}
		if v.Run && a.Config != v.Text {
			out = append(out, recon.Drift{Object: "view " + v.Name, Field: "config", Want: "as /ip/dns/view says", Got: "changed"})
		}
		delete(have, v.Name)
	}
	for n, a := range have {
		if a.Running {
			out = append(out, recon.Drift{Object: "view " + n, Field: "running", Want: "false: no such view", Got: "true"})
		}
	}
	return out
}

// viewStatus is a view row's status: what was last rendered for it, and whether its unbound answers.
func (s *Subsystem) viewStatus(ctx context.Context, row schema.EffRow) map[string]any {
	name := row.Get("name").Str()
	s.mu.Lock()
	var v ViewRendered
	found := false
	for _, x := range s.views {
		if x.Name == name {
			v, found = x, true
		}
	}
	s.mu.Unlock()
	st := map[string]any{}
	if !found {
		v = RenderView(row.Effective(), mustRow(row), s.viewPaths(name), s.o.Now())
	}
	servers := []string{}
	for _, sv := range v.Servers {
		servers = append(servers, sv.Server+" ("+sv.From+")")
	}
	st["listen"], st["outgoing"], st["servers"], st["refused-servers"], st["ipv6"] = nonNil(v.Listen), nonNil(v.Outgoing), servers, nonNil(v.Refused), v.IPv6
	out, err := s.viewControl(ctx, s.viewPaths(name), "status")
	switch {
	case err == nil:
		st["state"] = "running"
		if m := pidRE.FindStringSubmatch(out); m != nil {
			st["pid"], _ = strconv.Atoi(m[1])
		}
	case row.Get("disabled").Bool():
		st["state"] = "stopped: disabled"
	case v.Waiting != "":
		st["state"] = "waiting: " + v.Waiting
	default:
		st["state"] = "stopped"
	}
	return st
}

func mustRow(r schema.EffRow) schema.Row {
	row, _ := r.Effective().Config.Row(r.Path(), r.ID)
	return row
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (s *Subsystem) unboundIDs() (int, int) {
	uid, gid := -1, -1
	if s.o.User != "" {
		if u, err := user.Lookup(s.o.User); err == nil {
			uid, _ = strconv.Atoi(u.Uid)
			gid, _ = strconv.Atoi(u.Gid)
		}
	}
	return uid, gid
}
