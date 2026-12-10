// Package engine is vpn-manager's logic for one tunnel, apart from the box and the provider, so it
// runs in tests on a fake clock: choosing a server, changing server when the handshake goes stale,
// at most once per min-switch-interval, keeping the current server and port while the provider's
// API is down, refreshing the forwarded port, and rotating the client key (07-addons, m9-audit's
// vpn-manager rows).
package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/addons/vpn-manager/provider"
)

// Settings are one /addon/vpn-manager/tunnel row's.
type Settings struct {
	Region, Country string
	// Features a server must offer. port-forward is added when PortForward is set.
	Features    []string
	PortForward bool
	// HandshakeTimeout is how stale the handshake may get before the server is changed (190 s).
	HandshakeTimeout time.Duration
	// MinSwitchInterval is the least time between server changes (5 min).
	MinSwitchInterval time.Duration
	// PortRefresh is how often the forwarded port is refreshed (599 s).
	PortRefresh time.Duration
	// KeyRotation is how often the client key is replaced. 0 is never.
	KeyRotation time.Duration
	// Keepalive is the peer's persistent keepalive, in seconds.
	Keepalive int
	// ProbeInterval is how often a lookup is sent through the tunnel to its provider's resolver, beside
	// the handshake: a handshake shows the server answers WireGuard, and the probe that traffic goes
	// through. Failing for longer than HandshakeTimeout counts as stale. 0 is no probe.
	ProbeInterval time.Duration
}

// Defaults are the catalogue's.
func Defaults() Settings {
	return Settings{HandshakeTimeout: 190 * time.Second, MinSwitchInterval: 5 * time.Minute, PortRefresh: 599 * time.Second, Keepalive: 25, ProbeInterval: 30 * time.Second}
}

// Peer is the tunnel's one peer: the server.
type Peer struct {
	PublicKey string
	Endpoint  netip.AddrPort
	Allowed   []netip.Prefix
	Keepalive int
}

// Box is what the engine changes on the box, through the addon API's managed layer.
type Box interface {
	// PublicKey is the tunnel's own public key now.
	PublicKey(ctx context.Context) (string, error)
	// HandshakeAge is the current peer's last-handshake-age. ok is false with no peer.
	HandshakeAge(ctx context.Context) (age time.Duration, ok bool, err error)
	// ReplacePeer puts this peer on the tunnel in place of any other, the old one withdrawn first,
	// as the box refuses two peers with one allowed address (A-786): for that moment what's routed to
	// the tunnel is dropped.
	ReplacePeer(ctx context.Context, p Peer) error
	// DropPeer withdraws the tunnel's peer, so nothing of the tunnel reaches a server.
	DropPeer(ctx context.Context) error
	// SetAddresses makes these the tunnel's own addresses, and no others of the addon's.
	SetAddresses(ctx context.Context, a []netip.Prefix) error
	// SetPrivateKey gives the tunnel a new key, through the claim on its private-key.
	SetPrivateKey(ctx context.Context, key string) error
	// SetResolvers publishes the provider's in-tunnel resolvers into the granted resolver view (A-331),
	// in place of any others, or with none withdraws them.
	SetResolvers(ctx context.Context, a []netip.Addr) error
	// LocalNets are the networks of the box's own addresses on interfaces other than this tunnel's: a
	// resolver the provider names inside one is a LAN host, never a provider's.
	LocalNets(ctx context.Context) ([]netip.Prefix, error)
	// Probe sends one lookup to the registration's resolver through the tunnel, from the tunnel's own
	// address. ErrNoProbe says there's nothing to probe, which is no news either way.
	Probe(ctx context.Context, reg provider.Registration) error
	// SetPort publishes the forwarded port in the granted port map, in place of any other, or with
	// 0 withdraws it.
	SetPort(ctx context.Context, port int) error
	// Report is the tunnel's status. Degraded is the tunnel's state, never the addon's: an addon
	// reporting itself failed is restarted.
	Report(ctx context.Context, r Report)
}

// Report is how a tunnel is.
type Report struct {
	Text      string
	Connected bool
	Degraded  bool
	Server    string
	Port      int
	Switches  int
	// MTU is the provider's advice for the tunnel, 0 for none. The tunnel's MTU stays the operator's.
	MTU int
	// Probe is the last probe's result: ok, off, or why it failed.
	Probe string
}

// KeyMaker makes a WireGuard key pair, base64.
type KeyMaker func() (private, public string, err error)

// stepBack takes a saved time that is after now as now, and a refresh that is further off than its own
// interval as due then: the clock was ahead when the state was written. Without it a forwarded port is
// not refreshed and a server with no handshake is not left until the clock catches up.
func (st *State) stepBack(now time.Time, s Settings) {
	if st.SwitchedAt.After(now) {
		st.SwitchedAt = now
	}
	if st.KeyAt.After(now) {
		st.KeyAt = now
	}
	if limit := now.Add(s.PortRefresh); st.NextRefresh.After(limit) {
		st.NextRefresh = limit
	}
	// What a provider says a forward lasts is its own; one claiming to outlast any a provider gives is a
	// clock that was wrong.
	if st.Forward != nil && st.Forward.Expires.After(now.Add(maxForward)) {
		st.Forward.Expires = now.Add(s.PortRefresh)
	}
}

// maxForward is the longest forward lifetime believed: no provider gives a port for longer.
const maxForward = 90 * 24 * time.Hour

// State is what the engine keeps across a restart, in the addon's /data, so a restart keeps the
// current server and port (07-addons).
type State struct {
	Server       *provider.Server       `json:"server,omitempty"`
	Registration *provider.Registration `json:"registration,omitempty"`
	Forward      *provider.Forward      `json:"forward,omitempty"`
	Port         int                    `json:"port,omitempty"` // published now
	SwitchedAt   time.Time              `json:"switched-at"`
	KeyAt        time.Time              `json:"key-at"`
	NextRefresh  time.Time              `json:"next-refresh"`
	Switches     int                    `json:"switches"`
	// Pending says what of Registration is not on the tunnel yet: "peer" (the key is set but the
	// peer is not replaced) or "addresses" (the peer is, the addresses and resolvers are not).
	// What the box holds is what Server and Registration name, so a failure part-way is retried
	// each step and never read as connected to the old server.
	Pending string `json:"pending,omitempty"`
}

// Engine runs one tunnel.
type Engine struct {
	s    Settings
	p    provider.Provider
	b    Box
	keys KeyMaker
	st   State
	// Changed is told the state each time it changes, to be saved.
	Changed func(State)
	// PortChanged is told a new forwarded port, for notify-url.
	PortChanged func(port int)
	// probeAt is when the last probe went, probeOK when one last succeeded (or the server was chosen),
	// and probeErr the last one's error.
	probeAt, probeOK time.Time
	probeErr         error
	// released says Release has let go of everything since the last Step, so it is not done again each pass.
	released bool
	// droppedDNS says which of the provider's resolvers were left out, and why, for the status.
	droppedDNS []string
}

// New makes an engine, resuming from a saved state, which may be empty.
func New(s Settings, p provider.Provider, b Box, keys KeyMaker, st State) *Engine {
	if s.PortForward && !slices.Contains(s.Features, provider.PortForward) {
		s.Features = append(slices.Clone(s.Features), provider.PortForward)
	}
	return &Engine{s: s, p: p, b: b, keys: keys, st: st}
}

// State is the engine's state now.
func (e *Engine) State() State { return e.st }

func (e *Engine) changed() {
	if e.Changed != nil {
		e.Changed(e.st)
	}
}

// Choose picks a server: in the region and country asked for, with every feature, not one of
// avoid, least loaded first, by name to break a tie. ok is false when none fits.
func Choose(servers []provider.Server, s Settings, avoid ...string) (provider.Server, bool) {
	var fit []provider.Server
	for _, sv := range servers {
		if s.Region != "" && !strings.EqualFold(sv.Region, s.Region) || s.Country != "" && !strings.EqualFold(sv.Country, s.Country) {
			continue
		}
		if !sv.Has(s.Features) || slices.Contains(avoid, sv.ID) {
			continue
		}
		fit = append(fit, sv)
	}
	if len(fit) == 0 {
		return provider.Server{}, false
	}
	sort.SliceStable(fit, func(i, j int) bool {
		if fit[i].Load != fit[j].Load {
			return fit[i].Load < fit[j].Load
		}
		return fit[i].Name < fit[j].Name
	})
	return fit[0], true
}

// Step does whatever is due now. It's called on a timer, and when an event says something changed.
func (e *Engine) Step(ctx context.Context, now time.Time) {
	e.released = false
	e.st.stepBack(now, e.s)
	var notes []string
	failed := false
	switch {
	case e.st.Server == nil:
		if err := e.connect(ctx, now); err != nil {
			e.b.Report(ctx, Report{Text: "not connected: " + err.Error(), Degraded: true})
			return
		}
	default:
		if e.st.Pending != "" {
			if err := e.finish(ctx); err != nil {
				notes = append(notes, "the tunnel's "+e.st.Pending+" for "+e.st.Server.Name+" are not applied yet: "+err.Error())
				failed = true
			}
		}
		age, ok, err := e.b.HandshakeAge(ctx)
		stale := err == nil && (!ok || age > e.s.HandshakeTimeout)
		if err != nil {
			// A handshake that cannot be read is not news that it is fine: said, though the server is
			// kept.
			notes = append(notes, "the handshake can't be read: "+err.Error())
			failed = true
		}
		if why := e.probe(ctx, now); why != "" {
			notes = append(notes, why)
			stale = true
		}
		if stale {
			wait := e.st.SwitchedAt.Add(e.s.MinSwitchInterval).Sub(now)
			if wait > 0 {
				notes = append(notes, fmt.Sprintf("no handshake for %s; changing server in %s, as min-switch-interval allows", age.Round(time.Second), wait.Round(time.Second)))
				failed = true
				break
			}
			if err := e.connect(ctx, now, e.st.Server.ID); err != nil {
				notes = append(notes, "no handshake, and no other server: "+err.Error()+"; keeping "+e.st.Server.Name)
				failed = true
				// Counted as a try, so a provider that's down isn't asked on every tick.
				e.st.SwitchedAt = now
				e.changed()
			}
		}
	}
	if e.s.KeyRotation > 0 && e.st.Pending == "" && !e.st.KeyAt.IsZero() && now.Sub(e.st.KeyAt) >= e.s.KeyRotation {
		if err := e.rotate(ctx, now); err != nil {
			notes = append(notes, "key rotation waits: "+err.Error())
		}
	}
	if e.s.PortForward {
		if n := e.ports(ctx, now); n != "" {
			notes = append(notes, n)
		}
	}
	status := "connected to " + e.st.Server.Name
	if e.st.Port != 0 {
		status += fmt.Sprintf(", port %d", e.st.Port)
	}
	for _, d := range e.droppedDNS {
		notes = append(notes, "resolver left out: "+d)
	}
	if len(notes) > 0 {
		status += "; " + strings.Join(notes, "; ")
	}
	e.b.Report(ctx, Report{Text: status, Connected: true, Degraded: failed, Server: e.st.Server.Name, Port: e.st.Port, Switches: e.st.Switches,
		MTU: mtuOf(e.st.Registration), Probe: e.probeState()})
}

// Release lets go of the provider: the peer, the addresses, the resolvers and the forwarded port are
// withdrawn and what the engine holds of the server is forgotten, so nothing of the tunnel reaches a server
// and nothing is asked of the provider. It is what a box does that is not the active one of its pair: a
// provider counts the connections a subscriber has, and a standby's tunnel would take one (A-3972).
// Whatever could not be withdrawn is kept on record and tried again at the next call, so a failure never
// reads as released. It returns what is still held, or nil.
func (e *Engine) Release(ctx context.Context) error {
	if e.released {
		return nil
	}
	var errs []error
	if err := e.b.DropPeer(ctx); err != nil {
		errs = append(errs, fmt.Errorf("the peer: %w", err))
	}
	if err := e.b.SetAddresses(ctx, nil); err != nil {
		errs = append(errs, fmt.Errorf("the addresses: %w", err))
	}
	if err := e.b.SetResolvers(ctx, nil); err != nil {
		errs = append(errs, fmt.Errorf("the resolvers: %w", err))
	}
	if err := e.b.SetPort(ctx, 0); err != nil {
		errs = append(errs, fmt.Errorf("the port: %w", err))
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	if e.st.Server != nil || e.st.Registration != nil || e.st.Forward != nil || e.st.Port != 0 || e.st.Pending != "" {
		e.st.Server, e.st.Registration, e.st.Forward, e.st.Port, e.st.Pending = nil, nil, nil, 0, ""
		e.st.NextRefresh = time.Time{}
		e.changed()
	}
	e.probeAt, e.probeOK, e.probeErr = time.Time{}, time.Time{}, nil
	e.released = true
	return nil
}

// connect registers on the best server but those to avoid, falling back to one of them when it's
// the only one that fits, and changes the tunnel to it. Any error leaves the tunnel as it was.
func (e *Engine) connect(ctx context.Context, now time.Time, avoid ...string) error {
	servers, err := e.p.Servers(ctx)
	if err != nil {
		return fmt.Errorf("the server list: %w", err)
	}
	s, ok := Choose(servers, e.s, avoid...)
	if !ok {
		if s, ok = Choose(servers, e.s); !ok {
			return fmt.Errorf("no server has region %q, country %q and %s", e.s.Region, e.s.Country, strings.Join(e.s.Features, ", "))
		}
	}
	pub, err := e.b.PublicKey(ctx)
	if err != nil {
		return err
	}
	reg, err := e.p.Register(ctx, s, pub)
	if err != nil {
		return fmt.Errorf("registering on %s: %w", s.Name, err)
	}
	if err := e.usePeer(ctx, s, reg); err != nil {
		if e.st.Server != nil {
			// The old peer is withdrawn before the new is published, so a failure may have left none:
			// the new server is recorded with its peer pending, and the next step puts one on, not
			// min-switch-interval from now. A failed first connect leaves nothing to record.
			e.st.Server, e.st.Registration, e.st.Pending, e.st.SwitchedAt = &s, &reg, "peer", now
			e.st.Forward, e.st.NextRefresh = nil, time.Time{}
			e.changed()
		}
		return err
	}
	if e.st.Server != nil && e.st.Server.ID != s.ID {
		e.st.Switches++
	}
	moved := e.st.Server == nil || e.st.Server.ID != s.ID
	// The peer is the new server's now: that is what is recorded, whatever comes after.
	e.st.Server, e.st.Registration, e.st.SwitchedAt = &s, &reg, now
	e.st.Pending = "addresses"
	// A new server's probe starts afresh.
	e.probeOK, e.probeAt, e.probeErr = now, time.Time{}, nil
	if e.st.KeyAt.IsZero() {
		e.st.KeyAt = now
	}
	e.changed()
	ferr := e.finish(ctx)
	if moved {
		// A port is the server's: the old one forwards nothing now.
		e.st.Forward, e.st.NextRefresh = nil, time.Time{}
		if e.st.Port != 0 {
			if err := e.b.SetPort(ctx, 0); err == nil {
				e.st.Port = 0
			}
		}
		e.changed()
	}
	return ferr
}

// finish applies what is pending of the recorded registration, and clears it once it is on the
// tunnel.
func (e *Engine) finish(ctx context.Context) error {
	var err error
	switch e.st.Pending {
	case "peer":
		err = e.use(ctx, *e.st.Server, *e.st.Registration)
	case "addresses":
		err = e.useRest(ctx, *e.st.Server, *e.st.Registration)
	default:
		return nil
	}
	if err != nil {
		return err
	}
	e.st.Pending = ""
	e.changed()
	return nil
}

// use puts a registration on the tunnel: the peer, then its addresses.
func (e *Engine) use(ctx context.Context, s provider.Server, reg provider.Registration) error {
	if err := e.usePeer(ctx, s, reg); err != nil {
		return err
	}
	return e.useRest(ctx, s, reg)
}

func (e *Engine) usePeer(ctx context.Context, s provider.Server, reg provider.Registration) error {
	allowed := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if slices.ContainsFunc(reg.Addresses, func(p netip.Prefix) bool { return p.Addr().Is6() }) {
		allowed = append(allowed, netip.MustParsePrefix("::/0"))
	}
	if err := e.b.ReplacePeer(ctx, Peer{PublicKey: reg.ServerKey, Endpoint: reg.Endpoint, Allowed: allowed, Keepalive: e.s.Keepalive}); err != nil {
		return fmt.Errorf("the peer for %s: %w", s.Name, err)
	}
	return nil
}

func (e *Engine) useRest(ctx context.Context, s provider.Server, reg provider.Registration) error {
	// The tunnel's own addresses are host addresses, whatever length the provider's answer gave: a
	// prefix would be an on-link route through the tunnel for traffic the operator never sent
	// there, a LAN's half or the whole internet. The peer's allowed addresses are fixed
	// above for the same reason.
	addrs := make([]netip.Prefix, 0, len(reg.Addresses))
	for _, p := range reg.Addresses {
		a := p.Addr().Unmap()
		addrs = append(addrs, netip.PrefixFrom(a, a.BitLen()))
	}
	if err := e.b.SetAddresses(ctx, addrs); err != nil {
		return fmt.Errorf("the addresses for %s: %w", s.Name, err)
	}
	dns, dropped := e.usableResolvers(ctx, reg.DNS)
	e.droppedDNS = dropped
	if err := e.b.SetResolvers(ctx, dns); err != nil {
		return fmt.Errorf("the resolvers for %s: %w", s.Name, err)
	}
	return nil
}

// usableResolvers are the provider's resolvers that can be one: an address a provider's resolver can be,
// not the box's own, a LAN's or a link's. Those left out are named, and a failure to read the box's
// networks leaves out all of them.
func (e *Engine) usableResolvers(ctx context.Context, dns []netip.Addr) (use []netip.Addr, dropped []string) {
	var local []netip.Prefix
	var lerr error
	if len(dns) > 0 {
		local, lerr = e.b.LocalNets(ctx)
	}
	for _, a := range dns {
		a = a.Unmap()
		switch {
		case !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsInterfaceLocalMulticast():
			dropped = append(dropped, a.String()+" is not an address a resolver can be")
		case lerr != nil:
			dropped = append(dropped, a.String()+": the box's networks can't be read ("+lerr.Error()+")")
		case slices.ContainsFunc(local, func(p netip.Prefix) bool { return p.Contains(a) }):
			dropped = append(dropped, a.String()+" is inside a network of the box's own")
		default:
			use = append(use, a)
		}
	}
	return use, dropped
}

// ports keeps the forwarded port: asked for once connected, refreshed every PortRefresh, and
// published whenever it's another number. A refresh that fails keeps the port while it's valid,
// and withdraws it once it has expired, as a port that isn't active is no port.
func (e *Engine) ports(ctx context.Context, now time.Time) string {
	note := ""
	if e.st.Forward == nil || !now.Before(e.st.NextRefresh) {
		f, err := e.p.Forward(ctx, *e.st.Server, *e.st.Registration, e.st.Forward)
		if err == nil && (f.Port < 1024 || f.Port > 65535) {
			// The operator's rule sends the port to the same port inside: a provider that answers 22
			// would choose which service of the inside host is reached.
			err = fmt.Errorf("the provider offered port %d, which isn't one a forward may be", f.Port)
		}
		if err != nil {
			note = "port refresh failed: " + err.Error()
		} else {
			e.st.Forward, e.st.NextRefresh = &f, now.Add(e.s.PortRefresh)
			e.changed()
		}
	}
	want := 0
	if e.st.Forward != nil && now.Before(e.st.Forward.Expires) {
		want = e.st.Forward.Port
	}
	if want != e.st.Port {
		if err := e.b.SetPort(ctx, want); err != nil {
			return "publishing the port: " + err.Error()
		}
		e.st.Port = want
		e.changed()
		if want != 0 && e.PortChanged != nil {
			e.PortChanged(want)
		}
	}
	return note
}

// rotate replaces the client key: the new one is registered first, so the old one keeps working
// until the tunnel has the new key and the peer it was registered with.
func (e *Engine) rotate(ctx context.Context, now time.Time) error {
	priv, pub, err := e.keys()
	if err != nil {
		return err
	}
	reg, err := e.p.Register(ctx, *e.st.Server, pub)
	if err != nil {
		return err
	}
	if err := e.b.SetPrivateKey(ctx, priv); err != nil {
		return err
	}
	// The key is the tunnel's now and the registration is the one for it: recorded at once, so a
	// failure after this is retried as pending and never registers another key every step.
	e.st.Registration, e.st.KeyAt, e.st.Pending = &reg, now, "peer"
	e.changed()
	return e.finish(ctx)
}

// ErrNoProbe is a Box's answer when there's nothing to probe, such as a registration with no
// resolver.
var ErrNoProbe = errors.New("nothing to probe")

// probe sends a lookup through the tunnel every ProbeInterval, and says why the tunnel is stale when
// none has succeeded for longer than HandshakeTimeout. A failure alone isn't enough: one lost packet
// doesn't change server.
func (e *Engine) probe(ctx context.Context, now time.Time) string {
	if e.s.ProbeInterval <= 0 || e.st.Registration == nil {
		return ""
	}
	if e.probeOK.IsZero() {
		// After a restart: the server was chosen before it, so it has its time from now.
		e.probeOK = now
	}
	if e.probeAt.IsZero() || now.Sub(e.probeAt) >= e.s.ProbeInterval {
		e.probeAt = now
		e.probeErr = e.b.Probe(ctx, *e.st.Registration)
		if e.probeErr == nil || errors.Is(e.probeErr, ErrNoProbe) {
			e.probeOK = now
		}
	}
	if e.probeErr != nil && !errors.Is(e.probeErr, ErrNoProbe) && now.Sub(e.probeOK) > e.s.HandshakeTimeout {
		return fmt.Sprintf("nothing through the tunnel for %s: %v", now.Sub(e.probeOK).Round(time.Second), e.probeErr)
	}
	return ""
}

func (e *Engine) probeState() string {
	switch {
	case e.s.ProbeInterval <= 0:
		return "off"
	case e.probeAt.IsZero():
		return "not yet"
	case errors.Is(e.probeErr, ErrNoProbe):
		return "off: the provider gave no resolver to ask"
	case e.probeErr != nil:
		return "failing: " + e.probeErr.Error()
	}
	return "ok"
}

func mtuOf(r *provider.Registration) int {
	if r == nil {
		return 0
	}
	return r.MTU
}
