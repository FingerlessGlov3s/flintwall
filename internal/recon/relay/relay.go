// Package relay runs the DHCP relays of both families in the core (A-304): /ip/dhcp-relay with
// relay agent information (RFC 3046, 3527, 5107), and /ipv6/dhcp-relay with RFC 8415's Relay-Forward
// and Relay-Reply messages, interface, remote and subscriber ids, the client's link-layer address
// (RFC 6939) and routes to what's delegated through it (RFC 8987).
package relay

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
	"flintwall.org/flintwall/internal/store"
)

// Options say how the relays reach the kernel.
type Options struct {
	Log *slog.Logger
	// ReadAddrs reads every interface's addresses. Tests replace it.
	ReadAddrs func() map[string][]netip.Prefix
	// StateDir keeps the delegation routes the relays have installed, so a core that is started
	// again removes the ones the last left in the kernel (A-1162). Empty keeps nothing.
	StateDir string
	// InstallRoute and ConflictCheck are the kernel's route writer and reader. Tests replace them.
	InstallRoute  func(p netip.Prefix, via netip.Addr, iface string, add bool) error
	ConflictCheck func(p netip.Prefix) error
	// Probe asks whether a held delegation's router still answers neighbour discovery. Tests replace it.
	Probe func(router, iface string) (bool, error)
}

// Model is one relay row, in the relay's terms.
type Model struct {
	Family   int
	Name     string
	Iface    string
	Servers  []netip.Addr
	Upstream string
	// Local is the address put in giaddr or the link address; invalid while the interface has none.
	Local   netip.Addr
	MaxHops int
	AddInfo bool
	// AllowDownstream lets a request that carries a giaddr through (a relay below sends them).
	AllowDownstream bool
	CircuitID       []byte
	RemoteID        []byte
	Policy          string
	LinkSel         bool
	ServerID        bool
	InterfaceID     []byte
	RemoteEnt       uint32
	Subscriber      []byte
	ClientLL        bool
	RoutePD         bool
	// DelegMin and DelegMax are the delegated prefix lengths that get a route, and MaxDeleg how
	// many routes the relay holds at once (A-804).
	DelegMin, DelegMax, MaxDeleg int
	// Waiting says why it can't run yet.
	Waiting string
}

// Subsystem is the relays.
type Subsystem struct {
	o       Options
	mu      sync.Mutex
	addrs   map[string][]netip.Prefix
	running map[string]*instance
	routes  *routes
	// kick asks Run for a pass, so a condition a relay raises is an alarm at once.
	kick chan struct{}
}

type instance struct {
	m      Model
	cancel context.CancelFunc
	c      *Counters
	done   chan struct{}
	err    error
}

// New returns the subsystem.
func New(o Options) *Subsystem {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.ReadAddrs == nil {
		o.ReadAddrs = readAddrs
	}
	s := &Subsystem{o: o, running: map[string]*instance{}, routes: newRoutes(), kick: make(chan struct{}, 1)}
	if o.InstallRoute != nil {
		s.routes.install = o.InstallRoute
	}
	if o.ConflictCheck != nil {
		s.routes.conflict = o.ConflictCheck
	}
	if o.Probe != nil {
		s.routes.probe = o.Probe
	}
	s.routes.log = o.Log
	if o.StateDir != "" {
		if dir, err := store.OpenDir(o.StateDir); err != nil {
			o.Log.Warn("the DHCP relays' delegation routes can't be kept, so routes a stopped core leaves will stay", "error", err)
		} else {
			s.routes.attach(dir, o.Log)
		}
	}
	return s
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "dhcp-relay" }

// DependsOn implements recon.Subsystem: a relay binds its interface's address.
func (s *Subsystem) DependsOn() []string { return []string{"addresses", "routes"} }

// Prepare implements recon.Preparer.
func (s *Subsystem) Prepare(context.Context, *schema.Effective) {
	a := s.o.ReadAddrs()
	s.mu.Lock()
	s.addrs = a // running-state: every interface's addresses in the kernel, whatever the config
	s.mu.Unlock()
}

// State is each enabled relay's model, by row id.
type State map[string]Model

func strs(v schema.Value) []string {
	var out []string
	for _, it := range v.Items() {
		out = append(out, it.Str())
	}
	return out
}

func idBytes(v schema.Value, iface string, bad *string) []byte {
	switch {
	case v.IsWord("none") || v.IsZero():
		return nil
	case v.IsWord("interface"):
		return []byte(iface)
	}
	b, err := dhcpsrv.ParseAgentID(v.Str())
	if err != nil && *bad == "" {
		*bad = err.Error()
	}
	return b
}

// Desired implements recon.Subsystem.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	s.mu.Lock()
	addrs := s.addrs
	s.mu.Unlock()
	out := State{}
	for _, path := range []string{dhcpsrv.RelayPath, dhcpsrv.Relay6Path} {
		family := 4
		if path == dhcpsrv.Relay6Path {
			family = 6
		}
		for _, r := range e.Rows(path) {
			if !r.Enabled() {
				continue
			}
			iface := r.Get("interface").Str()
			m := Model{Family: family, Name: r.Get("name").Str(), Iface: iface, MaxHops: int(r.Get("max-hops").Int()), Upstream: r.Get("upstream-interface").Str()}
			for _, a := range strs(r.Get("servers")) {
				if ad, err := netip.ParseAddr(a); err == nil {
					m.Servers = append(m.Servers, ad)
				}
			}
			var badID string
			field := "giaddr"
			if family == 6 {
				field = "link-address"
			}
			own, exists := addrs[iface]
			if addrs == nil {
				exists = true
			}
			if v := r.Get(field); !v.IsWord("auto") && !v.IsZero() {
				m.Local, _ = netip.ParseAddr(v.Str())
			} else {
				m.Local = pick(own, family)
			}
			switch {
			case !exists:
				m.Waiting = "waiting-for-interface"
			case !m.Local.IsValid() && family == 4:
				m.Waiting = "waiting-for-address"
			case !m.Local.IsValid():
				m.Local = netip.IPv6Unspecified()
			}
			if family == 4 {
				m.AddInfo, m.Policy = r.Get("add-agent-info").Bool(), r.Get("agent-info-policy").Str()
				m.AllowDownstream = r.Get("allow-downstream-relays").Bool()
				m.CircuitID, m.RemoteID = idBytes(r.Get("circuit-id"), iface, &badID), idBytes(r.Get("remote-id"), iface, &badID)
				m.LinkSel, m.ServerID = r.Get("link-selection").Bool(), r.Get("server-id-override").Bool()
			} else {
				m.AllowDownstream = r.Get("allow-downstream-relays").Bool()
				m.InterfaceID, m.RemoteID = idBytes(r.Get("interface-id"), iface, &badID), idBytes(r.Get("remote-id"), iface, &badID)
				m.RemoteEnt, m.Subscriber = uint32(r.Get("remote-id-enterprise").Int()), idBytes(r.Get("subscriber-id"), iface, &badID)
				m.ClientLL, m.RoutePD = r.Get("client-link-layer").Bool(), r.Get("route-delegations").Bool()
				m.DelegMin, m.DelegMax = int(r.Get("delegation-min-length").Int()), int(r.Get("delegation-max-length").Int())
				m.MaxDeleg = int(r.Get("max-delegations").Int())
			}
			if badID != "" && m.Waiting == "" {
				// An id that does not decode must not run as no id at all.
				m.Waiting = "invalid-agent-id: " + badID
			}
			out[r.ID] = m
		}
	}
	return out, nil
}

// pick is an interface's first address of a family: for IPv6 the first global, as a server picks a
// network by it.
func pick(ps []netip.Prefix, family int) netip.Addr {
	var cands []netip.Addr
	for _, p := range ps {
		a := p.Addr()
		if family == 4 && a.Is4() || family == 6 && a.Is6() && !a.IsLinkLocalUnicast() {
			cands = append(cands, a)
		}
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].Less(cands[j]) })
	if len(cands) == 0 {
		return netip.Addr{}
	}
	// The order the kernel has them in is the order they were added, so the first is the primary.
	for _, p := range ps {
		a := p.Addr()
		if family == 4 && a.Is4() || family == 6 && a.Is6() && !a.IsLinkLocalUnicast() {
			return a
		}
	}
	return cands[0]
}

// Actual implements recon.Subsystem: the relays running now.
func (s *Subsystem) Actual(context.Context) (recon.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := State{}
	for id, in := range s.running {
		select {
		case <-in.done:
			continue
		default:
		}
		out[id] = in.m
	}
	return out, nil
}

type op struct {
	id   string
	m    Model
	stop bool
	// from is, for a new row that replaces a removed row's relay, the removed row's id: that relay is stopped
	// first.
	from string
}

// replacedRelays pairs each wanted relay that is not running with the running relay of a row the config no
// longer has, of the same family and name: by the new row's id, the old row's (A-5749). Each old relay goes
// to at most one new row, the first in id order.
func replacedRelays(d, a State) map[string]string {
	out := map[string]string{}
	var gone, fresh []string
	for id := range a {
		if _, ok := d[id]; !ok {
			gone = append(gone, id)
		}
	}
	if len(gone) == 0 {
		return out
	}
	for id := range d {
		if _, ok := a[id]; !ok {
			fresh = append(fresh, id)
		}
	}
	sort.Strings(gone)
	sort.Strings(fresh)
	for _, old := range gone {
		for _, id := range fresh {
			if out[id] == "" && d[id].Family == a[old].Family && d[id].Name == a[old].Name {
				out[id] = old
				break
			}
		}
	}
	return out
}

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(State)
	a, _ := actual.(State)
	var ops []recon.Op
	var ids []string
	for id := range d {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	replaces := replacedRelays(d, a)
	stopped := map[string]bool{}
	for _, old := range replaces {
		stopped[old] = true
	}
	for _, id := range ids {
		m := d[id]
		old, ok := a[id]
		if ok && reflect.DeepEqual(old, m) {
			continue
		}
		kind := "start"
		if ok {
			kind = "restart"
		}
		obj := fmt.Sprintf("relay%d %s on %s", m.Family, m.Name, m.Iface)
		detail := ""
		if m.Waiting != "" {
			detail = m.Waiting
		}
		if from := replaces[id]; from != "" {
			// A new row for a relay whose row this commit removes: a new object, so the old relay stops first and
			// takes its delegation routes with it, and the new one starts with the new row's settings only. Stopped
			// after, it would take the routes of the new one, which has its name.
			kind = "restart"
			detail = strings.TrimSuffix("a new row: the old relay stops and the new one starts; "+detail, "; ")
			ops = append(ops, recon.Op{Kind: kind, Object: obj, Detail: detail, Impact: schema.Live, Data: op{id: id, m: m, from: from}})
			continue
		}
		ops = append(ops, recon.Op{Kind: kind, Object: obj, Detail: detail, Impact: schema.Live, Data: op{id: id, m: m}})
	}
	for id, m := range a {
		if _, ok := d[id]; !ok && !stopped[id] {
			ops = append(ops, recon.Op{Kind: "stop", Object: fmt.Sprintf("relay%d %s on %s", m.Family, m.Name, m.Iface), Impact: schema.Live, Remove: true, Data: op{id: id, stop: true}})
		}
	}
	return ops
}

// Check implements recon.Subsystem.
func (s *Subsystem) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem: a relay that changed is stopped and started again, which
// loses nothing but a message in flight, as relays keep no state of their own.
func (s *Subsystem) Apply(ctx context.Context, ops []recon.Op) error {
	for _, o := range ops {
		x := o.Data.(op)
		s.mu.Lock()
		old := s.running[x.id]
		delete(s.running, x.id)
		if x.from != "" {
			old = s.running[x.from]
			delete(s.running, x.from)
		}
		s.mu.Unlock()
		if old != nil {
			old.cancel()
			<-old.done
			// A relay that stopped or changed holds no delegation routes: they were made for
			// the old one, and would stay in the kernel for the delegation's lifetime (A-1162).
			if old.m.Family == 6 {
				s.routes.dropRelay(old.m.Name)
			}
		}
		if x.stop {
			continue
		}
		in := &instance{m: x.m, c: &Counters{kick: s.kick}, done: make(chan struct{})}
		rctx, cancel := context.WithCancel(context.Background())
		in.cancel = cancel
		if x.m.Waiting != "" {
			// Kept, so status says why; it starts when the next pass finds its interface.
			go func() { <-rctx.Done(); close(in.done) }()
		} else {
			ready := make(chan error, 1)
			go func() {
				defer close(in.done)
				if x.m.Family == 4 {
					in.err = run4(rctx, x.m, in.c, s.o.Log, ready)
				} else {
					in.err = run6(rctx, x.m, in.c, s.o.Log, s.routes, ready)
				}
				if in.err != nil {
					s.o.Log.Warn("a DHCP relay stopped", "relay", x.m.Name, "error", in.err)
				}
			}()
			if err := <-ready; err != nil {
				cancel()
				<-in.done
				return fmt.Errorf("relay %s: %w", x.m.Name, err)
			}
		}
		s.mu.Lock()
		s.running[x.id] = in
		s.mu.Unlock()
	}
	return nil
}

// Verify implements recon.Subsystem: each relay that should be running is.
func (s *Subsystem) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	d := desired.(State)
	a, _ := s.Actual(ctx)
	var out []recon.Drift
	for id, m := range d {
		if _, ok := a.(State)[id]; !ok {
			out = append(out, recon.Drift{Object: "relay " + m.Name, Field: "running", Want: "running", Got: "stopped"})
		}
	}
	return out
}

// Run keeps delegated routes to their lifetimes until ctx ends, and asks for a pass when a relay
// raises a condition it hadn't, so the alarm is up at once rather than at the next periodic pass.
func (s *Subsystem) Run(ctx context.Context, env *recon.ActionEnv) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.routes.expire()
		case <-s.kick:
			if env != nil && env.Reconcile != nil {
				if err := env.Reconcile(ctx, "a DHCP relay raised an alarm"); err != nil {
					s.o.Log.Warn("a pass for a DHCP relay's alarm", "error", err)
				}
			}
		}
	}
}

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string { return []string{dhcpsrv.RelayPath, dhcpsrv.Relay6Path} }

// Status implements recon.StatusSource.
func (s *Subsystem) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	out := map[string]any{"state": "disabled", "listening-on": []string{}, "requests": 0, "replies": 0, "dropped-hops": 0, "dropped-malformed": 0,
		"dropped-unknown-server": 0, "dropped-send": 0, "dropped-fault": 0, "last-request": "", "last-reply": ""}
	if row.Path() == dhcpsrv.RelayPath {
		out["giaddr"], out["dropped-agent-info"], out["dropped-no-address"] = "", 0, 0
	} else {
		out["link-address"], out["delegations"] = "", []string{}
		out["dropped-delegations"] = 0
	}
	out["dropped-downstream-relay"] = 0
	out["dropped-wrong-interface"] = 0
	s.mu.Lock()
	in := s.running[row.ID]
	s.mu.Unlock()
	if in == nil {
		return out, nil
	}
	out["state"] = "running"
	if in.m.Waiting != "" {
		out["state"] = in.m.Waiting
	}
	select {
	case <-in.done:
		if in.m.Waiting == "" {
			out["state"] = "failed"
			if in.err != nil {
				out["state"] = "failed: " + in.err.Error()
			}
		}
	default:
	}
	c := in.c
	out["requests"], out["replies"], out["dropped-hops"], out["dropped-malformed"] = c.Requests.Load(), c.Replies.Load(), c.Hops.Load(), c.Malformed.Load()
	out["dropped-unknown-server"], out["dropped-send"], out["dropped-fault"] = c.Unknown.Load(), c.Send.Load(), c.Fault.Load()
	c.mu.Lock()
	out["last-request"], out["last-reply"] = c.LastRequest, c.LastReply
	if c.Listening != nil {
		out["listening-on"] = append([]string(nil), c.Listening...)
	}
	c.mu.Unlock()
	if in.m.Family == 4 {
		out["giaddr"], out["dropped-agent-info"], out["dropped-no-address"] = in.m.Local.String(), c.AgentInfo.Load(), c.NoAddr.Load()
	} else {
		out["link-address"] = in.m.Local.String()
		out["delegations"] = s.routes.list(in.m.Name)
		out["dropped-delegations"] = c.Deleg.Load()
	}
	out["dropped-downstream-relay"] = c.Downstream.Load()
	out["dropped-wrong-interface"] = c.WrongIface.Load()
	return out, nil
}

// Alerts implements recon.Alerter: each condition a relay raised in the last ten minutes is an
// alarm, dhcp-relay-<kind>:<family>/<name>, saying what it last was.
func (s *Subsystem) Alerts(context.Context, recon.State) []recon.Alert {
	s.mu.Lock()
	ins := make([]*instance, 0, len(s.running))
	for _, in := range s.running {
		ins = append(ins, in)
	}
	s.mu.Unlock()
	var out []recon.Alert
	for _, in := range ins {
		for kind, detail := range in.c.recent() {
			out = append(out, recon.Alert{Kind: fmt.Sprintf("dhcp-relay-%s:%d/%s", kind, in.m.Family, in.m.Name), Detail: detail})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}
