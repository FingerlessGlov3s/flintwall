package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"flintwall.org/flintwall/addons/vpn-manager/engine"
	"flintwall.org/flintwall/addons/vpn-manager/provider"
	"flintwall.org/flintwall/addons/vpn-manager/provider/fake"
	"flintwall.org/flintwall/sdk/addon"
)

const (
	root        = "/addon/vpn-manager"
	tunnelPath  = root + "/tunnel"
	wgPath      = "/interface/wireguard"
	peerPath    = "/interface/wireguard/peer"
	addrPath    = "/ip/address"
	addr6Path   = "/ipv6/address"
	viewSrvPath = "/ip/dns/view-server"
	// every is how often each tunnel is stepped.
	every = 10 * time.Second
)

func run() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	c, err := addon.New()
	if err != nil {
		log.Fatal(err)
	}
	m := &manager{c: c, dir: "/data", tunnels: map[string]*tunnel{}, keys: wgKeys, poke: make(chan struct{}, 1)}
	go m.watch(ctx)
	ready := false
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := m.pass(ctx, time.Now()); err != nil {
			c.Log(ctx, "warn", err.Error())
		} else if !ready {
			ready = c.Ready(ctx) == nil
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.poke:
		}
	}
}

// watch holds the event connection, for the box's HA role: a change of role is acted on at once.
func (m *manager) watch(ctx context.Context) {
	for ctx.Err() == nil {
		m.c.Watch(ctx, []string{"system.ha.state"}, addon.Handler{
			Update: func(ev string, state map[string]json.RawMessage) {
				if ev == addon.HAEvent {
					m.setRole(state)
				}
			},
		})
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
}

// setRole takes the box's role from the HA event's state and wakes the pass.
func (m *manager) setRole(state map[string]json.RawMessage) {
	publish, role := addon.MayPublish(state)
	m.mu.Lock()
	m.publish, m.role, m.heard = publish, role, true
	m.mu.Unlock()
	select {
	case m.poke <- struct{}{}:
	default:
	}
}

func wgKeys() (string, string, error) {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return "", "", err
	}
	return k.String(), k.PublicKey().String(), nil
}

// manager runs an engine for each tunnel row, made again when a row's settings change.
type manager struct {
	c       *addon.Client
	dir     string
	keys    engine.KeyMaker
	prov    provider.Provider
	tunnels map[string]*tunnel // by the row's id
	poke    chan struct{}
	// mu guards the role: publish is whether this box is the active one of its pair, or has no pair, and
	// holds a provider connection. heard is false until a role has arrived, and until then nothing is
	// started and nothing let go, so a restart on the active box keeps its connection (A-3972).
	mu      sync.Mutex
	publish bool
	heard   bool
	role    string
	// Provider makes the provider from the singleton row. Nil uses the fake, the one driver this
	// package has.
	Provider func(row map[string]any) provider.Provider
}

type tunnel struct {
	cfg config
	e   *engine.Engine
	box *sdkBox
}

// config is one tunnel row as the engine and the box adapter need it. Reads give stored fields
// only, so every default is applied here.
type config struct {
	ID, Name     string
	Interface    string // the WireGuard tunnel's id
	PortService  string // the dynamic service's id the forwarded port goes in (A-710), or ""
	ResolverView string // the resolver view's id, or ""
	NotifyURL    bool   // notify-url is set: the core reads the URL itself (A-717)
	S            engine.Settings
}

func (m *manager) pass(ctx context.Context, now time.Time) error {
	if m.prov == nil {
		single, err := m.c.Row(ctx, root, "")
		if err != nil {
			return fmt.Errorf("reading %s: %w", root, err)
		}
		if m.Provider != nil {
			m.prov = m.Provider(single)
		} else {
			m.prov = fake.New(time.Now)
		}
	}
	rows, err := m.c.Rows(ctx, tunnelPath)
	if err != nil {
		return fmt.Errorf("reading %s: %w", tunnelPath, err)
	}
	m.mu.Lock()
	publish, heard := m.publish, m.heard
	m.mu.Unlock()
	seen := map[string]bool{}
	var problems []string
	for _, r := range rows {
		cfg, err := parseConfig(r)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		seen[cfg.ID] = true
		if disabled, _ := r["disabled"].(bool); disabled {
			// A disabled row's grants have ended and the core has withdrawn what it published, so the peer is
			// gone and the addon must not read that as a dead server and change it after min-switch-interval
			// (F6). It lets go of what it holds on record, forgets the server, and connects again at once when the
			// row is enabled. Nothing is asked of the provider.
			t := m.tunnels[cfg.ID]
			if t == nil {
				t = m.start(ctx, cfg)
				m.tunnels[cfg.ID] = t
			}
			msg := "this tunnel is disabled, so it holds no connection to the provider; enable it to connect"
			if err := t.e.Release(ctx); err != nil {
				problems = append(problems, "tunnel "+cfg.Name+": "+err.Error())
				msg += "; letting go of what it holds failed, and is tried again: " + err.Error()
			}
			m.c.ReportRow(ctx, tunnelPath, cfg.ID, map[string]any{"state": "disabled", "message": msg, "port": 0})
			continue
		}
		if !heard {
			// The role is not known: nothing is started, asked of the provider or withdrawn, and the row
			// says so. Whatever the box holds stays as it is.
			m.c.ReportRow(ctx, tunnelPath, cfg.ID, map[string]any{"state": "standby", "message": "the box's role in its pair has not been heard yet, so nothing is connected or let go until it is"})
			continue
		}
		t := m.tunnels[cfg.ID]
		if t == nil || !reflect.DeepEqual(t.cfg, cfg) {
			t = m.start(ctx, cfg)
			m.tunnels[cfg.ID] = t
		}
		if !publish {
			// A standby holds no connection to the provider: its peer, addresses, resolvers and port are
			// withdrawn, and the provider is not asked for anything. The active box has the one the
			// subscription allows (A-3972).
			msg := "this box is not the active box of its pair, so it holds no connection to the provider; the active box does"
			if err := t.e.Release(ctx); err != nil {
				problems = append(problems, "tunnel "+cfg.Name+": "+err.Error())
				msg += "; letting go of what it holds failed, and is tried again: " + err.Error()
			}
			m.c.ReportRow(ctx, tunnelPath, cfg.ID, map[string]any{"state": "standby", "message": msg, "port": 0})
			continue
		}
		t.e.Step(ctx, now)
	}
	// A row that's gone ended its grants, and the core withdrew what it published.
	for id := range m.tunnels {
		if !seen[id] {
			delete(m.tunnels, id)
			os.Remove(m.statePath(id))
		}
	}
	summary := fmt.Sprintf("%d tunnels", len(m.tunnels))
	if m.Provider == nil {
		// This package has the fake driver alone: its server keys are not keys, and no real server is
		// reached. A provider's own package adds its driver.
		summary += "; the fake provider only, so no real server is reached"
	}
	if len(problems) > 0 {
		summary += "; " + strings.Join(problems, "; ")
	}
	return m.c.Status(ctx, summary, false)
}

// saved is what's kept for a tunnel in /data: the engine's state, and the ids of what it published.
type saved struct {
	Engine    engine.State `json:"engine"`
	Published published    `json:"published"`
}

type published struct {
	Peer      string   `json:"peer,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	// Addresses6 are the IPv6 addresses' ids, in /ipv6/address.
	Addresses6 []string `json:"addresses6,omitempty"`
	Resolvers  []string `json:"resolvers,omitempty"`
}

func (m *manager) statePath(id string) string { return filepath.Join(m.dir, "tunnel-"+id+".json") }

func (m *manager) start(ctx context.Context, cfg config) *tunnel {
	var sv saved
	if b, err := os.ReadFile(m.statePath(cfg.ID)); err == nil {
		json.Unmarshal(b, &sv)
	}
	box := &sdkBox{c: m.c, cfg: cfg, pub: sv.Published}
	t := &tunnel{cfg: cfg, box: box}
	t.e = engine.New(cfg.S, m.prov, box, m.keys, sv.Engine)
	save := func() {
		st := saved{Engine: t.e.State(), Published: box.pub}
		if b, err := json.Marshal(st); err == nil {
			os.WriteFile(m.statePath(cfg.ID), b, 0o600)
		}
	}
	t.e.Changed = func(engine.State) { save() }
	t.e.PortChanged = func(port int) { box.notifyPort(port, t.e.State()) }
	box.saved = save
	return t
}

func str(r map[string]any, k string) string { s, _ := r[k].(string); return s }

func num(r map[string]any, k string, def int) int {
	switch v := r[k].(type) {
	case float64:
		return int(v)
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	}
	return def
}

var durPart = regexp.MustCompile(`([0-9]+)(w|d|h|m|s)`)

// dur reads a duration as the box writes one, such as 5m, 1d or 3m10s.
func dur(r map[string]any, k string, def time.Duration) (time.Duration, error) {
	s := str(r, k)
	if s == "" {
		return def, nil
	}
	parts := durPart.FindAllStringSubmatch(s, -1)
	if strings.Join(durPart.FindAllString(s, -1), "") != s || len(parts) == 0 {
		return 0, fmt.Errorf("%s: %q isn't a duration", k, s)
	}
	unit := map[string]time.Duration{"w": 7 * 24 * time.Hour, "d": 24 * time.Hour, "h": time.Hour, "m": time.Minute, "s": time.Second}
	var d time.Duration
	for _, p := range parts {
		n, _ := strconv.Atoi(p[1])
		d += time.Duration(n) * unit[p[2]]
	}
	return d, nil
}

func parseConfig(r map[string]any) (config, error) {
	c := config{ID: str(r, "id"), Name: str(r, "name"), Interface: str(r, "interface"), PortService: str(r, "port-service"), ResolverView: str(r, "resolver-view"), NotifyURL: str(r, "notify-url") != "", S: engine.Defaults()}
	if c.ID == "" || c.Interface == "" {
		return c, fmt.Errorf("tunnel %q: no id or interface", c.Name)
	}
	c.S.Region, c.S.Country = str(r, "region"), str(r, "country")
	if fs, ok := r["features"].([]any); ok {
		for _, f := range fs {
			if s, ok := f.(string); ok {
				c.S.Features = append(c.S.Features, s)
			}
		}
		sort.Strings(c.S.Features)
	}
	c.S.PortForward, _ = r["port-forward"].(bool)
	c.S.Keepalive = num(r, "keepalive", c.S.Keepalive)
	var err error
	for _, d := range []struct {
		k   string
		dst *time.Duration
	}{{"handshake-timeout", &c.S.HandshakeTimeout}, {"min-switch-interval", &c.S.MinSwitchInterval}, {"port-refresh", &c.S.PortRefresh}, {"key-rotation", &c.S.KeyRotation}, {"probe-interval", &c.S.ProbeInterval}} {
		if *d.dst, err = dur(r, d.k, *d.dst); err != nil {
			return c, fmt.Errorf("tunnel %s: %w", c.Name, err)
		}
	}
	return c, nil
}

// sdkBox is engine.Box through the addon API: the tunnel's peer and addresses are rows the addon
// publishes, scoped by its grant to this tunnel, its key a claimed field, and the forwarded port the
// ports of the dynamic service the row grants (A-710).
type sdkBox struct {
	c     *addon.Client
	cfg   config
	pub   published
	saved func()
}

func (b *sdkBox) save() {
	if b.saved != nil {
		b.saved()
	}
}

func (b *sdkBox) PublicKey(ctx context.Context) (string, error) {
	st, err := b.c.ReadStatus(ctx, wgPath, b.cfg.Interface)
	if err != nil {
		return "", err
	}
	k := str(st, "public-key")
	if k == "" {
		return "", fmt.Errorf("the tunnel has no key yet")
	}
	return k, nil
}

// LocalNets are the networks of the box's own addresses on every interface but this tunnel's.
func (b *sdkBox) LocalNets(ctx context.Context) ([]netip.Prefix, error) {
	w, err := b.c.Row(ctx, wgPath, b.cfg.Interface)
	if err != nil {
		return nil, err
	}
	rows, err := kernelAddresses(ctx, b.c)
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, r := range rows {
		if str(r, "interface") == str(w, "name") {
			continue
		}
		if p, err := netip.ParsePrefix(str(r, "address")); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out, nil
}

func (b *sdkBox) HandshakeAge(ctx context.Context) (time.Duration, bool, error) {
	if b.pub.Peer == "" {
		return 0, false, nil
	}
	st, err := b.c.ReadStatus(ctx, peerPath, b.pub.Peer)
	if err != nil {
		return 0, false, err
	}
	if present, ok := st["present"].(bool); ok && !present {
		return 0, false, nil
	}
	return time.Duration(num(st, "last-handshake-age", 0)) * time.Second, true, nil
}

// ReplacePeer withdraws the old peer, then publishes the new (A-786). The box refuses two peers of
// one tunnel with the same allowed address (E-WG-ALLOWED), so the new can't go in first: for that
// moment the tunnel has no peer, and what's routed to it is dropped, never sent elsewhere.
func (b *sdkBox) ReplacePeer(ctx context.Context, p engine.Peer) error {
	var allowed []string
	for _, a := range p.Allowed {
		allowed = append(allowed, a.String())
	}
	if old := b.pub.Peer; old != "" {
		if err := b.c.Withdraw(ctx, peerPath, old); err != nil && !notFound(err) {
			return fmt.Errorf("withdrawing the old peer: %w", err)
		}
		b.pub.Peer = ""
		b.save()
	}
	r, err := b.c.Publish(ctx, peerPath, map[string]any{
		"interface": b.cfg.Interface, "public-key": p.PublicKey, "name": "vpn-manager",
		"endpoint-address": p.Endpoint.Addr().String(), "endpoint-port": int(p.Endpoint.Port()),
		"allowed-address": allowed, "persistent-keepalive": p.Keepalive,
	})
	if err != nil {
		return err
	}
	b.pub.Peer = r.ID
	b.save()
	return nil
}

func notFound(err error) bool {
	e, ok := err.(*addon.Error)
	return ok && e.Status == 404
}

// replaceRows publishes rows, then withdraws the ones they replace.
// replaceRows publishes rows at path and withdraws the old ones. alt is where an old id can be instead: state
// saved before IPv4 and IPv6 had tables of their own lists an IPv6 address's id with the IPv4 ones, and the core
// moved the row to /ipv6/address with its id (A-5275), so one not at path is withdrawn there.
func (b *sdkBox) replaceRows(ctx context.Context, path, alt string, old []string, rows []map[string]any) ([]string, error) {
	var ids []string
	for _, r := range rows {
		res, err := b.c.Publish(ctx, path, r)
		if err != nil {
			// What went in stays on record, so the next try withdraws it with the rest.
			return append(ids, old...), err
		}
		ids = append(ids, res.ID)
	}
	for _, id := range old {
		err := b.c.Withdraw(ctx, path, id)
		if err != nil && notFound(err) && alt != "" {
			err = b.c.Withdraw(ctx, alt, id)
		}
		if err != nil && !notFound(err) {
			return append(ids, id), err
		}
	}
	return ids, nil
}

func (b *sdkBox) SetAddresses(ctx context.Context, addrs []netip.Prefix) error {
	name, err := b.tunnelName(ctx)
	if err != nil {
		return err
	}
	// Each address goes to its family's table (A-5222).
	var rows4, rows6 []map[string]any
	for _, a := range addrs {
		r := map[string]any{"address": a.String(), "interface": name}
		if a.Addr().Is4() {
			rows4 = append(rows4, r)
		} else {
			rows6 = append(rows6, r)
		}
	}
	ids, err := b.replaceRows(ctx, addrPath, addr6Path, b.pub.Addresses, rows4)
	b.pub.Addresses = ids
	ids6, err6 := b.replaceRows(ctx, addr6Path, "", b.pub.Addresses6, rows6)
	b.pub.Addresses6 = ids6
	b.save()
	if err == nil {
		err = err6
	}
	return err
}

func (b *sdkBox) tunnelName(ctx context.Context) (string, error) {
	r, err := b.c.Row(ctx, wgPath, b.cfg.Interface)
	if err != nil {
		return "", err
	}
	if n := str(r, "name"); n != "" {
		return n, nil
	}
	return "", fmt.Errorf("the tunnel has no name")
}

// DropPeer withdraws the tunnel's peer, if the addon has published one.
func (b *sdkBox) DropPeer(ctx context.Context) error {
	if b.pub.Peer == "" {
		return nil
	}
	if err := b.c.Withdraw(ctx, peerPath, b.pub.Peer); err != nil && !notFound(err) {
		return err
	}
	b.pub.Peer = ""
	b.save()
	return nil
}

func (b *sdkBox) SetPrivateKey(ctx context.Context, key string) error {
	_, err := b.c.Set(ctx, wgPath, b.cfg.Interface, map[string]any{"private-key": key}, nil)
	return err
}

// SetPort makes the forwarded port the ports of the dynamic service the tunnel row grants, with
// set-ports (A-710), and none when there's no port, so the service matches nothing. The service's
// protocols are the operator's. Where it goes is the operator's dest-nat row naming the service with
// dst-service: the same port inside by default, which a peer-to-peer program needs, as it tells its
// peers the port it listens on. With no service, the port is only shown in status.
func (b *sdkBox) SetPort(ctx context.Context, port int) error {
	if b.cfg.PortService == "" {
		return nil
	}
	ports := []string{}
	if port != 0 {
		ports = append(ports, strconv.Itoa(port))
	}
	return b.c.SetPorts(ctx, b.cfg.PortService, ports)
}

// Report is the tunnel row's status.
func (b *sdkBox) Report(ctx context.Context, r engine.Report) {
	state := "connected"
	switch {
	case !r.Connected:
		state = "not-connected"
	case r.Degraded:
		state = "degraded"
	}
	b.c.ReportRow(ctx, tunnelPath, b.cfg.ID, map[string]any{"state": state, "message": r.Text, "server": r.Server, "port": r.Port, "switches": r.Switches, "provider-mtu": r.MTU, "probe": r.Probe})
}

// SetResolvers publishes the provider's in-tunnel resolvers into the resolver view the tunnel row
// grants (A-331), so the zone's own unbound asks them through the tunnel. With no view, any it
// published go.
func (b *sdkBox) SetResolvers(ctx context.Context, addrs []netip.Addr) error {
	var rows []map[string]any
	if b.cfg.ResolverView != "" {
		for _, a := range addrs {
			rows = append(rows, map[string]any{"view": b.cfg.ResolverView, "address": a.String(), "description": "vpn-manager " + b.cfg.Name})
		}
	}
	ids, err := b.replaceRows(ctx, viewSrvPath, "", b.pub.Resolvers, rows)
	b.pub.Resolvers = ids
	b.save()
	return err
}

// Probe asks the provider's first resolver of a family the tunnel has an address of for the root's
// NS, from that address, so it goes through the tunnel (the box's routing sends what leaves from a
// tunnel's address out of it). Any answer to the query is traffic through the tunnel.
func (b *sdkBox) Probe(ctx context.Context, reg provider.Registration) error {
	for _, r := range reg.DNS {
		for _, a := range reg.Addresses {
			if a.Addr().Is4() == r.Is4() {
				return probeDNS(ctx, a.Addr(), r, 5*time.Second)
			}
		}
	}
	return engine.ErrNoProbe
}

// notifyPort tells the tunnel row's notify-url of a new forwarded port, through the box's webhook
// queue (A-717): the addon names its row and field, and the core reads the URL the operator set.
func (b *sdkBox) notifyPort(port int, st engine.State) {
	if !b.cfg.NotifyURL {
		return
	}
	data := map[string]string{"tunnel": b.cfg.Name, "port": strconv.Itoa(port)}
	if st.Server != nil {
		data["server"] = st.Server.Name
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := b.c.Notify(ctx, tunnelPath, b.cfg.ID, "notify-url", "port-changed", data); err != nil {
		b.c.Log(ctx, "warn", fmt.Sprintf("tunnel %s: notify-url of port %d: %v", b.cfg.Name, port, err))
	}
}

// kernelAddresses reads the box's addresses from both families' tables: IPv4 in /ip/address and IPv6 in
// /ipv6/address (A-5222).
func kernelAddresses(ctx context.Context, c *addon.Client) ([]map[string]any, error) {
	rows, err := c.KernelRows(ctx, addrPath)
	if err != nil {
		return nil, err
	}
	rows6, err := c.KernelRows(ctx, addr6Path)
	if err != nil {
		return nil, err
	}
	return append(rows[:len(rows):len(rows)], rows6...), nil
}
