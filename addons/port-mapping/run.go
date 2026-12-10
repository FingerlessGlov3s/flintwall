package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"

	"flintwall.org/flintwall/addons/port-mapping/instance"
	"flintwall.org/flintwall/addons/port-mapping/table"
	"flintwall.org/flintwall/addons/port-mapping/upnp"
	"flintwall.org/flintwall/addons/port-mapping/wire"
	"flintwall.org/flintwall/sdk/addon"
)

const (
	root         = "/addon/port-mapping"
	instancePath = root + "/instance"
	rulePath     = root + "/rule"
	addrPath     = "/ip/address"
	addr6Path    = "/ipv6/address"
	wgPath       = "/interface/wireguard"
	entryPath    = "/firewall/port-map/entry"
	every        = 10 * time.Second
)

func run() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	c, err := addon.New()
	if err != nil {
		log.Fatal(err)
	}
	m := newManager(c, "/data", wire.Port)
	m.srv.errors = func(err error) { c.Log(ctx, "warn", err.Error()) }
	defer m.srv.close()
	m.up.errors = m.srv.errors
	defer m.up.close()
	go m.watch(ctx)
	ready := false
	t := time.NewTicker(every)
	defer t.Stop()
	ssdpAlive := time.NewTicker(upnp.AnnounceEvery * time.Second)
	defer ssdpAlive.Stop()
	for {
		if err := m.pass(ctx); err != nil {
			c.Log(ctx, "warn", err.Error())
		} else if !ready {
			ready = c.Ready(ctx) == nil
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.poke:
		case <-ssdpAlive.C:
			m.up.announce()
		}
	}
}

type manager struct {
	c   *addon.Client
	dir string
	now func() time.Time
	srv *server
	up  *upnpServer
	// index is an interface's number by name; tests replace it. A link-local address is bound and a group
	// joined by number, as the sandbox gives the addon no other way to look an interface up.
	index     func(name string) (int, error)
	mu        sync.Mutex
	instances map[string]*running
	poke      chan struct{}

	// reconcileDue says the box's list of the addon's entries has to be checked against what the instances
	// hold: at start, and after the event connection drops and is made again, as when the core restarts (A-2490).
	reconcileDue atomic.Bool
	// publish is whether this box may add port map entries: it is the active box of its pair, or has no
	// pair. It is false until the box's role is heard, so a standby adds nothing in the moments after the
	// addon starts. The protocols are served either way.
	publish atomic.Bool
	// roleHeard is whether the box's HA role has arrived since the addon started. Until it has, an instance
	// is held: it neither makes nor ends anything.
	roleHeard atomic.Bool
	// recheckUntil (unix nanoseconds) keeps reconcileDue set for a while after a publish that was not
	// answered: the box may apply it later than the first look.
	recheckUntil atomic.Int64

	evMu       sync.Mutex
	neighbours map[string]bool // addresses in the neighbour table now
	neighKnown bool            // the neighbour state has arrived since the connection was made
	leases     map[string]bool // true: a lease now; false: had one, now ended
}

// recheckFor is how long after an unanswered publish the box's list is looked at on every pass: the
// request may be applied well after the addon's own timeout.
const recheckFor = 2 * time.Minute

type running struct {
	cfg config
	in  *instance.Instance
	up  *upnp.Handler // nil with upnp=off
}

func newManager(c *addon.Client, dir string, port uint16) *manager {
	m := &manager{c: c, dir: dir, now: time.Now, index: ifIndex, instances: map[string]*running{}, poke: make(chan struct{}, 1),
		neighbours: map[string]bool{}, leases: map[string]bool{}}
	m.reconcileDue.Store(true)
	m.srv = newServer(port, m.handle)
	m.up = newUPnPServer(upnp.HTTPPort)
	return m
}

func (m *manager) handle(inst string, pkt []byte, src netip.Addr) []byte {
	m.mu.Lock()
	r := m.instances[inst]
	m.mu.Unlock()
	if r == nil {
		return nil
	}
	return wire.Handle(r.in, wire.Enabled{NATPMP: r.cfg.NATPMP, PCP: r.cfg.PCP}, pkt, src)
}

// watch holds the event connection: neighbours and leases end mappings, and an address change looks
// again at once; the core's validate calls come on it too.
func (m *manager) watch(ctx context.Context) {
	for ctx.Err() == nil {
		m.c.Watch(ctx, []string{"interface.address", "neighbor", "dhcp.lease", "system.ha.state"}, addon.Handler{
			Update:   m.onEvent,
			Validate: m.validate,
		})
		m.reconcileDue.Store(true)
		select {
		case m.poke <- struct{}{}:
		default:
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
}

// onEvent takes an event's state. An address change looks again at once; a neighbour's or a lease's
// change waits for the next timed pass, as each pass reads the box several times and a device that makes
// neighbour entries come and go would otherwise keep the passes running back to back.
func (m *manager) onEvent(ev string, state map[string]json.RawMessage) {
	m.evMu.Lock()
	switch ev {
	case "neighbor":
		m.neighbours = map[string]bool{}
		m.neighKnown = true
		for k, v := range state {
			var n struct{ State string }
			json.Unmarshal(v, &n)
			if _, a, ok := strings.Cut(k, " "); ok && n.State != "failed" && n.State != "incomplete" && n.State != "none" {
				m.neighbours[a] = true
			}
		}
	case "dhcp.lease":
		for a := range m.leases {
			if _, ok := state[a]; !ok {
				m.leases[a] = false
			}
		}
		for a := range state {
			m.leases[a] = true
		}
	}
	m.evMu.Unlock()
	if ev == addon.HAEvent {
		pub, _ := addon.MayPublish(state)
		m.publish.Store(pub)
		m.roleHeard.Store(true)
	} else if ev != "interface.address" {
		return
	}
	select {
	case m.poke <- struct{}{}:
	default:
	}
}

func (m *manager) validate(_ context.Context, req addon.ValidateRequest) []addon.ValidateProblem {
	var out []addon.ValidateProblem
	for _, ch := range req.Changes {
		if ch.Op == "delete" {
			continue
		}
		var err error
		switch ch.Path {
		case instancePath:
			_, err = parseInstance(ch.Row)
		case rulePath:
			_, _, err = parseRule(ch.Row)
		}
		if err != nil {
			out = append(out, addon.ValidateProblem{Path: ch.Path, ID: ch.ID, Message: err.Error()})
		}
	}
	return out
}

func (m *manager) statePath(id string) string { return filepath.Join(m.dir, "instance-"+id+".json") }

// pass reads the config and the box, and steps each instance.
func (m *manager) pass(ctx context.Context) error {
	rows, err := m.c.Rows(ctx, instancePath)
	if err != nil {
		return fmt.Errorf("reading %s: %w", instancePath, err)
	}
	ruleRows, err := m.c.Rows(ctx, rulePath)
	if err != nil {
		return fmt.Errorf("reading %s: %w", rulePath, err)
	}
	kernel, err := kernelAddresses(ctx, m.c)
	if err != nil {
		return fmt.Errorf("reading the box's addresses: %w", err)
	}
	taken, err := m.wireGuardPorts(ctx)
	if err != nil {
		return err
	}
	rules := map[string][]table.Rule{}
	for _, r := range ruleRows {
		inst, rule, err := parseRule(r)
		if err == nil && !boolOr(r, "disabled", false) {
			rules[inst] = append(rules[inst], rule)
		}
	}
	m.evMu.Lock()
	neigh := []netip.Addr{}
	if !m.neighKnown {
		neigh = nil
	}
	for a := range m.neighbours {
		if ad, err := netip.ParseAddr(a); err == nil {
			neigh = append(neigh, ad)
		}
	}
	leases := map[string]bool{}
	for k, v := range m.leases {
		leases[k] = v
	}
	m.evMu.Unlock()

	m.mu.Lock()
	seen := map[string]bool{}
	bind := map[netip.Addr]string{}
	up := upnpWant{handlers: map[string]*upnp.Handler{}, addrs: map[netip.Addr]string{}, ifaces: map[string]ifaceWant{}}
	var problems []string
	ifnums := map[string]int{}
	ifnum := func(name string) (int, bool) {
		if n, ok := ifnums[name]; ok {
			return n, n > 0
		}
		n, err := m.index(name)
		if err != nil || n <= 0 {
			ifnums[name] = 0
			problems = append(problems, fmt.Sprintf("interface %s has no number the addon can read (%v), so nothing is bound on its link-local address and no discovery is served there", name, err))
			return 0, false
		}
		ifnums[name] = n
		return n, true
	}
	type step struct {
		r   *running
		wan netip.Addr
	}
	var steps []step
	for _, row := range rows {
		id := str(row, "id")
		if id == "" {
			continue
		}
		cfg, err := parseInstance(row)
		if err != nil {
			problems = append(problems, err.Error())
			m.c.ReportRow(ctx, instancePath, id, map[string]any{"state": "error", "message": err.Error()})
			continue
		}
		if cfg.Disabled {
			m.c.ReportRow(ctx, instancePath, id, map[string]any{"state": "disabled", "message": "disabled: nothing is served, and its mappings are gone"})
			continue
		}
		seen[id] = true
		r := m.instances[id]
		if r == nil || r.cfg.Hash != cfg.Hash {
			var st instance.State
			if r != nil && r.cfg.PortMap != cfg.PortMap {
				// Its entries are in the old map: they go, and devices map again. Any the box would not
				// withdraw stay owed, in the new instance.
				r.in.Release(ctx)
				st.Owed = r.in.State().Owed
			} else if r != nil {
				st = r.in.State()
			} else if b, err := os.ReadFile(m.statePath(id)); err == nil {
				json.Unmarshal(b, &st)
			}
			r = &running{cfg: cfg}
			box := &sdkBox{m: m, cfg: cfg}
			r.in = instance.New(cfg.S, cfg.AllowPrivate, cfg.Hash, box, st, m.now)
			box.in = r.in
			if !m.roleHeard.Load() {
				r.in.Hold()
			}
			if cfg.UPnP != upnp.Off {
				r.up = &upnp.Handler{C: upnp.Config{Version: cfg.UPnP, UUID: m.uuid(id), Eventing: cfg.Eventing, Pinholes: cfg.S.IPv6Pinholes, MaxLifetime: cfg.S.MaxLifetime},
					M: r.in, Now: m.now, Events: &upnp.Events{Send: upnp.HTTPSend, Now: m.now}}
				box.up = r.up
			}
			r.in.Uncertain = func() {
				m.recheckUntil.Store(m.now().Add(recheckFor).UnixNano())
				m.reconcileDue.Store(true)
			}
			r.in.Changed = func(st instance.State) {
				if b, err := json.Marshal(st); err == nil {
					os.WriteFile(m.statePath(id), b, 0o600)
				}
			}
			m.instances[id] = r
		}
		// A box that is not the active one serves the protocols and adds no entry; a change of role
		// withdraws or starts afresh here, before anything is stepped.
		if m.roleHeard.Load() {
			r.in.SetActive(ctx, m.publish.Load())
		}
		var served []netip.Prefix
		for _, k := range kernel {
			ifc := str(k, "interface")
			if !contains(cfg.Interfaces, ifc) || flag(k, "tentative") || flag(k, "dad-failed") || flag(k, "temporary") {
				continue
			}
			p, err := netip.ParsePrefix(str(k, "address"))
			if err != nil {
				continue
			}
			a := p.Addr()
			zone := ""
			if a.Is6() && a.IsLinkLocalUnicast() || r.up != nil && !(a.Is4() && a.IsLinkLocalUnicast()) {
				n, ok := ifnum(ifc)
				if !ok {
					continue // said in the status; nothing is bound by a name the sandbox cannot look up
				}
				zone = strconv.Itoa(n)
			}
			if r.up != nil && !(a.Is4() && a.IsLinkLocalUnicast()) {
				up.handlers[id] = r.up
				iw := up.ifaces[ifc]
				n, _ := strconv.Atoi(zone)
				iw.inst, iw.index, iw.addrs = id, n, append(iw.addrs, p)
				up.ifaces[ifc] = iw
				if a.IsLinkLocalUnicast() {
					up.addrs[a.WithZone(zone)] = id
				} else {
					up.addrs[a] = id
				}
			}
			if a.IsLinkLocalUnicast() {
				if a.Is6() {
					bind[a.WithZone(zone)] = id
				}
				continue
			}
			served = append(served, p.Masked())
			bind[a] = id
		}
		instTaken := map[string]bool{}
		for k := range taken {
			instTaken[k] = true
		}
		for _, p := range cfg.Reserved {
			instTaken[p] = true
		}
		instRules := rules[id]
		r.in.Settings(func(s *table.Settings) {
			s.Served, s.Rules = served, instRules
			// What the box refused is the instance's own, put back for a while after this. A port
			// from the settings is taken while the settings say so alone.
			s.Taken = instTaken
		})
		steps = append(steps, step{r, wanAddress(kernel, cfg.WAN)})
	}
	for id, r := range m.instances {
		if !seen[id] {
			r.in.Release(ctx)
			delete(m.instances, id)
			os.Remove(m.statePath(id))
			os.Remove(filepath.Join(m.dir, "upnp-"+id+".uuid"))
		}
	}
	m.mu.Unlock()
	m.srv.sync(bind)
	m.up.sync(up)
	for _, s := range steps {
		s.r.in.Step(ctx, s.wan, neigh, leases)
	}
	if m.reconcileDue.Load() {
		if err := m.reconcile(ctx); err != nil {
			problems = append(problems, err.Error())
		} else if m.now().UnixNano() >= m.recheckUntil.Load() {
			m.reconcileDue.Store(false)
		}
	}
	summary := fmt.Sprintf("%d instances", len(steps))
	if len(problems) > 0 {
		summary += "; " + strings.Join(problems, "; ")
	}
	return m.c.Status(ctx, summary, false)
}

// wireGuardPorts is every WireGuard listen port as udp/<port>: the one a row names, and for a tunnel on
// auto the number it came to, read from the tunnel's status as the kernel has it. A tunnel whose status
// says nothing is not listening (a disabled one); a status that cannot be read fails the pass, as a port
// left out here is one a device could map from under the tunnel.
func (m *manager) wireGuardPorts(ctx context.Context) (map[string]bool, error) {
	taken := map[string]bool{}
	wgs, err := m.c.Rows(ctx, wgPath)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", wgPath, err)
	}
	for _, w := range wgs {
		p := num(w, "listen-port", 0)
		if p == 0 {
			id := str(w, "id")
			st, err := m.c.ReadStatus(ctx, wgPath, id)
			if e, ok := err.(*addon.Error); ok && e.Status == 404 {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("reading the port of WireGuard tunnel %s: %w", str(w, "name"), err)
			}
			p = num(st, "listen-port", 0)
		}
		if p > 0 {
			taken["udp/"+strconv.Itoa(p)] = true
		}
	}
	return taken, nil
}

// wanAddress is the WAN's primary global IPv4 address, the one mappings are reached on.
func wanAddress(kernel []map[string]any, wan string) netip.Addr {
	var cands []netip.Addr
	for _, k := range kernel {
		if str(k, "interface") != wan || flag(k, "secondary") || flag(k, "tentative") {
			continue
		}
		p, err := netip.ParsePrefix(str(k, "address"))
		if err == nil && p.Addr().Is4() && !p.Addr().IsLinkLocalUnicast() && !p.Addr().IsLoopback() {
			cands = append(cands, p.Addr())
		}
	}
	if len(cands) == 0 {
		return netip.Addr{}
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].Less(cands[j]) })
	return cands[0]
}

// sdkBox is instance.Box through the addon API: a mapping is a port map entry the addon publishes,
// in the map its instance row grants.
type sdkBox struct {
	m   *manager
	cfg config
	in  *instance.Instance
	up  *upnp.Handler
}

func (b *sdkBox) Publish(ctx context.Context, mp table.Mapping) (string, error) {
	row := map[string]any{"map": b.cfg.PortMap, "protocol": mp.Proto, "external-port": int(mp.ExternalPort), "to-address": mp.Internal.String(),
		"description": cleanDescription("port-mapping "+b.cfg.Name+" "+mp.Via+" "+mp.Description, 256)}
	if mp.Internal.Is4() {
		row["to-port"] = int(mp.InternalPort)
	}
	r, err := b.m.c.Publish(ctx, entryPath, row)
	return r.ID, portRefusal(err)
}

func (b *sdkBox) Withdraw(ctx context.Context, id string) error {
	err := b.m.c.Withdraw(ctx, entryPath, id)
	if e, ok := err.(*addon.Error); ok && e.Status == 404 {
		return nil
	}
	return err
}

func (b *sdkBox) Announce() {
	if b.in != nil {
		b.m.srv.announce(b.cfg.ID, wire.NATPMPAddress(b.in), wire.PCPAnnounce(b.in))
		if b.up != nil {
			go b.up.Changed()
			go b.m.up.announce()
		}
	}
}

func (b *sdkBox) Report(ctx context.Context, r instance.Report) {
	b.m.c.ReportRow(ctx, instancePath, b.cfg.ID, map[string]any{"state": r.State, "external-address": r.External, "epoch": r.Epoch,
		"mappings": r.Mappings, "pinholes": r.Pinholes, "message": r.Message})
}

// config is one instance row, with every default applied, as reads give stored fields only.
type config struct {
	ID, Name, Hash string
	Disabled       bool
	PortMap        string
	WAN            string
	Interfaces     []string
	NATPMP, PCP    bool
	AllowPrivate   bool
	UPnP           upnp.Version
	Eventing       bool
	Reserved       []string
	S              table.Settings
}

func str(r map[string]any, k string) string { s, _ := r[k].(string); return s }

func flag(r map[string]any, k string) bool { b, _ := r[k].(bool); return b }

func boolOr(r map[string]any, k string, def bool) bool {
	if b, ok := r[k].(bool); ok {
		return b
	}
	return def
}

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

func strList(r map[string]any, k string) []string {
	var out []string
	if vs, ok := r[k].([]any); ok {
		for _, v := range vs {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

var durPart = regexp.MustCompile(`([0-9]+)(w|d|h|m|s)`)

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

var reservedRE = regexp.MustCompile(`^(tcp|udp)/([0-9]{1,5})$`)

func parseInstance(r map[string]any) (config, error) {
	c := config{ID: str(r, "id"), Name: str(r, "name"), Disabled: boolOr(r, "disabled", false), PortMap: str(r, "port-map"), WAN: str(r, "wan"),
		Interfaces: strList(r, "interfaces"), NATPMP: boolOr(r, "nat-pmp", true), PCP: boolOr(r, "pcp", true),
		AllowPrivate: boolOr(r, "allow-private-external", false), S: table.Defaults()}
	bad := func(format string, a ...any) (config, error) {
		return c, fmt.Errorf("instance %s: "+format, append([]any{c.Name}, a...)...)
	}
	b, _ := json.Marshal(r)
	sum := sha256.Sum256(b)
	c.Hash = hex.EncodeToString(sum[:])
	switch {
	case c.PortMap == "":
		return bad("no port-map: mappings go in the port map it's granted")
	case c.WAN == "":
		return bad("no wan")
	case len(c.Interfaces) == 0:
		return bad("no interfaces to serve")
	case contains(c.Interfaces, c.WAN):
		return bad("%s is its wan, and requests are never taken there (RFC 6886 3.3, RFC 6887 8.2)", c.WAN)
	case !c.NATPMP && !c.PCP && (str(r, "upnp") == "" || str(r, "upnp") == "off"):
		return bad("none of nat-pmp, pcp and upnp is on, so it would serve nothing")
	}
	var err error
	for _, d := range []struct {
		k   string
		dst *time.Duration
	}{{"min-lifetime", &c.S.MinLifetime}, {"max-lifetime", &c.S.MaxLifetime}, {"stale-after", &c.S.StaleAfter}} {
		if *d.dst, err = dur(r, d.k, *d.dst); err != nil {
			return bad("%v", err)
		}
	}
	if c.S.MinLifetime > c.S.MaxLifetime {
		return bad("min-lifetime is above max-lifetime")
	}
	c.S.MaxPerDevice, c.S.MaxTotal = num(r, "max-per-device", c.S.MaxPerDevice), num(r, "max-total", c.S.MaxTotal)
	c.S.ChangesPerMinute = num(r, "changes-per-minute", c.S.ChangesPerMinute)
	c.S.TotalChangesPerMinute = num(r, "total-changes-per-minute", c.S.TotalChangesPerMinute)
	c.S.AllowLowPorts = boolOr(r, "allow-low-ports", false)
	c.S.IPv6Pinholes = boolOr(r, "ipv6-pinholes", false)
	if c.UPnP, err = upnp.ParseVersion(str(r, "upnp")); err != nil {
		return bad("%v", err)
	}
	c.Eventing = boolOr(r, "upnp-eventing", false)
	for _, p := range strList(r, "reserved-ports") {
		m := reservedRE.FindStringSubmatch(p)
		n := 0
		if m != nil {
			n, _ = strconv.Atoi(m[2])
		}
		if n < 1 || n > 65535 {
			return bad("reserved-ports %q: tcp/<port> or udp/<port>", p)
		}
		c.Reserved = append(c.Reserved, p)
	}
	return c, nil
}

// parseRule reads a rule row: the instance it's for and the rule.
func parseRule(r map[string]any) (string, table.Rule, error) {
	rule := table.Rule{Allow: str(r, "action") == "allow"}
	inst := str(r, "instance")
	if inst == "" {
		return "", rule, fmt.Errorf("a rule names no instance")
	}
	if a := str(r, "action"); a != "allow" && a != "deny" {
		return "", rule, fmt.Errorf("rule action %q: allow or deny", a)
	}
	for _, s := range strList(r, "addresses") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, err2 := netip.ParseAddr(s)
			if err2 != nil {
				return "", rule, fmt.Errorf("rule addresses %q: an address or prefix", s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		rule.Addresses = append(rule.Addresses, p.Masked())
	}
	var err error
	if rule.External, err = table.ParseRange(str(r, "external-ports")); err != nil {
		return "", rule, fmt.Errorf("rule external-ports: %w", err)
	}
	if rule.Internal, err = table.ParseRange(str(r, "internal-ports")); err != nil {
		return "", rule, fmt.Errorf("rule internal-ports: %w", err)
	}
	return inst, rule, nil
}

// uuid is an instance's UPnP device UUID, made once and kept in /data, so devices see the same
// gateway across restarts.
func (m *manager) uuid(id string) string {
	p := filepath.Join(m.dir, "upnp-"+id+".uuid")
	if b, err := os.ReadFile(p); err == nil && len(strings.TrimSpace(string(b))) == 36 {
		return strings.TrimSpace(string(b))
	}
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	u := h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
	os.WriteFile(p, []byte(u), 0o600)
	return u
}

// portRefusal marks a refusal that is about the port itself as the port's, so the instance counts
// the port taken: a 409 (a conflict with another entry), or a problem on the external port or the
// protocol (the box's own service on it, or another entry's). A problem about any other field, the
// description among them, is about this request, and the port stays free for the next device
// A rate limit, a limit on what the addon has published, a disabled addon, a busy core
// or a failed connection is not the port's either.
func portRefusal(err error) error {
	e, ok := err.(*addon.Error)
	if !ok || (e.Status != 400 && e.Status != 409) {
		return err
	}
	port := e.Status == 409
	for _, p := range e.Problems {
		switch p.Code {
		case "E-RATE", "E-MAXPUB", "E-ADDON", "E-OWNER":
			return err
		}
		if p.Field == "external-port" || p.Field == "protocol" {
			port = true
		}
	}
	if !port {
		return err
	}
	return instance.PortRefused{Err: err}
}

// cleanDescription is a device's free text as the box keeps it: control characters dropped (the
// entry's description refuses them, and a refusal there must never read as a port taken), and held
// to 256 bytes with the addon's own prefix in front.
func cleanDescription(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		s = strings.ToValidUTF8(s[:max], "")
	}
	return strings.TrimSpace(s)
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
