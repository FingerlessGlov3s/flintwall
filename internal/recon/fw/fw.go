// Package fw is the firewall's side of the reconciler: it loads what internal/compile/nft compiled
// through nft, fills alias sets through netlink, reads it all back, and answers the firewall's
// status, views and actions. See docs/spec/04-firewall.md.
package fw

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/clockguard"
	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/store"
)

// BootstrapTable is the image's own table, from before the core takes over at boot (A-73).
const BootstrapTable = "flintwall_bootstrap"

// traceTable is the table a trace loads for the length of the trace.
const traceTable = "flintwall_trace"

const tableRef = nft.Family + " " + nft.Table

// Options configures the firewall.
type Options struct {
	Root string
	// Nft is the program. "nft" unless a test says otherwise.
	Nft string
	// DBDir is where the IP database's files live, on their own dataset (A-71).
	DBDir string
	// DBURL replaces MaxMind's address, for a test's own server. {edition} is filled in.
	DBURL string
	Now   func() time.Time
	// Guard decides whether the wall clock may cut what is kept by age. Nil is the process's.
	Guard *clockguard.Guard
	Log   *slog.Logger
	// Return says which interfaces are pinned, with their numbers. It's netdev's question.
	Return func(*schema.Effective) []nft.ReturnPin
	// ReturnCount is how many interfaces it could pin, for the same reason.
	Lookup func(ctx context.Context, network, host string) ([]netip.Addr, error)
	// RecentLog, when set, is flintwall-logd's firewall lines: logd owns the operator's log group
	// (A-302), so the firewall doesn't read it, and recent-log reads logd. Without it, as on a
	// development machine, the firewall reads the group itself.
	RecentLog func(ctx context.Context, since uint64, limit int) ([]map[string]any, error)
	// ConnLogHelper is flintwall-connlog, the connection log (A-765), which does the log's work in a
	// process of its own, as ConnLogUser, shipping to logd's socket ConnLogLogd itself. "" is
	// DefaultConnLogHelper. It's the only engine: one that's missing or can't start is the
	// connection-log-helper alert, with no records made (A-802).
	ConnLogHelper string
	ConnLogUser   string
	ConnLogLogd   string
	// Addons gives the installed addons' uids and grants for a config, so each addon's traffic is
	// held to what it was approved for (A-336). Nil is a box with none.
	Addons func(*schema.Config) []nft.AddonNet
}

// applied is what's on record for one object: a hash of what was asked for, and of what the kernel
// held right after. A chain differing from either has to be replaced. The record is only there so
// nothing is touched when nothing changed: without it, the next pass replaces the chain, which is
// atomic and changes nothing a packet can see.
type applied struct {
	D string `json:"d"`
	K string `json:"k"`
}

type record struct {
	Chains map[string]applied `json:"chains,omitempty"`
	Sets   map[string]applied `json:"sets,omitempty"`
	Time   time.Time          `json:"time,omitempty"`

	// ARP is the arp table's chain as applied (A-3110), nil with none.
	ARP *applied `json:"arp,omitempty"`
	// Made is what the apply asked the table to hold by name (A-5530), nil in a record from before it.
	Made *made `json:"made,omitempty"`
}

// recCopy is what the core keeps of its last apply, for an Actual. Taken whole: a copy without the arp
// table's entry read every arp table as not applied (A-5530).
func (s *Firewall) recCopy() record {
	r := s.rec
	r.Chains, r.Sets = maps.Clone(s.rec.Chains), maps.Clone(s.rec.Sets)
	return r
}

// Firewall is the subsystem.
type Firewall struct {
	fakeNft func(script string, args []string) (string, error)
	o       Options
	log     *slog.Logger
	dir     *store.Dir
	applyMu sync.Mutex
	// memo is the last full read of the table and what it was read under (Actual).
	memo actualMemo
	// tracing is set while a trace runs: its table has one name.
	tracing atomic.Bool
	// resetting is set while a kill with reset=yes holds its table (A-4424): it too has one name.
	resetting atomic.Bool

	mu    sync.Mutex
	rec   record
	known map[string][]nft.Range // what's in each alias set, as last read or sent
	last  *Desired
	// pendingEnd is an offloaded-flow purge that failed and is tried again on each pass, under mu.
	pendingEnd *offloadEnd
	// heldBuilds counts the held views a status read has built, one for each listing.
	heldBuilds atomic.Int64
	// wanted is what the last apply set out to load, which a failed one never made last.
	wanted *Desired
	// compiled is the failsafe's part of the last running build Compile made (its ways in, interfaces and
	// what it holds back), so a restore that fails after the compile and before the firewall's apply still
	// knows the ways in (A-4062).
	compiled *Desired
	// logging is whether the connection log's readers should run, as the applies have left the
	// kernel: on from before a ruleset that logs is loaded, and off only once one that doesn't is
	// (A-790). nil until the first apply, when the running config says.
	logging *bool
	// stale and own are the delegated prefixes being deprecated and the pools' prefixes, as Prepare
	// last found them, for L-14's rule.
	stale, own []netip.Prefix
	staleFn    func(*schema.Config) (stale, own []netip.Prefix)
	// cand is what Prepare found for a config that is not the running one (a dry run, a refused
	// commit's), for that config's own Compile: what the running firewall reads stays the running
	// config's (A-4007).
	cand prepared
	// skipHelpers are helper types reload-helper has taken out while it reloads their modules (A-408).
	skipHelpers map[string]bool
	haPeer      func() (v4, v6 []string)
	// hActual, hExps and hConns are the reads a helper listing shares.
	hActual memo[recon.State]
	hExps   memo[[]Expectation]
	hConns  memo[map[string]int]
	world       World
	route       map[netip.Addr]string

	Aliases *Aliases
	Conns   *ConnLog
	// hits is when each counter last moved, from the counters' reads (lasthit.go).
	hits hitWatch
	npt     *nptProxy
	limitFull limitWatch
	env     *recon.ActionEnv
	rates   map[uint32]rateSample
}

var (
	_ recon.Subsystem    = (*Firewall)(nil)
	_ recon.Failsafer    = (*Firewall)(nil)
	_ recon.Preceder     = (*Firewall)(nil)
	_ recon.Preparer     = (*Firewall)(nil)
	_ recon.IDNeeder     = (*Firewall)(nil)
	_ recon.StatusSource = (*Firewall)(nil)
	_ recon.ViewSource   = (*Firewall)(nil)
	_ recon.ActionSource = (*Firewall)(nil)
	_ recon.Alerter      = (*Firewall)(nil)
)

// New builds the firewall.
func New(o Options) (*Firewall, error) {
	if o.Nft == "" {
		o.Nft = "nft"
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	dir, err := store.OpenDir(filepath.Join(o.Root, "firewall"))
	if err != nil {
		return nil, err
	}
	s := &Firewall{o: o, log: o.Log, dir: dir, known: map[string][]nft.Range{}, route: map[netip.Addr]string{}}
	if _, err := dir.Load("applied.json", &s.rec); err != nil {
		return nil, err
	}
	if s.rec.Chains == nil {
		s.rec.Chains = map[string]applied{}
	}
	if s.rec.Sets == nil {
		s.rec.Sets = map[string]applied{}
	}
	if s.Aliases, err = newAliases(o, dir); err != nil {
		return nil, err
	}
	s.Conns = newConnLog(o, dir)
	s.Conns.geoSrc = s.Aliases.db.GeoSource
	// Always the helper: there's no other engine (A-802). One that's missing is an alert.
	s.Conns.UseHelper(o.ConnLogHelper, o.ConnLogUser, o.ConnLogLogd)
	s.npt = newNPTProxy(func(msg string, args ...any) { o.Log.Warn(msg, args...) }, dir)
	return s, nil
}

// Name implements recon.Subsystem.
func (s *Firewall) Name() string { return "firewall" }

// DependsOn implements recon.Subsystem. It needs nothing: names, not indexes.
func (s *Firewall) DependsOn() []string { return nil }

// Before implements recon.Preceder. The firewall is first, so a port never comes up ahead of the
// rules for it, and a firewall that won't load stops the apply with the ports still down (A-73).
func (s *Firewall) Before() []string {
	return []string{"ipsettings-global", "links", "wireguard", "ipsettings", "addresses", "neighbors", "checks", "routes", "rules", "check-probes", "forwarding"}
}

// Desired is the compiled table, and what each alias set should hold.
type Desired struct {
	Out      *nft.Output
	Text     string
	Contents map[string][]nft.Range
	// Failsafe is the rules the failsafe keeps: ssh, and web's HTTPS port, as the management row lets them in (failsafeWays).
	Failsafe []string
	// FailsafeIfs is the management interfaces (failsafeIfaces), quoted: the only ones the failsafe
	// takes router advertisements, redirects and echo on.
	FailsafeIfs []string
	// FailsafeUIDs are the addons' uids and FailsafeQuiet the virtual-MAC macvlans (quoted): what the
	// core's table holds back in output, and the failsafe holds back too.
	FailsafeUIDs  []int
	FailsafeQuiet []string
	Applied  time.Time
	// TimedEntries are the entries that run out, whose clocks start when this is applied.
	TimedEntries []string
	// SetSizeWarn is set-size-warn: an alias set holding more ranges than this raises an alarm.
	SetSizeWarn int
	// ConnLog is connection-log=on: the ruleset's record lines log to the connection log's group, so
	// its readers are started, and listening, before it's loaded (A-790).
	ConnLog bool
	// Masq is each masquerade row and where it leaves, for the masquerade-no-address alarm (A-861).
	Masq []fwschema.MasqCover
	// World is a digest of the kernel's interfaces and addresses the build read (A-5530).
	World string
}

// Actual is what the kernel holds.
type Actual struct {
	Exists     bool
	Bootstrap  bool
	// StrayTrace is a trace's table that no running trace owns, left by a core that stopped during one.
	StrayTrace bool
	// StrayReset is a reset's table that no running kill owns, left by a core that stopped during one (A-4424).
	StrayReset bool
	Chains     map[string]tableBlock
	Sets       map[string]tableBlock
	Counters   map[string]bool
	Devices    []string
	HasFT      bool
	FTPriority int
	Known      map[string][]nft.Range
	Rec        record
	// ARPExists is the arp table (A-3110), ARP its chain's rules, and ARPSet says its speak set is there.
	ARPExists bool
	ARP       tableBlock
	ARPSet    bool
}

// readARP reads the arp table's listing (`nft -t -s list table arp flintwall`) into a.
func readARP(text string, a *Actual) {
	t := &Actual{Chains: map[string]tableBlock{}, Sets: map[string]tableBlock{}, Counters: map[string]bool{}}
	parseListing(text, t)
	a.ARPExists = true
	a.ARP = t.Chains[nft.ARPChainName]
	_, a.ARPSet = t.Sets[nft.VMACSpeakSet]
}

// returnSource4 picks the address an IPv4 error for a pinned connection goes out with.
func returnSource4(addrs []IfAddr) string {
	for _, a := range addrs {
		if a.Addr.Is4() {
			return a.Addr.String()
		}
	}
	return ""
}

// SetStale says how to find the delegated prefixes being deprecated, and every pool's prefixes,
// for RFC 7084 L-14. The WAN runtime gives it.
// SetHAPeer gives the compiler the HA peer's own addresses, for the vrrp rows.
func (s *Firewall) SetHAPeer(f func() (v4, v6 []string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.haPeer = f
}

func (s *Firewall) SetStale(f func(*schema.Config) (stale, own []netip.Prefix)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.staleFn = f
}

// prepared is what Prepare works out from a config: where its NAT targets route, and its stale and
// own prefixes.
type prepared struct {
	cfg        *schema.Config
	route      map[netip.Addr]string
	stale, own []netip.Prefix
}

// Prepare refreshes what compile reads: the interfaces, and where NAT targets route. What follows the
// config is kept for the running firewall only when the build is the running config's; a candidate's
// is kept apart for its own Compile, and its databases are not opened (A-4007).
func (s *Firewall) Prepare(ctx context.Context, e *schema.Effective) {
	w, err := readWorld()
	if err != nil {
		// An empty answer would look real: a flowtable gone, and sets of nothing. So the last good
		// stands, and this says so. With none yet, what's compiled has nothing to match, and denies.
		// running-state: whether the kernel's interfaces can be read, whatever the config
		s.Aliases.setAlert("alias-set-wrong:interfaces", "the kernel's interfaces and addresses can't be read, so the last known are in use: "+err.Error())
		if last, _ := s.snapshot(); last.MTU != nil {
			w = last
		}
	} else {
		s.Aliases.clearAlert("alias-set-wrong:interfaces") // running-state: the kernel read worked, whatever the config
	}
	route := map[netip.Addr]string{}
	for _, r := range e.Config.Rows(fwschema.NATPath) {
		if _, a, _, ok := schema.SplitAddrMatch(r.Get("to-addresses").Str()); ok {
			if dev := routeTo(a); dev != "" {
				route[a] = dev
			}
		}
	}
	p := prepared{cfg: e.Config, route: route}
	if s.staleFn != nil {
		p.stale, p.own = s.staleFn(e.Config)
	}
	s.mu.Lock()
	// running-state: the kernel's interfaces and addresses, whatever the config
	s.world = w
	if e.Running {
		s.route, s.stale, s.own = p.route, p.stale, p.own
		s.cand = prepared{}
	} else {
		// running-state: kept apart, for the Compile of this same config alone
		s.cand = p
	}
	s.mu.Unlock()
	s.Aliases.Prepare(ctx, e.Config, w, e.Running)
}

// preparedFor is what Prepare found for a config: a candidate's own, or the running config's.
func (s *Firewall) preparedFor(c *schema.Config) (World, prepared) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cand.cfg != nil && s.cand.cfg == c {
		return s.world, s.cand
	}
	return s.world, prepared{route: s.route, stale: s.stale, own: s.own}
}

func (s *Firewall) snapshot() (World, map[netip.Addr]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.world, s.route
}

// IDsNeeded implements recon.IDNeeder: a named mark has one number, whichever rows use it, and a port
// forward with a companion has a label number of its own (A-820).
func (s *Firewall) IDsNeeded(c *schema.Config) map[schema.PoolName][]string {
	out := map[schema.PoolName][]string{}
	add := func(pool schema.PoolName, v schema.Value) {
		n := strings.TrimPrefix(v.Str(), "!")
		if n != "" && n != "no-mark" {
			out[pool] = append(out[pool], schema.NamedOwner(n))
		}
	}
	for _, path := range []string{fwschema.RulePath, fwschema.NATPath, fwschema.ManglePath} {
		for _, r := range c.Rows(path) {
			add(schema.PoolPacketMark, r.Get("packet-mark"))
			add(schema.PoolRoutingMark, r.Get("routing-mark"))
			add(schema.PoolConnMark, r.Get("connection-mark"))
			add(schema.PoolPacketMark, r.Get("new-packet-mark"))
			add(schema.PoolRoutingMark, r.Get("new-routing-mark"))
			add(schema.PoolConnMark, r.Get("new-connection-mark"))
		}
	}
	// A port forward with a companion, a label of its own (A-820)
	if owners := fwschema.CompanionLabelOwners(c); len(owners) > 0 {
		out[schema.PoolCompanionLabel] = owners
	}
	return out
}

// Compile is the compiler with this box's facts, for Desired and for the compile view.
func (s *Firewall) Compile(e *schema.Effective) (*Desired, error) {
	world, prep := s.preparedFor(e.Config)
	route := prep.route
	// What the compiler reads, rows a trigger holds included, so the aliases, the failsafe and the offload
	// devices agree with it. One value, as the alias cache is keyed by it.
	hc := e.HeldConfig()
	vmacs := schemaha.VMACs(e)
	in := nft.Input{
		E: e,
		MTU: func(n string) int {
			return world.MTU[n]
		},
		Route: func(a netip.Addr) string {
			if dev, ok := route[a]; ok {
				return dev
			}
			return fwschema.ConfigRoute(hc)(a)
		},
		Alias:        func(n string) nft.AliasState { return s.Aliases.State(hc, n) },
		ServicePorts: s.Aliases.PortsIn(hc),
		Zone:         localZone(),
		Now:          s.o.Now(),
		Offload:      offloadDevices(hc, world, vmacs),
		// Containers' host ends that exist, each with its container-source chain (A-404).
		ContainerEnds: withClosedEnds(world, nft.Ends(e, func(dev string) bool { _, ok := world.MTU[dev]; return ok }, func(br string) []netip.Prefix {
			var out []netip.Prefix
			for _, a := range world.Addrs[br] {
				if a.Global {
					out = append(out, netip.PrefixFrom(a.Addr, a.Bits))
				}
			}
			return out
		})),
	}
	s.mu.Lock()
	in.SkipHelpers = maps.Clone(s.skipHelpers)
	in.HAPeer = s.haPeer
	s.mu.Unlock()
	if s.o.Addons != nil {
		in.Addons = s.o.Addons(e.Config)
	}
	if s.o.Return != nil {
		in.Return = s.o.Return(e)
		for i := range in.Return {
			in.Return[i].Addr4 = returnSource4(world.Addrs[in.Return[i].Iface])
			// The WAN guard's: the interface's own global addresses as the kernel has them now, a
			// lease's and a session's too, beside the prefixes the pin came with (A-1751).
			// A virtual MAC's macvlan holds the WAN's virtual addresses, which are its too (A-3173).
			for _, dev := range append([]string{in.Return[i].Iface}, vmacs[in.Return[i].Iface]...) {
				for _, a := range world.Addrs[dev] {
					if a.Global {
						in.Return[i].Owns = append(in.Return[i].Owns, netip.PrefixFrom(a.Addr, a.Addr.BitLen()))
					}
				}
			}

		}
	}
	in.Stale, in.Own = prep.stale, prep.own
	out, err := nft.Compile(in)
	if err != nil {
		return nil, err
	}
	settings := fwschema.Singleton(e.Config, fwschema.SetPath)
	d := &Desired{Masq: fwschema.MasqueradeCovers(e.Config), Out: out, Text: out.Text(), Contents: map[string][]nft.Range{}, SetSizeWarn: int(fwschema.Get(&fwschema.Settings, settings, "set-size-warn").Int()),
		ConnLog: fwschema.Get(&fwschema.Settings, settings, "connection-log").Bool(), World: world.digest()}
	for i := range out.Sets {
		set := &out.Sets[i]
		if set.Alias == "" {
			continue
		}
		if name, ok := strings.CutPrefix(set.Alias, "="); ok {
			// dst-interface: the interface's own addresses, and those on its virtual MAC's macvlans, the
			// virtual addresses, which are the interface's too (A-3173).
			r := world.addrRanges(name, set.Family)
			for _, m := range vmacs[name] {
				r = append(r, world.addrRanges(m, set.Family)...)
			}
			d.Contents[set.Name] = nft.Canonical(r)
			continue
		}
		v4, v6 := s.Aliases.Contents(hc, set.Alias)
		if set.Family == 4 {
			d.Contents[set.Name] = v4
		} else {
			d.Contents[set.Name] = v6
		}
	}
	d.Failsafe = failsafeWays(e, func(name string) (v4, v6 []nft.Range) { return s.Aliases.Contents(hc, name) })
	d.FailsafeIfs = failsafeIfaces(hc)
	for _, a := range in.Addons {
		d.FailsafeUIDs = append(d.FailsafeUIDs, a.UID)
	}
	for _, ms := range vmacs {
		for _, m := range ms {
			d.FailsafeQuiet = append(d.FailsafeQuiet, strconv.Quote(m))
		}
	}
	d.TimedEntries = timedEntries(hc)
	if e.Running {
		// running-state: the failsafe's ways in of the running build alone, which a candidate never moves
		s.mu.Lock()
		s.compiled = &Desired{Failsafe: d.Failsafe, FailsafeIfs: d.FailsafeIfs, FailsafeUIDs: d.FailsafeUIDs, FailsafeQuiet: d.FailsafeQuiet}
		s.mu.Unlock()
	}
	return d, nil
}

// Desired implements recon.Subsystem.
func (s *Firewall) Desired(e *schema.Effective) (recon.State, error) { return s.Compile(e) }

// run runs nft, with a script on its stdin.
func (s *Firewall) run(ctx context.Context, script string, args ...string) (string, error) {
	if s.fakeNft != nil { // a test's stand-in for the program
		return s.fakeNft(script, args)
	}
	cmd := exec.CommandContext(ctx, s.o.Nft, args...)
	cmd.Env = nftEnv()
	if script != "" {
		cmd.Stdin = strings.NewReader(script)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return out.String(), errors.New("nft " + strings.Join(args, " ") + ": " + msg)
	}
	return out.String(), nil
}

// Actual implements recon.Subsystem. While the kernel's ruleset generation, the interfaces and what the core
// holds of its sets are as they were at the last full read, and that read is under fullReadEvery old, the
// last read stands (A-4605): nf_tables moves its generation on every change to any table, by anyone, so an
// unchanged generation is the kernel saying nothing in the table changed. What the core keeps of its own
// applies (Rec) is taken now, whatever was read.
func (s *Firewall) Actual(ctx context.Context) (recon.State, error) {
	if s.fakeNft != nil {
		return s.readActual(ctx)
	}
	key, ok := s.actualKey()
	if ok {
		if a := s.memo.get(key, time.Now()); a != nil {
			s.mu.Lock()
			a.Rec = s.recCopy()
			s.mu.Unlock()
			return a, nil
		}
	}
	st, err := s.readActual(ctx)
	if err == nil && ok {
		s.memo.put(key, st.(*Actual), time.Now())
	}
	return st, err
}

// readActual reads the table from the kernel.
func (s *Firewall) readActual(ctx context.Context) (recon.State, error) {
	text, err := s.run(ctx, "", "-t", "-s", "list", "table", nft.Family, nft.Table)
	a := &Actual{Chains: map[string]tableBlock{}, Sets: map[string]tableBlock{}, Counters: map[string]bool{}, Known: map[string][]nft.Range{}}
	if err != nil {
		if !strings.Contains(err.Error(), "No such file") {
			return nil, err
		}
	} else {
		a.Exists = true
		parseListing(text, a)
	}
	if _, err := s.run(ctx, "", "-t", "list", "table", nft.Family, BootstrapTable); err == nil {
		a.Bootstrap = true
	}
	// The arp table's quiet row (A-3110). Its speak set's elements are the HA subsystem's, not read.
	if text, err := s.run(ctx, "", "-t", "-s", "list", "table", nft.ARPFamily, nft.ARPTableName); err == nil {
		readARP(text, a)
	} else if !strings.Contains(err.Error(), "No such file") {
		return nil, err
	}
	if !s.tracing.Load() {
		if _, err := s.run(ctx, "", "-t", "list", "table", nft.Family, traceTable); err == nil {
			a.StrayTrace = true
		}
	}
	if !s.resetting.Load() {
		if _, err := s.run(ctx, "", "-t", "list", "table", nft.Family, resetTable); err == nil {
			a.StrayReset = true
		}
	}
	s.mu.Lock()
	a.Rec = s.recCopy()
	known := maps.Clone(s.known)
	s.mu.Unlock()
	// Static sets are read with nft, each its own run, as nft loads only what the first command in a
	// file asks for. Alias sets go through netlink (the memory spike), and only up to readEveryPass:
	// a read of 400,000 takes seconds, so a large one is read when it's updated, and after a restart
	// it's treated as unknown, which flushes and reloads it.
	static, alias := classifySets(a.Sets, known)
	for n, k := range known {
		a.Known[n] = k
	}
	got, err := s.readAliasSets(alias, readEveryPass)
	if err != nil {
		return s.goneOr(ctx, a, err)
	}
	maps.Copy(a.Known, got)
	texts, err := s.readSets(ctx, static)
	if err != nil {
		return s.goneOr(ctx, a, err)
	}
	for name, text := range texts {
		block := a.Sets[name]
		h := sha256.Sum256([]byte(text))
		block.Hash = hex.EncodeToString(h[:])
		a.Sets[name] = block
	}
	return a, nil
}

// goneOr answers a set read that failed after the table's own listing (A-3135). The table can go
// between the two, as each is its own nft run: the set read then fails "No such file", which names a
// set when what's gone is the table. So the table is listed again, and when it's gone the answer is the
// table missing, which verify says plainly; with it still there, the set read's error stands.
func (s *Firewall) goneOr(ctx context.Context, a *Actual, err error) (recon.State, error) {
	if _, lerr := s.run(ctx, "", "-t", "list", "table", nft.Family, nft.Table); lerr == nil || !strings.Contains(lerr.Error(), "No such file") {
		return nil, err
	}
	return &Actual{
		Chains: map[string]tableBlock{}, Sets: map[string]tableBlock{}, Counters: map[string]bool{}, Known: a.Known,
		Bootstrap: a.Bootstrap, StrayTrace: a.StrayTrace, StrayReset: a.StrayReset, Rec: a.Rec,
		ARPExists: a.ARPExists, ARP: a.ARP, ARPSet: a.ARPSet,
	}, nil
}

// classifySets says which sets are read with nft (static) and which through netlink (alias). A packet
// path's set isn't read at all: nothing compares it, so its contents, which change with every packet
// and are largest under a flood, aren't worth a process and a serialisation.
func classifySets(sets map[string]tableBlock, known map[string][]nft.Range) (static, alias []string) {
	for name, b := range sets {
		switch {
		case b.Dyn, strings.HasPrefix(name, "ld_"):
		case strings.HasPrefix(name, "l_"), strings.HasPrefix(name, "d_"):
			if k, ok := known[name]; !ok || len(k) <= readEveryPass {
				alias = append(alias, name)
			}
		default:
			static = append(static, name)
		}
	}
	return static, alias
}

// readEveryPass is the largest set read back on each pass.
const readEveryPass = 5000

// readSets reads sets with nft, a few at a time, and gives each one's listing.
func (s *Firewall) readSets(ctx context.Context, names []string) (map[string]string, error) {
	out := make(map[string]string, len(names))
	var mu sync.Mutex
	var first error
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, n := range names {
		wg.Add(1)
		sem <- struct{}{}
		go func(n string) {
			defer wg.Done()
			defer func() { <-sem }()
			text, err := s.run(ctx, "", "-s", "list", nft.SetKind(n), nft.Family, nft.Table, n)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if first == nil {
					first = err
				}
				return
			}
			out[n] = text
		}(n)
	}
	wg.Wait()
	return out, first
}

// opData is the whole plan, shared by every op, as they all go in one transaction.
type opData struct {
	prev      *Desired // what was loaded before this
	d         *Desired
	a         *Actual
	newSets   []*nft.Set
	fills     []setChange
	static    []*nft.Set
	counters  []string
	chains    []*nft.Chain
	delChains []string
	delSets   []string
	delCtrs   []string
	bootstrap bool
	strayTrace bool
	strayReset bool
	ftAdd     []string
	ftDel     []string
	ftGone    bool
	ftWhole   bool
	ftPrio    bool // the flowtable is remade at another priority, as the kernel can't move one
	// arp loads the arp table's quiet row, and arpGone takes the table away (A-3110).
	arp     bool
	arpGone bool
}

// arpScripts are the apply's lines for the arp table: what goes with the new sets, so its speak set is
// made with the inet one, and what goes with the chains, in their transaction. A table as applied
// is left alone, so its speak set keeps what the HA subsystem put there.
func arpScripts(data *opData) (first, second string) {
	switch {
	case data.arp:
		return data.d.Out.ARPDecl(), data.d.Out.ARPRules()
	case data.arpGone:
		return "", nft.ARPRemove
	}
	return "", ""
}

// setChange is one alias set's change. A set the kernel's contents aren't known for is flushed
// and reloaded (the spike's rule 1).
type setChange struct {
	Set      string
	Family   int
	Flush    bool
	Del, Add []nft.Range
}

// Plan implements recon.Subsystem.
func (s *Firewall) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(*Desired)
	var a *Actual
	if actual != nil {
		a = actual.(*Actual)
	}
	data := s.planData(d, a)
	// An op on what the kernel still holds as the last apply left it only follows a build that differs, such
	// as one that reads an interface a commit has just made: it is not drift (A-5530). Anything else is.
	f := newFollower(d, a, a == nil)
	var ops []recon.Op
	push := func(follows bool, kind, obj, detail string) {
		op := recon.Op{Kind: kind, Object: obj, Detail: detail, Impact: schema.Live, Data: data}
		if follows {
			op.Follows = f.why
		}
		ops = append(ops, op)
	}
	for _, set := range data.newSets {
		push(f.newSet(set.Name), "create", "set "+set.Name, "")
	}
	for _, set := range data.static {
		push(f.staticSet(set.Name), "update", "set "+set.Name, fmt.Sprintf("%d elements", len(set.Elements)))
	}
	for _, c := range data.fills {
		detail := fmt.Sprintf("-%d +%d", len(c.Del), len(c.Add))
		if c.Flush {
			detail = fmt.Sprintf("load %d", len(c.Add))
		}
		push(f.fill(c), "update", "set "+c.Set, detail)
	}
	for _, c := range data.counters {
		push(f.counter(c), "create", "counter "+c, "")
	}
	for _, ch := range data.chains {
		// A flowtable remade at another priority reloads every chain, which follows only as that does.
		push(f.chain(ch.Name) && (!data.ftPrio || f.ftPrio()), "update", "chain "+ch.Name, fmt.Sprintf("%d rules", len(ch.Rules)))
	}
	for _, n := range data.delChains {
		push(f.delChain(n), "remove", "chain "+n, "")
	}
	for _, n := range data.delSets {
		push(f.delSet(n), "remove", "set "+n, "")
	}
	for _, n := range data.delCtrs {
		push(f.delCounter(n), "remove", "counter "+n, "")
	}
	if len(data.ftAdd) > 0 {
		push(f.ftAdd(data.ftAdd), "update", "flowtable", "add "+strings.Join(data.ftAdd, ", "))
	}
	if len(data.ftDel) > 0 {
		push(f.ftDel(data.ftDel), "update", "flowtable", "remove "+strings.Join(data.ftDel, ", "))
	}
	if data.ftGone {
		push(f.ftGone(), "remove", "flowtable", "")
	}
	if data.ftPrio {
		push(f.ftPrio(), "update", "flowtable", fmt.Sprintf("remade at priority %d, with every chain reloaded around it, so offloaded flows go back to the normal path", data.d.Out.FTPriority))
	}
	if data.arp {
		push(f.arp(), "update", "table "+nft.ARPTableRef, "the row that keeps ARP from leaving a virtual-MAC interface this box is not master of")
	}
	if data.arpGone {
		push(f.arpGone(), "remove", "table "+nft.ARPTableRef, "no virtual-MAC interface")
	}
	// What the core finds left by the image or by a core that stopped is never a build's to follow.
	if data.bootstrap {
		push(false, "remove", "table "+BootstrapTable, "the core takes over from the image's fixed table")
	}
	if data.strayTrace {
		push(false, "remove", "table "+traceTable, "a trace's table no trace owns, left by a core that stopped during one")
	}
	if data.strayReset {
		push(false, "remove", "table "+resetTable, "a connection reset's table no kill owns, left by a core that stopped during one")
	}
	return ops
}

// setHash covers what decides a static set: its declaration and its elements.
func setHash(s *nft.Set) string {
	h := sha256.New()
	h.Write([]byte(s.Decl() + "\n" + strings.Join(s.Elements, "\n")))
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Firewall) planData(d *Desired, a *Actual) *opData {
	s.mu.Lock()
	prev := s.last
	s.mu.Unlock()
	data := &opData{d: d, a: a, prev: prev}
	empty := &Actual{Chains: map[string]tableBlock{}, Sets: map[string]tableBlock{}, Counters: map[string]bool{}, Known: map[string][]nft.Range{}}
	full := a == nil
	if a == nil {
		a = empty
		data.a = empty
	}
	data.bootstrap = a.Bootstrap
	data.strayTrace = a.StrayTrace
	data.strayReset = a.StrayReset
	for i := range d.Out.Sets {
		set := &d.Out.Sets[i]
		block, have := a.Sets[set.Name]
		if !have {
			data.newSets = append(data.newSets, set)
		}
		switch {
		case set.Dyn:
		case set.Alias == "":
			rec, ok := a.Rec.Sets[set.Name]
			if full || !have || !ok || rec.D != setHash(set) || rec.K != block.Hash {
				data.static = append(data.static, set)
			}
		default:
			want := d.Contents[set.Name]
			got, known := a.Known[set.Name]
			if !have || !known {
				data.fills = append(data.fills, setChange{Set: set.Name, Family: set.Family, Flush: true, Add: want})
				continue
			}
			if del, add := nft.Diff(got, want); len(del)+len(add) > 0 {
				data.fills = append(data.fills, setChange{Set: set.Name, Family: set.Family, Del: del, Add: add})
			}
		}
	}
	for _, c := range d.Out.Counters {
		if !a.Counters[c] {
			data.counters = append(data.counters, c)
		}
	}
	for _, ch := range d.Out.Chains {
		block, have := a.Chains[ch.Name]
		rec, ok := a.Rec.Chains[ch.Name]
		// The tool chain's rules are a running tool's, not the config's (A-520): once it's there it's
		// left alone, so a commit while a server runs doesn't close its port.
		if ch.Name == nft.ToolChain && have {
			continue
		}
		if full || !have || !ok || rec.D != ch.Hash() || rec.K != block.Hash {
			data.chains = append(data.chains, ch)
		}
	}
	wantChain := map[string]bool{}
	for _, ch := range d.Out.Chains {
		wantChain[ch.Name] = true
	}
	for n := range a.Chains {
		if !wantChain[n] {
			data.delChains = append(data.delChains, n)
		}
	}
	wantSet := map[string]bool{}
	for i := range d.Out.Sets {
		wantSet[d.Out.Sets[i].Name] = true
	}
	for n := range a.Sets {
		if !wantSet[n] {
			data.delSets = append(data.delSets, n)
		}
	}
	wantCtr := map[string]bool{}
	for _, c := range d.Out.Counters {
		wantCtr[c] = true
	}
	for n := range a.Counters {
		if !wantCtr[n] {
			data.delCtrs = append(data.delCtrs, n)
		}
	}
	sort.Strings(data.delChains)
	sort.Strings(data.delSets)
	sort.Strings(data.delCtrs)
	for _, n := range d.Out.Flowtable {
		if !slices.Contains(a.Devices, n) {
			data.ftAdd = append(data.ftAdd, n)
		}
	}
	for _, n := range a.Devices {
		if !slices.Contains(d.Out.Flowtable, n) {
			data.ftDel = append(data.ftDel, n)
		}
	}
	if len(d.Out.Flowtable) == 0 && a.HasFT {
		data.ftGone, data.ftDel = true, nil
	}
	data.ftWhole = !a.HasFT && len(d.Out.Flowtable) > 0
	// The kernel can't move a flowtable to another priority, and can't delete one rules point at. So
	// in one transaction, every chain is emptied, the flowtable is remade, and the chains are loaded.
	if a.HasFT && len(d.Out.Flowtable) > 0 && a.FTPriority != d.Out.FTPriority {
		data.ftPrio, data.ftAdd, data.ftDel = true, nil, nil
		data.chains = d.Out.Chains
	}
	// The arp table is made, as the chains are, when this is a full apply, when it isn't in the kernel as
	// applied, or when what's wanted changed (A-3110).
	if want := d.Out.ARPText(); want != "" {
		rec := a.Rec.ARP
		data.arp = full || !a.ARPExists || !a.ARPSet || a.ARP.Hash == "" || rec == nil || rec.D != hashText(want) || rec.K != a.ARP.Hash
	} else {
		data.arpGone = a.ARPExists
	}
	return data
}

// Check implements recon.Subsystem: nft itself, on what would be applied, changing nothing.
func (s *Firewall) Check(ctx context.Context, ops []recon.Op) error {
	if len(ops) == 0 {
		return nil
	}
	data := ops[0].Data.(*opData)
	return s.checkTable(ctx, data.d)
}

// checkTable is nft -c on the whole table, in a namespace of its own (see CheckText).
func (s *Firewall) checkTable(ctx context.Context, d *Desired) error {
	cmd := exec.CommandContext(ctx, s.o.Nft, "-c", "-f", "-")
	cmd.Env = nftEnv()
	isolate(cmd)
	cmd.Stdin = strings.NewReader(d.Out.CheckText())
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return errors.New("nft -c: " + msg)
	}
	return nil
}

// Apply implements recon.Subsystem. It's three steps, in this order, from the spike's rule 6: a new
// set is committed and filled first, unreferenced. Then chains change, in one transaction. Whatever
// nothing uses goes last, in that same transaction, so a failure leaves only an unused set.
func (s *Firewall) Apply(ctx context.Context, ops []recon.Op) error {
	defer s.clearStatusReads()
	// What follows an apply is read whole, whatever the generation says (A-4605).
	defer s.memo.forget()
	if len(ops) == 0 {
		return nil
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	data := ops[0].Data.(*opData)
	d := data.d
	// What's being applied is kept for the failsafe, beside what was last applied, as an apply
	// that fails may have left either one's ssh port in sshd.
	s.mu.Lock()
	s.wanted = d
	s.mu.Unlock()
	var first strings.Builder
	first.WriteString(nft.TablePrefix())
	for _, set := range data.newSets {
		fmt.Fprintf(&first, "add %s %s %s { %s }\n", set.Kind(), tableRef, set.Name, set.Decl())
	}
	if data.ftWhole || len(data.ftAdd) > 0 {
		d.Out.WriteFlowtable(&first)
	}
	arpFirst, arpSecond := arpScripts(data)
	first.WriteString(arpFirst)
	if _, err := s.run(ctx, first.String(), "-f", "-"); err != nil {
		return fmt.Errorf("adding what's new: %w", err)
	}
	// What only empties a set goes after the rules, as when an alias's data has gone its rules are
	// changing to say so, and until they have, a drop on it has to keep matching what it did.
	early, late := splitFills(data.fills)
	if len(early) > 0 {
		if err := s.sendSets(early); err != nil {
			return fmt.Errorf("filling alias sets: %w", err)
		}
	}
	// The sets went in, so if what follows fails what's on record for them isn't true any more.
	forget := func() {
		s.mu.Lock()
		for _, c := range early {
			delete(s.known, c.Set)
		}
		s.mu.Unlock()
	}
	var second strings.Builder
	for _, set := range data.static {
		fmt.Fprintf(&second, "flush %s %s %s\n", set.Kind(), tableRef, set.Name)
		if len(set.Elements) > 0 {
			fmt.Fprintf(&second, "add element %s %s { %s }\n", tableRef, set.Name, strings.Join(set.Elements, ", "))
		}
	}
	for _, c := range data.counters {
		second.WriteString(d.Out.ObjectLine(c))
	}
	for _, ch := range data.chains {
		nft.WriteChainDecl(&second, ch)
	}
	if data.ftPrio {
		for _, ch := range data.chains {
			if ch.Name != nft.ToolChain {
				fmt.Fprintf(&second, "flush chain %s %s\n", tableRef, ch.Name)
			}
		}
		fmt.Fprintf(&second, "delete flowtable %s ft\n", tableRef)
		d.Out.WriteFlowtable(&second)
	}
	for _, ch := range data.chains {
		// The tool chain is only made: emptying it would close a running tool's port.
		if ch.Name != nft.ToolChain {
			nft.WriteChainRules(&second, ch)
		}
	}
	for _, n := range data.ftDel {
		fmt.Fprintf(&second, "delete flowtable %s ft { devices = { %s }; }\n", tableRef, n)
	}
	// The arp table's row goes with the inet table's, in this one transaction.
	second.WriteString(arpSecond)
	// What's going can be jumped to by what's going, so it's emptied before it's deleted.
	for _, n := range data.delChains {
		fmt.Fprintf(&second, "flush chain %s %s\n", tableRef, n)
	}
	for _, n := range data.delChains {
		fmt.Fprintf(&second, "delete chain %s %s\n", tableRef, n)
	}
	for _, n := range data.delSets {
		fmt.Fprintf(&second, "delete %s %s %s\n", nft.SetKind(n), tableRef, n)
	}
	for _, n := range data.delCtrs {
		second.WriteString(nft.DeleteCounterLine(n))
	}
	if data.ftGone {
		fmt.Fprintf(&second, "delete flowtable %s ft\n", tableRef)
	}
	if data.bootstrap {
		fmt.Fprintf(&second, "delete table %s %s\n", nft.Family, BootstrapTable)
	}
	// The plan took the table for no trace's when it was listed. A trace may have started since, and
	// one that starts while it is removed would lose its table the same way, so the flag is asked
	// again and held until the script has run.
	if data.strayTrace && s.tracing.CompareAndSwap(false, true) {
		defer s.tracing.Store(false)
		// Added first, so a trace that ended on its own meanwhile is not an error.
		fmt.Fprintf(&second, "add table %s %s\ndelete table %s %s\n", nft.Family, traceTable, nft.Family, traceTable)
	}
	// A reset's table the same way: a kill that starts meanwhile is refused until the flag is clear (A-4424).
	if data.strayReset && s.resetting.CompareAndSwap(false, true) {
		defer s.resetting.Store(false)
		fmt.Fprintf(&second, "add table %s %s\ndelete table %s %s\n", nft.Family, resetTable, nft.Family, resetTable)
	}
	// The connection log's readers are listening before a ruleset that logs to their group is loaded,
	// and stop only once one that doesn't is: a message logged to a group nobody has bound is dropped
	// by the kernel with nothing counted, and conntrack makes no event for a connection while no one
	// listens (A-790).
	if d.ConnLog {
		s.setLogging(true)
		if !s.Conns.WaitListening(ctx, 5*time.Second) {
			s.log.Warn("the connection log's readers aren't listening yet: a connection in the meantime may have no record, and nothing counts it")
		}
	}
	if second.Len() > 0 {
		if _, err := s.run(ctx, second.String(), "-f", "-"); err != nil {
			forget()
			return err
		}
	}
	if !d.ConnLog {
		s.setLogging(false)
	}
	if len(late) > 0 {
		if err := s.sendSets(late); err != nil {
			forget()
			return fmt.Errorf("emptying alias sets: %w", err)
		}
	}
	s.purgeOffloaded(data)
	return s.recordApplied(ctx, d)
}

// splitFills divides the set changes into those made before the rules and those made after. A
// change that adds nothing only empties (or shrinks) a set, so it goes after (A-94).
func splitFills(fills []setChange) (early, late []setChange) {
	for _, c := range fills {
		if len(c.Add) == 0 {
			late = append(late, c)
		} else {
			early = append(early, c)
		}
	}
	return early, late
}

// recordApplied notes what the kernel now holds for what was asked for, and reads the sets it sent.
func (s *Firewall) recordApplied(ctx context.Context, d *Desired) error {
	raw, err := s.Actual(ctx)
	if err != nil {
		return err
	}
	a := raw.(*Actual)
	rec := record{Chains: map[string]applied{}, Sets: map[string]applied{}, Time: s.o.Now()}
	for _, ch := range d.Out.Chains {
		if b, ok := a.Chains[ch.Name]; ok {
			rec.Chains[ch.Name] = applied{D: ch.Hash(), K: b.Hash}
		}
	}
	for i := range d.Out.Sets {
		set := &d.Out.Sets[i]
		if set.Alias == "" && !set.Dyn {
			if b, ok := a.Sets[set.Name]; ok {
				rec.Sets[set.Name] = applied{D: setHash(set), K: b.Hash}
			}
		}
	}
	if want := d.Out.ARPText(); want != "" && a.ARPExists && a.ARP.Hash != "" {
		rec.ARP = &applied{D: hashText(want), K: a.ARP.Hash}
	}
	rec.Made = madeOf(d)
	s.mu.Lock()
	s.rec = rec
	s.last = d
	for n := range s.known {
		if _, keep := d.Contents[n]; !keep {
			delete(s.known, n)
		}
	}
	maps.Copy(s.known, d.Contents)
	s.mu.Unlock()
	s.Aliases.startClocks(d.TimedEntries)
	s.Conns.SetLog(d.Out.Log)
	s.npt.Set(d.Out.NPTProxy)
	// The spike's rule 4: an oversized message once reported success and loaded almost nothing, so
	// what was sent is read back. A very large set is read in the background, as it takes seconds.
	var now, later []string
	for n, want := range d.Contents {
		if _, have := a.Sets[n]; !have {
			continue
		}
		if len(want) > 50000 {
			later = append(later, n)
		} else if len(want) > readEveryPass {
			now = append(now, n)
		}
	}
	if len(now) > 0 {
		got, err := s.readAliasSets(now, 0)
		if err != nil {
			return err
		}
		for n, r := range got {
			if !slices.Equal(r, d.Contents[n]) {
				return fmt.Errorf("set %s holds %d ranges, and should hold %d", n, len(r), len(d.Contents[n]))
			}
		}
	}
	if len(later) > 0 {
		go s.readBackLater(later, d)
	}
	return s.dir.Save("applied.json", &rec)
}

func (s *Firewall) readBackLater(names []string, d *Desired) {
	got, err := s.readAliasSets(names, 0)
	if err != nil {
		s.Aliases.setAlert("alias-set-wrong:read", "a large alias set can't be read back, so what it holds is unknown: "+err.Error())
		return
	}
	s.Aliases.clearAlert("alias-set-wrong:read")
	wrong := map[string]string{}
	for n, r := range got {
		if !slices.Equal(r, d.Contents[n]) {
			wrong[n] = fmt.Sprintf("alias set %s holds %d ranges, and should hold %d, so it's being reloaded", n, len(r), len(d.Contents[n]))
			s.mu.Lock()
			delete(s.known, n)
			s.mu.Unlock()
		}
	}
	s.Aliases.setSetAlerts(wrong)
}

// Verify implements recon.Subsystem. It reads the kernel: every chain with its rules in order, by
// the comment on each, and what's in each set.
func (s *Firewall) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	d := desired.(*Desired)
	// What a log prefix means can change with nothing to apply, as a rename does, and a restart has
	// no apply at all.
	s.mu.Lock()
	s.last = d
	s.mu.Unlock()
	s.Conns.SetLog(d.Out.Log)
	s.npt.Set(d.Out.NPTProxy)
	s.retryPurge()
	raw, err := s.Actual(ctx)
	if err != nil {
		return []recon.Drift{{Object: "table " + nft.Table, Want: "readable", Got: err.Error(), MustHold: true}}
	}
	a := raw.(*Actual)
	return verify(d, a)
}

// VerifyRead implements recon.ReadVerifier: Verify against the pass's own read of the table, with
// everything else Verify does.
func (s *Firewall) VerifyRead(_ context.Context, desired, actual recon.State) []recon.Drift {
	d := desired.(*Desired)
	s.mu.Lock()
	s.last = d
	s.mu.Unlock()
	s.Conns.SetLog(d.Out.Log)
	s.npt.Set(d.Out.NPTProxy)
	s.retryPurge()
	return verify(d, actual.(*Actual))
}

func verify(d *Desired, a *Actual) []recon.Drift {
	var out []recon.Drift
	if !a.Exists {
		return []recon.Drift{{Object: "table " + nft.Table, Want: "present", Got: "missing", MustHold: true}}
	}
	for _, ch := range d.Out.Chains {
		b, ok := a.Chains[ch.Name]
		if !ok {
			out = append(out, recon.Drift{Object: "chain " + ch.Name, Want: "present", Got: "missing", MustHold: true})
			continue
		}
		// What's in the tool chain is a running tool's, and the tool sweeps out what no tool owns.
		if ch.Name == nft.ToolChain {
			continue
		}
		var want []string
		for _, r := range ch.Rules {
			want = append(want, r.Tag)
		}
		if !slices.Equal(want, b.Tags) {
			out = append(out, recon.Drift{Object: "chain " + ch.Name, Field: "rules", Want: fmt.Sprintf("%d rules, in order", len(want)), Got: fmt.Sprintf("%d rules", len(b.Tags)), MustHold: true})
			continue
		}
		if rec, ok := a.Rec.Chains[ch.Name]; ok && rec.D == ch.Hash() && rec.K != b.Hash {
			out = append(out, recon.Drift{Object: "chain " + ch.Name, Field: "rules", Want: "as applied", Got: "changed", MustHold: true})
		}
	}
	for i := range d.Out.Sets {
		set := &d.Out.Sets[i]
		if _, ok := a.Sets[set.Name]; !ok {
			out = append(out, recon.Drift{Object: "set " + set.Name, Want: "present", Got: "missing", MustHold: true})
			continue
		}
		if set.Alias != "" {
			if got, known := a.Known[set.Name]; known && !slices.Equal(got, d.Contents[set.Name]) {
				out = append(out, recon.Drift{Object: "set " + set.Name, Field: "elements", Want: fmt.Sprintf("%d ranges", len(d.Contents[set.Name])), Got: fmt.Sprintf("%d ranges", len(got)), MustHold: true})
			}
		} else if rec, ok := a.Rec.Sets[set.Name]; !set.Dyn && ok && rec.D == setHash(set) && rec.K != a.Sets[set.Name].Hash {
			out = append(out, recon.Drift{Object: "set " + set.Name, Field: "elements", Want: "as applied", Got: "changed", MustHold: true})
		}
	}
	for _, c := range d.Out.Counters {
		if !a.Counters[c] {
			out = append(out, recon.Drift{Object: "counter " + c, Want: "present", Got: "missing"})
		}
	}
	out = append(out, verifyARP(d, a)...)
	if !slices.Equal(sorted(d.Out.Flowtable), sorted(a.Devices)) {
		out = append(out, recon.Drift{Object: "flowtable", Field: "devices", Want: strings.Join(sorted(d.Out.Flowtable), ","), Got: strings.Join(sorted(a.Devices), ","), MustHold: len(d.Out.Flowtable) > 0})
	}
	return out
}

// verifyARP reads the arp table against what's wanted (A-3110): its row in place, its speak set there,
// and the row as applied. Without it a standby's ARP would leave a virtual MAC unchecked, so a missing
// or changed one must hold. One nothing wants is said, as it quietens interfaces nobody named.
func verifyARP(d *Desired, a *Actual) []recon.Drift {
	obj := "table " + nft.ARPTableRef
	want := d.Out.ARPText()
	if want == "" {
		if a.ARPExists {
			return []recon.Drift{{Object: obj, Want: "absent", Got: "present"}}
		}
		return nil
	}
	switch {
	case !a.ARPExists:
		return []recon.Drift{{Object: obj, Want: "present", Got: "missing", MustHold: true}}
	case !a.ARPSet:
		return []recon.Drift{{Object: obj, Field: "set " + nft.VMACSpeakSet, Want: "present", Got: "missing", MustHold: true}}
	case !slices.Equal(a.ARP.Tags, []string{nft.VMACQuietTag}):
		return []recon.Drift{{Object: obj, Field: "rules", Want: "1 rule", Got: fmt.Sprintf("%d rules", len(a.ARP.Tags)), MustHold: true}}
	}
	if rec := a.Rec.ARP; rec != nil && rec.D == hashText(want) && rec.K != a.ARP.Hash {
		return []recon.Drift{{Object: obj, Field: "rules", Want: "as applied", Got: "changed", MustHold: true}}
	}
	return nil
}

func sorted(s []string) []string {
	out := slices.Clone(s)
	sort.Strings(out)
	return out
}

// Failsafe implements recon.Failsafer: when reverting has failed, drop everything, except what lets
// an operator on a management interface get in and put it right. That's ssh as the management row
// let it in, on sshd's own ports (failsafeWays), for the config last applied and for the one an
// apply was on its way to, as sshd may have either's.
//
// The ways in come from the last apply, the one in progress, and the last running build compiled, so a
// restore that failed after the compile and before the firewall's apply still knows them. With none of
// the three (a restore that failed before anything compiled: the number pools, or the firewall's own
// compile), the boot table's way in is the one known: its SSH line is copied into the failsafe and the
// boot table stays, so the management port still answers (A-3949, A-4062).
func (s *Firewall) Failsafe(ctx context.Context) error {
	s.mu.Lock()
	last, wanted, compiled := s.last, s.wanted, s.compiled
	s.mu.Unlock()
	if last == nil && wanted == nil && compiled == nil {
		return s.failsafeFromBootTable(ctx)
	}
	_, err := s.run(ctx, failsafeScript(last, wanted, compiled), "-f", "-")
	// The image's boot table, when the first apply never got to remove it, hooks input at the same priority, and a
	// packet must pass both tables: it lets in port 22 only, so SSH on any other port, which the failsafe's own rule
	// opens, is dropped by it. It goes in a transaction of its own, so that whatever stops it cannot take the
	// failsafe with it, and destroy says nothing of a table that is already gone (A-3613). Only once the failsafe
	// is loaded: with it not, the boot table is the one filter the box has, and it stays.
	if err == nil {
		if _, berr := s.run(ctx, "destroy table "+nft.Family+" "+BootstrapTable+"\n", "-f", "-"); berr != nil {
			err = fmt.Errorf("the boot table could not be removed: %w", berr)
		}
	}
	s.mu.Lock()
	s.rec = record{Chains: map[string]applied{}, Sets: map[string]applied{}}
	s.known = map[string][]nft.Range{}
	s.mu.Unlock()
	return err
}

// failsafeFromBootTable is the failsafe when no config's ways in are known (A-3949): the boot table's
// own SSH lines, read back from the kernel, are its ways in, their interfaces its management
// interfaces, and the boot table stays. With no boot table either, the failsafe has no way in, and
// that is said: only the console reaches the box then.
func (s *Firewall) failsafeFromBootTable(ctx context.Context) error {
	text, rerr := s.run(ctx, "", "-t", "list", "table", nft.Family, BootstrapTable)
	d := &Desired{}
	if rerr == nil {
		d.Failsafe, d.FailsafeIfs = bootTableWays(text)
	}
	if _, err := s.run(ctx, failsafeScript(d), "-f", "-"); err != nil {
		return err
	}
	s.mu.Lock()
	s.rec = record{Chains: map[string]applied{}, Sets: map[string]applied{}}
	s.known = map[string][]nft.Range{}
	s.mu.Unlock()
	if len(d.Failsafe) == 0 {
		why := "the boot table has no SSH line"
		if rerr != nil {
			why = "the boot table can't be read: " + rerr.Error()
		}
		return fmt.Errorf("no way in is known, so only the console reaches the box: no configuration was compiled, and %s", why)
	}
	return nil
}

// bootTableWays reads the boot table's listing for its ways in: each input line that lets TCP in on a
// named interface, as it is written, and those interfaces, quoted.
func bootTableWays(listing string) (ways, ifs []string) {
	for _, l := range strings.Split(listing, "\n") {
		l = strings.TrimSpace(l)
		rest, ok := strings.CutPrefix(l, `iifname "`)
		if !ok || !strings.Contains(l, " tcp dport ") || !strings.HasSuffix(l, " accept") {
			continue
		}
		name, _, ok := strings.Cut(rest, `"`)
		if !ok || name == "" || strings.ContainsAny(name, "\\{}") {
			continue
		}
		if !slices.Contains(ways, l) {
			ways = append(ways, l)
		}
		if q := strconv.Quote(name); !slices.Contains(ifs, q) {
			ifs = append(ifs, q)
		}
	}
	return ways, ifs
}

// failsafeScript is the failsafe's table: nothing in or through but loopback, replies, the ICMPv6
// the stack needs, and the ways in that each of these keeps (A-1200).
//
// Anywhere: the error types (RFC 4443: destination unreachable 1, packet too big 2, time exceeded
// 3, parameter problem 4), neighbour solicitation and advertisement (135, 136) at hop limit 255,
// which neighbour resolution and duplicate address detection need, and multicast listener discovery
// (query 130, report 131, done 132, version 2 report 143) from link-local sources, as without
// answering queries a snooping switch stops delivering the solicited-node group, and neighbours
// then can't be resolved. On the management interfaces only: echo request, router solicitation,
// router advertisement and redirect (133, 134, 137; 134 and 137 from a link-local source, at hop
// limit 255), so an upstream on any other interface can't steer the box's routes or probe it.
func failsafeScript(ds ...*Desired) string {
	var ways, ifs, quiet []string
	var uids []int
	for _, d := range ds {
		if d == nil {
			continue
		}
		for _, u := range d.FailsafeUIDs {
			if !slices.Contains(uids, u) {
				uids = append(uids, u)
			}
		}
		for _, m := range d.FailsafeQuiet {
			if !slices.Contains(quiet, m) {
				quiet = append(quiet, m)
			}
		}
		for _, i := range d.FailsafeIfs {
			if !slices.Contains(ifs, i) {
				ifs = append(ifs, i)
			}
		}
		for _, w := range d.Failsafe {
			if !slices.Contains(ways, w) {
				ways = append(ways, w)
			}
		}
	}
	mgmt := ""
	for _, w := range ways {
		mgmt += "\t\t" + w + "\n"
	}
	mgmtICMP := ""
	if len(ifs) > 0 {
		sort.Strings(ifs)
		set := "iifname { " + strings.Join(ifs, ", ") + " } "
		mgmtICMP = "\t\t" + set + "icmpv6 type echo-request accept\n" +
			"\t\t" + set + "ip6 saddr fe80::/10 icmpv6 type { nd-router-solicit, nd-router-advert, nd-redirect } ip6 hoplimit 255 accept\n" +
			// The replies to the box's own DHCP clients, which conntrack can't pair (DHCPv6's go to the
			// client's link-local address, and a reply to a broadcast request is not the request's reverse).
			"\t\t" + set + "udp sport 67 udp dport 68 accept\n" +
			"\t\t" + set + "ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept\n"
	}
	// What the core's table holds back in output is held back here: the helper users send nothing, an
	// addon's uid sends nothing (it has no grants while the core's rows are gone), and a virtual-MAC
	// macvlan is quiet, as nothing says this box is its master.
	held := ""
	for _, h := range nft.HelperUsers {
		// A server's answers to the connections it was handed go on, as in the core's table: the web
		// side answers the failsafe's own web way in (A-1562), and nothing new leaves it (A-4060).
		if h.Replies {
			held += fmt.Sprintf("\t\tmeta skuid %d ct state established,related accept\n", h.UID)
		}
		held += fmt.Sprintf("\t\tmeta skuid %d drop\n", h.UID)
	}
	sort.Ints(uids)
	for _, u := range uids {
		held += fmt.Sprintf("\t\tmeta skuid %d drop\n", u)
	}
	if len(quiet) > 0 {
		sort.Strings(quiet)
		held += "\t\toifname { " + strings.Join(quiet, ", ") + " } drop\n"
	}
	return fmt.Sprintf(`add table %[1]s
delete table %[1]s
table %[1]s {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "lo" accept
		ct state established,related accept
		icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept
		ip6 saddr fe80::/10 icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } accept
%[3]s%[2]s	}
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
	chain output {
		type filter hook output priority filter; policy accept;
%[4]s	}
}
`, tableRef, mgmt, mgmtICMP, held)
}

// Alerts implements recon.Alerter: outside data that isn't there, or a database gone stale.
func (s *Firewall) Alerts(ctx context.Context, st recon.State) []recon.Alert {
	out := append(s.Aliases.Alerts(), s.Conns.Alerts()...)
	if d, ok := st.(*Desired); ok && d != nil && d.Out != nil {
		out = append(out, s.limitFullAlerts(ctx, d.Out.LimitRefused)...)
	}
	for _, e := range s.npt.Alerts() {
		out = append(out, recon.Alert{Kind: "nptv6-proxy-ndp", Detail: "an nptv6 proxy entry: " + e})
	}
	// set-size-warn: a list this large costs memory and commit time, so it's said, not refused.
	if d, ok := st.(*Desired); ok && d != nil {
		w, _ := s.snapshot()
		out = append(out, masqAlerts(w, d.Masq)...)
	}
	if d, ok := st.(*Desired); ok && d != nil && d.SetSizeWarn > 0 {
		names := make([]string, 0, len(d.Contents))
		for n := range d.Contents {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if c := len(d.Contents[n]); c > d.SetSizeWarn {
				out = append(out, recon.Alert{Kind: "set-size:" + n, Detail: fmt.Sprintf("set %s holds %d ranges, more than set-size-warn's %d", n, c, d.SetSizeWarn)})
			}
		}
	}
	return out
}

// auditLargeSets reads what Actual doesn't read each pass, against what was sent. It takes seconds, so
// it's every few minutes. A set that's changed since this started says nothing, so it's left for the
// next time. A set that's wrong raises an alarm, and goes back to being unknown, which reloads it.
func (s *Firewall) auditLargeSets(kick func()) {
	s.mu.Lock()
	snapshot := map[string][]nft.Range{}
	for n, k := range s.known {
		if len(k) > readEveryPass {
			snapshot[n] = k
		}
	}
	s.mu.Unlock()
	names := make([]string, 0, len(snapshot))
	for n := range snapshot {
		names = append(names, n)
	}
	wrong := map[string]string{}
	if len(names) > 0 {
		got, err := s.readAliasSets(names, 0)
		if err != nil {
			s.Aliases.setAlert("alias-set-wrong:read", "large alias sets can't be read back, so what they hold is unknown: "+err.Error())
			return
		}
		s.Aliases.clearAlert("alias-set-wrong:read")
		s.mu.Lock()
		for n, r := range got {
			if !slices.Equal(s.known[n], snapshot[n]) {
				continue
			}
			if !slices.Equal(r, snapshot[n]) {
				wrong[n] = fmt.Sprintf("alias set %s holds %d ranges, and should hold %d, so it's being reloaded", n, len(r), len(snapshot[n]))
				delete(s.known, n)
			}
		}
		s.mu.Unlock()
	}
	s.Aliases.setSetAlerts(wrong)
	if len(wrong) > 0 {
		kick()
	}
}

// Running gives what's loaded, for status.
func (s *Firewall) Running() *Desired {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

// withClosedEnds adds, for each container host end in the kernel that no running row holds (its container
// is stopping, or its row has gone), a chain that drops everything it sends.
func withClosedEnds(world World, ends []nft.ContainerEnd) []nft.ContainerEnd {
	var devs []string
	for d := range world.MTU {
		devs = append(devs, d)
	}
	return append(ends, nft.ClosedEnds(ends, devs, func(d string) bool { return world.Kind[d] == "veth" })...)
}
