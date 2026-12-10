// Package dhcpd runs the DHCP servers of both families on Kea (A-301): it writes kea-dhcp4's and
// kea-dhcp6's configs, checks them with Kea's own parser, supervises the two processes, applies a
// change by config-reload over the control socket, and reads leases, statistics and the config Kea
// really runs back from the same socket. Lease events come from Kea's run_script hook, and become
// the lease table, history, alias entries, the routes to delegated prefixes and events on the bus.
package dhcpd

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/clockguard"
	"flintwall.org/flintwall/internal/compile/kea"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/safefs"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// maxConfig is the most of a Kea config the core reads back from Kea's directory: far over any the
// compiler makes, as each reservation is a few hundred bytes.
const maxConfig = 64 << 20

// Options say where things are.
type Options struct {
	Paths      kea.Paths
	Kea4, Kea6 string
	LFC        string
	// User is the account Kea runs as. Empty runs it as root.
	User string
	// Hook is the lease hook binary, and HookSocket where it reports.
	Hook, HookSocket string
	// StateDir keeps the lease table and history, on the state dataset.
	StateDir string
	// HistoryMax is how many history rows are kept.
	HistoryMax int
	// LeaseSaveEvery is how often, at most, the lease table is written to StateDir after a change.
	// Zero is five seconds; a negative value writes at every change.
	LeaseSaveEvery time.Duration
	Log            *slog.Logger
	// Guard decides whether the wall clock may cut what is kept by age. Nil is the process's.
	Guard *clockguard.Guard
	// Pools resolves a /ipv6/pool by name in a config, for delegate-pool. Nil knows static pools only.
	Pools func(c *schema.Config, name string) (netip.Prefix, time.Duration, time.Duration, bool)
	// Aliases puts a lease's address in an alias, or takes it out. Nil leaves aliases alone.
	Aliases AliasSink
	// Publish puts an event on the bus.
	Publish func(kind, detail string)
	// ReadAddrs reads every interface's addresses. Tests replace it.
	ReadAddrs func() map[string][]kea.Addr
	// LeasePage is how many leases one page of the resync asks Kea for. Zero is the package's LeasePage.
	LeasePage int
	// SyncEvery is how often the lease table is checked against Kea's store.
	SyncEvery time.Duration

	uid, gid int
}

// NameSource is the DNS side's view of the lease names (A-421), for status and the reregister action.
type NameSource interface {
	LeaseName(l Lease) (name, state string)
	NetworkNames(address string) (registered, conflicts int)
	Reregister(ctx context.Context) error
}

// SetNames gives it the DNS registrar, for the names it shows, and says where to tell it that
// leases changed.
func (s *Subsystem) SetNames(n NameSource, changed func()) {
	s.mu.Lock()
	s.names, s.onChange = n, changed
	s.mu.Unlock()
}

// Leases is every lease in the table.
func (s *Subsystem) Leases() []Lease { return s.leases.All() }

// LeasesGen moves whenever any lease does, so a reader of the table can tell whether it changed.
func (s *Subsystem) LeasesGen() uint64 { return s.leases.generation() }

// AliasSink is the firewall's dynamic alias entries.
type AliasSink interface {
	AddDynamic(alias, address, owner string, timeout time.Duration)
	RemoveDynamic(alias, address, owner string) error
}

// Subsystem is the DHCP servers.
type Subsystem struct {
	o      Options
	procs  [2]*proc // IPv4, IPv6
	leases *leaseTable
	routes *pdRoutes
	snoop  *snooper
	// sidx is the static lease index of the config last read.
	sidx statics
	// rowLeases is which lease each static row holds, for status.
	rowLeases rowLeases

	mu      sync.Mutex
	addrs   map[string][]kea.Addr
	last    *kea.Output
	lastErr [2]string
	hashes  [2]string
	// cfgSize is the size of the config each Kea was last written, plus one; 0 is not known yet.
	cfgSize  [2]int64
	statsAt  time.Time
	// statsFail is whether the last read of each family's statistics failed while its server was up: the
	// counters are then unknown, not 0.
	statsFail [2]bool
	stats    [2]map[string]int64
	failures map[string]int64
	failedAt map[string]time.Time
	env      *recon.ActionEnv
	kick     chan struct{}
	// resync asks Run to read the lease stores again, after a commit changed what runs.
	resync chan struct{}
	// aliasEntries are the alias entries the leases put in, as alias|address|owner.
	aliasEntries map[string]bool
	// names is the DNS side, and onChange tells it the lease table changed.
	names    NameSource
	onChange func()
	// followKick wakes the one worker that makes aliases and routes follow the table. Events set it
	// and a pass takes it, so a burst of events is one pass after it, not one pass each (A-1359).
	// v6Read says the IPv6 lease store was read from Kea once since the core started.
	v6Read atomic.Bool
	// pastDelegates are the prefixes each IPv6 server has delegated from, under s.mu.
	pastDelegates map[string][]netip.Prefix
	followKick chan struct{}
	// followMu keeps two passes (the worker's and a resync's) from running together.
	followMu sync.Mutex
	// passes counts the follow passes made, for tests that show events are coalesced.
	passes  atomic.Int64
	userErr error
	// replicate and seedFrom join the servers to an HA pair (SetHA).
	replicate func(Event)
	seedFrom  func(family int) []Lease
}

// New returns the subsystem.
func New(o Options) (*Subsystem, error) {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.HistoryMax == 0 {
		o.HistoryMax = 10000
	}
	if o.SyncEvery == 0 {
		o.SyncEvery = 15 * time.Second
	}
	var userErr error
	if o.User != "" {
		// A box with no Kea user can't run Kea: a commit that needs it is refused at its check,
		// and everything else carries on.
		o.uid, o.gid, userErr = keaAccount(o.User)
	}
	s := &Subsystem{userErr: userErr, o: o, failures: map[string]int64{}, failedAt: map[string]time.Time{}, kick: make(chan struct{}, 1), followKick: make(chan struct{}, 1), pastDelegates: map[string][]netip.Prefix{}, resync: make(chan struct{}, 1)}
	onExit := func() {
		select {
		case s.kick <- struct{}{}:
		default:
		}
	}
	s.procs = [2]*proc{newProc(4, &s.o, onExit), newProc(6, &s.o, onExit)}
	s.leases = newLeaseTable(o.StateDir, o.HistoryMax, time.Now)
	switch {
	case o.LeaseSaveEvery == 0:
		s.leases.saveEvery = 5 * time.Second
	case o.LeaseSaveEvery > 0:
		s.leases.saveEvery = o.LeaseSaveEvery
	}
	s.leases.emit = s.emit
	s.leases.probe = ProbeRouter
	s.leases.warn = func(msg string, args ...any) { o.Log.Warn(msg, args...) }
	s.routes = newPDRoutes(o.Log)
	s.snoop = newSnooper(o.Log)
	return s, nil
}

// SetAliases gives the subsystem the firewall's dynamic alias entries, for leases' aliases.
func (s *Subsystem) SetAliases(a AliasSink) {
	s.mu.Lock()
	s.o.Aliases = a
	s.mu.Unlock()
}

// SetPublish gives it the bus, for lease events.
func (s *Subsystem) SetPublish(p func(kind, detail string)) {
	s.mu.Lock()
	s.o.Publish = p
	s.mu.Unlock()
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "dhcp-server" }

// DependsOn implements recon.Subsystem: the interfaces' addresses come first, as Kea picks a
// network by them.
func (s *Subsystem) DependsOn() []string { return []string{"addresses", "routes"} }

// Prepare implements recon.Preparer: every interface's addresses now, for self, the /64s an
// IPv6 server hands out from and which interfaces exist.
func (s *Subsystem) Prepare(context.Context, *schema.Effective) {
	read := s.o.ReadAddrs
	if read == nil {
		read = readAddrs
	}
	a := read()
	s.mu.Lock()
	s.addrs = a // running-state: every interface's addresses in the kernel, whatever the config
	s.mu.Unlock()
}

// State is both families' configs, nil where nothing runs, and what each server became.
type State struct {
	Config [2][]byte
	Out    *kea.Output
	// Running says each process is up, and Hash what Kea reports it runs, for Actual.
	Running [2]bool
	Drifted [2]bool
	// RogueOff are the interfaces whose DHCPv4 server has rogue-detection=no (A-534), from the
	// config the alarms are for, not the one running before a commit.
	RogueOff map[string]bool
}

// Desired implements recon.Subsystem.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	s.mu.Lock()
	addrs := s.addrs
	s.mu.Unlock()
	in := kea.Input{Eff: e, Addrs: addrs, Paths: s.o.Paths, ProbeMAC: ProbeMAC}
	if s.o.Pools != nil {
		in.Pools = func(name string) (netip.Prefix, time.Duration, time.Duration, bool) { return s.o.Pools(e.Config, name) }
	}
	out, err := kea.Compile(in)
	if err != nil {
		return nil, err
	}
	return State{Config: [2][]byte{out.Config4, out.Config6}, Out: out, RogueOff: rogueOffIn(e)}, nil
}

// knownQuery6 are the DHCPv6 messages that make ordinary leases.
var knownQuery6 = map[string]bool{"SOLICIT": true, "REQUEST": true, "RENEW": true, "REBIND": true, "RELEASE": true, "DECLINE": true,
	"CONFIRM": true, "INFORMATION-REQUEST": true}

// rogueOffIn are the interfaces whose enabled DHCPv4 server has rogue-detection=no.
func rogueOffIn(e *schema.Effective) map[string]bool {
	out := map[string]bool{}
	if e == nil {
		return out
	}
	for _, r := range e.Rows(dhcpsrv.ServerPath) {
		if r.Enabled() && !r.Get("rogue-detection").Bool() {
			out[r.Get("interface").Str()] = true
		}
	}
	return out
}

// Actual implements recon.Subsystem: the configs on disk, whether each Kea is up, and whether the
// config it runs is the one written, by Kea's own hash of it.
func (s *Subsystem) Actual(ctx context.Context) (recon.State, error) {
	var st State
	for i, p := range s.procs {
		if b, err := safefs.ReadFile(p.confPath(), s.confLimit(i)); err == nil {
			st.Config[i] = b
		}
		_, st.Running[i] = p.running()
		if st.Running[i] {
			c, cancel := context.WithTimeout(ctx, 3*time.Second)
			h, err := Control{Socket: s.o.Paths.Socket(p.family)}.ConfigHash(c)
			cancel()
			s.mu.Lock()
			want := s.hashes[i]
			s.mu.Unlock()
			// A socket that doesn't answer in time says nothing about the config: only a hash that
			// differs is drift.
			if err == nil && want != "" && h != want {
				st.Drifted[i] = true
			}
		}
	}
	return st, nil
}

type op struct {
	family int
	what   string // start, reload, stop
	config []byte
}

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(State)
	var a State
	if actual != nil {
		a = actual.(State)
	}
	var ops []recon.Op
	for i, family := range []int{4, 6} {
		name := fmt.Sprintf("kea-dhcp%d", family)
		switch {
		case d.Config[i] == nil && (actual == nil || a.Running[i]):
			ops = append(ops, recon.Op{Kind: "stop", Object: name, Detail: "no server of this family is configured", Impact: schema.Restart, Remove: true,
				Data: op{family: family, what: "stop"}})
		case d.Config[i] == nil:
		case actual == nil || !a.Running[i]:
			ops = append(ops, recon.Op{Kind: "start", Object: name, Impact: schema.Restart, Data: op{family: family, what: "start", config: d.Config[i]}})
		case !bytes.Equal(a.Config[i], d.Config[i]) || a.Drifted[i]:
			detail := "config-reload, leases kept"
			if a.Drifted[i] && bytes.Equal(a.Config[i], d.Config[i]) {
				detail = "the config Kea runs isn't the one written: config-reload"
			}
			ops = append(ops, recon.Op{Kind: "update", Object: name, Detail: detail, Impact: schema.Live, Data: op{family: family, what: "reload", config: d.Config[i]}})
		}
	}
	return ops
}

// Check implements recon.Subsystem: Kea's own parser reads each config before anything changes.
func (s *Subsystem) Check(ctx context.Context, ops []recon.Op) error {
	if !starts(ops) {
		return nil
	}
	if s.userErr != nil {
		return s.userErr
	}
	if err := s.dirs(); err != nil {
		return err
	}
	for _, o := range ops {
		x := o.Data.(op)
		if x.config == nil {
			continue
		}
		p := s.procs[idx(x.family)]
		// Kea's run directory is its user's: written by descriptor, never through a link (A-1960).
		tmp := filepath.Join(s.o.Paths.RunDir, fmt.Sprintf(".check-%d.conf", x.family))
		if err := safefs.WriteFile(tmp, x.config, 0o640, s.o.uid, s.o.gid); err != nil {
			return err
		}
		err := p.check(ctx, tmp)
		safefs.Remove(tmp)
		if err != nil {
			return err
		}
	}
	return nil
}

// starts says an op will run Kea, rather than only stop it.
func starts(ops []recon.Op) bool {
	for _, o := range ops {
		if o.Data.(op).what != "stop" {
			return true
		}
	}
	return false
}

func idx(family int) int {
	if family == 6 {
		return 1
	}
	return 0
}

// dirs makes Kea's directories, owned by its user. Kea 3.0 refuses a socket directory more open
// than 0750. Each is in a directory only root can change, or Kea's user could swap it for a link
// to somewhere root would then give it (A-1960).
func (s *Subsystem) dirs() error {
	for _, d := range []string{s.o.Paths.RunDir, s.o.Paths.DataDir, s.o.Paths.LegalDir} {
		if d == "" {
			continue
		}
		if err := safefs.MkdirOwned(d, 0o750, s.o.uid, s.o.gid); err != nil {
			return fmt.Errorf("Kea's directory %s: %w", d, err)
		}
	}
	return s.writeHookScripts()
}

// writeHookScripts writes what run_script runs: Kea gives it only its own environment, so the
// script says where the core is and which family it's for, then runs the hook.
func (s *Subsystem) writeHookScripts() error {
	for family, path := range map[int]string{4: s.o.Paths.HookScript4, 6: s.o.Paths.HookScript6} {
		if path == "" || s.o.Hook == "" {
			continue
		}
		text := fmt.Sprintf("#!/bin/sh\n# Written by flintwalld: Kea's lease events, to the core.\nexport %s=%s %s=kea%d\nexec %s \"$@\"\n",
			EnvSocket, shellQuote(s.o.HookSocket), EnvKind, family, shellQuote(s.o.Hook))
		if b, err := safefs.ReadFile(path, 64<<10); err == nil && string(b) == text {
			continue
		}
		if err := safefs.WriteFile(path, []byte(text), 0o750, 0, s.o.gid); err != nil {
			return err
		}
	}
	return nil
}

func shellQuote(s string) string { return "'" + s + "'" }

// Apply implements recon.Subsystem.
func (s *Subsystem) Apply(ctx context.Context, ops []recon.Op) error {
	// A start or reload resets Kea's counters: status reads them again after it.
	defer s.freshStats()
	if starts(ops) {
		if s.userErr != nil {
			return s.userErr
		}
		if err := s.dirs(); err != nil {
			return err
		}
	}
	for _, o := range ops {
		x := o.Data.(op)
		i := idx(x.family)
		p := s.procs[i]
		var err error
		switch x.what {
		case "stop":
			err = p.stop()
			s.setHash(i, "")
			// No config is left to say this Kea should run.
			safefs.Remove(p.confPath())
		case "start", "reload":
			s.mu.Lock()
			s.cfgSize[i] = int64(len(x.config)) + 1
			s.mu.Unlock()
			if err = safefs.WriteFile(p.confPath(), x.config, 0o640, s.o.uid, s.o.gid); err != nil {
				return err
			}
			if _, up := p.running(); up && x.what == "reload" {
				_, err = Control{Socket: s.o.Paths.Socket(x.family)}.Call(ctx, "config-reload", nil)
			} else if err = p.start(ctx); err == nil {
				// On a pair, the peer's leases go in before anything else is asked of it (A-393).
				s.seedKea(ctx, x.family, Control{Socket: s.o.Paths.Socket(x.family)})
			}
			if err == nil {
				h, herr := Control{Socket: s.o.Paths.Socket(x.family)}.ConfigHash(ctx)
				if herr == nil {
					s.setHash(i, h)
				}
			}
		}
		s.mu.Lock()
		if err != nil {
			s.lastErr[i] = time.Now().UTC().Format(time.RFC3339) + " " + err.Error()
		}
		s.mu.Unlock()
		if err != nil {
			return err
		}
	}
	select {
	case s.resync <- struct{}{}:
	default:
	}
	return nil
}

func (s *Subsystem) setHash(i int, h string) {
	s.mu.Lock()
	s.hashes[i] = h
	s.mu.Unlock()
}

// Verify implements recon.Subsystem: each Kea that should run is up, runs the config written, and
// has every subnet the compiler made, read from config-get.
func (s *Subsystem) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	d := desired.(State)
	s.mu.Lock()
	s.last = d.Out
	s.mu.Unlock()
	var out []recon.Drift
	for i, family := range []int{4, 6} {
		name := fmt.Sprintf("kea-dhcp%d", family)
		_, up := s.procs[i].running()
		if d.Config[i] == nil {
			if up {
				out = append(out, recon.Drift{Object: name, Field: "running", Want: "stopped", Got: "running"})
			}
			continue
		}
		if !up {
			out = append(out, recon.Drift{Object: name, Field: "running", Want: "running", Got: "stopped"})
			continue
		}
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		cfg, err := Control{Socket: s.o.Paths.Socket(family)}.Config(c)
		cancel()
		if err != nil {
			out = append(out, recon.Drift{Object: name, Field: "control-socket", Want: "answering", Got: err.Error()})
			continue
		}
		want := map[uint32]string{}
		for _, srv := range d.Out.Servers {
			if srv.Family != family {
				continue
			}
			for _, sn := range srv.Subnets {
				want[sn.ID] = sn.Prefix.String()
			}
		}
		got := keaSubnets(cfg, family)
		for id, p := range want {
			if got[id] != p {
				out = append(out, recon.Drift{Object: name, Field: fmt.Sprintf("subnet %d", id), Want: p, Got: firstNonEmpty(got[id], "missing")})
			}
		}
		for id, p := range got {
			if _, ok := want[id]; !ok {
				out = append(out, recon.Drift{Object: name, Field: fmt.Sprintf("subnet %d", id), Want: "none", Got: p})
			}
		}
	}
	return out
}

// keaSubnets reads subnet ids and prefixes from what config-get returns.
func keaSubnets(cfg map[string]any, family int) map[uint32]string {
	out := map[uint32]string{}
	root, _ := cfg[fmt.Sprintf("Dhcp%d", family)].(map[string]any)
	key := fmt.Sprintf("subnet%d", family)
	add := func(list any) {
		l, _ := list.([]any)
		for _, x := range l {
			m, _ := x.(map[string]any)
			idf, _ := m["id"].(float64)
			p, _ := m["subnet"].(string)
			if pp, err := netip.ParsePrefix(p); err == nil {
				p = pp.String()
			}
			out[uint32(idf)] = p
		}
	}
	add(root[key])
	nets, _ := root["shared-networks"].([]any)
	for _, n := range nets {
		m, _ := n.(map[string]any)
		add(m[key])
	}
	return out
}

// Alerts implements recon.Alerter.
func (s *Subsystem) Alerts(ctx context.Context, desired recon.State) []recon.Alert {
	d, ok := desired.(State)
	if !ok {
		return nil
	}
	var out []recon.Alert
	for i, family := range []int{4, 6} {
		if d.Config[i] == nil {
			continue
		}
		if _, up := s.procs[i].running(); !up {
			s.mu.Lock()
			e := s.lastErr[i]
			s.mu.Unlock()
			out = append(out, recon.Alert{Kind: fmt.Sprintf("dhcp-server-down:%d", family), Detail: firstNonEmpty(e, fmt.Sprintf("kea-dhcp%d isn't running", family))})
		}
	}
	// A full pool is otherwise silent: an alarm while allocation failures went up in the last
	// ten minutes.
	stats := s.statistics(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, srv := range sortedServed(d.Out) {
		// A failed statistics read is not a count of 0: the last count is kept, so the next good read
		// is not taken for everything since the server started, and the alarm that stands stays.
		if s.statsFail[idx(srv.Family)] { // s.mu is held
			out = append(out, recon.HoldOnly("dhcp-server-allocation-failed:"+fmt.Sprintf("%d/%s", srv.Family, srv.Name)))
			continue
		}
		var n int64
		for _, sn := range srv.Subnets {
			n += stats[idx(srv.Family)][fmt.Sprintf("subnet[%d].v%d-allocation-fail", sn.ID, srv.Family)]
		}
		key := fmt.Sprintf("%d/%s", srv.Family, srv.Name)
		if n > s.failures[key] {
			s.failedAt[key] = time.Now()
		}
		s.failures[key] = n
		if t, ok := s.failedAt[key]; ok && time.Since(t) < 10*time.Minute {
			out = append(out, recon.Alert{Kind: "dhcp-server-allocation-failed:" + key, Detail: fmt.Sprintf("%d requests found no free address or prefix: the pool may be full", n)})
		}
	}
	for iface, others := range s.snoop.others() {
		if d.RogueOff[iface] {
			continue
		}
		out = append(out, recon.Alert{Kind: "dhcp-server-other:" + iface, Detail: "another DHCP server answers on " + iface + ": " + others})
	}
	return out
}

func sortedServed(o *kea.Output) []kea.Served {
	if o == nil {
		return nil
	}
	var out []kea.Served
	for _, s := range o.Servers {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Family < out[j].Family || out[i].Family == out[j].Family && out[i].Name < out[j].Name
	})
	return out
}

// freshStats makes the next status read Kea's counters rather than the cache.
func (s *Subsystem) freshStats() {
	s.mu.Lock()
	s.statsAt = time.Time{}
	s.mu.Unlock()
}

// statistics reads both families' statistics, at most four times a second.
func (s *Subsystem) statistics(ctx context.Context) [2]map[string]int64 {
	s.mu.Lock()
	if time.Since(s.statsAt) < 250*time.Millisecond {
		st := s.stats
		s.mu.Unlock()
		return st
	}
	s.mu.Unlock()
	var st [2]map[string]int64
	var failed [2]bool
	for i, family := range []int{4, 6} {
		st[i] = map[string]int64{}
		if _, up := s.procs[i].running(); !up {
			continue
		}
		c, cancel := context.WithTimeout(ctx, 3*time.Second)
		if m, err := (Control{Socket: s.o.Paths.Socket(family)}).Stats(c); err == nil {
			st[i] = m
		} else {
			failed[i] = true
			s.o.Log.Warn("reading Kea's statistics", "family", family, "error", err)
		}
		cancel()
	}
	s.mu.Lock()
	s.stats, s.statsAt, s.statsFail = st, time.Now(), failed
	s.mu.Unlock()
	return st
}

// statsFailed is whether the last read of a family's statistics failed with its server up.
func (s *Subsystem) statsFailed(i int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statsFail[i]
}

// serverOf names the server a Kea subnet belongs to.
func (s *Subsystem) serverOf(family int, subnet uint32) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		return ""
	}
	for _, srv := range s.last.Servers {
		if srv.Family != family {
			continue
		}
		for _, sn := range srv.Subnets {
			if sn.ID == subnet {
				return srv.Name
			}
		}
	}
	return ""
}

// Run serves the lease hook and keeps the lease table, aliases and routes in step with Kea, until
// ctx ends.
func (s *Subsystem) Run(ctx context.Context, env *recon.ActionEnv) {
	s.mu.Lock()
	s.env = env
	s.mu.Unlock()
	s.leases.storeRelay = func(l Lease) (string, bool) {
		p, err := netip.ParsePrefix(l.Address)
		if err != nil {
			return "", false
		}
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		k, err := Control{Socket: s.o.Paths.Socket(6)}.Lease6(c, p.Addr().String(), "IA_PD")
		if err != nil {
			return "", false
		}
		_, _, _, relay := extended(k.UserCtx)
		return relay, true
	}
	if s.o.HookSocket != "" {
		hs, err := listenHook(s.o.HookSocket, s.o.gid, []int{s.o.uid}, func(m HookMessage) {
			// A lease event means Kea's counters moved, before the event is seen: the next status
			// reads them again.
			s.freshStats()
			if m.Kind == "kea6" && (m.Point() == "addr6_register" || m.Env["QUERY6_TYPE"] != "" && !knownQuery6[m.Env["QUERY6_TYPE"]]) {
				// What a registration looks like from Kea, which the lease table has to recognise.
				s.o.Log.Info("lease hook", "point", m.Point(), "query", m.Env["QUERY6_TYPE"], "address", firstNonEmpty(m.Env["LEASE6_ADDRESS"], firstNonEmpty(m.Env["LEASES6_AT0_ADDRESS"], m.Env["ADDR6_ADDRESS"])),
					"state", firstNonEmpty(m.Env["LEASE6_STATE"], m.Env["LEASES6_AT0_STATE"]))
			}
			s.leases.apply(m, s.serverOf)
		}, s.o.Log)
		if err != nil {
			s.o.Log.Error("the lease hook socket", "error", err)
		} else {
			go hs.serve(ctx)
		}
	}
	go s.snoop.run(ctx, s)
	go s.followWorker(ctx)
	go s.watchKea(ctx)
	t := time.NewTicker(s.o.SyncEvery)
	defer t.Stop()
	s.sync(ctx)
	for {
		select {
		case <-ctx.Done():
			// The last changes are written now, not at the table's next turn.
			s.leases.flush()
			return
		case <-s.kick:
			// A Kea that stopped by itself is started again at once, by the next pass.
			if env != nil && env.Reconcile != nil {
				if err := env.Reconcile(ctx, "a DHCP server stopped"); err != nil {
					s.o.Log.Warn("restarting Kea", "error", err)
				}
			}
		case <-t.C:
			s.sync(ctx)
		case <-s.resync:
			// After the commit is the running config, which says whose leases these are.
			time.Sleep(time.Second)
			s.sync(ctx)
		}
	}
}

// readStore makes the table what one family's store says, reading it a page at a time and giving each
// page to the table as it comes, so the whole of it is never one document in memory (A-1359). A read
// that fails part way proves nothing about the leases it did not reach: none is dropped.
func readStore(ctx context.Context, t *leaseTable, ctl Control, family, page int, serverOf func(family int, subnet uint32) string) error {
	rd := t.beginSync(family)
	var err error
	if family == 4 {
		err = ctl.Leases4Pages(ctx, page, func(ls []Lease4) error {
			have := make([]Lease, len(ls))
			for i, k := range ls {
				have[i] = fromKea4(k)
				have[i].Server = serverOf(4, have[i].SubnetID)
			}
			rd.page(have)
			return nil
		})
	} else {
		err = ctl.Leases6Pages(ctx, page, func(ls []Lease6) error {
			have := make([]Lease, len(ls))
			for i, k := range ls {
				have[i] = fromKea6(k)
				have[i].Server = serverOf(6, have[i].SubnetID)
			}
			rd.page(have)
			return nil
		})
	}
	if err != nil {
		rd.abort()
		return err
	}
	rd.end()
	return nil
}

// leasePage is the page size of the resync's reads.
func (s *Subsystem) leasePage() int {
	if s.o.LeasePage > 0 {
		return s.o.LeasePage
	}
	return LeasePage
}

// followWorker is the one place events make aliases and routes follow the lease table. A pass takes
// whatever the table is when it runs, so the events that came while it ran are one pass after it.
func (s *Subsystem) followWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.followKick:
			s.follow()
		}
	}
}

// sync reads both stores into the lease table, then makes aliases and routes follow.
func (s *Subsystem) sync(ctx context.Context) {
	s.pruneForensic(s.running(), time.Now())
	for i, family := range []int{4, 6} {
		if _, up := s.procs[i].running(); !up {
			// No server of this family is wanted any more: its leases end here, though Kea
			// keeps them on disk for when one is again.
			if e := s.running(); e != nil && !anyServer(e, family) {
				s.leases.sync(family, nil)
			}
			continue
		}
		ctl := Control{Socket: s.o.Paths.Socket(family)}
		if err := readStore(ctx, s.leases, ctl, family, s.leasePage(), s.serverOf); err != nil {
			s.o.Log.Warn("reading Kea's leases", "family", family, "error", err)
		} else if family == 6 {
			s.v6Read.Store(true)
		}
	}
	s.follow()
}

// emit is each lease change: the bus, then aliases and routes.
func (s *Subsystem) emit(e Event) {
	s.mu.Lock()
	pub, changed, rep := s.o.Publish, s.onChange, s.replicate
	s.mu.Unlock()
	if pub != nil {
		if b, err := jsonString(e); err == nil {
			pub(e.Kind, b)
		}
	}
	if rep != nil {
		rep(e)
	}
	select {
	case s.followKick <- struct{}{}:
	default:
	}
	if changed != nil {
		changed()
	}
}

// follow makes alias entries and delegated prefixes' routes what the lease table says.
func (s *Subsystem) follow() {
	s.followMu.Lock()
	defer s.followMu.Unlock()
	s.passes.Add(1)
	s.mu.Lock()
	env, aliases := s.env, s.o.Aliases
	s.mu.Unlock()
	var eff *schema.Effective
	if env != nil && env.Running != nil {
		eff = env.Running()
	}
	leases := s.leases.view()
	if aliases != nil && eff != nil {
		if s.followAliases(eff, leases, aliases) && env.Reconcile != nil {
			// The firewall writes an alias's set at its next pass: one now, so a host is in its
			// aliases as soon as it has its lease.
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				if err := env.Reconcile(ctx, "DHCP leases changed aliases"); err != nil {
					s.o.Log.Warn("applying lease aliases", "error", err)
				}
			}()
		}
	}
	// A delegation keeps its route only while its server is configured and on, and delegates from
	// where it came.
	var routed []Lease
	var idx *staticIndex
	if eff != nil {
		idx = s.sidx.of(eff)
	}
	for _, l := range leases {
		if idx == nil || idx.serverOn(l) {
			routed = append(routed, l)
		}
	}
	delegates := map[string]netip.Prefix{}
	servers := map[string]delegationOf{}
	s.mu.Lock()
	if s.last != nil {
		for _, st := range s.last.Servers {
			if st.Family == 6 {
				delegates[st.Name] = st.Delegate
				if st.Delegate.IsValid() && !slices.Contains(s.pastDelegates[st.Name], st.Delegate) {
					// The few prefixes a server has delegated from, newest last.
					s.pastDelegates[st.Name] = append(s.pastDelegates[st.Name], st.Delegate)
					if n := len(s.pastDelegates[st.Name]); n > 8 {
						s.pastDelegates[st.Name] = s.pastDelegates[st.Name][n-8:]
					}
				}
				servers[st.Name] = delegationOf{Delegates: st.Delegates, Length: st.DelegateLen, Now: st.Delegate, Past: slices.Clone(s.pastDelegates[st.Name])}
			}
		}
	}
	s.mu.Unlock()
	routed, refused := heldToServer(routed, servers)
	routed, why := withdrawn(routed, delegates)
	maps.Copy(why, refused)
	s.routes.follow(routed)
	s.routes.note(why)
	// Once the IPv6 store has been read, routes a stopped core left are looked for.
	if s.v6Read.Load() {
		served := map[string]bool{}
		s.mu.Lock()
		if s.last != nil {
			for _, st := range s.last.Servers {
				if st.Family == 6 && st.Iface != "" {
					served[st.Iface] = true
				}
			}
		}
		s.mu.Unlock()
		s.routes.sweepOnce(served, routed)
	}
}

func (s *Subsystem) followAliases(e *schema.Effective, leases []Lease, sink AliasSink) bool {
	servers := map[string]schema.EffRow{}
	for _, path := range []string{dhcpsrv.ServerPath, dhcpsrv.Server6Path} {
		for _, r := range e.Rows(path) {
			servers[path+"/"+r.Get("name").Str()] = r
		}
	}
	idx := s.sidx.of(e)
	type entry struct{ alias, addr, owner string }
	want := map[entry]time.Duration{}
	for _, l := range leases {
		if l.State != "bound" {
			continue
		}
		path := dhcpsrv.ServerPath
		if l.Family == 6 {
			path = dhcpsrv.Server6Path
		}
		srv, ok := servers[path+"/"+l.Server]
		if !ok {
			continue
		}
		left := time.Until(l.Expires())
		if l.Expires().IsZero() {
			left = 0
		} else {
			left += time.Duration(l.Valid/8) * time.Second
		}
		owner := fmt.Sprintf("dhcp-lease:%d:%s", l.Family, l.Server)
		for _, a := range strs(srv.Get("aliases")) {
			want[entry{a, l.Address, owner}] = left
		}
		for _, sl := range idx.staticFor(l) {
			for _, a := range strs(sl.Get("aliases")) {
				want[entry{a, l.Address, owner}] = left
			}
		}
	}
	// A static lease with alias-mode=always is in its aliases whether its host is on or not.
	for _, sl := range idx.always {
		for _, a := range strs(sl.Get("aliases")) {
			want[entry{a, sl.Get("address").Str(), "dhcp-lease:4:" + sl.Get("server").Str()}] = 0
		}
	}
	s.mu.Lock()
	prev := s.aliasEntries
	s.aliasEntries = map[string]bool{}
	s.mu.Unlock()
	now := map[string]bool{}
	for en, left := range want {
		sink.AddDynamic(en.alias, en.addr, en.owner, left)
		now[en.alias+"|"+en.addr+"|"+en.owner] = true
	}
	changed := len(prev) != len(now)
	for k := range prev {
		if !now[k] {
			p := splitN3(k)
			sink.RemoveDynamic(p[0], p[1], p[2])
		}
	}
	s.mu.Lock()
	s.aliasEntries = now
	s.mu.Unlock()
	for k := range now {
		if !prev[k] {
			changed = true
		}
	}
	return changed
}

func splitN3(k string) [3]string {
	var out [3]string
	i := 0
	start := 0
	for j := 0; j < len(k) && i < 2; j++ {
		if k[j] == '|' {
			out[i] = k[start:j]
			i++
			start = j + 1
		}
	}
	out[2] = k[start:]
	return out
}

func enabledRows(rows []schema.EffRow) []schema.EffRow {
	var out []schema.EffRow
	for _, r := range rows {
		if r.Enabled() {
			out = append(out, r)
		}
	}
	return out
}

func strs(v schema.Value) []string {
	var out []string
	for _, it := range v.Items() {
		out = append(out, it.Str())
	}
	return out
}

var errNoKea = recon.Unavailable("E-DHCPD-4", "that server's Kea isn't running")

// Starts says a plan runs Kea, so its check reads a config: what `flintwalld preflight` reports as
// the daemon in use (A-2069).
func Starts(ops []recon.Op) bool { return starts(ops) }

// confLimit is the most the core reads of a Kea's config file. The directory is Kea's own, and the
// core knows what it compiled: a file past that and a margin is not Kea's config, and reading it
// would cost memory at every pass for nothing. A file refused for size reads as a config
// that is not the one written, and is written again.
func (s *Subsystem) confLimit(i int) int64 {
	s.mu.Lock()
	n := s.cfgSize[i]
	s.mu.Unlock()
	if n == 0 {
		return maxConfig
	}
	n--
	return n + n/8 + 64<<10
}
