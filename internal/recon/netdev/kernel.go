package netdev

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/iphone"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
)

// SecretReader resolves references, only ever inside Apply.
type SecretReader interface {
	Get(ref string) ([]byte, error)
}

// record is what's on record, on disk. Ownership has to survive a restart, or a restarted
// daemon couldn't tell its own interface from one someone made by hand. It holds no
// secret: a reference, a public key, and a hash of a preshared key under a salt kept here.
type record struct {
	Links     map[string]OwnedLink `json:"links,omitempty"`
	Ports     map[string]string    `json:"ports,omitempty"`
	Members   map[string]string    `json:"members,omitempty"`
	WG        map[string]WGApplied `json:"wireguard,omitempty"`
	Addrs     map[string]OwnedAddr `json:"addresses,omitempty"`
	Neigh     map[string]bool      `json:"neighbors,omitempty"`
	Salt      string               `json:"salt,omitempty"`
	Baselines map[string]Counters  `json:"baselines,omitempty"`
	LinkUp    map[string]time.Time `json:"link-up,omitempty"`
	LinkDown  map[string]time.Time `json:"link-down,omitempty"`
	// Routes and Rules are what Flintwall put in the kernel, by key. RulePrefs is every preference
	// given out, by owner, kept after the row goes, so a rollback gets the same number back.
	Routes    map[string]bool `json:"routes,omitempty"`
	Rules     map[string]bool `json:"rules,omitempty"`
	RulePrefs map[string]int  `json:"rule-prefs,omitempty"`
	// LearnedWANs are interfaces that have had a default from a router or a DHCP client, which stay
	// WANs for the return path when it goes.
	LearnedWANs map[string]bool `json:"learned-wans,omitempty"`
	// StableSecrets are the stable secrets written, by interface: a reference and a keyed hash,
	// never the secret (A-201).
	StableSecrets map[string]SecretApplied `json:"stable-secrets,omitempty"`
	// Nexthops are the nexthop objects Flintwall made, by kernel id, with the row each is (A-203).
	Nexthops map[uint32]string `json:"nexthops,omitempty"`
	// NexthopNames are those nexthops' row names, by kernel id, so a row of the same name that replaces the
	// row in one commit takes the kernel's object over (A-5750). One written before names were kept has none.
	NexthopNames map[uint32]string `json:"nexthop-names,omitempty"`
	// RSSTables are the ports whose receive indirection table Flintwall wrote, by interface index,
	// with the boot it was written in. The kernel keeps such a table as the user's until it is
	// handed back, and doesn't say so to anyone, so this is how status tells it from the driver's
	// own. An index means something only in its boot, and a port that is probed again gets a new
	// index and the driver's table, so an entry from another boot or index is the driver's (A-2722).
	RSSTables map[string]string `json:"rss-tables,omitempty"`
}

// rssWritten says whether Flintwall's last write of a port's indirection table, in this boot, was
// a table of its own rather than the driver's default.
func (st *record) rssWritten(index int, boot string) bool {
	b, ok := st.RSSTables[strconv.Itoa(index)]
	return ok && boot != "" && b == boot
}

// markRSS records a write of a port's indirection table: a table of Flintwall's, or the driver's
// default given back. Entries from other boots go at the same time.
func (st *record) markRSS(index int, boot string, written bool) {
	if st.RSSTables == nil {
		st.RSSTables = map[string]string{}
	}
	for k, b := range st.RSSTables {
		if b != boot {
			delete(st.RSSTables, k)
		}
	}
	if written {
		st.RSSTables[strconv.Itoa(index)] = boot
	} else {
		delete(st.RSSTables, strconv.Itoa(index))
	}
}

// SecretApplied is what's on record of a stable secret written to one interface: which reference,
// a keyed hash of the value as the kernel then held it, and the address mode the interface had
// before, which taking the secret out puts back, as the kernel can't forget the secret itself.
type SecretApplied struct {
	Ref        string `json:"ref"`
	Hash       string `json:"hash"`
	ModeBefore string `json:"mode-before,omitempty"`
}

// keyedHash is HMAC-SHA256 of a secret under the record's salt, with a label so one kind of secret
// can't be matched against another's. It says whether two values are the same, and nothing else.
func (k *Kernel) keyedHash(label string, b []byte) string {
	salt := ""
	k.read(func(st *record) { salt = st.Salt })
	m := hmac.New(sha256.New, []byte(salt))
	m.Write([]byte(label + "\x00"))
	m.Write(b)
	return hex.EncodeToString(m.Sum(nil))
}

const stateFile = "state.json"

// Kernel is everything this package keeps between calls.
type Kernel struct {
	owners     func() map[string]string
	mu         sync.Mutex
	dir        *store.Dir
	st         record
	saves      int         // writes of the record, counted so a test can tell
	dirty      bool        // a later change is in memory and not yet on disk
	flushTimer *time.Timer // set while a soon change is waiting
	secrets    SecretReader
	now        func() time.Time
	dns        *dnsCache
	rates      *sampler
	wgState    map[string]*peerRefresh
	wg         *WireGuard
	hosts      []tunnelHost // hostnames tunnels need, and the family each needs
	hostAt     time.Time    // when they were last looked up
	refreshing atomic.Bool  // a refresh is running
	refreshMu  sync.Mutex
	notes      []string // what the last refresh found
	moved      bool
	lastSysctl atomic.Pointer[SysctlDesired]
	// pppGaveUp is the PPP clients' interfaces that did not appear while the last verify waited for them (A-5752).
	pppMu     sync.Mutex
	pppGaveUp map[string]bool
	lastRoutes atomic.Pointer[RoutesDesired]
	// routeReads keeps the routes the status readers and the route view read, until an event says they changed.
	routeReads routeReadCache
	// viewReading is set while a read for the route view is under way, so a read the view gave up on is not joined by another.
	viewReading atomic.Bool
	routeEv     routeEvents
	verified    atomic.Pointer[verifiedRead]
	lastRules   atomic.Pointer[RulesDesired]
	checks      *checkManager
	// iphone asks after an iPhone's pairing and runs the service that does it (A-3302).
	iphone *iphone.Manager
	// tetherRows are the tether rows the last pass wanted, for the pairing watcher.
	tetherMu   sync.Mutex
	tetherRows []LinkSpec
	// rowPorts are the ports the running config has an ethernet row for, by the name the row gives them,
	// for /interface's owner: a row that changes nothing is never put on record, and its port still
	// reads as the config's, not the kernel's (A-5482). Under tetherMu.
	rowPorts map[string]bool
	// lastTargets is what the watcher was last given, kept for a read of the links that fails: that is
	// not "no phones" (A-4004).
	lastTargets []iphone.Target
	iprouteDir  string

	routeMu        sync.Mutex
	defaults       dynamicDefaults      // what other writers put in main. Desired only reads it
	defaultsAt     time.Time            // when defaults was read, zero for never (A-1658)
	defaultsSeq    uint64               // routeEv.seq when it was
	defaultsRead   sync.Mutex           // one read of the defaults at a time
	noLiveDefaults bool                 // set by IgnoreLiveDefaults, for tests only
	defaultsDumps  atomic.Uint64        // reads of the defaults that dumped the table, for the tests
	terminalLost   map[string]time.Time // terminals that went and were put back
	terminalSeen   map[string]bool      // terminals seen in the kernel since this daemon started
	routeSeen      map[string]bool      // routes seen in the kernel, or written, since this daemon started (A-5492)
	linkFlushed    map[string]bool      // routes whose flush for a lost link has run, until their link is back (A-5584)
	namesWritten   string
	lastAlerts     []recon.Alert // for when the kernel can't be read, as an alert isn't over because of that
	peerSeen       handshakeClock
	flushQ         flushQueue // flush-on-withdraw's runs, after the commit, by route key (A-1215)
	ra             raHeard    // routers heard advertising a default, for ra-default-check (A-1750)

	// OwnedElsewhere says an interface belongs to another subsystem, such as a PPP client's,
	// which made it and the address pppd put on it, so neither is listed as foreign. Nil is none.
	OwnedElsewhere func(iface string) bool
	// HARole is the box's HA role, active or standby, for routes with ha-role. Nil off a pair.
	HARole func() string
	// RunningConfig is the config the box runs. IDsNeeded is handed candidates too, and a WAN whose link is
	// gone is let go of only when the running config no longer names it. Nil takes the config handed.
	RunningConfig func() *schema.Config
	// UnderlayServers is the server address each L2TP client's attempt uses, by the client's row
	// id, for a strict underlay's host route and rule (A-751). Nil is none.
	UnderlayServers func() map[string]netip.Addr

	// History is told each interface's rate every second the sampler makes one, by the kernel's name, for the on-box
	// history (D-10, A-4320). Nil keeps none.
	History func(link string, at time.Time, rxBps, txBps uint64)

	// ReturnDropped reads the firewall's counter for an interface. Nil without a firewall.
	ReturnDropped func(iface string) uint64
	// WANGuardDropped reads the firewall's WAN guard counter for an interface (A-1751). Nil without a
	// firewall.
	WANGuardDropped func(iface string) uint64
	// ServicePorts is what set-ports left for a dynamic service's row, for a /routing/rule naming a
	// service. Nil without a firewall, when a dynamic row has the ports its config gives it.
	ServicePorts func(name string) ([]string, bool)
	// BootRecord is what the boot set on the management port from the installer's record (A-5133): with
	// management-from=boot the core keeps it in the kernel, with config it takes it away. Nil is none.
	BootRecord func() (BootRecord, bool)
}

// Options configures the subsystems.
type Options struct {
	Root    string // where the record goes
	Secrets SecretReader
	Now     func() time.Time
	// Lookup resolves a hostname. The default is the system resolver.
	Lookup func(ctx context.Context, host string) ([]string, error)
	// IprouteDir is where table names go, for ip route to print. The default is /etc/iproute2.
	IprouteDir string
	// LinkOwners names links another component made and owns, by name, for /interface's owner:
	// the containers subsystem's host ends, container/<name>.
	LinkOwners func() map[string]string
	// CheckStateFile is where what each health check knows is kept across a restart of the core, on a
	// tmpfs, so a reboot starts every check at initial-state. Empty keeps nothing.
	CheckStateFile string
}

// Set is the subsystems, in no special order, and the kernel they share.
type Set struct {
	Kernel     *Kernel
	Subsystems []recon.Subsystem
	WireGuard  *WireGuard
}

// New builds the subsystems.
func New(o Options) (*Set, error) {
	dir, err := store.OpenDir(filepath.Join(o.Root, "netdev"))
	if err != nil {
		return nil, err
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	k := &Kernel{dir: dir, secrets: o.Secrets, now: now, owners: o.LinkOwners, wgState: map[string]*peerRefresh{}, terminalLost: map[string]time.Time{}, terminalSeen: map[string]bool{}, iprouteDir: o.IprouteDir}
	if k.iprouteDir == "" {
		k.iprouteDir = "/etc/iproute2"
	}
	k.checks = newCheckManager(now)
	k.iphone = iphone.New(iphone.OSHost{})
	k.checks.load(o.CheckStateFile)
	k.flushQ.kill, k.flushQ.move, k.flushQ.now = flushKiller(), flushMover(), now
	if _, err := dir.Load(stateFile, &k.st); err != nil {
		return nil, err
	}
	k.init()
	if k.st.Salt == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		k.st.Salt = hex.EncodeToString(b)
		if err := k.save(); err != nil {
			return nil, err
		}
	}
	look := o.Lookup
	if look == nil {
		look = func(ctx context.Context, host string) ([]string, error) {
			return net.DefaultResolver.LookupHost(ctx, host)
		}
	}
	k.dns = newDNSCache(look, now)
	k.rates = newSampler(k)
	links := &Links{k: k, res: k.dns}
	wg := &WireGuard{k: k}
	k.wg = wg
	return &Set{Kernel: k, WireGuard: wg, Subsystems: []recon.Subsystem{
		&SysctlGlobal{k: k}, links, wg, &SysctlIf{k: k}, &Addresses{k: k}, &Neighbours{k: k}, &Nexthops{k: k}, &Checks{k: k}, &Routes{k: k}, &Rules{k: k}, &CheckRunner{k: k}, &Forwarding{k: k},
	}}, nil
}

func (k *Kernel) init() {
	if k.st.Links == nil {
		k.st.Links = map[string]OwnedLink{}
	}
	if k.st.Members == nil {
		k.st.Members = map[string]string{}
	}
	if k.st.Ports == nil {
		k.st.Ports = map[string]string{}
	}
	if k.st.WG == nil {
		k.st.WG = map[string]WGApplied{}
	}
	if k.st.Addrs == nil {
		k.st.Addrs = map[string]OwnedAddr{}
	}
	if k.st.Neigh == nil {
		k.st.Neigh = map[string]bool{}
	}
	if k.st.Baselines == nil {
		k.st.Baselines = map[string]Counters{}
	}
	if k.st.LinkUp == nil {
		k.st.LinkUp = map[string]time.Time{}
	}
	if k.st.LinkDown == nil {
		k.st.LinkDown = map[string]time.Time{}
	}
	if k.st.Routes == nil {
		k.st.Routes = map[string]bool{}
	}
	if k.st.Rules == nil {
		k.st.Rules = map[string]bool{}
	}
	if k.st.RulePrefs == nil {
		k.st.RulePrefs = map[string]int{}
	}
	if k.st.StableSecrets == nil {
		k.st.StableSecrets = map[string]SecretApplied{}
	}
	if k.st.Nexthops == nil {
		k.st.Nexthops = map[uint32]string{}
	}
	if k.st.NexthopNames == nil {
		k.st.NexthopNames = map[uint32]string{}
	}
}

// save writes the record. Called with k.mu held or before anything else runs.
func (k *Kernel) save() error {
	if err := k.dir.Save(stateFile, &k.st); err != nil {
		return err
	}
	k.saves++
	k.dirty = false
	return nil
}

// update changes the record and writes it, before it returns. It is for a change that has to be
// on disk before the kernel is touched, or after which a crash must not lose it.
func (k *Kernel) update(f func(*record)) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	f(&k.st)
	return k.save()
}

// updateIf is update for a change that may already be there: f says whether it changed anything,
// and an answer of no writes nothing. The write is the whole record, encoded and synced, so a
// thousand writes of what was already true cost seconds.
func (k *Kernel) updateIf(f func(*record) bool) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !f(&k.st) {
		return nil
	}
	return k.save()
}

// markAll puts every key in set, and says whether any was not there: the answer updateIf wants.
func markAll(set map[string]bool, keys []string) bool {
	changed := false
	for _, k := range keys {
		if !set[k] {
			set[k] = true
			changed = true
		}
	}
	return changed
}

// later changes the record and leaves the write to flush, or to the next update, which writes the
// whole record. It is for a change made after the kernel's was, where a crash before the write
// leaves a record the next pass puts right, and for a run of changes that one write can cover.
func (k *Kernel) later(f func(*record)) {
	k.mu.Lock()
	defer k.mu.Unlock()
	f(&k.st)
	k.dirty = true
}

// flush writes the record if a later change is waiting.
func (k *Kernel) flush() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.dirty {
		return nil
	}
	return k.save()
}

// carrierFlush is how long a change that nothing waits on is held, so a burst is one write.
var carrierFlush = time.Second

// soon is later with a write promised: after carrierFlush, whatever changed in that time goes out
// in one. It is for what the event loop records, which must not wait on a disk.
func (k *Kernel) soon(f func(*record)) {
	k.mu.Lock()
	defer k.mu.Unlock()
	f(&k.st)
	k.dirty = true
	if k.flushTimer == nil {
		k.flushTimer = time.AfterFunc(carrierFlush, func() {
			k.mu.Lock()
			defer k.mu.Unlock()
			k.flushTimer = nil
			if k.dirty {
				_ = k.save() // still dirty if it failed, so the next write or flush tries again
			}
		})
	}
}

// read gives a look at the record.
func (k *Kernel) read(f func(*record)) {
	k.mu.Lock()
	defer k.mu.Unlock()
	f(&k.st)
}

// dnsCache holds the last answer for each hostname. Desired reads it, and only the
// resolver writes it, so compile stays pure.
type dnsCache struct {
	mu      sync.Mutex
	look    func(ctx context.Context, host string) ([]string, error)
	now     func() time.Time
	entries map[string]*dnsEntry
}

type dnsEntry struct {
	Addr    string
	Err     string
	Asked   time.Time
	Changed time.Time
}

func newDNSCache(look func(ctx context.Context, host string) ([]string, error), now func() time.Time) *dnsCache {
	return &dnsCache{look: look, now: now, entries: map[string]*dnsEntry{}}
}

// Address families a hostname can be asked for. famAny is the first answer, as WireGuard uses it;
// famPreferV4 is for a tunnel whose family nothing else decides: IPv4 if the name has an A
// record, IPv6 if it has only AAAA.
const (
	famAny      = 0
	fam4        = 4
	fam6        = 6
	famPreferV4 = 46
)

// famKey is the cache key of a name asked for in one family.
func famKey(host string, fam int) string {
	if fam == famAny {
		return host
	}
	return host + "|" + strconv.Itoa(fam)
}

// inFamily keeps the answers of one family.
func inFamily(addrs []string, fam int) []string {
	pick := func(want int) []string {
		var out []string
		for _, s := range addrs {
			a, err := netip.ParseAddr(s)
			if err != nil {
				continue
			}
			a = a.Unmap()
			if (want == fam4 && a.Is4()) || (want == fam6 && a.Is6()) {
				out = append(out, s)
			}
		}
		return out
	}
	switch fam {
	case fam4, fam6:
		return pick(fam)
	case famPreferV4:
		if v4 := pick(fam4); len(v4) > 0 {
			return v4
		}
		return pick(fam6)
	}
	return addrs
}

func famWord(fam int) string {
	switch fam {
	case fam4:
		return "IPv4 (A)"
	case fam6:
		return "IPv6 (AAAA)"
	}
	return "IPv4 or IPv6"
}

// Addr implements the address of a name in any family.
func (c *dnsCache) Addr(host string) (string, bool) { return c.AddrFamily(host, famAny) }

// AddrFamily implements Resolver: the address of a name in the family a tunnel needs.
func (c *dnsCache) AddrFamily(host string, fam int) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[famKey(host, fam)]
	if e == nil || e.Addr == "" {
		return "", false
	}
	return e.Addr, true
}

// Resolve asks now. A failure keeps the last address and records the error. It returns
// whether the answer moved.
func (c *dnsCache) Resolve(ctx context.Context, host string) (moved bool) {
	return c.ResolveFamily(ctx, host, famAny)
}

// ResolveFamily is Resolve for the answers of one family. A name with none of that family is
// an error, and says which family it lacked, as a tunnel can't use the other.
func (c *dnsCache) ResolveFamily(ctx context.Context, host string, fam int) (moved bool) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := c.look(ctx, host)
	key := famKey(host, fam)
	noFam := ""
	if err == nil && len(addrs) > 0 {
		if addrs = inFamily(addrs, fam); len(addrs) == 0 {
			noFam = "no " + famWord(fam) + " answer"
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[key]
	if e == nil {
		e = &dnsEntry{}
		// running-state: an answer about a name in the world, kept by name whatever config asked it
		c.entries[key] = e
	}
	e.Asked = c.now()
	if err != nil || len(addrs) == 0 {
		e.Err = "no answer"
		if err != nil {
			e.Err = err.Error()
		}
		if noFam != "" {
			e.Err = noFam
		}
		return false
	}
	e.Err = ""
	// Keep the address in use while it's still among the answers, so a name with several
	// doesn't move a tunnel each time the order changes.
	for _, a := range addrs {
		if a == e.Addr {
			return false
		}
	}
	e.Addr = addrs[0]
	e.Changed = c.now()
	return true
}

func (c *dnsCache) entry(host string) dnsEntry { return c.entryFamily(host, famAny) }

func (c *dnsCache) entryFamily(host string, fam int) dnsEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.entries[famKey(host, fam)]; e != nil {
		return *e
	}
	return dnsEntry{}
}

// Prepare implements recon.Preparer: look up what compile will need, once, before it runs. A
// candidate's names are looked up for its plan (the answers are kept by name, as facts about the
// world), and the watcher and status follow the running config's names alone (A-4005).
func (s *Links) Prepare(ctx context.Context, e *schema.Effective) {
	hosts := tunnelHosts(e)
	if e.Running {
		s.k.mu.Lock()
		s.k.hosts = hosts
		s.k.mu.Unlock()
	}
	for _, h := range hosts {
		// Only once for each name that has no answer, and not again until the watcher's next
		// look: this can be on the commit path, and a name with no answer takes seconds to say so.
		if _, ok := s.k.dns.AddrFamily(h.Host, h.Fam); !ok && s.k.dns.entryFamily(h.Host, h.Fam).Asked.IsZero() {
			s.k.dns.ResolveFamily(ctx, h.Host, h.Fam)
		}
	}
}

// peerRefresh is one hostname peer's resolver state.
type peerRefresh struct {
	Last time.Time
}

// refreshHosts looks tunnel hostnames up again about once a minute. It says whether an
// answer moved, as that's something a reconcile has to act on.
func (k *Kernel) refreshHosts(ctx context.Context) (moved bool) {
	k.mu.Lock()
	hosts := k.hosts
	now := k.now()
	due := now.Sub(k.hostAt) >= hostRefresh
	if due {
		k.hostAt = now
	}
	k.mu.Unlock()
	if !due {
		return false
	}
	for _, h := range hosts {
		moved = k.dns.ResolveFamily(ctx, h.Host, h.Fam) || moved
	}
	return moved
}

// hostRefresh is how often a tunnel's hostname is looked up again.
const hostRefresh = 30 * time.Second

// startRefresh does the slow part of a tick, the DNS lookups, away from the watcher's loop, so
// a name with no answer doesn't hold up events or the rate sampler. What it finds is picked
// up by a later tick.
func (k *Kernel) startRefresh(ctx context.Context, peers func(context.Context) []string) {
	if !k.refreshing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer k.refreshing.Store(false)
		var notes []string
		if peers != nil {
			notes = peers(ctx)
		}
		moved := k.refreshHosts(ctx)
		k.refreshMu.Lock()
		k.notes = append(k.notes, notes...)
		k.moved = k.moved || moved
		k.refreshMu.Unlock()
	}()
}

func (k *Kernel) takeRefresh() ([]string, bool) {
	k.refreshMu.Lock()
	defer k.refreshMu.Unlock()
	notes, moved := k.notes, k.moved
	k.notes, k.moved = nil, false
	return notes, moved
}

// CheckStates is each /routing/check's state, up or down, by row id, as routes see it. A shaper's
// rate-by-check reads it.
func (k *Kernel) CheckStates() map[string]string { return k.checks.states() }

// CheckVerdicts is the state of every check the config has, as what depends on one should take it
// now: what the check knows of what it now proves, or its initial-state if it knows nothing of
// that yet, as after a restart or in the commit that adds it. BGP peers read this, so they
// agree with the routes the same check drives.
func (k *Kernel) CheckVerdicts(e *schema.Effective) map[string]string {
	d, err := (&Checks{k: k}).Desired(e)
	if err != nil {
		return map[string]string{}
	}
	return k.checks.verdicts(d.(ChecksDesired).Specs)
}

// elsewhere says whether another subsystem owns an interface.
func (k *Kernel) elsewhere(iface string) bool {
	return k.OwnedElsewhere != nil && k.OwnedElsewhere(iface)
}

// ownRoute puts a route on the record, and writes only if it was not there.
func (k *Kernel) ownRoute(key string) error {
	return k.updateIf(func(st *record) bool {
		if st.Routes[key] {
			return false
		}
		st.Routes[key] = true
		return true
	})
}

// sawRoutes notes routes seen in the kernel, or written to it, by this daemon (A-5492).
func (k *Kernel) sawRoutes(keys ...string) {
	k.routeMu.Lock()
	defer k.routeMu.Unlock()
	if k.routeSeen == nil {
		k.routeSeen = map[string]bool{}
	}
	for _, key := range keys {
		k.routeSeen[key] = true
	}
}

// seenRoutes is a copy of what sawRoutes noted: never nil.
func (k *Kernel) seenRoutes() map[string]bool {
	k.routeMu.Lock()
	defer k.routeMu.Unlock()
	out := make(map[string]bool, len(k.routeSeen))
	for key := range k.routeSeen {
		out[key] = true
	}
	return out
}

// markLinkFlushed records that a route's flush for a lost link has been asked for, or clears it.
func (k *Kernel) markLinkFlushed(key string, on bool) {
	k.routeMu.Lock()
	defer k.routeMu.Unlock()
	if k.linkFlushed == nil {
		k.linkFlushed = map[string]bool{}
	}
	if on {
		k.linkFlushed[key] = true
	} else {
		delete(k.linkFlushed, key)
	}
}

// linkFlushedFor is a copy of the routes flushed for a lost link, less those the kernel has now with a usable
// hop: their link is back, so the next loss flushes again. A route that is missing stays, as its link is still gone.
func (k *Kernel) linkFlushedFor(routes map[string]KernelRoute) map[string]bool {
	k.routeMu.Lock()
	defer k.routeMu.Unlock()
	out := make(map[string]bool, len(k.linkFlushed))
	for key := range k.linkFlushed {
		if r, there := routes[key]; there && slices.ContainsFunc(r.Hops, func(h KernelHop) bool { return h.Flags&(flagLinkdown|flagDead) == 0 }) {
			delete(k.linkFlushed, key)
			continue
		}
		out[key] = true
	}
	return out
}

// forgetRoute takes a route off the record, to be written by the next flush. The kernel's route
// is already dealt with by now, and a record that still names one that is gone is put right by the
// next pass.
func (k *Kernel) forgetRoute(key string) {
	k.later(func(st *record) { delete(st.Routes, key) })
}

// carrierSeen records when an interface's carrier went up or down. It is written soon, not now: the
// event loop is one goroutine, and a flapping trunk would otherwise have it waiting on a sync for
// each flip while the event channel overflows.
func (k *Kernel) carrierSeen(name string, up bool, at time.Time) {
	k.soon(func(st *record) {
		if up {
			st.LinkUp[name] = at
		} else {
			st.LinkDown[name] = at
		}
	})
}

// forgetLinks drops what is on record by interface name for the names not in keep: carrier times
// and counter baselines. They are keyed by name and nothing else removed them, so a box that
// makes interfaces with names of its own (container veths, test namespaces) grew the record, and
// the write of it, for ever. The write goes out soon, with any carrier times.
func (k *Kernel) forgetLinks(gone func(name string) bool) {
	k.soon(func(st *record) {
		for _, m := range []map[string]time.Time{st.LinkUp, st.LinkDown} {
			for n := range m {
				if gone(n) {
					delete(m, n)
				}
			}
		}
		for n := range st.Baselines {
			if gone(n) {
				delete(st.Baselines, n)
			}
		}
	})
}

// ownAddrs puts addresses on the record in one write, and writes nothing if every one is there as
// it is given.
func (k *Kernel) ownAddrs(want map[string]OwnedAddr) error {
	if len(want) == 0 {
		return nil
	}
	return k.updateIf(func(st *record) bool {
		changed := false
		for key, w := range want {
			if o, there := st.Addrs[key]; there && o.Preferred == w.Preferred && o.Valid == w.Valid && o.Boot == w.Boot && w.Valid < 0 && w.Preferred < 0 && !w.Retried {
				continue
			}
			st.Addrs[key] = w
			changed = true
		}
		return changed
	})
}
