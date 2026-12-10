package fw

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	dnss "flintwall.org/flintwall/internal/schema/dns"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/liveaddr"
	"flintwall.org/flintwall/internal/store"
)

// DynEntry is an address something put in an alias with no commit.
type DynEntry struct {
	Alias string `json:"alias"`
	// AliasID is the row id of the alias the entry was added to, so an alias removed and made again under
	// the same name doesn't start with the old one's entries. Empty for an entry from before it
	// was kept, which the next pass stamps with the running alias's id.
	AliasID string    `json:"alias-id,omitempty"`
	Address string    `json:"address"`
	Owner   string    `json:"owner"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires,omitzero"`
}

// feed is a url-refresh alias's state. The last good data survives failures and reboots.
type feed struct {
	V4, V6      []nft.Range `json:"-"`
	URL         string      `json:"url,omitempty"`
	Lines       []string    `json:"lines,omitempty"`
	HaveData    bool        `json:"have-data"`
	ETag        string      `json:"etag,omitempty"`
	Modified    string      `json:"modified,omitempty"`
	LastFetch   time.Time   `json:"last-fetch,omitzero"`
	LastSuccess time.Time   `json:"last-success,omitzero"`
	NextFetch   time.Time   `json:"-"`
	LastError   string      `json:"last-error,omitempty"`
	// RefusedTag, RefusedMod and RefusedKey remember a body that was fetched and refused, and the
	// settings it was refused under, so it isn't downloaded again until the server says it changed
	// or a setting that decides it does.
	RefusedTag string `json:"refused-etag,omitempty"`
	RefusedMod string `json:"refused-modified,omitempty"`
	RefusedKey string `json:"refused-key,omitempty"`
	busy       bool
}

// refusalKey is the settings checkFeed judges a body by.
func refusalKey(r schema.Row) string {
	var parts []string
	for _, k := range []string{"max-entries", "max-shrink", "min-prefix-v4", "min-prefix-v6"} {
		parts = append(parts, fmt.Sprint(fwschema.Get(&fwschema.Alias, r, k).Int()))
	}
	return strings.Join(parts, "/")
}

// fqdnState is one hostname entry's addresses.
type fqdnState struct {
	V4, V6   []nft.Range
	Last     time.Time
	Err      string
	Next     time.Time
	LastGood time.Time
	Host     string
	busy     bool
}

// ServiceState is a dynamic service's ports, as its owner set them.
type ServiceState struct {
	Ports []string  `json:"ports"`
	When  time.Time `json:"when"`
	Who   string    `json:"who"`
}

type aliasStore struct {
	Dynamic  []DynEntry              `json:"dynamic,omitempty"`
	Seen     map[string]time.Time    `json:"seen,omitempty"` // when a timed config entry first applied
	Services map[string]ServiceState `json:"services,omitempty"`
	// FQDN is each hostname entry's last good answer, so a restart doesn't turn an allow on a name
	// off, or a deny on it into a rule that matches everything, until the resolver answers.
	FQDN map[string]fqdnSaved `json:"fqdn,omitempty"`
}

// fqdnSaved is what is kept of a hostname entry's answer.
type fqdnSaved struct {
	V4       []nft.Range `json:"v4,omitempty"`
	V6       []nft.Range `json:"v6,omitempty"`
	LastGood time.Time   `json:"last-good"`
	Host     string      `json:"host"` // the name it answered, so an entry changed to another name starts again
	// Err is why the answer is not current, kept when its addresses ran out: a name with no addresses and
	// an error is one that did not answer, and it is the same after a restart (A-2100).
	Err string `json:"err,omitempty"`
}

// Aliases holds everything about aliases that isn't in config.
type Aliases struct {
	o   Options
	dir *store.Dir

	mu sync.Mutex
	st aliasStore
	// ids is each alias's row id by name, as the last Refresh read the running config, for AddDynamic.
	ids   map[string]string
	feeds map[string]*feed
	// removed is a feed whose alias went, or whose URL changed, kept with its data until the commit that
	// did it is final (Settle), so a confirm that lapses brings the alias back with what it had.
	removed map[string]removedFeed
	fqdn    map[string]*fqdnState
	world   World
	wHash   string
	cache   map[string][2][]nft.Range
	raw     map[string][2][]nft.Range // the same, as written: not merged
	states  map[string]nft.AliasState
	cfg     *schema.Config
	gen     uint64
	cgen    uint64
	db      *ipdb
	alerts  map[string]string
	// liveHosts are the hostnames the config Refresh last saw holds; a lookup that ends after its name left
	// the config must not raise the name's alarm again (nil until the first Refresh).
	liveHosts map[string]bool
	fired     map[string]bool // timed entries already acted on
	// retry is how soon a hostname that failed to resolve is tried again, when that is sooner than its
	// refresh: 5 s if zero. A name with nothing kept holds its deny rules open until it answers.
	retry time.Duration
}

func (a *Aliases) setAlert(key, detail string) {
	a.mu.Lock()
	a.alerts[key] = detail
	a.mu.Unlock()
}

func (a *Aliases) clearAlert(key string) {
	a.mu.Lock()
	delete(a.alerts, key)
	a.mu.Unlock()
}

// setSetAlerts replaces the alarms about which large sets are wrong.
func (a *Aliases) setSetAlerts(wrong map[string]string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k := range a.alerts {
		if s, ok := strings.CutPrefix(k, "alias-set-wrong:set:"); ok {
			if _, still := wrong[s]; !still {
				delete(a.alerts, k)
			}
		}
	}
	for n, d := range wrong {
		a.alerts["alias-set-wrong:set:"+n] = d
	}
}

func newAliases(o Options, dir *store.Dir) (*Aliases, error) {
	a := &Aliases{o: o, dir: dir, feeds: map[string]*feed{}, fqdn: map[string]*fqdnState{}, cache: map[string][2][]nft.Range{}, alerts: map[string]string{}, fired: map[string]bool{}}
	if _, err := dir.Load("aliases.json", &a.st); err != nil {
		return nil, err
	}
	// A timed entry's end is judged by the clock that does not step.
	for i := range a.st.Dynamic {
		a.st.Dynamic[i].Expires = store.OnClock(o.Now(), a.st.Dynamic[i].Expires)
	}
	if a.st.Seen == nil {
		a.st.Seen = map[string]time.Time{}
	}
	if a.st.Services == nil {
		a.st.Services = map[string]ServiceState{}
	}
	for k, f := range a.st.FQDN {
		a.fqdn[k] = &fqdnState{V4: f.V4, V6: f.V6, LastGood: f.LastGood, Host: f.Host, Err: f.Err}
	}
	// Saved data loads before the firewall is applied, so rules are right from the first packet.
	names, _ := dir.List()
	for _, n := range names {
		alias, ok := strings.CutPrefix(n, "feed-")
		if !ok {
			continue
		}
		alias = strings.TrimSuffix(alias, ".json")
		f := &feed{}
		if have, err := dir.Load(n, f); err != nil || !have {
			a.alerts["alias-saved-data:"+alias] = "alias " + alias + "'s saved data couldn't be read, so it's treated as unavailable"
			continue
		}
		f.V4, f.V6 = splitRanges(f.Lines)
		a.feeds[alias] = f
	}
	a.db = newIPDB(o, dir)
	return a, nil
}

func splitRanges(lines []string) (v4, v6 []nft.Range) {
	for _, l := range lines {
		if r, ok := feedEntry(l); ok {
			if r.Family() == 4 {
				v4 = append(v4, r)
			} else {
				v6 = append(v6, r)
			}
		}
	}
	return nft.Canonical(v4), nft.Canonical(v6)
}

func (a *Aliases) save() {
	if err := a.dir.Save("aliases.json", store.AtWall(a.o.Now(), &a.st)); err != nil {
		a.o.Log.Error("saving aliases", "error", err)
	}
}

// Prepare notes the interfaces, for what follows a prefix. running says c is the config the box runs.
func (a *Aliases) Prepare(_ context.Context, c *schema.Config, w World, running bool) {
	// The databases open here, so the first compile at boot knows they're there: rules are right from
	// the first packet, as saved feeds are. Only the running config's: a candidate that points at other
	// files compiles from what is loaded, and the running lookups, alarms and country sets stay the
	// running config's (A-4007).
	if running && a.db.load(c) {
		a.changed()
	}
	h := sha256.New()
	var names []string
	for n := range w.Addrs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		for _, x := range w.Addrs[n] {
			fmt.Fprintf(h, "%s %s %d %v\n", n, x.Addr, x.Bits, x.Deprecated)
		}
	}
	sum := hex.EncodeToString(h.Sum(nil))
	a.mu.Lock()
	defer a.mu.Unlock()
	// running-state: the kernel's interfaces and addresses, whatever the config
	a.world = w
	if sum != a.wHash {
		// running-state: the kernel's interfaces and addresses, whatever the config
		a.wHash = sum
		// running-state: the kernel's addresses moved, whatever the config
		a.gen++
	}
}

func (a *Aliases) changed() {
	a.mu.Lock()
	a.gen++
	a.mu.Unlock()
}

func aliasRow(c *schema.Config, name string) (schema.Row, bool) {
	for _, r := range c.Rows(fwschema.AliasPath) {
		if r.Get("name").Str() == name {
			return r, true
		}
	}
	return schema.Row{}, false
}

// Contents is what an alias holds now, merged, by family.
func (a *Aliases) Contents(c *schema.Config, name string) (v4, v6 []nft.Range) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.freshFor(c)
	return a.contentsLocked(c, name, map[string]bool{})
}

// Entries is what an alias holds now as its entries, by family: sorted and with repeats taken out, but not merged.
// A route filter needs them so: a prefix's length is part of what it matches, and two adjacent /25s are not a /24
// A firewall set needs Contents.
func (a *Aliases) Entries(c *schema.Config, name string) (v4, v6 []nft.Range) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.freshFor(c)
	a.contentsLocked(c, name, map[string]bool{})
	got := a.raw[name]
	return got[0], got[1]
}

func dedupe(in []nft.Range) []nft.Range {
	out := slices.Clone(in)
	slices.SortFunc(out, func(x, y nft.Range) int {
		if c := x.First.Compare(y.First); c != 0 {
			return c
		}
		return x.Last.Compare(y.Last)
	})
	return slices.Compact(out)
}

// freshFor drops what is kept for another config, or from before the last change to any alias's data.
func (a *Aliases) freshFor(c *schema.Config) {
	if a.cfg != c || a.cgen != a.gen {
		// running-state: a memo of what aliases hold, keyed by the config it was worked out for
		a.cfg, a.cgen = c, a.gen
		a.cache = map[string][2][]nft.Range{} // running-state: the same memo, keyed by the config
		a.raw = map[string][2][]nft.Range{}   // running-state: the same memo, keyed by the config
		a.states = nil                        // running-state: the same memo, keyed by the config
	}
}

func (a *Aliases) contentsLocked(c *schema.Config, name string, seen map[string]bool) (v4, v6 []nft.Range) {
	if got, ok := a.cache[name]; ok {
		return got[0], got[1]
	}
	if seen[name] {
		return nil, nil
	}
	seen[name] = true
	r, ok := aliasRow(c, name)
	// raw-disabled: the config here is the held view (Effective.HeldConfig) on every compile and status path
	if !ok || r.Get("disabled").Bool() {
		return nil, nil
	}
	var four, six []nft.Range
	put := func(x nft.Range) {
		if x.Family() == 4 {
			four = append(four, x)
		} else {
			six = append(six, x)
		}
	}
	typ := r.Get("type").Str()
	switch typ {
	case "host", "network", "url-import":
		for _, it := range r.Get("entries").Items() {
			if x, ok := nft.ParseRange(it.Str()); ok {
				put(x)
			} else if st := a.fqdn["i:"+name+":"+it.Str()]; st != nil {
				four = append(four, st.V4...)
				six = append(six, st.V6...)
			}
		}
		for _, e := range c.Rows(fwschema.EntryPath) {
			// raw-disabled: the config here is the held view (Effective.HeldConfig) on every compile and status path
			if e.Get("alias").Str() != name || e.Get("disabled").Bool() || a.expired(e) {
				continue
			}
			if x, ok := nft.ParseRange(e.Get("address").Str()); ok {
				put(x)
			} else if st := a.fqdn[e.ID]; st != nil && (st.Host == "" || st.Host == e.Get("address").Str()) {
				// The addresses answered another name when the row was changed to this one: none of them stand.
				four = append(four, st.V4...)
				six = append(six, st.V6...)
			}
		}
		now := a.o.Now()
		for _, d := range a.st.Dynamic {
			// Another alias's of the same name (one removed and made again) is not this one's.
			if d.Alias == name && (d.AliasID == "" || d.AliasID == r.ID) && (d.Expires.IsZero() || now.Before(d.Expires)) {
				if x, ok := nft.ParseRange(d.Address); ok {
					put(x)
				}
			}
		}
	case "url-refresh":
		if f := a.feeds[name]; f != nil {
			four, six = f.V4, f.V6
		}
	case "geoip":
		var codes, continents []string
		for _, it := range r.Get("geoip-country").Items() {
			codes = append(codes, it.Str())
		}
		for _, it := range r.Get("geoip-continent").Items() {
			continents = append(continents, it.Str())
		}
		four, six = a.db.Countries(c, codes, continents)
	case "bgp-asn":
		var asns []uint32
		for _, it := range r.Get("asn").Items() {
			asns = append(asns, uint32(it.Int()))
		}
		four, six = a.db.ASNs(asns)
	case "dynamic-ipv6-host":
		// The same function an AAAA record's address-alias reads (A-3733): each host part on each
		// global address the kernel has on the interface, a SLAAC one included.
		ula, dep := fwschema.Get(&fwschema.Alias, r, "include-ula").Bool(), fwschema.Get(&fwschema.Alias, r, "include-deprecated").Bool()
		for _, x := range liveaddr.AliasAddresses(dnss.AliasHostParts(c, r, name), a.world.Addrs[r.Get("interface").Str()], ula, dep) {
			six = append(six, nft.Range{First: x, Last: x})
		}
	case "nested":
		for _, m := range r.Get("members").Items() {
			a.contentsLocked(c, m.Str(), seen)
			x, y := a.raw[m.Str()][0], a.raw[m.Str()][1]
			four = append(four, x...)
			six = append(six, y...)
		}
	}
	switch fwschema.Get(&fwschema.Alias, r, "family").Str() {
	case "ipv4":
		six = nil
	case "ipv6":
		four = nil
	}
	a.raw[name] = [2][]nft.Range{dedupe(four), dedupe(six)} // running-state: the alias memo, keyed by the config
	v4, v6 = nft.Canonical(four), nft.Canonical(six)
	a.cache[name] = [2][]nft.Range{v4, v6} // running-state: the alias memo, keyed by the config
	return v4, v6
}

// combine puts a host part on a prefix. A host part with bits in the prefix doesn't fit.
func combine(p netip.Prefix, h netip.Addr) (netip.Addr, bool) { return liveaddr.CombineHost(p, h) }

// prefixesOf lists a dynamic-ipv6-host alias's current prefixes.
func (a *Aliases) prefixesOf(r schema.Row) []netip.Prefix {
	return liveaddr.AliasPrefixes(a.world.Addrs[r.Get("interface").Str()],
		fwschema.Get(&fwschema.Alias, r, "include-ula").Bool(), fwschema.Get(&fwschema.Alias, r, "include-deprecated").Bool())
}

func (a *Aliases) expired(e schema.Row) bool {
	d := e.Get("timeout")
	if d.IsZero() {
		return false
	}
	t, err := schema.ParseDuration(d.Str())
	if err != nil || t == 0 {
		return false
	}
	// The clock starts when the entry is applied (startClocks), not when a config holding it is first
	// read: a preview or a dry run compiles a candidate that may be committed much later.
	first, ok := a.st.Seen[e.ID]
	if !ok {
		return false
	}
	return a.o.Now().After(first.Add(time.Duration(t)))
}

// startClocks starts the clock of each timed entry the applied config holds, if it isn't running, and
// forgets the clock of an entry no config holds any more.
func (a *Aliases) startClocks(ids []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	changed := false
	now := a.o.Now()
	have := map[string]bool{}
	for _, id := range ids {
		have[id] = true
		if _, ok := a.st.Seen[id]; !ok {
			a.st.Seen[id] = now
			changed = true
		}
	}
	for id := range a.st.Seen {
		if !have[id] {
			delete(a.st.Seen, id)
			delete(a.fired, id)
			changed = true
		}
	}
	if changed {
		a.gen++
		a.save()
	}
}

// timedEntries are the ids of the entry rows of a config that run out, disabled ones too: switching an
// entry off and on again doesn't restart its clock.
func timedEntries(c *schema.Config) []string {
	var out []string
	for _, e := range c.Rows(fwschema.EntryPath) {
		if e.Get("timeout").IsZero() {
			continue
		}
		out = append(out, e.ID)
	}
	return out
}

// State is whether an alias has its outside data (D-38).
func (a *Aliases) State(c *schema.Config, name string) nft.AliasState {
	a.mu.Lock()
	defer a.mu.Unlock()
	// Asked up to three times for each rule, family and pair, so it is kept as Contents is, and each
	// scan of the entries is one for the config.
	a.freshFor(c)
	if st, ok := a.states[name]; ok {
		return st
	}
	m := a.missing(c, name, map[string]bool{})
	st := nft.AliasState{Unavailable: m.un, Partial: m.partial, HostsOnly: m.un && !m.other, Unresolved: m.hosts}
	// raw-disabled: the config here is the held view (Effective.HeldConfig) on every compile and status path
	if r, ok := aliasRow(c, name); ok && r.Get("disabled").Bool() {
		st.Disabled = true
	}
	if a.states == nil {
		a.states = map[string]nft.AliasState{} // running-state: the alias memo, keyed by the config
	}
	a.states[name] = st // running-state: the alias memo, keyed by the config
	return st
}

// hostKey is one entry of a host alias that gives addresses: fixed ones are literal, the others are
// hostnames kept in a.fqdn under key.
type hostKey struct {
	key, host string
	fixed     bool
}

// hostKeys lists an alias's entries that are in force: its own and its entry rows', not those disabled
// or run out. The caller holds the mutex.
func (a *Aliases) hostKeys(c *schema.Config, name string, r schema.Row) []hostKey {
	var out []hostKey
	for _, it := range r.Get("entries").Items() {
		if _, ok := nft.ParseRange(it.Str()); ok {
			out = append(out, hostKey{fixed: true})
		} else {
			out = append(out, hostKey{key: "i:" + name + ":" + it.Str(), host: it.Str()})
		}
	}
	for _, e := range c.Rows(fwschema.EntryPath) {
		// raw-disabled: the config here is the held view (Effective.HeldConfig) on every compile and status path
		if e.Get("alias").Str() != name || e.Get("disabled").Bool() || a.expired(e) {
			continue
		}
		if _, ok := nft.ParseRange(e.Get("address").Str()); ok {
			out = append(out, hostKey{fixed: true})
		} else {
			out = append(out, hostKey{key: e.ID, host: e.Get("address").Str()})
		}
	}
	return out
}

// unresolved says a hostname has no answer and no kept addresses: it was never looked up to the end,
// or it failed for longer than it was kept. An answer of none (the name doesn't exist) is an answer.
func (a *Aliases) unresolved(key, host string) bool {
	st := a.fqdn[key]
	if st == nil || st.Host != "" && st.Host != host {
		return true
	}
	if len(st.V4)+len(st.V6) > 0 {
		return false
	}
	return st.Err != "" || st.LastGood.IsZero()
}

func (a *Aliases) unavailable(c *schema.Config, name string, seen map[string]bool) (un, partial bool) {
	m := a.missing(c, name, seen)
	return m.un, m.partial
}

// lack is what an alias is missing: un says something, partial that it has some data as well, other
// that something missing isn't a hostname, and hosts are the hostnames with no answer and none kept.
type lack struct {
	un, partial, other bool
	hosts              []string
}

func (a *Aliases) missing(c *schema.Config, name string, seen map[string]bool) lack {
	if seen[name] {
		return lack{}
	}
	seen[name] = true
	r, ok := aliasRow(c, name)
	// raw-disabled: the config here is the held view (Effective.HeldConfig) on every compile and status path
	if !ok || r.Get("disabled").Bool() {
		return lack{}
	}
	whole := func(un bool) lack { return lack{un: un, other: un} }
	switch r.Get("type").Str() {
	case "host", "network", "url-import":
		// A hostname with no answer yet, and none kept, is outside data that isn't here. With literal
		// entries or names that did answer, the alias is partial. What a deny does with it is the rule's
		// unresolved-hostname (A-2100); a negated accept waits, as for a feed (D-38).
		var l lack
		have := false
		for _, k := range a.hostKeys(c, name, r) {
			if k.fixed || !a.unresolved(k.key, k.host) {
				have = true
			} else {
				l.un = true
				if !slices.Contains(l.hosts, k.host) {
					l.hosts = append(l.hosts, k.host)
				}
			}
		}
		l.partial = l.un && have
		slices.Sort(l.hosts)
		return l
	case "url-refresh":
		f := a.feeds[name]
		return whole(f == nil || !f.HaveData)
	case "geoip":
		return whole(!a.db.HasCountry())
	case "bgp-asn":
		return whole(!a.db.HasASN())
	case "dynamic-ipv6-host":
		return whole(len(a.prefixesOf(r)) == 0)
	case "nested":
		var l lack
		any := false
		for _, m := range r.Get("members").Items() {
			ml := a.missing(c, m.Str(), seen)
			if ml.un {
				l.un = true
				l.other = l.other || ml.other
				for _, h := range ml.hosts {
					if !slices.Contains(l.hosts, h) {
						l.hosts = append(l.hosts, h)
					}
				}
			}
			if !ml.un {
				any = true
			}
		}
		l.partial = l.un && any
		slices.Sort(l.hosts)
		return l
	}
	return lack{}
}

// UnresolvedHosts lists an alias's hostnames, its members' too, with no answer and none kept, for status.
func (a *Aliases) UnresolvedHosts(c *schema.Config, name string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	h := a.missing(c, name, map[string]bool{}).hosts
	if h == nil {
		h = []string{}
	}
	return h
}

// DataState is ok, stale or unavailable, for status.
func (a *Aliases) DataState(c *schema.Config, name string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if u, _ := a.unavailable(c, name, map[string]bool{}); u {
		return "unavailable"
	}
	if f := a.feeds[name]; f != nil && f.LastError != "" {
		return "stale"
	}
	return "ok"
}

// ServicePorts is what set-ports left for a dynamic service.
func (a *Aliases) ServicePorts(name string) ([]string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	st, ok := a.st.Services[name]
	return st.Ports, ok
}

// PortsIn is ServicePorts as config c has it (A-710). What set-ports left counts only while the
// service's owner is still whoever set it, and, for an addon, while its /system/addon row runs it.
// Otherwise the service is a dynamic one with no ports yet, which matches nothing, so a disabled or
// removed addon's forwarded port closes with no step of its own.
func (a *Aliases) PortsIn(c *schema.Config) func(string) ([]string, bool) {
	return func(name string) ([]string, bool) {
		ports, ok := a.ServicePorts(name)
		if !ok || c == nil {
			return ports, ok
		}
		a.mu.Lock()
		who := a.st.Services[name].Who
		a.mu.Unlock()
		if !serviceOwnerLive(c, name, who) {
			return nil, true
		}
		return ports, true
	}
}

func serviceOwnerLive(c *schema.Config, service, who string) bool {
	owner := ""
	for _, r := range c.Rows(fwschema.ServicePath) {
		if r.Get("name").Str() == service {
			owner = r.Get("owner").Str()
		}
	}
	if owner == "" || owner != who {
		return false
	}
	addon, ok := strings.CutPrefix(who, "addon:")
	if !ok {
		return true
	}
	for _, r := range c.Rows("/system/addon") {
		if r.Get("name").Str() == addon {
			// disabled defaults to yes: only a row that says no runs it.
			// raw-disabled: a different object, the addon row, which no trigger holds; not a rule or alias
			d := r.Get("disabled")
			return !d.IsZero() && !d.Bool()
		}
	}
	return false
}

// SetServicePorts replaces a dynamic service's ports.
func (a *Aliases) SetServicePorts(name, who string, ports []string) {
	a.mu.Lock()
	a.st.Services[name] = ServiceState{Ports: ports, When: a.o.Now(), Who: who}
	a.save()
	a.mu.Unlock()
}

// Alerts lists what an operator has to hear about.
func (a *Aliases) Alerts() []recon.Alert {
	a.mu.Lock()
	defer a.mu.Unlock()
	keys := make([]string, 0, len(a.alerts))
	for k := range a.alerts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []recon.Alert
	for _, k := range keys {
		out = append(out, recon.Alert{Kind: k, Detail: a.alerts[k]})
	}
	return append(out, a.db.Alerts()...)
}

// Refresh is called about once a second, and starts whatever's due. It reports whether anything
// that decides a set's contents changed.
func (a *Aliases) Refresh(ctx context.Context, c *schema.Config, changed func()) {
	now := a.o.Now()
	expired := false
	// The hostnames this pass looks up: the names of enabled host aliases' entries and enabled entry rows.
	live := map[string]bool{}
	a.mu.Lock()
	keep := a.st.Dynamic[:0]
	for _, d := range a.st.Dynamic {
		if !d.Expires.IsZero() && !now.Before(d.Expires) {
			expired = true
			continue
		}
		keep = append(keep, d)
	}
	a.st.Dynamic = keep
	// Each alias's row id, for AddDynamic, and an entry kept from before ids were kept takes its alias's.
	a.ids = map[string]string{}
	for _, ar := range c.Rows(fwschema.AliasPath) {
		a.ids[ar.Get("name").Str()] = ar.ID
	}
	for i, d := range a.st.Dynamic {
		if id := a.ids[d.Alias]; d.AliasID == "" && id != "" {
			a.st.Dynamic[i].AliasID = id
			expired = true
		}
	}
	if expired {
		a.save()
		a.gen++
	}
	// A feed's data belongs to its alias and its URL. An alias that's gone takes it along, so a new one
	// of the same name doesn't start with someone else's data.
	for name := range a.feeds {
		if ar, ok := aliasRow(c, name); !ok || ar.Get("type").Str() != "url-refresh" {
			// Kept, not destroyed: the config read here is the running one, which a confirm that lapses
			// takes back. Settle drops it once the commit is final.
			a.stash(name, a.feeds[name])
			delete(a.feeds, name)
			delete(a.alerts, "alias-feed-failed:"+name)
			a.gen++
			expired = true
		}
	}
	for _, r := range c.Rows(fwschema.AliasPath) {
		name := r.Get("name").Str()
		// raw-disabled: the config here is the held view (Effective.HeldConfig) on every compile and status path
		if r.Get("disabled").Bool() {
			continue
		}
		switch r.Get("type").Str() {
		case "url-refresh":
			url := r.Get("url").Str()
			f := a.feeds[name]
			if f != nil && f.URL != url {
				// Another source: nothing of the old one stands for it, and its ETag means nothing.
				// It is kept until the commit is final, for a confirm that lapses.
				a.stash(name, f)
				f = nil
				a.gen++
				expired = true
			}
			if f == nil {
				if old, ok := a.removed[name+"|"+url]; ok {
					// The alias is back as it was: with its data, and the alarm it had.
					f = old.f
					delete(a.removed, name+"|"+url)
					if f.LastError != "" {
						a.alerts["alias-feed-failed:"+name] = fmt.Sprintf("alias %s's feed failed, and the last good data stays in use: %s", name, f.LastError)
					}
					a.gen++
					expired = true
				} else {
					f = &feed{URL: url}
				}
				a.feeds[name] = f
			}
			if !f.busy && !now.Before(f.NextFetch) {
				f.busy = true
				go a.fetchFeed(ctx, r, f, changed)
			}
		case "host":
			for _, it := range r.Get("entries").Items() {
				if _, ok := nft.ParseRange(it.Str()); !ok {
					live[it.Str()] = true
					a.startResolve(ctx, "i:"+name+":"+it.Str(), it.Str(), fwschema.Entry.Field("fqdn-family").DefaultValue().Str(), 30*time.Second, time.Hour, changed)
				}
			}
		}
	}
	for _, e := range c.Rows(fwschema.EntryPath) {
		// raw-disabled: the config here is the held view (Effective.HeldConfig) on every compile and status path
		if e.Get("disabled").Bool() {
			continue
		}
		addr := e.Get("address").Str()
		if _, ok := nft.ParseRange(addr); ok {
			continue
		}
		if ar, ok := aliasRow(c, e.Get("alias").Str()); !ok || ar.Get("type").Str() != "host" {
			continue
		}
		live[addr] = true
		minT, _ := schema.ParseDuration(fwschema.Get(&fwschema.Entry, e, "fqdn-min-ttl").Str())
		keepT, _ := schema.ParseDuration(fwschema.Get(&fwschema.Entry, e, "fqdn-keep-on-failure").Str())
		a.startResolve(ctx, e.ID, addr, fwschema.Get(&fwschema.Entry, e, "fqdn-family").Str(), time.Duration(minT), time.Duration(keepT), changed)
	}
	if a.expiryPassed(c, now) {
		a.gen++
		expired = true
	}
	// A name this pass doesn't look up (no row holds it, or only a disabled row or alias does) has nothing
	// left to be alarmed about.
	a.liveHosts = live
	for k := range a.alerts {
		if host, ok := strings.CutPrefix(k, "alias-hostname-failed:"); ok && !live[host] {
			delete(a.alerts, k)
		}
	}
	a.mu.Unlock()
	if expired {
		changed()
	}
	a.db.Refresh(ctx, c, func() {
		a.changed()
		changed()
	})
}

// removedFeed is a stashed feed and the alias it belonged to.
type removedFeed struct {
	name string
	f    *feed
}

// stash keeps a feed that a removal or a change of URL would destroy, with its saved file, until Settle.
func (a *Aliases) stash(name string, f *feed) {
	if f == nil {
		return
	}
	if a.removed == nil {
		a.removed = map[string]removedFeed{}
	}
	a.removed[name+"|"+f.URL] = removedFeed{name, f}
}

// Settle makes final what the running config removed, once the commit that removed it can no longer be
// reverted (A-2952): a feed's data and its file, the dynamic entries of an alias that is gone or is not
// a host or network alias, and the kept answers of a name no row holds. Until then they are kept, so a
// confirm that lapses brings the aliases back as they were. It reports whether
// anything went.
func (a *Aliases) Settle(c *schema.Config) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	gone := false
	// A feed whose alias the running config no longer has, that Refresh has not yet moved aside, goes now:
	// the commit is final.
	for name := range a.feeds {
		if ar, ok := aliasRow(c, name); !ok || ar.Get("type").Str() != "url-refresh" {
			a.stash(name, a.feeds[name])
			delete(a.feeds, name)
			delete(a.alerts, "alias-feed-failed:"+name)
		}
	}
	for k, r := range a.removed {
		name := r.name
		delete(a.removed, k)
		gone = true
		if a.feeds[name] != nil {
			continue // a feed of that name lives on, and its file with it
		}
		if err := a.dir.Remove("feed-" + name + ".json"); err != nil {
			a.o.Log.Warn("removing a feed's data", "alias", name, "error", err)
		}
	}
	keep := a.st.Dynamic[:0]
	for _, d := range a.st.Dynamic {
		// An alias of that name that is another row (removed and made again) is gone for its entries too.
		if ar, ok := aliasRow(c, d.Alias); !ok || (ar.Get("type").Str() != "host" && ar.Get("type").Str() != "network") || d.AliasID != "" && d.AliasID != ar.ID {
			gone = true
			continue
		}
		keep = append(keep, d)
	}
	a.st.Dynamic = keep
	// The kept answers of a name no row holds any more go too, with their saved copies.
	held := map[string]bool{}
	for _, ar := range c.Rows(fwschema.AliasPath) {
		for _, it := range ar.Get("entries").Items() {
			held["i:"+ar.Get("name").Str()+":"+it.Str()] = true
		}
	}
	for _, e := range c.Rows(fwschema.EntryPath) {
		held[e.ID] = true
	}
	pruned := false
	for k, st := range a.fqdn {
		if !held[k] && !st.busy {
			delete(a.fqdn, k)
			if _, ok := a.st.FQDN[k]; ok {
				delete(a.st.FQDN, k)
				pruned = true
			}
		}
	}
	if gone || pruned {
		a.save()
		a.gen++
	}
	return gone || pruned
}

// expiryPassed says whether a timed config entry has just run out. It remembers, so it says once.
func (a *Aliases) expiryPassed(c *schema.Config, now time.Time) bool {
	any := false
	for _, e := range c.Rows(fwschema.EntryPath) {
		d := e.Get("timeout")
		if d.IsZero() {
			continue
		}
		t, err := schema.ParseDuration(d.Str())
		if err != nil || t == 0 {
			continue
		}
		first, ok := a.st.Seen[e.ID]
		if !ok {
			continue
		}
		if !now.Before(first.Add(time.Duration(t))) && !a.fired[e.ID] {
			a.fired[e.ID] = true
			any = true
		}
	}
	return any
}

func (a *Aliases) startResolve(ctx context.Context, key, host, family string, every, keep time.Duration, changed func()) {
	st := a.fqdn[key]
	if st == nil {
		st = &fqdnState{}
		a.fqdn[key] = st
	}
	now := a.o.Now()
	// A row changed to another name is looked up at once, not when the old name's lookup was next due.
	if st.busy || (now.Before(st.Next) && (st.Host == "" || st.Host == host)) {
		return
	}
	st.busy = true
	st.Next = now.Add(every)
	go func() {
		v4, v6, keep4, keep6, err := a.resolve(ctx, host, family)
		a.mu.Lock()
		defer a.mu.Unlock()
		st.busy = false
		st.Last = a.o.Now()
		if st.Host != host {
			*st = fqdnState{Next: st.Next, Last: st.Last}
			st.Host = host
		}
		wasUn := a.unresolved(key, host)
		// A name the config no longer holds is not alarmed about: its lookup was in flight when it left.
		gone := a.liveHosts != nil && !a.liveHosts[host]
		move := false
		lost := "alias-hostname-failed:" + host
		if err != nil {
			st.Err = err.Error()
			if r := cmp.Or(a.retry, 5*time.Second); r < every {
				st.Next = a.o.Now().Add(r)
			}
			if st.LastGood.IsZero() && !gone {
				// Never answered since it was configured: a rule that denies it does what its
				// unresolved-hostname says until it does (A-2100).
				a.alerts[lost] = "hostname " + host + " hasn't resolved, so a rule that denies it matches nothing for it, or everything with unresolved-hostname=match-everything, until it does: " + st.Err
			}
			if !st.LastGood.IsZero() && a.o.Now().Sub(st.LastGood) > keep && (len(st.V4)+len(st.V6) > 0) && !gone {
				st.V4, st.V6 = nil, nil
				move = true
				a.alerts[lost] = "hostname " + host + " hasn't resolved for longer than fqdn-keep-on-failure, so its addresses are gone from its alias, and a rule that denies it matches nothing for it, or everything with unresolved-hostname=match-everything: " + st.Err
			}
		} else {
			// A family whose lookup failed keeps what it had: only an answer of none empties it.
			if keep4 {
				v4 = st.V4
			}
			if keep6 {
				v6 = st.V6
			}
			st.Err, st.LastGood = "", a.o.Now()
			delete(a.alerts, lost)
			move = !slices.Equal(st.V4, v4) || !slices.Equal(st.V6, v6)
			st.V4, st.V6 = v4, v6
		}
		if a.unresolved(key, host) != wasUn {
			move = true
		}
		// Kept on disk when the answer changes, and now and then otherwise so its age is about right;
		// not at every lookup, which would write the flash every half minute.
		if old, ok := a.st.FQDN[key]; !st.LastGood.IsZero() && (move || !ok || st.LastGood.Sub(old.LastGood) > 10*time.Minute) {
			if a.st.FQDN == nil {
				a.st.FQDN = map[string]fqdnSaved{}
			}
			a.st.FQDN[key] = fqdnSaved{V4: st.V4, V6: st.V6, LastGood: st.LastGood, Host: host, Err: st.Err}
			a.save()
		}
		if move {
			a.gen++
			go changed()
		}
	}()
}

// resolve looks a host up. keep4 and keep6 say that family's lookup failed, as opposed to answering
// that there's nothing, while the other family's worked.
func (a *Aliases) resolve(ctx context.Context, host, family string) (v4, v6 []nft.Range, keep4, keep6 bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	look := a.o.Lookup
	if look == nil {
		look = net.DefaultResolver.LookupNetIP
	}
	var first error
	got := false
	if family != "ipv6" {
		addrs, e := look(ctx, "ip4", host)
		if e != nil {
			first = e
			keep4 = !lookupSaysNone(e)
		} else {
			got = true
		}
		for _, x := range addrs {
			v4 = append(v4, nft.Range{First: x.Unmap(), Last: x.Unmap()})
		}
	}
	if family != "ipv4" {
		addrs, e := look(ctx, "ip6", host)
		if e != nil {
			keep6 = !lookupSaysNone(e)
			if first == nil {
				first = e
			}
		} else {
			got = true
		}
		for _, x := range addrs {
			v6 = append(v6, nft.Range{First: x, Last: x})
		}
	}
	if !got {
		return nil, nil, false, false, first
	}
	return nft.Canonical(v4), nft.Canonical(v6), keep4, keep6, nil
}

// lookupSaysNone tells an answer of nothing from a lookup that failed.
func lookupSaysNone(err error) bool {
	var d *net.DNSError
	return errors.As(err, &d) && d.IsNotFound
}

// ResolveEntry looks one hostname entry up now.
func (a *Aliases) ResolveEntry(id string) {
	a.mu.Lock()
	if st := a.fqdn[id]; st != nil {
		st.Next = time.Time{}
	}
	a.mu.Unlock()
}

// FQDN gives a hostname entry's state, for status.
func (a *Aliases) FQDN(id string) (fqdnState, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if st := a.fqdn[id]; st != nil {
		return *st, true
	}
	return fqdnState{}, false
}

// parseFeed reads the lines format. A line with no address on it is a comment, or is ignored.
func parseFeed(body []byte) (lines []string, bad int) {
	return parseFeedLimit(body, 0)
}

// feedLineMax bounds a feed's line, its comment left out: an address, a prefix or a range with a note
// beside it is far shorter (A-4063).
const feedLineMax = 512

// parseFeedLimit reads the body a line at a time, never copying it whole or splitting it into a slice
// of lines, and stops once it holds more than limit entries or more bad lines than that, so what a
// feed costs is bounded by max-entries and not by what the server sends. checkFeed then refuses it.
// Inside a line only its first word is taken, and a line longer than feedLineMax is one bad line, so a
// body with no newline costs no more than its own bytes. A limit of 0 is no limit.
func parseFeedLimit(body []byte, limit int) (lines []string, bad int) {
	for len(body) > 0 {
		var l []byte
		if i := bytes.IndexByte(body, '\n'); i >= 0 {
			l, body = body[:i], body[i+1:]
		} else {
			l, body = body, nil
		}
		if i := bytes.IndexAny(l, "#;"); i >= 0 {
			l = l[:i]
		}
		l = bytes.TrimFunc(l, unicode.IsSpace)
		if len(l) == 0 {
			continue
		}
		if len(l) > feedLineMax {
			bad++
			if limit > 0 && bad > limit {
				break
			}
			continue
		}
		if i := bytes.IndexFunc(l, unicode.IsSpace); i >= 0 {
			l = l[:i]
		}
		w := string(l)
		if _, ok := feedEntry(w); ok {
			lines = append(lines, w)
		} else {
			bad++
		}
		if limit > 0 && (len(lines) > limit || bad > limit) {
			break
		}
	}
	return lines, bad
}

// feedEntry reads one address, prefix or range from a feed, which is someone else's data. Nothing here
// that config can say is taken on trust: no negation, zones or mapped addresses, and a range has to be
// one family, in order.
func feedEntry(s string) (nft.Range, bool) {
	if strings.ContainsAny(s, "!%") {
		return nft.Range{}, false
	}
	r, ok := nft.ParseRange(s)
	if !ok || r.First.Is4() != r.Last.Is4() || r.First.Is4In6() || r.Last.Is4In6() || r.Last.Less(r.First) {
		return nft.Range{}, false
	}
	return r, true
}

// checkFeed refuses what looks wrong. old is how many entries the last good data had.
func checkFeed(r schema.Row, lines []string, bad, old int) error {
	if len(lines) == 0 {
		return errors.New("no addresses in it, so it isn't what it should be")
	}
	if bad > len(lines) {
		return fmt.Errorf("%d or more lines with no address in them, against %d with one, so it looks corrupt", bad, len(lines))
	}
	maxE := int(fwschema.Get(&fwschema.Alias, r, "max-entries").Int())
	if len(lines) > maxE {
		return fmt.Errorf("more than %d entries is over max-entries", maxE)
	}
	shrink := fwschema.Get(&fwschema.Alias, r, "max-shrink").Int()
	if old > 0 && int64(old-len(lines))*100 >= shrink*int64(old) && old > len(lines) {
		return fmt.Errorf("%d entries, down from %d, is over max-shrink, %d%%", len(lines), old, shrink)
	}
	min4 := int(fwschema.Get(&fwschema.Alias, r, "min-prefix-v4").Int())
	min6 := int(fwschema.Get(&fwschema.Alias, r, "min-prefix-v6").Int())
	// Whatever way it's written. A range is as broad as the prefix that holds it.
	for _, l := range lines {
		r, ok := feedEntry(l)
		if !ok {
			continue
		}
		limit := min6
		if r.First.Is4() {
			limit = min4
		}
		if r.CommonBits() < limit {
			return fmt.Errorf("%s is broader than a feed may have, /%d", l, limit)
		}
	}
	return nil
}

func (a *Aliases) fetchFeed(ctx context.Context, r schema.Row, f *feed, changed func()) {
	name := r.Get("name").Str()
	interval, _ := schema.ParseDuration(fwschema.Get(&fwschema.Alias, r, "refresh-interval").Str())
	var lines []byte
	var etag, mod string
	var notMod bool
	auth, err := a.feedAuth(r)
	a.mu.Lock()
	sendTag, sendMod, refusedSent := f.ETag, f.Modified, false
	rkey := refusalKey(r)
	if f.RefusedKey == rkey && (f.RefusedTag != "" || f.RefusedMod != "") {
		sendTag, sendMod, refusedSent = f.RefusedTag, f.RefusedMod, true
	}
	a.mu.Unlock()
	if err == nil {
		lines, etag, mod, notMod, err = fetchURL(ctx, r.Get("url").Str(), sendTag, sendMod, fwschema.Get(&fwschema.Alias, r, "allow-http").Bool(), auth)
	}
	// Parsed before the lock is taken, and no further than max-entries.
	var parsed []string
	var parsedBad int
	if err == nil && !notMod {
		parsed, parsedBad = parseFeedLimit(lines, int(fwschema.Get(&fwschema.Alias, r, "max-entries").Int()))
		lines = nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f.busy = false
	if a.feeds[name] != f {
		return // Its alias went, or moved to another URL, while this was fetching
	}
	f.LastFetch = a.o.Now()
	f.NextFetch = f.LastFetch.Add(time.Duration(interval))
	key := "alias-feed-failed:" + name
	refused := false
	if err == nil && notMod && refusedSent {
		// The server says it is the body that was refused, under settings that haven't changed.
		err, refused = errors.New(f.LastError), true
		if f.LastError == "" {
			err = errors.New("the feed is the one that was refused")
		}
	}
	if err == nil && !notMod {
		l, bad := parsed, parsedBad
		if err = checkFeed(r, l, bad, len(f.Lines)); err == nil {
			f.Lines, f.ETag, f.Modified, f.HaveData = l, etag, mod, true
			f.RefusedTag, f.RefusedMod, f.RefusedKey = "", "", ""
			f.V4, f.V6 = splitRanges(l)
			a.gen++
			go changed()
		} else {
			// Fetched and refused: ask again when the interval is up, and only for a changed body.
			f.RefusedTag, f.RefusedMod, f.RefusedKey = etag, mod, rkey
			refused = true
		}
	}
	if err != nil {
		// A failure to fetch keeps the last good data and retries sooner than the interval. A body that
		// was fetched and refused waits the interval, so the same list isn't downloaded every minute.
		f.LastError = err.Error()
		if refused {
			f.NextFetch = f.LastFetch.Add(time.Duration(interval))
		} else {
			f.NextFetch = f.LastFetch.Add(time.Minute)
		}
		a.alerts[key] = fmt.Sprintf("alias %s's feed failed, and the last good data stays in use: %v", name, err)
	} else {
		f.LastError = ""
		f.LastSuccess = f.LastFetch
		delete(a.alerts, key)
	}
	if e := a.dir.Save("feed-"+name+".json", f); e != nil {
		a.o.Log.Error("saving a feed", "alias", name, "error", e)
	}
	go changed()
}

// maxFeedBytes is enough for max-entries at its largest, in text.
const maxFeedBytes = 64 << 20

// feedAuth reads an alias's url-auth, only now that it's needed, or nothing if it has none.
func (a *Aliases) feedAuth(r schema.Row) (string, error) {
	ref := r.Get("url-auth").Str()
	if ref == "" {
		return "", nil
	}
	a.db.mu.Lock()
	s := a.db.secrets
	a.db.mu.Unlock()
	if s == nil {
		return "", errors.New("url-auth can't be read yet")
	}
	v, err := s.Get(ref)
	if err != nil {
		return "", fmt.Errorf("url-auth: %w", err)
	}
	return string(v), nil
}

// fetchURL downloads a feed, using what the last answer said. auth, if any, is the Authorization
// header, which Go's client doesn't send on to another host a redirect names.
func fetchURL(ctx context.Context, url, etag, modified string, allowHTTP bool, auth string) (body []byte, newTag, newMod string, notModified bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", "", false, err
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if modified != "" {
		req.Header.Set("If-Modified-Since", modified)
	}
	resp, err := fetchClient(allowHTTP).Do(req)
	if err != nil {
		return nil, "", "", false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return nil, etag, modified, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", "", false, fmt.Errorf("the server said %s", resp.Status)
	}
	body, err = io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes+1))
	if err != nil {
		return nil, "", "", false, err
	}
	if len(body) > maxFeedBytes {
		return nil, "", "", false, fmt.Errorf("over %d bytes", maxFeedBytes)
	}
	return body, resp.Header.Get("ETag"), resp.Header.Get("Last-Modified"), false, nil
}

// fetchClient follows redirects the way the URL itself was checked: https stays https, unless plain
// http is allowed for this.
func fetchClient(allowHTTP bool) *http.Client {
	return &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "https" && !allowHTTP {
			return fmt.Errorf("it redirects to %s, and allow-http is off", req.URL.Scheme)
		}
		return nil
	}}
}

// AddDynamic adds an entry, or refreshes one this owner already has.
func (a *Aliases) AddDynamic(alias, address, owner string, timeout time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	d := DynEntry{Alias: alias, AliasID: a.ids[alias], Address: address, Owner: owner, Created: a.o.Now()}
	if timeout > 0 {
		d.Expires = a.o.Now().Add(timeout)
	}
	for i := range a.st.Dynamic {
		if x := a.st.Dynamic[i]; x.Alias == alias && x.Address == address && x.Owner == owner {
			a.st.Dynamic[i] = d
			a.save()
			a.gen++
			return
		}
	}
	a.st.Dynamic = append(a.st.Dynamic, d)
	a.save()
	a.gen++
}

// RemoveDynamic removes an entry. Only its owner can.
func (a *Aliases) RemoveDynamic(alias, address, owner string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	found := false
	for i, x := range a.st.Dynamic {
		if x.Alias == alias && x.Address == address {
			found = true
			if x.Owner == owner {
				a.st.Dynamic = slices.Delete(a.st.Dynamic, i, i+1)
				a.save()
				a.gen++
				return nil
			}
		}
	}
	if found {
		return recon.Refused("E-FW-92", "only its owner can remove this entry")
	}
	return recon.BadArg("address", "E-FW-93", "no such entry")
}

// FlushOwner removes everything an owner put in, and says how much.
func (a *Aliases) FlushOwner(owner string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	before := len(a.st.Dynamic)
	a.st.Dynamic = slices.DeleteFunc(a.st.Dynamic, func(d DynEntry) bool { return d.Owner == owner })
	n := before - len(a.st.Dynamic)
	if n > 0 {
		a.save()
		a.gen++
	}
	return n
}

// Dynamic lists dynamic entries of an alias.
func (a *Aliases) Dynamic(alias string) []DynEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []DynEntry
	for _, d := range a.st.Dynamic {
		if d.Alias == alias {
			out = append(out, d)
		}
	}
	return out
}

// Feed gives a feed's state, for status.
func (a *Aliases) Feed(name string) (feed, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if f := a.feeds[name]; f != nil {
		c := *f
		c.V4, c.V6, c.Lines = nil, nil, nil
		return c, true
	}
	return feed{}, false
}

// FetchNow makes a feed due.
func (a *Aliases) FetchNow(name string) {
	a.mu.Lock()
	if f := a.feeds[name]; f != nil {
		f.NextFetch = time.Time{}
	}
	a.mu.Unlock()
}

// Prefixes lists a dynamic-ipv6-host alias's current prefixes, for status.
func (a *Aliases) Prefixes(r schema.Row) []netip.Prefix {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.prefixesOf(r)
}

// Families implements firewall.AliasInfo: the live count of an alias's contents.
type aliasInfo struct {
	a *Aliases
	c *schema.Config
}

func (i aliasInfo) Families(name string) (int, int, bool) {
	v4, v6 := i.a.Contents(i.c, name)
	r, ok := aliasRow(i.c, name)
	if !ok {
		return 0, 0, false
	}
	if st := i.a.State(i.c, name); st.Unavailable {
		return 0, 0, false
	}
	_ = r
	return len(v4), len(v6), true
}

// SetSecrets gives the database a way to its licence key.
func (a *Aliases) SetSecrets(s SecretReader) { a.db.SetSecrets(s) }
