package dhcpd

import (
	"encoding/json"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Lease is one lease as the core knows it: from Kea's events and its lease store, with what the
// core adds, such as when it was first bound and the router a delegated prefix went to.
type Lease struct {
	Family    int       `json:"family"`
	Address   string    `json:"address"` // an address, or a prefix for a delegation
	Type      string    `json:"type"`    // address, prefix or registered
	MAC       string    `json:"mac,omitempty"`
	ClientID  string    `json:"client-id,omitempty"`
	DUID      string    `json:"duid,omitempty"`
	IAID      uint32    `json:"iaid,omitempty"`
	Hostname  string    `json:"hostname,omitempty"`
	SubnetID  uint32    `json:"subnet-id"`
	Server    string    `json:"server,omitempty"` // the server row's name
	Valid     int64     `json:"valid"`
	Preferred int64     `json:"preferred,omitempty"`
	CLTT      time.Time `json:"cltt"`
	Start     time.Time `json:"start"`
	State     string    `json:"state"` // bound, offered, declined, expired, registered
	Iface     string    `json:"interface,omitempty"`
	Relay     string    `json:"relay,omitempty"`
	// Remote is the address the client's last message came from: for DHCPv6 the source the DNS
	// side checks against the neighbour table (A-531).
	Remote string `json:"remote,omitempty"`
	Router string `json:"router,omitempty"`
	// RouterNote is set when a message for this binding came from a source other than the router the
	// delegation was established with (A-970). The route stays with the established router.
	RouterNote string   `json:"router-note,omitempty"`
	CircuitID  string   `json:"circuit-id,omitempty"`
	RemoteID   string   `json:"remote-id,omitempty"`
	Classes    []string `json:"classes,omitempty"`
	Renewals   int      `json:"renewals,omitempty"`
}

// Key names a lease.
func (l Lease) Key() string { return leaseKey(l.Family, l.Address) }

func leaseKey(family int, address string) string { return strconv.Itoa(family) + "/" + address }

// Expires is when it ends.
func (l Lease) Expires() time.Time {
	if l.Valid >= 0xffffffff {
		return time.Time{}
	}
	return l.CLTT.Add(time.Duration(l.Valid) * time.Second)
}

// HistoryRow is one binding that was, or is.
type HistoryRow struct {
	Family    int       `json:"family"`
	Address   string    `json:"address"`
	Type      string    `json:"type"`
	MAC       string    `json:"mac,omitempty"`
	ClientID  string    `json:"client-id,omitempty"`
	DUID      string    `json:"duid,omitempty"`
	IAID      uint32    `json:"iaid,omitempty"`
	Hostname  string    `json:"hostname,omitempty"`
	Server    string    `json:"server,omitempty"`
	Router    string    `json:"router,omitempty"`
	Start     time.Time `json:"start"`
	End       time.Time `json:"end,omitzero"`
	EndReason string    `json:"end-reason,omitempty"`
	Renewals  int       `json:"renewals,omitempty"`
}

// Event is what the bus carries for a lease, for DNS registration and anything else that follows
// leases (A-305).
type Event struct {
	Kind   string `json:"kind"` // dhcp.lease.bound, renewed, changed, removed; dhcp.address.registered
	Reason string `json:"reason,omitempty"`
	Lease  Lease  `json:"lease"`
}

// leaseTable is every lease the core knows, its history, and what follows from them.
type leaseTable struct {
	mu      sync.Mutex
	leases  map[string]Lease
	history []HistoryRow
	file    string
	maxHist int
	now     func() time.Time
	// emit is called, outside the lock, with each change, in order.
	emit func(Event)
	// lastEvent is each server's last event, for status.
	lastEvent map[string]string
	// warn logs a refusal; nil in tests that do not look.
	warn func(msg string, args ...any)
	// storeRelay says, from Kea's store, the relay a DHCPv6 delegation's message came through, and
	// whether the store could be read. Kea's script hook doesn't say whether a v6 message was relayed
	// (measured: no QUERY6_RELAYED, no relay address in its environment), so a delegation's first
	// message is looked up there before its source can be taken for a router (A-970, A-1381). Nil
	// trusts the hook's environment alone, as the unit tests do.
	storeRelay func(l Lease) (relay string, ok bool)
	// probe says whether the host at a delegation's established router address still answers
	// neighbour discovery on its interface. Nil keeps the route with the established router and
	// raises the alarm at once, as the unit tests do (A-1357).
	probe func(router, iface string) (bool, error)
	// probing are the delegations (by key) with a probe running, so a flood of messages from a new
	// source starts one probe, not one each; moves are the checks upsertLocked queued for apply to start.
	probing map[string]bool
	moves   []moveCheck

	// stamps is when each lease key's last hook event started (see apply).
	stamps map[string]stamp
	// stampSweep is when stamps were last forgotten by age, on the process's own clock.
	stampSweep time.Time

	// syncing counts the paged reads of Kea's store in progress; touched are the lease keys the lease
	// events changed or removed while one was (A-1359).
	syncing int
	inPage  bool
	touched map[string]struct{}

	// sorted is the leases in key order, built when asked for and dropped by any change. It is never
	// changed in place, so a reader can keep one (A-981).
	sorted []Lease
	// order is the keys in order, kept while only the leases' values change (a renewal), so a
	// renewal does not sort again.
	order []string
	// gen counts changes to the leases, so a pass can tell whether it changed anything.
	gen uint64
	// The state file is written at most every saveEvery after a change, not once per change. Zero
	// writes at once. dirty says the file is behind the table, and timerSet that a write is waiting.
	saveEvery time.Duration
	dirty     bool
	timerSet  bool
	timer     *time.Timer
	// wmu orders the file writes, so an older table never overwrites a newer one.
	wmu sync.Mutex
	// The state file is a base and a journal (journal.go): what changed since the last flush, the
	// sequence of the last journal line, and the sizes that say when to write a new base.
	dirtyL       map[string]struct{}
	dirtyH       map[histID]struct{}
	seq          uint64
	baseOK       bool
	baseSize     int64
	journalBytes int64
}

type savedTable struct {
	Leases  []Lease      `json:"leases"`
	History []HistoryRow `json:"history"`
	// Seq is the last journal line the base holds.
	Seq uint64 `json:"seq,omitempty"`
}

func newLeaseTable(dir string, maxHist int, now func() time.Time) *leaseTable {
	t := &leaseTable{leases: map[string]Lease{}, maxHist: maxHist, now: now, lastEvent: map[string]string{}}
	if dir != "" {
		t.file = filepath.Join(dir, "dhcp-leases.json")
		t.loadState()
	}
	return t
}

// saveLocked says the state file is behind the table, and writes it now or soon. A restart keeps
// first-bound times, routers and history from it. The file is written at most once every
// saveEvery, with what the table is then, so a burst of events is one write (A-981). A
// crash loses at most that long of changes; Kea's store, read by the next resync, has the leases.
func (t *leaseTable) saveLocked() {
	if t.file == "" {
		return
	}
	t.dirty = true
	if t.saveEvery <= 0 {
		t.writeLocked()
		return
	}
	t.armLocked()
}

// armLocked starts the wait for the next write, if one is not already waiting.
func (t *leaseTable) armLocked() {
	if t.timerSet {
		return
	}
	t.timerSet = true
	t.timer = time.AfterFunc(t.saveEvery, func() {
		t.mu.Lock()
		t.timerSet = false
		t.mu.Unlock()
		t.flush()
	})
}

// flush writes the file now if it is behind. A failed write is logged and tried again after
// saveEvery; the table stays marked as behind until one succeeds.
func (t *leaseTable) flush() {
	if t.file == "" {
		return
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	t.mu.Lock()
	if !t.dirty {
		t.mu.Unlock()
		return
	}
	plan := t.takePlanLocked()
	t.dirty = false
	t.mu.Unlock()
	if err := t.persist(plan); err != nil {
		if t.warn != nil {
			t.warn("writing the lease table failed; it will be tried again", "file", t.file, "error", err)
		}
		t.mu.Lock()
		t.restoreLocked(plan)
		t.dirty = true
		if t.saveEvery > 0 {
			t.armLocked()
		}
		t.mu.Unlock()
	}
}

// writeLocked writes at once, holding the table's lock: for a table that is not debounced.
func (t *leaseTable) writeLocked() {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	plan := t.takePlanLocked()
	// persist takes the lock for its sizes, which the caller holds: the sizes are set here instead.
	if err := t.persistHeld(plan); err != nil {
		if t.warn != nil {
			t.warn("writing the lease table failed", "file", t.file, "error", err)
		}
		t.restoreLocked(plan)
		return
	}
	t.dirty = false
}

// writeState replaces the file with the table: written beside it, synced, then renamed over it,
// so a crash leaves the old file or the new one, never a part.
func writeState(file string, s savedTable) (int64, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return 0, err
	}
	tmp := file + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, file)
	}
	if err != nil {
		os.Remove(tmp)
		return 0, err
	}
	if d, derr := os.Open(filepath.Dir(file)); derr == nil {
		d.Sync() // the rename itself; not every filesystem can, and the file is already whole
		d.Close()
	}
	return int64(len(b)), nil
}

// setLocked records a lease.
func (t *leaseTable) setLocked(l Lease) {
	k := l.Key()
	if _, had := t.leases[k]; !had {
		t.order = nil
	}
	if t.syncing > 0 && !t.inPage {
		t.touched[k] = struct{}{}
	}
	t.leases[k] = l
	t.markLease(k)
	t.sorted = nil
	t.gen++
}

// snapshotLocked is the leases in key order. The slice is shared and must not be changed.
func (t *leaseTable) snapshotLocked() []Lease {
	if t.sorted != nil || len(t.leases) == 0 {
		return t.sorted
	}
	if t.order == nil {
		t.order = make([]string, 0, len(t.leases))
		for k := range t.leases {
			t.order = append(t.order, k)
		}
		slices.Sort(t.order)
	}
	out := make([]Lease, len(t.order))
	for i, k := range t.order {
		out[i] = t.leases[k]
	}
	t.sorted = out
	return out
}

// All returns the leases, sorted. The slice is the caller's.
func (t *leaseTable) All() []Lease {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]Lease(nil), t.snapshotLocked()...)
}

// view returns the leases, sorted, as a slice shared with other readers, which must not change
// it. It is what a reader that only looks takes, so it costs nothing while the table has not changed.
func (t *leaseTable) view() []Lease {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.snapshotLocked()
}

// History returns the history, newest last.
func (t *leaseTable) History() []HistoryRow {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]HistoryRow(nil), t.history...)
}

func sameClient(a, b Lease) bool {
	return a.MAC == b.MAC && a.ClientID == b.ClientID && a.DUID == b.DUID && a.IAID == b.IAID
}

// live is a lease that is held: bound, or a registration.
func live(l Lease) bool { return l.State == "bound" || l.State == "registered" }

// upsert records a lease Kea has, returning the events it means.
func (t *leaseTable) upsertLocked(l Lease, renew bool) []Event {
	now := t.now()
	old, had := t.leases[l.Key()]
	var evs []Event
	switch {
	case had && sameClient(old, l) && (live(old) || !live(l)):
		// The same binding going on: what Kea's message left out is the binding's still. A client
		// binding again after its lease ended is a new binding, below, and takes nothing from the old
		// one, as a name it no longer sends.
		l.Start, l.Renewals = old.Start, old.Renewals
		if l.Router == "" {
			l.Router = old.Router
		}
		if l.Type == "prefix" && old.Router != "" {
			// DHCPv6 is unauthenticated: a delegation's route follows the router it was established with,
			// not the source of whatever message names its DUID and IAID next (A-970).
			if l.Router != old.Router || (old.Iface != "" && l.Iface != "" && l.Iface != old.Iface) {
				if t.probe != nil {
					// The route stays with the established router until it is known to be gone; the
					// probe decides, off the lock (A-1357).
					if !t.probing[l.Key()] {
						if t.probing == nil {
							t.probing = map[string]bool{}
						}
						t.probing[l.Key()] = true
						t.moves = append(t.moves, moveCheck{key: l.Key(), oldRouter: old.Router, oldIface: old.Iface, newRouter: l.Router, newIface: l.Iface, newRemote: l.Remote, duid: l.DUID, iaid: l.IAID})
					}
					l.Router, l.Iface, l.Remote = old.Router, old.Iface, old.Remote
				} else {
					l.RouterNote = fmt.Sprintf("a message for this delegation came from %s on %s, not from the router %s on %s it was established with; the route was not changed",
						firstNonEmpty(l.Remote, l.Router), firstNonEmpty(l.Iface, "an unknown interface"), old.Router, firstNonEmpty(old.Iface, "an unknown interface"))
					if t.warn != nil {
						t.warn("a delegated prefix's message came from a different source; route kept", "prefix", l.Address, "established-router", old.Router,
							"established-interface", old.Iface, "source", l.Remote, "interface", l.Iface)
					}
					l.Router, l.Iface, l.Remote = old.Router, old.Iface, old.Remote
				}
			}
		}
		if l.RouterNote == "" {
			l.RouterNote = old.RouterNote
		}
		if l.Hostname == "" {
			l.Hostname = old.Hostname
		}
		if l.Iface == "" {
			l.Iface = old.Iface
		}
		if l.Remote == "" {
			l.Remote = old.Remote
		}
		if old.Type == "registered" && l.Type == "address" {
			l.Type, l.State = old.Type, old.State
		}
		if l.CLTT.After(old.CLTT) || renew {
			l.Renewals++
			t.bumpHistory(l)
			kind := "dhcp.lease.renewed"
			if l.Hostname != old.Hostname {
				kind = "dhcp.lease.changed"
			}
			evs = append(evs, Event{Kind: kind, Lease: l})
		}
	default:
		if had && live(old) {
			t.closeHistory(old, "reassigned", now)
			evs = append(evs, Event{Kind: "dhcp.lease.removed", Reason: "reassigned", Lease: old})
		}
		if l.Start.IsZero() {
			l.Start = now
		}
		t.history = append(t.history, HistoryRow{Family: l.Family, Address: l.Address, Type: l.Type, MAC: l.MAC, ClientID: l.ClientID,
			DUID: l.DUID, IAID: l.IAID, Hostname: l.Hostname, Server: l.Server, Router: l.Router, Start: l.Start})
		t.markHist(t.history[len(t.history)-1])
		if len(t.history) > t.maxHist {
			t.history = t.history[len(t.history)-t.maxHist:]
		}
		kind := "dhcp.lease.bound"
		if l.Type == "registered" {
			kind = "dhcp.address.registered"
		}
		evs = append(evs, Event{Kind: kind, Lease: l})
	}
	t.setLocked(l)
	return evs
}

func (t *leaseTable) bumpHistory(l Lease) {
	for i := len(t.history) - 1; i >= 0; i-- {
		h := &t.history[i]
		if h.Family == l.Family && h.Address == l.Address && h.End.IsZero() {
			h.Renewals, h.Hostname, h.Router = l.Renewals, firstNonEmpty(l.Hostname, h.Hostname), firstNonEmpty(l.Router, h.Router)
			t.markHist(*h)
			return
		}
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (t *leaseTable) closeHistory(l Lease, reason string, at time.Time) {
	for i := len(t.history) - 1; i >= 0; i-- {
		h := &t.history[i]
		if h.Family == l.Family && h.Address == l.Address && h.End.IsZero() {
			h.End, h.EndReason = at, reason
			t.markHist(*h)
			return
		}
	}
}

// remove ends a lease.
func (t *leaseTable) removeLocked(family int, address, reason string) []Event {
	key := leaseKey(family, address)
	old, ok := t.leases[key]
	if !ok {
		return nil
	}
	delete(t.leases, key)
	t.markLease(key)
	if t.syncing > 0 && !t.inPage {
		t.touched[key] = struct{}{}
	}
	t.sorted, t.order = nil, nil
	t.gen++
	t.closeHistory(old, reason, t.now())
	return []Event{{Kind: "dhcp.lease.removed", Reason: reason, Lease: old}}
}

// stamp is what a lease key's last applied event said: when its hook started and the lease's own
// time from Kea (CLTT, whole seconds, zero when the event had none), and when the core saw it on its
// monotonic clock, which only the forgetting uses.
type stamp struct {
	at, cltt time.Time
	seen     time.Time
}

// stampKeep is how long a stamp is kept. Past it the lease's own CLTT, which the table holds, orders.
const stampKeep = time.Minute

// staleLocked is whether an event is older than the last one applied for the lease key (A-2550). Kea's
// own order comes first: the lease's CLTT, a later one wins whatever the hook's clock said, so a clock
// stepped back does not drop events. Only when the two are the same second, or an event has none, does
// the hook's start time decide. A message with no time (the unit tests') is never stale.
func (t *leaseTable) staleLocked(key string, at, cltt time.Time) bool {
	last, ok := t.stamps[key]
	if !ok {
		return false
	}
	if !cltt.IsZero() && !last.cltt.IsZero() && !cltt.Equal(last.cltt) {
		return cltt.Before(last.cltt)
	}
	// A hook start more than stampKeep before the last one is not a reordering (those are milliseconds): the
	// wall clock was stepped, and the earlier time says nothing.
	return !at.IsZero() && at.Before(last.at) && last.at.Sub(at) < stampKeep
}

// stampLocked records the event applied for a lease key, kept after a removal too, so a lease event
// that arrives after the release that followed it is dropped. Stamps older than stampKeep, by the
// process's monotonic clock and so whatever the wall clock does, are forgotten at most every 30 s.
func (t *leaseTable) stampLocked(key string, at, cltt time.Time) {
	if at.IsZero() && cltt.IsZero() {
		return
	}
	if t.stamps == nil {
		t.stamps = map[string]stamp{}
	}
	now := time.Now()
	t.stamps[key] = stamp{at: at, cltt: cltt, seen: now}
	if now.Sub(t.stampSweep) > stampKeep/2 {
		t.stampSweep = now
		for k, v := range t.stamps {
			if now.Sub(v.seen) > stampKeep {
				delete(t.stamps, k)
			}
		}
	}
}

// envCLTT is the lease time Kea passed for a lease, or zero when it passed none.
func envCLTT(env map[string]string, prefix string) time.Time {
	if c, err := strconv.ParseInt(env[prefix+"CLTT"], 10, 64); err == nil && c > 0 {
		return time.Unix(c, 0).UTC()
	}
	return time.Time{}
}

// storedRelay is what Kea's store said of one delegation: its relay, and whether it could be read.
type storedRelay struct {
	relay string
	ok    bool
}

// prefetchRelays looks up, in Kea's store and with no lock held, the relay of each delegation a DHCPv6
// message carries that the hook's environment doesn't show as relayed. It reads the leases the same way
// apply does.
func (t *leaseTable) prefetchRelays(env map[string]string, point string, family int, relay string) map[string]storedRelay {
	if family != 6 || relay != "" || t.storeRelay == nil {
		return nil
	}
	var prefixes []string
	switch {
	case strings.HasPrefix(point, "leases6_committed"):
		n := hookCount(env, "LEASES6_SIZE")
		for i := 0; i < n; i++ {
			prefixes = append(prefixes, fmt.Sprintf("LEASES6_AT%d_", i))
		}
	case point == "lease6_renew" || point == "lease6_rebind":
		prefixes = []string{"LEASE6_"}
	}
	var out map[string]storedRelay
	for _, p := range prefixes {
		l := leaseFromEnv(env, p, 6)
		if l.Type != "prefix" {
			continue
		}
		if _, done := out[l.Address]; done {
			continue
		}
		if out == nil {
			out = map[string]storedRelay{}
		}
		r, ok := t.storeRelay(l)
		out[l.Address] = storedRelay{r, ok}
	}
	return out
}

// apply takes one hook message and returns the events it means.
func (t *leaseTable) apply(m HookMessage, serverOf func(family int, subnet uint32) string) {
	family := 4
	if m.Kind == "kea6" {
		family = 6
	}
	env := m.Env
	q := fmt.Sprintf("QUERY%d_", family)
	iface, relay, remote := env[q+"IFACE_NAME"], "", env[q+"REMOTE_ADDR"]
	if family == 4 && env["QUERY4_GIADDR"] != "" && env["QUERY4_GIADDR"] != "0.0.0.0" {
		relay = env["QUERY4_GIADDR"]
	}
	if family == 6 && env["QUERY6_RELAYED"] == "true" {
		relay = env["QUERY6_RELAY_LINK_ADDR"]
	}
	point := m.Point()
	// Kea's store is asked about each delegation here, before the table's lock is taken: the call can take
	// seconds when Kea is busy, and every other reader and writer of the table waits on that lock.
	stored := t.prefetchRelays(env, point, family, relay)
	t.mu.Lock()
	var evs []Event
	gen := t.gen
	// Kea runs its hook for each event without waiting for it, so the messages reach the core in no
	// fixed order: a client that releases and binds again at once can have its release arrive after
	// its new lease, which would end the new lease. Each message says when its hook started, in the
	// order Kea ran them, and an event older than the last one for the address is stale and dropped.
	up := func(l Lease, cltt time.Time) {
		if t.staleLocked(l.Key(), m.At, cltt) {
			return
		}
		t.stampLocked(l.Key(), m.At, cltt)
		evs = append(evs, t.upsertLocked(l, false)...)
	}
	rm := func(addr, reason string, cltt time.Time) {
		key := leaseKey(family, addr)
		if t.staleLocked(key, m.At, cltt) {
			return
		}
		// The lease table holds a newer binding than the one this event is for: the client bound
		// again, and the event is for the binding before it.
		if cur, ok := t.leases[key]; ok && !cltt.IsZero() && cur.CLTT.After(cltt) {
			return
		}
		t.stampLocked(key, m.At, cltt)
		evs = append(evs, t.removeLocked(family, addr, reason)...)
	}
	finish := func(l *Lease) {
		l.Iface, l.Relay, l.Remote = iface, relay, remote
		viaRelay := relay != ""
		if family == 6 && l.Type == "prefix" && !viaRelay && t.storeRelay != nil {
			sr, have := stored[l.Address]
			if !have { // not one the message listed: the lookup has to be made here
				sr.relay, sr.ok = t.storeRelay(*l)
			}
			r, ok := sr.relay, sr.ok
			l.Relay, viaRelay = r, r != "" || !ok
			if !ok && t.warn != nil {
				t.warn("a delegated prefix's relay could not be read from Kea's store; no route from it yet", "prefix", l.Address)
			}
		}
		// A router is the client's link-local address, the source of a message that came straight from it;
		// any other source is no router, and the delegation waits (status says so).
		if family == 6 && l.Type == "prefix" && remote != "" && !viaRelay {
			if a, err := netip.ParseAddr(remote); err == nil && a.Is6() && a.IsLinkLocalUnicast() && iface != "" {
				l.Router = a.WithZone("").String()
			} else if t.warn != nil {
				t.warn("a delegated prefix's message came from an address that cannot be its router; no route from it", "prefix", l.Address, "source", remote, "interface", iface)
			}
		}
		l.Server = serverOf(family, l.SubnetID)
	}
	switch {
	case strings.HasPrefix(point, "leases4_committed") || strings.HasPrefix(point, "leases6_committed"):
		prefix := fmt.Sprintf("LEASES%d_AT", family)
		n := hookCount(env, fmt.Sprintf("LEASES%d_SIZE", family))
		for i := 0; i < n; i++ {
			l := leaseFromEnv(env, fmt.Sprintf("%s%d_", prefix, i), family)
			finish(&l)
			up(l, envCLTT(env, fmt.Sprintf("%s%d_", prefix, i)))
		}
		d := hookCount(env, fmt.Sprintf("DELETED_LEASES%d_SIZE", family))
		for i := 0; i < d; i++ {
			l := leaseFromEnv(env, fmt.Sprintf("DELETED_LEASES%d_AT%d_", family, i), family)
			rm(l.Address, "released", envCLTT(env, fmt.Sprintf("DELETED_LEASES%d_AT%d_", family, i)))
		}
	case point == "lease4_renew" || point == "lease6_renew" || point == "lease6_rebind":
		l := leaseFromEnv(env, fmt.Sprintf("LEASE%d_", family), family)
		finish(&l)
		c := envCLTT(env, fmt.Sprintf("LEASE%d_", family))
		if !t.staleLocked(l.Key(), m.At, c) {
			t.stampLocked(l.Key(), m.At, c)
			evs = append(evs, t.upsertLocked(l, true)...)
		}
	case point == "lease4_release" || point == "lease6_release":
		l := leaseFromEnv(env, fmt.Sprintf("LEASE%d_", family), family)
		rm(l.Address, "released", envCLTT(env, fmt.Sprintf("LEASE%d_", family)))
	case point == "lease4_decline" || point == "lease6_decline":
		l := leaseFromEnv(env, fmt.Sprintf("LEASE%d_", family), family)
		rm(l.Address, "declined", envCLTT(env, fmt.Sprintf("LEASE%d_", family)))
	case point == "lease4_expire" || point == "lease6_expire":
		l := leaseFromEnv(env, fmt.Sprintf("LEASE%d_", family), family)
		// An expiry is of a lease whose time has run out. The table holding the address as a lease with
		// time left means the client has bound again since: the event is for the binding before it.
		if cur, ok := t.leases[leaseKey(family, l.Address)]; ok && live(cur) && !cur.Expires().IsZero() && t.now().Before(cur.Expires()) {
			break
		}
		rm(l.Address, "expired", envCLTT(env, fmt.Sprintf("LEASE%d_", family)))
	case point == "addr6_register":
		l := leaseFromEnv(env, "LEASE6_", 6)
		if l.Address == "" {
			l.Address = env["ADDR6_ADDRESS"]
		}
		l.Type, l.State = "registered", "registered"
		finish(&l)
		up(l, envCLTT(env, "LEASE6_"))
	}
	for _, e := range evs {
		if e.Lease.Server != "" {
			t.lastEvent[e.Lease.Server] = e.Kind + " " + e.Lease.Address + " at " + t.now().UTC().Format(time.RFC3339)
		}
	}
	if t.gen != gen {
		t.saveLocked()
	}
	moves := t.moves
	t.moves = nil
	t.mu.Unlock()
	for _, m := range moves {
		go t.check(m)
	}
	for _, e := range evs {
		if t.emit != nil {
			t.emit(e)
		}
	}
}

func leaseFromEnv(env map[string]string, p string, family int) Lease {
	l := Lease{Family: family, Address: env[p+"ADDRESS"], Type: "address", State: "bound"}
	l.MAC = strings.ToLower(env[p+"HWADDR"])
	l.ClientID = strings.ToLower(env[p+"CLIENT_ID"])
	l.DUID = strings.ToLower(env[p+"DUID"])
	l.Hostname = env[p+"HOSTNAME"]
	if n, err := strconv.ParseUint(env[p+"IAID"], 10, 32); err == nil {
		l.IAID = uint32(n)
	}
	if n, err := strconv.ParseUint(env[p+"SUBNET_ID"], 10, 32); err == nil {
		l.SubnetID = uint32(n)
	}
	l.Valid, _ = strconv.ParseInt(env[p+"VALID_LIFETIME"], 10, 64)
	l.Preferred, _ = strconv.ParseInt(env[p+"PREFERRED_LIFETIME"], 10, 64)
	if c, err := strconv.ParseInt(env[p+"CLTT"], 10, 64); err == nil && c > 0 {
		l.CLTT = time.Unix(c, 0).UTC()
	} else {
		l.CLTT = time.Now().UTC()
	}
	// A registration (RFC 9686) can come as an address lease: Kea's state for it, or the query that
	// made it, says what it is.
	if family == 6 && registration(env[p+"STATE"], env["QUERY6_TYPE"]) {
		l.Type, l.State = "registered", "registered"
	}
	if family == 6 && (env[p+"TYPE"] == "IA_PD" || env[p+"TYPE"] == "2") {
		l.Type = "prefix"
		if pl, err := strconv.Atoi(env[p+"PREFIX_LEN"]); err == nil {
			l.Address = netip.PrefixFrom(netip.MustParseAddr(orZero(l.Address)), pl).String()
		}
	}
	return l
}

// registration is whether a lease's state or the message that made it is RFC 9686's: Kea's
// state name or number for a registered lease, or ADDR-REG-INFORM (message type 36).
func registration(state, query string) bool {
	s, q := strings.ToLower(state), strings.ToUpper(query)
	return strings.Contains(s, "regist") || s == "4" || strings.Contains(q, "ADDR-REG") || q == "36"
}

func orZero(s string) string {
	if _, err := netip.ParseAddr(s); err != nil {
		return "::"
	}
	return s
}

// sync makes the table what Kea's store says, for a family: a backstop for a lost event, and how
// the core learns what Kea had when it starts. Router addresses and first-bound times are kept.
func (t *leaseTable) sync(family int, have []Lease) {
	r := t.beginSync(family)
	r.page(have)
	r.end()
}

// syncRead is a read of one family's store that arrives a page at a time (A-1359). The events that
// arrive between pages are applied as they come, and a lease one of them touched is left to it: a page
// read before the event would put the lease back as it was (a renewal undone, a release undone) and
// the end of the read would drop a lease the event added. The next resync reads those leases again.
type syncRead struct {
	t      *leaseTable
	family int
	seen   map[string]struct{}
}

// beginSync starts a paged read of a family's store. It must be ended.
func (t *leaseTable) beginSync(family int) *syncRead {
	t.mu.Lock()
	t.syncing++
	if t.touched == nil {
		t.touched = map[string]struct{}{}
	}
	t.mu.Unlock()
	return &syncRead{t: t, family: family, seen: map[string]struct{}{}}
}

// page takes the next leases Kea's store gave.
func (r *syncRead) page(have []Lease) {
	t := r.t
	t.mu.Lock()
	gen := t.gen
	var evs []Event
	// This page's own writes are not events: they don't mark a lease touched.
	t.inPage = true
	for _, l := range have {
		k := l.Key()
		r.seen[k] = struct{}{}
		if _, ev := t.touched[k]; ev {
			continue
		}
		if old, ok := t.leases[k]; ok && sameClient(old, l) && (live(old) || !live(l)) {
			l.Start, l.Renewals, l.Iface, l.Relay = old.Start, old.Renewals, firstNonEmpty(l.Iface, old.Iface), firstNonEmpty(l.Relay, old.Relay)
			l.Remote = firstNonEmpty(l.Remote, old.Remote)
			// A registration stays one: Kea's store can list it as a plain address lease, and the hook
			// said what it is.
			if old.Type == "registered" && l.Type == "address" {
				l.Type, l.State = old.Type, old.State
			}
			l.Router = firstNonEmpty(l.Router, old.Router)
			if l.Hostname == "" {
				l.Hostname = old.Hostname
			}
			if !l.CLTT.After(old.CLTT) {
				if !reflect.DeepEqual(old, l) {
					t.setLocked(l)
				}
				continue
			}
		}
		evs = append(evs, t.upsertLocked(l, false)...)
	}
	t.inPage = false
	if t.gen != gen {
		t.saveLocked()
	}
	t.mu.Unlock()
	for _, e := range evs {
		if t.emit != nil {
			t.emit(e)
		}
	}
}

// abort ends a read that failed without dropping anything.
func (r *syncRead) abort() {
	t := r.t
	t.mu.Lock()
	if t.syncing--; t.syncing == 0 {
		t.touched = nil
	}
	t.mu.Unlock()
}

// end drops what Kea no longer has: the leases of the family that no page named, except those an
// event added or changed during the read.
func (r *syncRead) end() {
	t := r.t
	t.mu.Lock()
	gen := t.gen
	var evs []Event
	for k, l := range t.leases {
		if _, ok := r.seen[k]; ok || l.Family != r.family {
			continue
		}
		if _, ev := t.touched[k]; ev {
			continue
		}
		reason := "expired"
		if !l.Expires().IsZero() && t.now().Before(l.Expires()) {
			reason = "removed"
		}
		evs = append(evs, t.removeLocked(r.family, l.Address, reason)...)
	}
	if t.syncing--; t.syncing == 0 {
		t.touched = nil
	}
	if t.gen != gen {
		t.saveLocked()
	}
	t.mu.Unlock()
	for _, e := range evs {
		if t.emit != nil {
			t.emit(e)
		}
	}
}

// keaState is Kea's lease state number in words.
func keaState(n int) string {
	switch n {
	case 0:
		return "bound"
	case 1:
		return "declined"
	case 2:
		return "expired"
	case 3:
		return "released"
	case 4:
		return "registered"
	}
	return "unknown"
}

// extended reads what Kea keeps in a lease's user context: its classes, and the relay's option
// 82 or relay information.
func extended(raw json.RawMessage) (classes []string, circuit, remote, relay string) {
	if len(raw) == 0 {
		return
	}
	var uc struct {
		ISC struct {
			Classes []string `json:"client-classes"`
			RAI     struct {
				Sub1   string `json:"sub-options"`
				Remote string `json:"remote-id"`
			} `json:"relay-agent-info"`
			Relays []struct {
				LinkAddr string            `json:"link"`
				Options  string            `json:"options"`
				Remote   string            `json:"remote-id"`
				Other    map[string]string `json:"-"`
			} `json:"relay-info"`
		} `json:"ISC"`
	}
	if json.Unmarshal(raw, &uc) != nil {
		return
	}
	classes = uc.ISC.Classes
	circuit, remote = dhcpsrv.CircuitFromSubOptions(uc.ISC.RAI.Sub1), uc.ISC.RAI.Remote
	if len(uc.ISC.Relays) > 0 {
		relay = uc.ISC.Relays[0].LinkAddr
		if remote == "" {
			remote = uc.ISC.Relays[0].Remote
		}
	}
	return
}

func fromKea4(k Lease4) Lease {
	l := Lease{Family: 4, Address: k.Address, Type: "address", MAC: strings.ToLower(k.HWAddress), ClientID: strings.ToLower(k.ClientID),
		Hostname: k.Hostname, SubnetID: k.SubnetID, Valid: k.ValidLft, CLTT: time.Unix(k.CLTT, 0).UTC(), State: keaState(k.State)}
	l.Classes, l.CircuitID, l.RemoteID, _ = extended(k.UserCtx)
	return l
}

func fromKea6(k Lease6) Lease {
	l := Lease{Family: 6, Address: k.Address, Type: "address", DUID: strings.ToLower(k.DUID), IAID: k.IAID, MAC: strings.ToLower(k.HWAddress),
		Hostname: k.Hostname, SubnetID: k.SubnetID, Valid: k.ValidLft, Preferred: k.PreferLft, CLTT: time.Unix(k.CLTT, 0).UTC(), State: keaState(k.State)}
	if k.Type == "IA_PD" {
		l.Type = "prefix"
		if a, err := netip.ParseAddr(k.Address); err == nil {
			l.Address = netip.PrefixFrom(a, k.PrefixLen).String()
		}
	}
	if l.State == "registered" {
		l.Type = "registered"
	}
	l.Classes, _, l.RemoteID, l.Relay = extended(k.UserCtx)
	return l
}

// moveCheck is a delegation whose messages came from a new source: the old router is probed, and the
// route moves only if it does not answer.
type moveCheck struct {
	key                 string
	oldRouter, oldIface string
	newRouter, newIface string
	newRemote           string
	duid                string
	iaid                uint32
}

// check probes the old router of a delegation that a message from a new source names (A-1357;
// IPv6 only, as delegation is). A router that is gone is replaced by the new source, at once, and the
// move is logged and published. One that answers means two hosts claim the client: the route stays and
// the lease's alarm names both addresses. A probe that could not be made fails closed, as an answer.
func (t *leaseTable) check(m moveCheck) {
	alive, err := t.probe(m.oldRouter, m.oldIface)
	t.mu.Lock()
	delete(t.probing, m.key)
	cur, ok := t.leases[m.key]
	if !ok || cur.Router != m.oldRouter || cur.Iface != m.oldIface || cur.DUID != m.duid || cur.IAID != m.iaid {
		t.mu.Unlock()
		return
	}
	if err != nil || alive {
		why := fmt.Sprintf("the router %s on %s still answers", m.oldRouter, firstNonEmpty(m.oldIface, "an unknown interface"))
		if err != nil {
			why = fmt.Sprintf("the router %s on %s could not be checked (%v)", m.oldRouter, firstNonEmpty(m.oldIface, "an unknown interface"), err)
		}
		cur.RouterNote = fmt.Sprintf("a message for this delegation came from %s on %s, but %s; two hosts claim this client, and the route stays with %s",
			firstNonEmpty(m.newRemote, m.newRouter), firstNonEmpty(m.newIface, "an unknown interface"), why, m.oldRouter)
		t.setLocked(cur)
		t.saveLocked()
		t.mu.Unlock()
		if t.warn != nil {
			t.warn("a delegated prefix's message came from a different source while its router still answers; route kept", "prefix", cur.Address,
				"established-router", m.oldRouter, "established-interface", m.oldIface, "source", m.newRouter, "interface", m.newIface, "error", err)
		}
		return
	}
	cur.Router, cur.Iface, cur.Remote, cur.RouterNote = m.newRouter, m.newIface, m.newRemote, ""
	t.setLocked(cur)
	t.bumpHistory(cur)
	t.saveLocked()
	t.mu.Unlock()
	if t.warn != nil {
		t.warn("a delegated prefix's router did not answer; the route moved to the source of the new message", "prefix", cur.Address,
			"old-router", m.oldRouter, "old-interface", m.oldIface, "router", m.newRouter, "interface", m.newIface)
	}
	if t.emit != nil {
		t.emit(Event{Kind: "dhcp.lease.changed", Reason: "router moved", Lease: cur})
	}
}

// hookCount reads a lease count from a hook's environment, held to what one message can carry: at
// most MaxHookLeases, and no more than the environment has entries, so a count of two billion makes
// no loop under the table's lock.
func hookCount(env map[string]string, name string) int {
	n, _ := strconv.Atoi(env[name])
	if n < 0 {
		return 0
	}
	if n > MaxHookLeases {
		n = MaxHookLeases
	}
	if n > len(env) {
		n = len(env)
	}
	return n
}

// generation is the count of changes to the table, which moves when any lease does.
func (t *leaseTable) generation() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.gen
}
