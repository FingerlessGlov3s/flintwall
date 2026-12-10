package netdev

import (
	"cmp"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// routeEvents is what the route watcher knows about the routes the core cares about (A-990).
//
// A box that runs BIRD with a full table sees a route event every few milliseconds while a session
// converges or flaps, and each one used to lead to a full pass, which reads the whole kernel table
// several times. Most of those routes are nobody's business here: BIRD, a router advertisement or a
// DHCP client owns them, and nothing the core does depends on them unless they are a default route,
// or share a key with a route it has or wants. So an event for one of those is dropped before it
// reaches the watcher, and the periodic pass still covers whatever a drop could have missed.
type routeEvents struct {
	// managed is the keys of the routes in the running config and on record, as of the last Verify.
	// Nil until the first one: until the core has looked once, every event counts.
	managed atomic.Pointer[map[string]struct{}]
	// seq counts what could change what a pass reads: each event let through, a link or address
	// event, and each Apply. A read taken at one value is still true while it holds.
	seq atomic.Uint64
	// anySeq counts every route message the watcher saw, the ones the filter drops included, and
	// every restart of the subscription. A read of routes the filter would drop (a status read, the
	// route view) stands only while it holds. watching is whether the subscription is up: with
	// none, no event would say a read has gone stale, so none is kept.
	anySeq   atomic.Uint64
	watching atomic.Bool
	passed   atomic.Uint64
	dropped  atomic.Uint64
	// leanReads and fullReads count the route reads of each kind (A-1360), so a test can tell which
	// one a pass took.
	leanReads atomic.Uint64
	fullReads atomic.Uint64
}

// setManaged records the keys a route event is worth a pass for, besides the ones that always are.
func (e *routeEvents) setManaged(desired []RouteSpec, owned map[string]bool) {
	m := make(map[string]struct{}, len(desired)+len(owned))
	for i := range desired {
		m[desired[i].Key] = struct{}{}
	}
	for k := range owned {
		m[k] = struct{}{}
	}
	e.managed.Store(&m)
}

// verifiedRead is the routes actual a Verify took, which the Foreign and Alerts that follow it in the
// same pass use, rather than reading the whole kernel table again for each.
type verifiedRead struct {
	a   *RoutesActual
	at  time.Time
	seq uint64
}

// verifiedMaxAge bounds how long a Verify's read serves the Foreign and Alerts after it. They run
// right after it, in the same pass, so this is only the guard against a caller that doesn't.
const verifiedMaxAge = 2 * time.Second

// usable says whether the read still stands at seq, now, for a reader that may (lean) or may not
// take a lean read. A lean read serves only a pass's own readers: everyone else gets the whole table.
func (v *verifiedRead) usable(seq uint64, now time.Time, lean bool) bool {
	return v != nil && v.seq == seq && now.Sub(v.at) < verifiedMaxAge && (lean || !v.a.Lean)
}

// statusMaxAge bounds how long a status read of the routes stands with no event, as a guard against
// a lost one. A lost subscription also bumps anySeq when it restarts, so this is the second line.
const statusMaxAge = 30 * time.Second

// routeRead is a read of routes kept for the status readers and the route view, and what it was read
// at: the counts that say whether anything could have changed it since.
type routeRead struct {
	list   []KernelRoute
	at     time.Time
	seq    uint64
	anySeq uint64
	desire *RoutesDesired
}

// stands says whether the read is still true: no route message of any kind, no link or address
// event and no routes apply since, the same wanted routes, the subscription up, and not too old.
func (r *routeRead) stands(e *routeEvents, now time.Time, desire *RoutesDesired) bool {
	return r != nil && e.watching.Load() && r.seq == e.seq.Load() && r.anySeq == e.anySeq.Load() &&
		r.desire == desire && now.Sub(r.at) < statusMaxAge
}

// slotKey is a destination in a table, as a map key.
type slotKey struct {
	table uint32
	dst   netip.Prefix
}

// routeReadCache keeps the reads the status readers and the route view make, each under its own key,
// so what asks for one route, or one row's status, every second does not make the kernel dump its
// whole table every second. A read stands until an event says the
// routes changed. Reads are one at a time: a caller that waits takes what the one before read.
type routeReadCache struct {
	mu      sync.Mutex
	reads   map[any]*routeRead
	dumps   atomic.Uint64 // reads that went to the kernel, for the tests
	maxKeys int
}

// fetch returns the read for key, from the kernel by read if there is none that stands.
func (c *routeReadCache) fetch(e *routeEvents, key any, desire *RoutesDesired, read func() ([]KernelRoute, error)) ([]KernelRoute, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r := c.reads[key]; r.stands(e, time.Now(), desire) {
		return r.list, nil
	}
	// What the counts were before the read, so an event while it runs makes it stale at once.
	watching := e.watching.Load()
	r := &routeRead{at: time.Now(), seq: e.seq.Load(), anySeq: e.anySeq.Load(), desire: desire}
	list, err := read()
	if err != nil {
		delete(c.reads, key)
		return nil, err
	}
	c.dumps.Add(1)
	r.list = list
	if !watching {
		// Events this read missed can't be told from none, so it is kept for nobody.
		delete(c.reads, key)
		return list, nil
	}
	if c.reads == nil {
		c.reads = map[any]*routeRead{}
	}
	if max := cmp.Or(c.maxKeys, 64); len(c.reads) >= max {
		clear(c.reads) // a read per destination asked about; the few that are asked again come back
	}
	c.reads[key] = r
	return list, nil
}

// viewFamilies is the IP families a route view query's destination can be in: its own, as the other
// has none of it, or both with no destination.
func viewFamilies(q routeViewQuery) []int {
	switch {
	case q.fam != 0:
		return []int{q.fam}
	case q.dst.IsValid() && q.dst.Addr().Is4():
		return []int{4}
	case q.dst.IsValid():
		return []int{6}
	}
	return []int{4, 6}
}

// routeViewQuery is what a route view was asked for: a destination, in a table, or everything, of one family
// (/ip/route lists IPv4's, /ipv6/route IPv6's). A table name that no table has is none: nothing matches, as is a
// destination of the other family.
type routeViewQuery struct {
	dst   netip.Prefix // invalid: any destination
	table uint32       // 0: any table
	fam   int          // 4 or 6; 0: both, for a reader inside netdev
	none  bool
}

// wants says the query lists routes to dst by their family.
func (q routeViewQuery) wants(dst netip.Prefix) bool {
	return q.fam == 0 || (q.fam == 4) == dst.Addr().Is4()
}

func (q routeViewQuery) narrow() bool { return q.dst.IsValid() }
