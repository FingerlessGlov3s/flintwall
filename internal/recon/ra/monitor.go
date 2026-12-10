package ra

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/bounded"
)

// otherRouterTTL is how long a router heard once stays listed.
const otherRouterTTL = 10 * time.Minute

// The limits on what other routers' advertisements can make the monitor keep (A-2011): routers for
// one interface, and prefixes for one router. A segment has a handful; a flood from changing sources
// fills the limit and no more.
const (
	maxOtherRouters  = 16
	maxOtherPrefixes = 16
	// newKickEvery is the least time between the passes one interface's new routers ask for.
	newKickEvery = time.Second
)

// otherRouter is a router heard advertising on an interface this box advertises on.
type otherRouter struct {
	Addr     string
	Last     time.Time
	Lifetime int
	Prefixes []string
}

func (r otherRouter) describe(withTime bool) string {
	s := r.Addr
	if len(r.Prefixes) > 0 {
		s += " with " + strings.Join(r.Prefixes, ", ")
	} else {
		s += " with no prefixes"
	}
	s += fmt.Sprintf(", router lifetime %ds", r.Lifetime)
	if withTime {
		s += ", last heard " + r.Last.UTC().Format(time.RFC3339)
	}
	return s
}

// monitor samples the RA counters each second, for last-ra-sent, and keeps what the listener
// hears from other routers.
type monitor struct {
	mu     sync.Mutex
	on     []string
	sent   map[string]uint64
	sentAt map[string]time.Time
	dev    map[string]string // interface to the device radvd runs on, when that is another
	heard  map[string]map[string]otherRouter // interface, then router
	// onNew is told of a router not heard before, so its alarm needn't wait for the next pass.
	onNew func(iface string)
	// drops are the routers turned away at maxOtherRouters, and gate limits the passes asked for.
	drops bounded.Drops
	gate  bounded.Gate
}

// Dropped says, for status, how many routers were not kept, or "".
func (m *monitor) Dropped() string {
	return m.drops.Say("advertisements from further routers", fmt.Sprintf("at most %d routers for an interface", maxOtherRouters))
}

func newMonitor() *monitor {
	return &monitor{sent: map[string]uint64{}, sentAt: map[string]time.Time{}, heard: map[string]map[string]otherRouter{}}
}

func (m *monitor) advertising(on []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.on = append([]string(nil), on...)
}

// devices says which kernel device radvd runs on for an interface, where it is not the interface
// itself (the virtual MAC's macvlan): the kernel counts what is sent on that device.
func (m *monitor) devices(dev map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dev = dev
}

// deviceOf is the device advertisements of an interface leave by.
func (m *monitor) deviceOf(iface string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d := m.dev[iface]; d != "" {
		return d
	}
	return iface
}

func (m *monitor) isOn(iface string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Contains(m.on, iface)
}

// sample records a counter reading.
func (m *monitor) sample(iface string, out uint64, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if prev, ok := m.sent[iface]; ok && out > prev {
		m.sentAt[iface] = now
	}
	m.sent[iface] = out
}

func (m *monitor) lastSent(iface string) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sentAt[iface]
}

// hear records an RA from another router.
func (m *monitor) hear(iface string, r otherRouter) {
	m.mu.Lock()
	if m.heard[iface] == nil {
		m.heard[iface] = map[string]otherRouter{}
	}
	if len(r.Prefixes) > maxOtherPrefixes {
		r.Prefixes = r.Prefixes[:maxOtherPrefixes]
	}
	sort.Strings(r.Prefixes)
	_, known := m.heard[iface][r.Addr]
	if !known && !bounded.Room(m.heard[iface], r.Addr, maxOtherRouters, func(x otherRouter) bool { return r.Last.Sub(x.Last) > otherRouterTTL }) {
		m.drops.Add()
		m.mu.Unlock()
		return
	}
	m.heard[iface][r.Addr] = r
	onNew := m.onNew
	m.mu.Unlock()
	if !known && onNew != nil && m.gate.Allow(iface, r.Last, newKickEvery) {
		onNew(iface)
	}
}

// others lists what's been heard recently, on interfaces this box still advertises on.
func (m *monitor) others(now time.Time) map[string][]otherRouter {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string][]otherRouter{}
	for iface, rs := range m.heard {
		for addr, r := range rs {
			if now.Sub(r.Last) > otherRouterTTL {
				delete(rs, addr)
				continue
			}
			if slices.Contains(m.on, iface) {
				out[iface] = append(out[iface], r)
			}
		}
	}
	for _, rs := range out {
		sort.Slice(rs, func(i, j int) bool { return rs[i].Addr < rs[j].Addr })
	}
	return out
}
