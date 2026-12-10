package dns

import (
	"encoding/json"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// neighTracker remembers when each address was first seen in the neighbour table for a MAC, so an
// address is registered only once a host has kept it for the hold time (A-305). An address gone
// from the table for longer than the hold is forgotten, and starts again if it comes back.
type neighTracker struct {
	mu   sync.Mutex
	file string
	m    map[string]*neighSeen
	dirt bool
}

type neighSeen struct {
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

func newNeighTracker(file string) *neighTracker {
	t := &neighTracker{file: file, m: map[string]*neighSeen{}}
	if file != "" {
		if b, err := os.ReadFile(file); err == nil {
			json.Unmarshal(b, &t.m)
		}
	}
	return t
}

func neighKey(mac, addr string) string { return strings.ToLower(mac) + "|" + addr }

// view is a copy that never reaches the file, for a preview.
func (t *neighTracker) view() *neighTracker {
	t.mu.Lock()
	defer t.mu.Unlock()
	v := &neighTracker{m: make(map[string]*neighSeen, len(t.m))}
	for k, s := range t.m {
		c := *s
		v.m[k] = &c
	}
	return v
}

// observe takes the table as it is now.
func (t *neighTracker) observe(table []Neigh, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, n := range table {
		k := neighKey(n.MAC, n.Addr.String())
		if s, ok := t.m[k]; ok {
			if now.After(s.Last) {
				s.Last = now
			}
			continue
		}
		t.m[k] = &neighSeen{First: now, Last: now}
		t.dirt = true
	}
	t.capLocked()
	t.save()
}

// neighPerMAC is the most addresses remembered for one MAC: four times the most that can be registered
// (neighbour-aaaa-max is at most 64), so a host that changes its address every pass cannot grow the table or
// the file for the length of the hold.
const neighPerMAC = 256

// capLocked keeps each MAC's newest neighPerMAC addresses: those seen most recently, and of those the
// longest-held, which are the ones eligible prefers.
func (t *neighTracker) capLocked() {
	byMAC := map[string][]string{}
	for k := range t.m {
		mac, _, _ := strings.Cut(k, "|")
		byMAC[mac] = append(byMAC[mac], k)
	}
	for _, keys := range byMAC {
		if len(keys) <= neighPerMAC {
			continue
		}
		sort.Slice(keys, func(i, j int) bool {
			a, b := t.m[keys[i]], t.m[keys[j]]
			if !a.Last.Equal(b.Last) {
				return a.Last.After(b.Last)
			}
			if !a.First.Equal(b.First) {
				return a.First.Before(b.First)
			}
			return keys[i] < keys[j]
		})
		for _, k := range keys[neighPerMAC:] {
			delete(t.m, k)
		}
		t.dirt = true
	}
}

// forget drops what has been gone for longer than hold.
func (t *neighTracker) forget(now time.Time, hold time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, s := range t.m {
		if now.Sub(s.Last) > hold {
			delete(t.m, k)
			t.dirt = true
		}
	}
	t.save()
}

func (t *neighTracker) save() {
	if !t.dirt || t.file == "" {
		return
	}
	t.dirt = false
	if b, err := json.Marshal(t.m); err == nil {
		writeAtomic(t.file, b)
	}
}

// eligible are a MAC's addresses held for the hold time and in the table now (present, by
// neighKey), the longest-held first, at most max. Addresses in skip are named another way and
// take no place under the cap.
func (t *neighTracker) eligible(mac string, now time.Time, hold time.Duration, max int, present map[string]bool, skip map[netip.Addr]bool) []netip.Addr {
	t.mu.Lock()
	defer t.mu.Unlock()
	type cand struct {
		a     netip.Addr
		first time.Time
	}
	var cs []cand
	prefix := strings.ToLower(mac) + "|"
	for k, s := range t.m {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		a, err := netip.ParseAddr(strings.TrimPrefix(k, prefix))
		if err != nil || now.Sub(s.First) < hold {
			continue
		}
		if !present[k] || skip[a] {
			continue
		}
		cs = append(cs, cand{a, s.First})
	}
	sort.Slice(cs, func(i, j int) bool {
		if !cs[i].first.Equal(cs[j].first) {
			return cs[i].first.Before(cs[j].first)
		}
		return cs[i].a.Less(cs[j].a)
	})
	if len(cs) > max {
		cs = cs[:max]
	}
	out := make([]netip.Addr, len(cs))
	for i, c := range cs {
		out[i] = c.a
	}
	return out
}
