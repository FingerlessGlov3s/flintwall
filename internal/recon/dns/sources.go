package dns

import (
	"encoding/json"
	"net/netip"
	"os"
	"sync"
)

// sourceTracker remembers the MAC the kernel's neighbour table showed for the source address of
// each DHCPv6 lease and RFC 9686 registration (A-531), by lease key, so a lease keeps its name
// after the kernel lets the entry go. The MAC is the host's link-layer address, where a DUID is
// only what the client says. Kept in sources.json in the DNS directory, across restarts of the core.
type sourceTracker struct {
	mu   sync.Mutex
	file string
	m    map[string]srcSeen
	dirt bool
}

type srcSeen struct {
	Remote string `json:"remote"`
	MAC    string `json:"mac"`
}

func newSourceTracker(file string) *sourceTracker {
	t := &sourceTracker{file: file, m: map[string]srcSeen{}}
	if file != "" {
		if b, err := os.ReadFile(file); err == nil {
			json.Unmarshal(b, &t.m)
		}
	}
	return t
}

// neighMACs is the neighbour table's MAC for each address it resolves, any interface.
func neighMACs(table []Neigh) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	for _, n := range table {
		if n.MAC != "" && n.State&(nudIncomplete|nudFailed) == 0 {
			out[n.Addr.WithZone("")] = n.MAC
		}
	}
	return out
}

// mac is the link-layer source of a lease that came from remote: the table's MAC for it now, or
// the one seen before for the same lease and source. ok is false when neither is known.
func (t *sourceTracker) mac(key, remote string, table map[netip.Addr]string) (string, bool) {
	if t == nil || remote == "" {
		return "", false
	}
	a, err := netip.ParseAddr(remote)
	if err != nil {
		return "", false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if m, ok := table[a.WithZone("")]; ok {
		if s := t.m[key]; s.Remote != remote || s.MAC != m {
			t.m[key] = srcSeen{Remote: remote, MAC: m}
			t.dirt = true
		}
		return m, true
	}
	if s, ok := t.m[key]; ok && s.Remote == remote {
		return s.MAC, true
	}
	return "", false
}

// keep forgets the leases not in live, and writes the file if anything changed.
func (t *sourceTracker) keep(live map[string]bool) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for k := range t.m {
		if !live[k] {
			delete(t.m, k)
			t.dirt = true
		}
	}
	if t.dirt && t.file != "" {
		if b, err := json.Marshal(t.m); err == nil && writeAtomic(t.file, b) == nil {
			t.dirt = false
		}
	}
}
