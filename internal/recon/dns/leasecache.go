package dns

import (
	"os"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon/dhcpd"
)

// The registrar is a pure function of the config, the lease table and the neighbour table, and the
// time. Its answer is kept while none of them has moved: the same config, the lease table's
// generation, the neighbour table as it is now, and before the next moment time itself changes the
// answer (a lease running out) or leaseMaxAge, which covers the neighbour hold. A commit
// then reuses the pass's answer instead of computing it twice more.

// leaseMaxAge is the longest an answer is kept.
const leaseMaxAge = 30 * time.Second

type lfKey struct {
	e     any
	zones string
	gen   uint64
	nd    uint64
}

type leaseFileCache struct {
	mu     sync.Mutex
	ok     bool
	key    lfKey
	until  time.Time
	forgot bool
	lf     LeaseFile
	disk   diskKnown
}

// get returns the kept answer when it still holds at now. An answer made by a preview, which
// forgets nothing, does not stand for the registrar's own pass, which does.
func (c *leaseFileCache) get(key lfKey, now time.Time, forget bool) (LeaseFile, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.ok || c.key != key || !now.Before(c.until) || (forget && !c.forgot) {
		return LeaseFile{}, false
	}
	return c.lf, true
}

func (c *leaseFileCache) put(key lfKey, now time.Time, forget bool, change time.Time, lf LeaseFile) {
	until := now.Add(leaseMaxAge)
	if !change.IsZero() && change.Before(until) {
		until = change
	}
	c.mu.Lock()
	// running-state: a memo of the lease file, keyed by what it was worked out for
	c.ok, c.key, c.until, c.forgot, c.lf = true, key, until, forget, lf
	c.mu.Unlock()
}

func (c *leaseFileCache) clear() {
	c.mu.Lock()
	c.ok = false
	c.mu.Unlock()
}

// nextLeaseChange is the earliest moment after now that a lease the registrar named stops being live.
func nextLeaseChange(leases []dhcpd.Lease, now time.Time) time.Time {
	var next time.Time
	for _, l := range leases {
		if l.State != "bound" && l.State != "registered" {
			continue
		}
		if exp := l.Expires(); !exp.IsZero() && exp.After(now) && (next.IsZero() || exp.Before(next)) {
			next = exp
		}
	}
	return next
}

// neighDigest is a number for a neighbour table that does not depend on its order, and changes when
// an entry's address, MAC, interface or state does. How long ago a neighbour was confirmed is left
// out: it moves every second, and leaseMaxAge covers the hold.
func neighDigest(n []Neigh) uint64 {
	var d uint64
	for _, x := range n {
		h := uint64(14695981039346656037)
		mix := func(s string) {
			for i := 0; i < len(s); i++ {
				h = (h ^ uint64(s[i])) * 1099511628211
			}
			h = (h ^ 0xff) * 1099511628211
		}
		mix(x.Addr.String())
		mix(x.MAC)
		mix(x.Iface)
		h = (h ^ uint64(x.State)) * 1099511628211
		d += h
	}
	return d ^ uint64(len(n))<<56
}

// leaseOnDisk says whether the lease records file holds text. The file is read back only when it is
// not the one this process last wrote (or checked) at its size and time: a 12 MB file is not read
// every two seconds to learn what the stat says.
func (s *Subsystem) leaseOnDisk(text string) bool {
	path := s.o.LeaseFile()
	st, err := os.Stat(path)
	if err != nil {
		return false
	}
	s.lfc.mu.Lock()
	k := s.lfc.disk
	s.lfc.mu.Unlock()
	if k.ok && k.text == text && k.size == st.Size() && k.mtime.Equal(st.ModTime()) {
		return true
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != text {
		return false
	}
	s.lfc.mu.Lock()
	s.lfc.disk = diskKnown{ok: true, text: text, size: st.Size(), mtime: st.ModTime()}
	s.lfc.mu.Unlock()
	return true
}

type diskKnown struct {
	ok    bool
	text  string
	size  int64
	mtime time.Time
}
