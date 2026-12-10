package dhcpd

import (
	"context"
	"net/netip"
	"time"
)

// SetHA joins the servers to a pair (A-393). replicate is told of each lease change, for the runtime
// stream; the HA side sends it only while this box is active. seed gives the leases the peer sent,
// for a family, which are written into Kea as it starts, so a standby that takes over knows every
// client its peer had. Either may be nil.
func (s *Subsystem) SetHA(replicate func(Event), seed func(family int) []Lease) {
	s.mu.Lock()
	s.replicate, s.seedFrom = replicate, seed
	s.mu.Unlock()
}

// seedKea writes the peer's leases into a Kea that has just started, before anything else is asked
// of it: first into the core's table, which keeps each delegation's router, so its route goes in at
// once (A-393), then into Kea with lease4-add or lease6-add. Kea serves from the moment its socket
// answers, so a client that asks in the milliseconds between can be offered an address the peer
// leased: Kea's own conflict checks are what cover that window (A-651). A lease Kea already has is
// left as Kea has it. Expired leases, other families and registrations aren't written: a
// registration is the host's to send again.
func (s *Subsystem) seedKea(ctx context.Context, family int, ctl Control) (added, failed int) {
	s.mu.Lock()
	seed := s.seedFrom
	s.mu.Unlock()
	if seed == nil {
		return 0, 0
	}
	now := time.Now()
	var ls []Lease
	for _, l := range seed(family) {
		if l.Family != family || l.State != "bound" || l.Type != "address" && l.Type != "prefix" {
			continue
		}
		if e := l.Expires(); !e.IsZero() && !e.After(now) {
			continue
		}
		ls = append(ls, l)
	}
	if len(ls) == 0 {
		return 0, 0
	}
	s.leases.adopt(ls)
	for _, l := range ls {
		var err error
		if family == 4 {
			err = ctl.AddLease4(ctx, toKea4(l))
		} else {
			err = ctl.AddLease6(ctx, toKea6(l))
		}
		if err != nil {
			failed++
			s.o.Log.Info("ha: a replicated lease wasn't written into Kea", "family", family, "address", l.Address, "err", err)
			continue
		}
		added++
	}
	s.o.Log.Info("ha: the peer's leases written into Kea", "family", family, "added", added, "not-added", failed)
	return added, failed
}

func expireOf(l Lease) int64 {
	if e := l.Expires(); !e.IsZero() {
		return e.Unix()
	}
	return 0
}

func toKea4(l Lease) Lease4 {
	return Lease4{Address: l.Address, HWAddress: l.MAC, ClientID: l.ClientID, Hostname: l.Hostname, SubnetID: l.SubnetID,
		ValidLft: l.Valid, Expire: expireOf(l)}
}

func toKea6(l Lease) Lease6 {
	k := Lease6{Address: l.Address, Type: "IA_NA", DUID: l.DUID, IAID: l.IAID, HWAddress: l.MAC, Hostname: l.Hostname,
		SubnetID: l.SubnetID, PreferLft: l.Preferred, ValidLft: l.Valid, Expire: expireOf(l)}
	if l.Type == "prefix" {
		if p, err := netip.ParsePrefix(l.Address); err == nil {
			k.Address, k.PrefixLen, k.Type = p.Addr().String(), p.Bits(), "IA_PD"
		}
	}
	return k
}

// adopt takes leases from elsewhere into the table, as a store resync would, without removing any:
// a lease already held for the same client with a later CLTT stays as it is.
func (t *leaseTable) adopt(ls []Lease) {
	t.mu.Lock()
	var evs []Event
	for _, l := range ls {
		if old, ok := t.leases[l.Key()]; ok && sameClient(old, l) && !l.CLTT.After(old.CLTT) {
			continue
		}
		evs = append(evs, t.upsertLocked(l, false)...)
	}
	t.saveLocked()
	t.mu.Unlock()
	for _, e := range evs {
		if t.emit != nil {
			t.emit(e)
		}
	}
}
