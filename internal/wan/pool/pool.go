// Package pool is what an /ipv6/pool holds at a moment: a static prefix from config, or one a
// DHCPv6 client was delegated, with its lifetimes and the prefixes it replaced. Everything that
// takes a prefix from a pool reads this, so a new delegation moves each of them the same way,
// each to the same subnet-id in the new prefix (A-105), and what it replaced is deprecated
// rather than dropped (A-104).
package pool

import (
	"fmt"
	"math/big"
	"net/netip"
	"time"
)

// Pool is one pool's state.
type Pool struct {
	Name string `json:"name"`
	// Prefix is the whole pool. Invalid while a delegated pool has none.
	Prefix netip.Prefix `json:"prefix"`
	// Length is the size of each piece taken from it, /64 by default.
	Length  int  `json:"length"`
	Dynamic bool `json:"dynamic"`
	// FedBy names the client that feeds it, such as "/ipv6/dhcp-client on ppp0".
	FedBy string `json:"fed-by,omitempty"`
	// Preferred and Valid are when the delegation's lifetimes end, as the server last said. Zero
	// for a static pool, which never ends.
	Preferred time.Time `json:"preferred,omitzero"`
	Valid     time.Time `json:"valid,omitzero"`
	ChangedAt time.Time `json:"changed-at,omitzero"`
	// Previous are prefixes this pool held before, still within their valid lifetime, which
	// whatever advertised them deprecates until Until.
	Previous []Old `json:"previous,omitempty"`
	// Usable is false while the delegation can't be used to reach anything, as when its WAN has
	// no default route or its lease is rebinding: what's advertised from it then has a preferred
	// lifetime of 0 (the audit's two-delegations row).
	Usable bool `json:"usable"`
}

// Old is a prefix a pool no longer holds.
type Old struct {
	Prefix netip.Prefix `json:"prefix"`
	Until  time.Time    `json:"until"`
}

// Set is every pool by name.
type Set map[string]Pool

// Has reports whether the pool has a prefix now.
func (p Pool) Has() bool { return p.Prefix.IsValid() }

// Pieces is how many pieces of Length the pool holds, capped at 1<<32 for a reader that only
// needs to know whether a number fits.
func (p Pool) Pieces() uint64 {
	if !p.Has() || p.Length < p.Prefix.Bits() {
		return 0
	}
	n := p.Length - p.Prefix.Bits()
	if n >= 32 {
		return 1 << 32
	}
	return 1 << n
}

// Piece returns the id-th piece of Length, so 0x10 of a /48 at /64 is <prefix>:10::/64.
func (p Pool) Piece(id uint64) (netip.Prefix, error) {
	if !p.Has() {
		return netip.Prefix{}, fmt.Errorf("pool %s has no prefix yet", p.Name)
	}
	if p.Length < p.Prefix.Bits() || p.Length > 128 {
		return netip.Prefix{}, fmt.Errorf("pool %s: pieces of /%d don't fit a /%d", p.Name, p.Length, p.Prefix.Bits())
	}
	if id >= p.Pieces() {
		return netip.Prefix{}, fmt.Errorf("subnet-id %x is outside the /%d pool %s holds", id, p.Prefix.Bits(), p.Name)
	}
	return Nth(p.Prefix, p.Length, id), nil
}

// Nth is the id-th prefix of length l inside base.
func Nth(base netip.Prefix, l int, id uint64) netip.Prefix {
	b := base.Masked().Addr().As16()
	n := new(big.Int).SetBytes(b[:])
	off := new(big.Int).Lsh(new(big.Int).SetUint64(id), uint(128-l))
	n.Add(n, off)
	var out [16]byte
	n.FillBytes(out[:])
	return netip.PrefixFrom(netip.AddrFrom16(out), l)
}

// WithHost puts a host part into a prefix: the low bits of host below the prefix's length.
// ::1 in 2001:db8:0:10::/64 is 2001:db8:0:10::1.
func WithHost(p netip.Prefix, host netip.Addr) netip.Addr {
	a := p.Masked().Addr().As16()
	h := host.As16()
	bits := p.Bits()
	for i := 0; i < 16; i++ {
		lo := i * 8
		switch {
		case lo >= bits:
			a[i] = h[i]
		case lo+8 > bits:
			keep := byte(0xff) << (8 - (bits - lo))
			a[i] = a[i]&keep | h[i]&^keep
		}
	}
	return netip.AddrFrom16(a)
}

// Left is how long a deadline has from now, 0 once past, and -1 for none, which is forever.
func Left(deadline, now time.Time) time.Duration {
	if deadline.IsZero() {
		return -1
	}
	if d := deadline.Sub(now); d > 0 {
		return d
	}
	return 0
}
