package wan

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/wan/pool"
)

// AddressPath is /ipv6/address, the only table whose rows take pieces of pools (A-5212).
const AddressPath = "/ipv6/address"

// Piece is what one /ip/address row takes from a pool.
type Piece struct {
	Row      string
	Iface    string
	Pool     string
	SubnetID uint64
	// Auto says the subnet-id came from the identity store.
	Auto bool
	// Prefix is the piece now, and Addr the address in it: the piece with the row's host part.
	// Both invalid while it waits.
	Prefix netip.Prefix
	Addr   netip.Prefix
	// Waiting says why there's no piece now, such as "subnet-id outside prefix".
	Waiting string
	// Old are the same subnet-id's pieces of prefixes the pool held before, still to be deprecated.
	Old []pool.Old
	// Usable is the pool's: false while its delegation can't reach anything.
	Usable bool
	// Preferred and Valid are the pool's deadlines, zero for a static pool.
	Preferred, Valid time.Time
}

// Pieces works out every /ip/address row's piece, in row order. Pure.
func Pieces(c *schema.Config, ids map[schema.PoolName]map[string]uint32, pools pool.Set) []Piece {
	if c == nil {
		return nil
	}
	var out []Piece
	for _, r := range ipfam.Addresses(c) {
		name := r.Get("from-pool").Str()
		if name == "" {
			continue
		}
		pc := Piece{Row: r.ID, Iface: r.Get("interface").Str(), Pool: name}
		host, err := netip.ParsePrefix(r.Get("address").Str())
		if err != nil || !host.Addr().Is6() {
			pc.Waiting = "address isn't an IPv6 host part"
			out = append(out, pc)
			continue
		}
		if sid := r.Get("subnet-id").Str(); sid != "" && sid != "auto" {
			n, ok := parseHex(sid)
			if !ok {
				pc.Waiting = "subnet-id isn't hex"
				out = append(out, pc)
				continue
			}
			pc.SubnetID = n
		} else if n, ok := ids[schema.PoolSubnetID][r.ID]; ok {
			pc.SubnetID, pc.Auto = uint64(n), true
		} else {
			pc.Waiting = "no subnet-id picked yet"
			out = append(out, pc)
			continue
		}
		p, ok := pools[name]
		switch {
		case !ok:
			pc.Waiting = "no such pool"
		case !p.Has():
			pc.Waiting = "pool has no prefix"
		case host.Bits() != p.Length:
			pc.Waiting = fmt.Sprintf("address is a /%d and the pool's pieces are /%d", host.Bits(), p.Length)
		default:
			pc.Usable, pc.Preferred, pc.Valid = p.Usable, p.Preferred, p.Valid
			piece, err := p.Piece(pc.SubnetID)
			if err != nil {
				pc.Waiting = "subnet-id outside prefix"
			} else {
				pc.Prefix = piece
				pc.Addr = netip.PrefixFrom(pool.WithHost(piece, host.Addr()), piece.Bits())
			}
			for _, old := range p.Previous {
				op := pool.Pool{Name: name, Prefix: old.Prefix, Length: p.Length}
				if piece, err := op.Piece(pc.SubnetID); err == nil && piece != pc.Prefix {
					pc.Old = append(pc.Old, pool.Old{Prefix: piece, Until: old.Until})
				}
			}
		}
		out = append(out, pc)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Row < out[j].Row })
	// An auto subnet-id that another row of the pool already has, by hand or by number, waits:
	// two networks on one /64 would be worse, and moving it would break the rule that it's kept.
	taken := map[string]string{}
	for _, pc := range out {
		if !pc.Auto && pc.Waiting == "" {
			taken[fmt.Sprintf("%s/%x", pc.Pool, pc.SubnetID)] = pc.Row
		}
	}
	for i := range out {
		pc := &out[i]
		if !pc.Auto || pc.Waiting != "" {
			continue
		}
		k := fmt.Sprintf("%s/%x", pc.Pool, pc.SubnetID)
		if other, ok := taken[k]; ok && other != pc.Row {
			pc.Waiting, pc.Prefix, pc.Addr, pc.Old = "subnet-id taken by "+AddressPath+" "+other, netip.Prefix{}, netip.Prefix{}, nil
			continue
		}
		taken[k] = pc.Row
	}
	return out
}

func rowAddress(c *schema.Config, id string) string {
	if r, ok := c.Row(AddressPath, id); ok {
		return r.Get("address").Str()
	}
	return ""
}

// SubnetIDsNeeded lists the address rows that want a subnet-id picked for them.
func SubnetIDsNeeded(c *schema.Config) []string {
	var out []string
	if c == nil {
		return nil
	}
	for _, r := range ipfam.Addresses(c) {
		if r.Get("from-pool").Str() == "" {
			continue
		}
		if sid := r.Get("subnet-id").Str(); sid == "" || sid == "auto" {
			out = append(out, r.ID)
		}
	}
	return out
}

func parseHex(s string) (uint64, bool) {
	var n uint64
	if s == "" || len(s) > 16 {
		return 0, false
	}
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			n = n<<4 | uint64(r-'0')
		case r >= 'a' && r <= 'f':
			n = n<<4 | uint64(r-'a'+10)
		case r >= 'A' && r <= 'F':
			n = n<<4 | uint64(r-'A'+10)
		default:
			return 0, false
		}
	}
	return n, true
}

// PoolOwner is the owner named on a value the pools put in the layer.
func PoolOwner(name string) string { return "ipv6-pool:" + name }

// PiecesContributor puts each address's piece into the layer: the row's address becomes the
// one in its pool's prefix now. A row whose piece waits gets nothing, and whatever applies
// addresses sees a from-pool row whose address isn't dynamic, and holds it back.
type PiecesContributor struct{}

// Contribute implements Contributor.
func (PiecesContributor) Contribute(b *Build) {
	pieces := Pieces(b.Config, b.IDs, b.Pools)
	for _, pc := range pieces {
		if pc.Addr.IsValid() {
			b.Set(AddressPath, pc.Row, PoolOwner(pc.Pool), "address", pc.Addr.String())
		}
		// The same subnet-id in a prefix the pool held before stays on the interface, deprecated,
		// while it's still valid: the LAN's hosts still have addresses in it (A-104), and replies
		// to them, such as L-14's unreachable, have to reach them on their link.
		host, err := netip.ParsePrefix(rowAddress(b.Config, pc.Row))
		if err != nil {
			continue
		}
		for _, old := range pc.Old {
			left := int64(old.Until.Sub(b.Now) / time.Second)
			if left <= 0 {
				continue
			}
			b.Row(AddressPath, oldRowID(pc.Row, old.Prefix), PoolOwner(pc.Pool), map[string]any{
				"address": netip.PrefixFrom(pool.WithHost(old.Prefix, host.Addr()), old.Prefix.Bits()).String(), "interface": pc.Iface,
				"preferred-lifetime": 0, "valid-lifetime": left, "no-dad": true,
				// Router advertisements deprecate it from the pool's own record of what it replaced.
				"advertise": "no"})
		}
	}
	natPools(b, pieces)
	// A route's pref-src of <interface>@<pool> becomes that address while there is one (A-106).
	for _, r := range ipfam.Routes(b.Config) {
		v := r.Get("pref-src").Str()
		if !strings.Contains(v, "@") {
			continue
		}
		if a, ok := ResolveAtPool(pieces, v); ok {
			b.Set(ipfam.RoutePathOf(r), r.ID, PoolOwner(v[strings.Index(v, "@")+1:]), "pref-src", a)
		}
	}
}

// natPools puts an nptv6 row's pools' prefixes in for inside-prefix and outside-prefix (A-108,
// A-173): a pool's name is its whole prefix, and <interface>@<pool> that interface's piece of it.
// One with no prefix now gets nothing, and the row isn't compiled until it has.
func natPools(b *Build, pieces []Piece) {
	for _, r := range b.Config.Rows(NATPath) {
		if r.Get("action").Str() != "nptv6" {
			continue
		}
		for _, side := range []string{"inside", "outside"} {
			ref := r.Get(side + "-pool").Str()
			if ref == "" {
				continue
			}
			if p, ok := PoolPrefix(b.Pools, pieces, ref); ok {
				b.Set(NATPath, r.ID, PoolOwner(ref[strings.LastIndex(ref, "@")+1:]), side+"-prefix", p.String())
			}
		}
	}
}

// NATPath is /firewall/nat.
const NATPath = "/firewall/nat"

// PoolPrefix is what a pool reference names now: a pool's whole prefix, or for <interface>@<pool>
// the piece it gives that interface.
func PoolPrefix(pools pool.Set, pieces []Piece, ref string) (netip.Prefix, bool) {
	i := strings.LastIndex(ref, "@")
	if i < 0 {
		p, ok := pools[ref]
		return p.Prefix, ok && p.Has()
	}
	iface, name := ref[:i], ref[i+1:]
	for _, pc := range pieces {
		if pc.Iface == iface && pc.Pool == name && pc.Prefix.IsValid() {
			return pc.Prefix, true
		}
	}
	return netip.Prefix{}, false
}

// RoutePath is /ipv6/route, the only table whose pref-src takes an interface's address from a pool (A-5217).
const RoutePath = "/ipv6/route"

// ResolveAtPool turns <interface>@<pool> into that interface's one address from that pool now,
// for any setting that takes the form (A-106, A-107).
func ResolveAtPool(pieces []Piece, v string) (string, bool) {
	i := strings.LastIndex(v, "@")
	if i <= 0 {
		return "", false
	}
	iface, name := v[:i], v[i+1:]
	found := ""
	for _, pc := range pieces {
		if pc.Iface == iface && pc.Pool == name && pc.Addr.IsValid() {
			if found != "" {
				return "", false // more than one: validation refuses it, and nothing is guessed
			}
			found = pc.Addr.Addr().String()
		}
	}
	return found, found != ""
}

// oldRowID is the id of the deprecated-address row for a prefix the pool held before. It comes from
// the prefix, never from its place in the list, so when an older prefix expires the rest keep their
// rows instead of being removed and added again. The address is in full, without colons, so
// two prefixes never share an id.
func oldRowID(row string, p netip.Prefix) string {
	p = p.Masked()
	return fmt.Sprintf("pool-old-%s-%s-%d", row, strings.ReplaceAll(p.Addr().StringExpanded(), ":", ""), p.Bits())
}
