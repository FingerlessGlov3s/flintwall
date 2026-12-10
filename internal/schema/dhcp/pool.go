// Package dhcp declares the DHCP clients of both families, their histories, and the IPv6
// prefix pools a delegation feeds (services.md).
package dhcp

import (
	"fmt"
	"net/netip"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

const (
	live    = schema.Live
	restart = schema.Restart
	general = "General"
)

func f(name string, t schema.Type, def any, imp schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Default: def, Impact: imp, Group: group, Help: help}
}

func req(name string, t schema.Type, imp schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Required: true, Impact: imp, Group: group, Help: help}
}

// watchable are the status fields a trigger's condition can watch (settings/triggers.md).
var watchable = map[string]bool{"status": true, "state": true, "renew-failures": true}

func st(name string, t schema.Type, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: t, Help: help, Watchable: watchable[name]}
}

func act(name, help string) schema.Action { return schema.Action{Name: name, Help: help} }

var (
	anyStr   = schema.String(256)
	longStr  = schema.String(1 << 16)
	counter  = schema.Int(0, 1<<62)
	yesNo    = schema.Bool
	lifeLeft = schema.String(64)
)

// PoolPath is /ipv6/pool's path.
const PoolPath = "/ipv6/pool"

// Pool is a named IPv6 prefix, static or delegated.
var Pool = schema.Object{
	Path: PoolPath, Title: "IPv6 pools", Kind: schema.Collection, Key: "name",
	Help:     "A named IPv6 prefix: static, or fed by a DHCPv6 client's delegation. Addresses, advertised prefixes and NPTv6 take pieces of it by subnet-id, and follow it when it changes.",
	Validate: validatePool,
	Fields: []schema.Field{
		req("name", schema.Label, live, general, "Also what <interface>@<pool> names."),
		f("prefix", schema.PrefixType{Family: "ipv6"}, nil, live, general, "A static prefix. Empty when a DHCPv6 client feeds the pool. generate-ula fills it with a ULA /48."),
		f("prefix-length", schema.Int(1, 128), 64, live, general, "The length of each piece taken from the pool, such as 64 for a LAN."),
	},
	Status: []schema.StatusField{
		st("actual-prefix", schema.Prefix, "The prefix now. Empty while a delegated pool has none."),
		st("valid-lifetime", schema.Timespan("s").OrUnlimited(), "What's left of the delegation's valid lifetime, or forever for a static pool."),
		st("preferred-lifetime", schema.Timespan("s").OrUnlimited(), "What's left of its preferred lifetime."),
		st("dynamic", yesNo, "Fed by a client."),
		st("allocations", schema.List(anyStr, 4096), "Each piece taken, its subnet-id, and what holds it, or why it waits."),
		st("fed-by", anyStr, "The client that feeds the pool."),
		st("changed-at", schema.Time, "When the prefix last changed."),
		st("previous-prefix", schema.List(anyStr, 64), "Prefixes it held before, while they're still being deprecated, and until when."),
		st("state", schema.Enum("static", "delegated", "waiting-for-delegation", "delegation-unusable"), "Where the prefix comes from now."),
	},
	Actions: []schema.Action{
		schema.Action{Name: "generate-ula", Help: "Fills prefix with a ULA /48 from a random global id, as RFC 4193 says, in the candidate.", Scope: schema.ScopeRow},
	},
}

func validatePool(c *schema.RowCheck) {
	name := c.Row.Get("name").Str()
	length := int(c.Get("prefix-length").Int())
	var mine netip.Prefix
	if s := c.Row.Get("prefix").Str(); s != "" {
		p, err := netip.ParsePrefix(s)
		switch {
		case err != nil || !p.Addr().Is6() || p.Addr().Is4In6():
			c.Error("E-POOL-1", "prefix", "ipv6", "a pool's prefix is IPv6")
			return
		case length < p.Bits():
			c.Error("E-POOL-1", "prefix-length", "shorter-than-prefix", fmt.Sprintf("pieces of /%d can't be taken from a /%d", length, p.Bits()))
		}
		mine = p.Masked()
		for _, o := range c.Config.Rows(PoolPath) {
			if o.ID == c.Row.ID {
				continue
			}
			op, err := netip.ParsePrefix(o.Get("prefix").Str())
			if err == nil && op.Masked().Overlaps(mine) {
				c.Error("E-POOL-2", "prefix", "overlap", fmt.Sprintf("overlaps pool %s, %s", o.Get("name").Str(), op))
			}
		}
	}
	feeders := 0
	for _, d := range c.Config.Rows(DHCP6ClientPath) {
		if d.Get("pool-name").Str() == name {
			feeders++
		}
	}
	switch {
	case feeders > 0 && mine.IsValid():
		c.Error("E-POOL-4", "prefix", "fed-and-static", "a DHCPv6 client feeds this pool, so it can't have a prefix of its own as well")
	case feeders > 1:
		c.Error("E-POOL-4", "name", "two-feeders", fmt.Sprintf("%d DHCPv6 clients feed this pool, and one prefix can only come from one", feeders))
	case feeders == 0 && !mine.IsValid():
		c.Warn("W-POOL-1", "prefix", "nothing-feeds-it", "no prefix, and no /ipv6/dhcp-client has pool-name "+name+", so what takes from it waits")
	}
	// subnet-ids: two addresses on one, and one outside a static pool.
	used := map[string]string{}
	for _, a := range ipfam.Addresses(c.Config) {
		if a.Get("from-pool").Str() != name {
			continue
		}
		sid := a.Get("subnet-id").Str()
		if sid == "" || sid == "auto" {
			continue
		}
		key := strings.ToLower(strings.TrimLeft(sid, "0"))
		if other, dup := used[key]; dup && other != a.Get("interface").Str() {
			c.Error("E-POOL-3", "name", "subnet-id-taken-twice", fmt.Sprintf("subnet-id %s is taken by addresses on %s and %s", sid, other, a.Get("interface").Str()))
		}
		used[key] = a.Get("interface").Str()
		if mine.IsValid() && length >= mine.Bits() {
			if n, ok := ParseSubnetID(sid); ok && (length-mine.Bits() < 64 && n >= uint64(1)<<(length-mine.Bits())) {
				c.Error("E-POOL-3", "prefix-length", "subnet-id-outside", fmt.Sprintf("subnet-id %s on %s is outside this /%d, which has %d pieces of /%d", sid, a.Get("interface").Str(), mine.Bits(), uint64(1)<<(length-mine.Bits()), length))
			}
		}
	}
}

// ParseSubnetID reads a subnet-id's hex.
func ParseSubnetID(s string) (uint64, bool) {
	var n uint64
	if s == "" || len(s) > 16 {
		return 0, false
	}
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= '0' && r <= '9':
			n = n<<4 | uint64(r-'0')
		case r >= 'a' && r <= 'f':
			n = n<<4 | uint64(r-'a'+10)
		default:
			return 0, false
		}
	}
	return n, true
}

// AddressPath is /ipv6/address, which takes pieces of pools (A-5212).
const AddressPath = "/ipv6/address"

// Address4Path is /ip/address, where a DHCPv4 client's lease goes.
const Address4Path = "/ip/address"

// DHCP6ClientPath is /ipv6/dhcp-client, which feeds pools.
const DHCP6ClientPath = "/ipv6/dhcp-client"

// Objects returns this package's objects.
func Objects() []*schema.Object {
	return []*schema.Object{&Pool, &DHCP4Client, &LeaseHistory, &DHCP6Client, &PrefixHistory}
}
