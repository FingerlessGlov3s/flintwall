// Package ipfam is the one place that knows where each family's addresses, neighbours and IP settings are
// (A-5211, A-5226). Everything that wants an interface's addresses or neighbours of both families reads them
// through here, so the tables can be split by family without each reader learning the paths. It imports only
// the schema, so any package may use it.
package ipfam

import (
	"net/netip"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// The tables, by family.
const (
	Address4    = "/ip/address"
	Address6    = "/ipv6/address"
	Neighbor4   = "/ip/neighbor"
	Neighbor6   = "/ipv6/neighbor"
	Settings4   = "/ip/settings"
	Settings6   = "/ipv6/settings"
	SettingsIf4 = "/ip/settings/interface"
	SettingsIf6 = "/ipv6/settings/interface"
	Route4      = "/ip/route"
	Route6      = "/ipv6/route"
)

// RoutePaths are the static route tables, IPv4's first (A-5217, schema version 8).
var RoutePaths = []string{Route4, Route6}

// IsRoutePath says p is one of the route tables.
func IsRoutePath(p string) bool { return contains(RoutePaths, p) }

// Routes are the configured static route rows of both families, in the order rows have (position, then id), the
// order the mixed table of before the split gave them.
func Routes(c *schema.Config) []schema.Row { return rows(c, RoutePaths) }

// EffRoutes are the effective route rows of both families: configured, and those DHCP, PPP, router
// advertisements and addons publish.
func EffRoutes(e *schema.Effective) []schema.EffRow { return effRows(e, RoutePaths) }

// RoutePathOf is the table a configured route row is in, by its destination.
func RoutePathOf(r schema.Row) string { return RoutePathFor(r.Get("dst-address").Str()) }

// RoutePathFor is the table a route to this destination belongs in: IPv6's when it is IPv6.
func RoutePathFor(dst string) string {
	if isV6(dst) {
		return Route6
	}
	return Route4
}

// AddressPaths are the address tables, IPv4's first.
var AddressPaths = []string{Address4, Address6}

// NeighborPaths are the static neighbour tables, IPv4's first.
var NeighborPaths = []string{Neighbor4, Neighbor6}

// IsAddressPath says p is one of the address tables.
func IsAddressPath(p string) bool { return contains(AddressPaths, p) }

// IsNeighborPath says p is one of the neighbour tables.
func IsNeighborPath(p string) bool { return contains(NeighborPaths, p) }

func contains(list []string, p string) bool {
	for _, x := range list {
		if x == p {
			return true
		}
	}
	return false
}

// Addresses are the configured address rows of both families, in the order rows have (position, then id), across
// both tables: the order the mixed table of before the split gave them, as the split kept every row's id (A-5211).
func Addresses(c *schema.Config) []schema.Row { return rows(c, AddressPaths) }

// Neighbors are the configured static neighbour rows of both families.
func Neighbors(c *schema.Config) []schema.Row { return rows(c, NeighborPaths) }

func rows(c *schema.Config, paths []string) []schema.Row {
	if c == nil {
		return nil
	}
	var out []schema.Row
	for _, p := range paths {
		out = append(out, c.Rows(p)...)
	}
	slices.SortStableFunc(out, func(a, b schema.Row) int { return order(a.Pos, a.ID, b.Pos, b.ID) })
	return out
}

// order is the order rows are in: position, then id.
func order(pa, ia, pb, ib string) int {
	if c := strings.Compare(pa, pb); c != 0 {
		return c
	}
	return strings.Compare(ia, ib)
}

// EffAddresses are the effective address rows of both families: configured and published.
func EffAddresses(e *schema.Effective) []schema.EffRow { return effRows(e, AddressPaths) }

// EffNeighbors are the effective static neighbour rows of both families.
func EffNeighbors(e *schema.Effective) []schema.EffRow { return effRows(e, NeighborPaths) }

func effRows(e *schema.Effective, paths []string) []schema.EffRow {
	if e == nil || e.Registry == nil {
		return nil
	}
	var out []schema.EffRow
	for _, p := range paths {
		if e.Registry.Object(p) == nil {
			continue // a registry made for a test, without this table
		}
		out = append(out, e.Rows(p)...)
	}
	slices.SortStableFunc(out, func(a, b schema.EffRow) int { return order(a.Pos, a.ID, b.Pos, b.ID) })
	return out
}

// HasAddresses says the registry has an address table, as a test's own registry may not.
func HasAddresses(reg *schema.Registry) bool {
	if reg == nil {
		return false
	}
	for _, p := range AddressPaths {
		if reg.Object(p) != nil {
			return true
		}
	}
	return false
}

// AddressPathFor is the table an address or prefix of this text belongs in: IPv6's when it has a colon.
func AddressPathFor(value string) string {
	if isV6(value) {
		return AddressPaths[len(AddressPaths)-1]
	}
	return Address4
}

// NeighborPathFor is the table a neighbour of this address belongs in.
func NeighborPathFor(value string) string {
	if isV6(value) {
		return NeighborPaths[len(NeighborPaths)-1]
	}
	return Neighbor4
}

func isV6(value string) bool {
	if p, err := netip.ParsePrefix(value); err == nil {
		return p.Addr().Is6()
	}
	if a, err := netip.ParseAddr(value); err == nil {
		return a.Is6()
	}
	return strings.Contains(value, ":")
}

// SettingsIfPaths are the per-interface settings tables, IPv4's first.
var SettingsIfPaths = []string{SettingsIf4, SettingsIf6}

// SettingsIfRows are the configured per-interface settings rows of both families, IPv4's table then IPv6's, for
// a reader that wants something both tables have, such as routed-prefix (A-5216).
func SettingsIfRows(c *schema.Config) []schema.Row {
	if c == nil {
		return nil
	}
	var out []schema.Row
	for _, p := range SettingsIfPaths {
		out = append(out, c.Rows(p)...)
	}
	return out
}

// EffSettingsIfRows are the effective per-interface settings rows of both families, IPv4's table then IPv6's.
func EffSettingsIfRows(e *schema.Effective) []schema.EffRow {
	if e == nil || e.Registry == nil {
		return nil
	}
	var out []schema.EffRow
	for _, p := range SettingsIfPaths {
		if e.Registry.Object(p) != nil {
			out = append(out, e.Rows(p)...)
		}
	}
	return out
}
