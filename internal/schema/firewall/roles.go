package firewall

import (
	"slices"

	"flintwall.org/flintwall/internal/schema"
)

// A zone's role says what it is, for the checks and defaults that need to know (A-720, A-839). A
// role is here only where something behaves differently because of it.
const (
	// RoleInternal is the default: the inside.
	RoleInternal = "internal"
	// RoleWAN is an internet-facing zone: no addon listens on it (E-ADDON-1), and its pairs have a
	// per-source connection limit and rate by default (A-821, A-835).
	RoleWAN = "wan"
	// RoleVPN is a tunnel's zone. LLDP is off on ports whose zones are all wan or vpn.
	RoleVPN = "vpn"
	// RoleManagement is an out-of-band management port: ssh, web and api reach it unless its
	// management field says otherwise, and a WAN zone reaching it is W-FW-68.
	RoleManagement = "management"
)

// DefaultManagement is what a zone with role=management reaches when its management field is unset:
// the box's admin services, not snmp, which needs a user of its own anyway (A-839).
var DefaultManagement = []string{"ssh", "web", "api"}

// zoneRow is a zone's row as config or the effective view holds it.
type zoneRow interface{ Get(string) schema.Value }

// RoleOf is a zone's role, internal when unset.
func RoleOf(z zoneRow) string {
	if r := z.Get("role").Str(); r != "" {
		return r
	}
	return RoleInternal
}

// ZoneRole is an enabled zone's role, internal when unset, or "" for no such enabled zone.
func ZoneRole(c *schema.Config, zone string) string {
	return zoneRoles(c)[zone]
}

type zoneRolesKey struct{}

// zoneRoles is each enabled zone's role, the first enabled row of a name, once per config: a pair's source
// limit and rate ask for it, for each of the Z^2 pairs (A-4548). Shared: never change it.
func zoneRoles(c *schema.Config) map[string]string {
	return schema.Derived(c, zoneRolesKey{}, func(c *schema.Config) map[string]string {
		out := map[string]string{}
		for _, r := range c.Rows(ZonePath) {
			if n := r.Get("name").Str(); !r.Get("disabled").Bool() {
				if _, dup := out[n]; !dup {
					out[n] = RoleOf(r)
				}
			}
		}
		return out
	})
}

// ZoneManagement is the management services a zone reaches: its management field when set, an empty
// list included, and otherwise DefaultManagement on a zone with role=management and nothing on any
// other. Everything that opens, serves or reports management reads it here, so the default can't
// open the port in one place and be missing in another.
func ZoneManagement(z zoneRow) []string {
	if v := z.Get("management"); !v.IsZero() {
		var out []string
		for _, it := range v.Items() {
			out = append(out, it.Str())
		}
		return out
	}
	if RoleOf(z) == RoleManagement {
		return slices.Clone(DefaultManagement)
	}
	return nil
}

// ZoneManages says whether a zone reaches a management service.
func ZoneManages(z zoneRow, service string) bool {
	return slices.Contains(ZoneManagement(z), service)
}
