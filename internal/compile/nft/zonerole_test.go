package nft

import (
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// roleRows are LAN, WAN with role=wan, and MGMT, a management port's zone with the role and
// management field given (nil leaves each unset), with a rule from WAN to LAN and one from MGMT to
// LAN, so each pair has a chain.
func roleRows(role string, mgmt []string) map[string][]map[string]any {
	rows := rule(
		map[string]any{"from": "WAN", "to": "LAN", "protocol": []string{"tcp"}, "dst-port": []string{"80"}, "name": "web-in"},
		map[string]any{"from": "MGMT", "to": "LAN", "name": "mgmt-out"},
	)
	z := append(wanZones(true), map[string]any{"name": "MGMT", "interfaces": []string{"mgmt0"}})
	if role != "" {
		z[2]["role"] = role
	}
	if mgmt != nil {
		z[2]["management"] = mgmt
	}
	rows[fw.ZonePath] = z
	return rows
}

// A-839: a zone with role=management and no management field lets ssh and web reach the box (and api once it is on),
// on both families (a line with no family match covers both), and not snmp. The controls: the same
// zone with the role internal or left at the default lets nothing in, and an empty management list,
// or one naming ssh alone, overrides the default.
func TestManagementRoleOpensTheAdminServices(t *testing.T) {
	ssh, web := "tcp dport 22 ", "tcp dport 443 "
	text := chain(t, compile(t, roleRows("management", nil)), "pair_MGMT.self")
	has(t, text, ssh)
	has(t, text, web)
	// api is off until it is enabled (A-1530), so the role names it and opens nothing.
	hasNot(t, text, "management:api")
	hasNot(t, text, "udp dport 161")
	hasNot(t, text, "meta nfproto")
	for _, role := range []string{"", "internal", "vpn", "wan"} {
		text := compile(t, roleRows(role, nil)).Text()
		hasNot(t, text, ssh)
		hasNot(t, text, web)
	}
	none := compile(t, roleRows("management", []string{})).Text()
	hasNot(t, none, ssh)
	hasNot(t, none, web)
	only := chain(t, compile(t, roleRows("management", []string{"ssh"})), "pair_MGMT.self")
	has(t, only, ssh)
	hasNot(t, only, web)
}

// A-839: a management port's pairs have no per-source default, its pair to the box included, while
// the WAN pair beside it has both (the positive control).
func TestManagementRoleHasNoSourceDefaults(t *testing.T) {
	o := compile(t, roleRows("management", nil))
	for _, p := range []string{"pair_MGMT.self", "pair_MGMT.LAN"} {
		text := chain(t, o, p)
		hasNot(t, text, "ct count")
		hasNot(t, text, "limit rate over")
	}
	wan := chain(t, o, "pair_WAN.LAN")
	has(t, wan, "ct count over 1024")
	has(t, wan, "limit rate over")
}
