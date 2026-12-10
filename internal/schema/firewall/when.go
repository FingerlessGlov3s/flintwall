package firewall

import (
	"slices"

	"flintwall.org/flintwall/internal/schema"
)

// A conditional field says what it needs as data: the alias type decides which of its settings mean
// anything, and the protocol decides which matches a rule can have. A setting where it does not apply
// is refused, and a form shows only the ones that do.
func init() {
	feed := []any{"url-import", "url-refresh"}
	schema.WhenIs(&Alias, "type", feed, "url", "url-auth", "allow-http", "format", "max-entries", "max-shrink", "min-prefix-v4", "min-prefix-v6")
	schema.WhenIs(&Alias, "type", []any{"url-refresh"}, "refresh-interval")
	schema.WhenIs(&Alias, "type", []any{"geoip"}, "geoip-country", "geoip-continent")
	schema.WhenIs(&Alias, "type", []any{"bgp-asn"}, "asn", "asn-source")
	schema.WhenIs(&Alias, "type", []any{"dynamic-ipv6-host"}, "interface", "include-ula", "include-deprecated")
	schema.WhenIs(&Alias, "type", []any{"nested"}, "members")
	schema.WhenIs(&Alias, "type", []any{"host", "network", "dynamic-ipv6-host"}, "entries")
}

func init() {
	// A timeout state of the other protocol is refused, which nft would anyway.
	for _, st := range TimeoutStates {
		schema.WhenIs(&CTTimeout, "protocol", []any{st.Proto}, st.Field)
	}
}

// What applies to which family and action, as data a form reads (A-4500): a field or a value of an enum that
// cannot apply to the row's family or action is not offered, and says why. The Own conditions are those the
// object's Validate already refuses with a code of its own (validateNAT, validateMangle, checkRule); the rest
// are refused by the general check (E-WHEN).
func init() {
	// A match that exists for one family narrows the row to it; on a row of the other family alone it can
	// never match, which for a drop or reject is a deny that silently never happens, so it is refused.
	for _, o := range []*schema.Object{&Rule, &NAT, &Mangle} {
		schema.WhenIsNot(o, "family", []any{"ipv6"}, "ttl", "ipv4-options", "realm")
		schema.WhenIsNot(o, "family", []any{"ipv4"}, "hop-limit", "flow-label", "ip-header")
	}

	// NAT: each action's own fields (validateNAT, validateNPT).
	npt := []any{"nptv6"}
	schema.WhenIsOwn(&NAT, "action", npt, "inside-prefix", "outside-prefix", "inside-pool", "outside-pool", "proxy-ndp", "proxy-ndp-hold", "proxy-ndp-max", "proxy-ndp-addresses")
	schema.WhenIsOwn(&NAT, "proxy-ndp", []any{true}, "proxy-ndp-hold", "proxy-ndp-max", "proxy-ndp-addresses")
	schema.WhenIsOwn(&NAT, "action", []any{"source-nat", "dest-nat", "netmap"}, "to-addresses")
	schema.WhenIsOwn(&NAT, "action", []any{"dest-nat"}, "hairpin", "port-map")
	schema.WhenIsOwn(&NAT, "family", []any{"ipv4"}, "port-map")
	schema.WhenIsOwn(&NAT, "action", []any{"dest-nat", "redirect"}, "companion-accept")
	schema.WhenIsNotOwn(&NAT, "action", []any{"no-nat", "nptv6"}, "to-ports")
	schema.WhenIsNotOwn(&NAT, "action", []any{"dest-nat", "redirect"}, "out-interface", "out-zone")
	// nptv6 translates everything between its prefixes: every field outside nptFields is refused on it.
	given := map[string]bool{"to-addresses": true, "hairpin": true, "port-map": true, "companion-accept": true, "to-ports": true}
	var notNPT []string
	for _, f := range NAT.Fields {
		if !slices.Contains(nptFields, f.Name) && !given[f.Name] {
			notNPT = append(notNPT, f.Name)
		}
	}
	schema.WhenIsNotOwn(&NAT, "action", npt, notNPT...)
	// The actions and families that go together (E-FW-49, E-FW-19).
	schema.OptionWhenIsOwn(&NAT, "action", "family", []any{"ipv6"}, "nptv6")
	schema.OptionWhenIsNotOwn(&NAT, "action", "family", []any{"both"}, "source-nat", "dest-nat", "redirect", "netmap")
	schema.OptionWhenIsOwn(&NAT, "family", "action", []any{"masquerade", "no-nat"}, "both")
	schema.OptionWhenIsNotOwn(&NAT, "family", "action", npt, "ipv4")

	// The ICMP types that start a connection on IPv4 only are offered on a row of that family alone.
	schema.OptionWhenIsOwn(&NAT, "icmp-type", "family", []any{"ipv4"}, "timestamp-request", "info-request", "address-mask-request")

	// Mangle: the value each action sets (validateMangle), and TTL for IPv4, hop limit for IPv6 (E-FW-22).
	for action, field := range map[string]string{"mark-packet": "new-packet-mark", "mark-connection": "new-connection-mark", "mark-routing": "new-routing-mark", "mark-tin": "new-tin",
		"change-dscp": "new-dscp", "change-ttl": "new-ttl", "change-hop-limit": "new-hop-limit"} {
		schema.WhenIsOwn(&Mangle, "action", []any{action}, field)
	}
	schema.WhenIsOwn(&Mangle, "action", []any{"change-mss"}, "new-mss", "clamp-interface")
	schema.OptionWhenIsNotOwn(&Mangle, "action", "family", []any{"ipv6"}, "change-ttl")
	schema.OptionWhenIsNotOwn(&Mangle, "action", "family", []any{"ipv4"}, "change-hop-limit")
	schema.OptionWhenIsNotOwn(&Mangle, "family", "action", []any{"change-ttl"}, "ipv6")
	schema.OptionWhenIsNotOwn(&Mangle, "family", "action", []any{"change-hop-limit"}, "ipv4")

	// A rule's TCP reset answers TCP alone (E-FW-15).
	schema.OptionWhenIsOwn(&Rule, "reject-with", "protocol", []any{[]any{"tcp"}}, "tcp-reset")
}

// Where a match can be true, as far as the row itself says (A-4760, reach.go): a match the place the row
// compiles into can never see is not offered there, and says why.
func init() {
	self := []any{"self"}
	// A rule from the box: no input interface, no link-layer header, and every packet is host.
	schema.WhenIsNotOwn(&Rule, "from", self, "in-interface", "src-mac-address", "packet-type")
	// A rule to the box: no output interface, and nothing is source-translated before local delivery.
	schema.WhenIsNotOwn(&Rule, "to", self, "out-interface")
	schema.OptionWhenIsNotOwn(&Rule, "connection-nat-state", "to", self, "srcnat")
	// Only the box's own traffic has a local socket (E-FW-15).
	schema.WhenIsOwn(&Rule, "from", self, "owner-user")
	// A track= rule and a stage=raw drop compile at raw priority, where conntrack hasn't run (E-FW-09).
	schema.WhenIsOwn(&Rule, "track", []any{"default"}, statefulFields...)
	schema.WhenIsOwn(&Rule, "stage", []any{"forward"}, statefulFields...)
	schema.WhenIsOwn(&Rule, "track", []any{"default"}, "out-interface", "packet-mark", "routing-mark")
	schema.WhenIsOwn(&Rule, "stage", []any{"forward"}, "packet-mark", "routing-mark")

	// NAT: a destination-side row runs in prerouting, where no packet has a local socket or a translation.
	dest := []any{"dest-nat", "redirect"}
	schema.WhenIsNotOwn(&NAT, "action", dest, "owner-user", "connection-nat-state")

	// Mangle: what each chain's packets can't have (E-FW-15, E-FW-17, E-FW-23, E-FW-96).
	schema.WhenIsNotOwn(&Mangle, "chain", []any{"raw-prerouting"}, fieldsOf(&Mangle, statefulFields)...)
	schema.WhenIsNotOwn(&Mangle, "chain", []any{"raw-prerouting", "prerouting", "forward"}, "owner-user")
	schema.WhenIsNotOwn(&Mangle, "chain", []any{"output"}, "src-mac-address", "packet-type", "in-interface", "in-zone")
	schema.WhenIsNotOwn(&Mangle, "chain", []any{"raw-prerouting", "prerouting", "input"}, "out-interface", "out-zone")
}

// fieldsOf is the names the object has, of those given.
func fieldsOf(o *schema.Object, names []string) []string {
	var out []string
	for _, n := range names {
		if o.Field(n) != nil {
			out = append(out, n)
		}
	}
	return out
}
