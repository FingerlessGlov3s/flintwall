package firewall

import (
	"slices"

	"flintwall.org/flintwall/internal/schema"
)

// A list of rules says what each row matches and does at a glance: its addresses, aliases, ports and
// interfaces gathered into a source and a destination cell, its protocol, ports, services and ICMP types into a
// service cell, and each field still a column of its own in the chooser for whoever wants it apart (A-4542). A
// list shows these by default in place of the fields one by one (A-4545), and reject-with only where the action
// rejects (A-4544).

var (
	sourceFields  = []string{"src-address", "src-alias", "src-address-type", "src-port", "in-interface", "src-mac-address"}
	destFields    = []string{"dst-address", "dst-alias", "dst-address-type", "orig-dst-address", "dst-interface", "out-interface"}
	serviceFields = []string{"protocol", "dst-port", "dst-service", "src-service", "icmp-type"}
	// What else a row matches: state, marks, flags, sizes, time and limits.
	otherFields = []string{"connection-state", "connection-nat-state", "tcp-flags", "tcp-mss", "dscp", "packet-mark", "connection-mark", "routing-mark", "packet-size", "connection-bytes", "connection-direction", "time", "limit", "dst-limit", "connection-limit"}
)

func matchColumns(source, dest []string, other ...string) []schema.MergedColumn {
	if other == nil {
		other = otherFields
	}
	return []schema.MergedColumn{
		{Name: "source", Help: "Where the traffic comes from: its addresses, aliases, ports and interface.", Fields: source},
		{Name: "destination", Help: "Where the traffic goes: its addresses, aliases and interface.", Fields: dest},
		{Name: "service", Help: "What the traffic is: its protocol, destination ports, services and ICMP types.", Fields: serviceFields},
		{Name: "match", Help: "What else the row matches: connection state, marks, TCP flags, sizes, time and limits.", Fields: other},
	}
}

func init() {
	Rule.Merged = matchColumns(sourceFields, destFields)
	Rule.ListColumns = []string{"name", "from", "to", "action", "merged:service", "merged:source", "merged:destination", "status:effective-family", "status:packets", "status:last-hit", "comment"}

	natSource := append(append([]string{}, sourceFields...), "in-zone")
	natDest := append(append([]string{}, destFields...), "out-zone")
	// A NAT row has no connection-direction: it sees only a connection's first packet (A-4762).
	natOther := slices.DeleteFunc(slices.Clone(otherFields), func(f string) bool { return f == "connection-direction" })
	NAT.Merged = append(matchColumns(natSource, natDest, natOther...),
		schema.MergedColumn{Name: "translation", Help: "What the row translates to: its addresses and ports, or its NPTv6 prefixes.", Fields: []string{"to-addresses", "to-ports", "inside-prefix", "outside-prefix", "inside-pool", "outside-pool"}})
	NAT.ListColumns = []string{"name", "action", "merged:source", "merged:destination", "merged:service", "merged:translation", "family", "status:packets", "status:last-hit", "comment"}

	mangleSource := append(append([]string{}, sourceFields...), "in-zone")
	mangleDest := append(append([]string{}, destFields...), "out-zone")
	Mangle.Merged = append(matchColumns(mangleSource, mangleDest),
		schema.MergedColumn{Name: "change", Help: "What the row sets: a mark, a tin, DSCP, TTL, hop limit or MSS.", Fields: []string{"new-packet-mark", "new-connection-mark", "new-routing-mark", "new-tin", "new-dscp", "new-ttl", "new-hop-limit", "new-mss", "clamp-interface"}})
	Mangle.ListColumns = []string{"name", "chain", "action", "merged:change", "merged:source", "merged:destination", "merged:service", "status:packets", "status:last-hit", "comment"}

	Policy.ListColumns = []string{"from", "to", "default-action", "tracking", "status:rule-count", "status:packets", "status:default-hits", "status:default-last-hit", "comment"}

	// Logging is closed on a rule's and a NAT row's form, with a one-line summary, until something in it is set
	// or, for a rule, it is in a stateless pair: a stateful pair's connections are already in History (A-4768).
	schema.CollapseGroup(&Rule, "Logging", schema.OpenWhen{Field: "stateless", Is: []any{true}})
	schema.CollapseGroup(&NAT, "Logging")

	// reject-with does something only where the row rejects: elsewhere a form hides it and a list leaves it blank,
	// though a row that has one is still taken, as it always was.
	schema.ShowWhenIs(&Rule, "action", []any{"reject"}, "reject-with")
	schema.ShowWhenIs(&Policy, "default-action", []any{"reject"}, "reject-with")
}
