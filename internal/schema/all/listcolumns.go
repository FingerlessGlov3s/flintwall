package all

import "flintwall.org/flintwall/internal/schema"

// The columns a list shows until its user chooses, for the lists whose own fields, in the order the schema
// declares them, do not put the row's identity first (A-4881). The first column of every list is what names the
// row: a key, a view's key, or what this table says; TestEveryListLeadsWithWhatNamesTheRow holds them to it.
// A list with no entry here follows the engine's own rule: the key, then the short fields a row is told apart by.
var listColumns = map[string][]string{
	// A child list is told apart by its own name or address, ahead of the parent it hangs on.
	"/container/env":             {"name", "container", "value", "comment"},
	"/container/mount":           {"name", "container", "destination", "type", "comment"},
	"/firewall/alias-list/entry": {"address", "alias", "timeout", "comment"},
	"/firewall/port-map/entry":   {"external-port", "map", "protocol", "to-address", "to-port", "description"},
	"/interface/bridge/vlan":     {"vlan-ids", "bridge", "tagged", "untagged", "comment"},
	"/interface/wireguard/peer":  {"public-key", "name", "interface", "endpoint-address", "allowed-address", "status:last-handshake-age", "status:rx-rate", "status:tx-rate", "status:rate-history", "comment"},
	"/ip/dhcp-server/lease":      {"mac-address", "address", "server", "host-name", "client-id", "comment"},
	"/ipv6/dhcp-server/lease":    {"duid", "address", "server", "host-name", "mac-address", "comment"},
	"/ip/dns/view-server":        {"address", "view", "description", "comment"},
	"/queue/shaper":              {"interface", "direction", "bandwidth", "status:state", "status:sent-bytes", "comment"},
	"/routing/bgp/ao-key":        {"key-id", "peer", "send-id", "recv-id", "algorithm", "comment"},
	"/routing/ospf/auth-key":     {"key-id", "interface", "algorithm", "comment"},
	"/routing/ospf/interface":    {"interfaces", "area", "networks", "type", "cost", "status:state", "comment"},
	"/routing/rpki/roa":          {"prefix", "max-length", "as", "comment"},
	"/system/logging/rule":       {"topics", "severity", "action", "syslog-facility", "comment"},
	"/system/snmp/trap-target":   {"address", "port", "user", "inform", "comment"},
	"/system/trigger/action":     {"trigger", "type", "when", "comment"},
	"/system/trigger/condition":  {"trigger", "object", "field", "comment"},
	"/routing/filter":            {"chain", "action", "default-action", "jump-target", "status:used-by", "comment"},
	// What a person looks at a list for (A-5000): a port's link and the speed it really has, a user's last login and
	// whether anything is wrong, a certificate's state and end, an address's own network, an alias's both families,
	// an alarm's severity and sentence.
	"/interface/ethernet":  {"default-name", "name", "status:status", "status:rate", "status:full-duplex", "status:rx-rate", "status:tx-rate", "status:rate-history", "status:orig-mac-address"},
	"/system/user":         {"name", "group", "allowed-address", "status:last-logged-in", "status:totp", "status:failed-logins", "comment"},
	"/system/certificate":  {"name", "source", "common-name", "status:state", "status:invalid-after", "status:expires-after", "comment"},
	"/ip/address":          {"address", "interface", "status:effective-network", "status:owner", "status:present", "comment"},
	"/ipv6/address":        {"address", "interface", "status:effective-network", "status:owner", "status:present", "comment"},
	"/firewall/alias-list": {"name", "type", "family", "entries", "status:data-state", "status:count-v4", "status:count-v6", "comment"},
	"/system/health":       {"status:severity", "status:cause", "status:object", "status:since", "status:source", "status:acknowledged"},
	// A view of events or of a log is told apart by when it happened, not by its number.
}

// applyListColumns sets the table's columns on the objects that have none of their own.
func applyListColumns(objs []*schema.Object) {
	for _, o := range objs {
		if cols, ok := listColumns[o.Path]; ok && len(o.ListColumns) == 0 {
			o.ListColumns = cols
		}
	}
}
