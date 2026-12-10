package routing

import "flintwall.org/flintwall/internal/schema"

// The route and rule lists' default columns, and a routing rule's matches in one cell, each field still a
// column of its own to choose (A-4542, A-4545).
func init() {
	for _, o := range []*schema.Object{&Route4, &Route6} {
		o.ListColumns = []string{"dst-address", "gateway", "type", "distance", "routing-table", "status:active", "status:immediate-interface", "comment"}
	}
	Rule.Merged = []schema.MergedColumn{{Name: "match", Help: "What the rule matches: addresses, interfaces, marks, ports, protocol and user.",
		Fields: []string{"src-address", "dst-address", "interface", "oif", "routing-mark", "fwmark", "ip-protocol", "dst-port", "src-port", "dst-service", "src-service", "uid-range", "tos", "dscp"}}}
	Rule.ListColumns = []string{"action", "table", "merged:match", "family", "status:installed", "comment"}
}
