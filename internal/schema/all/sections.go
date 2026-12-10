package all

import (
	"fmt"
	"slices"
	"sort"

	"flintwall.org/flintwall/internal/schema"
)

// The web UI shows an object's groups as sections of its General tab (A-3496), in an order, with the
// rarely changed fields behind "Show advanced". That data is one table, here, applied to the object
// declarations as the registry is built, so the schema packages' own files stay about what each
// setting is (A-3480). A path, field or group in the table that no object has fails the build.
//
// Group order, for an object with many groups: its identity and on/off first, then what a new user
// must set (addresses, peers, the link), then behaviour, then timers and limits, then compatibility
// and debugging last. Objects not listed show their groups in the order they were declared.
//
// Advanced: a field is advanced when nearly every box keeps its default and it is a protocol timer, a
// buffer or queue size, a kernel tuning knob or a compatibility or interoperability switch. The rest of
// the objects come with the windows that need them, by the same rule.

var groupOrder = map[string][]string{
	"/system/service/ssh":      {"General", "Authentication", "Algorithms", "Limits", "Timers", "Penalties"},
	"/interface/ethernet":      {"General", "Link", "MTU", "Offload", "Queues", "Coalescing", "CPU", "Energy"},
	"/interface/bond":          {"General", "LACP", "Balancing", "Failover", "Monitoring"},
	"/interface/vxlan":         {"General", "Segment", "Outer header", "Forwarding", "Firewall"},
	"/ip/settings":             {"IP", "Filtering", "Multipath", "ICMP", "Neighbours", "Fragments", "Sockets", "TCP", "MTU", "VRF", "Marks"},
	"/ipv6/settings":           {"IP", "Filtering", "Multipath", "ICMP", "Neighbours", "Fragments", "Flow label", "Extension headers"},
	"/ip/settings/interface":   {"General", "Routing", "Filtering", "ARP"},
	"/ipv6/settings/interface": {"General", "Routing"},
	"/routing/check":           {"General", "Path", "TCP", "DNS", "HTTP", "Thresholds", "Timing"},
	"/routing/bird":            {"General", "Threads", "BFD", "Restarts", "Watchdog"},
	"/routing/bgp/template":    bgpGroups,
	"/routing/bgp/peer":        bgpGroups,
	"/ip/dhcp-client":          {"General", "Servers", "Identity", "Routes", "Options", "Authentication", "Timers"},
	"/interface/pppoe-client": {"General", "Authentication", "IPv4", "IPv6", "MTU", "Session", "Discovery", "Keepalive",
		"Reconnect", "Multilink", "LCP", "IPCP", "IPv6CP", "Compression"},
	"/interface/l2tp-client": {"General", "Authentication", "Underlay", "Tunnel", "IPv4", "IPv6", "MTU", "Session", "Keepalive",
		"Reconnect", "Multilink", "LCP", "IPCP", "IPv6CP", "Compression"},
	"/ipv6/nd":                   {"General", "Flags", "Router", "DNS", "Routes", "NAT64", "Timers", "Delivery"},
	"/ip/dns":                    {"General", "Transport", "Encrypted", "Cache", "DNSSEC", "Hardening", "Rebinding", "Lease names", "Limits", "Logging", "Custom"},
	"/ip/dhcp-server/settings":   {"Leases", "Clients", "Performance", "Sockets", "Statistics", "Logging", "Forensic log", "Compatibility"},
	"/ipv6/dhcp-server":          {"General", "Delegation", "Options", "Clients", "Lifetimes", "Limits"},
	"/ipv6/dhcp-server/settings": {"Leases", "Server identity", "Performance", "Statistics", "Logging", "Forensic log"},
	"/container":                 {"General", "Process", "Network", "Storage", "Isolation", "Limits", "Lifecycle", "Health", "Logging", "Updates"},
	"/system/ha/vrrp":            {"General", "Unicast", "Virtual MAC", "Tracking", "Events", "GARP"},
	"/firewall/rule":             {"General", "Source", "Destination", "More matches", "Logging"},
	// A new tunnel opens on its tunnel, then its firewall settings (A-4985).
	"/interface/gre":       {"General", "Tunnel", "Firewall"},
	"/interface/ipip":      {"General", "Tunnel", "Firewall"},
	"/interface/sit":       {"General", "Tunnel", "6rd", "Firewall"},
	"/interface/wireguard": {"General", "Tunnel", "Firewall"},
	// The identity, the switch and the comment come first, in one section, wherever the object's own sections put them (A-4987).
	"/system/backup/target":  {"General", "SFTP", "S3"},
	"/system/notification":   {"General", "Server", "Filter"},
	"/system/logging/action": {"General", "Logging"},
	"/system/logging/rule":   {"General", "Logging"},
}

// fold moves every field of a group into another group of the same object (or into a group of a new name, when
// several groups are folded into it), so no form carries a section for one field: a header, a chevron and a card
// for one control (A-4986). Moved fields follow the target's own, in the order they were declared. The key is the
// object's path, then the group that goes, then the group it joins. A group that has no field is an error, as in
// the other tables.
var fold = map[string]map[string]string{
	"/container/mount":           {"tmpfs": "General"},
	"/container/settings":        {"Component": "Storage"},
	"/firewall/settings":         {"Offload": "Forwarding", "Implicit rows": "Forwarding"},
	"/interface/bond":            {"MTU": "General"},
	"/interface/bridge":          {"MTU": "General"},
	"/interface/ethernet":        {"Wake": "Energy", "Driver": "Offload"},
	"/interface/gre":             {"MTU": "General"},
	"/interface/ipip":            {"MTU": "General"},
	"/interface/l2tp-client":     {"DNS": "IPv4", "Firewall": "MTU"},
	"/interface/loopback":        {"MTU": "General"},
	"/interface/pppoe-client":    {"DNS": "IPv4", "Firewall": "MTU"},
	"/interface/sit":             {"MTU": "General"},
	"/interface/usb-tether":      {"MTU": "General", "Queues": "General"},
	"/interface/veth":            {"MTU": "General"},
	"/interface/vlan":            {"MTU": "General", "Registration": "Binding"},
	"/interface/vxlan":           {"MTU": "General"},
	"/interface/wireguard":       {"MTU": "General"},
	"/ip/dhcp-server":            {"Limits": "Clients"},
	"/ip/dhcp-server/lease":      {"DNS names": "General"},
	"/ip/dhcp-server/network":    {"Limits": "General"},
	"/ip/dhcp-server/settings":   {"Other servers": "Clients"},
	"/ip/dns":                    {"Blocklists": "Hardening"},
	"/ip/settings/interface":     {"Addresses": "General", "DNS": "General"},
	"/ipv6/settings/interface":   {"DNS": "General", "Filtering": "Routing", "Neighbours": "General"},
	"/ipv6/settings":             {"Marks": "IP", "Sockets": "IP"},
	"/ipv6/dhcp-server":          {"DNS names": "General"},
	"/ipv6/dhcp-server/lease":    {"DNS names": "General", "Options": "General"},
	"/ipv6/dhcp-server/settings": {"Compatibility": "Performance"},
	"/queue/shaper":              {"Classify": "General", "Ingress": "General"},
	"/routing/bird":              {"RPKI": "General"},
	"/routing/check":             {"Routes": "Path"},
	"/routing/ospf/interface":    {"BFD": "Timers"},
	"/system/backup/target":      {"Target": "General"},
	"/system/console":            {"Display": "General"},
	"/system/disk":               {"Memory": "Quotas"},
	"/system/ha":                 {"Updates": "Failover"},
	"/system/health/settings":    {"Memory": "Sensors", "Drift": "Sensors"},
	"/system/logging/audit":      {"Forwarding": "Keeping"},
	"/system/notification":       {"Destination": "General", "Message": "Server"},
	"/system/secret":             {"Access": "General"},
	"/system/settings":           {"CPU": "Kernel", "Sessions": "Sessions and history", "History": "Sessions and history"},
	"/system/snmp":               {"Notifications": "General"},
	"/system/trigger/action":     {"Hold": "General", "Connections": "General", "Addon": "General"},
	"/system/user/preferences":   {"Commit": "CLI"},
}

// toEnd draws the listed fields last in their group, ahead of comment: derived or rarely set values that sit between
// the settings a user fills in (A-4987).
var toEnd = map[string][]string{
	"/ip/address":   {"network"},
	"/ipv6/address": {"network"},
}

// groupTitles renames sections whose names are kernel identifiers rather than words (A-4987). The key is the
// object's path, then the group's old name.
var groupTitles = map[string]map[string]string{
	"/firewall/rule":   {"Match": "More matches"},
	"/queue/interface": {"fq_codel": "FQ-CoDel", "fq": "FQ", "pie, fq_pie": "PIE and FQ-PIE", "fq_pie": "FQ-PIE only", "codel": "CoDel", "sfq": "SFQ"},
}

var bgpGroups = []string{"General", "Session", "Tables", "Policy", "Next hop", "Capabilities", "BFD", "Timers", "Graceful restart", "Limits", "Guard"}

var advanced = map[string][]string{
	"/interface/vlan": {"loose-binding", "reorder-hdr", "bridge-binding", "ingress-qos-map", "egress-qos-map", "mvrp", "arp-timeout"},
	"/interface/bridge": {"forward-delay", "hello-time", "max-message-age", "priority", "ageing-time", "group-fwd-mask", "no-linklocal-learn",
		"max-learned-entries", "ether-type", "vlan-stats", "vlan-stats-per-port", "mcast-stats", "mcast-hash-max", "mcast-vlan-snooping",
		"last-member-query-count", "last-member-interval", "membership-interval", "querier-interval", "query-interval",
		"query-response-interval", "startup-query-count", "startup-query-interval", "querier-uses-bridge-address", "arp-timeout"},
	"/interface/bond": {"up-delay", "down-delay", "arp-interval", "arp-ip-targets", "ns-ip6-targets", "arp-validate", "arp-all-targets", "arp-missed-max",
		"ad-select", "lacp-system-id", "lacp-system-priority", "fail-over-mac", "all-slaves-active", "peer-notifications", "peer-notif-delay",
		"lp-interval", "packets-per-slave", "tlb-dynamic-lb", "lacp-strict", "member-prio", "member-actor-port-prio", "lacp-user-key",
		"resend-igmp", "coupled-control", "broadcast-neighbor", "member-queue-id", "arp-timeout"},
	"/interface/wireguard":      {"fwmark", "mss-clamp"},
	"/interface/wireguard/peer": {"endpoint-refresh", "endpoint-refresh-interval", "endpoint-stale-after", "responder"},
	"/ip/address":               {"broadcast", "noprefixroute", "route-metric", "proto", "peer-prefix", "autojoin"},
	"/ipv6/address":             {"noprefixroute", "route-metric", "optimistic", "home", "mngtmpaddr", "subnet-id", "proto", "peer-prefix", "autojoin"},
	"/firewall/rule": {"offload", "track", "alias-timeout", "ct-timeout-policy", "helper", "unresolved-hostname", "limit-when-full", "log-flags", "log-rate",
		"log-level", "nth", "random", "hash-split", "symmetric-hash", "ip-header", "ipv4-options", "realm", "flow-label", "sctp-chunk", "owner-user",
		"connection-bytes", "connection-type", "dst-limit", "connection-limit", "priority", "packet-type", "ttl", "hop-limit", "port-map"},
	"/firewall/nat": {"static-port", "persistent", "proxy-ndp-hold", "proxy-ndp-max", "nth", "random", "hash-split", "symmetric-hash", "ip-header",
		"ipv4-options", "realm", "flow-label", "sctp-chunk", "owner-user", "connection-bytes", "connection-type", "dst-limit", "connection-limit",
		"priority", "packet-type", "ttl", "hop-limit"},
	"/firewall/zone": {"rpf", "management-src-alias"},
	"/ip/dhcp-server": {"min-lease-time", "max-lease-time", "renew-time", "rebind-time", "t1-percent", "t2-percent", "offer-lifetime", "parking-lease-time",
		"match-client-id", "bootp-support", "allocator", "cache-threshold", "cache-max-age", "ping-count", "ping-timeout", "ping-skip-recent", "aliases"},
	"/ip/dhcp-server/network": {"routes-legacy", "server-identifier", "ipv6-only-preferred", "boot-file-option", "dns-ttl-max", "ignore-client-names", "generate-names", "wins-server"},
	"/ip/dns": {"cache-size", "rrset-cache-size", "key-cache-size", "neg-cache-size", "cache-min-ttl", "cache-max-ttl", "cache-max-negative-ttl", "prefetch",
		"prefetch-key", "serve-expired-client-timeout", "serve-expired-ttl", "qname-minimisation-strict", "harden-glue", "harden-dnssec-stripped",
		"harden-below-nxdomain", "harden-referral-path", "harden-algo-downgrade", "use-caps-for-id", "aggressive-nsec", "deny-any", "unwanted-reply-threshold",
		"ratelimit", "ip-ratelimit", "ratelimit-size", "ip-ratelimit-size", "ip-ratelimit-factor", "edns-buffer-size", "max-udp-packet-size", "num-threads",
		"max-concurrent-queries", "outgoing-range", "doh-max-streams", "doh-query-buffer-size", "doh-response-buffer-size", "doh-upstream-timeout",
		"doh-upstream-max-queries", "doh-upstream-backoff", "doh-forwarder-port", "neighbour-aaaa-hold", "neighbour-aaaa-max", "verbosity", "extended-statistics"},
	"/routing/bgp/peer": {"remote-port", "local-port", "ttl", "min-hold-time", "min-keepalive-time", "send-hold-time", "startup-hold-time", "connect-retry",
		"connect-delay", "error-wait-time", "error-forget-time", "disable-after-error", "disable-after-cease", "strict-bind", "free-bind", "tx-size-warning",
		"bfd-min-rx", "bfd-min-tx", "bfd-idle-tx", "bfd-multiplier", "bfd-passive", "check", "debug", "gateway-mode", "igp-table", "link-local-next-hop-format",
		"graceful-restart-time", "min-graceful-restart-time", "max-graceful-restart-time", "long-lived-graceful-restart", "long-lived-stale-time",
		"require-long-lived-graceful-restart", "min-long-lived-stale-time", "max-long-lived-stale-time", "require-graceful-restart", "extended-messages",
		"require-extended-messages", "route-refresh", "enhanced-route-refresh", "enable-as4", "capabilities", "interpret-communities", "advertise-hostname",
		"limit-warning", "limit-restart-after", "keep-filtered", "import-table", "export-table", "guard-private-as", "scrub-own-communities", "keep-own-communities",
		"keep-own-large-communities", "honour-graceful-shutdown", "accept-blackhole", "rov"},
	"/routing/ospf/interface": {"retransmit-interval", "transmit-delay", "wait-interval", "poll-interval", "ecmp-weight", "rx-buffer", "tx-length",
		"link-lsa-suppression", "strict-nonbroadcast", "real-broadcast", "ptp-netmask", "ptp-address", "tx-class", "instance-id", "check-link"},
	"/interface/pppoe-client": {"padi-timeout", "padi-attempts", "vlan-priority", "host-uniq", "mrru", "mp-short-seq", "mp-endpoint", "lcp-echo-interval",
		"lcp-echo-failure", "lcp-echo-adaptive", "lcp-restart", "lcp-max-configure", "lcp-max-failure", "lcp-max-terminate", "ipcp-restart", "ipcp-max-configure",
		"ipcp-max-failure", "ipcp-max-terminate", "ipv6cp-restart", "ipv6cp-max-configure", "ipv6cp-max-failure", "ipv6cp-max-terminate", "pap-restart",
		"pap-max-authreq", "use-compression", "vj-compression", "field-compression", "reconnect-delay", "reconnect-max-delay", "maxfail", "ra-default-metric",
		"max-mru", "default-route-pref-src", "default-route6-pref-src"},
}

// regroup moves fields of an object into groups of their own, in the order listed (the group's fields follow the
// list's order, ahead of any other field of the group). It changes where a field is drawn, never what it means or
// what it is called. A rule's form draws Source and Destination side by side (see the form's pairs), each with
// the same rows in the same order so they line up: the zone, the address, the alias, the port, the service and
// the interface, then the matches that are rarely set (advanced).
var regroup = map[string]map[string][]string{
	"/system/logging/action": {"General": {"name", "target"}},
	"/system/logging/rule":   {"General": {"action"}},
	"/interface/vlan":        {"General": {"name", "parent", "vlan-id", "protocol"}},
	"/firewall/rule": {
		"General":     {"name", "action", "reject-with", "family", "protocol"},
		"Source":      {"from", "src-address", "src-alias", "src-port", "src-service", "in-interface", "src-mac-address", "orig-src-address", "src-address-type"},
		"Destination": {"to", "dst-address", "dst-alias", "dst-port", "dst-service", "out-interface", "orig-dst-address", "dst-address-type", "dst-interface"},
	},
}

// advancedGroups is the groups that are driver and hardware tuning, whatever their fields.
var advancedGroups = map[string][]string{
	"/interface/ethernet": {"Offload", "Queues", "Coalescing", "Energy", "CPU"},
}

// parents names, for a child object, the field that holds its parent's row. Interface kinds, whose
// "interface" is the underlay, are not children.
var parents = map[string]string{
	"/system/user/api-token":    "user",
	"/system/user/ssh-key":      "user",
	"/system/trigger/condition": "trigger",
	"/system/trigger/action":    "trigger",
	"/interface/bridge/port":    "bridge",
	"/interface/bridge/vlan":    "bridge",
	"/interface/wireguard/peer": "interface",
	"/container/mount":          "container",
	"/container/env":            "container",
	"/firewall/port-map/entry":  "map",
}

// applySections returns copies of the objects with the table applied. The objects themselves are
// package variables and are not changed.
func applySections(objs []*schema.Object) ([]*schema.Object, error) {
	by := map[string]int{}
	out := make([]*schema.Object, len(objs))
	for i, o := range objs {
		c := *o
		c.Fields = slices.Clone(o.Fields)
		out[i] = &c
		by[o.Path] = i
	}
	missing := func(kind, path string) error {
		return fmt.Errorf("sections: the %s table names %s, which is not an object", kind, path)
	}
	for _, path := range sortedKeys(regroup) {
		i, ok := by[path]
		if !ok {
			return nil, missing("regroup", path)
		}
		if err := regroupFields(out[i], regroup[path]); err != nil {
			return nil, err
		}
	}
	for _, path := range sortedKeys(groupTitles) {
		if _, ok := by[path]; !ok {
			return nil, missing("group titles", path)
		}
	}
	for _, path := range sortedKeys(fold) {
		if _, ok := by[path]; !ok {
			return nil, missing("fold", path)
		}
	}
	for _, path := range sortedKeys(toEnd) {
		if _, ok := by[path]; !ok {
			return nil, missing("to end", path)
		}
	}
	for _, o := range out {
		if err := reshape(o, true); err != nil {
			return nil, err
		}
	}
	for _, path := range sortedKeys(groupOrder) {
		i, ok := by[path]
		if !ok {
			return nil, missing("group order", path)
		}
		out[i].Groups = slices.Clone(groupOrder[path])
	}
	for _, path := range sortedKeys(advanced) {
		i, ok := by[path]
		if !ok {
			return nil, missing("advanced", path)
		}
		for _, name := range advanced[path] {
			f := fieldOf(out[i], name)
			if f == nil {
				return nil, fmt.Errorf("sections: the advanced table names %s %s, which is not a field", path, name)
			}
			f.Advanced = true
		}
	}
	for _, path := range sortedKeys(advancedGroups) {
		i, ok := by[path]
		if !ok {
			return nil, missing("advanced groups", path)
		}
		for _, g := range advancedGroups[path] {
			n := 0
			for k := range out[i].Fields {
				if out[i].Fields[k].Group == g {
					out[i].Fields[k].Advanced = true
					n++
				}
			}
			if n == 0 {
				return nil, fmt.Errorf("sections: the advanced table names group %s of %s, which has no field", g, path)
			}
		}
	}
	for _, path := range sortedKeys(advanced) {
		for _, name := range advanced[path] {
			if slices.Contains(common[path], name) {
				return nil, fmt.Errorf("sections: %s %s is in both the advanced and the common table", path, name)
			}
		}
	}
	if err := applyCommon(out, by); err != nil {
		return nil, err
	}
	for _, path := range sortedKeys(parents) {
		i, ok := by[path]
		if !ok {
			return nil, missing("parents", path)
		}
		if fieldOf(out[i], parents[path]) == nil {
			return nil, fmt.Errorf("sections: the parents table names %s %s, which is not a field", path, parents[path])
		}
		out[i].Parent = parents[path]
	}
	return out, nil
}

func regroupFields(o *schema.Object, groups map[string][]string) error {
	var moved []schema.Field
	for _, g := range sortedKeys(groups) {
		for _, n := range groups[g] {
			k := slices.IndexFunc(o.Fields, func(f schema.Field) bool { return f.Name == n })
			if k < 0 {
				return fmt.Errorf("sections: the regroup table names %s %s, which is not a field", o.Path, n)
			}
			f := o.Fields[k]
			f.Group = g
			moved = append(moved, f)
		}
	}
	rest := make([]schema.Field, 0, len(o.Fields))
	for _, f := range o.Fields {
		if !slices.ContainsFunc(moved, func(m schema.Field) bool { return m.Name == f.Name }) {
			rest = append(rest, f)
		}
	}
	// The moved fields go ahead of the rest, so within their group they keep the listed order.
	o.Fields = append(moved, rest...)
	return nil
}

// reshape applies the group titles, the folds and the fields moved last to one object, with its own copy of the
// fields. A loose reshape leaves alone a group or field the object does not have, for a test's copy that holds fewer
// than the product's.
func reshape(o *schema.Object, strict bool) error {
	o.Fields = slices.Clone(o.Fields)
	for _, tab := range []map[string]map[string]string{groupTitles, fold} {
		for _, from := range sortedKeys(tab[o.Path]) {
			if err := moveGroup(o, from, tab[o.Path][from], strict); err != nil {
				return err
			}
		}
	}
	for _, n := range toEnd[o.Path] {
		k := slices.IndexFunc(o.Fields, func(f schema.Field) bool { return f.Name == n })
		if k < 0 {
			if strict {
				return fmt.Errorf("sections: the to end table names %s %s, which is not a field", o.Path, n)
			}
			continue
		}
		f := o.Fields[k]
		o.Fields = append(slices.Delete(o.Fields, k, k+1), f)
	}
	return nil
}

// moveGroup puts every field of group from into group to. They go after the fields group to already has, in the order
// they were declared; when group to has none, the group is renamed, where it stands.
func moveGroup(o *schema.Object, from, to string, strict bool) error {
	var moved []schema.Field
	rest := make([]schema.Field, 0, len(o.Fields))
	at := -1
	for _, f := range o.Fields {
		if f.Group == from {
			f.Group = to
			moved = append(moved, f)
			if at < 0 {
				at = len(rest)
			}
		} else {
			rest = append(rest, f)
		}
	}
	if len(moved) == 0 {
		if !strict {
			return nil
		}
		return fmt.Errorf("sections: %s has no group %s to move into %s", o.Path, from, to)
	}
	if last := slices.IndexFunc(rest, func(f schema.Field) bool { return f.Group == to }); last >= 0 {
		for k := len(rest) - 1; k >= 0; k-- {
			if rest[k].Group == to {
				at = k + 1
				break
			}
		}
	}
	o.Fields = append(rest[:at], append(moved, rest[at:]...)...)
	return nil
}

func fieldOf(o *schema.Object, name string) *schema.Field {
	for i := range o.Fields {
		if o.Fields[i].Name == name {
			return &o.Fields[i]
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
