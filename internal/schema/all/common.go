package all

import (
	"fmt"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// The common fields of the busy forms (A-4850). A form opens with what most users set on first use and the rest
// behind its one Show advanced switch, so a window is not a mile long of settings nobody touches. The rule, for
// every object and every action's arguments:
//
//   - common: the required fields, disabled and comment, and the few (at most commonCap) that most users set the
//     first time they make one: the address and the peer, the link, the on/off of a feature, the one filter;
//   - advanced: everything else, behind Show advanced, still in its own named section.
//
// A form with no more than commonCap fields that are not required needs no entry: all are common. A form with
// more names its common fields here, and every other field that is not required becomes advanced. The cap is
// held by TestNoFormOpensFlooded, counted for each value of a field the others' conditions name (a NAT row's
// action, a backup target's type), with the few exceptions in capExceptions. The table names real fields, or
// the registry fails to build, as the sections tables do.

// commonCap is how many fields that are not required a form shows before Show advanced, disabled and comment
// not counted.
const commonCap = 8

// capExceptions are the forms allowed more common fields than commonCap, and why.
var capExceptions = map[string]struct {
	cap int
	why string
}{
	"/firewall/rule":   {17, "a rule is its match, and its form draws the source and the destination side by side: address, alias, port, service and interface on each side are what nearly every rule sets"},
	"/firewall/nat":    {12, "a NAT row is its match and its translation, both set on nearly every row"},
	"/firewall/mangle": {12, "a mangle row is its match and the one value it sets, both set on nearly every row"},
}

// formExceptions are objects whose form a hand-built window replaces, so the cap does not apply.
var formExceptions = map[string]string{
	"/system/user/ui-state": "the Web UI settings window replaces the generated form",
}

var common = map[string][]string{
	"/container":                  {"command", "args", "network", "address", "address6", "start-on-boot", "restart-policy", "memory-max"},
	"/container/mount":            {"type", "read-only", "quota", "tmpfs-size"},
	"/container/registry":         {"repository-prefix", "username", "password", "signature-policy"},
	"/firewall/alias-list":        {"family", "entries", "members", "url", "format", "refresh-interval", "geoip-country", "geoip-continent", "asn", "interface"},
	"/firewall/conntrack":         {"max-entries", "acct", "timestamp", "log-invalid", "liberal-tcp-tracking", "tcp-established-timeout", "udp-timeout", "udp-stream-timeout"},
	"/firewall/ct-timeout-policy": {"l3proto", "tcp-established-timeout", "tcp-syn-sent-timeout", "tcp-fin-wait-timeout", "tcp-close-wait-timeout", "tcp-time-wait-timeout", "udp-timeout", "udp-stream-timeout"},
	"/firewall/ip-database":       {"provider", "account-id", "license-key", "country-edition", "asn-edition", "url", "file", "check-interval"},
	"/firewall/mangle": {"name", "family", "new-packet-mark", "new-connection-mark", "new-routing-mark", "new-tin", "new-dscp", "new-ttl", "new-hop-limit", "new-mss",
		"clamp-interface", "passthrough", "src-address", "dst-address", "protocol", "dst-port", "in-interface", "out-interface"},
	"/firewall/nat": {"name", "family", "to-addresses", "to-ports", "hairpin", "inside-prefix", "outside-prefix", "src-address", "dst-address", "protocol", "dst-port",
		"in-zone", "out-zone", "log"},
	"/firewall/policy":           {"default-action", "reject-with", "tracking", "log-default", "source-connection-limit", "source-connection-rate"},
	"/firewall/rule":             {"name", "action", "reject-with", "family", "src-address", "dst-address", "src-alias", "dst-alias", "src-port", "src-service", "in-interface", "out-interface", "protocol", "dst-port", "dst-service", "record-connections", "log"},
	"/firewall/settings":         {"flow-offload", "log-rate", "log-target", "implicit-nd", "connection-log", "connection-log-retention", "connection-log-denied"},
	"/interface/bond":            {"mac-address", "min-links", "lacp-rate", "lacp-mode", "xmit-hash-policy", "primary", "miimon", "mtu"},
	"/interface/bridge":          {"auto-mac", "admin-mac", "igmp-snooping", "mtu", "protocol-mode", "vlan-filtering", "pvid"},
	"/interface/bridge/port":     {"learn", "hairpin", "isolated", "pvid", "frame-types", "path-cost", "bpdu-guard"},
	"/interface/ethernet":        {"name", "mac-address", "auto-negotiation", "speed", "duplex", "mtu"},
	"/interface/gre":             {"allow-from", "mss-clamp", "mtu", "local-address", "interface", "ttl", "key"},
	"/interface/ipip":            {"allow-from", "mss-clamp", "mtu", "local-address", "interface", "ttl"},
	"/interface/l2tp-client":     {"password", "use-ipv6", "add-default-route", "add-default-route6", "use-peer-dns", "max-mtu", "mss-clamp"},
	"/interface/pppoe-client":    {"user", "password", "use-ipv6", "add-default-route", "add-default-route6", "use-peer-dns", "max-mtu", "mss-clamp"},
	"/interface/sit":             {"allow-from", "mss-clamp", "mtu", "local-address", "remote-address", "interface", "mode", "prefix-6rd"},
	"/interface/usb-tether":      {"expect-present", "mac-address", "protocol", "vendor-id", "product-id", "serial", "mtu"},
	"/interface/veth":            {"mac-address", "peer-mac-address", "mtu"},
	"/interface/vxlan":           {"group", "interface", "vtep", "port", "local-address", "learning", "mtu", "allow-from"},
	"/interface/wireguard/peer":  {"name", "endpoint-address", "endpoint-port", "allowed-address", "preshared-key", "persistent-keepalive", "client-address", "client-dns"},
	"/ip/address":                {"network", "label"},
	"/ipv6/address":              {"network", "advertise", "from-pool", "eui-64"},
	"/ip/dhcp-client":            {"host-name", "client-id", "add-default-route", "default-route-distance", "use-peer-dns", "use-peer-ntp"},
	"/ip/dhcp-relay":             {"giaddr", "add-agent-info", "circuit-id", "remote-id"},
	"/ip/dhcp-server":            {"address-pool", "relay", "authoritative", "lease-time", "unknown-client-policy", "allowed-classes", "conflict-detection"},
	"/ip/dhcp-server/class":      {"match", "vendor-class", "user-class", "mac-prefix", "dhcp-options", "lease-time", "drop"},
	"/ip/dhcp-server/lease":      {"mac-address", "client-id", "address", "host-name", "block-access", "lease-time", "dhcp-options"},
	"/ip/dhcp-server/network":    {"gateway", "dns-server", "ntp-server", "domain", "domain-search", "mtu", "next-server", "boot-file-name"},
	"/ip/dhcp-server/settings":   {"other-server-probe", "log-level", "log-dhcp", "forensic-log", "forensic-log-days"},
	"/ip/dns":                    {"mode", "servers", "use-tls", "listen-address", "dnssec", "rebind-protection", "log-queries", "dot-server"},
	"/ip/dns/blocklist":          {"action", "include-subdomains", "log", "format", "refresh-interval"},
	"/ip/dns/static":             {"type", "address", "cname", "ptrdname", "text", "mx-exchange", "add-ptr", "ttl"},
	"/ip/settings":               {"forward", "rp-filter", "log-martians", "default-ttl", "tcp-syncookies"},
	"/ip/settings/interface":     {"forwarding", "rp-filter", "arp-ignore", "proxy-arp"},
	"/ipv6/dhcp-client":          {"request", "prefix-length", "pool-name", "prefix-hint", "rapid-commit", "use-peer-dns"},
	"/ipv6/dhcp-relay":           {"upstream-interface", "link-address", "interface-id", "route-delegations"},
	"/ipv6/dhcp-server":          {"addresses", "address-range", "address-prefixes", "delegate-pool", "delegate-length", "dns-server", "domain-search"},
	"/ipv6/dhcp-server/class":    {"match", "vendor-class", "user-class", "mac-prefix", "dhcp-options", "lease-time", "drop"},
	"/ipv6/dhcp-server/lease":    {"duid", "mac-address", "address", "prefix-id", "host-name", "block-access"},
	"/ipv6/dhcp-server/settings": {"log-level", "log-dhcp", "forensic-log", "forensic-log-days"},
	"/ipv6/settings":             {"forward", "hop-limit", "accept-redirects"},
	"/ipv6/settings/interface":   {"forwarding", "proxy-ndp", "disable-ipv6", "accept-ra", "autoconf"},
	"/ipv6/nd":                   {"advertise", "managed-address-configuration", "other-configuration", "ra-preference", "mtu", "advertise-dns", "dns", "dnssl"},
	"/ipv6/nd/prefix":            {"prefix", "from-pool", "subnet-id", "on-link", "autonomous", "valid-lifetime", "preferred-lifetime"},
	"/queue/htb":                 {"interface", "direction", "default-class", "parent", "rate", "ceil", "packet-mark", "leaf-qdisc"},
	"/queue/interface":           {"type", "multiqueue", "limit", "tx-queue-len"},
	"/queue/shaper":              {"bandwidth", "autorate-ingress", "nat", "ack-filter", "diffserv", "overhead-scheme", "overhead"},
	"/routing/bfd":               {"interfaces", "passive", "neighbor-address", "neighbor-interface", "min-tx", "min-rx", "multiplier", "authentication"},
	"/routing/bgp/instance":      {"router-id", "vrf", "routing-table", "cluster-id"},
	"/routing/bgp/peer":          {"template", "remote-as", "local-address", "password", "address-families", "in-filter", "out-filter", "hold-time"},
	"/routing/bgp/template":      {"instance", "remote-as", "local-address", "password", "address-families", "in-filter", "out-filter", "hold-time"},
	"/routing/bird":              {"router-id", "hostname", "rov"},
	"/routing/check":             {"type", "port", "loss-threshold", "latency-threshold", "dns-name", "dns-type", "tcp-send", "tcp-expect", "http-url-path", "http-expect-status", "interval", "timeout"},
	"/routing/filter":            {"action", "jump-target", "match-prefix", "match-prefix-list", "match-as-path", "match-community", "set-local-pref", "add-community"},
	"/routing/nexthop":           {"gateway", "interface", "blackhole", "family", "group", "weight"},
	"/routing/ospf/area":         {"type", "no-summaries", "default-cost", "ranges", "stubnets"},
	"/routing/ospf/instance":     {"version", "router-id", "vrf", "routing-table", "in-filter", "out-filter", "redistribute", "originate-default"},
	"/routing/ospf/interface":    {"interfaces", "networks", "type", "cost", "passive", "hello-interval", "auth", "auth-key"},
	"/ip/route":                  {"gateway", "type", "distance", "routing-table", "vrf", "pref-src", "check-gateway"},
	"/ipv6/route":                {"gateway", "type", "distance", "routing-table", "vrf", "pref-src", "check-gateway"},
	"/routing/rpki":              {"port", "local-address", "vrf"},
	"/routing/rule":              {"action", "table", "family", "src-address", "dst-address", "interface", "oif", "fwmark"},
	"/system/addon":              {"on-release", "outbound-zones", "listen-zones", "memory-max", "cpu-max"},
	"/system/backup/target": {"push", "keep", "sftp-host", "sftp-port", "sftp-user", "sftp-key", "sftp-password", "sftp-path",
		"s3-endpoint", "s3-region", "s3-bucket", "s3-prefix", "s3-access-key", "s3-secret-key"},
	"/system/certificate": {"source", "common-name", "subject-alt-name", "key-type", "days-valid", "certificate", "private-key", "acme-account", "acme-challenge",
		"acme-http-zones", "acme-dns-update"},
	"/system/console":           {"kernel-messages", "serial", "serial-port", "serial-speed", "display", "boot-menu", "boot-menu-timeout"},
	"/system/disk":              {"scrub-schedule", "trim-schedule", "space-warn", "log-quota", "metrics-quota", "arc-max", "autotrim"},
	"/system/ha":                {"config-role", "peer-certificate", "active-only", "takeover-gate", "failover-hold-down", "split-brain-action", "witness"},
	"/system/ha/sync":           {"interface", "local-address", "peer-address", "port", "conntrack-sync", "config-sync", "sync-mode", "transport"},
	"/system/ha/vrrp":           {"priority", "preempt", "advert-interval", "sync-group", "unicast-source", "unicast-peer", "track-interface", "track-check"},
	"/system/logging/action":    {"memory-lines", "disk-file-name", "disk-max-size", "disk-file-count", "remote", "remote-port", "remote-protocol", "remote-log-format", "syslog-facility"},
	"/system/notification":      {"port", "security", "user", "password", "min-severity"},
	"/system/ntp/client":        {"makestep-threshold", "makestep-limit", "rtcsync", "minsources", "source-address"},
	"/system/ntp/client/server": {"pool", "iburst", "prefer", "nts", "family"},
	"/system/ntp/server":        {"allowed-zones", "allowed-networks", "listen-address", "local-clock", "local-stratum", "nts-server", "nts-certificate"},
	"/system/service/api":       {"port", "listen-address", "address-family", "allowed-from", "certificate"},
	"/system/service/ssh":       {"port", "listen-address", "allowed-from", "password-auth", "pubkey-auth", "root-login", "idle-timeout", "max-auth-tries"},
	"/system/service/web":       {"port", "listen-address", "allowed-from", "certificate", "web-shell", "session-lifetime", "http-redirect", "hsts"},
	"/system/snmp":              {"contact", "location", "listen-address", "traps"},
	"/system/trigger/action":    {"object", "url", "method", "auth", "body", "message", "level", "connection-match", "event"},
	"/system/trigger/condition": {"field", "state", "above", "below", "dst-address", "routing-table"},
	"/system/update":            {"channel", "check-interval", "backup-before", "reboot-delay", "health-strictness", "confirm", "keep-versions"},
	"/system/user/preferences":  {"density", "theme", "default-view", "language", "history-size", "width", "color", "commit-mode"},
}

// commonArgs is the same for an action's arguments, by "<path> <action>". A tool's run shows what you press it
// with: ping an address, with where from and which way; everything else waits behind Show advanced.
var commonArgs = map[string][]string{
	"/tool/ping run":                {"count", "src-address", "interface", "use-dns", "do-not-fragment"},
	"/tool/traceroute run":          {"protocol", "src-address", "interface", "use-dns"},
	"/tool/bandwidth-test run":      {"port", "protocol", "direction", "duration", "connection-count"},
	"/tool/dns-lookup run":          {"type", "server", "protocol", "dnssec"},
	"/tool/capture run":             {"filter", "direction", "save", "count", "duration", "address", "port", "use-dns"},
	"/tool/traffic run":             {"address", "port", "ip-protocol", "direction", "group-by", "duration"},
	"/firewall/simulate evaluate":   {"proto", "dport", "dst-service", "in-interface", "out-interface"},
	"/firewall/connection kill":     {"confirm", "reset", "src-address", "dst-address", "protocol", "dst-port", "from-zone", "to-zone"},
	"/firewall/connection print":    {"src-address", "dst-address", "protocol", "dst-port", "from-zone", "to-zone"},
	"/firewall/connection group-by": {"src-address", "dst-address", "protocol", "dst-port", "from-zone", "to-zone"},
	"/system/logging/audit print":   {"user", "event", "path", "from", "to"},
	"/system/logging/audit export":  {"user", "event", "path", "from", "to"},
}

// alwaysCommon are on every row and never advanced: its on/off and its note.
var alwaysCommon = []string{"disabled", "comment"}

// applyCommon marks every field of a listed object, and every argument of a listed action, that is not required,
// not in its list and not always common, as advanced.
func applyCommon(out []*schema.Object, by map[string]int) error {
	for _, path := range sortedKeys(common) {
		i, ok := by[path]
		if !ok {
			return fmt.Errorf("sections: the common table names %s, which is not an object", path)
		}
		if err := markCommon(path, out[i].Fields, common[path]); err != nil {
			return err
		}
	}
	for _, key := range sortedKeys(commonArgs) {
		path, name, _ := strings.Cut(key, " ")
		i, ok := by[path]
		if !ok {
			return fmt.Errorf("sections: the common arguments table names %s, which is not an object", path)
		}
		k := slices.IndexFunc(out[i].Actions, func(a schema.Action) bool { return a.Name == name })
		if k < 0 {
			return fmt.Errorf("sections: the common arguments table names %s, which is not an action", key)
		}
		// The actions are shared with the package's declaration: clone before marking.
		out[i].Actions = slices.Clone(out[i].Actions)
		out[i].Actions[k].Args = slices.Clone(out[i].Actions[k].Args)
		if err := markCommon(key, out[i].Actions[k].Args, commonArgs[key]); err != nil {
			return err
		}
	}
	return nil
}

func markCommon(what string, fields []schema.Field, names []string) error {
	for _, n := range names {
		k := slices.IndexFunc(fields, func(f schema.Field) bool { return f.Name == n })
		if k < 0 {
			return fmt.Errorf("sections: the common table names %s %s, which is not a field", what, n)
		}
		if fields[k].Required {
			return fmt.Errorf("sections: the common table names %s %s, which is required and so always shown", what, n)
		}
	}
	for k := range fields {
		f := &fields[k]
		if f.Required || f.Computed || f.Paging != "" || slices.Contains(names, f.Name) || slices.Contains(alwaysCommon, f.Name) {
			continue
		}
		f.Advanced = true
	}
	return nil
}

// Sectioned returns the objects with the product's tables applied (groups, advanced and common fields, parents),
// for a test core built from the product's own declarations, or from copies of them a test changed (a web service
// with no certificate reference): an object at a product path gets the product's groups, its fields' and its
// actions' arguments' advanced marks by name, and its parent; any other object is returned as it is. A test core
// then draws a form as the product does.
func Sectioned(objs []*schema.Object) []*schema.Object {
	done, err := applySections(Objects())
	if err != nil {
		panic(err) // the registry build fails the same way, and its tests say why
	}
	by := map[string]*schema.Object{}
	for _, o := range done {
		by[o.Path] = o
	}
	out := make([]*schema.Object, len(objs))
	for i, o := range objs {
		out[i] = o
		p, ok := by[o.Path]
		if !ok {
			continue
		}
		c := *o
		c.Groups, c.Parent = slices.Clone(p.Groups), p.Parent
		c.Fields = markLike(o.Fields, p.Fields)
		if g, ok := regroup[o.Path]; ok {
			// Only the fields the copy has: a test's copy may hold fewer than the product's.
			have := map[string][]string{}
			for grp, names := range g {
				for _, n := range names {
					if fieldOf(&c, n) != nil {
						have[grp] = append(have[grp], n)
					}
				}
			}
			if err := regroupFields(&c, have); err != nil {
				panic(err)
			}
		}
		if err := reshape(&c, false); err != nil {
			panic(err)
		}
		c.Actions = slices.Clone(o.Actions)
		for k := range c.Actions {
			if j := slices.IndexFunc(p.Actions, func(a schema.Action) bool { return a.Name == c.Actions[k].Name }); j >= 0 {
				c.Actions[k].Args = markLike(c.Actions[k].Args, p.Actions[j].Args)
			}
		}
		out[i] = &c
	}
	return out
}

// markLike is fields with each one's advanced mark as the field of its name in like has it.
func markLike(fields, like []schema.Field) []schema.Field {
	out := slices.Clone(fields)
	for k := range out {
		if j := slices.IndexFunc(like, func(f schema.Field) bool { return f.Name == out[k].Name }); j >= 0 {
			out[k].Advanced = like[j].Advanced
		}
	}
	return out
}
