package schema

// A rename of schema version 3 (A-3465, A-3466). The table is the one source of the migration, of the
// test that drives it and of the test that keeps the old words out of the code.
type rename struct {
	Path, Field string // Field is the old name
	To          string // the new name; empty is the same
	// Invert is a bool whose sense flips (enabled to disabled): the stored value is inverted, and an
	// absent value stays absent, because the new default is the old default inverted.
	Invert bool
	// Words maps an old stored word to the new one. Only the words that change need an entry, unless
	// Closed is set.
	Words map[string]string
	// Closed makes Words the whole old value set of an enum: a stored word that is not in it is a
	// migration error, so a config this build's v2 did not write is refused rather than guessed at.
	Closed bool
	// ToBool is an enum that becomes a bool: the stored word to the value.
	ToBool map[string]bool
	// Arg is an action argument: it is not stored, so it is not migrated, and is listed for the code test.
	Arg string
}

func words(kv ...string) map[string]string {
	m := map[string]string{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

var (
	onOffDriver = words("on", "yes", "off", "no", "driver", "driver")
	onOffAuto   = words("on", "yes", "off", "no", "auto", "auto")
	arpWords    = words("disabled", "no", "enabled", "yes", "proxy-arp", "proxy-arp", "local-proxy-arp", "local-proxy-arp")
	lldpWords   = words("disabled", "no", "rx-only", "rx-only", "tx-only", "tx-only", "tx-and-rx", "tx-and-rx")
)

// renamesV3 is every rename of schema version 3.
var renamesV3 = buildRenamesV3()

func buildRenamesV3() []rename {
	var t []rename
	add := func(r ...rename) { t = append(t, r...) }
	one := func(w map[string]string, closed bool, field string, paths ...string) {
		for _, p := range paths {
			add(rename{Path: p, Field: field, Words: w, Closed: closed})
		}
	}

	// enabled becomes disabled, inverted: the nine singletons that had enabled.
	for _, p := range []string{"/container/settings", "/ip/dns", "/system/ha", "/system/ntp/client", "/system/ntp/server",
		"/system/service/api", "/system/service/ssh", "/system/service/web", "/system/snmp"} {
		add(rename{Path: p, Field: "enabled", To: "disabled", Invert: true})
	}
	// A backup target already has disabled (the row is off); its enabled means push.
	add(rename{Path: "/system/backup/target", Field: "enabled", To: "push"})

	// Or-type words: unlimited is no bound, none is nothing.
	one(words("forever", "unlimited"), false, "proxy-ndp-hold", "/firewall/nat")
	one(words("off", "none"), false, "fwmark", "/interface/gre", "/interface/ipip", "/interface/sit", "/interface/wireguard")
	one(words("off", "none"), false, "mss-clamp", "/interface/gre", "/interface/ipip", "/interface/l2tp-client",
		"/interface/pppoe-client", "/interface/sit", "/interface/vxlan", "/interface/wireguard")
	one(words("off", "none"), false, "hello-interval", "/interface/l2tp-client")
	one(words("off", "none"), false, "reconnect-at", "/interface/l2tp-client", "/interface/pppoe-client")
	one(words("disabled", "none"), false, "mrru", "/interface/l2tp-client", "/interface/pppoe-client")
	one(words("disabled", "none"), false, "keepalive-timeout", "/interface/l2tp-client", "/interface/pppoe-client")
	one(words("off", "unlimited"), false, "max-session-time", "/interface/l2tp-client", "/interface/pppoe-client")
	one(words("off", "unlimited"), false, "idle-timeout", "/interface/l2tp-client", "/interface/pppoe-client")
	one(words("forever", "unlimited"), false, "preferred-lifetime", "/ip/address")
	one(words("forever", "unlimited"), false, "valid-lifetime", "/ip/address")
	one(words("infinite", "unlimited"), false, "lease-time", "/ip/dhcp-server", "/ip/dhcp-server/class", "/ipv6/dhcp-server/class", "/ip/dhcp-server/lease")
	one(words("infinite", "unlimited"), false, "min-lease-time", "/ip/dhcp-server", "/ip/dhcp-server/class", "/ipv6/dhcp-server/class")
	one(words("infinite", "unlimited"), false, "max-lease-time", "/ip/dhcp-server", "/ip/dhcp-server/class", "/ipv6/dhcp-server/class")
	one(words("none", "unlimited"), false, "cache-max-age", "/ip/dhcp-server", "/ipv6/dhcp-server")
	one(words("none", "unlimited"), false, "lease-max", "/ip/dhcp-server", "/ip/dhcp-server/network", "/ipv6/dhcp-server")
	one(words("none", "unlimited"), false, "packet-rate-limit", "/ip/dhcp-server/class", "/ipv6/dhcp-server/class")
	one(words("none", "unlimited"), false, "lease-limit", "/ip/dhcp-server/class", "/ipv6/dhcp-server/class")
	one(words("none", "unlimited"), false, "dns-ttl-max", "/ip/dhcp-server/network")
	one(words("off", "none"), false, "reclaim-interval", "/ip/dhcp-server/settings", "/ipv6/dhcp-server/settings")
	one(words("off", "none"), false, "flush-reclaimed-interval", "/ip/dhcp-server/settings", "/ipv6/dhcp-server/settings")
	one(words("off", "none"), false, "lfc-interval", "/ip/dhcp-server/settings", "/ipv6/dhcp-server/settings")
	one(words("off", "none"), false, "other-server-probe", "/ip/dhcp-server/settings")
	one(words("null", "none"), false, "mac-address", "/ip/neighbor")
	one(words("infinite", "unlimited"), false, "preferred-lifetime", "/ipv6/dhcp-server", "/ipv6/dhcp-server/class")
	one(words("infinite", "unlimited"), false, "valid-lifetime", "/ipv6/dhcp-server")
	one(words("infinite", "unlimited"), false, "min-preferred-lifetime", "/ipv6/dhcp-server")
	one(words("infinite", "unlimited"), false, "max-preferred-lifetime", "/ipv6/dhcp-server")
	one(words("infinite", "unlimited"), false, "min-valid-lifetime", "/ipv6/dhcp-server")
	one(words("infinite", "unlimited"), false, "max-valid-lifetime", "/ipv6/dhcp-server")
	one(words("none", "unlimited"), false, "delegation-max", "/ipv6/dhcp-server")
	one(words("infinity", "unlimited"), false, "dns-lifetime", "/ipv6/nd")
	one(words("infinity", "unlimited"), false, "dnssl-lifetime", "/ipv6/nd")
	one(words("infinity", "unlimited"), false, "route-lifetime", "/ipv6/nd")
	one(words("infinity", "unlimited"), false, "valid-lifetime", "/ipv6/nd/prefix")
	one(words("infinity", "unlimited"), false, "preferred-lifetime", "/ipv6/nd/prefix")
	one(words("none", "unlimited"), false, "idle-timeout", "/system/console", "/system/shell")
	one(words("off", "none"), false, "netlink-overrun-resync", "/system/ha/sync")
	one(words("off", "none"), false, "memory-warn", "/system/health/settings")
	one(words("never", "none"), false, "drift-alarm-after", "/system/health/settings")
	one(words("none", "unlimited"), false, "per-source-max-startups", "/system/service/ssh")
	one(words("none", "unlimited"), false, "download-rate", "/system/update")
	one(words("never", "unlimited"), false, "expires", "/system/user/root-key", "/system/user/ssh-key", "/system/user/api-token")
	add(rename{Path: "/tool/bandwidth-server", Field: "max-run", Arg: "run"})

	// Enums that become a bool.
	add(
		rename{Path: "/firewall/policy", Field: "offload", ToBool: map[string]bool{"on": true, "off": false}},
		rename{Path: "/firewall/settings", Field: "connection-log", ToBool: map[string]bool{"on": true, "off": false}},
		rename{Path: "/system/settings", Field: "smt", ToBool: map[string]bool{"on": true, "off": false}},
		rename{Path: "/system/settings", Field: "module-lock", ToBool: map[string]bool{"yes": true, "no": false}},
	)

	// Enums with switch words.
	one(words("inherit", "inherit", "off", "none", "lz4", "lz4", "zstd", "zstd"), true, "compression", "/container/mount")
	one(words("off", "no", "on", "yes", "auto", "auto"), true, "events", "/firewall/conntrack")
	logInvalid := words("off", "none")
	for _, p := range []string{"1", "6", "17", "41", "136", "255"} {
		logInvalid[p] = p
	}
	one(logInvalid, true, "log-invalid", "/firewall/conntrack")
	one(words("off", "none", "maxmind", "maxmind", "file", "file"), true, "provider", "/firewall/ip-database")
	one(words("GeoLite2-ASN", "GeoLite2-ASN", "off", "none"), true, "asn-edition", "/firewall/ip-database")
	one(words("off", "none", "GeoLite2-City", "GeoLite2-City", "GeoIP2-City", "GeoIP2-City"), true, "city-edition", "/firewall/ip-database")
	one(words("off", "no", "auto", "auto"), true, "hairpin", "/firewall/nat")
	one(words("off", "no", "software", "software", "hardware-if-available", "hardware-if-available"), true, "flow-offload", "/firewall/settings")
	one(words("off", "no", "strict", "strict", "loose", "loose"), true, "rpf", "/firewall/zone")
	one(arpWords, true, "arp", "/interface/bond", "/interface/bridge", "/interface/ethernet", "/interface/usb-tether", "/interface/veth", "/interface/vlan")
	one(words("disabled", "no", "temporary-query", "temporary-query", "permanent", "permanent"), true, "multicast-router", "/interface/bridge", "/interface/bridge/port")
	for _, f := range []string{"rx-flow-control", "tx-flow-control"} {
		one(words("on", "yes", "off", "no", "auto", "auto", "driver", "driver"), true, f, "/interface/ethernet")
	}
	for _, f := range []string{"gro", "gso", "tso", "lro", "rx-checksum", "tx-checksum", "rx-vlan", "tx-vlan", "sg", "rx-hash", "ntuple", "eee", "eee-tx-lpi"} {
		one(onOffDriver, true, f, "/interface/ethernet")
	}
	one(words("auto", "auto", "on", "yes", "off", "no"), true, "mdix", "/interface/ethernet")
	one(words("auto", "auto", "off", "none", "rs", "rs", "baser", "baser", "llrs", "llrs"), true, "fec-mode", "/interface/ethernet")
	for _, f := range []string{"gro", "gro-list", "udp-gro-forwarding", "gso", "tso", "sg", "rx-checksum", "tx-checksum", "rx-vlan", "tx-vlan"} {
		one(onOffDriver, true, f, "/interface/veth")
	}
	one(words("stale", "stale", "always", "always", "off", "no"), true, "endpoint-refresh", "/interface/wireguard/peer")
	one(words("disable", "no", "none", "none", "ptr", "ptr", "both", "both"), true, "fqdn", "/ip/dhcp-client")
	one(words("off", "no", "mode-1", "mode-1", "mode-2", "mode-2", "mode-3", "mode-3"), true, "no-pmtu-disc", "/ip/settings")
	one(words("disabled", "no", "random-offset", "random-offset", "enabled", "yes"), true, "tcp-timestamps", "/ip/settings")
	one(words("off", "no", "on-black-hole", "on-black-hole", "always", "always"), true, "tcp-mtu-probing", "/ip/settings")
	one(words("off", "no", "on", "yes", "prefer", "prefer"), true, "use-tempaddr", "/ip/settings/interface")
	one(words("off", "no", "safe", "safe", "all", "all"), true, "sysrq", "/system/console")
	one(onOffAuto, true, "expectation-sync", "/system/ha/sync")
	one(lldpWords, true, "mode", "/system/lldp")
	one(lldpWords, true, "default-mode", "/system/lldp/settings")
	one(words("stable", "stable", "testing", "testing", "off", "none"), true, "channel", "/system/update")
	// /system/user/preferences color and unicode are personal rows, not config: the type's aliases read
	// the old words, and the schema migration does not see them.
	return t
}

// RenameInfo is one rename of schema version 3 as the tests outside this package see it.
type RenameInfo struct {
	Path, Old, New string
	Invert         bool
	Words          map[string]string
	Closed         bool
	ToBool         map[string]bool
	Arg            string
}

// RenamesV3 is the table of version 3 renames, copied, for the tests that check it against the registry
// and the catalogue.
func RenamesV3() []RenameInfo {
	out := make([]RenameInfo, 0, len(renamesV3))
	for _, r := range renamesV3 {
		n := r.To
		if n == "" {
			n = r.Field
		}
		out = append(out, RenameInfo{Path: r.Path, Old: r.Field, New: n, Invert: r.Invert, Words: r.Words, Closed: r.Closed, ToBool: r.ToBool, Arg: r.Arg})
	}
	return out
}
