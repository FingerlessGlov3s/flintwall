// Package ipcfg declares the /ip config area M3 builds: addresses, neighbours and the
// sysctl-backed IP settings.
package ipcfg

import (
	"crypto/rand"
	"errors"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

const (
	live    = schema.Live
	flap    = schema.Flap
	general = "General"
)

func f(name string, t schema.Type, def any, imp schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Default: def, Impact: imp, Group: group, Help: help}
}

func req(name string, t schema.Type, imp schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Required: true, Impact: imp, Group: group, Help: help}
}

func st(name string, t schema.Type, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: t, Help: help}
}

func act(name, help string) schema.Action { return schema.Action{Name: name, Help: help} }

var (
	anyStr   = schema.String(128)
	counter  = schema.Int(0, 1<<62)
	lifetime = schema.Or(schema.Int(0, 1<<32-2).In("s"), "unlimited")
	v6Only   = "IPv6 only."
)

// StableSecret is an interface's RFC 7217 secret: 128 bits, written as an IPv6 address, as the
// kernel takes it. auto makes a random one.
var StableSecret = schema.SecretType{Check: stableSecretCheck, Generate: stableSecretGenerate, Canon: func(plain []byte) []byte {
	v, err := ParseStableSecret(plain)
	if err != nil {
		return plain
	}
	return []byte(netip.AddrFrom16(v).String())
}}

// stableSecretCheck refuses anything the kernel wouldn't take. Its error doesn't quote the value.
func stableSecretCheck(plain []byte) error {
	if _, err := ParseStableSecret(plain); err != nil {
		return err
	}
	return nil
}

// ParseStableSecret reads a secret as the kernel would: an IPv6 address, with no zone.
func ParseStableSecret(plain []byte) ([16]byte, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(string(plain)))
	if err != nil || !a.Is6() || a.Zone() != "" {
		return [16]byte{}, errors.New("must be 128 bits written as an IPv6 address, such as 2001:db8:1234:5678:9abc:def0:1234:5678")
	}
	return a.As16(), nil
}

func stableSecretGenerate() ([]byte, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	return []byte(netip.AddrFrom16(b).String()), nil
}

// addrFields are an address table's fields, for one family: v6 says IPv6.
func addrFields(v6 bool) []schema.Field {
	fam, bits, example := "ipv4", int64(32), "192.0.2.1"
	if v6 {
		fam, bits, example = "ipv6", 128, "2001:db8::1"
	}
	addr := schema.PrefixType{Family: fam, AllowHost: true, AllowBare: true}
	bare := map[bool]string{false: "/32", true: "/128"}[v6]
	out := []schema.Field{
		req("address", addr, flap, general, "A prefix, or a bare address meaning "+bare+". Editing removes and re-adds it, which drops prefix routes and may close sockets."),
		req("interface", schema.IfName, flap, general, "The interface the address goes on. It may not exist yet: the address is applied when it appears."),
		f("network", schema.IPType{Family: fam}, nil, flap, general, "Only for a point-to-point link: the far end's address, such as "+example+". Usually unset. When set, the address is installed in point-to-point form (the kernel calls the far end the peer)"+map[bool]string{false: " and no broadcast address is used", true: ""}[v6]+". The network an address covers is worked out from the prefix and shown in status as effective-network."),
	}
	if !v6 {
		out = append(out,
			f("broadcast", schema.Or(schema.IPType{Family: "ipv4"}, "auto"), "auto", flap, general, "auto gives none on /31, /32 and the point-to-point form."),
			f("label", schema.String(15), nil, flap, general, "The label the address is shown with, up to 15 characters. It has to start with the interface's name. It has no effect on routing."),
			f("scope", schema.Or(schema.Int(0, 255), "global", "site", "link", "host"), nil, flap, general, "How far the address is valid: global, site, link or host, or a number from 0 to 255. Unset is global, or host for 127.0.0.0/8."))
	}
	out = append(out,
		f("preferred-lifetime", lifetime, "unlimited", live, "Lifetime", "Seconds, or unlimited. When it runs out the address is deprecated: it still answers, but is no longer chosen as the source of new outgoing connections."),
		f("valid-lifetime", lifetime, "unlimited", live, "Lifetime", "Seconds, or unlimited. The kernel removes the address when it runs out. Must not be shorter than preferred-lifetime."),
		f("noprefixroute", schema.Bool, false, flap, general, "Don't add the connected-network route the kernel normally makes for this address, so any route to that network has to come from /routing."))
	if v6 {
		out = append(out,
			f("advertise", schema.Enum("yes", "no", "auto"), "auto", live, general, "Only takes effect if /ipv6/nd is on for the interface. auto means yes for a /64."),
			f("from-pool", schema.String(64).Suggesting("/ipv6/pool", "name"), nil, flap, general, "The prefix comes from this /ipv6/pool, cut at its prefix-length and picked by subnet-id, and address gives the host part, as ::1/64. It follows the pool when its prefix changes, and waits while it has none."),
			f("no-dad", schema.Bool, false, flap, general, "Skip duplicate address detection, useful on tunnels."))
	}
	out = append(out,
		f("peer-prefix", schema.Int(0, bits), nil, flap, general, "The far end's prefix length, with network, as peer "+map[bool]string{false: "198.51.100.0/30", true: "2001:db8:ff::/64"}[v6]+". Unset is a single host."),
		f("route-metric", schema.Int(0, 1<<32-1), nil, flap, general, "Metric of the connected-network route the kernel makes for this address. Usually left alone."))
	if v6 {
		out = append(out,
			f("eui-64", schema.Bool, false, flap, general, "On a /64: the host part is made from the interface's MAC address."),
			f("subnet-id", schema.Or(schema.Matching(4, `^[0-9a-fA-F]{1,4}$`, "must be up to 4 hex digits").WithSample("1"), "auto"), "auto", flap, general, "Which piece of the pool, with from-pool, as hex: 10 of a /48 at /64 is <prefix>:10::/64. auto picks one once and keeps it."),
			f("optimistic", schema.Bool, false, flap, general, "Use the address while duplicate detection runs, as RFC 4429 has it."),
			f("home", schema.Bool, false, flap, general, "A mobile IPv6 home address, RFC 6275."),
			f("mngtmpaddr", schema.Bool, false, flap, general, "Make temporary addresses from this one's prefix. Needs use-tempaddr and a /64."))
	}
	return append(out,
		f("autojoin", schema.Bool, false, flap, general, "For a multicast address: join its group on the link."),
		f("proto", schema.Int(0, 255), nil, flap, general, "The routing protocol number the kernel records as this address's origin, 0 to 255. Unset leaves it 0. Status owner says who made the address either way."))
}

// addrStatus is an address table's status, for one family.
func addrStatus(v6 bool) []schema.StatusField {
	out := []schema.StatusField{
		st("present", schema.Bool, "The kernel has this address on this interface."),
		st("missing-reason", anyStr, "Why the address isn't on the interface: disabled, interface-missing, "+map[bool]string{false: "", true: "waiting-for-pool, mtu-below-1280, dad-failed, "}[v6]+"expired, apply-error or removed-externally."),
		st("dynamic", schema.Bool, "True when the address wasn't configured by this row: its owner isn't static."),
		st("owner", anyStr, "Who made the address: static (this row), "+map[bool]string{false: "", true: "slaac, "}[v6]+"kernel, external (added outside Flintwall), or the name of what published it, such as /"+map[bool]string{false: "ip", true: "ipv6"}[v6]+"/dhcp-client eth1 for a lease."),
		st("family", anyStr, "The address family: "+map[bool]string{false: "ipv4", true: "ipv6"}[v6]+"."),
		st("effective-network", anyStr, "The network the address covers: the far end's address when point-to-point, otherwise worked out from the prefix."),
		st("actual-interface", anyStr, "The device that carries the address now."),
		st("vrf", anyStr, "The VRF the interface is in, or main when it is in none."),
	}
	if !v6 {
		out = append(out, st("secondary", schema.Bool, "True for a secondary address. Removing the primary one flushes the secondaries too, unless promote-secondaries is on."))
	}
	if v6 {
		out = append(out,
			st("tentative", schema.Bool, "True while duplicate address detection is running. The address isn't used yet, unless it is optimistic."),
			st("dad-failed", schema.Bool, "True when duplicate address detection found another host using the address, so it isn't used."))
	}
	out = append(out, st("deprecated", schema.Bool, "True when the address is past its preferred lifetime: still valid, but not chosen as a source for new connections."))
	if v6 {
		out = append(out,
			st("temporary", schema.Bool, "True for a privacy (temporary) address."))
	}
	out = append(out, st("permanent", schema.Bool, "True when the address has no lifetime limit."))
	if v6 {
		out = append(out,
			st("global", schema.Bool, "True for an address of global scope."),
			st("link-local", schema.Bool, "True for a link-local address."))
	}
	return append(out,
		st("valid-remaining", schema.Timespan("s").OrUnlimited(), "Time left of the valid lifetime: forever, or seconds."),
		st("preferred-remaining", schema.Timespan("s").OrUnlimited(), "Time left of the preferred lifetime: forever, or seconds."))
}

// Address is one IPv4 address on one interface; Address6 one IPv6 address (A-5212).
var (
	Address = schema.Object{
		Path: ipfam.Address4, Title: "IPv4 addresses", Kind: schema.Collection, KernelView: true,
		Help:   "IPv4 addresses on the interfaces: print lists these rows, and print kernel lists every IPv4 address the kernel has, whoever made it. IPv6 addresses are in /ipv6/address.",
		Fields: addrFields(false), Status: addrStatus(false),
		Actions: []schema.Action{{Name: "reapply", Help: "Reinstalls this row from config, and reports the kernel's answer.", Scope: schema.ScopeRow}},
	}
	Address6 = schema.Object{
		Path: ipfam.Address6, Title: "IPv6 addresses", Kind: schema.Collection, KernelView: true,
		Help:   "IPv6 addresses on the interfaces: print lists these rows, and print kernel lists every IPv6 address the kernel has, link-local ones and learnt ones too. IPv4 addresses are in /ip/address.",
		Fields: addrFields(true), Status: addrStatus(true),
		Actions: []schema.Action{{Name: "reapply", Help: "Reinstalls this row from config, and reports the kernel's answer.", Scope: schema.ScopeRow}},
	}
)

// neighborObject is a static neighbour table, for one family.
func neighborObject(v6 bool) schema.Object {
	fam, path, title, help, proto := "ipv4", ipfam.Neighbor4, "IPv4 neighbours", "Static ARP entries: print lists these rows, and print kernel lists the whole ARP table, learnt entries too. IPv6 neighbours are in /ipv6/neighbor.", "ARP"
	if v6 {
		fam, path, title, help, proto = "ipv6", ipfam.Neighbor6, "IPv6 neighbours", "Static neighbour discovery entries: print lists these rows, and print kernel lists the whole neighbour table, learnt entries too. IPv4 neighbours are in /ip/neighbor.", "neighbour discovery"
	}
	ip := schema.IPType{Family: fam}
	fields := []schema.Field{
		req("address", ip, live, general, "The neighbour's address."),
		req("interface", schema.IfName, live, general, "The interface the neighbour is reached on. The entry is installed again if the interface returns."),
		f("mac-address", schema.Or(schema.MAC, "none"), nil, live, general, "The neighbour's MAC address, or none on a NOARP device. Required unless the entry is published."),
		f("state", schema.Enum("permanent", "noarp", "reachable", "stale"), "permanent", live, general, "permanent never ages out. noarp is accepted without any validation. reachable and stale age like a learnt entry."),
		f("published", schema.Bool, false, live, general, "A proxy entry: answers for address on this interface"+map[bool]string{false: ".", true: ", with proxy-ndp on the interface in /ipv6/settings/interface."}[v6]),
	}
	if v6 {
		fields = append(fields, f("router", schema.Bool, false, live, general, "Mark the neighbour as a router, as neighbour discovery does."))
	}
	fields = append(fields,
		f("managed", schema.Bool, false, live, general, "The kernel keeps the entry resolved itself, so a gateway's entry is always fresh. Takes no mac-address."),
		f("extern-learn", schema.Bool, false, live, general, "Mark the entry as learnt outside the kernel's own resolution, so garbage collection never removes it."),
		f("disabled", schema.Bool, false, live, general, "Removes the entry. The row stays in config."))
	status := []schema.StatusField{
		st("state", schema.StateWords("reachable=ok,stale=warning,delay=warning,probe=warning,failed=error,incomplete=warning,noarp=off,permanent=ok,none=off"), "The kernel's state for the entry: reachable, stale, delay, probe, failed, incomplete, noarp, permanent or none."),
		st("dynamic", schema.Bool, "True when no config row matches: the kernel learnt it."),
		st("owner", anyStr, "Who made the entry: static (a config row) or kernel."),
		st("family", anyStr, "The address family: "+fam+"."),
	}
	if v6 {
		status = append(status, st("is-router", schema.Bool, "True when neighbour discovery marked the neighbour as a router."))
	}
	status = append(status,
		st("used-seconds", schema.Timespan("s"), "Seconds since the entry was last used."),
		st("confirmed-seconds", schema.Timespan("s"), "Seconds since the neighbour last confirmed it is reachable."),
		st("updated-seconds", schema.Timespan("s"), "Seconds since the entry last changed."),
		st("vrf", anyStr, "The VRF the entry is in, or main when it is in none."))
	return schema.Object{
		Path: path, Title: title, Kind: schema.Collection, KernelView: true, Help: help, Fields: fields, Status: status,
		Actions: []schema.Action{
			{Name: "flush", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Deletes dynamic (learnt) " + proto + " entries, optionally only those of one interface. Static entries stay.", Args: []schema.Field{
				{Name: "interface", Type: schema.IfName, Help: "Only this interface."},
			}},
			{Name: "remove-dynamic", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Deletes one dynamic entry.", Args: []schema.Field{
				req("address", ip, live, general, "The entry's address."),
				req("interface", schema.IfName, live, general, "The entry's interface."),
			}},
		},
	}
}

// Neighbor is the IPv4 static neighbour (ARP) table; Neighbor6 the IPv6 one (A-5213).
var (
	Neighbor  = neighborObject(false)
	Neighbor6 = neighborObject(true)
)

var (
	gcThresh     = schema.Int(1, 1<<31)
	hashPolicy   = schema.Enum("l3", "l4", "l3-inner", "custom")
	inheritYesNo = schema.Enum("inherit", "yes", "no")
)

// Settings is the global row of /ip/settings: IPv4's, and the socket and TCP knobs the kernel keeps under
// net.ipv4 that apply to both families (A-5215).
var Settings = schema.Object{
	Path: ipfam.Settings4, Title: "IPv4 settings", Kind: schema.Singleton,
	Help: "Sysctl-backed IPv4 settings for the whole box, and the socket and TCP settings the kernel keeps with IPv4 that apply to IPv6 as well. IPv6's are in /ipv6/settings; per-interface rows are in /ip/settings/interface.",
	Fields: []schema.Field{
		f("forward", schema.Bool, true, live, "IP", "Forward IPv4 packets between interfaces. Turned on last at boot, after the firewall and every interface, so nothing forwards unfiltered."),
		f("rp-filter", schema.Enum("no", "strict", "loose"), "loose", live, "Filtering", "Reverse-path filtering for every interface: no, strict (drop a packet that wouldn't leave by the interface it came in on) or loose (drop only a packet with no route back at all). Loose by default, as BGP and policy tables are asymmetric. Set strict per interface on LANs."),
		f("accept-redirects", schema.Bool, false, live, "Filtering", "Accept ICMP redirects, which let another router change this box's routes. Leave off."),
		f("send-redirects", schema.Bool, false, live, "Filtering", "Send ICMP redirects that tell hosts of a better router. Off, as a firewall shouldn't teach hosts to bypass it."),
		f("secure-redirects", schema.Bool, false, live, "Filtering", "Accept redirects only from gateways already in the routing table. No effect with accept-redirects off."),
		f("accept-source-route", schema.Bool, false, live, "Filtering", "Accept packets that choose their own path (source routing). Leave off."),
		f("log-martians", schema.Bool, false, live, "Filtering", "Log packets with impossible source addresses. Off to avoid log floods: turn it on per interface while debugging."),
		f("tcp-syncookies", schema.Enum("no", "yes", "force"), "yes", live, "TCP", "SYN cookies keep a listener answering under a SYN flood: no, yes (only when the queue is full) or force (always). Applies to IPv4 and IPv6."),
		f("tcp-l3mdev-accept", schema.Bool, false, live, "VRF", "Let a TCP listener in the default VRF accept connections that arrive in other VRFs. Applies to IPv4 and IPv6."),
		f("udp-l3mdev-accept", schema.Bool, false, live, "VRF", "Let a UDP socket in the default VRF receive packets that arrive in other VRFs. Applies to IPv4 and IPv6."),
		f("raw-l3mdev-accept", schema.Bool, true, live, "VRF", "Let a raw socket in the default VRF receive packets that arrive in other VRFs. Applies to IPv4 and IPv6."),
		f("multipath-hash-policy", hashPolicy, "l3", live, "Multipath", "What IPv4 multipath routes hash on to pick a next hop: l3 (the addresses), l4 (addresses and ports), l3-inner (the inner packet's addresses, for tunnels) or custom (multipath-hash-fields)."),
		f("multipath-use-neighbor", schema.Bool, true, live, "Multipath", "Skip the next hops of an IPv4 multipath route whose neighbour entry has failed."),
		f("local-port-range", schema.ListType{Elem: schema.Int(1, 65535), MinLen: 2, MaxLen: 2}, []any{32768, 60999}, live, "Sockets", "The lowest and highest port the kernel picks for this box's own outgoing connections, as two numbers. Applies to IPv4 and IPv6."),
		f("ip-nonlocal-bind", schema.Bool, false, live, "Sockets", "Let a service bind an IPv4 address that isn't on the box yet, such as one a PPP session will bring. Needed by services that start before the address exists."),
		f("no-pmtu-disc", schema.Enum("no", "mode-1", "mode-2", "mode-3"), "no", live, "MTU", "Path MTU discovery mode for this box's own connections. no is normal discovery. mode-1 to mode-3 are the kernel's weaker modes, which ignore or limit ICMP fragmentation-needed messages. The kernel warns against mode-3 globally."),
		f("fwmark-reflect", schema.Bool, false, live, "Marks", "IPv4 replies the kernel makes itself, such as TCP resets and ping replies, carry the mark of the packet they answer, so policy routing sends them back the way the request came."),
		f("icmp-rate-limit", schema.Int(0, 1<<31).In("ms"), 1000, live, "ICMP", "The least time in milliseconds between ICMP errors sent to one destination, for the types in icmp-rate-mask. 0 disables the limit."),
		f("icmp-errors-use-inbound-address", schema.Bool, false, live, "ICMP", "Source ICMP errors from the address of the interface the packet came in on, so a traceroute through a VPN shows the inbound address."),
		f("icmp-echo-ignore-broadcasts", schema.Bool, true, live, "ICMP", "Don't answer pings sent to a broadcast or multicast address."),
		f("neighbor-gc-thresh1", gcThresh, 1024, live, "Neighbours", "Size of the neighbour (ARP) table below which the kernel never collects entries."),
		f("neighbor-gc-thresh2", gcThresh, 2048, live, "Neighbours", "Soft limit on neighbour entries: above it the kernel starts collecting, and lets the table stay over it for up to 5 seconds."),
		f("neighbor-gc-thresh3", gcThresh, 4096, live, "Neighbours", "Hard limit on neighbour entries: the table never grows past it, and a new neighbour is refused until old entries go."),
		f("tcp-timestamps", schema.Enum("no", "random-offset", "yes"), "random-offset", live, "TCP", "TCP timestamps for this box's own connections. random-offset hides the uptime. Applies to IPv4 and IPv6."),
		f("tcp-mtu-probing", schema.Enum("no", "on-black-hole", "always"), "no", live, "TCP", "Path MTU probing for this box's own TCP connections: no, on-black-hole (only after a suspected black hole) or always. Applies to IPv4 and IPv6."),
		f("multipath-hash-fields", schema.Int(0, 1<<32-1), 7, live, "Multipath", "The kernel's bit mask of what a custom IPv4 multipath hash covers. Used only with the custom hash policy. The default 7 is source address, destination address and protocol."),
		f("local-reserved-ports", schema.Set(portRange, 256), nil, live, "Sockets", "Ports and ranges, such as 8080 or 9000-9010, that automatic port choice never picks, so a service can bind them later. The ports this box's own services and enabled tunnels listen on are kept out as well, without being listed here. Applies to IPv4 and IPv6."),
		f("unprivileged-port-start", schema.Int(0, 65535), 1024, live, "Sockets", "The lowest port a process without root may bind. 1024 is the usual rule. Applies to IPv4 and IPv6."),
		f("ip-dynaddr", schema.Enum("no", "yes", "verbose"), "no", live, "Sockets", "When a dial-up interface's address changes, rewrite the source address of this box's own sockets: no, yes, or verbose (which also logs it)."),
		f("min-pmtu", schema.Int(68, 65535).In("bytes"), 552, live, "MTU", "The lowest path MTU, in bytes, that the kernel believes from an ICMP message."),
		f("forward-use-pmtu", schema.Bool, false, live, "MTU", "Use learnt path MTUs for forwarded traffic, which lets anyone who can send ICMP shrink them."),
		f("default-ttl", schema.Int(1, 255), 64, live, "IP", "TTL of this box's own IPv4 packets."),
		f("tcp-fwmark-accept", schema.Bool, false, live, "Marks", "Connections this box accepts take the firewall mark of the SYN that opened them. Applies to IPv4 and IPv6."),
		f("icmp-rate-mask", schema.Int(0, 1<<31-1), 6168, live, "ICMP", "Bit mask of the ICMP types icmp-rate-limit applies to. The default 6168 is destination unreachable, source quench, time exceeded and parameter problem."),
		f("icmp-echo-ignore-all", schema.Bool, false, live, "ICMP", "Ignore every IPv4 ping. A firewall rule is usually the better place."),
		f("icmp-ignore-bogus-errors", schema.Bool, true, live, "ICMP", "Don't log ICMP errors that break the rules, such as an error sent to a broadcast address."),
		f("frag-high-thresh", schema.Int(1, 1<<31-1).In("bytes"), nil, live, "Fragments", "Memory for IPv4 reassembly before the kernel drops fragments. Unset is the kernel's 4 MiB. Can't go below the low threshold, 3 MiB."),
		f("frag-time", schema.Int(1, 1<<31-1).In("s"), nil, live, "Fragments", "Seconds a fragment waits for the rest of its packet. Unset is the kernel's 30."),
		f("neighbor-gc-stale-time", schema.Int(1, 1<<31-1).In("s"), nil, live, "Neighbours", "Seconds a stale neighbour entry stays before it can be collected. Unset is the kernel's 60."),
		// A-5131 to A-5133, A-121: node-specific, as each box of a pair has its own boot and management port.
		{Name: ManagementFrom, Type: schema.Enum(MgmtFromBoot, MgmtFromConfig), Default: MgmtFromBoot, Impact: live, Group: "IP", NodeSpecific: true,
			Help: "Who keeps the management port's static addresses and default routes, of both families. boot: the boot sets them from what the installer recorded, before the core runs, and they are not config rows, so the port can't be one WAN of several. config: they are this config's /ip/address, /ipv6/address, /ip/route and /ipv6/route rows, with distance, checks and failover like any other WAN's, and the boot's are taken away when the core applies. The boot still brings the port up from its record either way, so a box whose core won't start is reached as before. A change needs a confirm."},
	},
}

// Settings6 is the global row of /ipv6/settings (A-5215). The new knobs at the end are the kernel's IPv6
// settings the mixed table never had, each defaulting to the kernel's own value (A-5270).
var Settings6 = schema.Object{
	Path: ipfam.Settings6, Title: "IPv6 settings", Kind: schema.Singleton,
	Help: "Sysctl-backed IPv6 settings for the whole box. The socket and TCP settings that apply to both families are in /ip/settings; per-interface rows are in /ipv6/settings/interface.",
	Fields: []schema.Field{
		f("forward", schema.Bool, true, live, "IP", "Forward IPv6 packets between interfaces. It sets every interface to the same value; per-interface forwarding rows are applied again after it."),
		f("accept-redirects", schema.Bool, false, live, "Filtering", "Accept ICMPv6 redirects, which let another router change this box's routes. Leave off."),
		f("accept-source-route", schema.Bool, false, live, "Filtering", "Accept packets that choose their own path (source routing). Leave off. Off writes -1, as 0 still accepts type 2."),
		f("multipath-hash-policy", hashPolicy, "l3", live, "Multipath", "What IPv6 multipath routes hash on to pick a next hop: l3 (the addresses and flow label), l4 (addresses and ports), l3-inner (the inner packet's addresses, for tunnels) or custom (multipath-hash-fields)."),
		f("multipath-hash-fields", schema.Int(0, 1<<32-1), 7, live, "Multipath", "The kernel's bit mask of what a custom IPv6 multipath hash covers. Used only with the custom hash policy. The default 7 is source address, destination address and protocol."),
		f("ip-nonlocal-bind", schema.Bool, false, live, "Sockets", "Let a service bind an IPv6 address that isn't on the box yet, such as one a PPP session will bring."),
		f("fwmark-reflect", schema.Bool, false, live, "Marks", "IPv6 replies the kernel makes itself, such as TCP resets and ping replies, carry the mark of the packet they answer, so policy routing sends them back the way the request came."),
		f("hop-limit", schema.Int(1, 255), 64, live, "IP", "Hop limit of this box's own IPv6 packets, on every interface."),
		f("icmp-rate-limit", schema.Int(0, 1<<31-1).In("ms"), 100, live, "ICMP", "The least time in milliseconds between ICMPv6 errors sent to one destination, for the types in icmp-rate-mask. 0 disables the limit."),
		f("neighbor-gc-thresh1", gcThresh, 1024, live, "Neighbours", "Size of the neighbour (NDP) table below which the kernel never collects entries."),
		f("neighbor-gc-thresh2", gcThresh, 2048, live, "Neighbours", "Soft limit on neighbour entries: above it the kernel starts collecting, and lets the table stay over it for up to 5 seconds."),
		f("neighbor-gc-thresh3", gcThresh, 4096, live, "Neighbours", "Hard limit on neighbour entries: the table never grows past it, and a new neighbour is refused until old entries go."),
		f("neighbor-gc-stale-time", schema.Int(1, 1<<31-1).In("s"), nil, live, "Neighbours", "Seconds a stale neighbour entry stays before it can be collected. Unset is the kernel's 60."),
		f("route-max-size", schema.Int(1, 1<<31-1).In("count"), nil, live, "IP", "Most IPv6 routes in the route cache. Unset is the kernel's, which on 6.18 is no limit."),
		f("icmp-echo-ignore-all", schema.Bool, false, live, "ICMP", "Ignore every IPv6 ping. A firewall rule is usually the better place."),
		f("icmp-echo-ignore-multicast", schema.Bool, false, live, "ICMP", "Don't answer pings sent to a multicast address."),
		f("icmp-echo-ignore-anycast", schema.Bool, false, live, "ICMP", "Don't answer pings sent to an anycast address."),
		f("icmp-rate-mask", schema.Set(schema.Matching(7, `^[0-9]{1,3}(-[0-9]{1,3})?$`, "must be an ICMPv6 type, 0 to 255, or a range such as 0-1").WithSample("0-1"), 64), []any{"0-1", "3-127"}, live, "ICMP", "The ICMPv6 types icmp-rate-limit applies to, as types and ranges. The kernel's default is 0-1 and 3-127: the errors except packet too big, which path MTU discovery needs."),
		f("frag-high-thresh", schema.Int(1, 1<<31-1).In("bytes"), nil, live, "Fragments", "Memory for IPv6 reassembly before the kernel drops fragments. Unset is the kernel's 4 MiB. Can't go below the low threshold, 3 MiB."),
		f("frag-time", schema.Int(1, 1<<31-1).In("s"), nil, live, "Fragments", "Seconds a fragment waits for the rest of its packet. Unset is the kernel's 60."),
		f("auto-flowlabels", schema.Enum("no", "yes", "optional", "forced"), "yes", live, "Flow label", "Flow labels on this box's own packets: no, yes (on unless a socket turns them off), optional (off unless a socket turns them on) or forced (always)."),
		f("flowlabel-consistency", schema.Bool, true, live, "Flow label", "Refuse a socket's flow label that doesn't match its flow."),
		f("flowlabel-state-ranges", schema.Bool, false, live, "Flow label", "Split the flow label space: the lower half for automatic labels, the upper half for labels sockets ask for."),
		f("flowlabel-reflect", schema.Int(0, 7), 0, live, "Flow label", "The kernel's bit mask of replies that take the flow label of the packet they answer: 1 established TCP connections, 2 TCP resets and timewait replies, 4 ICMPv6 echo replies. 0 is none."),
		f("max-dst-opts-number", schema.Int(-1<<31, 1<<31-1), 8, live, "Extension headers", "The most options a destination options header may carry; a negative number is the most unknown ones, with any number of known ones."),
		f("max-hbh-opts-number", schema.Int(-1<<31, 1<<31-1), 8, live, "Extension headers", "The most options a hop-by-hop options header may carry; a negative number is the most unknown ones, with any number of known ones."),
		f("max-dst-opts-length", schema.Int(0, 1<<31-1).In("bytes"), nil, live, "Extension headers", "The longest destination options header taken, in bytes. Unset is the kernel's, no limit."),
		f("max-hbh-opts-length", schema.Int(0, 1<<31-1).In("bytes"), nil, live, "Extension headers", "The longest hop-by-hop options header taken, in bytes. Unset is the kernel's, no limit."),
	},
}

// ManagementFrom is /ip/settings' field that says who keeps the management port's static address and
// default routes, and its two words (A-121).
const (
	ManagementFrom = "management-from"
	MgmtFromBoot   = "boot"
	MgmtFromConfig = "config"
)

// MgmtFromIsConfig says the config keeps the management port's address and default routes.
func MgmtFromIsConfig(c *schema.Config) bool {
	r, ok := c.Row(Settings.Path, schema.SingletonID)
	return ok && r.Get(ManagementFrom).IsWord(MgmtFromConfig)
}

// portRange is a port or a range, such as 8080 or 9000-9010.
var portRange = schema.Matching(11, `^[0-9]{1,5}(-[0-9]{1,5})?$`, "must be a port, or a range such as 9000-9010").WithSample("9000-9010")

// SettingsInterface is one interface's row of /ip/settings/interface: its IPv4 settings (A-5216).
var SettingsInterface = schema.Object{
	Path: ipfam.SettingsIf4, Title: "IPv4 settings per interface", Kind: schema.Collection, Key: "interface",
	Help: "Per-interface IPv4 settings. A row always means what it says, as Flintwall keeps conf/all neutral. IPv6's are in /ipv6/settings/interface.",
	Fields: []schema.Field{
		req("interface", schema.IfName, live, general, "The interface these settings are for. It may be missing: they are applied again when it appears."),
		f("rp-filter", schema.Enum("inherit", "no", "strict", "loose"), "inherit", live, "Filtering", "Reverse-path filtering on this interface: inherit the global value, no, strict or loose. The larger of this and the global value applies."),
		f("return-path", schema.Enum("auto", "same-interface", "routes"), "auto", live, "Routing", "Where IPv4 replies to connections that arrived on this interface go. same-interface sends them back out of it. routes follows the routing table. auto picks same-interface when this interface has an IPv4 default route and the box has more than one such interface, and routes otherwise."),
		f("routed-prefix", schema.Set(schema.PrefixType{Family: "ipv4"}, 256), nil, live, "Routing", "Addresses that belong to this interface's provider, such as a routed block of IPv4. While the return path is in effect, anything from them leaves here, and local networks stay local."),
		f("src-valid-mark", schema.Bool, false, live, "Filtering", "Include the packet's firewall mark in the reverse-path lookup, so routing by mark passes the check."),
		f("forwarding", inheritYesNo, "inherit", live, "Routing", "Forward IPv4 packets through this interface: inherit the global value, yes or no."),
		f("accept-redirects", inheritYesNo, "inherit", live, "Filtering", "Accept ICMP redirects on this interface: inherit the global value, yes or no."),
		f("send-redirects", inheritYesNo, "inherit", live, "Filtering", "Send ICMP redirects out of this interface: inherit the global value, yes or no."),
		f("accept-source-route", schema.Enum("inherit", "no"), "inherit", live, "Filtering", "Source-routed packets are never accepted: only inherit and no are allowed, as yes would need the global setting on, which Flintwall keeps off."),
		f("log-martians", inheritYesNo, "inherit", live, "Filtering", "Log packets with impossible source addresses on this interface: inherit the global value, yes or no."),
		f("arp-ignore", schema.Enum("auto", "0", "1", "2", "3", "8"), "auto", live, "ARP", "Which ARP requests are answered. 0 answers for any local address. 1 answers only for an address on the interface the request came in on. 2, 3 and 8 are stricter kernel modes. auto is 0 on an interface with no IPv4 address, and 1 on one with an address."),
		f("arp-announce", schema.Enum("0", "1", "2"), "2", live, "ARP", "Which source address to use in ARP requests: 0 any local address, 1 one in the target's subnet if there is one, 2 the best local address for the target."),
		f("arp-filter", schema.Bool, false, live, "ARP", "Answer ARP only when the route back to the sender leaves by this interface."),
		f("proxy-arp", schema.Bool, false, live, "ARP", "Answer ARP requests for addresses this box routes elsewhere, so hosts on this link reach them through it."),
		f("promote-secondaries", schema.Bool, true, live, "Addresses", "When a primary address is removed, make a secondary one primary. Off, removing a primary flushes every secondary in its subnet."),
		f("ignore-routes-with-linkdown", schema.Bool, true, live, "Routing", "Stop using routes through this interface while its link is down. Off, a route stays in use after the carrier is lost."),
		f("arp-accept", schema.Enum("0", "1", "2"), "0", live, "ARP", "Gratuitous ARP for addresses not in the table: 1 creates entries, 2 only on this interface's subnets."),
		f("domain", dhcpsrv.DomainName, nil, live, "DNS", "The network's domain on this interface, for IPv4: DHCPv4's domain and search list and the names DHCPv4 leases get here take it unless they set their own. IPv6's is in /ipv6/settings/interface, and may differ. A VLAN or bridge has its own row, and takes nothing from the interfaces under it."),
		f("arp-notify", schema.Bool, false, live, "ARP", "Send gratuitous ARP when the interface comes up or its address changes."),
		f("arp-evict-nocarrier", schema.Bool, true, live, "ARP", "Clear the ARP table when the carrier goes."),
		f("drop-gratuitous-arp", schema.Bool, false, live, "ARP", "Drop gratuitous ARP, which stops another host overwriting this box's ARP entries (poisoning)."),
		f("proxy-arp-pvlan", schema.Bool, false, live, "ARP", "Proxy ARP back out of the same interface, for private VLANs."),
		f("arp-timeout", schema.Duration(time.Second, time.Hour), nil, live, "ARP", "How long an IPv4 neighbour stays reachable. Unset is the kernel's 30s. An interface row's own arp-timeout goes ahead of this."),
		f("accept-local", schema.Bool, false, live, "Filtering", "Accept packets with a local source address."),
		f("route-localnet", schema.Bool, false, live, "Filtering", "Route 127.0.0.0/8 on this interface, which DNAT to loopback needs."),
		f("shared-media", schema.Bool, nil, live, "Routing", "Redirects for another subnet on the same medium. Unset is the kernel's, which is on."),
		f("drop-unicast-in-l2-multicast", schema.Bool, false, live, "Filtering", "Drop IP unicast inside link-layer multicast or broadcast."),
		f("medium-id", schema.Int(-1, 1<<31-1), 0, live, "ARP", "Proxy ARP doesn't answer between interfaces with the same id. 0 is unknown, -1 none."),
	},
	Status: []schema.StatusField{
		st("effective-rp-filter", anyStr, "What the kernel uses: the larger of the global value and this interface's."),
		st("effective-return-path", anyStr, "same-interface or routes: what return-path comes to, and why when it is auto."),
		st("return-table", anyStr, "The routing table IPv4 replies look in, and what it holds."),
		st("return-dropped", schema.Counter("count"), "Replies dropped because this interface's table has no way back for them. Counted for forwarded traffic only."),
		st("wan-guard-dropped", schema.Counter("packets"), "Packets that would have left by another WAN with a source that belongs to this one, its addresses, routed or delegated prefixes, dropped after NAT. Should stay 0: a failover ends such flows, so a count is a flow it missed or a translation the other WAN lacks. With two WANs or more."),
		st("effective-arp-ignore", anyStr, "What the kernel uses: the larger of the global value and this interface's."),
		st("effective-arp-announce", anyStr, "What the kernel uses: the larger of the global value and this interface's."),
		st("effective-forwarding", anyStr, "Whether the kernel forwards through this interface, read back from it."),
		st("drift", schema.List(anyStr, 256), "Settings whose kernel value was changed outside Flintwall."),
	},
	Actions: []schema.Action{
		schema.Action{Name: "reapply", Help: "Writes every value again, global ones first and then per interface, and reports any drift it found.", Scope: schema.ScopeRow},
		schema.Action{Name: "show-effective", Help: "The effective value of each setting for this interface, with its source.", Needs: "read", ReadOnly: true, Scope: schema.ScopeRow},
	},
}

// SettingsInterface6 is one interface's row of /ipv6/settings/interface: its IPv6 settings (A-5216).
var SettingsInterface6 = schema.Object{
	Path: ipfam.SettingsIf6, Title: "IPv6 settings per interface", Kind: schema.Collection, Key: "interface",
	Help: "Per-interface IPv6 settings. A row always means what it says, as Flintwall keeps conf/all neutral. IPv4's are in /ip/settings/interface.",
	Fields: []schema.Field{
		req("interface", schema.IfName, live, general, "The interface these settings are for. It may be missing: they are applied again when it appears."),
		f("return-path", schema.Enum("auto", "same-interface", "routes"), "auto", live, "Routing", "Where IPv6 replies to connections that arrived on this interface go. same-interface sends them back out of it. routes follows the routing table. auto picks same-interface when this interface has an IPv6 default route and the box has more than one such interface, and routes otherwise."),
		f("routed-prefix", schema.Set(schema.PrefixType{Family: "ipv6"}, 256), nil, live, "Routing", "Addresses that belong to this interface's provider, such as a routed or delegated block of IPv6. While the return path is in effect, anything from them leaves here, and local networks stay local."),
		f("forwarding", inheritYesNo, "inherit", live, "Routing", "Forward IPv6 packets through this interface: inherit the global value, yes or no."),
		f("accept-redirects", inheritYesNo, "inherit", live, "Filtering", "Accept ICMPv6 redirects on this interface: inherit the global value, yes or no."),
		f("accept-source-route", schema.Enum("inherit", "no"), "inherit", live, "Filtering", "Source-routed packets are never accepted: only inherit and no are allowed, as yes would need the global setting on, which Flintwall keeps off."),
		f("proxy-ndp", schema.Bool, false, live, general, "Answer IPv6 neighbour solicitations for the published entries in /ipv6/neighbor."),
		f("ignore-routes-with-linkdown", schema.Bool, true, live, "Routing", "Stop using routes through this interface while its link is down. Off, a route stays in use after the carrier is lost."),
		f("disable-ipv6", schema.Bool, false, flap, general, "Removes all IPv6 addresses and routes on the interface, including link-local."),
		f("accept-ra", schema.Enum("0", "1", "2"), "0", live, general, "Accept router advertisements: 0 never, 1 only when not forwarding, 2 even when forwarding. With forwarding on, 1 isn't enough: a SLAAC uplink needs 2."),
		f("accept-ra-defrtr", schema.Bool, nil, live, general, "Learn a default route from advertisements. Follows accept-ra unless set. Off with ra-default-check, which keeps a copy of its own."),
		f("ra-default-check", schema.Ref("/routing/check"), nil, live, general, "A /routing/check that keeps the default learned from advertisements only while it is up. The kernel's own default is then off, and Flintwall keeps its own route in main by the advertising router for as long as the advertised router lifetime, which the check withdraws like any checked default. Give the check gateway=current-router (or target=current-router), and it goes by the router that holds the default now and moves with it to another router, instead of staying down on a router that has gone."),
		f("ra-default-distance", schema.Int(1, 255), 1, live, general, "With ra-default-check: the distance of that route, as a static route's."),
		f("accept-ra-pinfo", schema.Bool, nil, live, general, "Learn prefixes from advertisements. Follows accept-ra unless set."),
		f("autoconf", schema.Bool, nil, live, general, "SLAAC from advertised prefixes. Follows accept-ra-pinfo unless set."),
		f("addr-gen-mode", schema.Enum("eui64", "none", "stable-privacy", "random"), nil, flap, general, "How link-local and SLAAC addresses get their host part. none gives no link-local address. Unset leaves the kernel's, which depends on the interface: eui64 on an Ethernet, none on WireGuard, and stable-privacy once a stable-secret is written."),
		{Name: "stable-secret", Type: StableSecret, Impact: flap, Group: general, Help: "The secret RFC 7217 addresses are made from, as an IPv6 address, or auto for a random one. Never shown. Writing it makes addr-gen-mode stable-privacy unless that's set, and the link-local address is made again from it. The kernel can't forget one: taken out, it stays until the interface is made again, unused, as addr-gen-mode goes back to what it was."},
		f("accept-dad", schema.Enum("0", "1", "2"), nil, live, general, "Duplicate address detection: 0 off, 1 on, 2 on and IPv6 off after a duplicate link-local. Unset leaves the kernel's, which is 1 on an Ethernet and -1, none, on a device with no ARP, such as a loopback or a tunnel."),
		f("keep-addr-on-down", schema.Bool, true, live, general, "Keep IPv6 addresses when the link goes down, as IPv4 does."),
		f("domain", dhcpsrv.DomainName, nil, live, "DNS", "The network's domain on this interface, for IPv6: DHCPv6's search list, router advertisements' DNS search list and the names DHCPv6 leases get here take it unless they set their own. IPv4's is in /ip/settings/interface, and may differ. A VLAN or bridge has its own row, and takes nothing from the interfaces under it."),
		f("neighbor-timeout", schema.Duration(time.Second, time.Hour), nil, live, "Neighbours", "How long an IPv6 neighbour stays reachable. Unset is the kernel's 30s. An interface row's own arp-timeout goes ahead of this."),
		f("accept-ra-mtu", schema.Bool, nil, live, general, "Take the MTU from advertisements. Follows accept-ra unless set, but stays off while mtu is set, so the pinned value holds. Written as yes beside an mtu it is refused."),
		f("accept-ra-rt-info-max-plen", schema.Int(0, 128), 0, live, general, "Longest route information prefix to take from advertisements. 0 takes none."),
		f("use-tempaddr", schema.Enum("no", "yes", "prefer"), "no", live, general, "Privacy (temporary) addresses from SLAAC: no, yes (make them) or prefer (make them and prefer them as the source of new connections)."),
		f("dad-transmits", schema.Int(0, 1<<31-1), 1, live, general, "Duplicate address detection probes sent before an address is used. 0 turns detection off."),
		f("optimistic-dad", schema.Bool, false, live, general, "Optimistic duplicate detection, RFC 4429: SLAAC addresses, and addresses set optimistic, can be used while detection runs. The kernel ignores an address's optimistic without it."),
		f("use-optimistic", schema.Bool, false, live, general, "Don't treat optimistic addresses as deprecated when picking a source address."),
		f("router-solicitations", schema.Int(-1, 1<<31-1), -1, live, general, "Router solicitations sent before giving up on finding a router. -1 is for ever."),
		f("ndisc-notify", schema.Bool, false, live, general, "Send unsolicited advertisements when the link or address changes."),
		f("drop-unsolicited-na", schema.Bool, false, live, general, "Drop unsolicited neighbour advertisements, against poisoning."),
		f("accept-untracked-na", schema.Enum("0", "1", "2"), "0", live, general, "Unsolicited advertisements for unknown neighbours: 1 creates entries, 2 only on this interface's subnets."),
		f("mtu", schema.Int(1280, 65535).In("bytes"), nil, live, general, "The interface's IPv6 MTU, at or below the interface's. Unset follows the interface's, or the advertisements' while accept-ra-mtu is on. Setting it turns the advertisements' MTU off for this interface."),
	},
	Status: []schema.StatusField{
		st("effective-return-path", anyStr, "same-interface or routes: what return-path comes to, and why when it is auto."),
		st("return-table", anyStr, "The routing table IPv6 replies look in, and what it holds."),
		st("ra-default-router", anyStr, "With ra-default-check: the router last heard advertising a default on this interface, its preference, its router lifetime and how long is left of it, or that none is heard."),
		st("return-dropped", schema.Counter("count"), "Replies dropped because this interface's table has no way back for them. Counted for forwarded traffic only."),
		st("wan-guard-dropped", schema.Counter("packets"), "Packets that would have left by another WAN with a source that belongs to this one, its addresses, routed or delegated prefixes, dropped after NAT. Should stay 0: a failover ends such flows, so a count is a flow it missed or a translation the other WAN lacks. With two WANs or more."),
		st("effective-forwarding", anyStr, "Whether the kernel forwards through this interface, read back from it."),
		st("drift", schema.List(anyStr, 256), "Settings whose kernel value was changed outside Flintwall."),
		st("stable-secret-state", schema.StateWords("none=off,set=ok,different=error,missing=error,kept=warning"), "none, set (the kernel holds this row's secret), different (it holds another), missing (it holds none), or kept (no row sets one, and the kernel still holds one it can't forget). Never the secret."),
	},
	Actions: []schema.Action{
		schema.Action{Name: "reapply", Help: "Writes every value again, global ones first and then per interface, and reports any drift it found.", Scope: schema.ScopeRow},
		schema.Action{Name: "show-effective", Help: "The effective value of each setting for this interface, with its source.", Needs: "read", ReadOnly: true, Scope: schema.ScopeRow},
	},
}

// Objects returns every /ip and /ipv6 object type this package declares.
func Objects() []*schema.Object {
	return []*schema.Object{&Address, &Address6, &Neighbor, &Neighbor6, &Settings, &Settings6, &SettingsInterface, &SettingsInterface6}
}

func validateAddress(c *schema.RowCheck) {
	familyNotice(c)
	p, err := netip.ParsePrefix(c.Row.Get("address").Str())
	if err != nil {
		return // the required check says so
	}
	v6 := p.Addr().Is6()
	if p.Addr().Is4In6() {
		c.Error("E-ADDR-MAPPED", "address", "mapped", "an interface can't hold an IPv4-mapped address")
	}
	if v6 && p.Addr().IsMulticast() && !c.Get("autojoin").Bool() {
		c.Error("E-ADDR-MCAST", "autojoin", "multicast-needs-autojoin", "a multicast address can only be put on an interface with autojoin on, which joins its group on the link; the kernel refuses it otherwise")
	}
	if n := c.Row.Get("network").Str(); n != "" {
		if p.Bits() != p.Addr().BitLen() {
			c.Warn("W-ADDR-PEER", "network", "prefix-with-peer", "network set together with a prefix shorter than the address: the prefix is not used, and peer-prefix sets the peer's length")
		}
	}
	if c.Get("eui-64").Bool() && v6 && (p.Bits() != 64 || p.Masked() != p) {
		c.Error("E-ADDR-EUI", "eui-64", "needs-64", "eui-64 makes the host part, so address has to be a /64 with none of its own, such as 2001:db8:1::/64")
	}
	if c.Get("optimistic").Bool() && v6 && !optimisticDAD(c.Config, c.Row.Get("interface").Str()) {
		c.Error("E-ADDR-OPTIMISTIC", "optimistic", "needs-optimistic-dad", "the kernel ignores optimistic unless the interface's /ipv6/settings/interface row has optimistic-dad=yes")
	}
	if c.Get("mngtmpaddr").Bool() && v6 && p.Bits() != 64 {
		c.Error("E-ADDR-EUI", "mngtmpaddr", "needs-64", "temporary addresses are made in a /64")
	}
	if v := c.Row.Get("peer-prefix"); !v.IsZero() {
		if c.Row.Get("network").IsZero() {
			c.Error("E-ADDR-PEER", "peer-prefix", "needs-network", "a peer prefix is the length of network, so it needs one")
		}
	}
	checkFromPool(c, v6, p)
	if l := c.Row.Get("label").Str(); l != "" && !strings.HasPrefix(l, c.Row.Get("interface").Str()) {
		c.Error("E-ADDR-LABEL", "label", "starts-with-interface", "a label has to start with the interface's name")
	}
	pref, valid := c.Get("preferred-lifetime"), c.Get("valid-lifetime")
	if !v6 && !pref.IsWord("unlimited") && valid.IsWord("unlimited") {
		c.Error("E-ADDR-LIFE", "preferred-lifetime", "needs-valid", "on IPv4 the kernel treats an address with no valid lifetime as permanent, and would drop this without saying so")
	}
	if pref.IsWord("unlimited") && !valid.IsWord("unlimited") {
		c.Error("E-ADDR-LIFE", "preferred-lifetime", "above-valid", "preferred-lifetime can't be above valid-lifetime")
	}
	if !pref.IsWord("unlimited") && !valid.IsWord("unlimited") && pref.Int() > valid.Int() {
		c.Error("E-ADDR-LIFE", "preferred-lifetime", "above-valid", "preferred-lifetime can't be above valid-lifetime")
	}
	in := c.Row.Get("interface").Str()
	var dupOn []string
	for _, o := range c.Config.Rows(c.Object.Path) {
		// A host part from a pool is only an address with its pool, so one of each is no clash.
		if o.ID == c.Row.ID || o.Get("address") != c.Row.Get("address") || o.Get("from-pool") != c.Row.Get("from-pool") {
			continue
		}
		if o.Get("interface").Str() == in {
			c.Error("E-ADDR-DUP", "address", "duplicate", "this interface already has this address")
		} else {
			dupOn = append(dupOn, o.Get("interface").Str())
		}
	}
	if len(dupOn) > 0 {
		c.Warn("W-ADDR-SHARED", "address", "shared", "the same address is also on "+strings.Join(dupOn, ", ")+", which affects source selection and ARP")
	}
	if _, known := iface.Names(c.Config)[in]; !known && !knownElsewhere(in) {
		c.Warn("W-ADDR-IFACE", "interface", "unknown", "no row defines this interface; a physical port is defined by an /interface/ethernet row with its default-name. It's saved, and applied if a port or tunnel of this name appears")
	}
	if v6 {
		if path, r, ok := iface.Lookup(c.Config, in); ok && lowMTU(path, r) {
			c.Warn("W-ADDR-MTU", "address", "mtu-below-1280", "this interface's MTU is under 1280, so the kernel removes IPv6 from it")
		}
		for _, o := range c.Config.Rows(SettingsInterface6.Path) {
			if o.Get("interface").Str() == in && o.Get("disable-ipv6").Bool() {
				c.Warn("W-ADDR-DISABLED", "address", "ipv6-disabled", "disable-ipv6 is on for this interface")
			}
		}
	}
	if c.Get("noprefixroute").Bool() {
		c.Warn("W-ADDR-NOROUTE", "noprefixroute", "no-route", "with no route covering this prefix, nothing on it is reachable")
	}
}

func knownElsewhere(name string) bool { return name == "lo" }

// familyNotice is N-IP-1: a row the schema version 7 upgrade took a field off, as the field is the other family's,
// named with what was taken until its comment no longer says so.
func familyNotice(c *schema.RowCheck) {
	if cm := c.Row.Get("comment").Str(); strings.HasPrefix(cm, schema.FamilyNote) {
		c.Notice("N-IP-1", "comment", "upgrade", "this row was changed when the box was upgraded, as IPv4 and IPv6 now have tables of their own: "+strings.TrimSpace(strings.TrimPrefix(cm, schema.FamilyNote)))
	}
}

// optimisticDAD is whether an interface's settings turn on optimistic duplicate detection.
func optimisticDAD(cfg *schema.Config, in string) bool {
	for _, o := range cfg.Rows(SettingsInterface6.Path) {
		if o.Get("interface").Str() == in && o.Get("optimistic-dad").Bool() {
			return true
		}
	}
	return false
}

func lowMTU(path string, r schema.Row) bool {
	v := r.Get("mtu")
	return !v.IsZero() && !v.IsWord("auto") && v.Int() < 1280 && path != ""
}

func validateNeighbor(c *schema.RowCheck) {
	familyNotice(c)
	managed := c.Get("managed").Bool()
	if !c.Get("published").Bool() && !managed && c.Row.Get("mac-address").IsZero() {
		c.Error("E-NEIGH-MAC", "mac-address", "required", "needs a MAC address, or null on a NOARP device, unless published or managed")
	}
	if managed && !c.Row.Get("mac-address").IsZero() {
		c.Error("E-NEIGH-MANAGED", "mac-address", "managed", "a managed entry is resolved by the kernel, so it takes no MAC address")
	}
	if managed && c.Get("published").Bool() {
		c.Error("E-NEIGH-MANAGED", "managed", "published", "a proxy entry can't be managed")
	}
	in := c.Row.Get("interface").Str()
	addr := c.Row.Get("address").Str()
	for _, o := range c.Config.Rows(c.Object.Path) {
		if o.ID != c.Row.ID && o.Get("address").Str() == addr && o.Get("interface").Str() == in {
			c.Error("E-NEIGH-DUP", "address", "duplicate", "this interface already has an entry for this address")
		}
	}
	for _, o := range ipfam.Addresses(c.Config) {
		if o.Get("interface").Str() != in {
			continue
		}
		if p, err := netip.ParsePrefix(o.Get("address").Str()); err == nil && p.Addr().String() == addr {
			c.Warn("W-NEIGH-LOCAL", "address", "local", "this address is local on the same interface")
		}
	}
	if c.Get("published").Bool() {
		a, err := netip.ParseAddr(addr)
		if err == nil && a.Is6() {
			on := false
			for _, o := range c.Config.Rows(SettingsInterface6.Path) {
				if o.Get("interface").Str() == in && o.Get("proxy-ndp").Bool() {
					on = true
				}
			}
			if !on {
				c.Warn("W-NEIGH-PROXY", "published", "proxy-off", "an IPv6 proxy entry needs proxy-ndp on this interface")
			}
		}
	}
}

// fragLowThresh is the kernel's ipfrag_low_thresh and ip6frag_low_thresh, 3 MiB, which the high threshold
// may not go below.
const fragLowThresh = 3 << 20

func validateSettings(c *schema.RowCheck) {
	if c.Get("neighbor-gc-thresh1").Int() >= c.Get("neighbor-gc-thresh2").Int() || c.Get("neighbor-gc-thresh2").Int() >= c.Get("neighbor-gc-thresh3").Int() {
		c.Error("E-SET-GC", "neighbor-gc-thresh1", "ascending", "thresh1, thresh2 and thresh3 have to ascend")
	}
	if v := c.Row.Get("frag-high-thresh"); !v.IsZero() && v.Int() < fragLowThresh {
		c.Error("E-SET-FRAG", "frag-high-thresh", "below-low", "frag-high-thresh can't go below the low threshold, 3145728 bytes (3 MiB)")
	}
	if c.Object.Path != Settings.Path {
		return
	}
	if rng := c.Get("local-port-range").Items(); len(rng) == 2 && rng[0].Int() > rng[1].Int() {
		c.Error("E-SET-PORTS", "local-port-range", "order", "the lowest port goes first")
	}
	if c.Get("no-pmtu-disc").Str() == "mode-3" {
		c.Warn("W-SET-PMTU", "no-pmtu-disc", "mode-3", "the kernel warns not to enable mode 3 globally")
	}
}

func validateSettingsInterface(c *schema.RowCheck) {
	checkRoutedPrefix(c)
}

func validateSettingsInterface6(c *schema.RowCheck) {
	if c.Get("accept-ra").Str() != "0" && c.Get("disable-ipv6").Bool() {
		c.Warn("W-SET-RA", "accept-ra", "ipv6-disabled", "disable-ipv6 is on, so advertisements do nothing")
	}
	if c.Get("accept-ra").Str() == "1" {
		fwd := c.Get("forwarding").Str()
		if fwd != "no" {
			c.Warn("W-SET-RA1", "accept-ra", "forwarding", "with forwarding on, the kernel ignores advertisements at 1. A SLAAC uplink needs 2")
		}
	}
	checkRoutedPrefix(c)
	// The kernel lowers the IPv6 MTU itself from an advertisement's MTU option, so a value
	// the row pins for the same file would be written back over it on every pass.
	if v := c.Row.Get("accept-ra-mtu"); !v.IsZero() && v.Bool() && !c.Row.Get("mtu").IsZero() {
		c.Error("E-SET-RAMTU", "mtu", "ra-mtu", "mtu pins the IPv6 MTU and accept-ra-mtu lets advertisements set it: choose one")
	}
	// A-1750: a checked copy of the advertised default replaces the kernel's, which a check can't take
	// out. A PPP session's IPv6 default has its own check, on its client.
	if !c.Row.Get("ra-default-check").IsZero() {
		if v := c.Row.Get("accept-ra-defrtr"); !v.IsZero() && v.Bool() {
			c.Error("E-SET-RACHECK", "accept-ra-defrtr", "kernel-default", "with ra-default-check, Flintwall keeps the advertised default itself, and the kernel's would stay in whatever the check says. Leave accept-ra-defrtr unset or set it to no")
		}
		dev := c.Row.Get("interface").Str()
		for _, path := range []string{"/interface/pppoe-client", "/interface/l2tp-client"} {
			for _, r := range c.Config.Rows(path) {
				if r.Get("name").Str() == dev {
					c.Error("E-SET-RACHECK", "ra-default-check", "ppp", dev+" is a PPP session, whose IPv6 default has its own check: default-route6-check on its client")
				}
			}
		}
	}
	secret := !c.Row.Get("stable-secret").IsZero()
	if c.Get("addr-gen-mode").Str() == "random" && !secret {
		c.Warn("W-SET-RANDOM", "addr-gen-mode", "no-secret", "with no stable-secret, addresses change on reboot")
	}
	if m := c.Get("addr-gen-mode").Str(); secret && (m == "eui64" || m == "none") {
		c.Warn("W-SET-SECRET", "stable-secret", "unused", "the secret is written, and not used while addr-gen-mode is "+m)
	}
}

func init() {
	Address.Validate = validateAddress
	Address6.Validate = validateAddress
	Neighbor.Validate = validateNeighbor
	Neighbor6.Validate = validateNeighbor
	Settings.Validate = validateSettings
	Settings6.Validate = validateSettings
	SettingsInterface.Validate = validateSettingsInterface
	SettingsInterface6.Validate = validateSettingsInterface6
}

// checkFromPool: an address taken from a pool names one that exists, and is as long as the
// pool's pieces. A subnet-id only means something with a pool.
func checkFromPool(c *schema.RowCheck, v6 bool, p netip.Prefix) {
	pool := c.Row.Get("from-pool").Str()
	if pool == "" {
		if s := c.Row.Get("subnet-id"); !s.IsZero() && !s.IsWord("auto") {
			c.Error("E-ADDR-POOL", "subnet-id", "needs-from-pool", "a subnet-id picks a piece of a pool, so it needs from-pool")
		}
		return
	}
	if !v6 {
		return // E-ADDR-V6 says so
	}
	for _, r := range c.Config.Rows("/ipv6/pool") {
		if r.Get("name").Str() != pool {
			continue
		}
		length := int64(64)
		if v := r.Get("prefix-length"); !v.IsZero() {
			length = v.Int()
		}
		if int64(p.Bits()) != length {
			c.Error("E-ADDR-POOL", "address", "length", fmt.Sprintf("pool %s hands out pieces of /%d, so the address is a host part with /%d, such as ::1/%d", pool, length, length, length))
		}
		return
	}
	c.Error("E-ADDR-POOL", "from-pool", "no-such-pool", "no /ipv6/pool is called "+pool)
}

// InterfaceDomain is an interface's domain for a family (4 or 6) from its row of that family's per-interface
// settings (A-535, A-5217), lower case with no trailing dot, or "". The families' are independent.
func InterfaceDomain(e *schema.Effective, iface string, family int) string {
	if e == nil || iface == "" {
		return ""
	}
	path := SettingsInterface.Path
	if family == 6 {
		path = SettingsInterface6.Path
	}
	for _, r := range e.Rows(path) {
		if r.Enabled() && r.Get("interface").Str() == iface {
			return strings.ToLower(strings.TrimSuffix(r.Get("domain").Str(), "."))
		}
	}
	return ""
}

// checkRoutedPrefix: a routed prefix sends everything from it out of this interface, so it can't be
// the whole address space, can't also belong to another interface's, and shouldn't cover a network
// that is connected here, which would pull local traffic out of the local network.
func checkRoutedPrefix(c *schema.RowCheck) {
	var mine []netip.Prefix
	for _, it := range c.Row.Get("routed-prefix").Items() {
		p, err := netip.ParsePrefix(it.Str())
		if err != nil {
			continue
		}
		p = p.Masked()
		if p.Bits() == 0 {
			c.Error("E-SET-ROUTED", "routed-prefix", "whole-space", it.Str()+" covers every address, so all traffic would leave by this interface. Name the provider's block")
			continue
		}
		mine = append(mine, p)
	}
	if len(mine) == 0 {
		return
	}
	for _, o := range c.Config.Rows(c.Object.Path) {
		if o.ID == c.Row.ID || o.Get("disabled").Bool() {
			continue
		}
		for _, it := range o.Get("routed-prefix").Items() {
			q, err := netip.ParsePrefix(it.Str())
			if err != nil {
				continue
			}
			for _, p := range mine {
				if p.Overlaps(q.Masked()) {
					c.Error("E-SET-ROUTED", "routed-prefix", "overlap", p.String()+" overlaps "+it.Str()+", routed on "+o.Get("interface").Str()+". A source address can leave by one interface only")
				}
			}
		}
	}
	addrs := Address.Path
	if c.Object.Path == SettingsInterface6.Path {
		addrs = Address6.Path
	}
	for _, a := range c.Config.Rows(addrs) {
		if a.Get("disabled").Bool() {
			continue
		}
		q, err := netip.ParsePrefix(a.Get("address").Str())
		if err != nil || q.Addr().IsLinkLocalUnicast() {
			continue
		}
		for _, p := range mine {
			if p.Overlaps(q.Masked()) {
				c.Warn("W-SET-ROUTED", "routed-prefix", "connected", p.String()+" covers "+q.Masked().String()+", connected on "+a.Get("interface").Str()+". Traffic from that network would be sent out of this interface as if it were the provider's")
				break
			}
		}
	}
}
