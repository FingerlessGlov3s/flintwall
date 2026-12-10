// Package firewall declares /firewall: zones, policy, rules, NAT, mangle, aliases, services,
// conntrack, the connection log and the firewall's settings. See docs/spec/04-firewall.md and
// docs/spec/settings/firewall.md. The compiler is internal/compile/nft, and what talks to the
// kernel is internal/recon/fw.
package firewall

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

const (
	live    = schema.Live
	flap    = schema.Flap
	general = "General"
	match   = "Match"
)

// Paths, so nothing else has to spell them.
const (
	ZonePath     = "/firewall/zone"
	PolicyPath   = "/firewall/policy"
	RulePath     = "/firewall/rule"
	NATPath      = "/firewall/nat"
	ManglePath   = "/firewall/mangle"
	AliasPath    = "/firewall/alias-list"
	EntryPath    = "/firewall/alias-list/entry"
	DBPath       = "/firewall/ip-database"
	ServicePath  = "/firewall/service-list"
	TimeoutPath  = "/firewall/ct-timeout-policy"
	CTPath       = "/firewall/conntrack"
	ConnPath     = "/firewall/connection"
	LogPath      = "/firewall/connection-log"
	HistoryPath  = "/firewall/history"
	ListenerPath = "/firewall/listener"
	SetPath      = "/firewall/settings"
	SimPath      = "/firewall/simulate"
	TracePath    = "/tool/firewall-trace"
)

func f(name string, t schema.Type, def any, imp schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Default: def, Impact: imp, Group: group, Help: help}
}

func req(name string, t schema.Type, imp schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Required: true, Impact: imp, Group: group, Help: help}
}

// tcpState is the states connection tracking reports for TCP.
var tcpState = schema.State(
	schema.StateValue{Value: "none", Tone: schema.ToneUnknown}, schema.StateValue{Value: "syn-sent", Tone: schema.ToneInfo}, schema.StateValue{Value: "syn-recv", Tone: schema.ToneInfo},
	schema.StateValue{Value: "established", Tone: schema.ToneOK}, schema.StateValue{Value: "fin-wait", Tone: schema.ToneInfo}, schema.StateValue{Value: "close-wait", Tone: schema.ToneInfo},
	schema.StateValue{Value: "last-ack", Tone: schema.ToneInfo}, schema.StateValue{Value: "time-wait", Tone: schema.ToneInfo}, schema.StateValue{Value: "close", Tone: schema.ToneOff},
	schema.StateValue{Value: "syn-sent2", Tone: schema.ToneInfo})

func st(name string, t schema.Type, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: t, Help: help}
}

var (
	anyStr   = schema.String(256)
	counter  = schema.Int(0, 1<<62)
	list     = schema.List(anyStr, 4096)
	zoneName = schema.Matching(16, `^[A-Za-z0-9_-]{1,16}$`, "must be 1 to 16 letters, digits, dashes and underscores")
	// A zone in a rule's or policy's from and to: a row of /firewall/zone, or a built-in word.
	zoneRef   = schema.Or(schema.Ref(ZonePath), "self", "any")
	zoneList  = schema.List(schema.Matching(17, `^!?[A-Za-z0-9_-]{1,16}$`, "must be a zone's name, optionally with a leading !").Suggesting(ZonePath, "name"), 64)
	aliasName = schema.Matching(33, `^!?[A-Za-z0-9_-]{1,32}$`, "must be an alias's name, optionally with a leading !").Suggesting(AliasPath, "name")
	plainName = schema.Matching(32, `^[A-Za-z0-9_-]{1,32}$`, "must be 1 to 32 letters, digits, dashes and underscores")
	// aliasPlain is an alias's name without the leading !, for the fields that add to one or sit in one.
	aliasPlain = plainName.Suggesting(AliasPath, "name")
	// poolRef is an /ipv6/pool by name, or <interface>@<pool>: the piece that pool gives the interface.
	poolRef   = schema.Matching(80, `^([A-Za-z0-9][A-Za-z0-9._-]{0,14}@)?[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`, "must be a pool's name, or <interface>@<pool>, such as isp or lan0@isp").Suggesting("/ipv6/pool", "name")
	markName  = schema.Matching(64, `^!?[A-Za-z0-9][A-Za-z0-9._-]*$`, "must be a mark's name, or no-mark, optionally with a leading !")
	newMark   = schema.Matching(64, `^[A-Za-z0-9][A-Za-z0-9._-]*$`, "must be a mark's name, or no-mark")
	logPrefix = schema.Matching(64, `^[A-Za-z0-9 ._:/>=+,@-]*$`, "must be letters, numbers, spaces and . _ : / > = + , @ -")
	ifMatch   = schema.Matching(16, `^!?[A-Za-z0-9][A-Za-z0-9._-]{0,14}$`, "must be an interface name, optionally with a leading !").Suggesting("/interface", "name")
	addrs     = schema.List(schema.AddrMatch, 1024)
	portItem  = schema.Matching(13, `^!?[0-9]{1,5}(-[0-9]{1,5})?$`, "must be a port or a range, such as 443 or 1000-2000, optionally with a leading !").WithSample("443")
	ports     = schema.List(portItem, 256)
	plainPort = schema.List(schema.Matching(11, `^[0-9]{1,5}(-[0-9]{1,5})?$`, "must be a port or a range").WithSample("443"), 256)
	// serviceName is a /firewall/service-list row's name, or a built-in service's.
	serviceName = plainName.SuggestingWith(ServicePath, "name", "builtins")
	services    = schema.List(serviceName, 64)
	hopT        = schema.Matching(12, `^((gt|lt|ne):[0-9]{1,3}|[0-9]{1,3}(-[0-9]{1,3})?)$`, "must be a number from 0 to 255, a range, or gt:, lt: or ne: and a number").WithSample("64")
	sizeT       = schema.Matching(12, `^!?[0-9]{1,5}(-[0-9]{1,5})?$`, "must be a size or a range in bytes, such as 1200-1500, optionally with a leading !").WithSample("1200-1500")
	protoItem   = schema.Matching(16, `^!?([a-z0-9-]{1,14})$`, "must be a protocol's name or a number from 0 to 255").Offering(protoNames...).OfferingHelp(protoHelp)
	protos      = schema.List(protoItem, 32)
	rate        = schema.Matching(32, `^[0-9]+/(second|minute|hour|day)(:[0-9]+)?$`, "must be a rate such as 10/second, with an optional burst, as 10/second:20").WithSample("10/second")
	perSource   = schema.Matching(32, `^(none|[0-9]+/(second|minute|hour|day)(:[0-9]+)?)$`, "must be none, or a rate such as 1/second, with an optional burst, as 1/second:2").WithSample("1/second")
	limitT      = schema.Matching(40, `^[0-9]+( [kmg]?bytes)?/(second|minute|hour|day)(:[0-9]+)?$`, "must be a rate such as 10/second, or 1 mbytes/second, with an optional burst, as 10/second:20").WithSample("10/second")
	macT        = schema.Matching(18, `^!?[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$`, "must be a MAC address, optionally with a leading !").WithSample("02:00:5e:00:53:01")
	flagItem    = schema.Matching(5, `^!?(fin|syn|rst|psh|ack|urg|ecn|cwr)$`, "must be one of fin, syn, rst, psh, ack, urg, ecn or cwr, optionally with a leading !").WithSample("syn").Offering("fin", "syn", "rst", "psh", "ack", "urg", "ecn", "cwr")
	mssRange    = schema.Matching(12, `^!?[0-9]{1,5}(-[0-9]{1,5})?$`, "must be an MSS or a range, such as 1453-65535").WithSample("1460")
	icmpItem    = schema.Matching(40, `^!?[a-z0-9:-]{1,38}$`, "must be a type's name, or type:code").Offering(icmpNames()...)
	stateItem   = schema.Enum("new", "established", "related", "invalid", "untracked")
	natState    = schema.Enum("srcnat", "dstnat")
	addrTypes   = schema.Enum("unicast", "local", "broadcast", "multicast")
	families    = schema.Enum("both", "ipv4", "ipv6")
	// ruleFamilies is a rule's or a mangle row's family, each value said in plain words.
	ruleFamilies = schema.Enum("both", "ipv4", "ipv6").Described(map[string]string{
		"both": "IPv4 and IPv6 packets alike: one rule that applies to each. The default.",
		"ipv4": "IPv4 packets only, so an IPv4-only rule.",
		"ipv6": "IPv6 packets only, so an IPv6-only rule.",
	})
	duration = schema.Duration(0, 365*24*time.Hour)
	rejects  = schema.Enum("icmp-admin-prohibited", "icmp-no-route", "icmp-address-unreachable", "icmp-port-unreachable", "tcp-reset")
	// A pair's own reject answer has no tcp-reset: its default row matches every protocol, and the commit refused it always (A-4620).
	pairRejects = schema.Enum("icmp-admin-prohibited", "icmp-no-route", "icmp-address-unreachable", "icmp-port-unreachable")
	// Names of /firewall/ct-timeout-policy rows.
	timeoutRefs = schema.List(plainName.Suggesting(TimeoutPath, "name"), 4)
	connLimitT  = schema.Matching(9, `^(auto|none|[1-9][0-9]{0,6})$`, "must be auto, none, or a count from 1 to 9999999").WithSample("100")
	connRateT   = schema.Matching(32, `^(auto|none|[1-9][0-9]{0,6}/(second|minute)(:[1-9][0-9]{0,6})?)$`, "must be auto, none, or a rate such as 50/second or 600/minute, with an optional burst, as 50/second:500").WithSample("50/second")
)

const (
	connLimitG = "Connection limit"
	connRateG  = "Connection rate"
)

// timeMatch is a row's time: days, hours or both, with one space between days and hours. The days and
// hours must not run together ("mon08:00-17:00"), and the hours must not start and end at the same
// minute: neither can be read back as exactly what was written, and a firewall window that opens wider
// than written fails open.
var timeMatch = schema.StringType{
	MaxLen:  64,
	Pattern: regexp.MustCompile(`^(?:(?:mon|tue|wed|thu|fri|sat|sun)(?:,(?:mon|tue|wed|thu|fri|sat|sun))*(?: (?:[01][0-9]|2[0-3]):[0-5][0-9]-(?:[01][0-9]|2[0-3]):[0-5][0-9])?|(?:[01][0-9]|2[0-3]):[0-5][0-9]-(?:[01][0-9]|2[0-3]):[0-5][0-9])?$`),
	Rule:    "must be days, a time range or both with one space between, such as mon,tue,wed 08:00-17:30, in the box's own time; the range can't start and end at the same time",
	Sample:  "mon,fri 08:00-17:30",
	Canon: func(s string) (string, error) {
		if len(s) >= 11 && s[len(s)-11:len(s)-6] == s[len(s)-5:] && s[len(s)-6] == '-' {
			return "", errors.New("the time range starts and ends at the same time, which is neither empty nor a day; write 00:00-23:59 for a whole day, or leave the hours out")
		}
		return s, nil
	},
}

// matchFieldsNoVerdict is matchFields for a NAT or mangle row, which has no limit-when-full: a key
// its full set has no room for is carried on to the rows below, unlimited, and counted.
func matchFieldsNoVerdict() []schema.Field {
	fs := matchFields()
	for i := range fs {
		if fs[i].Name == "dst-limit" || fs[i].Name == "connection-limit" {
			fs[i].Help = strings.Replace(fs[i].Help, ": see limit-when-full.", ", and the row does not match it: it carries on to the rows below, unlimited, and is counted in limit-untracked.", 1)
		}
	}
	return fs
}

// natMatchFields is matchFieldsNoVerdict for a NAT row, which the kernel runs only for a connection's first
// packet (A-4762): a connection state other than new or related, a reply, and a source translation are
// never what a NAT chain sees, so they are not offered, and connection-direction (always original) is
// not a NAT row's match at all.
func natMatchFields() []schema.Field {
	var out []schema.Field
	for _, f := range matchFieldsNoVerdict() {
		switch f.Name {
		case "connection-direction":
			continue
		case "connection-state":
			f.Type = schema.List(schema.Enum("new", "related"), 2)
			f.Help = "Connection states to match: new, or related, the first packet of a connection a helper expected. A NAT row sees only a connection's first packet, so established, invalid and untracked never reach it."
		case "connection-nat-state":
			f.Type = schema.List(schema.Enum("dstnat"), 1)
			f.Help = "dstnat: match connections destination NAT translated. For a source-side row only: it runs after destination NAT, in postrouting, and nothing has been source-translated before it."
		case "owner-user":
			f.Help = "The user of the local socket that sent the packet, by name or number, or addon:<name> for an addon's own user. For a source-side row only: a packet that arrives has no local socket."
		case "icmp-type":
			// Only what can start a connection is offered (A-4763), and the IPv4-only names only on an IPv4 row
			// (the conditions are in when.go); anything else the type takes, a number with a code, is still typed.
			f.Type = schema.List(schema.Matching(40, `^!?[a-z0-9:-]{1,38}$`, "must be a type's name, or type:code").Offering(natICMPStarts...), 32)
			f.Help = "ICMP types, by name such as echo-request, or as type:code. A NAT row sees only the packet that starts a connection, so only types that start one can match: echo, timestamp, information and address mask requests, and on IPv6 echo request and node information query (139). A type:code needs the row's family set to ipv4 or ipv6."
		}
		out = append(out, f)
	}
	return out
}

// natICMPStarts are the ICMP type names that start a connection (echo request, and the IPv4 timestamp,
// information and address mask requests), which are all a NAT chain sees. See ICMPStarts.
var natICMPStarts = []string{"echo-request", "info-request", "timestamp-request", "address-mask-request"}

// matchFields are the shared match properties.
func matchFields() []schema.Field {
	return []schema.Field{
		f("src-address", addrs, nil, live, match, "Source addresses, prefixes or ranges, of either family, such as 192.0.2.0/24 or 2001:db8::/32. A literal of one family narrows the row to that family."),
		f("dst-address", addrs, nil, live, match, "Destination addresses, prefixes or ranges, as src-address. Where the packet is forwarded, this is the address after destination NAT."),
		f("src-alias", aliasName, nil, live, match, "The name of an alias the source must be in, or !name for not in it. The row compiles once per family the alias holds."),
		f("dst-alias", aliasName, nil, live, match, "The name of an alias the destination must be in, or !name for not in it."),
		f("orig-dst-address", addrs, nil, live, match, "The destination the connection's first packet had, before any destination NAT. Stateful only."),
		f("dst-address-type", addrTypes, nil, live, match, "What the routing table says the destination is: unicast, local (an address of this box), broadcast or multicast. local is how a port forward follows an address that changes."),
		f("dst-interface", schema.IfName, nil, live, match, "The destination is an address this interface holds, whatever that address is right now, so the row follows a changing address."),
		f("protocol", protos, nil, live, match, "Protocols, by name or number, such as tcp, udp or 47. A leading ! negates one. icmp means ICMP on an IPv4 rule, ICMPv6 on an IPv6 rule and both on a rule for both families; ipv6-icmp is ICMPv6 alone. ipv6 is IPv6 carried inside another IP packet, not the IP family: choose the family with family."),
		f("src-port", ports, nil, live, match, "Source ports and ranges, such as 1024-65535. A leading ! negates one. Needs a protocol with ports."),
		f("dst-port", ports, nil, live, match, "Destination ports and ranges, such as 443 or 8000-8100. A leading ! negates one. Needs a protocol with ports."),
		f("dst-service", services, nil, live, match, "Names from /firewall/service-list: traffic to their ports and protocols. Not with dst-port."),
		f("src-service", services, nil, live, match, "Names from /firewall/service-list: traffic from their ports, such as DNS replies. Not with src-port."),
		f("src-mac-address", macT, nil, live, match, "The sender's MAC address, such as 00:00:5e:00:53:01. A leading ! negates it. It works only where the packet has a link-layer header, so not on PPP or WireGuard, and not for the box's own traffic."),
		f("dscp", schema.Int(0, 63), nil, live, match, "The packet's DSCP value, 0 to 63."),
		f("tcp-flags", schema.List(flagItem, 8), nil, live, match, "TCP flags that must be set, such as syn, and with ! in front, flags that must not be set."),
		f("tcp-mss", mssRange, nil, live, match, "The MSS option value on a SYN or SYN-ACK: a number or a range, such as 536-1400."),
		f("icmp-type", schema.List(icmpItem, 32), nil, live, match, "ICMP types, by name such as echo-request, or as type:code. A type:code needs the row's family set to ipv4 or ipv6."),
		f("limit", limitT, nil, live, match, "Match only up to this rate, such as 10/second or 1 mbytes/second, with an optional burst as 10/second:20. Packets over it don't match. Without a burst nft allows 5 packets."),
		f("packet-mark", markName, nil, live, match, "A named packet mark the packet carries, or no-mark for none. A leading ! negates it."),
		f("routing-mark", markName, nil, live, match, "A named routing mark the packet carries, or no-mark for none. A leading ! negates it."),
		f("connection-mark", markName, nil, live, match, "A named connection mark the connection carries, or no-mark for none. A leading ! negates it. Stateful only."),
		f("connection-state", schema.List(stateItem, 5), nil, live, match, "Connection states to match: new, established, related, invalid or untracked. Stateful only, except untracked. On a rule the pair's implicit rows come first: established and related reach it only for a flow that moved here from another pair, or with implicit-established off; invalid only with implicit-invalid-drop off; untracked only above a track=no rule, and in a stateless pair every packet is untracked."),
		f("connection-nat-state", schema.List(natState, 2), nil, live, match, "Match connections that source NAT (srcnat) or destination NAT (dstnat) translated. Stateful only. Source NAT happens after the rules, so on a rule srcnat holds only for a later packet, which the pair's established accept takes unless the flow moved here from another pair, and never on a rule to self."),
		// A-117: the rest of what nftables matches natively.
		f("orig-src-address", addrs, nil, live, match, "The source as the connection's first packet had it, before any source NAT. Stateful only."),
		f("src-address-type", schema.Enum("unicast", "local", "broadcast", "multicast", "blackhole", "prohibit", "unreachable"), nil, live, match, "What the routing table says the source address is: unicast, local, broadcast, multicast, blackhole, prohibit or unreachable."),
		f("ttl", hopT, nil, live, match, "The IPv4 time to live: a number or a range, or gt:, lt: or ne: and a number, such as lt:5. Narrows the row to IPv4."),
		f("hop-limit", hopT, nil, live, match, "The IPv6 hop limit, written as ttl is. Narrows the row to IPv6."),
		f("packet-size", sizeT, nil, live, match, "The whole packet's length in bytes, IP header included: a size or a range."),
		f("nth", schema.Matching(11, `^[0-9]{1,5}:[0-9]{1,5}$`, "must be every:index, such as 3:0 for the first of every three").WithSample("3:0"), nil, live, match, "every:index. Counts the packets that reach this row, and matches one in every, starting at index, so 3:0 is every third packet. With a dst-limit or connection-limit it counts only the packets that limit matches, so 2:0 beside a connection-limit is every second packet over the count."),
		f("random", schema.Int(1, 99).In("percent"), nil, live, match, "Match this percentage of packets, 1 to 99, chosen at random. With a dst-limit or connection-limit it chooses among the packets that limit matches."),
		f("hash-split", schema.Matching(80, `^(src-address|dst-address|src-port|dst-port|protocol)(\+(src-address|dst-address|src-port|dst-port|protocol))*:[0-9]{1,5}:[0-9]{1,5}$`, "must be keys:denominator:remainder, such as src-address+dst-port:4:1").WithSample("src-address+dst-port:4:1"), nil, live, match, "keys:denominator:remainder, such as src-address+dst-port:4:1. Hashes the keys into denominator buckets and matches one bucket, so all of one key's packets land together. Use it to split traffic evenly."),
		f("symmetric-hash", schema.Matching(11, `^[0-9]{1,5}:[0-9]{1,5}$`, "must be denominator:remainder, such as 2:0").WithSample("2:0"), nil, live, match, "denominator:remainder, such as 2:0. Hashes the connection's addresses and ports into denominator buckets and matches one, giving both directions of a flow the same bucket."),
		f("ip-header", schema.List(schema.Matching(6, `^!?(hop|dst|route|mh)$`, "must be hop, dst, route or mh, optionally with a leading !").WithSample("hop"), 4), nil, live, match, "IPv6 extension headers (hop, dst, route, mh) the packet must have, or with ! in front must not have. Narrows the row to IPv6."),
		f("ipv4-options", schema.List(schema.Matching(5, `^!?(lsrr|ssrr|rr|ra)$`, "must be lsrr, ssrr, rr or ra, optionally with a leading !").WithSample("rr"), 4), nil, live, match, "IPv4 header options (lsrr, ssrr, rr, ra) the packet must have, or with ! in front must not have. Narrows the row to IPv4."),
		f("priority", schema.Int(0, 4294967295), nil, live, match, "The packet's priority number, as a mangle set-priority row or the sending socket set it."),
		f("connection-bytes", schema.Matching(41, `^!?[0-9]{1,19}(-[0-9]{1,19})?$`, "must be bytes or a range of them, such as 1000000-4294967295").WithSample("1000000-4294967295"), nil, live, match, "Match by the bytes the connection has carried, both ways: a number or a range, such as 1000000-4294967295, with ! to negate. Stateful only, and needs acct on in /firewall/conntrack."),
		f("connection-direction", schema.Enum("original", "reply"), nil, live, match, "Match the direction of the packet in its connection: original (from the side that opened it) or reply. Stateful only. On a rule, a reply reaches it only for a flow that moved here from another pair, or with the reverse pair's implicit-established off."),
		f("connection-type", schema.List(schema.Enum(helperTypeNames()...), len(HelperTypes)), nil, live, match, "Connections that a connection-tracking helper of one of these types let in, such as FTP's data connection. Matches the helper of the connection this one was expected by. Stateful only."),
		f("realm", schema.Int(1, 65535), nil, live, match, "The routing realm number the packet's route belongs to. Narrows the row to IPv4."),
		f("flow-label", schema.Int(0, 1048575), nil, live, match, "The IPv6 flow label, 0 to 1048575. Narrows the row to IPv6."),
		f("packet-type", schema.Enum("host", "broadcast", "multicast", "other"), nil, live, match, "How the link layer addressed the frame: host (to this box), broadcast, multicast or other. Not for the box's own traffic, which is all host."),
		f("owner-user", schema.Matching(40, `^([a-z_][a-z0-9_-]{0,31}|[0-9]{1,10}|addon:[a-z][a-z0-9-]{1,31})$`, "must be a user's name, a number, or addon:<name>").Suggesting("/system/user", "name"), nil, live, match, "The user of the local socket that sent the packet, by name or number, or addon:<name> for an addon's own user. Works only for traffic from the box itself (from=self)."),
		f("time", timeMatch, nil, live, match,
			"Days, a time of day, or both, in the box's time zone: mon,fri 08:00-17:30. A range past midnight runs into the next day. Reloaded with no commit when the zone's offset changes."),
		f("dst-limit", schema.Matching(100, `^[0-9]{1,9}/(second|minute|hour|day)(:[0-9]{1,9})?,(src-address|dst-address|src-and-dst-address|dst-address-and-port|addresses-and-dst-port)(,[0-9]{1,6}[smhd](,[0-9]{1,2}(,[0-9]{1,3})?)?)?$`, "must be rate[:burst],key[,expire[,ipv4-prefix[,ipv6-prefix]]], such as 10/second:20,src-address,1m,32,64").WithSample("10/second:20,src-address,1m,32,64"), nil, live, match,
			"rate[:burst],key[,expire[,ipv4-prefix[,ipv6-prefix]]]. Each key has its own limit: src-address, dst-address, src-and-dst-address, dst-address-and-port or addresses-and-dst-port. A key unseen for expire, 1m by default, is forgotten. A source address in the key is grouped by the prefixes: each IPv4 address by default, and each IPv6 /64, as a host's addresses are many in one /64. A changed setting starts a new, empty set. If the set is full, a key with no room is not limited: see limit-when-full."),
		f("connection-limit", schema.Matching(18, `^[0-9]{1,9}(,[0-9]{1,2}(,[0-9]{1,3})?)?$`, "must be count, or count,ipv4-prefix,ipv6-prefix, such as 100 or 100,24,64").WithSample("100"), nil, live, match,
			"count[,ipv4-prefix[,ipv6-prefix]]. Matches a source, or a source's prefix, with more connections than count, this one among them. IPv4 sources are each address by default, and IPv6 sources each /64, as a host's addresses are many in one /64. Stateful only. If the set is full, a source with no room is not limited: see limit-when-full."),
		f("sctp-chunk", schema.List(schema.Enum("data", "init", "init-ack", "sack", "heartbeat", "heartbeat-ack", "abort", "shutdown", "shutdown-ack", "error", "cookie-echo", "cookie-ack", "ecne", "cwr", "shutdown-complete", "asconf-ack", "forward-tsn", "asconf"), 18), nil, live, match, "SCTP chunk types, such as init or abort. A packet matches if it carries any of them."),
	}
}

func disabledLive() schema.Field {
	return f("disabled", schema.Bool, false, live, general, "Keep the row, but don't compile it.")
}

func ifFields() []schema.Field {
	return []schema.Field{
		f("in-interface", ifMatch, nil, live, match, "The interface the packet arrives on, by name, so the row survives a PPP reconnect. A leading ! negates it."),
		f("out-interface", ifMatch, nil, live, match, "The interface the packet leaves by, the real egress, by name. A leading ! negates it."),
	}
}

func zoneFields() []schema.Field {
	return []schema.Field{
		f("in-zone", zoneList, nil, live, match, "Match packets that arrive from one of these zones, by name, with ! to negate one. Firewall rules use from instead."),
		f("out-zone", zoneList, nil, live, match, "Match packets that leave to one of these zones, by name, with ! to negate one. Firewall rules use to instead."),
	}
}

func join(lists ...[]schema.Field) []schema.Field {
	out := []schema.Field{disabledLive()}
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

var compileArgs = []schema.Field{
	{Name: "candidate", Type: schema.String(64), Help: "A candidate's id. Without one, this compiles what's running."},
}

// Zone is a named set of interfaces.
var Zone = schema.Object{
	Path: ZonePath, Title: "Zones", Kind: schema.Collection, Key: "name",
	Help:     "A named set of interfaces. An interface is in at most one. self and any are built in.",
	Allocate: []schema.PoolName{schema.PoolZone},
	Fields: []schema.Field{
		req("name", zoneName, live, general, "The zone's name, used in rules, policy rows and log prefixes, so keep it short: up to 16 letters, digits, dashes and underscores. self and any are reserved."),
		f("interfaces", schema.Set(schema.IfName, 256), nil, live, general, "The interfaces in this zone, by name. An interface can be in only one zone, and one with no zone can't pass traffic. A name need not exist yet: a PPP interface comes and goes, and its name stays valid."),
		f("color", schema.Enum("none", "red", "orange", "yellow", "green", "teal", "blue", "purple", "pink", "grey"), "none", live, general, "The colour this zone is shown in, in the web interface and the zone matrix. No effect on the firewall."),
		f("management", schema.Set(schema.Enum("ssh", "web", "api", "snmp"), 4), nil, live, general, "Management services this zone can reach. Unset, a zone with role=management reaches ssh, web and api, and any other zone nothing; an empty list is nothing on any zone."),
		f("management-src-alias", aliasPlain, nil, live, general, "An address alias: only sources in it get this zone's built-in management access. Unset, any source that arrives on the zone's interfaces does, one routed from beyond the zone's subnet too. Either way, each service's own allowed-from, and for snmp its users' sources, narrow it further. A rule of your own that accepts traffic to the box isn't limited by it."),
		f("rpf", schema.Enum("no", "strict", "loose"), "no", live, general, "Reverse path filtering at the zone's edge, ahead of everything: strict drops a source the route back to doesn't leave by the interface it came in on, and loose one with no route back at all. Strict breaks asymmetric paths."),
		f("role", schema.Enum(RoleInternal, RoleWAN, RoleVPN, RoleManagement).Described(roleHelp), RoleInternal, live, general, "What the zone is, which checks and defaults rely on. internal (the default) is the inside. wan is an internet-facing zone: no addon may listen on it, and its pairs get a per-source connection limit and rate by default. Any number of zones may be wan. vpn is for tunnels' zones. management is an out-of-band management port, which ssh, web and api reach unless management says otherwise, and which a wan zone should reach nothing in. A zone left at internal that looks like a WAN gets a warning. LLDP's default follows the role. No other effect on the rules."),
	},
	Status: []schema.StatusField{
		st("interfaces-present", list, "Interfaces in this zone that exist in the kernel now."),
		st("interfaces-absent", list, "Members with no live interface, such as a PPP link that's down."),
		st("pair-count", schema.Gauge("count"), "How many /firewall/policy rows have this zone as their from or to."),
		st("builtin", schema.Bool, "Always false here: the built-in zones self and any have no row, so a row is never one of them."),
	},
	Actions: []schema.Action{
		{Name: "compile", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither, Help: "Show the nft set and dispatch entries this zone compiles to, without applying them.", Args: compileArgs},
	},
}

// Policy is one ordered pair's settings.
var Policy = schema.Object{
	Path: PolicyPath, Title: "Zone policy", Kind: schema.Collection,
	Help: "One row per ordered pair of zones: default action, tracking, logging and offload. A pair with no row denies, apart from self to a zone, which accepts.",
	Fields: []schema.Field{
		req("from", zoneRef, live, general, "A zone, or self."),
		req("to", zoneRef, live, general, "A zone, or self. from=to is the same-zone pair."),
		f("default-action", schema.Enum("accept", "drop", "reject").Described(defaultActionHelp), "drop", live, general, "What happens to a packet in this pair that no rule accepted, dropped or rejected: drop, reject (as reject-with says) or accept. It is the pair's last row. A pair with no policy row at all drops."),
		f("reject-with", pairRejects, "icmp-admin-prohibited", live, general, "The answer a rejected packet gets, with default-action=reject: an ICMP error. A TCP reset is a rule's choice, with protocol=tcp."),
		f("tracking", schema.Enum("stateful", "stateless").Described(trackingHelp), "stateful", flap, general, "stateful follows connections, so replies are let back in without a rule. stateless doesn't: every direction needs its own rules. Changing it makes existing connections stop matching until they reopen, and the reply pair should be set the same."),
		f("log-default", schema.Bool, false, live, "Logging", "Log packets the default action catches, with a stable prefix, fw:<from>><to>:default."),
		f("log-default-rate", rate, nil, live, "Logging", "The most default-action log lines a second, minute, hour or day, such as 10/second:20 with a burst. Limits only the log, not the action. Unset uses /firewall/settings log-rate."),
		f("log-default-per-source", perSource, "none", live, "Logging", "A budget for each source network, its /24 or /64, spent ahead of the shared limit on log-default and the pair's rules' log=yes lines, so one source, or a flood spoofed inside one network, can't take every line. Burst 2 unless given. 65,536 networks per family, kept 60 s."),
		f("offload", schema.Bool, false, live, general, "yes lets established TCP and UDP connections in this pair skip the rules through the kernel's flowtable, for speed. Needs flow-offload on in /firewall/settings. Rules no longer see their later packets."),
		f("established-pin", schema.Bool, true, live, general, "Established packets only pass in the pair the connection started in, so a connection allowed from one zone can't be used from another. Turn it off only if you know why."),
		f("implicit-established", schema.Bool, true, live, "Implicit rows", "Accept packets of established and related connections ahead of the rules, so replies get back. Turning this off breaks most traffic."),
		f("implicit-invalid-drop", schema.Bool, true, live, "Implicit rows", "Drop packets that connection tracking calls invalid, ahead of the rules: out of window, bad checksum, or part of no connection."),
		f("implicit-icmp-errors", schema.Bool, true, live, "Implicit rows", "Accept ICMP errors about an established connection, such as destination unreachable and packet too big, ahead of the rules. Turning this off breaks path MTU discovery."),
		f("log-invalid", schema.Bool, false, live, "Logging", "Log the packets implicit-invalid-drop drops, with the prefix fw:<from>><to>:invalid-drop."),
		f("ct-timeout-policy", timeoutRefs, nil, live, general, "Names of /firewall/ct-timeout-policy rows to apply to every connection this pair accepts, at most one per protocol and family. A rule's own policy comes after, and wins."),
		f("source-connection-limit", connLimitT, "auto", live, connLimitG, "The most connections a source holds in this pair: its next new ones are refused, while those it has, and every other source, carry on. auto is 1,024 on a pair from a zone with role=wan and none elsewhere. Only connections opened since the limit last changed are counted. Stateful only."),
		f("source-connection-limit-ipv4-prefix", schema.Int(1, 32), 32, live, connLimitG, "IPv4 sources are grouped by this prefix: 32 is each address, 24 a /24 sharing one limit."),
		f("source-connection-limit-ipv6-prefix", schema.Int(1, 128), 64, live, connLimitG, "IPv6 sources are grouped by this prefix: 64 by default, as a host's privacy addresses are many in one /64; 56 or 48 for a site."),
		f("source-connection-limit-family", families, "both", live, connLimitG, "The families the limit is on: both, ipv4 or ipv6. The other family has no limit."),
		f("source-connection-limit-action", schema.Enum("drop", "reject"), "drop", live, connLimitG, "What a new connection over the limit gets: reject sends a TCP reset, or ICMP administratively prohibited, which a flood then gets back too."),
		f("source-connection-limit-log", schema.Bool, false, live, connLimitG, "Log a refusal, under log-default-rate and the pair's per-source budget, with the prefix fw:<from>><to>:source-connection-limit."),
		f("source-connection-limit-size", schema.Int(1024, 1048576).In("count"), 65536, live, connLimitG, "How many sources, or prefixes, each family's set tracks at once. A source past that is counted in source-connection-limit-untracked and gets source-connection-limit-when-full."),
		f("source-connection-limit-when-full", schema.Enum("accept", "drop"), "accept", live, connLimitG, "What a new source gets while its family's set is full: accept leaves it to the rules, unlimited, and drop refuses it."),
		f("source-connection-rate", connRateT, "auto", live, connRateG, "The most new connections a source opens in this pair a second or a minute, with a burst (one second's or minute's worth unless given): past it, its next new ones are refused, while those it has, and every other source, carry on. Counts what the connection count can't, connections opened and closed quickly, each of which holds a table entry for tcp-time-wait-timeout. auto is "+DefaultWANConnRate+" on a pair from a zone with role=wan and none elsewhere. Stateful only."),
		f("source-connection-rate-ipv4-prefix", schema.Int(1, 32), 32, live, connRateG, "IPv4 sources are grouped by this prefix: 32 is each address, 24 a /24 sharing one rate."),
		f("source-connection-rate-ipv6-prefix", schema.Int(1, 128), 64, live, connRateG, "IPv6 sources are grouped by this prefix: 64 by default, as a host's privacy addresses are many in one /64; 56 or 48 for a site."),
		f("source-connection-rate-family", families, "both", live, connRateG, "The families the rate is on: both, ipv4 or ipv6. The other family has no rate limit."),
		f("source-connection-rate-action", schema.Enum("drop", "reject"), "drop", live, connRateG, "What a new connection over the rate gets: reject sends a TCP reset, or ICMP administratively prohibited, which a flood then gets back too."),
		f("source-connection-rate-log", schema.Bool, false, live, connRateG, "Log a refusal, under log-default-rate and the pair's per-source budget, with the prefix fw:<from>><to>:source-connection-rate."),
		f("source-connection-rate-size", schema.Int(1024, 1048576).In("count"), 65536, live, connRateG, "How many sources, or prefixes, each family's set tracks at once; a quiet one's entry goes after a minute, or after its burst would have refilled if that's longer. A source past that is counted in source-connection-rate-untracked and gets source-connection-rate-when-full."),
		f("source-connection-rate-when-full", schema.Enum("accept", "drop"), "accept", live, connRateG, "What a new source gets while its family's set is full: accept leaves it to the rules, unlimited, and drop refuses it."),
	},
	Status: []schema.StatusField{
		st("verdict", anyStr, "What this pair does with a packet no rule matches: the default action, or deny when there is no policy row."),
		st("explicit", schema.Bool, "True when this pair has a policy row, false when it is only the built-in default."),
		st("rule-count", schema.Gauge("count"), "How many firewall rules apply to this pair."),
		st("exception-count", schema.Gauge("count"), "How many of those rules match only some of the pair's traffic, because they name an address, alias or interface."),
		st("implicit-row-count", schema.Gauge("count"), "How many implicit rows (established, invalid, ICMP errors and so on) the pair compiles to."),
		st("packets", schema.Counter("packets"), "Packets that reached this pair."),
		st("bytes", schema.Counter("bytes"), "Bytes of the packets that reached this pair."),
		st("default-hits", schema.Counter("count"), "Packets the default action caught, as no rule did."),
		st("default-last-hit", schema.Time, "When the default action's counter was last seen to move: the read that saw it, an RFC 3339 time. Hits are seen when the counters are read for a status, so it is within last-hit-within seconds before this. Left out until it has moved while watched."),
		st("default-last-hit-within", schema.Timespan("s"), "How long before last-hit the hit could have been: the time between the two reads that saw the counter move."),
		st("default-last-hit-since", schema.Time, "From when the counter has been watched: the core's first read of it, or the read after it was last reset (reset-counters, or the table loaded anew as at a start). A commit keeps a row's counter."),
		st("default-last-hit-before", schema.Bool, "True when the counter already had packets when the watch began, so it was hit at some time before last-hit-since."),
		st("stateless-miss", schema.Counter("count"), "Packets dropped in a stateless pair because no rule matched them but connection tracking had seen them. Above 0 means the stateless classifier disagreed with the real route."),
		st("untracked-drop", schema.Counter("packets"), "Packets dropped in a stateful pair because connection tracking skipped them. Above 0 means the stateless classifier disagreed with the real route."),
		st("log-lines", schema.Counter("count"), "Log lines the pair's own log rows wrote: log-default, log-invalid, and the untracked-drop and stateless-miss drops."),
		st("log-suppressed", schema.Counter("count"), "Packets those rows didn't log: over their rate limit, or the per-source budget."),
		st("log-per-source-held", schema.Counter("count"), "Of those, what a source network's own budget kept out (log-default-per-source)."),
		st("log-per-source-set-full", schema.Counter("count"), "Packets from a network the budget's full set had no room for, left to the shared limit alone."),
		st("log-per-source-networks", schema.Gauge("count"), "How many source networks the per-source log budget tracks now, both families, out of 65,536 each."),
		st("source-connection-limit-effective", anyStr, "The per-source limit as compiled, or none and why."),
		st("source-connection-limit-refused", schema.Counter("count"), "Packets of new connections the limit refused."),
		st("source-connection-limit-sources", schema.Gauge("count"), "Sources, or prefixes, holding connections the limit counts now, both families."),
		st("source-connection-limit-untracked", schema.Counter("count"), "Packets of new connections from a source the full set had no room for, which got source-connection-limit-when-full."),
		st("source-connection-limit-over", list, "Sources, or prefixes, refused in the last minute: how many packets, and when last."),
		st("source-connection-rate-effective", anyStr, "The per-source rate as compiled, or none and why."),
		st("source-connection-rate-refused", schema.Counter("count"), "Packets of new connections the rate refused."),
		st("source-connection-rate-sources", schema.Gauge("count"), "Sources, or prefixes, that opened a connection in this pair lately (their entry hasn't timed out), both families."),
		st("source-connection-rate-untracked", schema.Counter("count"), "Packets of new connections from a source the full set had no room for, which got source-connection-rate-when-full."),
		st("source-connection-rate-over", list, "Sources, or prefixes, refused in the last minute: how many packets, and when last."),
		st("unreadable", list, "Counts above that couldn't be read from the kernel, and why. They are left out, not shown as 0."),
		st("findings", list, "Warnings and errors from the configuration check that name this pair."),
		st("interfaces", list, "For a same-zone pair (A to A): the interfaces in the zone, which traffic between is judged by this pair."),
		st("note", anyStr, "For a same-zone pair (A to A): in words, whether those interfaces can really talk to each other, as being in one zone suggests they can."),
		st("unzoned-interfaces", list, "Interfaces that are in no zone, so can't pass traffic. Shown at the top of the matrix."),
		st("lint-findings", list, "Every warning and error from the configuration check, with its code and text."),
	},
	Actions: []schema.Action{
		{Name: "matrix", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "A table with one row for every ordered pair of zones, whether it has a policy row or not.", Args: compileArgs},
		{Name: "compile", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither, Help: "Show the exact nft one pair compiles to, without applying it. Checks it with nft -c.", Args: append([]schema.Field{
			{Name: "from", Type: schema.String(32).Suggesting(ZonePath, "name"), Help: "The pair's from zone. Give it with to to compile a pair that has no policy row."},
			{Name: "to", Type: schema.String(32).Suggesting(ZonePath, "name"), Help: "The pair's to zone. Give it with from."},
		}, compileArgs...)},
		{Name: "reset-counters", Impact: schema.ImpactDestroys, Scope: schema.ScopeEither, Help: "Zero the packet and byte counters of this pair, or of every pair with no row given."},
	},
}

// Rule is one ordered row of the global rule list.
var Rule = schema.Object{
	Path: RulePath, Title: "Firewall rules", Kind: schema.Ordered,
	Help: "One globally ordered list, evaluated first match terminates. Each pair sees its rules in this order, after its implicit rows. Move a row with ?before= or /move.",
	Fields: join([]schema.Field{
		f("name", plainName, nil, live, general, "The rule's name, used in log prefixes and in warnings. Unset, the row's id is used."),
		req("from", zoneRef, live, general, "The zone the packets come from, self (the box itself) or any."),
		req("to", zoneRef, live, general, "The zone the packets go to, self (the box itself) or any. any puts the rule in every matching pair, at this position in the list."),
		f("family", ruleFamilies, "both", live, general, "Which IP family the rule is for. both, the default, applies it to IPv4 and IPv6 packets alike. Choose ipv4 for a rule that matches IPv4 only, or ipv6 for IPv6 only. An address of one family in a match narrows it further. Set it first, as the protocols a rule takes depend on it: ipv6-icmp is for ipv6 or both."),
		f("action", schema.Enum("accept", "drop", "reject").Described(ruleActionHelp), "accept", live, general, "What the rule does with a matching packet: accept, drop or reject. It ends evaluation, so no later rule sees the packet."),
		f("reject-with", rejects, "icmp-admin-prohibited", live, general, "The answer a rejected packet gets, with action=reject: an ICMP error, or a TCP reset. tcp-reset needs protocol=tcp."),
		f("record-connections", schema.Enum("inherit", "start", "both", "no"), "inherit", live, "Logging", "Record connections: whether this rule's connections go in the connection log, which History shows: inherit follows /firewall/settings connection-log-send, start writes a record when one starts, both also one when it ends, and no writes none. start and both don't override the settings: nothing is recorded while connection-log is off, for a drop or reject rule without connection-log-denied, on a stateless pair, or for a drop or reject rule on a pair in connection-log-drop-noise (an accept rule on such a pair is recorded as on any other)."),
		f("log", schema.Bool, false, live, "Logging", "Log each packet this rule matches to the system log, within log-rate. Heavy on busy traffic. Stateful traffic is already in History; use per-packet logging mainly on stateless pairs."),
		f("log-prefix", logPrefix, nil, live, "Logging", "The text that starts each log line from this rule. Unset, it is fw:<from>><to>:<name>."),
		f("log-rate", rate, nil, live, "Logging", "The most log lines a second, minute, hour or day, such as 10/second:20 with a burst. Limits only the log, not the match. Unset uses /firewall/settings log-rate."),
		f("log-level", schema.Enum("emerg", "alert", "crit", "err", "warn", "notice", "info", "debug", "audit"), "warn", live, "Logging", "The syslog level of the line, with log-target=kernel. nflog has no level, so it is ignored there, and a warning says so."),
		f("log-flags", schema.List(schema.Enum("tcp-sequence", "tcp-options", "ip-options", "skuid", "ether", "all"), 6), nil, live, "Logging", "Extra details to put in each kernel log line, such as tcp-sequence or ether (the link-layer header), with log-target=kernel."),
		f("counters", schema.Bool, true, live, general, "Keep packet and byte counters for this row, shown in packets and bytes."),
		f("add-src-to-alias", aliasPlain, nil, live, general, "A host alias to add the packet's source address to, before the verdict. For things like a list of scanners. The address stays for alias-timeout."),
		f("add-dst-to-alias", aliasPlain, nil, live, general, "A host alias to add the packet's destination address to, before the verdict. The address stays for alias-timeout."),
		f("offload", schema.Enum("default", "no"), "default", live, general, "no keeps this rule's connections out of the flowtable, in a pair with offload=yes, so the rules keep seeing their packets. default follows the pair."),
		f("stage", schema.Enum("forward", "raw"), "forward", live, general, "forward is the normal place, after connection tracking. raw drops before connection tracking, which saves its work under a flood. raw is for action=drop only, and only for matches that need no connection."),
		f("alias-timeout", duration, "1h", live, general, "How long an address added by add-src-to-alias or add-dst-to-alias stays. 0 is no timeout, so the alias only grows, which a warning flags."),
		f("track", schema.Enum("default", "no", "yes"), "default", flap, general, "An exception to the pair's tracking for what this rule matches: yes tracks it in a stateless pair, no leaves it untracked in a stateful one. default follows the pair. Existing connections stop matching when it changes."),
		f("both-directions", schema.Bool, false, live, general, "Also compiles a mirror of this rule in the reverse pair, with source and destination swapped, so one row covers both directions."),
		f("quota", schema.Size(1, 1<<50), nil, live, general, "Stops matching once this many bytes have matched, across both families and every pair the rule is in. Changing the size starts the count again."),
		f("limit-when-full", schema.Enum("accept", "drop"), nil, live, match,
			"What a new source or key gets while the set of its dst-limit or connection-limit is full: accept leaves it to the rules below, unlimited and counted in limit-untracked, and drop refuses it. Unset, it is drop on a rule that drops or rejects, and accept on any other, so a full set never turns a deny off. What a full set costs: a set holds 65,536 sources or keys, and whoever can show the rule that many (spoofed first packets on IPv4, or one /48 on IPv6 at the default /64 grouping) makes a drop or reject rule refuse every new source until the entries expire, so the one who fills the set denies the service to everyone else. An alarm is raised while limit-untracked rises on a row that refuses. accept keeps the service open and leaves the sources with no room unlimited."),
		f("ct-timeout-policy", timeoutRefs, nil, live, general, "Names of /firewall/ct-timeout-policy rows for the connections this rule accepts, at most one per protocol and family, in place of the pair's and /firewall/conntrack's timeouts."),
		f("helper", plainName.Suggesting(HelperPath, "name"), nil, live, general, "A /firewall/helper's name: the connections this rule accepts are tracked by it, so their expected connections get in as related. Accept only, in a stateful pair."),
		f("unresolved-hostname", schema.Enum("match-nothing", "match-everything"), "match-nothing", live, "General", "What a hostname in this rule's alias does to a drop or reject while it has no answer and none is kept from before: match-nothing leaves the name out, so the rule uses the rest of the alias and an alarm says the name hasn't resolved; match-everything makes the rule deny every address in the alias's place until the name answers. A saved answer is always used. Accept rules and negated aliases ignore it and stay on the safe side: an accept waits for the answer, and a deny on a negated alias covers every address in its place. An alias missing other outside data, such as a feed, makes a deny match everything either way."),
		portMapField(),
	}, matchFields(), ifFields()),
	Status: []schema.StatusField{
		st("packets", schema.Counter("packets"), "From this row's own nft counter, which survives a commit."),
		st("bytes", schema.Counter("bytes"), "From this row's own nft counter."),
		st("last-hit", schema.Time, "When this row's counter was last seen to move: the read that saw it, an RFC 3339 time. Hits are seen when the counters are read for a status, so it is within last-hit-within seconds before this. Left out until it has moved while watched."),
		st("last-hit-within", schema.Timespan("s"), "How long before last-hit the hit could have been: the time between the two reads that saw the counter move."),
		st("last-hit-since", schema.Time, "From when the counter has been watched: the core's first read of it, or the read after it was last reset (reset-counters, or the table loaded anew as at a start). A commit keeps a row's counter."),
		st("last-hit-before", schema.Bool, "True when the counter already had packets when the watch began, so it was hit at some time before last-hit-since."),
		st("implicit", schema.Bool, "Always false here: a row in this list is yours. The implicit rows the firewall adds show in compile."),
		st("dynamic", schema.Bool, "True when an addon or service contributed this rule rather than the configuration."),
		st("owner", anyStr, "The addon or service that contributed it. Empty for your own rules."),
		st("effective-family", anyStr, "The family the rule really covers: narrowed to one by an address literal or a match that exists for one family."),
		st("expansions", schema.Gauge("count"), "How many nft rules this one became, as it expands per family, pair and list item."),
		st("pairs", list, "The zone pairs it is in."),
		st("stateless", schema.Bool, "True when one of those pairs is stateless: its connections have no record in History, so per-packet logging is how its traffic is seen."),
		st("log-lines", schema.Counter("count"), "Log lines this rule wrote."),
		st("log-suppressed", schema.Counter("count"), "Matching packets this rule didn't log: over log-rate, or over the pair's per-source budget."),
		st("log-per-source-held", schema.Counter("count"), "Of those, what a source network's budget kept out (the pair's log-default-per-source)."),
		st("log-per-source-set-full", schema.Counter("count"), "Packets from a network the pair's full budget set had no room for, left to log-rate alone."),
		st("connection-limit-sources", schema.Gauge("count"), "With connection-limit: how many sources, or prefixes, hold connections the limit counts now, both families."),
		st("dst-limit-sources", schema.Gauge("count"), "With dst-limit: how many keys the limit tracks now, both families."),
		st("limit-untracked", schema.Counter("count"), "Packets of the rule that dst-limit or connection-limit had no room for, a full set, which got limit-when-full."),
		st("unresolved-hostnames", list, "For each alias of the rule holding a hostname with no answer and none kept: the names, and which way the rule went for them as it is applied now, matching nothing for them or every address in their place."),
		st("unreadable", list, "Counts above that could not be read from the kernel, and why. They are left out, not shown as 0."),
	},
	Actions: []schema.Action{
		{Name: "compile", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither, Help: "Show the exact nft this rule compiles to, including any raw rules, without applying it. Checks it with nft -c.", Args: compileArgs},
		{Name: "reset-counters", Impact: schema.ImpactDestroys, Scope: schema.ScopeEither, Help: "Zero this rule's packet and byte counters, or every rule's with no row given."},
	},
}

// NAT is one ordered NAT row.
var NAT = schema.Object{
	Path: NATPath, Title: "NAT", Kind: schema.Ordered,
	Help: "Ordered, first match terminates. Source-side actions run in postrouting, destination-side in prerouting. Only a connection's first packet is seen.",
	Fields: join([]schema.Field{
		f("name", plainName, nil, live, general, "In the nft comment and records."),
		f("family", families, "ipv4", live, general, "Which family the row translates. ipv4 by default, as IPv6 NAT is the exception. both works only for masquerade and no-nat."),
		req("action", schema.Enum("source-nat", "masquerade", "dest-nat", "redirect", "netmap", "nptv6", "no-nat").Described(natActionHelp), live, general, "What the row does. source-nat and masquerade change the source (masquerade uses the outgoing interface's own address). dest-nat and redirect change the destination (redirect to the box itself). netmap maps a whole prefix to another. no-nat exempts a match from a broader row below it. nptv6 maps an IPv6 prefix to another on out-interface, both ways, keeping each host's part."),
		f("inside-prefix", schema.Prefix, nil, live, "NPTv6", "nptv6: the prefix hosts use, usually a ULA. IPv6 only, and the length of outside-prefix."),
		f("outside-prefix", schema.Prefix, nil, live, "NPTv6", "nptv6: the prefix the world sees, routed to the box or on out-interface's own link."),
		f("inside-pool", poolRef, nil, live, "NPTv6", "nptv6, in place of inside-prefix: the prefix an /ipv6/pool holds, or with <interface>@<pool> the piece it gives that interface, followed with no commit."),
		f("outside-pool", poolRef, nil, live, "NPTv6", "nptv6, in place of outside-prefix, as inside-pool: usually the delegated pool's piece on the LAN, as lan0@isp."),
		f("proxy-ndp", schema.Bool, false, live, "NPTv6", "nptv6: answer neighbour discovery on out-interface for each outside address a connection uses, for an outside prefix on that link. Needs proxy-ndp on the interface in /ipv6/settings/interface."),
		f("proxy-ndp-hold", schema.Or(schema.Duration(30*time.Second, 365*24*time.Hour), "unlimited"), "5m", live, "NPTv6", "nptv6 with proxy-ndp: how long the box keeps answering for an outside address after the last connection that used it has ended. unlimited keeps answering until the row changes or the box restarts."),
		f("proxy-ndp-max", schema.Int(16, 1048576), 8192, live, "NPTv6", "nptv6 with proxy-ndp: the most outside addresses this row answers neighbour discovery for at once, both those a connection uses and those held for the hold time. Every address of an on-link prefix is one a host on the link can choose, so the table is capped; a new address past the cap is refused, counted and raised as an alarm, and the ones already held keep answering. Raise it for a large on-link prefix of hosts that all talk out."),
		f("proxy-ndp-addresses", schema.Set(schema.IPType{Family: "ipv6"}, 256), nil, live, "NPTv6", "nptv6 with proxy-ndp: hosts the box always answers for, with or without a connection, so a server inside can be reached before it has talked out. Each is a host's inside address or its outside one."),
		f("to-addresses", schema.NATTarget, nil, live, general, "An address, a range or a prefix, on either family. Required for source-nat, dest-nat and netmap. Replies to each address have to reach the box."),
		f("to-ports", schema.Or(schema.Matching(11, `^[0-9]{1,5}(-[0-9]{1,5})?$`, "must be a port or a range").WithSample("443"), "same"), "same", live, general, "The port or range to translate to, such as 8080 or 5000-5100. same keeps the packet's own port."),
		f("persistent", schema.Bool, true, live, general, "With more than one address in to-addresses, each client always gets the same one, whatever it connects to."),
		f("static-port", schema.Bool, true, live, general, "source-nat and masquerade: keep the client's port, unless another connection has it, which ports-changed counts. no picks a random port every time."),
		f("hairpin", schema.Enum("no", "auto"), "no", live, general, "auto also applies this dest-nat row to traffic from the zone its target is in, and rewrites that traffic's source to the box's own address, so hosts in that zone reach the forward through the public address and the reply comes back through the box. The server then sees the box, not the client, and that zone's pair with itself must allow the traffic. Hosts in other zones get no hairpin. no adds neither: with in-interface or in-zone set, traffic from the inside isn't forwarded; a row with neither still translates it, and a server on the client's own subnet then answers the client directly, so the connection fails."),
		f("companion-accept", schema.Bool, false, live, general, "Adds a visible accept rule for this row's translated traffic, in exactly one zone pair, so the forward needs no separate rule. See companion-from and companion-to."),
		f("companion-from", schema.String(32).Suggesting(ZonePath, "name"), nil, live, general, "The from zone of the pair the companion accept goes in. Give it only if the firewall can't work it out from in-interface and the routes."),
		f("companion-to", schema.String(32).Suggesting(ZonePath, "name"), nil, live, general, "The to zone of the pair the companion accept goes in. Give it only if the firewall can't work it out from to-addresses and the routes."),
		f("log", schema.Bool, false, live, "Logging", "Log the first packet of each connection this row translates."),
		f("log-prefix", logPrefix, nil, live, "Logging", "The text that starts each log line from this row."),
		f("counters", schema.Bool, true, live, general, "Keep packet and byte counters for this row, shown in packets and bytes."),
		portMapField(),
	}, natMatchFields(), ifFields(), zoneFields()),
	Status: []schema.StatusField{
		st("packets", schema.Counter("packets"), "Packets this row matched. Only a connection's first packet reaches NAT, so this counts connections, and offloaded connections aren't seen at all."),
		st("bytes", schema.Counter("bytes"), "From this row's own nft counter."),
		st("last-hit", schema.Time, "When this row's counter was last seen to move: the read that saw it, an RFC 3339 time. Hits are seen when the counters are read for a status, so it is within last-hit-within seconds before this. Left out until it has moved while watched."),
		st("last-hit-within", schema.Timespan("s"), "How long before last-hit the hit could have been: the time between the two reads that saw the counter move."),
		st("last-hit-since", schema.Time, "From when the counter has been watched: the core's first read of it, or the read after it was last reset (reset-counters, or the table loaded anew as at a start). A commit keeps a row's counter."),
		st("last-hit-before", schema.Bool, "True when the counter already had packets when the watch began, so it was hit at some time before last-hit-since."),
		st("limit-untracked", schema.Counter("count"), "Packets of the row that dst-limit or connection-limit had no room for, a full set. The row does not match them and they carry on to the rows below, unlimited."),
		st("unreadable", list, "Counts above that could not be read from the kernel, and why. They are left out, not shown as 0."),
		st("companion-row", anyStr, "The zone pair the companion accept rule is in, as from>to."),
		st("ports-changed", schema.Counter("count"), "Connections the kernel gave a different source port, because the client's was already in use on that address. Counted from the connection log, so it needs connection-log=on."),
		st("no-address", list, "masquerade: each interface it leaves by that is up and holds no usable global address of a family the row translates, such as ppp0 ipv6. Empty when none. Raises the masquerade-no-address alarm."),
		st("resolved-to-zone", anyStr, "The zone that to-addresses routes to now, from the routing table."),
		st("proxy-entries", list, "With nptv6 and proxy-ndp: the outside addresses the box answers neighbour discovery for now, on out-interface."),
	},
	Actions: []schema.Action{
		{Name: "compile", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither, Help: "Show the exact nft this row compiles to, with its hairpin and companion rows, without applying it.", Args: compileArgs},
		{Name: "reset-counters", Impact: schema.ImpactDestroys, Scope: schema.ScopeEither, Help: "Zero this row's packet and byte counters, or every NAT row's with no row given."},
		{Name: "purge-connections", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Delete the connection-tracking entries this row's translation made, so a change to the row applies to those connections at once. It cuts them off: clients reconnect. Its hairpin's connections go too. Refused while another NAT rule has the same name, as connections are told apart by rule name."},
	},
}

// Mangle is one ordered packet change.
var Mangle = schema.Object{
	Path: ManglePath, Title: "Mangle", Kind: schema.Ordered,
	Help: "Marks, DSCP, TTL and MSS. A row carries on to the next by default, as setting a mark isn't a verdict. Never accepts or drops in the zone policy's sense.",
	Fields: join([]schema.Field{
		f("name", plainName, nil, live, general, "In the nft comment and records."),
		req("chain", schema.Enum("raw-prerouting", "prerouting", "input", "forward", "output", "postrouting"), live, general, "Where in the packet's path the row acts: raw-prerouting (before connection tracking), prerouting, input, forward, output or postrouting. raw-prerouting is the only place a mark can affect the stateless classifier."),
		f("family", families, "both", live, general, "Which families the row is for: both, ipv4 or ipv6. An address of one family in a match narrows it further."),
		req("action", schema.Enum("mark-packet", "mark-connection", "mark-routing", "mark-tin", "restore-mark", "save-mark", "change-dscp", "change-ttl", "change-hop-limit", "change-mss", "set-priority", "clear-df").Described(mangleActionHelp), live, general, "What this row changes: a packet, connection or routing mark, the tin mark field, DSCP, TTL, hop limit or MSS, the packet's priority, or the IPv4 don't-fragment bit. restore-mark and save-mark copy a mark between the packet and the connection."),
		f("new-packet-mark", newMark, nil, live, general, "With mark-packet: the mark's name, or no-mark to clear it. The name always gets the same number, shown in mark-registry."),
		f("new-connection-mark", newMark, nil, live, general, "With mark-connection: the mark's name, or no-mark to clear it."),
		f("new-routing-mark", newMark, nil, live, general, "With mark-routing: the mark's name, or no-mark to clear it. /routing/rule matches the same name to choose a routing table."),
		f("new-tin", schema.Int(0, 15), nil, live, general, "With mark-tin: the mark's tin field, bits 20 to 23, which a shaper with fwmark=tin-mark reads. 1 is the first tin, 0 clears it."),
		f("new-dscp", schema.Matching(5, `^([0-9]{1,2}|ef|cs[0-7]|af[1-4][1-3]|be)$`, "must be 0 to 63, or a name such as ef or cs1").WithSample("ef"), nil, live, general, "With change-dscp: the new DSCP, 0 to 63 or a name such as ef or cs1. nft updates the checksum."),
		f("new-ttl", schema.Matching(9, `^(set:[0-9]{1,3}|decrement|increment)$`, "must be set:N, decrement or increment").WithSample("set:64"), nil, live, general, "With change-ttl: set:N to set the IPv4 TTL, or decrement or increment it. A TTL that reaches 0 is dropped by forwarding."),
		f("new-hop-limit", schema.Matching(9, `^(set:[0-9]{1,3}|decrement|increment)$`, "must be set:N, decrement or increment").WithSample("set:64"), nil, live, general, "With change-hop-limit: set:N, decrement or increment, as new-ttl does for IPv6."),
		f("new-mss", schema.Or(schema.Int(536, 65495).In("bytes"), "clamp-to-pmtu"), "clamp-to-pmtu", live, general, "With change-mss: the MSS to set on TCP SYNs, 536 to 65495, or clamp-to-pmtu to use the path's MTU. It only ever lowers an MSS, never raises it."),
		f("clamp-interface", schema.IfName, nil, live, general, "With change-mss: clamp the MSS of packets in both directions on this interface. Packets arriving on it use its own MTU, as no route can be relied on there."),
		f("passthrough", schema.Bool, true, live, general, "yes carries on to the next mangle row after this one matches. no ends this mangle chain only, so later rows in it don't run. It is never a verdict: the packet still goes through the firewall."),
		f("set-priority", schema.Int(0, 4294967295), nil, live, general, "With action=set-priority, or beside another action: the packet's priority, which a priority match and a shaper's classes read."),
		f("clear-df", schema.Bool, false, live, general, "IPv4: clears do-not-fragment, with action=clear-df or beside another action, so a router on the way can fragment it."),
		f("counters", schema.Bool, true, live, general, "Keep packet and byte counters for this row, shown in packets and bytes."),
	}, matchFieldsNoVerdict(), ifFields(), zoneFields()),
	Status: []schema.StatusField{
		st("packets", schema.Counter("packets"), "From this row's own nft counter."),
		st("bytes", schema.Counter("bytes"), "From this row's own nft counter."),
		st("last-hit", schema.Time, "When this row's counter was last seen to move: the read that saw it, an RFC 3339 time. Hits are seen when the counters are read for a status, so it is within last-hit-within seconds before this. Left out until it has moved while watched."),
		st("last-hit-within", schema.Timespan("s"), "How long before last-hit the hit could have been: the time between the two reads that saw the counter move."),
		st("last-hit-since", schema.Time, "From when the counter has been watched: the core's first read of it, or the read after it was last reset (reset-counters, or the table loaded anew as at a start). A commit keeps a row's counter."),
		st("last-hit-before", schema.Bool, "True when the counter already had packets when the watch began, so it was hit at some time before last-hit-since."),
		st("limit-untracked", schema.Counter("count"), "Packets of the row that dst-limit or connection-limit had no room for, a full set. The row does not match them and they carry on to the rows below, unlimited."),
		st("unreadable", list, "Counts above that could not be read from the kernel, and why. They are left out, not shown as 0."),
		st("mark-registry", list, "Every named mark, with its kind (packet, routing or connection) and the number it was given."),
		st("marks-free", list, "For each kind of mark, how many numbers are still free to give new names."),
	},
	Actions: []schema.Action{
		{Name: "compile", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither, Help: "Show the exact nft this row compiles to, without applying it.", Args: compileArgs},
		{Name: "reset-counters", Impact: schema.ImpactDestroys, Scope: schema.ScopeEither, Help: "Zero this row's packet and byte counters, or every mangle row's with no row given."},
	},
}

// Alias is a named set of addresses of one type.
var Alias = schema.Object{
	Path: AliasPath, Title: "Aliases", Kind: schema.Collection, Key: "name",
	Help: "A named set of addresses of both families, with a type saying where they come from. Sets exist only for what something references.",
	Fields: []schema.Field{
		req("name", plainName, live, general, "Also the name of its nft sets."),
		{Name: "type", Type: schema.Enum("host", "network", "url-import", "url-refresh", "geoip", "dynamic-ipv6-host", "bgp-asn", "nested"), Required: true, Immutable: true, Impact: live, Group: general, Help: "Where its addresses come from. Can't change once created."},
		f("family", families, "both", live, general, "Which address families the alias holds: both, ipv4 or ipv6. Entries and feed lines of the other family are left out."),
		f("entries", schema.List(schema.String(256), 4096), nil, live, general, "Shorthand for /entry rows, for host, network and dynamic-ipv6-host."),
		f("url", schema.String(1024), nil, live, "Feed", "Where to fetch the feed from. Required for url-import and url-refresh. It has to be HTTPS, unless allow-http is set."),
		f("allow-http", schema.Bool, false, live, "Feed", "Allow a feed over plain HTTP. Anyone on the path can then read or change the list, so use it only on a path you trust."),
		{Name: "url-auth", Type: schema.SecretType{}, Impact: live, Group: "Feed", Help: "Write-only. Sent as the feed's Authorization header, as written, such as Bearer and a token. Not sent on to another host a redirect names."},
		f("format", schema.Enum("lines"), "lines", live, "Feed", "One address or prefix per line, with # and ; comments, and anything after the address ignored."),
		f("refresh-interval", schema.Duration(5*time.Minute, 30*24*time.Hour), "1d", live, "Feed", "How often a url-refresh alias fetches its feed again. It has no effect on url-import, which fetches only when you run refresh."),
		f("max-entries", schema.Int(1, 1000000), 200000, live, "Feed", "The most entries a feed may hold. A feed with more is refused, and the previous entries stay in use."),
		f("max-shrink", schema.Int(0, 100).In("percent"), 50, live, "Feed", "Percent. A fetch with this many fewer entries than the last good one is refused, as the feed is probably damaged, and the previous entries stay in use."),
		f("min-prefix-v4", schema.Int(0, 32), 8, live, "Feed", "The shortest IPv4 prefix length a feed entry may have. A broader entry makes the fetch fail, so a bad feed can't cover half the internet."),
		f("min-prefix-v6", schema.Int(0, 128), 19, live, "Feed", "The shortest IPv6 prefix length a feed entry may have, as min-prefix-v4 does for IPv4."),
		f("geoip-country", schema.Set(schema.Matching(7, `^([A-Z]{2}|unknown)$`, "must be an ISO 3166-1 alpha-2 code, or unknown").WithSample("GB"), 256), nil, live, "Database", "Two-letter country codes, or unknown for addresses the database can't place. A geoip alias needs this or geoip-continent. A commit's history keeps the codes, not the prefixes they expanded to."),
		f("geoip-continent", schema.Set(schema.Enum("AF", "AN", "AS", "EU", "NA", "OC", "SA"), 7), nil, live, "Database", "Continents, by the database's continent code: every network located in one, beside any countries. Where the network is, whatever match-on says, as that's all the database gives."),
		f("asn", schema.Set(schema.Int(1, 4294967295), 256), nil, live, "Database", "AS numbers whose announced prefixes the alias holds. Required for bgp-asn."),
		f("asn-source", schema.Enum("database"), "database", live, "Database", "Where AS data comes from. Only database, /firewall/ip-database's AS file, is built so far."),
		f("interface", schema.IfName, nil, live, "Dynamic", "The interface whose current IPv6 prefixes the alias is built from. Required for dynamic-ipv6-host."),
		f("include-ula", schema.Bool, false, live, "Dynamic", "Include the interface's unique local (fc00::/7) prefixes too. Off, only global ones are used."),
		f("include-deprecated", schema.Bool, true, live, "Dynamic", "Hosts still use an old prefix until it expires, so it stays in the set."),
		disabledLive(),
		f("members", schema.Set(plainName, 256), nil, live, general, "Names of the aliases this one is the union of. Required for nested. A member may be of any type, including another nested alias."),
	},
	Status: []schema.StatusField{
		st("data-state", schema.StateWords("ok=ok,stale=warning,unavailable=warning"), "ok when the data is current, stale when a feed or database is older than allowed but still in use, unavailable when there is none."),
		st("unresolved-hostnames", list, "Hostnames among its entries, and its members' entries, with no answer and none kept from before. What a rule does with them is the rule's unresolved-hostname."),
		st("count-v4", schema.Gauge("count"), "How many IPv4 ranges the alias holds, after adjacent and overlapping ones are merged."),
		st("count-v6", schema.Gauge("count"), "How many IPv6 ranges the alias holds, after adjacent and overlapping ones are merged."),
		st("count-dynamic", schema.Gauge("count"), "How many entries were added without a commit, by an addon or service, and so aren't in the configuration."),
		st("referenced-by", list, "The rules, NAT rows, mangle rows and parent aliases that use this alias."),
		st("member-of", list, "The nested aliases that list this one as a member."),
		st("last-fetch", schema.Time, "When the feed was last fetched, successful or not. Empty on other types."),
		st("last-success", schema.Time, "When a fetch last succeeded. Empty on other types."),
		st("last-error", schema.FromNetwork(anyStr), "Why the last fetch failed. Empty when it succeeded, and on other types."),
		st("next-fetch", anyStr, "When a url-refresh alias fetches next. Empty on other types."),
		st("current-prefixes", schema.List(schema.InterfaceAddress, 4096), "The interface's IPv6 prefixes in use now, which the entries' host parts are joined to. Empty on other types."),
		st("countries", list, "The country codes a geoip alias selects, from geoip-country. Empty on other types."),
		st("as-names", list, "The AS numbers a bgp-asn alias selects, written AS<number>. Empty on other types."),
	},
	Actions: []schema.Action{
		{Name: "lookup", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Which aliases is this address in, why, and which rules use them.", Args: []schema.Field{
			{Name: "address", Type: schema.IP, Required: true, Help: "An IPv4 or IPv6 address."},
			{Name: "source", Type: schema.Enum("running", "candidate"), Help: "Which configuration to look in: running, what the box uses now (the default), or candidate, a set of changes not yet committed, to see what they would do."},
			{Name: "candidate", Type: schema.String(64), Help: "With source=candidate: which candidate, by its id. Left empty, a window uses its own."},
		}, Returns: lookupReturns},
		{Name: "refresh", Scope: schema.ScopeRow, Help: "url-refresh: fetch now. url-import: fetch again, and put the result in the candidate.", Args: []schema.Field{
			{Name: "candidate", Type: schema.String(64), Help: "Where url-import's result goes."},
		}},
		{Name: "show-entries", Shows: schema.ShowsTable, ShowsKey: "entries", Columns: []string{"address"}, Needs: "read", ReadOnly: true, Scope: schema.ScopeRow, Help: "The addresses the alias holds now, after nesting, feeds and lookups, one range or address each, a page at a time.", Args: []schema.Field{
			{Name: "offset", Type: schema.Int(0, 1<<40), Paging: schema.PagingOffset, Help: "How many entries to skip: where the page starts."},
			{Name: "limit", Type: schema.Int(1, 100000), Paging: schema.PagingLimit, Help: "How many entries the page has. 1000 if unset."},
			{Name: "filter", Type: schema.String(64), Paging: schema.PagingFilter, Help: "Only the entries that hold this address, or whose text holds this text. total counts these."},
		}, Returns: []schema.StatusField{
			{Name: "entries", Type: schema.List(schema.String(96), 0), Help: "The page's entries: an address, a network or a range of addresses each."},
			{Name: "total", Type: schema.Gauge("count"), Help: "How many entries there are in all, after the filter."},
		}},
		{Name: "expand", Needs: "read", ReadOnly: true, Scope: schema.ScopeRow, Help: "The tree of a nested alias, with counts."},
		{Name: "compile", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither, Help: "The nft sets, without applying.", Args: compileArgs},
	},
}

// lookupReturns is what the alias lookup answers, typed (A-4662): the address's network facts, each alias it is in
// and why, and the rules that use those aliases.
var lookupReturns = []schema.StatusField{
	{Name: "address", Type: schema.IP, Help: "The address looked up."},
	{Name: "aliases", Type: schema.List(schema.Record(
		schema.StatusField{Name: "alias", Type: schema.String(64), Help: "The alias's name."},
		schema.StatusField{Name: "type", Type: schema.String(32), Help: "The alias's type, such as host, network or geoip."},
		schema.StatusField{Name: "why", Type: schema.String(512), Help: "Why the address is in it: the entry, country, network or member that holds it."},
	), 0), Help: "Each alias the address is in, and why."},
	{Name: "rules", Type: schema.List(schema.Record(
		schema.StatusField{Name: "rule", Type: schema.String(64), Help: "The rule's name, or its id when it has none."},
		schema.StatusField{Name: "action", Type: schema.String(32), Help: "What the rule does with what it matches."},
		schema.StatusField{Name: "pairs", Type: schema.List(schema.String(80), 0), Help: "The zone pairs the rule is on, written FROM -> TO."},
	), 0), Help: "The rules that use those aliases as their source or destination."},
	{Name: "network", Type: schema.String(64), Help: "The network the address's AS announces, from the IP database."},
	{Name: "as-number", Type: schema.ID, Help: "The AS number, from the IP database."},
	{Name: "organisation", Type: schema.String(256), Help: "Who runs the AS, from the IP database."},
	{Name: "country", Type: schema.String(8), Help: "The country code, from the IP database."},
	{Name: "country-name", Type: schema.String(128), Help: "The country's name."},
	{Name: "country-network", Type: schema.String(64), Help: "The network the country's entry covers."},
	{Name: "region", Type: schema.String(128), Help: "The region, from the IP database."},
	{Name: "region-code", Type: schema.String(16), Help: "The region's code."},
	{Name: "city", Type: schema.String(128), Help: "The city, from the IP database."},
	{Name: "city-network", Type: schema.String(64), Help: "The network the city's entry covers."},
}

// Entry is one address row of an alias.
var Entry = schema.Object{
	Path: EntryPath, Title: "Alias entries", Kind: schema.Collection,
	Help: "Rows of host, network and dynamic-ipv6-host aliases.",
	Fields: []schema.Field{
		disabledLive(),
		req("alias", plainName, live, general, "The alias's name."),
		req("address", schema.String(256), live, general, "By type. host: an address, a range or a hostname. network: a prefix. dynamic-ipv6-host: a host part such as ::10."),
		f("timeout", duration, nil, live, general, "How long the entry lasts after it is added, then it is removed. Unset or 0 is no limit. The control plane keeps the time for interval sets, as the kernel can't."),
		f("fqdn-min-ttl", schema.Duration(time.Second, 24*time.Hour), "30s", live, "Hostname", "For a hostname: the shortest time before it is looked up again, however short the DNS answer's TTL."),
		f("fqdn-max-ttl", schema.Duration(time.Second, 7*24*time.Hour), "1h", live, "Hostname", "For a hostname: the longest time before it is looked up again, even when the DNS answer's TTL is longer."),
		f("fqdn-family", families, "both", live, "Hostname", "For a hostname: which records to look up, A for IPv4, AAAA for IPv6, or both."),
		f("fqdn-keep-on-failure", schema.Duration(0, 7*24*time.Hour), "1h", live, "Hostname", "For a hostname: how long the addresses from the last good lookup stay in use when a lookup fails. 0 drops them at once. Until a name has answered, and again once nothing is kept, its alias has no data: rules that drop or reject on the alias match everything, and the last answer is kept across a restart."),
	},
	Status: []schema.StatusField{
		st("dynamic", schema.Bool, "True when an addon or service added this entry without a commit, so it isn't in the configuration."),
		st("owner", anyStr, "Who added it, such as addon:<name>. Empty for an entry in the configuration."),
		st("family", anyStr, "ipv4 or ipv6, worked out from the address. Empty for a hostname."),
		st("creation-time", anyStr, "When a dynamic entry was added."),
		st("expires-after", schema.Timespan("s").OrUnlimited(), "Time left before the entry is removed, counting down. Empty with no timeout."),
		st("resolved-addresses", schema.List(schema.LinkIP, 256), "The addresses a hostname entry resolved to at the last lookup."),
		st("last-resolved", schema.Time, "When a hostname entry was last looked up successfully."),
		st("resolve-error", anyStr, "Why the last lookup of a hostname entry failed. Empty when it succeeded."),
	},
	Actions: []schema.Action{
		{Name: "add-dynamic", Scope: schema.ScopeObject, Help: "Add an entry with an owner and optional timeout, without a commit. host and network only.", Args: []schema.Field{
			{Name: "alias", Type: aliasPlain, Required: true, Help: "The alias's name."},
			{Name: "address", Type: schema.AddrMatch, Required: true, Help: "An address, prefix or range."},
			{Name: "owner", Type: schema.String(128), Required: true, Help: "A label that says whose the entry is, such as dhcp-lease:<server> or addon:<name>. It is whatever the caller gives: it keeps one source's entries apart from another's, and is not a check on who asks."},
			{Name: "timeout", Type: duration, Help: "0 or unset means none."},
		}},
		{Name: "remove-dynamic", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Remove an entry that was added without a commit. Only entries added under the same owner label are removed.", Args: []schema.Field{
			{Name: "alias", Type: aliasPlain, Required: true, Help: "The alias's name."},
			{Name: "address", Type: schema.AddrMatch, Required: true, Help: "As added."},
			{Name: "owner", Type: schema.String(128), Required: true, Help: "The label the entry was added under. A label, not an identity: anyone who may run this action can name any label."},
		}},
		{Name: "flush-owner", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Remove all entries of one owner.", Args: []schema.Field{
			{Name: "owner", Type: schema.String(128), Required: true, Help: "The label whose entries to remove, such as addon:<name>. A label, not an identity: anyone who may run this action can name any label."},
		}},
		{Name: "resolve-now", Scope: schema.ScopeRow, Help: "Look a hostname entry up again now, rather than when its TTL runs out."},
	},
}

// Database is the country and AS data behind geoip and bgp-asn aliases.
var Database = schema.Object{
	Path: DBPath, Title: "IP database", Kind: schema.Singleton,
	Help: "The country and AS number databases. Nothing is shipped, and old versions are destroyed, as MaxMind's terms require.",
	Fields: []schema.Field{
		f("provider", schema.Enum("none", "maxmind", "file"), "none", live, general, "Where the country and AS data comes from: none, maxmind (downloaded with your account) or file (MMDB files you provide). Aliases of type geoip and bgp-asn need a database."),
		f("country-edition", schema.Enum("GeoLite2-Country", "GeoIP2-Country"), "GeoLite2-Country", live, general, "Which country database to use. GeoIP2-Country is MaxMind's paid edition and needs a paid licence."),
		f("asn-edition", schema.Enum("GeoLite2-ASN", "none"), "GeoLite2-ASN", live, general, "The AS number database. none leaves out AS lookups, so bgp-asn aliases have no data."),
		f("city-edition", schema.Enum("none", "GeoLite2-City", "GeoIP2-City"), "none", live, general, "A city and region in the address details, for display only. Much larger than the others."),
		{Name: "account-id", Type: schema.String(64), Impact: live, Group: general, Masked: true, Help: "Your MaxMind account id, for provider=maxmind. The CLI's listings show it as (set); get shows it."},
		{Name: "license-key", Type: schema.SecretType{}, Impact: live, Group: general, Help: "Your MaxMind licence key, for provider=maxmind. Write-only: it is never shown again."},
		f("url", schema.String(1024), nil, live, general, "Where to download from, for a private mirror, with {edition} for each edition's name. MaxMind's own address if unset. HTTPS, as it carries the licence key."),
		f("allow-http", schema.Bool, false, live, general, "Allow url to be plain HTTP. The account id and licence key go to it in clear, so this is for a mirror on a path nobody else can read."),
		f("file", schema.String(512), nil, live, general, "With provider=file: the path of a country MMDB file on the box."),
		f("asn-file", schema.String(512), nil, live, general, "With provider=file: the path of an AS number MMDB file on the box."),
		f("city-file", schema.String(512), nil, live, general, "With provider=file: the path of a city MMDB file on the box, for the address details."),
		f("match-on", schema.Enum("location", "registered", "represented"), "location", live, general, "Which country an address counts as in: location (where the network is), registered (the country that registered it) or represented (the country whose users it serves)."),
		f("check-interval", schema.Duration(time.Hour, 7*24*time.Hour), "12h", live, general, "How often to check whether a newer database exists. The check doesn't count against MaxMind's download limit, and a download happens only if there is a new one."),
		f("max-age", duration, "14d", live, general, "The age at which a database counts as stale and an alarm is raised. The old data stays in use."),
		f("max-shrink", schema.Int(0, 100).In("percent"), 25, live, general, "Percent. A new database file with this many fewer networks than the current one is refused, as it's probably damaged, and the current one stays."),
		f("comment", schema.String(1024), nil, live, general, "A note for operators. Has no effect."),
	},
	Status: []schema.StatusField{
		st("state", anyStr, "For each database: off, no-database (none downloaded or loaded yet), ok or stale (older than max-age)."),
		st("database-date", anyStr, "For each database: the date it was built, from the file."),
		st("edition", anyStr, "For each database: the edition the loaded file is."),
		st("last-check", schema.Time, "When the downloader last checked for a newer database."),
		st("last-download", schema.Time, "When a new database was last downloaded."),
		st("next-check", schema.Time, "When the downloader checks next: check-interval after one that worked, and soon after one that failed, waiting longer after each failure in a row up to an hour."),
		st("last-error", schema.FromNetwork(anyStr), "Why the last check or download failed, including MaxMind's too-many-requests answer (429). Empty when it worked."),
		st("networks-v4", schema.Gauge("count"), "How many IPv4 networks the country file holds."),
		st("networks-v6", schema.Gauge("count"), "How many IPv6 networks the country file holds."),
		st("prefixes-loaded", schema.Gauge("count"), "How many prefixes the geoip and bgp-asn aliases hold in total."),
		st("attribution", anyStr, "The attribution MaxMind's terms require wherever its data is shown."),
		st("memory", anyStr, "How each database is held: country and AS read in and locked, city read in and not locked."),
	},
	Actions: []schema.Action{
		{Name: "info", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Look up the country, AS organisation and network of up to 500 addresses, from the local database files. Sends nothing outside.", Args: []schema.Field{
			{Name: "addresses", Type: schema.List(schema.IP, 500), Required: true, Help: "Addresses of either family."},
		}},
		{Name: "update", Run: schema.RunJob, Cancel: true, Scope: schema.ScopeObject, Help: "Check for a newer database now and download it, rather than at the next check-interval."},
		{Name: "delete-data", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Remove every database file from the box. geoip and bgp-asn aliases then have no data until one is downloaded again."},
	},
}

// Service is a named set of protocols and ports.
var Service = schema.Object{
	Path: ServicePath, Title: "Port services", Kind: schema.Collection, Key: "name",
	Help: "Named protocols and ports, for rules and NAT. Built-ins can't change: copy one to change it.",
	Fields: []schema.Field{
		req("name", plainName, live, general, "The service's name, used in rules and NAT rows. A built-in service's name can't be used for another."),
		f("protocol", schema.List(schema.Matching(9, `^[a-z0-9-]{1,9}$`, "must be a protocol's name or a number"), 8), nil, live, general, "tcp, udp, sctp, udplite, dccp, icmp, ipv6-icmp, or a number."),
		f("dst-port", plainPort, nil, live, general, "Destination ports and ranges, such as 443 or 8000-8100."),
		f("src-port", plainPort, nil, live, general, "The service's own source ports and ranges, matched beside its ports: on dst-service, the source's, and on src-service, the destination's."),
		f("icmp-type", schema.List(schema.Matching(32, `^[a-z-]{1,32}$`, "must be a type's name"), 16), nil, live, general, "ICMP type names, such as echo-request. They apply to both ICMP and ICMPv6 as each has them."),
		f("members", schema.Set(plainName, 64), nil, live, general, "Names of other services this one includes. They are merged into one list when the rules are compiled."),
		f("owner", schema.String(128), nil, live, general, "Set it to make the service dynamic: its ports are set by this owner, such as an addon, with set-ports, and can't be changed any other way."),
	},
	Status: []schema.StatusField{
		st("builtin", schema.Bool, "Always false here: a built-in service has no row. The builtins action lists them."),
		st("referenced-by", list, "The firewall rules and NAT rows that use this service."),
		st("current-ports", list, "The ports and protocols the kernel's set holds now, which for a dynamic service may be newer than the configuration."),
		st("last-changed", schema.Time, "When a dynamic service's ports last changed. Empty for others."),
		st("changed-by", anyStr, "The owner that last changed a dynamic service's ports. Empty for others."),
	},
	Actions: []schema.Action{
		{Name: "builtins", Shows: schema.ShowsTable, ShowsKey: "services", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "List every built-in service with its protocols and ports."},
		{Name: "copy", Scope: schema.ScopeObject, Help: "Make an editable copy of a built-in service, as a new row in a candidate.", Args: []schema.Field{
			{Name: "from", Type: plainName, Required: true, Help: "The name of the built-in service to copy."},
			{Name: "name", Type: plainName, Required: true, Help: "The copy's name."},
			{Name: "candidate", Type: schema.String(64), Required: true, Help: "The id of the candidate the copy goes in."},
		}},
		{Name: "set-ports", Scope: schema.ScopeRow, Help: "Replace a dynamic service's ports at once, with no commit. Only its owner may.", Args: []schema.Field{
			{Name: "owner", Type: schema.String(128), Required: true, Help: "The service's owner label. A label, not an identity: anyone who may run this action can name any label, so the permission to run it is what decides who may set the ports."},
			{Name: "dst-port", Type: plainPort, Required: true, Help: "The new destination ports and ranges, replacing the old."},
		}},
		{Name: "compile", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither, Help: "Show the nft set and elements this service compiles to, without applying them.", Args: compileArgs},
	},
}

// timeoutMeaning says in plain words what each timeout is for. The sysctl name follows, for anyone who wants the kernel's own.
var timeoutMeaning = map[string]string{
	"tcp-syn-sent-timeout":           "How long a TCP connection may wait for an answer to its first SYN.",
	"tcp-syn-received-timeout":       "How long a TCP connection may wait in the handshake after the SYN-ACK, for the final ACK.",
	"tcp-established-timeout":        "How long an idle established TCP connection is kept before it is forgotten. The default is 5 days.",
	"tcp-fin-wait-timeout":           "How long to keep a TCP connection after the side that opened it closed, waiting for the other side's FIN.",
	"tcp-close-wait-timeout":         "How long to keep a TCP connection after the other side closed, waiting for this side to close.",
	"tcp-last-ack-timeout":           "How long to keep a TCP connection waiting for the last ACK of its close.",
	"tcp-time-wait-timeout":          "How long to keep a closed TCP connection so late packets still match it.",
	"tcp-close-timeout":              "How long to keep a TCP connection after it was reset or fully closed.",
	"tcp-max-retrans-timeout":        "How long to keep a TCP connection that has retransmitted more than tcp-max-retrans times without an ACK.",
	"tcp-unacked-timeout":            "How long to keep a TCP connection with sent data that is not acknowledged.",
	"udp-timeout":                    "How long to keep a UDP flow that has had traffic in one direction only.",
	"udp-stream-timeout":             "How long to keep a UDP flow that has had traffic in both directions.",
	"icmp-timeout":                   "How long to keep an ICMP request, such as a ping, waiting for its reply.",
	"icmpv6-timeout":                 "How long to keep an ICMPv6 request, such as a ping, waiting for its reply.",
	"generic-timeout":                "How long to keep an idle connection of any protocol that has no timeout of its own.",
	"gre-timeout":                    "How long to keep a GRE flow that has had traffic in one direction only.",
	"gre-stream-timeout":             "How long to keep a GRE flow that has had traffic in both directions.",
	"sctp-closed-timeout":            "How long to keep a closed SCTP association.",
	"sctp-cookie-wait-timeout":       "How long an SCTP association may wait in the cookie-wait state, after the INIT.",
	"sctp-cookie-echoed-timeout":     "How long an SCTP association may wait in the cookie-echoed state, for the COOKIE-ACK.",
	"sctp-established-timeout":       "How long to keep an idle established SCTP association.",
	"sctp-shutdown-sent-timeout":     "How long an SCTP association may wait in the shutdown-sent state.",
	"sctp-shutdown-recd-timeout":     "How long an SCTP association may wait in the shutdown-received state.",
	"sctp-shutdown-ack-sent-timeout": "How long an SCTP association may wait in the shutdown-ack-sent state.",
	"sctp-heartbeat-sent-timeout":    "How long an SCTP association may wait for the answer to a heartbeat.",
	"frag6-timeout":                  "How long to wait for the rest of a fragmented IPv6 packet before dropping the pieces.",
	"offload-tcp-timeout":            "How long an idle offloaded TCP connection stays in the flowtable before it goes back to the normal path.",
	"offload-udp-timeout":            "How long an idle offloaded UDP flow stays in the flowtable before it goes back to the normal path.",
}

func seconds(name, sysctl string, def int) schema.Field {
	return f(name, schema.Int(1, 1<<31-1).In("s"), def, live, "Timeouts", timeoutMeaning[name]+" In seconds. The kernel's setting is "+sysctl+".")
}

// TimeoutState is one state of a named timeout policy: the field, the protocol it's for, nft's name
// for the state, and the /firewall/conntrack field an unset one takes its value from. SYN_SENT2 has
// no sysctl, so it takes the kernel's own default.
type TimeoutState struct {
	Field, Proto, NFT, Conntrack string
	Default                      int
}

// TimeoutStates are every state nft 1.1.6 takes in a ct timeout object, measured: only tcp and udp
// can be a policy's protocol, though the kernel has more (A-171).
var TimeoutStates = []TimeoutState{
	{"tcp-syn-sent-timeout", "tcp", "syn_sent", "tcp-syn-sent-timeout", 120},
	{"tcp-syn-received-timeout", "tcp", "syn_recv", "tcp-syn-received-timeout", 60},
	{"tcp-established-timeout", "tcp", "established", "tcp-established-timeout", 432000},
	{"tcp-fin-wait-timeout", "tcp", "fin_wait", "tcp-fin-wait-timeout", 120},
	{"tcp-close-wait-timeout", "tcp", "close_wait", "tcp-close-wait-timeout", 60},
	{"tcp-last-ack-timeout", "tcp", "last_ack", "tcp-last-ack-timeout", 30},
	{"tcp-time-wait-timeout", "tcp", "time_wait", "tcp-time-wait-timeout", 120},
	{"tcp-close-timeout", "tcp", "close", "tcp-close-timeout", 10},
	{"tcp-syn-sent2-timeout", "tcp", "syn_sent2", "", 120},
	{"tcp-max-retrans-timeout", "tcp", "retrans", "tcp-max-retrans-timeout", 300},
	{"tcp-unacked-timeout", "tcp", "unack", "tcp-unacked-timeout", 300},
	{"udp-timeout", "udp", "unreplied", "udp-timeout", 30},
	{"udp-stream-timeout", "udp", "replied", "udp-stream-timeout", 120},
}

func timeoutFields() []schema.Field {
	out := []schema.Field{
		req("name", plainName, live, general, "The policy's name, which rules and zone policy rows give in ct-timeout-policy."),
		req("protocol", schema.Enum("tcp", "udp"), live, general, "The one protocol this policy is for, tcp or udp: nft's timeout objects take only those two. The state timeouts below must match it."),
		f("l3proto", families, "both", live, general, "Which family's connections the policy is for: both, ipv4 or ipv6. The kernel doesn't check this, so the compiler only attaches it to connections of that family."),
	}
	for _, s := range TimeoutStates {
		from := "/firewall/conntrack's " + s.Conntrack
		if s.Conntrack == "" {
			from = fmt.Sprintf("the kernel's %d", s.Default)
		}
		out = append(out, f(s.Field, schema.Int(1, 1<<31-1).In("s"), nil, live, "Timeouts", fmt.Sprintf("Seconds, in nft's state %s. Only with protocol=%s. Unset, it's %s.", s.NFT, s.Proto, from)))
	}
	return append(out, f("disabled", schema.Bool, false, live, general, "Keep the row, but don't compile it. What names it then keeps /firewall/conntrack's timeouts, and a warning says so."))
}

// CTTimeout is a named connection tracking timeout policy (A-171).
var CTTimeout = schema.Object{
	Path: TimeoutPath, Title: "Timeout policies", Kind: schema.Collection, Key: "name",
	Help:   "Named timeouts for one protocol's states, set on the connections a rule or a pair accepts, in place of /firewall/conntrack's. An nft ct timeout object each.",
	Fields: timeoutFields(),
	Status: []schema.StatusField{
		st("object", anyStr, "The name of the nft object this policy compiles to. A change to the policy makes a new object."),
		st("loaded", schema.Bool, "Whether the kernel has that object now, from nft's listing."),
		st("timeouts", list, "Every state with the seconds the object holds: the ones set here, and the rest taken from /firewall/conntrack."),
		st("referenced-by", list, "The firewall rules and zone policy rows that name this policy."),
	},
	Actions: []schema.Action{
		{Name: "compile", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither, Help: "Show the nft object this policy compiles to, without applying it.", Args: compileArgs},
	},
}

// Conntrack is the connection tracking settings.
var Conntrack = schema.Object{
	Path: CTPath, Title: "Connection tracking", Kind: schema.Singleton,
	Help: "Connection tracking settings, each one sysctl or, under Helpers, one parameter of a helper's module. A sysctl left unset is written as its default, so removing a setting puts the kernel back.",
	Fields: append([]schema.Field{
		f("max-entries", schema.Int(1, 1<<31-1), nil, live, general, "The most connections tracked at once (nf_conntrack_max). A new connection past it is dropped. Unset, it is RAM / 16 KiB: 262,144 at 4 GB, about 105 MiB of kernel memory. The kernel's own default there is only 65,536."),
		f("buckets", schema.Int(1024, 1048576), nil, flap, general, "Size of the connection table's hash (nf_conntrack_buckets): more buckets mean faster lookups and more memory. Unset, it follows max-entries, within 1,024 to 1,048,576."),
		f("expect-max", schema.Int(1, 1<<31-1), nil, live, general, "The most expected connections helpers may have waiting at once (nf_conntrack_expect_max), such as FTP data connections not yet opened. Unset, the kernel's own value worked out from RAM at boot: 4,096 above 4 GiB."),
		f("acct", schema.Bool, true, live, general, "Count bytes and packets for each connection, which the connection list and the connection-bytes match need. The kernel's own default is off. Costs a little CPU."),
		f("timestamp", schema.Bool, true, live, general, "Record when each connection started, which its age needs. The kernel's own default is off."),
		f("events", schema.Enum("no", "yes", "auto"), "auto", live, general, "Whether the kernel sends connection events (new, updated, destroyed) to programs that listen, such as the connection log. auto turns them on only while a listener exists, which saves CPU. yes and no force it."),
		f("checksum", schema.Bool, true, live, general, "Check packets' checksums, and mark ones with a bad checksum invalid, which the policy then drops. The kernel's default is on."),
		f("log-invalid", schema.Enum("none", "1", "6", "17", "41", "136", "255"), "none", live, general, "Log packets connection tracking calls invalid to the kernel log, for one protocol: its number (1 ICMP, 6 TCP, 17 UDP, 41 IPv6, 136 UDPLite) or 255 for all. none logs none. Heavy on a busy box."),
		f("loose-tcp-tracking", schema.Bool, true, live, general, "Pick up an established TCP connection in the middle, from packets that aren't a SYN, as if it had started here. Needed so connections survive a restart of the firewall or a failover. Off drops them as invalid."),
		f("liberal-tcp-tracking", schema.Bool, false, live, general, "Make connection tracking treat a TCP packet as valid unless it is a RST out of the window, whatever its sequence numbers. For troubleshooting a broken TCP stack: it weakens the checks."),
		f("ignore-invalid-rst", schema.Bool, false, live, general, "Ignore a TCP RST that is out of the window, so it doesn't change the connection's state or end it (nf_conntrack_tcp_ignore_invalid_rst). Guards against forged resets."),
		f("tcp-max-retrans", schema.Int(0, 255), 3, live, general, "How many times a TCP packet may be retransmitted with no ACK before the connection's timer drops to tcp-max-retrans-timeout (nf_conntrack_tcp_max_retrans)."),
		seconds("tcp-syn-sent-timeout", "nf_conntrack_tcp_timeout_syn_sent", 120),
		seconds("tcp-syn-received-timeout", "nf_conntrack_tcp_timeout_syn_recv", 60),
		seconds("tcp-established-timeout", "nf_conntrack_tcp_timeout_established", 432000),
		seconds("tcp-fin-wait-timeout", "nf_conntrack_tcp_timeout_fin_wait", 120),
		seconds("tcp-close-wait-timeout", "nf_conntrack_tcp_timeout_close_wait", 60),
		seconds("tcp-last-ack-timeout", "nf_conntrack_tcp_timeout_last_ack", 30),
		seconds("tcp-time-wait-timeout", "nf_conntrack_tcp_timeout_time_wait", 120),
		seconds("tcp-close-timeout", "nf_conntrack_tcp_timeout_close", 10),
		seconds("tcp-max-retrans-timeout", "nf_conntrack_tcp_timeout_max_retrans", 300),
		seconds("tcp-unacked-timeout", "nf_conntrack_tcp_timeout_unacknowledged", 300),
		seconds("udp-timeout", "nf_conntrack_udp_timeout", 30),
		seconds("udp-stream-timeout", "nf_conntrack_udp_timeout_stream", 120),
		seconds("icmp-timeout", "nf_conntrack_icmp_timeout", 30),
		seconds("icmpv6-timeout", "nf_conntrack_icmpv6_timeout", 30),
		seconds("generic-timeout", "nf_conntrack_generic_timeout", 600),
		seconds("gre-timeout", "nf_conntrack_gre_timeout", 30),
		seconds("gre-stream-timeout", "nf_conntrack_gre_timeout_stream", 180),
		seconds("sctp-closed-timeout", "nf_conntrack_sctp_timeout_closed", 10),
		seconds("sctp-cookie-wait-timeout", "nf_conntrack_sctp_timeout_cookie_wait", 3),
		seconds("sctp-cookie-echoed-timeout", "nf_conntrack_sctp_timeout_cookie_echoed", 3),
		seconds("sctp-established-timeout", "nf_conntrack_sctp_timeout_established", 210),
		seconds("sctp-shutdown-sent-timeout", "nf_conntrack_sctp_timeout_shutdown_sent", 3),
		seconds("sctp-shutdown-recd-timeout", "nf_conntrack_sctp_timeout_shutdown_recd", 3),
		seconds("sctp-shutdown-ack-sent-timeout", "nf_conntrack_sctp_timeout_shutdown_ack_sent", 3),
		seconds("sctp-heartbeat-sent-timeout", "nf_conntrack_sctp_timeout_heartbeat_sent", 30),
		f("frag6-high-thresh", schema.Int(1, 1<<31-1).In("bytes"), 4194304, live, "Fragments", "Bytes of memory IPv6 fragment reassembly may use before new fragments are dropped (nf_conntrack_frag6_high_thresh)."),
		f("frag6-low-thresh", schema.Int(1, 1<<31-1).In("bytes"), 3145728, live, "Fragments", "Bytes that IPv6 fragment reassembly prunes back to once it hit the high threshold (nf_conntrack_frag6_low_thresh). Below frag6-high-thresh."),
		seconds("frag6-timeout", "nf_conntrack_frag6_timeout", 60),
		seconds("offload-tcp-timeout", "nf_flowtable_tcp_timeout", 30),
		seconds("offload-udp-timeout", "nf_flowtable_udp_timeout", 30),
	}, helperParamFields()...),
	Status: []schema.StatusField{
		st("total-entries", schema.Gauge("count"), "How many connections are tracked now."),
		st("usage-percent", schema.Gauge("percent"), "How full the connection table is, in percent: total-entries over max-entries. Near 100, new connections are dropped."),
		st("stats-found", schema.Counter("count"), "Lookups that found an existing connection, summed over all CPUs. Left out when it could not be read."),
		st("stats-invalid", schema.Counter("count"), "Packets that connection tracking judged invalid and didn't track, summed over all CPUs. Left out when it could not be read."),
		st("stats-insert", schema.Counter("count"), "Connections added to the table, summed over all CPUs. Left out when it could not be read."),
		st("stats-insert-failed", schema.Counter("count"), "Connections that could not be added, such as a clash with an existing one, summed over all CPUs. Left out when it could not be read."),
		st("stats-drop", schema.Counter("packets"), "Packets dropped because their connection could not be tracked, such as with the table full, summed over all CPUs. Left out when it could not be read."),
		st("stats-early-drop", schema.Counter("count"), "Connections evicted before their timeout to make room when the table was full, summed over all CPUs. Left out when it could not be read."),
		st("stats-error", schema.Counter("count"), "ICMP and ICMPv6 packets that connection tracking's error check turned away, summed over all CPUs: an error message, such as unreachable, quoting a packet of no tracked connection, or any ICMP packet too short or, with checksum on, with a bad checksum. They go untracked, so rules see them as ct state invalid, and stats-invalid doesn't count them. Left out when it could not be read."),
		st("stats-search-restart", schema.Counter("count"), "Table lookups restarted because the table changed during them, summed over all CPUs. A high count suggests too few buckets. Left out when it could not be read."),
		st("expect-count", schema.Gauge("count"), "Expectations now, from conntrack. At expect-max, a helper's next expected connection is refused, and an alarm says so. Left out when it could not be read."),
		st("expect-max", schema.Gauge("count"), "The expect-max the kernel is using now."),
		st("helper-parameters", list, "Each helper module parameter the kernel has now, and whether it's waiting for the next boot."),
	},
	Actions: []schema.Action{
		{Name: "reload-helper", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Unload a helper type's modules and load them again now, with the load-time parameters set here, rather than at the next boot. It drops the expectations and helper state the modules hold, so without confirm it says what it would drop and does nothing.", Args: []schema.Field{
			{Name: "type", Type: schema.Enum(helperTypeNames()...), Required: true, Help: "The helper type whose modules to reload."},
			{Name: "confirm", Type: schema.Bool, Help: "Do it."},
		}},
	},
}

var connFilter = []schema.Field{
	{Name: "src-address", Type: schema.String(64), Help: "Only connections whose original source is this address or prefix."},
	{Name: "dst-address", Type: schema.String(64), Help: "Only connections whose original destination is this address or prefix."},
	{Name: "reply-src-address", Type: schema.String(64), Help: "Only connections whose replies come from this address or prefix."},
	{Name: "reply-dst-address", Type: schema.String(64), Help: "Only connections whose replies go to this address or prefix."},
	{Name: "protocol", Type: schema.String(16).Offering(protoNames...), Help: "Only this protocol, by name or number."},
	{Name: "src-port", Type: schema.Int(0, 65535), Help: "Only this original source port."},
	{Name: "dst-port", Type: schema.Int(0, 65535), Help: "Only this original destination port."},
	{Name: "reply-src-port", Type: schema.Int(0, 65535), Help: "Only connections whose replies come from this port."},
	{Name: "reply-dst-port", Type: schema.Int(0, 65535), Help: "Only connections whose replies go to this port."},
	{Name: "src-service", Type: serviceName, Help: "Only connections whose source ports and protocols match this /firewall/service-list row, such as dns for DNS replies."},
	{Name: "dst-service", Type: serviceName, Help: "Only connections whose destination ports and protocols match this /firewall/service-list row."},
	{Name: "tcp-state", Type: schema.String(16), Help: "Only connections in this TCP state, such as established."},
	{Name: "connection-mark", Type: schema.String(64), Help: "Only connections with this named connection mark."},
	{Name: "mark", Type: schema.Int(0, 4294967295), Help: "Only connections whose whole mark number is this, zone numbers included."},
	{Name: "ct-zone", Type: schema.Int(0, 65535), Help: "Only connections in this connection tracking zone."},
	{Name: "from-zone", Type: schema.String(16).Suggesting(ZonePath, "name"), Help: "Only connections that came from this zone, by name."},
	{Name: "to-zone", Type: schema.String(16).Suggesting(ZonePath, "name"), Help: "Only connections that go to this zone, by name."},
	{Name: "srcnat", Type: schema.Bool, Help: "Only connections whose source NAT changed them (true) or didn't (false)."},
	{Name: "dstnat", Type: schema.Bool, Help: "Only connections whose destination NAT changed them (true) or didn't (false)."},
	{Name: "offload", Type: schema.Bool, Help: "Only connections that are offloaded to the flowtable (true) or aren't (false)."},
	{Name: "assured", Type: schema.Bool, Help: "Only assured connections (true) or those not yet assured (false)."},
	{Name: "seen-reply", Type: schema.Bool, Help: "Only connections that have seen traffic in both directions (true) or only one (false)."},
	{Name: "min-age", Type: schema.Int(0, 1<<40).In("s"), Help: "Only connections at least this many seconds old. Needs timestamp on in /firewall/conntrack."},
	{Name: "max-timeout", Type: schema.Int(0, 1<<40).In("s"), Help: "Only connections that expire in at most this many seconds."},
	{Name: "sort", Type: schema.String(32), Help: "A field to sort the result by, highest first, such as total-bytes."},
	{Name: "limit", Type: schema.Int(1, 1000000), Help: "The most connections to return."},
}

// ConnQuery is the filters the connection view reads: those of the print action, less what it sorts and limits
// by, which a page does now.
func ConnQuery() []schema.Field {
	var out []schema.Field
	for _, f := range connFilter {
		if f.Name != "sort" && f.Name != "limit" {
			out = append(out, f)
		}
	}
	return out
}

// Connection is the live conntrack table.
var Connection = schema.Object{
	Path: ConnPath, Title: "Connections", Kind: schema.Collection, View: true,
	Help: "The live conntrack table. Filter with ?src-address=, ?dst-address=, ?protocol=, ?dst-port=, ?from-zone=, ?to-zone= and more.",
	Status: []schema.StatusField{
		st("protocol", anyStr, "The connection's protocol, such as tcp, udp or icmp."), st("src-address", schema.IP, "The source address as the first packet had it, before any NAT."), st("src-port", schema.Gauge("count"), "The source port as the first packet had it, before any NAT."),
		st("dst-address", schema.IP, "The destination address as the first packet had it, before any NAT."), st("dst-port", schema.Gauge("count"), "The destination port as the first packet had it, before any NAT."),
		st("reply-src-address", schema.IP, "The source address replies carry. It differs from dst-address when destination NAT applied."), st("reply-src-port", schema.Gauge("count"), "The source port replies carry."),
		st("reply-dst-address", schema.IP, "The destination address replies carry. It differs from src-address when source NAT applied."), st("reply-dst-port", schema.Gauge("count"), "The destination port replies carry."),
		st("srcnat", schema.Bool, "True when source NAT changed this connection's source."), st("dstnat", schema.Bool, "True when destination NAT changed this connection's destination."),
		st("tcp-state", tcpState, "The TCP state connection tracking holds. Left out for other protocols."), st("timeout", schema.Timespan("s"), "Seconds until the connection expires if it stays idle."),
		st("age", schema.Timespan("s"), "Seconds since the connection started. Left out without timestamp on in /firewall/conntrack."),
		st("orig-bytes", schema.Counter("bytes"), "Bytes sent in the original direction. Left out while acct is off in /firewall/conntrack."), st("orig-packets", schema.Counter("packets"), "Packets sent in the original direction. Left out while acct is off in /firewall/conntrack."),
		st("repl-bytes", schema.Counter("bytes"), "Bytes sent in the reply direction. Left out while acct is off in /firewall/conntrack."), st("repl-packets", schema.Counter("packets"), "Packets sent in the reply direction. Left out while acct is off in /firewall/conntrack."),
		st("orig-rate", schema.Gauge("bit/s"), "Bits a second in the original direction, measured between two reads of the table. Left out on the first read."), st("repl-rate", schema.Gauge("bit/s"), "Bits a second in the reply direction, measured between two reads of the table. Left out on the first read."),
		st("orig-packet-rate", schema.Gauge("packet/s"), "Packets a second in the original direction, measured between two reads of the table."), st("repl-packet-rate", schema.Gauge("packet/s"), "Packets a second in the reply direction, measured between two reads of the table."),
		st("total-bytes", schema.Counter("bytes"), "Bytes in both directions together. Left out while acct is off in /firewall/conntrack."), st("service", anyStr, "The name of the /firewall/service-list row this connection's ports and protocol match, if any."),
		st("in-interface", anyStr, "The interface the first packet arrived on, from its connection log record. Empty without one."), st("out-interface", anyStr, "The interface the first packet left by, from its connection log record. Empty without one."),
		st("src-country", anyStr, "The source's country code, looked up in /firewall/ip-database. Empty for private addresses or with no database."), st("src-as", anyStr, "The source's AS number, looked up in /firewall/ip-database."),
		st("dst-country", anyStr, "The destination's country code, looked up in /firewall/ip-database. Empty for private addresses or with no database."), st("dst-as", anyStr, "The destination's AS number, looked up in /firewall/ip-database."),
		st("src-host", anyStr, "The source's host name, from DHCP leases and static DNS entries. Empty when none is known."), st("dst-host", anyStr, "The destination's host name, from DHCP leases and static DNS entries. Empty when none is known."),
		st("connection-mark", anyStr, "The connection mark's name, or empty when it has none. The zone numbers in the mark are not part of it."), st("mark-raw", schema.Gauge("count"), "The connection mark's whole number, with the zone numbers included."),
		st("return-interface", anyStr, "The interface replies to this connection are pinned to, so they leave by the interface it came in on, as with several WANs. Empty when not pinned."),
		st("ct-zone", schema.Gauge("count"), "The connection tracking zone the connection is in. 0 is the default."),
		st("from-zone", anyStr, "The zone the first packet came from, as recorded in the connection's mark. Empty for connections that began before the rules were loaded."), st("to-zone", anyStr, "The zone the connection goes to, as recorded in its mark."),
		st("rule", anyStr, "The name of the firewall rule that let it in, from the connection log, or unknown."), st("src-nat-rule", anyStr, "The NAT row that translated its source, from the connection log."), st("dst-nat-rule", anyStr, "The NAT row that translated its destination, from the connection log."),
		st("assured", schema.Bool, "True once traffic has gone both ways and the connection counts as established, so it is the last to go when the table fills."), st("seen-reply", schema.Bool, "True once a reply has been seen, so traffic has gone both ways."), st("confirmed", schema.Bool, "True once the first packet has left the box, so the connection is in the table for good."),
		st("dying", schema.Bool, "True while the connection is being removed from the table."), st("expected", schema.Bool, "True for a connection a helper expected, such as an FTP data connection."),
		st("uses-helper", anyStr, "The kernel's helper tracking this connection, such as ftp, set by a rule's helper=."),
		st("connection-type", anyStr, "For an expected connection, the helper of the connection it was expected by, which let it in."),
		st("flags", anyStr, "One letter for each of these that is true: A assured, R seen-reply, E expected, D dying, O offloaded in software, H offloaded in hardware, s source NAT, d destination NAT, T tracked by a helper."),
		st("offload", schema.Bool, "True when the connection is offloaded to the flowtable and skips the rules."), st("hw-offload", schema.Bool, "True when the flowtable offloaded it to hardware."),
		st("icmp-type", schema.ID, "For ICMP: the message type number."), st("icmp-code", schema.ID, "For ICMP: the message code."), st("icmp-id", schema.ID, "For ICMP: the identifier that pairs requests with replies."),
		st("connection-id", schema.ID, "The kernel's number for the connection, for joining with its connection log records."),
	},
	Actions: []schema.Action{
		{Name: "print", Shows: schema.ShowsTable, ShowsKey: "connections", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "List connections, filtered, sorted and limited by the arguments given.", Args: connFilter},
		{Name: "watch", Shows: schema.ShowsTable, ShowsKey: "records", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Return connection log records newer than a sequence number, for a client that follows the log. It needs the connection log on in /firewall/settings.", Args: []schema.Field{
			{Name: "since", Type: schema.Int(0, 1<<62), Help: "The sequence number of the last record the client has. Records after it are returned."},
			{Name: "wait", Type: schema.Duration(0, time.Minute), Help: "How long to wait for a new record before returning with none, up to a minute."},
		}},
		{Name: "group-by", Shows: schema.ShowsTable, ShowsKey: "groups", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Count the connections and their bytes for each value of a field, such as each source address.", Args: append([]schema.Field{{Name: "field", Type: schema.String(32), Required: true, Help: "The field to group by, such as src-address."}}, connFilter...)},
		{Name: "summary", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Show how full the table is, and counts by protocol, state and zone pair."},
		{Name: "kill", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Delete the connections the arguments match from the table. That alone ends no flow: a TCP connection the rules still accept is tracked again by its next packet. With reset, TCP connections are ended too. Without confirm it only says how many it would delete. Giving no match arguments is an error, use kill-all for everything.", Args: append([]schema.Field{
			{Name: "confirm", Type: schema.Bool, Help: "Delete them. Without it, only the count is shown."},
			{Name: "reset", Type: schema.Bool, Help: "Also end each open TCP connection: both ends are sent a TCP reset, built from their own packets, and the box's own sockets are closed. The result says how many were reset at both ends, at one end, and removed only, and why. UDP and other protocols, and offloaded connections, can only be removed. Up to 4096 connections are reset in one kill; the rest are removed only."},
		}, connFilter...)},
		{Name: "kill-all", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Delete every connection in the table. It cuts off all traffic in progress, including every NAT flow, until clients reconnect. Needs confirm.", Args: []schema.Field{{Name: "confirm", Type: schema.Bool, Help: "Flush the table. Without it, nothing is deleted."}}},
		{Name: "purge-zone", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Delete the connections whose recorded zones match, for a failover: the zones are in the connection's mark. Also ends their offload. It cuts those connections off.", Args: []schema.Field{
			{Name: "from-zone", Type: schema.String(16).Suggesting(ZonePath, "name"), Help: "Delete connections that came from this zone, by name."},
			{Name: "to-zone", Type: schema.String(16).Suggesting(ZonePath, "name"), Help: "Delete connections that go to this zone, by name."},
		}},
	},
}

// Listener is the sockets the box is listening on, with the zones that can reach each (UPD-LISTEN-1).
var Listener = schema.Object{
	Path: ListenerPath, Title: "Listening sockets", Kind: schema.Collection, View: true,
	Help: "Every TCP socket listening and every UDP socket bound, read from the kernel, with the zones whose input policy lets traffic reach it. Filter with ?exposure=.",
	Status: []schema.StatusField{
		st("name", anyStr, "Protocol, address and port: tcp 0.0.0.0:22."),
		st("protocol", anyStr, "tcp or udp."), st("address", schema.LinkIP, "The bound address. 0.0.0.0 and :: are every address."),
		st("port", schema.Gauge("count"), "The bound port."),
		st("family", anyStr, "ipv4, ipv6, or both for an IPv6 wildcard socket that also takes IPv4 as v4-mapped."),
		st("scope", anyStr, "loopback (only the box itself), address (one address, reachable through any interface of the box) or wildcard (every address)."),
		st("process", anyStr, "The process holding the socket, if one could be found."), st("pid", schema.ID, "Its process id. Left out when none was found."),
		st("user-id", schema.ID, "The numeric id of the user that owns the socket."),
		st("address-zone", anyStr, "The zone of the interface that holds the bound address, if there is one."),
		st("exposed-to", list, "Zones that are not management zones, whose input policy lets traffic reach this socket: an accepting rule or default. Empty for loopback."),
		st("management-to", list, "Zones reaching it as management: a zone with role=management, or the management services of any zone."),
		st("exposure", anyStr, "exposed (some zone in exposed-to), management (only management-to), or none."),
		st("ephemeral", schema.Bool, "The port is in the kernel's client range (ip_local_port_range): a client's socket more than a service. fw-update leaves UDP ones out of its trial check."),
		st("detail", list, "One line for each zone that reaches it, with the rule or the row that let it in."),
	},
}

// ConnectionLog is the history of connections.
var ConnectionLog = schema.Object{
	Path: LogPath, Title: "Connection log", Kind: schema.Collection, View: true,
	Help: "One record per connection, written when it starts: what allowed it, what NAT did to it, and what mangle did. Filter with ?src=, ?rule=, ?event=, ?from-zone=, ?since= and more.",
	Status: []schema.StatusField{
		st("sequence", schema.Gauge("count"), "The record's number. It goes up by one for each record, so a gap shows that records were lost."),
		st("time", anyStr, "When the connection started."),
		st("event", anyStr, "connection-start, connection-end or connection-denied."),
		st("from-zone", anyStr, "The zone the connection came from, as the rule that let it in had it."), st("to-zone", anyStr, "The zone the connection goes to, as the rule that let it in had it."),
		st("rule", anyStr, "The name the allowing rule had when the record was made. Includes the implicit rows and default actions."),
		st("rule-id", anyStr, "The rule's id, which a rename doesn't change, so it still finds the rule's records."),
		st("src-nat-rule", anyStr, "The name of the NAT row that translated the source, as it was then."), st("dst-nat-rule", anyStr, "The name of the NAT row that translated the destination, as it was then."),
		st("nat", anyStr, "What NAT did to the connection: none, source, destination or both."),
		st("mangle", list, "What each mangle row that matched actually changed, such as a mark set or a DSCP rewritten."),
		st("mss", schema.Gauge("bytes-whole"), "The MSS the SYN carried when it left, after any clamp."), st("mss-before", schema.Gauge("bytes-whole"), "The MSS the SYN carried before any clamp."),
		st("reply-mss", schema.Gauge("bytes-whole"), "The MSS the SYN-ACK carried when it left, after any clamp."), st("reply-mss-before", schema.Gauge("bytes-whole"), "The MSS the SYN-ACK carried before any clamp."),
		st("mss-clamped", schema.Bool, "True when a mangle row lowered the MSS in either direction."),
		st("dscp-set", schema.Gauge("count"), "The DSCP a mangle row set. Empty if no row changed it."), st("ttl-set", schema.Gauge("count"), "The TTL a mangle row set. Empty if no row changed it."),
		st("marks-set", list, "The marks a mangle row set, by name. Empty if no row changed any."),
		st("count", schema.Gauge("count"), "For denied records: how many packets this one attempt sent, as retransmits of it are folded into one record."),
		st("protocol", anyStr, "The connection's protocol, such as tcp or udp."),
		st("in-interface", anyStr, "The interface the first packet arrived on, by the name it had when the record was made."), st("out-interface", anyStr, "The interface it left by, by the name it had when the record was made."),
		st("src", anyStr, "The source address and port as the client sent them, written [addr]:port for IPv6."), st("dst", anyStr, "The destination address and port as the client sent them, before any destination NAT."),
		st("translated-src", anyStr, "The source after source NAT. Empty if NAT didn't change it."), st("translated-dst", anyStr, "The destination after destination NAT. Empty if NAT didn't change it."),
		st("src-country", anyStr, "Source's country code, from /firewall/ip-database when the record was made. Public addresses only."), st("src-as", anyStr, "The source's AS number, written AS<number>, looked up in /firewall/ip-database when the record was made."), st("src-org", anyStr, "The organisation that runs the source's AS, looked up when the record was made."),
		st("dst-country", anyStr, "Destination's country code, as for src-country."), st("dst-as", anyStr, "The destination's AS number, written AS<number>, looked up when the record was made."), st("dst-org", anyStr, "The organisation that runs the destination's AS, looked up when the record was made."),
		st("verdict", anyStr, "What the firewall did: accepted, dropped or rejected."),
		st("connection-id", anyStr, "The kernel's number for the connection, which links its start and end records."),
		st("commit", schema.Gauge("count"), "The number of the commit whose configuration was in force when the record was made."),
		st("ended", anyStr, "When the connection ended. Only on end records."), st("duration", schema.Timespan("s"), "How long the connection lasted, in seconds. Only on end records."),
		st("orig-bytes", schema.Counter("bytes"), "Bytes sent in the original direction. Only on end records."), st("orig-packets", schema.Counter("packets"), "Packets sent in the original direction. Only on end records."),
		st("reply-bytes", schema.Counter("bytes"), "Bytes sent in the reply direction. Only on end records."), st("reply-packets", schema.Counter("packets"), "Packets sent in the reply direction. Only on end records."),
	},
	Actions: []schema.Action{
		{Name: "print", Shows: schema.ShowsTable, ShowsKey: "records", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "List connection log records, filtered by the arguments given.", Args: []schema.Field{
			{Name: "since", Type: schema.Int(0, 1<<62), Help: "Only records after this sequence number."},
			{Name: "src", Type: schema.String(64), Help: "Only records with this source address."}, {Name: "dst", Type: schema.String(64), Help: "Only records with this destination address."},
			{Name: "rule", Type: schema.String(64), Help: "Only records of this rule, by its name or id."}, {Name: "event", Type: schema.String(32), Help: "Only this event: connection-start, connection-end or connection-denied."},
			{Name: "from-zone", Type: schema.String(16).Suggesting(ZonePath, "name"), Help: "Only records from this zone, by name."}, {Name: "to-zone", Type: schema.String(16).Suggesting(ZonePath, "name"), Help: "Only records to this zone, by name."},
			{Name: "limit", Type: schema.Int(1, 1000000), Help: "The most records to return. 1000 if unset."},
		}},
		{Name: "export", Result: schema.ResultFile, Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Export the records as CSV or JSON, optionally only those after a sequence number.", Args: []schema.Field{
			{Name: "format", Type: schema.Enum("csv", "json"), Help: "The file format: csv or json. json if unset."},
			{Name: "since", Type: schema.Int(0, 1<<62), Help: "Only records after this sequence number."},
		}},
		{Name: "stats", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Show how many records were written, how many log messages and conntrack events were lost, and whether events are being dropped now. Lost ones mean the log has gaps."},
	},
}

// History is the Firewall window's History: the firewall's decisions on new traffic over time, from the connection
// log and the packet log, one row a decision (A-4721, A-4800 to A-4806). The core merges the two (internal/fwhist).
var History = schema.Object{
	Path: HistoryPath, Title: "Firewall history", Kind: schema.Collection, View: true,
	Help: "What the firewall allowed and denied, newest first: each new connection, from its connection log record, and each denied attempt and each packet with no connection, from the connection log and the packet log. A connection whose rule also logged it is one row. Filter with ?from=, ?until=, ?kind=, ?rule=, ?src= and more.",
	Status: []schema.StatusField{
		st("id", anyStr, "The row's name: c and a connection log record's sequence number, or p and a packet log line's id."),
		st("time", anyStr, "When it happened: a connection's start, a denied attempt's first packet, a line's time."),
		st("kind", schema.Enum("connection", "denied", "packet"), "connection: a connection the firewall allowed. denied: an attempt it dropped or rejected. packet: a logged packet with no connection, such as an invalid one, a stateless pair's, or an allowed packet whose connection has no record."),
		st("decision", schema.Enum("allowed", "denied"), "Whether the firewall let it through."),
		st("action", schema.Enum("accept", "drop", "reject"), "What the deciding rule did."),
		st("state", schema.Enum("open", "ended"), "For a connection: open while the kernel still tracks it, ended once it has gone. Left out when that is not known, as for a connection older than the connection log's helper."),
		st("age", schema.Timespan("s"), "For an open connection: how long since it started."),
		st("event", anyStr, "The record's event, connection-start or connection-denied, or packet for a row from the packet log."),
		st("from-zone", anyStr, "The zone it came from."), st("to-zone", anyStr, "The zone it was going to."),
		st("rule", anyStr, "The rule that decided it, by the name it had then, or the pair's default action."),
		st("rule-id", anyStr, "The rule's id, which a rename doesn't change."),
		st("protocol", anyStr, "The protocol, such as tcp, udp, icmp or ipv6-icmp."),
		st("in-interface", anyStr, "The interface it arrived on."), st("out-interface", anyStr, "The interface it was leaving by."),
		st("src", anyStr, "The source address and port as sent, written [addr]:port for IPv6."), st("dst", anyStr, "The destination address and port as sent, before destination NAT."),
		st("translated-src", anyStr, "The source after source NAT. Empty if NAT didn't change it."), st("translated-dst", anyStr, "The destination after destination NAT. Empty if NAT didn't change it."),
		st("src-nat-rule", anyStr, "The NAT row that translated the source."), st("dst-nat-rule", anyStr, "The NAT row that translated the destination."),
		st("nat", anyStr, "What NAT did: none, source, destination or both. Left out for a row from the packet log, which can't say."),
		st("src-country", anyStr, "The source's country code, when the record was made."), st("src-as", anyStr, "The source's AS number."), st("src-org", anyStr, "The organisation that runs the source's AS."),
		st("dst-country", anyStr, "The destination's country code."), st("dst-as", anyStr, "The destination's AS number."), st("dst-org", anyStr, "The organisation that runs the destination's AS."),
		st("count", schema.Gauge("count"), "For a denied attempt: how many packets it sent, as retransmits of one attempt are one row."),
		st("connection-id", anyStr, "The kernel's number for the connection."), st("sequence", schema.Gauge("count"), "The connection log record's number."),
		st("commit", schema.Gauge("count"), "The commit whose configuration was in force."),
		st("ended", anyStr, "When the connection ended, with connection-log-send=both."), st("duration", schema.Timespan("s"), "How long it lasted, with connection-log-send=both."),
		st("orig-bytes", schema.Counter("bytes"), "Bytes sent in the original direction, with connection-log-send=both."), st("orig-packets", schema.Counter("packets"), "Packets sent in the original direction."),
		st("reply-bytes", schema.Counter("bytes"), "Bytes sent in the reply direction."), st("reply-packets", schema.Counter("packets"), "Packets sent in the reply direction."),
		st("verdict", anyStr, "The connection log's word for it: accepted, dropped or rejected."),
		st("mangle", list, "What each mangle row that matched changed."), st("mss", schema.Gauge("bytes-whole"), "The MSS the SYN left with."), st("mss-before", schema.Gauge("bytes-whole"), "The MSS before any clamp."),
		st("reply-mss", schema.Gauge("bytes-whole"), "The MSS the SYN-ACK left with."), st("reply-mss-before", schema.Gauge("bytes-whole"), "The SYN-ACK's MSS before any clamp."), st("mss-clamped", schema.Bool, "True when a mangle row lowered the MSS."),
		st("dscp-set", schema.Gauge("count"), "The DSCP a mangle row set."), st("ttl-set", schema.Gauge("count"), "The TTL a mangle row set."), st("marks-set", list, "The marks a mangle row set."),
		st("logged", schema.Bool, "True when the packet log also has this connection's or attempt's packets, from the rule's or the pair's log setting. Its text is in log-text."),
		st("log-lines", schema.Gauge("count"), "How many packet log lines are of this row."),
		st("log-id", anyStr, "The first such line's id in the system log."), st("log-prefix", anyStr, "The first line's log prefix, as the kernel wrote it."),
		st("log-text", anyStr, "The first line's fields, as the system log has them."), st("log-severity", anyStr, "The first line's severity."),
		st("len", anyStr, "From the packet log: the packet's length."), st("ttl", anyStr, "From the packet log: its TTL or hop limit."),
		st("tcp-flags", anyStr, "From the packet log: its TCP flags."), st("icmp-type", anyStr, "From the packet log: its ICMP type."), st("icmp-code", anyStr, "From the packet log: its ICMP code."),
		st("ct-state", anyStr, "From the packet log: the connection state the kernel gave the packet."),
	},
}

// Settings is the global firewall settings.
var Settings = schema.Object{
	Path: SetPath, Title: "Firewall settings", Kind: schema.Singleton,
	Help: "Global firewall settings: flow offload, logging and the connection log.",
	Fields: []schema.Field{
		f("flow-offload", schema.Enum("no", "software", "hardware-if-available"), "no", live, "Offload", "Flow offload lets established connections skip the rules through a flowtable, for speed. no disables it. software uses the kernel's flowtable. hardware-if-available asks the NIC too, but behaves as software for now. Connections use it only in pairs with offload=yes."),
		f("flow-offload-devices", schema.Or(schema.List(schema.IfName, 256), "auto"), "auto", flap, "Offload", "The devices the flowtable covers. auto is the real devices beneath the interfaces that are in zones."),
		f("flow-offload-counter", schema.Bool, true, live, "Offload", "Count the bytes and packets of offloaded connections. Without it they stop counting once offloaded. Costs a little CPU."),
		f("flow-offload-priority", schema.Int(-1000, 1000), 0, flap, "Offload", "The flowtable's priority in the ingress hook, -1000 to 1000. It has to come ahead of any other ingress chain that must see the traffic."),
		f("log-rate", rate, "10/second", live, "Logging", "The most log lines a second, minute, hour or day, such as 10/second:20 with a burst. Used wherever a rule or policy row has no limit of its own."),
		f("log-target", schema.Enum("kernel", "nflog"), "nflog", live, "Logging", "Where firewall log lines go: kernel (the kernel log) or nflog (the log service, which keeps them and shows them in /log)."),
		f("log-group", schema.Int(0, 65533), 0, live, "Logging", "With nflog: the netlink group number the lines are sent to, which the log service reads."),
		f("log-snaplen", schema.Int(0, 65535).In("bytes"), 0, live, "Logging", "With nflog: how much of each packet goes with its line. 0 is all of it."),
		f("log-queue-threshold", schema.Int(0, 65535), 0, live, "Logging", "With nflog: how many lines the kernel batches before sending. 0 sends each at once."),
		f("set-size-warn", schema.Int(0, 1<<31-1).In("count"), 1000000, live, "Logging", "Raise an alarm when one of an alias's sets holds more ranges than this, as huge sets use a lot of memory. 0 is never."),
		f("log-unzoned-deny", schema.Bool, true, live, "Logging", "Log packets dropped because they arrived on or were headed for an interface that is in no zone."),
		f("implicit-nd", schema.Bool, true, live, "Implicit rows", "Let IPv6 neighbour discovery and router advertisements through the box's own input and output, ahead of the rules. Turning this off stops IPv6 on the router."),
		f("connection-log", schema.Bool, true, live, "Connection log", "Keep the connection log: one record for each new connection. no keeps none, and the connection list stops showing which rule let each in."),
		f("connection-log-retention", duration, "7d", live, "Connection log", "How long connection records are kept, then deleted. Who talked to whom is sensitive, so it is limited by default."),
		f("connection-log-quota", schema.Size(1<<20, 1<<42), "512M", live, "Connection log", "The most disk space the connection log may use. Past it, the oldest records are deleted first."),
		f("connection-log-send", schema.Enum("start", "both"), "start", live, "Connection log", "start writes a record when a connection starts. both also writes one when it ends, with its duration and bytes."),
		f("connection-log-denied", schema.Bool, true, live, "Connection log", "Also record denied connection attempts, rate-limited. Retransmits of one attempt make one record, with a count."),
		f("connection-log-mangle", schema.Bool, true, live, "Connection log", "Add what mangle rows did, such as marks set and MSS clamped, to the records."),
		f("connection-log-drop-noise", schema.List(schema.Matching(40, `^[A-Za-z0-9_-]+>[A-Za-z0-9_-]+$`, "must be FROM>TO").WithSample("WAN>LAN"), 256), nil, live, "Connection log", "Zone pairs, written FROM>TO, whose denied packets are left out of the connection log as only noise. Accepted connections on them are logged as on any other pair."),
	},
	Status: []schema.StatusField{
		st("flowtable-devices", list, "The devices the flowtable covers now. Left out when it could not be read."),
		st("offloaded-flows", schema.Counter("count"), "How many connections are offloaded to the flowtable now. Left out when it could not be read."),
		st("ruleset-hash", anyStr, "A hash of the nft ruleset now applied, to compare two boxes or two times."),
		st("last-commit", schema.Time, "When the firewall's ruleset was last changed."),
		st("nft-version", anyStr, "The version of nft on the box."),
		st("kernel-version", anyStr, "The version of the running kernel."),
	},
	Actions: []schema.Action{
		{Name: "compile", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Show the whole nft table the configuration compiles to, without applying it. Checks it with nft -c.", Args: compileArgs},
		{Name: "show-running", Shows: schema.ShowsLines, ShowsKey: "text", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Show the nft table that is applied now, as nft lists it."},
		{Name: "flush-flowtable", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "End offload for all connections, so they go back through the rules."},
		{Name: "recent-log", Shows: schema.ShowsTable, ShowsKey: "lines", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Show the firewall's most recent log lines, from the log service. /log has them with everything else.", Args: []schema.Field{
			{Name: "limit", Type: schema.Int(1, 10000), Help: "The most lines to return. 100 if unset."},
			{Name: "since", Type: schema.Int(0, 1<<62), Help: "Only lines after this sequence number."},
		}},
	},
}

// Simulate answers what would happen to a packet.
var Simulate = schema.Object{
	Path: SimPath, Title: "Simulate a packet", Kind: schema.Singleton,
	Help: "Says which route, zones, zone pair, rule and NAT a packet you describe would meet, without sending anything. The packet is the first of a new connection, walked through the rules exactly as they are compiled, in the order the kernel runs them: the box's own rows, the raw stage, NAT and the checks outside a zone pair included. What it can't know, such as a rate limit or a DSCP it wasn't given, it lists under may-match rather than guess. It works on the running configuration, or on a candidate to check a change first.",
	Actions: []schema.Action{{Name: "evaluate", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Work out what the firewall would do with the packet described.", Args: []schema.Field{
		{Name: "src", Type: schema.IP, Required: true, Help: "The source address."},
		{Name: "dst", Type: schema.IP, Required: true, Help: "The destination address."},
		{Name: "proto", Type: schema.String(16).Offering(protoNames...), Help: "The protocol: tcp, udp, icmp and so on. Required, unless a service gives it."},
		{Name: "sport", Type: schema.Int(0, 65535), Help: "The source port."},
		{Name: "dport", Type: schema.Int(0, 65535), Help: "The destination port."},
		{Name: "src-service", Type: serviceName, Help: "In place of proto and sport: a service's protocols and ports, with one answer for each."},
		{Name: "dst-service", Type: serviceName, Help: "In place of proto and dport: a service's protocols and ports, with one answer for each."},
		{Name: "icmp-type", Type: schema.String(32), Help: "For ICMP: the type, by name, such as echo-request."},
		{Name: "in-interface", Type: schema.IfName, Help: "The interface the packet arrives on. Empty means it comes from this box."},
		{Name: "out-interface", Type: schema.IfName, Help: "The interface to treat the packet as leaving by, as if the route said so. Otherwise the kernel's route lookup decides."},
		{Name: "mark", Type: schema.Int(0, 4294967295), Help: "Treat the packet as carrying this mark number, to test rules that match marks."},
		{Name: "ttl", Type: schema.Int(1, 255), Help: "The packet's TTL, or hop limit on IPv6, to test rules that match it. Unset, a rule that matches it is listed under may-match, except for neighbour discovery, which always has 255."},
		{Name: "candidate", Type: schema.String(64), Help: "A candidate's id. Without one, this is what's running."},
	}}},
}

// Trace follows real packets through the ruleset.
var Trace = schema.Object{
	Path: TracePath, Runs: "run", Title: "Firewall trace", Kind: schema.Singleton,
	Help: "Shows what the firewall does with real packets as they pass through it. For each packet that matches the filter you give, it lists every chain and rule the packet meets, in order, and the verdict that ends it: accepted, dropped, rejected or sent on. Use it to find out why traffic is blocked or let through, and which rule did it. It watches live traffic, so the packets must be flowing while it runs: start the trace, then make the connection you want to see. To ask what would happen to a packet you only describe, without sending one, use /firewall/simulate instead. A trace changes nothing in the ruleset: tracing is switched on by a temporary rule in a table of its own, which is removed when the trace ends. It stops by itself after its duration or its line limit, and only one runs at a time. The lines are nftables' own trace output.",
	Actions: []schema.Action{{Name: "run", Needs: "tools", Scope: schema.ScopeObject, Run: schema.RunStream, Cancel: true, Help: "Trace matching packets for a limited time, then return the lines that were seen. Every argument is optional, but on a busy box give at least an address or a port: with no filter every packet is traced and the line limit is reached at once. src and dst may be IPv4 or IPv6; a trace with neither covers both families.", Args: []schema.Field{
		{Name: "src", Type: schema.AddrMatch, Help: "Only packets from this source address or prefix."},
		{Name: "dst", Type: schema.AddrMatch, Help: "Only packets to this destination address or prefix."},
		{Name: "proto", Type: schema.String(16).Offering(protoNames...), Help: "Only this protocol: tcp, udp, icmp, icmpv6 and so on."},
		{Name: "dport", Type: schema.Int(0, 65535), Help: "Only this destination port, of any protocol unless proto is given."},
		{Name: "dst-service", Type: serviceName, Help: "In place of proto and dport: the name of a /firewall/service-list row, to trace every protocol and port it holds."},
		{Name: "duration", Type: schema.Duration(time.Second, time.Minute), Help: "How long to trace. 5 seconds if unset, a minute at most."},
		{Name: "max-lines", Type: schema.Int(1, 10000), Help: "The trace stops early at this many lines, and says it was cut short. 1000 if unset."},
	}}},
}

// Objects returns the firewall's object types.
func Objects() []*schema.Object {
	return []*schema.Object{&Zone, &Policy, &Rule, &NAT, &Mangle, &Alias, &Entry, &Database, &Service, &PortMap, &PortMapEntry, &CTTimeout, &Helper, &Conntrack, &Connection, &ConnectionLog, &History, &Listener, &Settings, &Simulate, &Trace}
}

func init() {
	Zone.Validate = validateZone
	Policy.Validate = validatePolicy
	Rule.Validate = validateRule
	NAT.Validate = validateNAT
	Mangle.Validate = validateMangle
	Alias.Validate = validateAlias
	Entry.Validate = validateEntry
	Database.Validate = validateDatabase
	Service.Validate = validateService
	Helper.Validate = validateHelper
	Conntrack.Validate = validateConntrack
	Settings.Validate = validateSettings
}
