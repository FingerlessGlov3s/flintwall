// Package tool declares the diagnostic tools under /tool: ping, traceroute, the bandwidth test and
// the bandwidth server. They have no stored configuration. Each is run with arguments, shows its
// output as it goes to a caller watching, returns its results when it ends, and keeps the last run's
// as its status (A-308, A-512, A-520). Each is a command: its path runs it, with its first required
// argument given as a bare word where it has one, and it offers none of the standard verbs (A-5500).
package tool

import (
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// The tools' paths.
const (
	PingPath       = "/tool/ping"
	TraceroutePath = "/tool/traceroute"
	BandwidthPath  = "/tool/bandwidth-test"
	ServerPath     = "/tool/bandwidth-server"
	WolPath        = "/tool/wol"
	LookupPath     = "/tool/dns-lookup"
	CapturePath    = "/tool/capture"
	TrafficPath    = "/tool/traffic"
)

// Paths are the tools that need the tools permission and stream when watched.
var Paths = []string{PingPath, TraceroutePath, BandwidthPath, ServerPath, WolPath, LookupPath}

// CapturePaths are the tools that see traffic contents or flows, which need the capture permission and not
// the tools one (A-1535). The read group has neither.
var CapturePaths = []string{CapturePath, TrafficPath}

// AllPaths are every tool's path, for the subsystem that carries them out.
func AllPaths() []string { return append(append([]string{}, Paths...), CapturePaths...) }

var (
	anyStr  = schema.String(256)
	counter = schema.Int(0, 1<<62)
	// source is an address, an interface, or <interface>@<pool> (A-107).
	source = schema.String(80)
)

func st(name string, t schema.Type, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: t, Help: help}
}

func arg(name string, t schema.Type, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Help: help}
}

// secretArg is an argument that holds a secret as plain text.
func secretArg(name string, t schema.Type, help string) schema.Field {
	f := arg(name, t, help)
	f.SecretText = true
	return f
}

func yes(name, help string) schema.Field { return arg(name, schema.Bool, help) }

var stopHelp = "Stops the runs of this tool that are going, which then return what they have, as Ctrl-C does to one."

// stoppedField is in the status of every tool whose last run ended by stop or Ctrl-C (A-3592).
var stoppedField = st("stopped", schema.Bool, "Whether the last run was ended by stop or Ctrl-C, rather than by finishing, its time or its caller going.")

var stopTools = schema.Action{Name: "stop", Impact: schema.ImpactDisrupts, Needs: "tools", Scope: schema.ScopeObject, Help: stopHelp}
var stopCapture = schema.Action{Name: "stop", Impact: schema.ImpactDisrupts, Needs: "capture", Scope: schema.ScopeObject, Help: stopHelp}

// Ping is /tool/ping.
var Ping = schema.Object{
	Path: PingPath, Runs: "run", Title: "Ping", Kind: schema.Singleton,
	Help: "Sends ICMP or ICMPv6 echo with ping from iputils, or ARP and neighbour solicitation requests with arping and ndisc6. Its lines show as they come, Ctrl-C stops it, and a run returns its summary when it ends.",
	Status: []schema.StatusField{
		st("running", schema.Gauge("count"), "How many pings are going."), stoppedField,
		st("command", anyStr, "The command line that ran, to copy to a shell."),
		st("seq", schema.Gauge("count"), "The last reply's sequence number."), st("host", anyStr, "Who answered."), st("size", schema.Gauge("bytes"), "Bytes in the last reply."),
		st("ttl", schema.Gauge("count"), "The last reply's TTL or hop limit."), st("time", anyStr, "The last reply's round trip, in milliseconds."),
		st("status", anyStr, "ok, timeout, duplicate, or what a router said: unreachable, fragmentation-needed, packet-too-big, ttl-exceeded. With discover-mtu, local-too-big is this box refusing to send the size because its own route is smaller, or local-mtu when it names it."),
		st("sent", schema.Counter("count"), "Packets sent."), st("received", schema.Counter("count"), "Packets answered."), st("packet-loss", anyStr, "Percent of probes that got no reply."),
		st("min-rtt", anyStr, "The shortest round trip, in milliseconds."), st("avg-rtt", anyStr, "The average round trip, in milliseconds."), st("max-rtt", anyStr, "The longest round trip, in milliseconds."),
		st("error-from", anyStr, "The router that sent an error instead of a reply."), st("error-type", anyStr, "What the router said, such as unreachable or ttl-exceeded."),
		st("mtu", schema.Gauge("bytes-whole"), "The next-hop MTU a Packet Too Big or Fragmentation Needed carried."), st("duplicate", schema.Bool, "Whether the last reply was a duplicate of one already seen."),
		st("mac", anyStr, "The link-layer address an ARP or neighbour solicitation was answered with."),
		st("path-mtu", schema.Gauge("bytes-whole"), "With discover-mtu: the largest packet that got a reply, headers included."),
		st("payload", schema.Gauge("bytes-whole"), "With discover-mtu: the largest data size that got a reply."),
		st("mtu-source", anyStr, "With discover-mtu: how it was found: full-size (the first size got through), router-hint (a router named the limit and a probe confirmed it), local (this box's own route named it, which the path beyond may have outgrown) or probing (where replies stopped, which a filter on large ICMP also looks like)."),
		st("probes", schema.Gauge("count"), "With discover-mtu: how many sizes were tried, the first small ping included."),
		st("mtu-tried", schema.Gauge("bytes-whole"), "With discover-mtu: the packet size a line tried, headers included, where size is its data bytes."),
		st("step", anyStr, "With discover-mtu: which probe a line was, where it is one of them: preflight (the small first ping), full-size (the start), check (the byte above a size a router named) or confirm (the answer asked again at the end)."),
	},
	Actions: []schema.Action{{Name: "run", Needs: "tools", Scope: schema.ScopeObject, Run: schema.RunStream, Cancel: true, Help: "Sends the probes and returns the lines and the summary.", Args: []schema.Field{
		{Name: "address", Type: schema.HostOrIP, Required: true, Positional: true, Help: "An address or a name, IPv4 or IPv6. It can be given first without its name: /tool/ping 192.0.2.1."},
		arg("count", schema.Int(0, 10000), "How many probes to send. Unset or 0 runs until stopped for a caller watching, such as the CLI or the web interface, as a shell's ping does. A caller that waits for the answer gets 4 if unset, and can't give 0."),
		arg("interval", schema.Duration(2*time.Millisecond, time.Minute), "Between probes. 1s if unset, and 2ms is the floor."),
		arg("size", schema.Int(0, 65507), "Data bytes. 56 if unset."),
		yes("do-not-fragment", "Set the don't-fragment bit, and report the MTU a router names."),
		yes("discover-mtu", "Find the path's MTU: a small ping first to show the target answers, then do-not-fragment pings from the biggest size down to the largest that gets a reply. It can't tell a small link from a path that filters large ICMP, and it says which way it found the answer. It sets its own sizes and ends when it has an answer, so size, count, pattern and deadline are refused, and Ctrl-C or stop returns what it tried and no MTU."),
		arg("max-mtu", schema.Int(100, 65535), "With discover-mtu: the packet size to start from, headers included. The interface's MTU when interface is given, and 1500 if unset."),
		arg("tries", schema.Int(1, 5), "With discover-mtu: how many pings at each size before it counts as not getting through. 2 if unset."),
		arg("src-address", source, "The source address: one of the box's own addresses, an interface (its address is used), or <interface>@<pool> for an address from a pool on that interface."),
		arg("interface", schema.IfName, "Send out of this interface."),
		arg("ttl", schema.Int(1, 255), "The TTL or hop limit. 64 if unset."),
		arg("table", schema.String(64), "A routing table: probe by that table's routes, with a temporary rule on a reserved mark."),
		yes("ipv6", "Force the family when a name has both: yes for IPv6, no for IPv4."),
		arg("dscp", schema.Int(0, 63), "The DSCP value (0 to 63) to set on the probes, to test QoS. Unset sends 0."),
		arg("timeout", schema.Duration(time.Second, time.Minute), "How long to wait for each reply. 10s if unset. With discover-mtu, a second or two worked out from how fast the path replies, and the one given if set."),
		arg("deadline", schema.Duration(time.Second, time.Hour), "Stop after this long, whatever has been sent."),
		arg("pattern", schema.Matching(32, `^[0-9a-fA-F]{1,32}$`, "must be up to 16 bytes in hex").WithSample("00ff"), "Fill the data with this pattern, up to 16 bytes in hex."),
		yes("use-dns", "Show names for the replying hosts."),
		yes("arp-ping", "Ask who has the address with ARP (arping). Needs interface, and an IPv4 address."),
		yes("nd-ping", "Send a neighbour solicitation (ndisc6). Needs interface, and an IPv6 address."),
	}}, stopTools},
}

// Traceroute is /tool/traceroute.
var Traceroute = schema.Object{
	Path: TraceroutePath, Runs: "run", Title: "Traceroute", Kind: schema.Singleton,
	Help: "Path discovery by ICMP, UDP or TCP probes with rising TTLs, written in Go. With repeat it keeps probing and shows each hop's loss and latency.",
	Status: []schema.StatusField{
		st("running", schema.Gauge("count"), "How many traceroutes are going."), stoppedField,
		st("command", anyStr, "The settings the last run used."),
		st("hop", schema.Gauge("count"), "The number of the last hop probed."), st("address", schema.LinkIP, "The address that answered at that hop."), st("name", anyStr, "That address's name, when use-dns is set."),
		st("time", anyStr, "The last probe's round trip, in milliseconds."),
		st("status", anyStr, "reached, timeout, error when the probe could not be sent, or !H, !N, !X, !F, !P, !S from a router that refused."),
		st("error", anyStr, "Why a probe could not be sent, when it could not: a source port in use, the box's own output policy, no route, a size over the route's MTU with do-not-fragment."),
		st("loss", anyStr, "Percent of probes to the hop that got no answer. Only with repeat."), st("sent", schema.Counter("count"), "Probes sent to the hop. Only with repeat."),
		st("avg", anyStr, "Average round trip to the hop, in milliseconds. Only with repeat."), st("best", anyStr, "Shortest round trip to the hop, in milliseconds. Only with repeat."), st("worst", anyStr, "Longest round trip to the hop, in milliseconds. Only with repeat."),
		st("std-dev", anyStr, "Standard deviation of the round trips to the hop, in milliseconds. Only with repeat."),
	},
	Actions: []schema.Action{{Name: "run", Needs: "tools", Scope: schema.ScopeObject, Run: schema.RunStream, Cancel: true, Help: "Probes the path and returns each hop.", Args: []schema.Field{
		{Name: "address", Type: schema.HostOrIP, Required: true, Positional: true, Help: "An address or a name, IPv4 or IPv6. It can be given first without its name: /tool/traceroute 2001:db8::1."},
		arg("protocol", schema.Enum("icmp", "udp", "tcp"), "icmp if unset."),
		arg("port", schema.Int(1, 65535), "The destination port: 33434 as the base for udp, 443 for tcp."),
		arg("max-hops", schema.Int(1, 255), "30 if unset."),
		arg("first-hop", schema.Int(1, 255), "Start at this TTL. 1 if unset."),
		arg("queries", schema.Int(1, 10), "Probes per hop. 3 if unset."),
		arg("timeout", schema.Duration(100*time.Millisecond, time.Minute), "For each probe. 5s if unset."),
		arg("size", schema.Int(28, 65000), "The packet's length, with its IP header. 60 for IPv4 and 80 for IPv6 if unset."),
		yes("do-not-fragment", "Set the don't-fragment bit (IPv4), and send IPv6 unfragmented."),
		arg("src-address", source, "The source address: one of the box's own addresses, an interface (its address is used), or <interface>@<pool> for an address from a pool on that interface."),
		arg("interface", schema.IfName, "Send out of this interface."),
		arg("table", schema.String(64), "A routing table, as for ping."),
		yes("ipv6", "Force the IP family when a name has both: yes for IPv6, no for IPv4."),
		arg("dscp", schema.Int(0, 63), "The DSCP value (0 to 63) to set on the probes, to test QoS. Unset sends 0."),
		yes("use-dns", "Look up each hop's name as the hop is found. A slow resolver never holds the probes up: a name not found within 2 seconds is left out."),
		arg("source-port", schema.Int(1, 65535), "The source port, for udp and tcp."),
		arg("simultaneous", schema.Int(1, 64), "Probes in flight at once. 16 if unset."),
		arg("send-wait", schema.Duration(0, 10*time.Second), "Between probes. 0 if unset."),
		yes("repeat", "Keep probing every hop, and report loss and latency per hop."),
		arg("count", schema.Int(0, 3600), "With repeat, rounds to send. Unset or 0 goes on until stopped for a caller watching, such as the CLI or the web interface. A caller that waits for the answer gets 10 if unset, and can't give 0."),
		arg("interval", schema.Duration(100*time.Millisecond, time.Minute), "With repeat, between rounds. 1s if unset."),
	}}, stopTools},
}

// Bandwidth is /tool/bandwidth-test.
var Bandwidth = schema.Object{
	Path: BandwidthPath, Runs: "run", Title: "Bandwidth test", Kind: schema.Singleton,
	Help: "Throughput to an iperf3 server, as iperf3's client, from Alpine main. Each second shows as it ends, Ctrl-C stops it, and a run returns its totals when it ends. /tool/bandwidth-server is the other end.",
	Status: []schema.StatusField{
		st("running", schema.Gauge("count"), "How many bandwidth tests are going."), stoppedField,
		st("command", anyStr, "The command line that ran."),
		st("status", schema.StateWords("done=ok,failed=error,stopped=off"), "done, failed or stopped."),
		st("tx-current", schema.Gauge("bit/s"), "Bits a second sent, in the last second."), st("rx-current", schema.Gauge("bit/s"), "Bits a second received, in the last second."),
		st("tx-total-average", schema.Gauge("bit/s"), "Bits a second sent over the whole run."), st("rx-total-average", schema.Gauge("bit/s"), "Bits a second received over the whole run."),
		st("lost-packets", schema.Counter("packets"), "UDP datagrams lost."), st("retransmits", schema.Counter("count"), "TCP segments sent again."),
		st("local-cpu-load", anyStr, "CPU load on this box during the test, in percent."), st("remote-cpu-load", anyStr, "CPU load on the server during the test, in percent."),
	},
	Actions: []schema.Action{{Name: "run", Needs: "tools", Scope: schema.ScopeObject, Run: schema.RunStream, Cancel: true, Help: "Runs a test against a server and returns the seconds and the totals.", Args: []schema.Field{
		{Name: "address", Type: schema.HostOrIP, Required: true, Positional: true, Help: "The address or name of the iperf3 server to test against. It can be given first without its name: /tool/bandwidth-test 192.0.2.1."},
		arg("port", schema.Int(1, 65535), "5201 if unset."),
		arg("protocol", schema.Enum("tcp", "udp"), "tcp if unset."),
		arg("direction", schema.Enum("transmit", "receive", "both"), "transmit if unset."),
		arg("local-tx-speed", schema.Int(0, 1<<40), "The most bits a second to send, 0 for unlimited. If unset: 0 for tcp and 1000000 for udp."),
		arg("duration", schema.Duration(time.Second, time.Hour), "10s if unset, and an hour at most."),
		arg("connection-count", schema.Int(1, 255), "How many parallel streams to run. 1 if unset."),
		arg("size", schema.Int(1, 1<<20), "Bytes in each write or datagram. Unset uses iperf3's default."),
		arg("src-address", source, "The source address: one of the box's own addresses, an interface (its address is used), or <interface>@<pool> for an address from a pool on that interface."),
		arg("interface", schema.IfName, "Bind the test to this interface."),
		arg("window", schema.Int(1, 1<<30), "The socket buffer size, in bytes. Unset uses the system default."),
		arg("mss", schema.Int(88, 65535), "The TCP maximum segment size, in bytes. Unset uses the path's."),
		arg("omit-seconds", schema.Int(0, 3600), "Seconds at the start to leave out of the totals, to skip TCP slow start."),
		yes("zero-copy", "Use sendfile for TCP, which copies less data in the host."),
		yes("ipv6", "Force the IP family when a name has both: yes for IPv6, no for IPv4."),
	}}, stopTools},
}

// BandwidthServer is /tool/bandwidth-server (A-520).
var BandwidthServer = schema.Object{
	Path: ServerPath, Runs: "run", Title: "Bandwidth server", Kind: schema.Singleton,
	Help: "One iperf3 server, in the foreground of whoever runs it: its output shows as it comes, until Ctrl-C or the session ending stops it. Its port is open only while it runs, by one accept in the firewall's tool chain, from source and on zone's or in-interface's interfaces when those are set (with none of source, zone and in-interface, on the zones that are not WAN zones), and for at most max-run (an hour unless set; none for no end). It's never a background service.",
	Status: []schema.StatusField{
		st("running", schema.Gauge("count"), "How many bandwidth servers are going."), stoppedField,
		st("command", anyStr, "The command line that ran, or is running."),
		st("status", schema.StateWords("running=ok,stopped=off,failed=error"), "running, stopped or failed."),
		st("port", schema.Gauge("count"), "The port it listens on, which is open while it runs."),
		st("source", anyStr, "Who the port is open to. Empty is anyone."),
		st("zone", anyStr, "The zone whose interfaces the port is open on. Empty is the zones that are not WAN zones, or the one in in-interface, or every interface when only source is set."),
		st("in-interface", anyStr, "The one interface the port is open on. Empty is the zone's, or the zones that are not WAN zones."),
		st("max-run", anyStr, "How long the run lasts at most, or unlimited."),
		st("rule", anyStr, "The accept in the tool chain while it runs, as nft shows it."),
	},
	Actions: []schema.Action{{Name: "run", Needs: "tools", Scope: schema.ScopeObject, Run: schema.RunStream, Cancel: true, Help: "Runs the server until it's stopped, showing what iperf3 prints, with the port open while it runs.", Args: []schema.Field{
		arg("port", schema.Int(1, 65535), "5201 if unset. TCP and UDP are opened, as a UDP test uses both."),
		arg("source", schema.HostAddress, "Open the port to this address or prefix only. Anyone if unset."),
		arg("zone", schema.String(64).Suggesting("/firewall/zone", "name"), "Open the port to hosts arriving on this firewall zone's interfaces only, IPv4 and IPv6. Read when the run starts. If unset (and no in-interface or source), the zones that are not WAN zones: name a WAN zone here to test from outside. Not with in-interface."),
		arg("in-interface", schema.IfName, "Open the port to hosts arriving on this interface only, IPv4 and IPv6. If unset, see zone. Not with zone."),
		arg("max-run", schema.Or(schema.Duration(time.Minute, 365*24*time.Hour), "unlimited"), "How long the server runs at most: 1h if unset, or unlimited for no end but stop and the session ending. The first line of output says what is open, to whom, where and until when."),
	}}, stopTools},
}

// Wol is /tool/wol (A-1538).
var Wol = schema.Object{
	Path: WolPath, Runs: "run", Title: "Wake-on-LAN", Kind: schema.Singleton,
	Help: "Sends a magic packet to wake a host: 6 bytes of ff, the MAC 16 times, and the password if one is set. By UDP, to the broadcast address of the interface, ff02::1 or an address you give, or as a raw Ethernet frame (ethertype 0x0842). The packet leaves by the interface named, never by the default route.",
	Status: []schema.StatusField{
		st("running", schema.Gauge("count"), "How many wake-ups are going."), stoppedField,
		st("sent-at", schema.Time, "When the last wake was sent."), st("method", anyStr, "udp or ethernet."),
		st("destination", anyStr, "Where it went: an address and port, or a MAC."), st("packets", schema.Counter("packets"), "Packets sent."),
		st("notice", anyStr, "Anything worth knowing, such as an interface whose zones are all wan or vpn."),
	},
	Actions: []schema.Action{{Name: "run", Needs: "tools", Scope: schema.ScopeObject, Run: schema.RunStream, Cancel: true, Help: "Sends the magic packet.", Args: []schema.Field{
		{Name: "mac", Type: schema.MAC, Required: true, Positional: true, Help: "The MAC address of the host to wake. It can be given first without its name: /tool/wol 02:00:5e:00:53:01 interface=eth1."},
		{Name: "interface", Type: schema.IfName, Required: true, Help: "The interface to send out of. Required, because a broadcast with no interface goes out of the default route."},
		arg("method", schema.Enum("udp", "ethernet"), "udp if unset."),
		arg("address", schema.IP, "With udp, the destination: the interface's broadcast address (IPv4) or ff02::1 (IPv6) if unset. A directed broadcast or a unicast address wakes a host through another router."),
		arg("destination-mac", schema.Enum("broadcast", "target"), "With ethernet, the frame's destination: broadcast if unset, or the target's own MAC."),
		arg("port", schema.Int(1, 65535), "The UDP destination port. 9 if unset."),
		secretArg("password", schema.Matching(12, `^([0-9a-fA-F]{8}|[0-9a-fA-F]{12})$`, "must be 4 or 6 bytes in hex"), "A SecureOn password, 4 or 6 bytes in hex, put after the MAC. Never shown, logged or audited."),
		yes("ipv6", "With udp and no address, send to ff02::1 (all nodes on the link) instead of the IPv4 broadcast."),
		arg("count", schema.Int(1, 5), "Packets to send, 100 ms apart, as some NICs miss the first. 1 if unset."),
	}}},
}

// Lookup is /tool/dns-lookup (A-1538).
var Lookup = schema.Object{
	Path: LookupPath, Runs: "run", Title: "DNS lookup", Kind: schema.Singleton,
	Help: "Asks a DNS server one question and prints the answer as zone-file lines, with the flags, the response code and the time. By UDP, TCP, TLS or HTTPS, from the box, optionally by an interface, a routing table or a source address, as ping does. With no server it asks the box's own resolver.",
	Status: []schema.StatusField{
		st("running", schema.Gauge("count"), "How many lookups are going."), stoppedField,
		st("answer", schema.List(anyStr, 1000), "The answer section, one record a line."), st("authority", schema.List(anyStr, 1000), "The authority section."),
		st("additional", schema.List(anyStr, 1000), "The additional section, without the EDNS pseudo-record."),
		st("rcode", anyStr, "The response code, such as NOERROR, NXDOMAIN or SERVFAIL."), st("flags", anyStr, "qr, aa, tc, rd, ra, ad and cd, as set."),
		st("time", anyStr, "How long the last exchange took, in milliseconds."), st("server-used", anyStr, "The server and transport that answered."),
		st("extended-error", anyStr, "The extended DNS error's code and text: why a SERVFAIL happened."),
		st("nsid", anyStr, "The server's name server identifier, when asked for."), st("size", schema.Gauge("bytes"), "Bytes in the answer."),
		st("truncated", schema.Bool, "The UDP answer was cut and the question was asked again over TCP."),
		st("edns-udp-size", schema.Gauge("bytes-whole"), "The size the server said it accepts."),
		st("notice", anyStr, "Something worth knowing, such as a refusal and where to look."),
		st("command", anyStr, "What was asked: name, class, type, server and transport."),
		st("tls", anyStr, "With tls or https: the version, the certificate's subject, and whether it verified."),
	},
	Actions: []schema.Action{{Name: "run", Needs: "tools", Scope: schema.ScopeObject, Run: schema.RunStream, Cancel: true, Help: "Asks the question and returns the answer.", Args: []schema.Field{
		{Name: "name", Type: schema.String(255), Required: true, Positional: true, Help: "The name to look up. An address, IPv4 or IPv6, makes a PTR question. It can be given first without its name: /tool/dns-lookup example.com type=AAAA."},
		arg("type", schema.Matching(16, `^([A-Za-z][A-Za-z0-9]{0,14}|TYPE[0-9]{1,5})$`, "must be a record type such as A, AAAA, MX, TXT, CAA or HTTPS, or TYPE<n>"), "The record type. A if unset (PTR for an address)."),
		arg("class", schema.Enum("IN", "CH"), "IN if unset. CH asks for version.bind or id.server."),
		arg("server", schema.HostOrIP, "The server to ask. The box's own resolver if unset."),
		arg("port", schema.Int(1, 65535), "53 for udp and tcp, 853 for tls and 443 for https if unset."),
		arg("protocol", schema.Enum("udp", "tcp", "tls", "https"), "udp if unset."),
		arg("url", schema.String(512), "With https, the DNS-over-HTTPS URL. https://<server>/dns-query if unset. With no server, a URL whose host is loopback or one of this box's own addresses, or a name that resolves to one, is refused: give server to say that is meant."),
		arg("tls-name", schema.String(255), "The name the server's certificate must carry. The server's name if it is one."),
		yes("tls-verify", "Check the server's certificate against the system's trust. Yes if unset."),
		yes("recursion-desired", "Set the RD bit. Yes if unset."),
		yes("dnssec", "Set the DO bit and ask for signatures."),
		yes("checking-disabled", "Set the CD bit."),
		arg("edns-buffer-size", schema.Int(512, 4096), "The EDNS payload size to offer. 1232 if unset."),
		yes("edns", "Send an EDNS option record. Yes if unset."),
		yes("nsid", "Ask the server for its identifier."),
		yes("tcp-fallback", "Ask again over TCP when a UDP answer is truncated. Yes if unset."),
		arg("src-address", source, "The source address: one of the box's own addresses, an interface (its address is used), or <interface>@<pool> for an address from a pool on that interface."),
		arg("interface", schema.IfName, "Send out of this interface. Needed for an IPv6 link-local server."),
		arg("table", schema.String(64), "A routing table: ask by that table's routes, with a temporary rule on a reserved mark."),
		yes("ipv6", "Force the family when a server name has both."),
		arg("timeout", schema.Duration(time.Second, 30*time.Second), "How long to wait. 5s if unset."),
	}}},
}

var (
	portList = schema.List(schema.Matching(11, `^[0-9]{1,5}(-[0-9]{1,5})?$`, "must be a port or a range, such as 53 or 8000-8100").WithSample("53"), 16)
	addrList = schema.List(schema.HostAddress, 16)
	captName = schema.Matching(68, `^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$`, "must be 1 to 64 letters, digits, dots, dashes and underscores, not starting with a dot")
)

// CaptureMax and the other limits of a capture are the owner's (A-1572).
const (
	CaptureDefaultDuration = 5 * time.Minute
	CaptureMaxDuration     = time.Hour
	CaptureDefaultSize     = 100 << 20
	CaptureQuota           = 1 << 30
)

// Capture is /tool/capture (A-1536).
var Capture = schema.Object{
	Path: CapturePath, Runs: "run", Title: "Packet capture", Kind: schema.Singleton,
	Help: "Captures packets with tcpdump, run as an unprivileged account that holds only the right to read packets. Its text shows as it comes to whoever runs it, and the packets are saved as a pcap on a dataset of their own, kept for a day. The text is never kept in a status, the log or the audit, and the pcap is in no backup or export. Needs the capture permission.",
	Status: []schema.StatusField{
		stoppedField,
		st("running", schema.Gauge("count"), "How many captures are going."), st("command", anyStr, "The tcpdump command line as it ran, with the filter built from every helper and filter, to copy to a shell."),
		st("packets", schema.Counter("packets"), "Packets captured."), st("received-by-filter", schema.Counter("count"), "Packets the filter let through, from tcpdump's summary."),
		st("dropped-by-kernel", schema.Counter("packets"), "Packets the kernel dropped for lack of buffer."), st("dropped-by-interface", schema.Counter("packets"), "Packets the interface dropped."),
		st("bytes-written", schema.Gauge("bytes"), "Bytes in the saved pcap."), st("file-name", anyStr, "The saved capture's name."),
		st("stopped-by", anyStr, "Why it ended: count, size, duration, stop, caller-gone, quota or error."),
		st("lines-skipped", schema.Counter("count"), "Lines a caller too slow to read missed. The pcap has them."),
		st("runs", schema.List(anyStr, 8), "Each run going: who, which interface, since when and how many bytes."),
	},
	Actions: []schema.Action{
		{Name: "run", Needs: "capture", Scope: schema.ScopeObject, Run: schema.RunStream, Cancel: true, Help: "Starts a capture and shows its text as it comes. Ctrl-C or stop ends it.", Args: []schema.Field{
			{Name: "interface", Type: schema.Matching(15, `^(any|[A-Za-z0-9][A-Za-z0-9._-]*)$`, "must be an interface name, or any"), Required: true, Positional: true, Help: "The interface to capture on, or any for all of them. It can be given first without its name: /tool/capture eth1."},
			arg("filter", schema.String(1024), "A tcpdump filter expression, as pcap-filter(7) writes it. It follows the helpers, joined with and."),
			arg("direction", schema.Enum("any", "rx", "tx"), "any if unset."),
			yes("save", "Save the packets as a pcap on the capture dataset. Yes if unset. A run nobody watches must save."),
			arg("file-name", captName, "The saved capture's name. <interface>-<time> if unset."),
			arg("size-limit", schema.Size(1<<20, CaptureQuota), "Stop when the pcap reaches this. 100M if unset, at most the dataset's free quota."),
			arg("count", schema.Int(0, 1<<31-1), "Stop after this many packets. 0 is no limit."),
			arg("duration", schema.Duration(time.Second, CaptureMaxDuration), "Stop after this long. 5m if unset, an hour at most."),
			arg("max-packet-size", schema.Int(64, 262144), "Bytes kept of each packet. 262144 if unset."),
			yes("only-headers", "Keep 192 bytes of each packet, which holds the headers of both families."),
			yes("promiscuous", "Listen to frames for other hosts too. Yes if unset."),
			arg("buffer-size", schema.Int(1, 1<<20), "The kernel's buffer, in KiB."),
			arg("verbosity", schema.Int(0, 3), "How much of each header tcpdump prints: 0, or -v to -vvv."),
			yes("link-header", "Print the link-level header (-e)."),
			arg("payload", schema.Enum("none", "hex", "hex-with-link", "ascii"), "Print the packet's data. none if unset."),
			arg("timestamp", schema.Enum("default", "absolute", "delta", "since-start", "none"), "default if unset."),
			yes("use-dns", "Show names for addresses. Each address seen then causes a DNS query from the box, which the capture itself sees. No if unset."),
			yes("quiet", "Print less of each packet (-q)."),
			yes("exclude-own-session", "Leave out the API or SSH session asking, so a streamed capture of its own interface does not capture its own output. Yes if unset."),
			arg("src-address", addrList, "Only packets from these source addresses or prefixes, IPv4 or IPv6."), arg("dst-address", addrList, "Only packets to these destination addresses or prefixes."),
			arg("address", addrList, "Only packets with this address at either end."),
			arg("src-port", portList, "Only packets from these source ports or port ranges."), arg("dst-port", portList, "Only packets to these destination ports or port ranges."), arg("port", portList, "Only packets with this port at either end."),
			arg("src-service", schema.List(schema.String(64), 16), "Names from /firewall/service-list: traffic from their ports, such as DNS replies."),
			arg("dst-service", schema.List(schema.String(64), 16), "Names from /firewall/service-list: traffic to their ports."),
			arg("mac-address", schema.Matching(17, `^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$`, "must be a MAC address").WithSample("02:00:5e:00:53:01"), "Only frames with this MAC address as source or destination."),
			arg("ip-protocol", schema.Matching(16, `^[a-z0-9-]{1,16}$`, "must be a protocol's name or number"), "tcp, udp, icmp, icmp6, a number... This matches IPv4 and IPv6."),
			arg("vlan", schema.Int(1, 4094), "Only frames with this VLAN tag."),
			arg("size", schema.Matching(12, `^[0-9]{1,5}(-[0-9]{1,5})?$`, "must be a length or a range in bytes").WithSample("64"), "Only packets of this length, in bytes."),
		}},
		stopCapture,
		{Name: "list", Needs: "capture", ReadOnly: true, Shows: schema.ShowsTable, ShowsKey: "captures", Columns: []string{"name", "size", "user", "start"}, Scope: schema.ScopeObject, Help: "The saved captures: name, size, who made it, start and end, interface, command and packets."},
		{Name: "download", Result: schema.ResultFile, Needs: "capture", ReadOnly: true, Audited: true, Scope: schema.ScopeObject, Help: "Gives a saved capture as a file to fetch, with its sha256. The CLI fetches it itself and saves it as the capture's name, or to= another file.", Args: []schema.Field{
			{Name: "name", Type: captName, Required: true, Help: "The capture."},
		}},
		{Name: "delete", Needs: "capture", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Deletes a saved capture.", Args: []schema.Field{{Name: "name", Type: captName, Required: true, Help: "The capture."}}},
	},
}

var trafficAddr = schema.Matching(60, `^!?[0-9A-Fa-f:.]+(/[0-9]{1,3})?$`, "must be an address or a prefix, with ! in front to mean everything else").WithSample("192.0.2.10")

// Traffic is /tool/traffic (A-1537).
var Traffic = schema.Object{
	Path: TrafficPath, Runs: "run", Title: "Live traffic", Kind: schema.Singleton,
	Help: "Live traffic on an interface, by flow: who talks to whom, on which port, how fast, in each direction. A helper process reads the packets as an unprivileged account that can only read them, keeps the headers and never the data, and sends a table every interval. Nothing is stored. Traffic that a hardware offload carries past the CPU is not seen. Needs the capture permission.",
	Status: []schema.StatusField{
		stoppedField,
		st("running", schema.Gauge("count"), "How many traffic runs are going."), st("command", anyStr, "The settings the last run used."),
		st("total", anyStr, "The last table's totals over every packet the filter let in, in bits and packets a second."),
		st("other", anyStr, "What the flows beyond max-flows came to."), st("flows-folded", schema.Counter("count"), "How many flows that was."),
		st("dropped-by-kernel", schema.Counter("packets"), "Packets the kernel dropped for lack of room in the last run, which the rates under-count."),
		st("malformed", schema.Counter("count"), "Packets whose headers ran past what was captured."),
		st("stopped-by", anyStr, "Why it ended: duration, stop, caller-gone or error."),
		st("runs", schema.List(anyStr, 8), "Each run going: who, which interface and since when."),
	},
	Actions: []schema.Action{
		{Name: "run", Needs: "capture", Scope: schema.ScopeObject, Run: schema.RunStream, Cancel: true, Help: "Starts a traffic run and sends a table every interval until it is stopped or its duration ends.", Args: []schema.Field{
			{Name: "interface", Type: schema.IfName, Required: true, Positional: true, Help: "The interface. A tunnel or PPP link is read as raw IP. It can be given first without its name: /tool/traffic eth1."},
			arg("src-address", trafficAddr, "An address or prefix of either family, with ! to mean everything else."), arg("dst-address", trafficAddr, "The same, for the destination address."),
			arg("address", trafficAddr, "The same, matching either the source or the destination."),
			arg("family", schema.Enum("any", "ipv4", "ipv6"), "any if unset."),
			arg("direction", schema.Enum("any", "rx", "tx"), "any if unset."),
			arg("ip-protocol", schema.Matching(16, `^[a-z0-9-]{1,16}$`, "must be a protocol's name or number"), "tcp, udp, icmp, icmp6, a number..."),
			arg("port", schema.Int(1, 65535), "Only packets with this port at either end."),
			arg("mac-protocol", schema.Matching(16, `^[A-Za-z0-9]{1,16}$`, "must be an ethertype's name or a number"), "ip, ip6, arp, lldp, vlan or a number."),
			arg("vlan-id", schema.Int(0, 4095), "Only frames with this VLAN tag."), arg("dscp", schema.Int(0, 63), "Only packets with this DSCP value."),
			arg("group-by", schema.List(schema.Enum("src-address", "dst-address", "port", "ip-protocol", "mac-protocol", "vlan-id", "dscp"), 7), "What makes a flow. src-address, dst-address, port and ip-protocol if unset."),
			arg("max-flows", schema.Int(10, 10000), "Flows shown; the rest are folded into other. 1000 if unset."),
			arg("interval", schema.Duration(time.Second, 10*time.Second), "How often a table is sent. 1s if unset."),
			arg("duration", schema.Duration(time.Second, CaptureMaxDuration), "Stop after this long. 5m if unset, an hour at most."),
		}},
		stopCapture,
	},
}

// Objects returns the tools.
func Objects() []*schema.Object {
	return []*schema.Object{&Ping, &Traceroute, &Bandwidth, &BandwidthServer, &Wol, &Lookup, &Capture, &Traffic}
}
