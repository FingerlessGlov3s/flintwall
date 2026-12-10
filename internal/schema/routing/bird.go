package routing

import (
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// Paths of the objects M11 adds.
const (
	BirdPath          = "/routing/bird"
	BGPInstancePath   = "/routing/bgp/instance"
	BGPTemplatePath   = "/routing/bgp/template"
	BGPPeerPath       = "/routing/bgp/peer"
	BGPAOKeyPath      = "/routing/bgp/ao-key"
	BGPSessionPath    = "/routing/bgp/session"
	BGPHistoryPath    = "/routing/bgp/session/history"
	OSPFInstancePath  = "/routing/ospf/instance"
	OSPFAreaPath      = "/routing/ospf/area"
	OSPFInterfacePath = "/routing/ospf/interface"
	OSPFAuthKeyPath   = "/routing/ospf/auth-key"
	OSPFNeighborPath  = "/routing/ospf/neighbor"
	BFDPath           = "/routing/bfd"
	BFDSessionPath    = "/routing/bfd/session"
	FilterPath        = "/routing/filter"
	PrefixListPath    = "/routing/prefix-list"
	CommunityListPath = "/routing/community-list"
	ASPathListPath    = "/routing/as-path-list"
	RPKIPath          = "/routing/rpki"
	ROAPath           = "/routing/rpki/roa"
)

var (
	ipv4    = schema.IPType{Family: "ipv4"}
	asn     = schema.Int(1, 4294967295)
	u32     = schema.Int(0, 4294967295)
	seconds = func(lo, hi int64) schema.IntType { return schema.Int(lo, hi).In("s") }
	// ChainName names a /routing/filter chain: rows share a chain by this name.
	ChainName = schema.Matching(64, `^[A-Za-z0-9][A-Za-z0-9._-]*$`, "must be a chain's name: letters, digits, dots, dashes and underscores")
	// ListName names a /routing/prefix-list, community-list or as-path-list.
	ListName = ChainName
	vrfField = func(imp schema.Impact) schema.Field {
		return f("vrf", schema.String(32), "main", imp, general, "The VRF this belongs to. Only main is accepted until VRFs exist; the generated config always says vrf default, so adding VRFs later changes only values.")
	}
	aliasLengths = schema.Matching(9, `^([+-]|\{[0-9]{1,3},[0-9]{1,3}\})$`, "must be +, -, or {low,high}").WithSample("+")
	debugT       = schema.Set(schema.Enum("states", "routes", "filters", "interfaces", "events", "packets"), 6)
	durShort     = schema.Duration(time.Millisecond, time.Hour)
)

// Bird is what's daemon-wide in BIRD, which no instance can own.
var Bird = schema.Object{
	Path: BirdPath, Title: "Routing daemon", Kind: schema.Singleton,
	Help: "Settings of the BIRD routing daemon, shared by every BGP, OSPF, BFD and RPKI protocol. BIRD runs only while one of those is configured.",
	Fields: []schema.Field{
		node(f("router-id", schema.Or(ipv4, "auto"), "auto", flap, general, "The default router id for every protocol. auto is a loopback's IPv4 /32, or a random value made once and kept, never a PPP or DHCP address. Each box of an HA pair keeps its own.")),
		node(f("hostname", schema.Matching(64, `^[A-Za-z0-9][A-Za-z0-9.-]*$`, "must be a host name"), "flintwall", flap, general, "The name BIRD sends when a peer has advertise-hostname on. It is never the system's name by default, so the real name stays off WAN ports. Each box of an HA pair keeps its own.")),
		f("threads", schema.Int(1, 64), 1, schema.Restart, "Threads", "How many worker threads BIRD uses. One is enough for typical tables; more showed no gain in memory tests. Changing it restarts BIRD."),
		f("thread-max-latency", durShort, nil, schema.Restart, "Threads", "The longest a BIRD worker may run before yielding. BIRD's own default when unset. Changing it restarts BIRD."),
		f("thread-min-time", durShort, nil, schema.Restart, "Threads", "The shortest time a BIRD worker keeps a task before it may be rescheduled. BIRD's own default when unset. Changing it restarts BIRD."),
		f("thread-max-time", durShort, nil, schema.Restart, "Threads", "The longest time a BIRD worker keeps a task before it must be rescheduled. BIRD's own default when unset. Changing it restarts BIRD."),
		f("thread-wakeup-time", durShort, nil, schema.Restart, "Threads", "How long an idle BIRD worker waits before it wakes to look for work. BIRD's own default when unset. Changing it restarts BIRD."),
		f("graceful-restart-wait", seconds(1, 3600), 240, schema.Restart, "Restarts", "Seconds BIRD waits for its sessions to come back after a graceful restart, and how long the core keeps BIRD's routes in the kernel after BIRD died before it removes them. Changing it restarts BIRD."),
		f("graceful-shutdown-wait", schema.Duration(0, time.Hour), "30s", live, "Restarts", "Before a planned reboot or BIRD restart, or a planned HA failover or maintenance hold that closes active-only BGP peers, how long routes are announced with the GRACEFUL_SHUTDOWN community before sessions close, so neighbours can move traffic away. During an HA hold the virtual addresses stay on this box for the wait."),
		f("watchdog-warning", schema.Duration(0, time.Hour), "5s", schema.Restart, "Watchdog", "A BIRD main loop that takes longer than this is logged as a warning. 0 turns it off."),
		f("watchdog-timeout", schema.Duration(0, time.Hour), "60s", schema.Restart, "Watchdog", "BIRD aborts when its main loop is stuck this long, so the core restarts it instead of it holding stale sessions. 0 turns it off."),
		f("bfd-accept", schema.Set(schema.Enum("ipv4", "ipv6", "direct", "multihop"), 4), nil, flap, "BFD", "Which incoming BFD sessions BIRD accepts: by family (ipv4, ipv6) or kind (direct, multihop). All when unset."),
		f("bfd-strict-bind", schema.Bool, false, flap, "BFD", "Use one BFD socket per interface, bound to that interface's address, rather than one shared socket."),
		f("bfd-zero-udp6-checksum-rx", schema.Bool, false, flap, "BFD", "Accept IPv6 BFD packets whose UDP checksum is zero, which some peers send."),
		f("rov", schema.Bool, true, live, "RPKI", "Once an RPKI cache or a static ROA is configured, reject RPKI-invalid routes on eBGP import. Off stops this for the whole box, with a warning, and keeps the caches and ROAs."),
		f("debug", debugT, nil, live, general, "What every protocol logs, in the bgp, ospf, bfd and rpki log topics. Verbose settings such as packets can fill the log."),
	},
	Status: []schema.StatusField{
		st("state", schema.StateWords("running=ok,stopped=off,not needed=off,restarting=warning,failed=error,not answering=info").Detailed(), "running, stopped, not needed, restarting, or failed with BIRD's own reason."),
		st("version", anyStr, "The BIRD version."),
		st("uptime", schema.Timespan("s"), "How long BIRD has been running. Left out while it is not running."),
		st("last-reconfiguration", schema.Time, "When BIRD last loaded a new configuration."),
		st("router-id-actual", anyStr, "The router id BIRD is using."),
		st("router-id-source", anyStr, "Where the router id came from when it is auto: configured, loopback or generated."),
		st("restarts", schema.Counter("count"), "Unexpected BIRD exits since the core started. Each one is followed by a restart with its routes kept."),
		st("memory-tables", schema.Gauge("bytes"), "Bytes BIRD uses for routing tables."),
		st("memory-attributes", schema.Gauge("bytes"), "Bytes BIRD uses for route attributes, about half of its memory with full tables."),
		st("memory-protocols", schema.Gauge("bytes"), "Bytes BIRD uses for protocols."),
		st("memory-total", schema.Gauge("bytes"), "Bytes BIRD uses in all."),
		st("config-check", anyStr, "The result of checking the running config with BIRD's own syntax check."),
	},
	Actions: []schema.Action{
		{Name: "show-config", Needs: "read", Shows: schema.ShowsLines, ShowsKey: "config", Also: []schema.Need{{Perm: "read", Path: "/routing"}}, ReadOnly: true, Scope: schema.ScopeObject, Help: "Shows the generated BIRD config, with secrets masked. It holds every peer, area and filter, so it needs read on /routing as a whole."},
		{Name: "configure-check", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Checks what the candidate config would generate with BIRD's own syntax check."},
		{Name: "graceful-restart", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Restarts BIRD gracefully, keeping its routes in the kernel while it comes back."},
		{Name: "restart", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Announces a graceful shutdown to neighbours, then restarts BIRD."},
	},
}

// PrefixList is a named set of prefixes, shared by filters (A-354).
var PrefixList = schema.Object{
	Path: PrefixListPath, Title: "Prefix lists", Kind: schema.Collection, Key: "name",
	Help: "A named set of prefixes, each with optional lengths, for filter rows to match with match-prefix-list. Compiled to a BIRD define per family.",
	Fields: []schema.Field{
		req("name", ListName, live, general, "The name filter rows use to refer to this list."),
		f("prefixes", schema.List(schema.Matching(64, `^[0-9A-Fa-f:.]+/[0-9]{1,3}([+-]|\{[0-9]{1,3},[0-9]{1,3}\})?$`, "must be a prefix, with an optional {low,high}, + or -").WithSample("2001:db8::/32+"), 200000), nil, live, general, "Each a prefix, with {low,high} for lengths in range, + for it and everything longer, - for it and everything shorter."),
		f("alias", schema.String(64).Suggesting("/firewall/alias-list", "name"), nil, live, general, "A firewall alias of type network, url-import or url-refresh whose prefixes are part of this list too. A URL alias refreshes with a soft reconfigure and needs no commit."),
		f("alias-lengths", aliasLengths, nil, live, general, "The lengths allowed for the alias's IPv4 prefixes, written as for prefixes (+, - or {low,high}). Exact lengths when unset. The alias's entries are used as written, not merged: two adjacent /25s stay two prefixes. A fetched entry that does not fit the lengths is left out of the list and an alarm says how many."),
		f("alias-lengths-ipv6", aliasLengths, nil, live, general, "The lengths allowed for the alias's IPv6 prefixes, written as for prefixes (+, - or {low,high}). Exact lengths when unset. Entries are used as written and a fetched entry that does not fit is left out, as for alias-lengths."),
	},
	Status: []schema.StatusField{
		st("count-ipv4", schema.Gauge("count"), "IPv4 entries, including the alias's."),
		st("count-ipv6", schema.Gauge("count"), "IPv6 entries, including the alias's."),
		st("entries-left-out", schema.Gauge("count"), "Fetched alias entries that don't fit the alias lengths and are left out of the list. The alarm says so too."),
		st("used-by", list, "The filter chains that use this list."),
		st("bird-name", anyStr, "The name of the defined set in the generated BIRD config, with _4 or _6 for the family."),
	},
}

// CommunityList is a named set of communities.
var CommunityList = schema.Object{
	Path: CommunityListPath, Title: "Community lists", Kind: schema.Collection, Key: "name",
	Help: "A named set of standard, large and extended communities, used by match-community-list and remove-community-list.",
	Fields: []schema.Field{
		req("name", ListName, live, general, "The name filter rows use to refer to this list."),
		f("communities", schema.List(CommunityT, 4096), nil, live, general, "Standard communities as a:b, with * in either half for any. Well-known names are also accepted: no-export, no-advertise, no-export-subconfed, no-peer, blackhole and graceful-shutdown."),
		f("large-communities", schema.List(LargeCommunityT, 4096), nil, live, general, "Large communities as a:b:c, with * for any part."),
		f("ext-communities", schema.List(ExtCommunityT, 4096), nil, live, general, "Extended communities as kind:a:b, where kind is rt, ro or generic, a is an AS or IPv4 address, and b is a number or *."),
	},
	Status: []schema.StatusField{
		st("used-by", list, "The filter chains that use this list."),
		st("bird-name", anyStr, "The names of the defined sets in the generated BIRD config."),
	},
}

// ASPathList is a named set of AS path patterns.
var ASPathList = schema.Object{
	Path: ASPathListPath, Title: "AS path lists", Kind: schema.Collection, Key: "name",
	Help: "A named list of AS path patterns, which match when any one does. Each is a pattern in the regex subset that match-as-path takes, or a BIRD mask written as [= ... =].",
	Fields: []schema.Field{
		req("name", ListName, live, general, "The name filter rows use to refer to this list."),
		f("patterns", schema.List(schema.String(256), 1024), nil, live, general, "The patterns: the regex subset, or a BIRD mask written as [= ... =]."),
	},
	Status: []schema.StatusField{
		st("used-by", list, "The filter chains that use this list."),
		st("compiled", list, "Each pattern as the BIRD mask it was turned into."),
	},
}

// RPKI is one RTR cache (A-358).
var RPKI = schema.Object{
	Path: RPKIPath, Title: "RPKI caches", Kind: schema.Collection, Key: "name",
	Help: "An RTR cache that supplies validated route origins. The validator itself runs elsewhere. Once one is configured, eBGP import rejects invalid routes unless rov is turned off.",
	Fields: []schema.Field{
		req("name", nameT, live, general, "A name for the cache."),
		req("remote", schema.HostOrIP, flap, general, "The cache's address or host name."),
		f("port", schema.Int(1, 65535), 323, flap, general, "The cache's TCP port."),
		node(f("local-address", schema.IP, nil, flap, general, "The source address used to reach the cache. Each box of an HA pair keeps its own.")),
		f("refresh", seconds(1, 86400), 3600, flap, "Timers", "Seconds between queries for new data."),
		f("refresh-keep", schema.Bool, false, flap, "Timers", "Keep this refresh interval, whatever the cache asks for."),
		f("retry", seconds(1, 7200), 600, flap, "Timers", "Seconds to wait before trying again after a failure."),
		f("retry-keep", schema.Bool, false, flap, "Timers", "Keep this retry interval, whatever the cache asks for."),
		f("expire", seconds(600, 172800), 7200, flap, "Timers", "Seconds the data stays valid with no contact from the cache. After that every route is NotFound, which is accepted, so validation silently stops protecting."),
		f("expire-keep", schema.Bool, false, flap, "Timers", "Keep this expire time, whatever the cache asks for."),
		f("min-version", schema.Int(0, 2), nil, flap, general, "The lowest RTR protocol version to use."),
		f("max-version", schema.Int(0, 2), nil, flap, general, "The highest RTR protocol version to try. Version 2 carries ASPA."),
		f("ignore-max-length", schema.Bool, false, flap, general, "Ignore each ROA's maximum length, as if it were 32 or 128, so any more specific route from the right AS is valid."),
		f("authentication", schema.Enum("none", "md5"), "none", flap, "Transport", "none, or md5 for a TCP-MD5 signature on the connection to the cache. SSH transport is not available."),
		f("password", schema.Secret, nil, flap, "Transport", "The MD5 key. Stored as a secret."),
		vrfField(flap),
	},
	Status: []schema.StatusField{
		st("state", schema.StateWords("up=ok,down=error,start=info,stop=off,flush=info,not-running=off"), "The protocol state: up, down, start, stop or flush, or not-running when the routing daemon has no such protocol."),
		st("state-info", schema.FromNetwork(schema.String(256)), "The routing daemon's own note beside the state, such as Established."),
		st("cache-state", anyStr, "The state of the connection to the cache, such as Established, Sync-Start, Fast-Sync or Error."),
		st("serial", schema.Gauge("count"), "The serial number of the cache's data."),
		st("last-update", schema.Time, "When data last arrived from the cache."),
		st("roa-count-ipv4", schema.Gauge("count"), "ROAs held for IPv4."),
		st("roa-count-ipv6", schema.Gauge("count"), "ROAs held for IPv6."),
		st("expires-in", schema.Timespan("s"), "How long until the data is dropped if the cache stays silent."),
		st("last-error", schema.FromNetwork(anyStr), "The last error the routing daemon reported for this cache."),
	},
}

// ROA is a local ROA, such as this box's own prefixes.
var ROA = schema.Object{
	Path: ROAPath, Title: "Static ROAs", Kind: schema.Collection,
	Help: "A local exception to what the caches say: this prefix, up to this length, may be originated by this AS.",
	Fields: []schema.Field{
		req("prefix", schema.Prefix, live, general, "The prefix the ROA covers."),
		f("max-length", schema.Int(0, 128), nil, live, general, "The longest prefix length allowed. The prefix's own length when unset."),
		req("as", asn, live, general, "The AS number allowed to originate it."),
	},
}
