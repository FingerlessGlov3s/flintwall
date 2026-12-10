package routing

import (
	"time"

	"flintwall.org/flintwall/internal/schema"
)

var (
	// CommunityT is a standard community: a:b with * for any half, or a well-known name.
	CommunityT = schema.Matching(32, `^(([0-9]{1,5}|\*):([0-9]{1,5}|\*)|no-export|no-advertise|no-export-subconfed|no-peer|blackhole|graceful-shutdown|llgr-stale|no-llgr)$`, "must be a:b, with * for any, or a well-known name such as no-export").WithSample("64512:100")
	// LargeCommunityT is a:b:c with * for any part.
	LargeCommunityT = schema.Matching(40, `^([0-9]{1,10}|\*):([0-9]{1,10}|\*):([0-9]{1,10}|\*)$`, "must be a:b:c, with * for any").WithSample("64512:1:2")
	// ExtCommunityT is kind:a:b, kind rt, ro or generic.
	// The key can't be *: BIRD's extended community sets take a number key, with * for the value
	// only (round 3's "syntax error, unexpected '*'").
	ExtCommunityT = schema.Matching(64, `^(rt|ro|generic):([0-9]{1,10}|[0-9]{1,3}(\.[0-9]{1,3}){3}):([0-9]{1,10}|\*)$`, "must be rt, ro or generic, then :a:b, a an AS or IPv4 address, b a number or * for any").WithSample("rt:64512:1")
	intOrRange    = schema.Matching(23, `^[0-9]{1,10}(-[0-9]{1,10})?$`, "must be a number, or a range such as 10-20").WithSample("10-20")
	matchPrefix   = schema.Matching(64, `^[0-9A-Fa-f:.]+/[0-9]{1,3}([+-]|\{[0-9]{1,3},[0-9]{1,3}\})?$`, "must be a prefix, with an optional {low,high}, + or -").WithSample("2001:db8::/32+")
	gwList        = schema.List(schema.Matching(64, `^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$`, "must be an address or prefix").WithSample("192.0.2.1"), 256)
	asnList       = schema.List(asn, 256)
	commRm        = schema.List(CommunityT, 256)
	lockable      = schema.Set(schema.Enum("mtu", "window", "rtt", "rttvar", "ssthresh", "cwnd", "advmss", "reordering", "hoplimit", "initcwnd", "initrwnd", "rto-min"), 12)
	gMatch        = "Match"
	gSet          = "Set"
	gKernel       = "Kernel"
)

// Filter is a row of a route policy chain.
var Filter = schema.Object{
	Path: FilterPath, Title: "Route filters", Kind: schema.Ordered,
	Help: "Route policy chains: ordered rows, each with matches, settings and an action, compiled to a BIRD function per chain and family. Rows with the same chain name run in order.",
	Fields: []schema.Field{
		req("chain", ChainName, live, general, "The chain this row belongs to. Rows with the same chain run in order, top to bottom."),
		f("default-action", schema.Enum("accept", "reject"), "reject", live, general, "What happens to a route that reaches the end of the chain without being accepted or rejected: reject by default, which fails closed. Set once per chain."),
		f("match-prefix", schema.List(matchPrefix, 4096), nil, live, gMatch, "Match routes for these prefixes, each optionally with {low,high} for a range of lengths, + for it and longer, or - for it and shorter."),
		f("match-prefix-list", schema.List(ListName, 64), nil, live, gMatch, "Match routes whose prefix is in any of these /routing/prefix-list lists."),
		f("match-prefix-length", intOrRange, nil, live, gMatch, "Match routes whose prefix length is this number or within this range, such as 8-24."),
		f("match-as-path", schema.String(256), nil, live, gMatch, "Match the AS path against a pattern in the supported regex subset. Anything else is an error, never a different match."),
		f("match-as-path-mask", schema.String(256), nil, live, gMatch, "Match the AS path against a BIRD mask, written between [= and =]."),
		f("match-as-path-list", schema.List(ListName, 64), nil, live, gMatch, "Match the AS path against any pattern in these /routing/as-path-list lists."),
		f("match-as-path-length", intOrRange, nil, live, gMatch, "Match routes whose AS path has this number of ASes, or within this range."),
		f("match-first-as", asnList, nil, live, gMatch, "Match routes whose path starts with any of these AS numbers, the neighbour's AS."),
		f("match-origin-as", asnList, nil, live, gMatch, "Match routes whose path ends with any of these AS numbers, the originating AS."),
		f("match-community", commRm, nil, live, gMatch, "Match routes carrying these standard communities, as a:b with * for any half. See match-community-mode."),
		f("match-large-community", schema.List(LargeCommunityT, 256), nil, live, gMatch, "Match routes carrying these large communities, as a:b:c with * for any part. See match-community-mode."),
		f("match-ext-community", schema.List(ExtCommunityT, 256), nil, live, gMatch, "Match routes carrying these extended communities, as kind:a:b. See match-community-mode."),
		f("match-community-list", schema.List(ListName, 64), nil, live, gMatch, "Match routes carrying communities from these /routing/community-list lists."),
		f("match-community-mode", schema.Enum("any", "all", "exact"), "any", live, gMatch, "Whether a route must carry any of the listed communities, all of them, or exactly them. The same for large and extended communities."),
		f("match-next-hop", gwList, nil, live, gMatch, "Match routes whose BGP next hop is one of these addresses or prefixes."),
		f("match-gateway", gwList, nil, live, gMatch, "Match routes whose resolved next hop, the gateway, is one of these addresses or prefixes."),
		f("match-origin", schema.Enum("igp", "egp", "incomplete"), nil, live, gMatch, "Match the BGP origin attribute: igp, egp or incomplete."),
		f("match-local-pref", intOrRange, nil, live, gMatch, "Match routes with this LOCAL_PREF, or within this range."),
		f("match-med", intOrRange, nil, live, gMatch, "Match routes with this MED, or within this range."),
		f("match-protocol", schema.Set(schema.Enum("bgp", "ospf", "ospf-ia", "ospf-ext1", "ospf-ext2", "static", "connected"), 7), nil, live, gMatch, "Match routes by where BIRD learned them, such as bgp, ospf or static."),
		f("match-kernel-origin", schema.Set(schema.Enum("static", "ppp", "dhcp", "slaac", "addon"), 5), nil, live, gMatch, "Match routes by which Flintwall writer put them in the kernel: static, ppp, dhcp, slaac or addon."),
		f("match-route-type", schema.Enum("unicast", "blackhole", "unreachable", "prohibit"), nil, live, gMatch, "Match routes of this type: unicast, blackhole, unreachable or prohibit."),
		f("match-interface", schema.List(schema.IfName, 64), nil, live, gMatch, "Match routes that leave through one of these interfaces."),
		f("match-peer", schema.List(nameT, 64), nil, live, gMatch, "Match routes learned from one of these /routing/bgp/peer peers."),
		f("match-ospf-metric", intOrRange, nil, live, gMatch, "Match OSPF external routes with this type 1 or type 2 metric, or within this range."),
		f("match-ospf-tag", u32, nil, live, gMatch, "Match OSPF routes with this tag."),
		f("match-rpki", schema.Enum("valid", "invalid", "unknown"), nil, live, gMatch, "Match the RPKI validation state of the route (valid, invalid or unknown), checked against every /routing/rpki cache."),
		f("match-tag", u32, nil, live, gMatch, "Match routes carrying this tag, as set earlier by set-tag."),
		f("match-invert", schema.Bool, false, live, gMatch, "Make the row match exactly when its matches do not."),
		f("set-local-pref", u32, nil, live, gSet, "Set the LOCAL_PREF. A higher value wins best-path selection."),
		f("set-med", u32, nil, live, gSet, "Set the MED. A lower value is preferred by the neighbour."),
		f("set-prepend", schema.Int(1, 16), nil, live, gSet, "Add this box's own AS to the path this many times, to make the route less preferred. Export only."),
		f("set-prepend-as", asnList, nil, live, gSet, "Prepend these AS numbers to the path, in order."),
		f("set-path-delete", asnList, nil, live, gSet, "Remove these AS numbers from the path."),
		f("add-community", commRm, nil, live, gSet, "Add these standard communities."),
		f("remove-community", commRm, nil, live, gSet, "Remove these standard communities, with * for any half."),
		f("set-community", commRm, nil, live, gSet, "Replace all standard communities with these. An empty list clears them."),
		f("add-large-community", schema.List(LargeCommunityT, 256), nil, live, gSet, "Add these large communities."),
		f("remove-large-community", schema.List(LargeCommunityT, 256), nil, live, gSet, "Remove these large communities, with * for any part."),
		f("set-large-community", schema.List(LargeCommunityT, 256), nil, live, gSet, "Replace all large communities with these."),
		f("add-ext-community", schema.List(ExtCommunityT, 256), nil, live, gSet, "Add these extended communities."),
		f("remove-ext-community", schema.List(ExtCommunityT, 256), nil, live, gSet, "Remove these extended communities, with * for any value."),
		f("set-ext-community", schema.List(ExtCommunityT, 256), nil, live, gSet, "Replace all extended communities with these."),
		f("remove-community-list", schema.List(ListName, 64), nil, live, gSet, "Remove every community held in these /routing/community-list lists."),
		f("set-next-hop", schema.IP, nil, live, gSet, "Set the next hop: the BGP next hop on export, the gateway on import."),
		f("set-pref-src", schema.IP, nil, live, gSet, "Set the source address the kernel uses for traffic on the route. Must be an address on the box."),
		f("set-distance", schema.Int(1, 255), nil, live, gSet, "Set the route's preference and kernel metric together, as the shared distance model does. Import only."),
		f("set-origin", schema.Enum("igp", "egp", "incomplete"), nil, live, gSet, "Set the BGP origin attribute."),
		f("set-weight", schema.Int(1, 256), nil, live, gSet, "Set this path's share of traffic when the table has multipath on."),
		f("set-route-type", schema.Enum("blackhole", "unreachable", "prohibit"), nil, live, gSet, "Make the route a blackhole, unreachable or prohibit route. Used for a remotely triggered blackhole, chosen by community on import."),
		f("set-tag", u32, nil, live, gSet, "Attach a tag to the route, for a later chain to match with match-tag."),
		f("set-ospf-metric1", ospfMetric, nil, live, gSet, "Set the OSPF type 1 external metric."),
		f("set-ospf-metric2", ospfMetric, nil, live, gSet, "Set the OSPF type 2 external metric."),
		f("set-ospf-tag", u32, nil, live, gSet, "Set the OSPF route tag."),
		f("set-mtu", schema.Int(68, 65535).In("bytes"), nil, live, gKernel, "Set the path MTU the kernel uses for the route, in bytes."),
		f("set-advmss", schema.Int(64, 65535).In("bytes"), nil, live, gKernel, "Set the advertised TCP MSS for connections on the route, in bytes."),
		f("set-window", schema.Int(1, 1<<31-1).In("bytes"), nil, live, gKernel, "Set the largest TCP window for connections on the route."),
		f("set-rtt", schema.Duration(time.Millisecond, time.Hour), nil, live, gKernel, "Set the initial round-trip time estimate for TCP on the route."),
		f("set-rttvar", schema.Duration(time.Millisecond, time.Hour), nil, live, gKernel, "Set the initial round-trip variance for TCP on the route."),
		f("set-ssthresh", schema.Int(1, 1<<31-1).In("packets"), nil, live, gKernel, "Set the initial TCP slow start threshold on the route."),
		f("set-cwnd", schema.Int(1, 1<<31-1).In("packets"), nil, live, gKernel, "Set the TCP congestion window cap on the route."),
		f("set-reordering", schema.Int(1, 1<<31-1).In("packets"), nil, live, gKernel, "Set how much reordering TCP tolerates on the route before it counts a loss."),
		f("set-hoplimit", schema.Int(1, 255), nil, live, gKernel, "Set the hop limit or TTL for this box's own packets on the route."),
		f("set-rto-min", schema.Duration(time.Millisecond, time.Hour), nil, live, gKernel, "Set the shortest TCP retransmit timeout on the route."),
		f("set-initcwnd", schema.Int(1, 1<<31-1).In("packets"), nil, live, gKernel, "Set the initial TCP congestion window, in segments, on the route."),
		f("set-initrwnd", schema.Int(1, 1<<31-1).In("packets"), nil, live, gKernel, "Set the initial TCP receive window, in segments, on the route."),
		f("set-quickack", schema.Bool, nil, live, gKernel, "Turn delayed TCP acknowledgements off on the route."),
		f("set-fastopen-no-cookie", schema.Bool, nil, live, gKernel, "Allow TCP Fast Open without a cookie on the route."),
		f("set-congctl", schema.Matching(16, `^[a-z0-9_]+$`, "must be a congestion control name, such as cubic"), nil, live, gKernel, "Set the TCP congestion control algorithm on the route, which must be loaded."),
		f("set-ecn", schema.Bool, nil, live, gKernel, "Turn ECN for TCP on or off on the route."),
		f("set-realm", schema.Int(0, 65535), nil, live, gKernel, "Set the route's realm number, for classification."),
		f("set-kernel-scope", schema.Enum("global", "site", "link", "host"), nil, live, gKernel, "Set the kernel scope of the route: global, site, link or host."),
		f("set-lock", lockable, nil, live, gKernel, "Lock these kernel metrics so the kernel does not change them, such as path MTU discovery changing the MTU."),
		f("action", schema.Enum("accept", "reject", "continue", "jump", "return", "raw"), "accept", live, general, "What the row does when it matches: accept or reject the route, continue to the next row, jump to another chain, return from this chain, or raw to run the row's raw text."),
		f("jump-target", ChainName, nil, live, general, "The chain that a jump action calls."),
		f("raw", schema.Text(8192), nil, live, general, "Raw BIRD filter statements, checked only by BIRD's own syntax check. Marked everywhere as raw because Flintwall cannot vouch for them."),
	},
	Status: []schema.StatusField{
		st("compiled", list, "This row's compiled text, per family."),
		st("bird-filter-name", anyStr, "The name of the BIRD function the chain compiles to."),
		st("used-by", list, "The peers and instances that use the chain, with the direction."),
		st("contains-raw", schema.Bool, "Whether the chain has a raw row."),
		st("compile-error", anyStr, "The error from the compiler or BIRD's syntax check, if the chain does not compile."),
		st("route-counts", list, "Routes accepted and filtered by this chain for each user, from its channel."),
		st("runtime-errors", schema.Counter("count"), "Errors the filter hit at run time, from BIRD's log. Each one rejects the route."),
	},
	Actions: []schema.Action{
		{Name: "test", Needs: "read", ReadOnly: true, Audited: true, Scope: schema.ScopeEither, Help: "Runs a candidate's chain in a throwaway BIRD over each peer's routes, and reports what it would accept, reject and change. Nothing live is touched. Each run is in the audit log; one runs at a time, it takes at most 500,000 routes of a peer and family and a million in all, and it is stopped after ten minutes.", Args: []schema.Field{
			{Name: "candidate", Type: schema.String(64), Help: "Which candidate config to test. The running config when unset."},
			{Name: "peer", Type: nameT, Help: "Test only this peer's routes."},
			{Name: "prefix", Type: schema.Prefix, Help: "Test only routes inside this prefix."},
			{Name: "examples", Type: schema.Int(0, 1000), Default: 10, Help: "How many example routes to show for each outcome."},
		}},
		{Name: "show-compiled", Needs: "read", Shows: schema.ShowsLines, ShowsKey: "config", ReadOnly: true, Scope: schema.ScopeEither, Help: "Shows the BIRD text generated for the chain."},
	},
}
