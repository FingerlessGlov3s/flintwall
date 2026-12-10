package routing

import (
	"errors"
	"net/netip"
	"strconv"

	"flintwall.org/flintwall/internal/schema"
)

var errAreaID = errors.New("must be an area id: a dotted quad with each part 0 to 255, such as 0.0.0.0, or a number up to 4294967295")

// canonAreaID checks an area id, as BIRD reads it, and keeps it as written.
func canonAreaID(v string) (string, error) {
	if a, err := netip.ParseAddr(v); err == nil && a.Is4() {
		return v, nil
	}
	for _, r := range v {
		if r < '0' || r > '9' {
			return "", errAreaID
		}
	}
	if _, err := strconv.ParseUint(v, 10, 32); err != nil {
		return "", errAreaID
	}
	return v, nil
}

var (
	ospfMetric = schema.Int(1, 16777215)
	// AreaID is an area: a dotted quad with octets to 255, or a number up to 4294967295. The value
	// is kept as written (areaKey compares them as numbers, so 0 and 0.0.0.0 are one area).
	AreaID = schema.Canonical(15, canonAreaID).WithSample("0.0.0.1")
	// OSPFAuth names an algorithm as BIRD does.
	OSPFAuth  = schema.Enum("none", "simple", "keyed-md5", "keyed-sha1", "hmac-sha1", "hmac-sha256", "hmac-sha384", "hmac-sha512")
	areaRange = schema.Matching(80, `^[0-9A-Fa-f:.]+/[0-9]{1,3}( hidden)?$`, "must be a prefix, optionally followed by hidden").WithSample("198.51.100.0/24")
	extRange  = schema.Matching(100, `^[0-9A-Fa-f:.]+/[0-9]{1,3}( hidden)?( tag [0-9]{1,10})?$`, "must be a prefix, optionally followed by hidden and tag n").WithSample("198.51.100.0/24")
	stubnetT  = schema.Matching(100, `^[0-9A-Fa-f:.]+/[0-9]{1,3}( hidden)?( summary)?( cost [0-9]{1,8})?$`, "must be a prefix, optionally followed by hidden, summary and cost n").WithSample("198.51.100.0/24")
	ifPattern = schema.Matching(64, `^-?[A-Za-z0-9*?][A-Za-z0-9._*?-]*$`, "must be an interface name or pattern, with * and ?, and - in front to leave it out")
)

// OSPFInstance is one OSPF process.
var OSPFInstance = schema.Object{
	Path: OSPFInstancePath, Title: "OSPF instances", Kind: schema.Collection, Key: "name",
	Help: "One OSPF process: version 2 for IPv4, or version 3 for IPv6 or IPv4. Two families need two instances, as BIRD requires.",
	Fields: []schema.Field{
		req("name", nameT, live, general, "The name areas use to refer to this instance."),
		f("version", schema.Enum("2", "3"), "2", schema.Restart, general, "OSPF version 2 or 3. Changing it restarts the instance."),
		f("address-family", schema.Enum("auto", "ipv4", "ipv6"), "auto", schema.Restart, general, "The family the instance carries. auto is ipv4 on version 2 and ipv6 on version 3; version 3 over IPv4 follows RFC 5838. Changing it restarts the instance."),
		node(f("router-id", schema.Or(ipv4, "auto"), "auto", flap, general, "The OSPF router id, an IPv4 address. auto uses /routing/bird's. Each box of an HA pair keeps its own, because two routers with one id break OSPF. A change restarts the instance in the routing daemon, so its adjacencies and BFD sessions drop and form again. With BFD sessions in the instance on a routing daemon release not known to take that safely, the whole daemon restarts instead, so every routing session restarts.")),
		vrfField(schema.Restart),
		f("routing-table", TableRef, "main", flap, general, "The table this instance's routes go in and come from. A change restarts the instance in the routing daemon, so its adjacencies and BFD sessions drop and form again. With BFD sessions in the instance on a routing daemon release not known to take that safely, the whole daemon restarts instead, so every routing session restarts."),
		f("distance", schema.Int(1, 255), 110, flap, general, "The administrative distance of OSPF routes, intra-area, inter-area and external alike. Lower wins against other protocols' routes for the same prefix."),
		f("in-filter", ChainName, nil, live, gPolicy, "The /routing/filter chain applied to routes going into the table, not to the link state database. Everything is accepted when unset."),
		f("out-filter", ChainName, nil, live, gPolicy, "The /routing/filter chain applied to routes announced, after redistribute. Nothing else is announced when unset."),
		f("redistribute", schema.Set(schema.Enum("connected", "static", "bgp", "dhcp", "ppp", "slaac", "addon"), 7), nil, live, gPolicy, "Route origins announced into OSPF as external routes."),
		f("redistribute-metric", ospfMetric, 10000, live, gPolicy, "The metric given to redistributed routes."),
		f("redistribute-metric-type", schema.Enum("1", "2"), "2", live, gPolicy, "The external metric type of redistributed routes: 1 adds the internal cost to the metric, 2 compares the external metric only."),
		f("redistribute-tag", u32, 0, live, gPolicy, "The route tag given to redistributed routes, which a filter can match."),
		f("originate-default", schema.Enum("never", "always", "if-installed"), "never", live, gPolicy, "Whether to announce a default route. never announces none; if-installed announces one while the box has a default route; always announces one regardless."),
		f("instance-id", schema.Int(0, 255), 0, flap, general, "The instance id of this OSPF process, which neighbours must share. An interface may set its own. A change restarts the instance in the routing daemon, so its adjacencies and BFD sessions drop and form again. With BFD sessions in the instance on a routing daemon release not known to take that safely, the whole daemon restarts instead, so every routing session restarts."),
		f("rfc1583-compat", schema.Bool, false, flap, general, "Use the older RFC 1583 rule for choosing between external routes. All routers in the domain must use the same setting. A change restarts the instance in the routing daemon, so its adjacencies and BFD sessions drop and form again. With BFD sessions in the instance on a routing daemon release not known to take that safely, the whole daemon restarts instead, so every routing session restarts."),
		f("rfc5838", schema.Bool, true, flap, general, "On version 3, restrict instance ids by address family as RFC 5838 describes. A change restarts the instance in the routing daemon, so its adjacencies and BFD sessions drop and form again. With BFD sessions in the instance on a routing daemon release not known to take that safely, the whole daemon restarts instead, so every routing session restarts."),
		f("stub-router", schema.Bool, false, flap, general, "Announce this router as out of transit (RFC 6987), such as before maintenance, so others route around it. Set by itself for graceful-shutdown-wait before a planned reboot."),
		f("tick", seconds(1, 3600), 1, flap, general, "Seconds the instance waits to batch changes before it recalculates routes."),
		f("ecmp", schema.Bool, true, flap, general, "Use several equal-cost paths to a destination."),
		f("ecmp-limit", schema.Int(1, 16), 16, flap, general, "Use at most this many equal-cost paths."),
		f("merge-external", schema.Bool, false, flap, general, "Merge external routes for one prefix from several LSAs into one route."),
		f("graceful-restart", schema.Enum("no", "aware", "yes"), "aware", flap, gGR, "How graceful restart (RFC 3623) is handled: no ignores it, aware helps a restarting neighbour, yes also restarts gracefully. OSPF recovers only from planned outages."),
		f("graceful-restart-time", seconds(1, 1800), 120, flap, gGR, "Seconds a graceful restart may take before neighbours give up on this box."),
		f("passive-default", schema.Bool, false, flap, general, "Make every interface passive unless its row sets passive to no. A passive interface is announced but forms no adjacency."),
		f("lsa-alarm", schema.Int(1, 10000000), nil, live, general, "Raise an alarm when the link state database holds more LSAs than this. BIRD has no limit of its own."),
		f("debug", debugT, nil, live, general, "What BIRD logs for this instance, in addition to the defaults. Verbose settings such as packets can fill the log."),
	},
	Status: []schema.StatusField{
		{Name: "state", Type: schema.StateWords("up=ok,down=error,start=info,stop=off,flush=info,not-running=off"), Help: "The protocol state: up, down, start, stop or flush, or not-running when the routing daemon has no such protocol.", Watchable: true},
		st("state-info", schema.FromNetwork(schema.String(256)), "The routing daemon's own note beside the state, such as Running."),
		st("since", schema.Time, "When the protocol last changed state."),
		st("last-error", schema.FromNetwork(anyStr), "The last error the routing daemon reported."),
		st("rfc1583-compat", schema.Bool, "Whether the running instance uses the RFC 1583 rule."),
		st("stub-router", schema.Bool, "Whether the running instance announces itself as a stub router."),
		st("area-count", schema.Gauge("count"), "Areas in the instance."),
		st("lsa-count", schema.Gauge("count"), "LSAs in the link state database."),
		st("routes-imported", schema.Gauge("count"), "Routes the instance has put in the table."),
		st("routes-exported", schema.Gauge("count"), "Routes the instance announces."),
		st("route-change-stats", list, "How many routes were imported, filtered, exported and withdrawn."),
		st("router-id-actual", anyStr, "The router id the instance is using."),
	},
	Actions: []schema.Action{
		{Name: "show-lsdb", Needs: "read", Shows: schema.ShowsLines, ShowsKey: "reply", ReadOnly: true, Scope: schema.ScopeRow, Help: "Shows the link state database.", Args: []schema.Field{
			{Name: "area", Type: AreaID, Help: "Only this area."}, {Name: "type", Type: schema.String(16), Help: "Only this LSA type."},
			{Name: "router", Type: ipv4, Help: "Only LSAs of this router."}, {Name: "self", Type: schema.Bool, Help: "Only LSAs this router originated."},
		}},
		{Name: "show-state", Needs: "read", Shows: schema.ShowsLines, ShowsKey: "reply", ReadOnly: true, Scope: schema.ScopeRow, Help: "Shows the network state the instance has computed."},
		{Name: "show-topology", Needs: "read", Shows: schema.ShowsLines, ShowsKey: "reply", ReadOnly: true, Scope: schema.ScopeRow, Help: "Shows the network topology the instance has learned."},
		{Name: "restart", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Restarts the instance, which drops its adjacencies and routes until they are rebuilt."},
		{Name: "reload-filters", Scope: schema.ScopeRow, Help: "Runs the filter chains again over the routes already held."},
	},
}

// OSPFArea is an area of an instance.
var OSPFArea = schema.Object{
	Path: OSPFAreaPath, Title: "OSPF areas", Kind: schema.Collection, Key: "name",
	Help: "An OSPF area within one instance.",
	Fields: []schema.Field{
		req("name", nameT, live, general, "The name interface rows use to refer to this area."),
		req("instance", schema.Ref(OSPFInstancePath), schema.Restart, general, "The OSPF instance this area belongs to. Changing it restarts the area."),
		req("area-id", AreaID, flap, general, "The area id, as a number or dotted quad. 0.0.0.0 is the backbone."),
		f("type", schema.Enum("default", "stub", "nssa"), "default", flap, general, "default is a normal area, stub takes no external routes, nssa allows a limited kind of external route. Every router in the area must agree."),
		f("no-summaries", schema.Bool, false, flap, general, "Block inter-area routes too, making a totally stubby area. Always written, because BIRD's own default is the reverse of its name."),
		f("default-cost", ospfMetric, 1000, flap, general, "The cost of the default route sent into a stub or NSSA area."),
		f("default-cost2", ospfMetric, nil, flap, "NSSA", "The cost of a type 2 default route sent into an NSSA area."),
		f("default-nssa", schema.Bool, false, flap, "NSSA", "Send a default route into the NSSA area."),
		f("nssa-translator", schema.Enum("candidate", "yes"), "candidate", flap, "NSSA", "Whether this border router translates NSSA routes into external routes for the rest of the network. candidate lets the election choose; yes always translates."),
		f("nssa-translator-stability", seconds(1, 65535), 40, flap, "NSSA", "Seconds a translator keeps translating after another border router takes over, to avoid flapping."),
		f("ranges", schema.List(areaRange, 1024), nil, flap, general, "Summary routes announced out of this area: a prefix, or prefix hidden to announce nothing for it."),
		f("external-ranges", schema.List(extRange, 1024), nil, flap, "NSSA", "Summaries for NSSA routes as they are translated: a prefix, optionally hidden or with a tag."),
		f("stubnets", schema.List(stubnetT, 1024), nil, flap, general, "Stub networks announced from this area in addition to its interfaces' networks: a prefix, optionally hidden, summary or with a cost."),
	},
	Status: []schema.StatusField{
		st("area-id", anyStr, "The area id, as the routing daemon reports it."), st("is-stub", schema.Bool, "Whether the area is a stub area."), st("is-nssa", schema.Bool, "Whether the area is an NSSA."),
		st("transit-capable", schema.Bool, "Whether the area can carry transit traffic, such as through a virtual link."), st("nssa-translation", anyStr, "Whether this router is translating NSSA routes for the rest of the network."),
		st("interface-count", schema.Gauge("count"), "Interfaces in the area."), st("neighbor-count", schema.Gauge("count"), "Neighbours in the area."),
		st("adjacent-neighbor-count", schema.Gauge("count"), "Neighbours with a full adjacency in the area."), st("area-networks", list, "Networks inside the area."),
		st("area-external-networks", list, "External networks seen by the area."),
	},
	Actions: []schema.Action{{Name: "show-lsdb", Needs: "read", Shows: schema.ShowsLines, ShowsKey: "reply", ReadOnly: true, Scope: schema.ScopeRow, Help: "Shows this area's link state database."}},
}

// OSPFInterface says which interfaces run OSPF in an area.
var OSPFInterface = schema.Object{
	Path: OSPFInterfacePath, Title: "OSPF interfaces", Kind: schema.Collection,
	Help: "Which interfaces run OSPF in an area, and how. Interfaces are chosen by name or pattern, so PPP interfaces that come and go need no commit.",
	Fields: []schema.Field{
		req("area", schema.Ref(OSPFAreaPath), flap, general, "The area these interfaces belong to."),
		f("interfaces", schema.List(ifPattern, 64), nil, flap, general, "The interfaces to run OSPF on, by name or pattern, with a leading - to leave one out. BIRD takes the first pattern that matches, so exclusions are written before the others whatever order they are given in here. Required unless this row is a virtual link."),
		f("networks", schema.List(schema.Prefix, 64), nil, flap, general, "Run OSPF only for these prefixes on the interface, for every pattern in interfaces. OSPF version 2 only."),
		f("instance-id", schema.Int(0, 255), nil, flap, general, "The instance id for these interfaces. The instance's when unset."),
		f("type", schema.Enum("broadcast", "nbma", "ptp", "ptmp", "auto"), "auto", flap, general, "The network type: broadcast, nbma, ptp (point to point) or ptmp (point to multipoint). auto lets BIRD decide from the interface."),
		f("cost", schema.Int(1, 65535), 10, live, general, "The cost of sending over the interface. A change applies without resetting adjacencies."),
		f("priority", schema.Int(0, 255), 1, flap, general, "The priority in designated router elections. The highest wins and 0 is never elected."),
		f("hello-interval", seconds(1, 65535), 10, flap, gTimers, "Seconds between hello packets. Neighbours on the link must use the same value."),
		f("dead-interval", seconds(2, 65535), 40, flap, gTimers, "Seconds without a hello before a neighbour is declared dead. Must be above hello-interval, and match on the link."),
		f("retransmit-interval", seconds(2, 65535), 5, flap, gTimers, "Seconds before an unacknowledged update is sent again."),
		f("transmit-delay", seconds(1, 65535), 1, flap, gTimers, "Seconds added to the age of updates sent on this interface, to allow for the time they take to travel."),
		f("wait-interval", seconds(2, 65535), nil, flap, gTimers, "Seconds to wait before a designated router election. Four times hello-interval when unset."),
		f("poll-interval", seconds(1, 65535), 20, flap, gTimers, "Seconds between hellos to a neighbour that is down, on an NBMA network."),
		f("passive", schema.Enum("auto", "yes", "no"), "auto", flap, general, "Whether the interface is passive: its network is announced but no hellos are sent and none are heard. auto follows the instance's passive-default."),
		f("auth", OSPFAuth, "none", flap, "Authentication", "Authentication of OSPF packets: none, simple (version 2 only, and weak), or a cryptographic algorithm named as BIRD names it."),
		f("auth-key", schema.Secret, nil, flap, "Authentication", "The key for auth. Stored as a secret. More keys, for rollover, go in /routing/ospf/auth-key."),
		f("auth-id", schema.Int(0, 255), 1, flap, "Authentication", "The id of the key, sent with each packet."),
		f("use-bfd", schema.Bool, false, flap, gBFD, "Run a BFD session to each neighbour for quick failure detection. Changing it restarts what runs it: turning it on for an instance with no BFD session restarts that OSPF instance, and any change where the instance already holds BFD sessions restarts the routing daemon, so every routing session on the box drops and forms again."),
		f("ecmp-weight", schema.Int(1, 256), 1, flap, general, "This interface's share when equal-cost paths are used."),
		f("check-link", schema.Bool, true, flap, general, "Take the interface down in OSPF as soon as it loses carrier, instead of waiting for the dead interval."),
		f("ttl-security", schema.Enum("no", "yes", "tx-only"), "no", flap, general, "Send OSPF with TTL 255. yes also drops received packets with a lower TTL; tx-only only sends."),
		f("rx-buffer", schema.Or(schema.Int(256, 65535), "auto", "normal", "large"), "auto", flap, general, "The receive buffer size in bytes. auto sizes it to the interface MTU; normal and large are preset sizes."),
		f("tx-length", schema.Int(256, 65535).In("bytes"), nil, flap, general, "The largest OSPF packet sent, in bytes. The interface MTU when unset."),
		f("link-lsa-suppression", schema.Bool, false, flap, general, "Do not send link LSAs on point-to-point and point-to-multipoint interfaces. OSPF version 3 only."),
		f("strict-nonbroadcast", schema.Bool, false, flap, general, "On NBMA and point-to-multipoint networks, talk only to the listed neighbours."),
		f("real-broadcast", schema.Bool, false, flap, general, "Send to the interface's broadcast address instead of the OSPF multicast group, on broadcast and point-to-point networks, a non-standard workaround. It does nothing on point-to-multipoint or non-broadcast networks."),
		f("ptp-netmask", schema.Enum("auto", "yes", "no"), "auto", flap, general, "Whether point-to-point interfaces announce their netmask. For interoperation only; auto follows BIRD's default."),
		f("ptp-address", schema.Enum("auto", "yes", "no"), "auto", flap, general, "Whether point-to-point interfaces announce their peer's address as a stub network. For interoperation only; auto follows BIRD's default."),
		f("tx-class", schema.Int(0, 255), nil, flap, general, "The DS field (DSCP and ECN bits) set on OSPF's packets."),
		f("neighbors", schema.List(schema.Matching(64, `^[0-9A-Fa-f:.]+( eligible)?$`, "must be an address, optionally followed by eligible").WithSample("192.0.2.9"), 256), nil, flap, general, "Neighbour addresses, each optionally followed by eligible. Required on NBMA and point-to-multipoint networks, and link-local addresses on OSPF version 3."),
		f("vlink-neighbor-id", ipv4, nil, flap, "Virtual link", "Makes this row a virtual link to the router with this id."),
		f("vlink-transit-area", schema.Ref(OSPFAreaPath), nil, flap, "Virtual link", "The area the virtual link crosses."),
	},
	Status: []schema.StatusField{
		st("interface", list, "The interfaces the routing daemon made from this row."), st("network-type", anyStr, "The network type in use."),
		st("area", anyStr, "The area the interface is in."), st("state", anyStr, "The interface state, such as DR, BDR, Other, PtP or Down."),
		st("priority", schema.Gauge("count"), "The priority in use."), st("cost", schema.Gauge("count"), "The cost in use."),
		st("ecmp-weight", schema.Gauge("count"), "The equal-cost weight in use."), st("hello-timer", anyStr, "Time left until the next hello is sent."),
		st("poll-timer", anyStr, "Time left until the next poll hello."), st("wait-timer", anyStr, "Time left in the wait before a designated router election."),
		st("dead-timer", anyStr, "Time left before a silent neighbour is declared dead."), st("retransmit-timer", anyStr, "Time left before updates are retransmitted."),
		st("dr-id", anyStr, "The designated router's router id."), st("dr-address", schema.LinkIP, "The designated router's address."),
		st("bdr-id", anyStr, "The backup designated router's router id."), st("bdr-address", schema.LinkIP, "The backup designated router's address."),
		st("matched-devices", list, "The interfaces the row's names and patterns match now."),
	},
	Actions: []schema.Action{{Name: "show-neighbors", Needs: "read", Shows: schema.ShowsTable, ShowsKey: "neighbors", ReadOnly: true, Scope: schema.ScopeRow, Help: "Shows the neighbours on this row's interfaces, as /routing/ospf/neighbor."}},
}

// OSPFAuthKey is an extra OSPF key, for rollover.
var OSPFAuthKey = schema.Object{
	Path: OSPFAuthKeyPath, Title: "OSPF keys", Kind: schema.Collection,
	Help: "Extra OSPF keys beyond an interface's own auth-key, each with its own times, so keys can be changed without dropping adjacencies.",
	Fields: []schema.Field{
		req("interface", schema.Ref(OSPFInterfacePath), flap, general, "The OSPF interface row the key is for."),
		req("key-id", schema.Int(0, 255), flap, general, "The key's id, sent with each packet."),
		req("key", schema.Secret, flap, general, "The key itself. Stored as a secret."),
		f("algorithm", OSPFAuth, nil, flap, general, "The authentication algorithm for this key. The interface's auth when unset."),
		f("generate-from", schema.String(32), nil, flap, "Times", "Send packets with this key from this time, in BIRD's date format."),
		f("generate-to", schema.String(32), nil, flap, "Times", "Stop sending packets with this key at this time."),
		f("accept-from", schema.String(32), nil, flap, "Times", "Accept packets signed with this key from this time."),
		f("accept-to", schema.String(32), nil, flap, "Times", "Stop accepting packets signed with this key at this time."),
	},
}

// OSPFNeighbor is OSPF neighbours, as BIRD has them.
var OSPFNeighbor = schema.Object{
	Path: OSPFNeighborPath, Title: "OSPF neighbours", Kind: schema.Collection, View: true,
	Help: "OSPF neighbours, read from the routing daemon.",
	Status: []schema.StatusField{
		st("instance", anyStr, "The OSPF instance the neighbour belongs to."), st("area", anyStr, "The area of the interface it was found on."),
		st("router-id", anyStr, "The neighbour's router id."), st("priority", schema.Gauge("count"), "The neighbour's designated router priority."),
		{Name: "state", Type: schema.StateWords("down=error,attempt=warning,init=warning,2-way=info,exstart=warning,exchange=warning,loading=warning,full=ok"), Help: "The adjacency state: down, attempt, init, 2-way, exstart, exchange, loading or full. Full means routes are exchanged.", Watchable: true},
		st("position", anyStr, "The neighbour's role on the link: ptp, dr, bdr or other."), st("timeout", anyStr, "Time left before the neighbour is declared dead if it stays silent."),
		st("interface", anyStr, "The interface the neighbour is on."), st("address", schema.LinkIP, "The neighbour's address."),
		st("dr", anyStr, "The designated router the neighbour reports, per link."), st("bdr", anyStr, "The backup designated router the neighbour reports, per link."),
		st("adjacency-since", schema.Time, "When the adjacency came up, from the routing daemon's log. Starts over when BIRD restarts."),
		st("state-changes", schema.Counter("count"), "How many times the neighbour changed state, from the routing daemon's log."),
	},
	Actions: []schema.Action{{Name: "show-lsdb", Needs: "read", Shows: schema.ShowsLines, ShowsKey: "reply", ReadOnly: true, Scope: schema.ScopeRow, Help: "Shows the link state advertisements this neighbour's router originated."}},
}
