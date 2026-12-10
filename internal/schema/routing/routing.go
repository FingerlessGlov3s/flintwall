// Package routing declares what M4 builds of /routing: tables, routes, rules and health
// checks. BGP, OSPF, BFD and route filters arrive at M11, and VRF is nice to have, so their
// fields are here as seams and refused until something can honour them.
package routing

import (
	"time"

	"flintwall.org/flintwall/internal/schema"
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

// watchable are the status fields a trigger's condition can watch (settings/triggers.md).
var watchable = map[string]bool{"state": true, "active": true, "loss": true, "latency": true, "latency-avg": true}

// node marks a field NodeSpecific: on an HA pair it stays on its box and never replicates
// (settings/ha.md, Config sync). Router ids and source addresses are each box's own.
func node(fl schema.Field) schema.Field { fl.NodeSpecific = true; return fl }

func st(name string, t schema.Type, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: t, Help: help, Watchable: watchable[name]}
}

var (
	anyStr  = schema.String(256)
	counter = schema.Int(0, 1<<62)
	list    = schema.List(anyStr, 4096)
	// TableRef is a table: a row of /routing/table, or a built-in one by its name.
	TableRef = schema.Or(schema.Ref("/routing/table"), "main", "local", "default")
	// The kernel's scale for a table id. The row's own check leaves out what it keeps for itself.
	tableID = schema.Or(schema.Int(1, 4294967294), "auto")
	portish = schema.Matching(11, `^[0-9]{1,5}(-[0-9]{1,5})?$`, "must be a port, or a range such as 1000-2000").WithSample("443")
	nameT   = schema.Matching(64, `^[A-Za-z0-9][A-Za-z0-9._-]*$`, "must be a name of letters, digits, dots, dashes and underscores")
	svcList = schema.List(schema.Matching(32, `^[A-Za-z0-9_-]{1,32}$`, "must be a service's name, from /firewall/service-list"), 64)
)

// Table is a named routing table.
var Table = schema.Object{
	Path: "/routing/table", Title: "Routing tables", Kind: schema.Collection, Key: "name", KernelView: true,
	Help:     "Named routing tables, each a kernel table number that never changes. Built-in and managed tables show in the kernel view, read-only.",
	Allocate: []schema.PoolName{schema.PoolTable},
	Fields: []schema.Field{
		req("name", nameT, live, general, "The table's name, used by routes, rules and checks. A rename keeps its number."),
		f("table-id", tableID, "auto", schema.Restart, general, "The kernel table number. auto picks one once and keeps it. Setting a different number moves every route in the table."),
		f("fib", schema.Bool, true, flap, general, "Whether routes reach the kernel. no keeps them in the routing daemon only."),
		f("terminal", schema.Enum("auto", "none", "blackhole", "unreachable", "prohibit"), "auto", live, general, "A last route in the table at the lowest priority there is, so a lookup that finds nothing else ends there instead of falling to the next rule. auto is blackhole when a rule needs it."),
		f("terminal-family", schema.Enum("both", "ipv4", "ipv6"), "both", live, general, "Which families get the terminal route. Narrowing it is refused while a rule of the other family needs it."),
		f("multipath", schema.Bool, false, live, "Routing daemon", "Let BIRD merge equal BGP or OSPF paths into one multipath route in the kernel. Shared by every instance writing to this table."),
		f("multipath-limit", schema.Int(1, 16), 16, live, "Routing daemon", "The most paths merged into one multipath route."),
		f("scan-time", schema.Int(1, 3600).In("s"), 20, live, "Routing daemon", "Seconds between BIRD's rescans of this kernel table."),
		f("netlink-rx-buffer", schema.Size(1<<16, 1<<30), "8M", live, "Routing daemon", "The size of BIRD's netlink receive buffer for this table. An overrun makes BIRD rescan the table, and raises a warning."),
		f("disabled", schema.Bool, false, flap, general, "Withdraws all routes from this table. Rules using it then fail the commit."),
	},
	Status: []schema.StatusField{
		st("id", schema.ID, "The table's number in the kernel."),
		st("used", schema.Bool, "Whether any rule, route or check uses the table."),
		st("referenced-by", list, "The objects that use the table."),
		st("vrf", anyStr, "The VRF that holds the table. None until VRFs exist."),
		st("terminal-installed", anyStr, "Per family, whether the terminal route is in the kernel. no, when one is required, raises an alarm."),
		st("route-count-ipv4", schema.Gauge("count"), "IPv4 routes the kernel has in this table."),
		st("route-count-ipv6", schema.Gauge("count"), "IPv6 routes the kernel has in this table."),
		st("bird-tables", list, "The routing daemon's tables behind this one, if any. None until BGP or OSPF use it."),
	},
	Actions: []schema.Action{{Name: "show-routes", Shows: schema.ShowsLines, ShowsKey: "routes", Needs: "read", ReadOnly: true, Scope: schema.ScopeRow, Help: "Shows every route the kernel has in this table."},
		{Name: "mrt-dump", Scope: schema.ScopeEither, Help: "Dumps BIRD's copy of a table, every family it holds, to an MRT file on the state dataset, for a support bundle or offline tools. Run it on a table, or on no table with the table argument set to main, which has no row.",
			Args: []schema.Field{f("table", schema.Enum("main", "local", "default"), nil, live, general, "A built-in table to dump, when the action is not run on a table. main is the one BGP and OSPF use by default.")}}},
}

// NexthopIDPool is the kernel's scale for a nexthop object's id, which a row may set by hand.
var nexthopID = schema.Or(schema.Int(1, 1<<32-1), "auto")

// Nexthop is a kernel nexthop object: one way to send, or a group of them, that routes name.
var Nexthop = schema.Object{
	Path: "/routing/nexthop", Title: "Nexthops", Kind: schema.Collection, Key: "name",
	Help:     "The kernel's nexthop objects: one gateway, interface or blackhole, or a group of them with weights, that routes point at by name. Changing one changes every route through it at once.",
	Allocate: []schema.PoolName{schema.PoolNexthop},
	Fields: []schema.Field{
		req("name", nameT, live, general, "The name routes and groups use to refer to this nexthop. A rename keeps its number."),
		f("nexthop-id", nexthopID, "auto", schema.Recreate, general, "The kernel's number for it. auto picks one once and keeps it. A different number makes a new object, so every route through it is written again."),
		f("gateway", schema.IP, nil, live, "Single", "Where to send traffic. Must be reachable from an address on the box, or on the link when onlink is on."),
		f("interface", schema.IfName, nil, live, "Single", "Send out of this interface. With no gateway it is an interface nexthop."),
		f("onlink", schema.Bool, false, live, "Single", "Treat the gateway as directly on the link even with no covering prefix. Needs an interface."),
		f("blackhole", schema.Bool, false, live, "Single", "Silently drop what is sent here. Takes no gateway or interface."),
		f("fdb", schema.Bool, false, schema.Recreate, "Single", "Make a nexthop for a bridge's or VXLAN's forwarding entries, not for routes: a gateway only, with no interface. Changing it makes the object again."),
		f("family", schema.Enum("auto", "ipv4", "ipv6"), "auto", schema.Recreate, "Single", "The family of the nexthop. auto is the gateway's family, or IPv4 with no gateway. An IPv6 route can only use an IPv6 nexthop, so an interface or blackhole nexthop for IPv6 needs ipv6. Changing it makes the object again."),
		f("protocol", schema.Or(schema.Int(1, 255), "static"), "static", live, general, "The origin number the kernel records for it. static is 4, as Flintwall's own routes have."),
		f("group", schema.List(schema.Ref("/routing/nexthop"), 256), nil, live, "Group", "Makes this a group: the member nexthops, each one with no group of its own. Nothing else is set on a group."),
		f("weight", schema.List(schema.Int(1, 65535), 256), nil, live, "Group", "A share of traffic per member, in the same order as group. 1 each if unset."),
		f("group-type", schema.Enum("mpath", "resilient"), "mpath", schema.Recreate, "Group", "mpath hashes each flow over the members. resilient keeps a table of buckets, so a change moves only the flows it has to. The kernel cannot turn one into the other, so a change makes the group again."),
		f("buckets", schema.Int(1, 65535), 128, schema.Recreate, "Group", "How many buckets a resilient group has. The kernel cannot change them in place, so a change makes the group again."),
		f("idle-timer", schema.Duration(0, 0xffffffff*10*time.Millisecond), "2m", live, "Group", "A resilient group's bucket can move to another member once it has been idle this long."),
		f("unbalanced-timer", schema.Duration(0, 0xffffffff*10*time.Millisecond), "0s", live, "Group", "A resilient group that stays unbalanced this long moves buckets whether they are idle or not. 0 never forces it."),
		f("hw-stats", schema.Bool, false, live, "Group", "Ask drivers that can to count each member's packets in hardware too."),
		f("disabled", schema.Bool, false, flap, general, "Takes the nexthop out of the kernel, which takes the routes that use it with it."),
	},
	Status: []schema.StatusField{
		st("id", schema.ID, "The kernel's number for it."),
		st("installed", schema.Bool, "Whether the kernel has it, as asked."),
		st("inactive-reason", anyStr, "Why it is not in the kernel: disabled, interface-missing, interface-down, no-carrier, member-missing, gateway-unreachable or apply-error."),
		st("kind", anyStr, "What the kernel has: gateway, interface, blackhole, fdb or group."),
		st("kernel-scope", anyStr, "The scope the kernel gave it."),
		st("kernel-protocol", schema.Gauge("count"), "The origin number the kernel has for it."),
		st("flags", list, "Flags from the kernel: dead, linkdown, onlink, offload or trap."),
		st("members", list, "A group's members as the kernel has them, each with its weight."),
		st("member-packets", list, "Packets sent through each member, from the kernel's group statistics."),
		st("resilient-buckets", schema.Gauge("count"), "A resilient group's buckets, as the kernel has them."),
		st("resilient-idle-timer", anyStr, "The idle timer the kernel has for a resilient group."),
		st("resilient-unbalanced-timer", anyStr, "The unbalanced timer the kernel has for a resilient group."),
		st("unbalanced-time", anyStr, "How long a resilient group has been unbalanced. 0 when it is not."),
		st("hw-stats-used", schema.Bool, "Whether a driver counts this group's packets in hardware."),
		st("used-by", list, "The routes and groups that use it."),
	},
}

var lookupArgs = []schema.Field{
	req("destination", schema.IP, live, general, "The destination address to look up."),
	{Name: "source", Type: schema.IP, Help: "Look up as if the packet came from this source address."},
	{Name: "mark", Type: schema.Int(0, 4294967295), Help: "Look up as if the packet carried this firewall mark."},
	{Name: "interface", Type: schema.IfName, Help: "Look up as if the packet arrived on this interface. Needs a source."},
	{Name: "uid", Type: schema.Int(0, 4294967295), Help: "Look up as if the packet came from a local socket of this user."},
}

// routeFields are a route table's fields, for one family: v6 says IPv6 (A-5217). The table is the destination's
// family: a kernel IPv4 route through an IPv6 next hop (RFC 5549, from BGP) is in /ip/route's view. A static
// route's gateway is still its own family's (E-ROUTE-GW).
func routeFields(v6 bool) []schema.Field {
	fam, word := "ipv4", "IPv4"
	if v6 {
		fam, word = "ipv6", "IPv6"
	}
	var out []schema.Field
	out = append(out,
		req("dst-address", schema.PrefixType{Family: fam}, flap, general, "The destination prefix, an "+word+" one. Editing it removes the route and adds a new one."),
		f("gateway", schema.List(schema.Gateway, 64), nil, live, general, "Where to send: an address, an interface, or address%interface. More than one makes a multipath route. An IPv6 link-local address needs %interface."),
		f("type", schema.Enum("unicast", "blackhole", "unreachable", "prohibit"), "unicast", flap, general, "unicast sends to the gateway; blackhole drops silently, unreachable and prohibit drop with an ICMP error. Any type other than unicast takes no gateway."),
		f("distance", schema.Int(1, 255), 1, flap, general, "The route's preference: the lowest wins. The kernel metric is distance times 1000, so changing it deletes the route and adds it again."),
		f("routing-table", TableRef, "main", flap, general, "The table the route goes in: a name from /routing/table, or main."),
		f("vrf", schema.String(32), nil, flap, general, "The VRF the route belongs to. Anything other than main is refused until VRFs exist."),
		f("ha-role", schema.Enum("any", "active", "standby"), "any", live, general, "On an HA pair, active or standby installs the route on that role's box only, and holds it otherwise. For example a WireGuard route with pref-src set to the shared address, or a standby's default route via a LAN shared address."),
		f("pref-src", PrefSrc, nil, live, general, "The source address for traffic this box originates on the route. A local address, which the route waits for, or interface@pool: that interface's address from that IPv6 pool, followed with no commit."),
		f("scope", schema.Int(0, 255), 30, live, "Recursion", "This route's rank when other routes resolve their gateways through it. Not the kernel's scope."),
		f("target-scope", schema.Int(0, 255), 10, live, "Recursion", "The highest-ranked route that may resolve this route's gateway."),
		f("onlink", schema.Bool, false, live, general, "Treat the gateway as directly attached even with no covering prefix. Needs an interface."),
		f("mtu", schema.Int(68, 65535).In("bytes"), nil, live, "Metrics", "The path MTU for this route, in bytes."),
		f("advmss", schema.Int(64, 65535).In("bytes"), nil, live, "Metrics", "The TCP MSS advertised for connections on this route, in bytes. Local TCP only: forwarded traffic is clamped by the firewall."),
		f("weight", schema.List(schema.Int(1, 256), 64), nil, live, general, "A share of traffic per gateway, for a multipath route, in the same order. 1 each if unset."),
		f("check-gateway", schema.Enum("none", "icmp", "arp", "bfd"), "none", live, "Checks", "Probe the route's gateway, as written, with ICMP every 10 seconds (a recursive route's gateway is probed at its own address, not at the immediate one it resolves to): two failures withdraw the route and one success restores it. arp and bfd are refused: nothing reads them yet."),
		f("check", schema.Ref("/routing/check"), nil, live, "Checks", "A /routing/check that controls the route: while it is down, the route is out of the kernel, whatever its type."),
		f("check-mode", schema.Enum("all", "any"), "all", live, "Checks", "With check and check-gateway both set: all needs both to be up, any needs either."),
		f("if-all-checks-down", schema.Enum("withdraw", "keep"), "withdraw", live, "Checks", "What to do when every check-driven route to this destination in this table has its checks down. withdraw removes them all, which fails closed. keep leaves this one in, for probe targets that fail while the links work."),
		f("flush-on-withdraw", schema.Bool, true, live, "Checks", "When a check withdraws this route, end the connections NATed to the address of the interface it went out by, so they reconnect by the next way out. Connections NATed to an address in a BGP-announced block or routed prefix, which can fail over unchanged, are left. Set here, it overrides the check's own setting."),
	)
	if !v6 {
		out = append(out, f("kernel-scope", schema.Or(schema.Int(0, 255), "auto", "global", "site", "link", "host"), "auto", flap, "Metrics", "The kernel's scope for the route, as a name or number. auto is link with no gateway and global otherwise."))
	}
	out = append(out,
		f("mtu-lock", schema.Bool, false, live, "Metrics", "Stop path MTU discovery changing mtu."),
		f("hoplimit", schema.Int(1, 255), nil, live, "Metrics", "The hop limit or TTL of this box's own packets on the route."),
		f("window", schema.Int(1, 1<<31-1).In("bytes"), nil, live, "Metrics", "The largest TCP window to advertise on the route. Local TCP only."),
		f("cwnd", schema.Int(1, 1<<31-1).In("packets"), nil, live, "Metrics", "A cap on the TCP congestion window. Local TCP only, and takes effect only with a lock, which is not a setting."),
		f("initcwnd", schema.Int(1, 1<<31-1).In("packets"), nil, live, "Metrics", "The initial TCP congestion window, in segments. Local TCP only."),
		f("initrwnd", schema.Int(1, 1<<31-1).In("packets"), nil, live, "Metrics", "The initial TCP receive window, in segments. Local TCP only."),
		f("ssthresh", schema.Int(1, 1<<31-1).In("packets"), nil, live, "Metrics", "The initial TCP slow start threshold. Local TCP only."),
		f("rtt", schema.Duration(time.Millisecond, time.Hour), nil, live, "Metrics", "The initial TCP round-trip time estimate. Local TCP only."),
		f("rttvar", schema.Duration(time.Millisecond, time.Hour), nil, live, "Metrics", "The initial TCP round-trip variance estimate. Local TCP only."),
		f("rto-min", schema.Duration(time.Millisecond, time.Hour), nil, live, "Metrics", "The shortest TCP retransmit timeout. Local TCP only."),
		f("reordering", schema.Int(1, 1<<31-1).In("packets"), nil, live, "Metrics", "How much reordering TCP tolerates before it counts a loss. Local TCP only."),
		f("quickack", schema.Bool, nil, live, "Metrics", "Turn delayed TCP acknowledgements off. Local TCP only."),
		f("congctl", schema.Matching(16, `^[a-z0-9_]+$`, "must be a congestion control name, such as cubic or reno"), nil, live, "Metrics", "The TCP congestion control algorithm, which must be loaded. Local TCP only."),
		f("fastopen-no-cookie", schema.Bool, nil, live, "Metrics", "Allow TCP Fast Open with no cookie. Local TCP only."),
		f("ecn", schema.Bool, nil, live, "Metrics", "Turn ECN for TCP on or off. Local TCP only."),
	)
	if !v6 {
		out = append(out, f("realm", schema.Matching(11, `^[0-9]{1,5}(/[0-9]{1,5})?$`, "must be a realm, or source/destination realms such as 2/5").WithSample("2/5"), nil, live, "Metrics", "The destination realm, or source/destination, for traffic classification."))
	}
	if !v6 {
		out = append(out, f("tos", schema.Int(0, 255), 0, flap, general, "Match only packets with this DS field. Part of the kernel's key for the route. The two ECN bits must be 0."))
	}
	if v6 {
		out = append(out, f("src-address", schema.PrefixType{Family: "ipv6"}, nil, flap, general, "Match only packets from this prefix, for source-specific routing. Part of the kernel's key for the route."))
	}
	if v6 {
		out = append(out, f("route-pref", schema.Enum("low", "medium", "high"), "medium", flap, general, "The RFC 4191 preference, to choose between routes the kernel would otherwise treat alike."))
	}
	if v6 {
		out = append(out, f("expires", schema.Duration(time.Second, (1<<32-1)*time.Second), nil, flap, general, "The kernel removes the route after this long. Flintwall puts it back on its next pass for as long as the row exists."))
	}
	out = append(out,
		f("nexthop-group", schema.Ref("/routing/nexthop"), nil, live, general, "Send by this /routing/nexthop, one or a group, in place of gateway. A change to the nexthop changes the route with no write to it. An IPv6 route needs an IPv6 nexthop, or a group of them."),
		f("disabled", schema.Bool, false, flap, general, "Removes the route from the kernel. It stays in the config."),
	)
	return out
}

// Route4 is IPv4's static routes, and Route6 IPv6's (A-5217): a route is in its destination's family's table.
var (
	Route4 = routeObject("/ip/route", false)
	Route6 = routeObject("/ipv6/route", true)
)

func routeObject(path string, v6 bool) schema.Object {
	word := map[bool]string{false: "IPv4", true: "IPv6"}[v6]
	return schema.Object{
		Path: path, Title: word + " routes", Kind: schema.Collection, KernelView: true,
		Help:   "Static " + word + " routes: print lists these rows, and print kernel lists the kernel's " + word + " routes of every origin (connected, dynamic, managed and external as well). A WireGuard peer's allowed addresses never add a route.",
		Fields: routeFields(v6),
		Status: []schema.StatusField{
			st("origin", anyStr, "What produced the route, from the kernel's protocol number: connected, static, ppp, dhcp, slaac, addon, ospf, bgp, managed, boot (the management port's default the boot set, with management-from=boot) or external."),
			st("dynamic", schema.Bool, "Whether the route was made by something other than a static row."),
			st("active", schema.Bool, "Whether the route is in the kernel and has the lowest metric for its destination."),
			st("installed", schema.Bool, "Whether the route is in the kernel at all. A default route with a higher metric is installed but not active."),
			st("inactive-reason", anyStr, "Why the route is not in the kernel: disabled, interface-missing, interface-down, no-carrier, gateway-unresolved, recursion-limit, pref-src-not-local, pref-src-waiting-for-pool, check-failed, filtered, higher-metric, boot-route (the management port's default the boot set beats it: set management-from=config in /ip/settings) or apply-error."),
			st("table", anyStr, "The name of the table the route is in."),
			st("distance", schema.Gauge("count"), "The distance, worked out from the kernel metric."),
			st("metric", schema.Gauge("count"), "The kernel's metric for the route."),
			st("immediate-gw", anyStr, "The gateway the kernel has for the route: for a row whose route the kernel holds as one with other rows' (the same table, destination and metric), the row's own first gateway."),
			st("immediate-interface", anyStr, "The interface the kernel has for the route: for a row that shares its kernel route with other rows, the interface of the row's own first next hop."),
			st("hop-interfaces", list, "The interface of every next hop, each once, in the kernel's order. For one next hop it is the immediate interface alone. For a row that shares its kernel route with other rows, only the row's own next hops."),
			st("local-address", schema.LinkIP, "The preferred source address the kernel has for the route."),
			st("recursion-chain", list, "The routes used to resolve the gateway, in order."),
			st("kernel-scope", anyStr, "The kernel's scope for the route."),
			st("next-hops", list, "Each next hop, with its weight and flags. For a row that shares its kernel route with other rows, only the row's own next hops; the others are in shared-next-hops."),
			st("shared-next-hops", list, "The other rows' next hops that the kernel holds in the same route as this row's (the same table, destination and metric), so traffic is spread across both, with weight and flags. Empty when the route is the row's alone."),
			st("ecmp", schema.Bool, "Whether the route has more than one next hop: of the row's own, for a row that shares its kernel route with other rows."),
			st("flags", list, "Flags from the kernel: dead, onlink, linkdown or offload."),
			st("check-state", schema.StateWords("up=ok,down=error,unknown=unknown,none=off"), "The state of the controlling check: up, down, unknown while it has not yet answered or failed enough to say, or none when the route has no check."),
			st("check-latency", anyStr, "The controlling check's latest reply time."),
			st("check-detail", anyStr, "Why the controlling check is in its state: with several targets, how many are failing and passing against its down-when and up-when; with one, its last error while it is down."),
			st("flushed-connections", schema.Gauge("count"), "With flush-on-withdraw: how many connections the last withdrawal ended."),
			st("last-flush", anyStr, "With flush-on-withdraw: when the last withdrawal flushed, the addresses it flushed for, and any error."),
			st("flush-state", schema.StateWords("none=off,running=ok,done=ok,failed=error").Detailed(), "With flush-on-withdraw: none, running, running with another queued, done or failed. A flush runs after the commit that withdrew the route, one at a time per route. A withdrawal during a run gets a run of its own after it."),
			st("flush-progress", anyStr, "While a flush runs: how many connections it has looked at out of those to look at, and how many it has ended."),
			st("bird-attributes", anyStr, "For BGP and OSPF routes only: the routing daemon's attributes for the route."),
			st("bgp-peer", anyStr, "For BGP routes only: the peer it came from."),
			st("ospf-metric1", anyStr, "For OSPF routes only: the type 1 external metric."),
			st("ospf-metric2", anyStr, "For OSPF routes only: the type 2 external metric."),
			st("ospf-tag", anyStr, "For OSPF routes only: the route tag."),
			st("ospf-router-id", anyStr, "For OSPF routes only: the router that announced it."),
			st("age", schema.Timespan("s"), "How long the routing daemon has had the route. Only for its routes, as the kernel keeps no such time."),
			st("owner", anyStr, "What produced the route: static for a row of the configuration, or the name of what published it, such as /"+map[bool]string{false: "ip", true: "ipv6"}[v6]+"/dhcp-client eth1 for a lease."),
		},
		Actions: []schema.Action{
			{Name: "lookup", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Asks the kernel which route a packet would use, and which rule picked it.", Args: lookupArgs},
			{Name: "explain", Needs: "read", ReadOnly: true, Scope: schema.ScopeRow, Help: "Explains why a route is not active, with its recursion chain and the candidate routes."},
			{Name: "reapply", Scope: schema.ScopeRow, Help: "Writes this route to the kernel again, and reports the kernel's answer."},
		},
	}
}

// Rule is a policy routing rule.
var Rule = schema.Object{
	Path: "/routing/rule", Title: "Routing rules", Kind: schema.Ordered, KernelView: true,
	Help:       "Ordered policy rules, first match first. The return path's generated rules sit ahead of these, and show read-only in the kernel view.",
	AllocateBy: map[schema.PoolName]string{schema.PoolRoutingMark: "routing-mark"},
	Fields: []schema.Field{
		f("action", schema.EnumType{Values: []string{"lookup", "lookup-only-in-table", "blackhole", "unreachable", "prohibit"}, Aliases: map[string]string{"drop": "blackhole"}}, "lookup", live, general, "What a matching rule does: lookup uses a table and falls through if nothing matches there, lookup-only-in-table never falls through (the table's terminal route ends it), blackhole drops silently, unreachable and prohibit drop with an ICMP error."),
		f("table", TableRef, nil, live, general, "The table to look up. Required for the lookup actions."),
		f("before-vrf", schema.Bool, false, live, general, "Run the rule ahead of the other rules. Always the case when vrf is set."),
		f("family", schema.Enum("auto", "ipv4", "ipv6", "both"), "auto", live, general, "Which family the rule is for. auto follows the addresses, otherwise both. The kernel gets one rule per family."),
		f("src-address", schema.Prefix, nil, live, "Match", "Match packets from this source prefix."),
		f("dst-address", schema.Prefix, nil, live, "Match", "Match packets to this destination prefix."),
		f("interface", schema.IfName, nil, live, "Match", "Match packets arriving on this interface. lo matches only what this box originates. A missing interface leaves the rule detached, not deleted."),
		f("oif", schema.IfName, nil, live, "Match", "Match only packets from local sockets bound to this output interface."),
		f("routing-mark", nameT, nil, live, "Match", "Match this named mark. Its number comes from the identity store, so the firewall and this rule always agree."),
		f("fwmark", schema.Int(0, 0xffffffff), nil, live, "Match", "Match this numeric firewall mark. Not with routing-mark."),
		f("fwmask", schema.Int(0, 0xffffffff), 0xffffffff, live, "Match", "The mask applied to the mark before comparing. Defaults to all bits."),
		f("dst-port", portish, nil, live, "Match", "Match this destination port, or range. Needs ip-protocol."),
		f("src-port", portish, nil, live, "Match", "Match this source port, or range."),
		f("ip-protocol", schema.Or(schema.Int(0, 255), "tcp", "udp", "icmp", "ipv6-icmp", "gre", "esp", "sctp"), nil, live, "Match", "Match this IP protocol, by name or number from 0 to 255."),
		f("dst-service", svcList, nil, live, "Match", "Match services from /firewall/service-list by protocol and destination port: one kernel rule for each, at one preference, kept in step with the service. Not with dst-port, src-port or ip-protocol."),
		f("src-service", svcList, nil, live, "Match", "The same as dst-service, matching the source port."),
		f("uid-range", schema.Matching(21, `^[0-9]{1,10}-[0-9]{1,10}$`, "must be a range of user ids, such as 1000-1999").WithSample("1000-1999"), nil, live, "Match", "Match local sockets of these users, such as 1000-1999."),
		f("tos", schema.Int(0, 255), nil, live, "Match", "Match this DS field. IPv4 takes only the TOS bits."),
		f("suppress-prefixlength", schema.Int(0, 128), nil, live, "Match", "Ignore routes found in the table whose prefix length is this or shorter and carry on to the next rule. 0 on main means main without its default route."),
		f("dscp", schema.Matching(12, `^[0-9]{1,2}(/(0x[0-9a-fA-F]{1,2}|[0-9]{1,2}))?$`, "must be a DSCP of 0 to 63, with an optional mask, such as 46 or 32/0x38").WithSample("46"), nil, live, "Match", "Match this DSCP, with an optional mask. Not with tos."),
		f("flow-label", schema.Matching(24, `^(0x[0-9a-fA-F]{1,5}|[0-9]{1,7})(/(0x[0-9a-fA-F]{1,5}|[0-9]{1,7}))?$`, "must be a flow label, with an optional mask, such as 0x12345 or 0x10000/0xf0000").WithSample("0x12345"), nil, live, "Match", "Match this IPv6 flow label, with an optional mask. IPv6 only."),
		f("suppress-ifgroup", schema.Int(0, 1<<32-2), nil, live, "Match", "Ignore routes found in the table that go out through an interface of this group and carry on to the next rule."),
		f("invert", schema.Bool, false, live, "Match", "Match what does not match the rest of the row."),
		f("realm", schema.Matching(11, `^[0-9]{1,5}(/[0-9]{1,5})?$`, "must be a realm, or source/destination realms such as 2/5").WithSample("2/5"), nil, live, "Match", "Match the realm, or source/destination realms, that the route gave the packet."),
		f("goto", schema.Ref("/routing/rule"), nil, live, general, "Jump to this rule, which must come after this one, instead of looking up a table. Not with a table."),
		f("vrf", schema.String(32), nil, live, general, "The VRF the rule belongs to. Anything other than main is refused until VRFs exist."),
		f("disabled", schema.Bool, false, live, general, "Removes the rule from the kernel. It keeps its preference, so it returns in the same place."),
	},
	Status: []schema.StatusField{
		st("kernel-preference", anyStr, "The preference number the kernel gave the rule, per family."),
		st("table-id", schema.ID, "The number of the table the rule uses, from the identity store."),
		st("fwmark-value", schema.Gauge("count"), "The numeric mark, worked out from a named mark."),
		st("fwmask-value", schema.Gauge("count"), "The numeric mask, worked out from a named mark."),
		st("installed", anyStr, "Whether the kernel has the rule, per family."),
		st("detached", schema.Bool, "The kernel is holding the rule while its interface is missing. Traffic on a missing interface cannot exist, so it matches nothing."),
		st("terminal-state", anyStr, "Whether the terminal route a lookup-only-in-table rule needs is in the table."),
		st("kernel-rule-list", list, "The kernel's whole rule list, including its own and anything added from outside. A listing of more than ten rows leaves it out of each row, which would repeat the whole list in every one: ask one row, or read the kernel's own view of the path."),
		st("invalid-reason", anyStr, "Why the rule cannot be in the kernel."),
	},
	Actions: []schema.Action{
		{Name: "lookup", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Does what /ip/route and /ipv6/route lookup do, and also says which rule matched.", Args: lookupArgs},
	},
}

// Check is a health probe.
// CheckCurrentRouter is the word for a check's gateway or target that follows the router holding the
// IPv6 default learned from advertisements (A-3729).
const CheckCurrentRouter = "current-router"

// CheckMaxTargets is the most targets one check probes (A-5170).
const CheckMaxTargets = 16

// CheckTargetsType is a check's target list. A single value, as a check had before it had a list, is a
// list of one (A-5171).
var CheckTargetsType = schema.ListType{Elem: schema.Or(schema.HostOrIP, CheckCurrentRouter), MinLen: 1, MaxLen: CheckMaxTargets, Unique: true, OneAsList: true}

var checkQuorum = schema.Or(schema.Int(1, CheckMaxTargets), "majority", "all")

var Check = schema.Object{
	Path: "/routing/check", Title: "Health checks", Kind: schema.Collection, Key: "name",
	Help:     "Health probes. A check does not name what depends on it: a route, BGP peer or similar points at the check, and is held out while the check is down.",
	Allocate: []schema.PoolName{schema.PoolTable, schema.PoolRoutingMark},
	Fields: []schema.Field{
		req("name", nameT, live, general, "The name routes and other objects use to refer to this check."),
		f("type", schema.Enum("icmp", "tcp", "dns", "http"), "icmp", live, general, "What to probe with: icmp (ping), tcp (connect), dns (a query) or http. Turn on http-tls for https."),
		req("target", CheckTargetsType, live, general, "The addresses to probe, one or more of one family, each probed on its own by the same path and settings. A host name for dns and http is refused until the box has its own resolver, so a check cannot depend on the route it controls. current-router, on its own, probes the router that holds the IPv6 default advertised to source-interface now (the check is named by ra-default-check of that interface's settings), and moves to the next router when the default does; until a router is heard the check is down."),
		f("down-when", checkQuorum, "majority", live, general, "How many targets must be failing for the check to go down: a number, majority (more than half) or all. With one target every value means one."),
		f("up-when", schema.Or(schema.Int(1, CheckMaxTargets), "majority", "all", "auto"), "auto", live, general, "How many targets must be passing for a down check to come back up: a number, majority, all, or auto, the fewest that rule out down-when (the number of targets less down-when, plus one). Raise it above auto so a set that flaps comes back only once more of it answers."),
		f("port", schema.Int(1, 65535), nil, live, general, "The port to probe: 53 for dns, 80 for http (443 with TLS), required for tcp."),
		f("source-address", schema.Or(schema.IP, "auto"), "auto", live, "Path", "The source address of the probes. auto lets the kernel choose. When set, the probe socket is bound to it."),
		f("source-interface", schema.IfName, nil, live, "Path", "Bind the probe socket to this interface. A missing interface reports the check down."),
		f("gateway", schema.Or(schema.IP, "dhcp", CheckCurrentRouter), nil, live, "Path", "Force the probe out through this gateway using a private route behind a rule at the top of the list, so the probe never depends on the route it controls. dhcp follows the router of the DHCP lease on source-interface, as the lease's default route does; until there is a lease the check has no path, and is down. current-router follows the router that holds the IPv6 default advertised to source-interface now, so a target past that router (such as one beyond the ISP's) is probed by whichever router has the default: it needs ra-default-check on that interface's settings to name this check, and until a router is heard the check is down."),
		f("routing-table", TableRef, "main", live, "Path", "The table the probe's route is looked up in when gateway is unset."),
		f("vrf", schema.String(32), nil, live, "Path", "The VRF to probe in. Anything other than main is refused until VRFs exist."),
		f("interval", schema.Duration(time.Second, 24*time.Hour), "10s", live, "Timing", "Time between probe rounds, varied by up to 10% so checks do not synchronise."),
		f("timeout", schema.Duration(100*time.Millisecond, time.Hour), "1s", live, "Timing", "How long a probe waits for a reply before it counts as a failure."),
		f("fail-threshold", schema.Int(1, 100), 3, live, "Timing", "Failures in a row needed to take the check down."),
		f("recover-threshold", schema.Int(1, 100), 3, live, "Timing", "Successes in a row needed to bring the check back up."),
		f("initial-state", schema.Enum("down", "up"), "down", live, "Timing", "The state before any probe has answered. down keeps dependent routes out until the first success, so traffic does not start on an unproven path after a reboot."),
		f("window", schema.Int(1, 1000).In("count"), 20, live, "Timing", "How many recent samples loss, latency and jitter are worked out over."),
		f("fwmark", schema.Int(1, 1<<32-1), nil, live, "Path", "A firewall mark put on the probes, for the firewall or a rule of your own to act on. Not with gateway or a routing-table, which mark them already."),
		f("dscp", schema.Int(0, 63), 0, live, "Path", "The DSCP value put on the probes, from 0 to 63."),
		f("ttl", schema.Int(1, 255), 64, live, "Path", "The TTL or hop limit of the probes."),
		f("hold-down", schema.Duration(0, 24*time.Hour), "0s", live, "Timing", "Once down, stay down at least this long, so a path that flaps does not take traffic each time it answers."),
		f("packet-count", schema.Int(1, 100), 1, live, "Timing", "Probes sent each interval, each counted as a sample, so loss shows within one interval."),
		f("packet-size", schema.Int(0, 65000).In("bytes"), 56, live, "Timing", "The ICMP payload size, in bytes."),
		f("loss-threshold", schema.Int(0, 100).In("percent"), nil, live, "Thresholds", "Take the check down while loss over the window is above this percentage. Unset ignores loss."),
		f("latency-threshold", schema.Duration(time.Millisecond, time.Hour), nil, live, "Thresholds", "A reply slower than this counts as a failure. Unset ignores latency."),
		f("jitter-threshold", schema.Duration(time.Millisecond, time.Hour), nil, live, "Thresholds", "Take the check down while jitter over the window is above this. Unset ignores jitter."),
		f("packet-interval", schema.Duration(time.Millisecond, time.Minute), "50ms", live, "Timing", "Time between the probes of one round."),
		f("startup-delay", schema.Duration(0, 24*time.Hour), "0s", live, "Timing", "Hold the starting state for this long after the check starts, while samples still count."),
		f("flush-on-withdraw", schema.Bool, true, live, "Routes", "When this check withdraws a route, end the connections NATed to the address of the interface that route went out by, as the route's own flush-on-withdraw does, unless the route sets its own."),
		f("tcp-send", schema.String(1024), nil, live, "TCP", "Bytes to send once the TCP connection is made."),
		f("tcp-expect", schema.String(1024), nil, live, "TCP", "Bytes the reply must contain for the probe to succeed."),
		f("dns-expect", schema.IP, nil, live, "DNS", "An address the answer must contain for the probe to succeed."),
		f("http-tls-ca", schema.String(64), nil, live, "HTTP", "A /system/certificate to check the server's certificate against. Refused for now, as the check does not read it yet: the system store is used."),
		f("dns-name", schema.String(253), nil, live, "DNS", "The name to ask for. The query goes to the target, not the local resolver."),
		f("dns-type", schema.Enum("A", "AAAA", "NS", "MX", "TXT", "SOA"), "A", live, "DNS", "The record type to ask for."),
		f("http-url-path", schema.String(1024), "/", live, "HTTP", "The path to fetch."),
		f("http-host", schema.String(253), nil, live, "HTTP", "The Host header and TLS server name to send. The target when unset."),
		f("http-tls", schema.Bool, false, live, "HTTP", "Use TLS for the http probe, which makes it https."),
		f("http-tls-verify", schema.Bool, true, live, "HTTP", "Check the server's certificate. Off accepts any, which also accepts an impostor."),
		f("http-expect-status", schema.Matching(64, `^[0-9]{3}(-[0-9]{3})?(,[0-9]{3}(-[0-9]{3})?)*$`, "must be a list of statuses and ranges, such as 200-399").WithSample("200-399"), "200-399", live, "HTTP", "The status codes that count as success: numbers and ranges such as 200-399."),
		f("event", schema.Bool, true, live, general, "Emit a routing.check.state event and a log line each time the state changes."),
		f("disabled", schema.Bool, false, live, general, "Stops the probe. Whatever depends on the check stays in its last state, with a warning."),
	},
	Status: []schema.StatusField{
		st("state", schema.StateWords("unknown=unknown,up=ok,down=error"), "unknown, up or down."),
		st("last-change", schema.Time, "When the state last changed."),
		st("last-probe", anyStr, "When the last probe ran, and its result."),
		st("last-error", anyStr, "Why the last probe failed, such as timeout, refused, wrong-status, no-route, blocked-by-firewall, invalid-argument or interface-missing."),
		st("latency", anyStr, "The last reply's time."),
		st("latency-avg", anyStr, "Average reply time over the window."),
		st("latency-min", anyStr, "Shortest reply time over the window."),
		st("latency-max", anyStr, "Longest reply time over the window."),
		st("jitter", anyStr, "Variation in reply time over the window."),
		st("loss", schema.Gauge("percent"), "Percentage of probes lost over the window."),
		st("sent", schema.Counter("count"), "Probes sent since the check last restarted."),
		st("received", schema.Counter("count"), "Replies received since the check last restarted."),
		st("probes-done", schema.Counter("count"), "Probes finished since the check last restarted."),
		st("probes-failed", schema.Counter("count"), "Probes that failed since the check last restarted."),
		st("last-http-status", schema.Gauge("count"), "The status code of the last reply. http checks only."),
		st("consecutive-failures", schema.Counter("count"), "Failures in a row so far."),
		st("consecutive-successes", schema.Counter("count"), "Successes in a row so far."),
		st("drives", list, "Everything that depends on the check, and its state: each route, a DHCP or PPP default among them, by whether the kernel has it, and each BGP peer, HA tracker and shaper by what the check does to it."),
		st("probe-path", anyStr, "The source, interface, gateway and table the probes actually use, and the source addresses their replies are let back to."),
		st("quorum", anyStr, "How many targets are failing and passing, against down-when and up-when, such as 2 of 3 targets failing (down at 2 failing, up at 2 passing)."),
		st("targets", schema.List(CheckTargetStatus, CheckMaxTargets), "Each target: its state, its last probe and error, latency, loss, jitter, failures and successes in a row, probes sent and replies."),
	},
	Actions: []schema.Action{{Name: "probe-now", Scope: schema.ScopeRow, Help: "Runs one probe outside the schedule, and shows the result."}},
}

// Objects returns every /routing object type built so far.
func Objects() []*schema.Object {
	return []*schema.Object{&Table, &Nexthop, &Route4, &Route6, &Rule, &Check, &Bird, &Instance, &Template, &Peer, &AOKey, &Session, &History,
		&OSPFInstance, &OSPFArea, &OSPFInterface, &OSPFAuthKey, &OSPFNeighbor, &BFD, &BFDSession, &Filter, &PrefixList, &CommunityList,
		&ASPathList, &RPKI, &ROA}
}

func init() {
	Table.Validate = validateTable
	Nexthop.Validate = validateNexthop
	Route4.Validate = validateRoute
	Route6.Validate = validateRoute
	Rule.Validate = validateRule
	Check.Validate = validateCheck
}
