package routing

import (
	"time"

	"flintwall.org/flintwall/internal/schema"
)

const (
	gSession = "Session"
	gTimers  = "Timers"
	gBFD     = "BFD"
	gPolicy  = "Policy"
	gLimits  = "Limits"
	gGuard   = "Guard"
	gGR      = "Graceful restart"
	gNH      = "Next hop"
	gCaps    = "Capabilities"
	gTables  = "Tables"
)

var (
	limitAction = schema.Enum("warn", "block", "restart", "disable")
	limitT      = schema.Or(schema.Int(1, 4294967295), "auto", "none")
	nhMode      = schema.Enum("no", "yes", "ibgp", "ebgp")
	ceaseFlags  = schema.Set(schema.Enum("all", "admin-shutdown", "prefix-limit", "peer-deconfigured", "admin-reset", "connection-rejected", "configuration-change", "connection-collision", "out-of-resources"), 9)
	// PeerAddress is a peer's address: an IP, a link-local one with %interface, or peer%<ppp interface>,
	// which takes the far end's link-local address from the PPP session at each connect.
	PeerAddress = schema.Matching(80, `^([0-9A-Fa-f:.]+(%[A-Za-z0-9][A-Za-z0-9._-]{0,14})?|peer%[A-Za-z0-9][A-Za-z0-9._-]{0,14})$`, "must be an address, address%interface, or peer%interface").WithSample("192.0.2.2")
	// LocalAddress is a local address: an IP, auto, an interface's own, or <interface>@<pool> (A-107).
	LocalAddress = schema.Matching(80, `^(auto|[0-9A-Fa-f:.]+|[A-Za-z0-9][A-Za-z0-9._-]{0,14}(@[A-Za-z0-9][A-Za-z0-9._-]*)?)$`, "must be an address, auto, an interface, or interface@pool")
	afList       = schema.Set(schema.Enum("ipv4", "ipv6"), 2)
	redistT      = schema.Set(schema.Enum("connected", "static", "ospf", "bgp", "dhcp", "ppp", "slaac", "addon"), 8)
	communities  = schema.List(CommunityT, 256)
)

// peerSettings are everything a peer sets that a template can also hold (A-353).
func peerSettings() []schema.Field {
	return []schema.Field{
		f("remote-port", schema.Int(1, 65535), 179, flap, gSession, "TCP port to connect to on the peer, and to expect it to call from. Almost always 179."),
		f("remote-as", schema.Or(asn, "internal", "external"), nil, flap, gSession, "The peer's AS number, or internal (the same AS as this box) or external (any other AS). Taken from the template when unset, and required then. Changing it restarts the session."),
		f("local-as", asn, nil, flap, gSession, "The AS number this box presents to this peer. The instance's AS when unset; set it to take part in an AS migration."),
		node(f("local-address", LocalAddress, "auto", flap, gSession, "The source address of the session: an address, or an interface, which is written as its one static address of the peer's family in /ip/address (a pool, interface@pool, is refused: its address changes and the routing daemon's config takes only an address). auto uses the source address the kernel picks for the neighbour, which the core looks up and writes as the session's source address, so the status and the wire agree; it follows an address or route change (the session restarts when it changes) and keeps the applied address while there is no route. Each box of an HA pair keeps its own, so both can use their real address.")),
		f("local-port", schema.Int(1, 65535), 179, flap, gSession, "The TCP port this box listens on for the neighbour's own connections. Connections this box opens leave from a port the system picks, whatever this says. Almost always 179."),
		f("source-interface", schema.IfName, nil, flap, gSession, "The interface the session runs over, needed for a direct session or a link-local peer. The session waits for the interface's address to appear."),
		f("onlink", schema.Bool, false, flap, gSession, "Treat the peer as directly on the link even with no covering prefix on it. Needs source-interface."),
		f("multihop", schema.Enum("auto", "no", "yes"), "auto", flap, gSession, "Whether the peer is more than one hop away. auto is no on eBGP and yes on iBGP; no is a direct session, with the peer on a connected network."),
		f("ttl", schema.Int(1, 255), nil, flap, gSession, "How many router hops a multihop session may cross, counted as links. 64 when unset."),
		f("ttl-security", schema.Bool, false, flap, gSession, "Send with TTL or hop limit 255 and drop anything lower, so only a directly attached peer can reach the session (RFC 5082). Both sides must agree, and the firewall's row for this peer then matches 255 too."),
		f("password", schema.Secret, nil, flap, gSession, "TCP MD5 signature key for the session, which the peer must also use. Stored as a secret."),
		f("authentication", schema.Enum("auto", "none", "md5", "ao"), "auto", flap, gSession, "How the TCP session is signed. auto is md5 when a password is set and none otherwise; ao is TCP-AO, with its keys in /routing/bgp/ao-key."),
		f("passive", schema.Bool, false, flap, gSession, "Only accept connections from the peer and never start one. The other side has to be the active one."),
		f("hold-time", seconds(0, 65535), 180, flap, gTimers, "Seconds without a message from the peer before the session is declared dead. 0 turns keepalives off. The lower of both sides' values is used."),
		f("keepalive-time", seconds(1, 65535), nil, flap, gTimers, "Seconds between keepalive messages. One third of hold-time when unset."),
		f("min-hold-time", seconds(3, 65535), nil, flap, gTimers, "Refuse a session whose negotiated hold time would be lower than this many seconds."),
		f("min-keepalive-time", seconds(1, 65535), nil, flap, gTimers, "Refuse a session whose negotiated keepalive interval would be lower than this many seconds."),
		f("send-hold-time", seconds(0, 65535), nil, flap, gTimers, "Seconds this side waits for the peer to take data before closing the session (RFC 9687). Double the hold time when unset; 0 turns it off."),
		f("startup-hold-time", seconds(0, 65535), 240, flap, gTimers, "The hold time, in seconds, used before the two sides have exchanged OPEN messages and agreed on the real one."),
		f("connect-retry", seconds(1, 65535), 120, flap, gTimers, "Seconds between connection attempts while the session is down. A PPP reconnect starts an attempt at once."),
		f("connect-delay", seconds(1, 65535), 5, flap, gTimers, "Seconds to wait after the session starts before the first connection attempt."),
		f("error-wait-time", schema.Matching(13, `^[0-9]{1,5},[0-9]{1,5}$`, "must be min,max seconds, such as 60,300").WithSample("60,300"), "60,300", flap, gTimers, "min,max in seconds: how long to wait before restarting after an error. The wait doubles with each repeated error, from min up to max."),
		f("error-forget-time", seconds(0, 65535), 300, flap, gTimers, "Seconds without an error after which the earlier errors are forgotten and the wait before restarting goes back to its minimum."),
		f("disable-after-error", schema.Bool, false, flap, gTimers, "Leave the session disabled after an error, until it is reset or enabled by hand. Off, it retries by itself."),
		f("disable-after-cease", ceaseFlags, nil, flap, gTimers, "Leave the session disabled when the peer ends it with a Cease notification for one of these reasons. Empty, it retries by itself."),
		f("check-link", schema.Enum("auto", "yes", "no"), "auto", flap, gSession, "Drop the session as soon as the interface loses carrier. auto is yes for a direct session and no for multihop."),
		f("strict-bind", schema.Bool, false, flap, gSession, "Listen for this peer on its own local address only, in a socket of its own, rather than on every address."),
		f("free-bind", schema.Bool, false, flap, gSession, "Listen even before the local address exists on the box, so a session can come up as soon as the address appears."),
		f("tx-size-warning", schema.Size(1<<20, 1<<31-1), "2M", flap, gSession, "Raise the bgp-tx-queue alarm while the data waiting to be sent to this peer is at or over this size. That is what the routing daemon has queued for the session (its tx-pending) and what the kernel holds in the connection's send queue, where a peer that stopped reading piles up, so it can only be seen up to the box's TCP send buffer (4 MiB unless the kernel's tcp_wmem is raised): a warning above that never fires, so the default is 2M. A growing queue means a stalled peer. The routing daemon itself raises nothing for this. The most the daemon takes is 2147483647."),
		f("use-bfd", schema.Enum("no", "yes", "graceful"), "no", flap, gBFD, "Run BFD to this peer for quick failure detection. graceful keeps the peer's routes, as in a graceful restart, when BFD reports it down; yes drops them."),
		f("bfd-min-rx", durShort, nil, flap, gBFD, "The slowest receive interval this peer's BFD session asks for. Overrides the matching /routing/bfd block; unset takes it from there."),
		f("bfd-min-tx", durShort, nil, flap, gBFD, "The transmit interval of this peer's BFD session once it is up. Overrides the matching /routing/bfd block."),
		f("bfd-idle-tx", durShort, nil, flap, gBFD, "The transmit interval of this peer's BFD session while it is not up. Overrides the matching /routing/bfd block."),
		f("bfd-multiplier", schema.Int(1, 255), nil, flap, gBFD, "How many BFD packets in a row may be missed before this peer's session is declared down. Overrides the matching /routing/bfd block."),
		f("bfd-passive", schema.Bool, nil, flap, gBFD, "Send no BFD packets until the peer sends first. Overrides the matching /routing/bfd block."),
		f("check", schema.Ref("/routing/check"), nil, live, gSession, "A /routing/check that controls the peer: while it is down, the peer is disabled, both live and in the generated config."),
		f("address-families", afList, nil, flap, gPolicy, "Which families this session carries. The family of the remote address when unset; both families run over one session."),
		f("family-mandatory", afList, nil, flap, gPolicy, "Refuse the session if the peer does not offer all of these families."),
		f("routing-table", TableRef, nil, flap, gPolicy, "The table this peer's routes go in and come from. The instance's table when unset."),
		f("in-filter", ChainName, nil, live, gPolicy, "The /routing/filter chain applied to routes received from this peer. Required on eBGP, which otherwise accepts nothing (RFC 8212). A change applies live by reloading filters, with no session reset."),
		f("in-filter-ipv6", ChainName, nil, live, gPolicy, "The import chain for the IPv6 channel, when it differs from in-filter."),
		f("out-filter", ChainName, nil, live, gPolicy, "The /routing/filter chain applied to routes sent to this peer. When unset only the prefixes in network are announced."),
		f("out-filter-ipv6", ChainName, nil, live, gPolicy, "The export chain for the IPv6 channel, when it differs from out-filter."),
		f("network", schema.List(schema.Prefix, 1024), nil, live, gPolicy, "Prefixes to announce to this peer. Each is announced only while a route for it exists, unless network-require-route is off. The default prefix is announced with default-originate, not here."),
		f("network-require-route", schema.Bool, true, live, gPolicy, "Announce a network prefix only while a route for it exists. Off announces it always, which can attract traffic the box cannot deliver."),
		f("network-blackhole", schema.Bool, false, live, gPolicy, "Also install a blackhole route for each network prefix, so the box drops traffic for it that no other route or interface takes, instead of sending it away on the default route."),
		f("default-originate", schema.Enum("never", "if-installed", "always"), "never", live, gPolicy, "Whether to send this peer a default route. never sends none; if-installed sends one while the box has a default route; always sends one regardless."),
		f("redistribute", redistT, nil, live, gPolicy, "Route origins to announce to this peer, ahead of out-filter. Prefer network on an edge router, which announces only what it names."),
		f("next-hop-self", nhMode, "no", flap, gNH, "Set this box as the next hop of routes sent to this peer. yes is for every route, ibgp or ebgp only for routes going to that kind of peer."),
		f("next-hop-keep", nhMode, "no", flap, gNH, "Pass a route's next hop on to this peer unchanged. yes is for every route, ibgp or ebgp only for routes going to that kind of peer."),
		f("next-hop-address", schema.List(schema.IP, 2), nil, flap, gNH, "The next hop to send instead of the default, at most one per family."),
		f("next-hop-prefer", schema.Enum("global", "local"), "global", flap, gNH, "Which IPv6 next hop to install when a route arrives with both a global and a link-local one."),
		f("link-local-next-hop-format", schema.Enum("native", "single", "double"), "native", flap, gNH, "How an IPv6 link-local next hop is encoded when sent: native (follow the session), single or double (one or two addresses). Some peers accept only one form."),
		f("gateway-mode", schema.Enum("auto", "direct", "recursive"), "auto", flap, gNH, "How this session's next hops are resolved. direct uses them as given and needs them on a connected network; recursive resolves them through other routes. auto is direct on a direct session and recursive on multihop."),
		f("igp-table", TableRef, nil, flap, gNH, "The table recursive next hops are resolved in. The channel's own table when unset."),
		f("extended-next-hop", schema.Bool, false, flap, gNH, "Carry IPv4 routes with an IPv6 next hop (RFC 8950), installed in the kernel as a route via an IPv6 gateway. Both sides must support it."),
		f("route-reflector-client", schema.Bool, false, flap, gPolicy, "Treat this iBGP peer as a route reflection client: routes from other peers are reflected to it, and its routes to the others."),
		f("cluster-id", ipv4, nil, flap, gPolicy, "The route reflection cluster this peer belongs to, written as an IPv4 address. The instance's cluster id when unset."),
		f("route-server-client", schema.Bool, false, flap, gPolicy, "Treat this peer as a route server client: its routes are passed on without adding this box's AS to the path."),
		f("confederation-member", schema.Bool, false, flap, gPolicy, "This peer is in another sub-AS of the same confederation."),
		f("add-paths", schema.Enum("no", "rx", "tx", "yes"), "no", flap, gCaps, "Exchange more than one path per prefix (ADD-PATH): rx receives them, tx sends them, yes does both. Both sides must agree."),
		f("require-add-paths", schema.Bool, false, flap, gCaps, "Refuse a session in which ADD-PATH is not negotiated."),
		f("graceful-restart", schema.Enum("no", "aware", "yes"), "aware", flap, gGR, "How graceful restart is handled. aware keeps a restarting peer's routes while it comes back (helper only); yes also lets this box restart gracefully, which needs the kernel protocol's graceful restart, always on."),
		f("graceful-restart-time", seconds(1, 4095), 120, flap, gGR, "Seconds this box announces to the peer as the time it needs to restart."),
		f("require-graceful-restart", schema.Bool, false, flap, gGR, "Refuse a session in which graceful restart is not negotiated."),
		f("min-graceful-restart-time", seconds(0, 4095), nil, flap, gGR, "Keep a restarting peer's routes for at least this many seconds, whatever time the peer asks for."),
		f("max-graceful-restart-time", seconds(0, 4095), 120, flap, gGR, "Keep a restarting peer's routes for at most this many seconds, so a peer cannot make this box hold stale routes longer than you choose."),
		f("long-lived-graceful-restart", schema.Enum("no", "aware", "yes"), "no", flap, gGR, "Keep a dead peer's routes marked stale for much longer than graceful restart allows (RFC 9494). Off by default because the RFC forbids it being on by default; aware only keeps others' routes, yes also announces it."),
		f("long-lived-stale-time", seconds(0, 16777215), 3600, flap, gGR, "Seconds this box announces to the peer as the stale time it can offer for long-lived graceful restart."),
		f("require-long-lived-graceful-restart", schema.Bool, false, flap, gGR, "Refuse a session in which long-lived graceful restart is not negotiated."),
		f("min-long-lived-stale-time", seconds(0, 16777215), nil, flap, gGR, "Keep long-lived stale routes for at least this many seconds, whatever the peer asks."),
		f("max-long-lived-stale-time", seconds(0, 16777215), 0, flap, gGR, "Keep long-lived stale routes for at most this many seconds. 0 means never keep them, whatever the peer asks."),
		f("input-local-pref", u32, nil, live, gPolicy, "Set this LOCAL_PREF on every route received from this peer, after in-filter. A higher value wins best-path selection."),
		f("default-local-pref", u32, 100, flap, gPolicy, "The LOCAL_PREF given to routes that arrive with none, such as from an eBGP peer."),
		f("allow-local-pref", schema.Bool, false, flap, gPolicy, "Accept the LOCAL_PREF a peer sends on eBGP, which is normally ignored."),
		f("output-med", u32, nil, live, gPolicy, "Set this MED on every route sent to this peer. A lower value is preferred by the peer."),
		f("default-med", u32, 0, flap, gPolicy, "The MED given to routes that arrive with none."),
		f("allow-med", schema.Bool, false, flap, gPolicy, "Pass a MED received from one AS on to another AS, which is normally not done."),
		f("output-prepend", schema.Int(0, 16), 0, live, gPolicy, "Add this box's AS to the path of every route sent, this many extra times, to make a backup path less preferred."),
		f("output-communities", communities, nil, live, gPolicy, "Standard communities added to every route sent to this peer."),
		f("output-large-communities", schema.List(LargeCommunityT, 256), nil, live, gPolicy, "Large communities added to every route sent to this peer."),
		f("output-ext-communities", schema.List(ExtCommunityT, 256), nil, live, gPolicy, "Extended communities added to every route sent to this peer."),
		f("remove-private-as", schema.Bool, false, live, gPolicy, "Take private AS numbers out of the path of routes sent to this peer."),
		f("as-override", schema.Bool, false, live, gPolicy, "Replace the peer's own AS number in the path of routes sent to it with this box's, so a customer using the same AS at two sites accepts them. Each copy is replaced where it stands, so the path keeps its length and its origin. A route whose path holds the peer's AS together with an AS set or a confederation segment is not sent to the peer, since the path can't be rebuilt with those kept; the peer would refuse it anyway with its own AS in the path."),
		f("input-limit", schema.Int(1, 4294967295), nil, flap, gLimits, "The most routes accepted from this peer after in-filter, per family. Past it, input-limit-action runs."),
		f("input-limit-action", limitAction, "disable", flap, gLimits, "What happens past the limit: warn logs only, block drops new routes, restart restarts the session and retries, disable disables the session until cleared."),
		f("receive-limit", limitT, "auto", flap, gLimits, "The most IPv4 routes received from this peer, counting filtered ones. auto is 1,000 for a peer whose chain takes only defaults or named prefixes and 1,200,000 otherwise; none sets no limit and raises a warning."),
		f("receive-limit-ipv6", limitT, "auto", flap, gLimits, "The same limit on IPv6. auto is 1,000 or 300,000."),
		f("receive-limit-action", limitAction, "disable", flap, gLimits, "What happens past the limit: warn logs only, block drops new routes, restart restarts the session and retries, disable disables the session until cleared."),
		f("export-limit", schema.Int(1, 4294967295), nil, flap, gLimits, "The most routes sent to this peer. Marked experimental in BIRD."),
		f("export-limit-action", limitAction, "disable", flap, gLimits, "What happens past the limit: warn logs only, block stops sending new routes, restart restarts the session and retries, disable disables the session until cleared."),
		f("limit-warning", schema.Int(1, 100).In("percent"), 80, live, gLimits, "Raise an alarm when a limit reaches this percentage of its value, before the limit acts."),
		f("limit-restart-after", schema.Duration(0, 24*time.Hour), "15m", live, gLimits, "A peer disabled by a limit is enabled again after this long. 0 leaves it disabled until clear-limit is run."),
		f("role", schema.Enum("none", "provider", "rs-server", "rs-client", "customer", "peer"), "none", flap, gPolicy, "This peer's BGP role (RFC 9234), which also turns on the only-to-customer route leak protection. eBGP only; none uses no role."),
		f("require-role", schema.Bool, false, flap, gPolicy, "Refuse a peer that does not send a role."),
		f("allow-as-in", schema.Or(schema.Int(0, 255), "any"), 0, flap, gPolicy, "Accept routes whose path already contains this box's AS up to this many times. any turns the loop check off, which can create routing loops."),
		f("allow-as-sets", schema.Bool, false, flap, gPolicy, "Accept paths with an AS_SET, which is deprecated. Otherwise such routes are treated as withdrawn."),
		f("enforce-first-as", schema.Bool, true, flap, gPolicy, "Require the first AS in a received path to be the peer's own. Turn off for a route server, which does not add its AS."),
		f("extended-messages", schema.Bool, false, flap, gCaps, "Offer BGP messages longer than 4096 bytes (RFC 8654). Both sides must support it."),
		f("require-extended-messages", schema.Bool, false, flap, gCaps, "Refuse a session in which extended messages are not negotiated."),
		f("route-refresh", schema.Bool, true, flap, gCaps, "Offer route refresh, so the peer can ask this box to resend its routes."),
		f("enhanced-route-refresh", schema.Bool, true, flap, gCaps, "Offer enhanced route refresh, which marks the start and end of a resend."),
		f("enable-as4", schema.Bool, true, flap, gCaps, "Use four-octet AS numbers. Turn off only for a peer that cannot."),
		f("capabilities", schema.Bool, true, flap, gCaps, "Send capabilities in the OPEN message at all. If the peer rejects them the session falls back to none."),
		f("interpret-communities", schema.Bool, true, flap, gCaps, "Act on well-known communities such as no-export and no-advertise. Off ignores them."),
		f("advertise-hostname", schema.Bool, false, flap, gCaps, "Send the /routing/bird hostname to the peer. Raises a warning on eBGP, where it leaks the name."),
		f("keep-filtered", schema.Bool, true, flap, gTables, "Keep routes the import chain rejected, so they can be counted and viewed. Uses memory."),
		f("import-table", schema.Bool, true, flap, gTables, "Keep every received route before the import chain (Adj-RIB-In), so a chain change needs no refresh from the peer. Uses memory."),
		f("export-table", schema.Bool, true, flap, gTables, "Keep the routes as sent (Adj-RIB-Out), so what was announced can be inspected. Uses memory."),
		f("guard", schema.Bool, true, flap, gGuard, "Apply the generated inbound checks on eBGP before in-filter: bogon and length checks, own prefixes, private AS and own communities (RFC 7454). Off raises a warning."),
		f("guard-special-purpose", schema.Bool, true, live, gGuard, "Drop prefixes from the IANA special-purpose registries."),
		f("max-prefix-length", schema.Int(8, 32), 24, live, gGuard, "Drop IPv4 prefixes longer than this."),
		f("max-prefix-length-ipv6", schema.Int(16, 128), 48, live, gGuard, "Drop IPv6 prefixes longer than this."),
		f("guard-own-prefixes", schema.Bool, true, live, gGuard, "Drop routes for the prefixes in network that the peer sends back."),
		f("guard-private-as", schema.Enum("auto", "yes", "no"), "auto", live, gGuard, "Drop paths containing private AS numbers. auto is yes unless role is customer or rs-client."),
		f("scrub-own-communities", schema.Enum("auto", "yes", "no"), "auto", live, gGuard, "Remove received communities, standard and large, that have this box's AS in the first part, so a peer cannot set them. auto is yes unless role is customer or rs-client, whose own communities are how they ask for something."),
		f("keep-own-communities", communities, nil, live, gGuard, "Standard communities with this box's AS that are kept despite scrub-own-communities, for signalling."),
		f("keep-own-large-communities", schema.List(LargeCommunityT, 256), nil, live, gGuard, "Large communities with this box's AS as the first part that are kept despite scrub-own-communities, for signalling. Each is written in full, as a:b:c."),
		f("honour-graceful-shutdown", schema.Bool, true, live, gGuard, "Give paths carrying the GRACEFUL_SHUTDOWN community LOCAL_PREF 0, so traffic moves away before the peer goes down (RFC 8326)."),
		f("accept-blackhole", schema.Bool, false, live, gGuard, "Install routes carrying the BLACKHOLE community as blackhole routes (RFC 7999), only inside what the peer may announce, and with NO_EXPORT."),
		f("blackhole-communities", communities, nil, live, gPolicy, "Communities to announce a blackhole with. A blackhole /ip/route or /ipv6/route inside a network prefix, or longer, is announced to this peer with these and NO_EXPORT, and to no other peer."),
		f("rov", schema.Enum("auto", "yes", "no"), "auto", live, gGuard, "Reject routes that RPKI marks invalid, whether or not guard is on. auto follows /routing/bird rov on eBGP and is no on iBGP; yes turns it on for an iBGP peer too."),
		f("debug", debugT, nil, live, gSession, "What the routing daemon logs for this peer, in addition to the defaults."),
	}
}

// Instance is a BGP identity.
var Instance = schema.Object{
	Path: BGPInstancePath, Title: "BGP instances", Kind: schema.Collection, Key: "name",
	Help: "A BGP identity: the AS, router id, table and best path options its peers share.",
	Fields: []schema.Field{
		req("name", nameT, live, general, "The name peers and templates use to refer to this instance."),
		req("as", asn, flap, general, "This box's AS number. Changing it restarts every peer of the instance."),
		node(f("router-id", schema.Or(ipv4, "auto"), "auto", flap, general, "The BGP identifier, an IPv4 address. auto uses /routing/bird's. Each box of an HA pair keeps its own.")),
		f("ha-router-id", ipv4, nil, flap, general, "On an HA pair, the router id used by this instance's active-only peers on whichever box is active, so neighbours see one BGP identifier across a failover. Shared by the pair, never either box's own. Unset, each box uses its own."),
		vrfField(schema.Restart),
		f("routing-table", TableRef, "main", flap, general, "The table this instance's routes go in and come from. Individual peers may choose their own."),
		f("cluster-id", ipv4, nil, flap, "Reflection", "The route reflection cluster id, an IPv4 address. The router id when unset."),
		f("confederation", asn, nil, flap, "Reflection", "The AS number of the whole confederation, when this AS is one sub-AS of it."),
		f("distance-external", schema.Int(1, 255), 20, flap, "Selection", "The administrative distance of eBGP routes. Lower wins against other protocols' routes for the same prefix."),
		f("distance-internal", schema.Int(1, 255), 200, flap, "Selection", "The administrative distance of iBGP routes. Lower wins against other protocols' routes for the same prefix."),
		f("ignore-as-path-len", schema.Bool, false, flap, "Selection", "Leave AS path length out of best-path selection."),
		f("med-metric", schema.Bool, false, flap, "Selection", "Compare MED between routes from different neighbouring ASes, which is normally only done within one."),
		f("deterministic-med", schema.Bool, false, flap, "Selection", "Group routes by neighbouring AS before comparing MED, so the choice does not depend on arrival order."),
		f("igp-metric", schema.Bool, true, flap, "Selection", "Use the IGP metric to the next hop in best-path selection."),
		f("prefer-older", schema.Bool, false, flap, "Selection", "Among otherwise equal eBGP routes, prefer the oldest, which keeps a stable route instead of the lowest router id."),
	},
	Status: []schema.StatusField{
		st("router-id-actual", anyStr, "The router id the routing daemon is using."),
		st("peer-count", schema.Gauge("count"), "Peers configured on this instance."),
		st("established-count", schema.Gauge("count"), "Peers of this instance with an established session. Left out when it could not be read."),
		st("routes-ipv4", schema.Gauge("count"), "IPv4 routes in the instance's table."),
		st("routes-ipv6", schema.Gauge("count"), "IPv6 routes in the instance's table."),
	},
	Actions: []schema.Action{
		{Name: "show-config", Needs: "read", Shows: schema.ShowsLines, ShowsKey: "config", ReadOnly: true, Scope: schema.ScopeRow, Help: "Shows this instance's generated routing daemon config, with secrets masked."},
	},
}

// Template holds peer settings that peers inherit (A-353).
var Template = schema.Object{
	Path: BGPTemplatePath, Title: "BGP templates", Kind: schema.Collection, Key: "name",
	Help: "Peer settings shared by the peers that name it. A peer's own value wins, and every inherited value shows where it came from. Compiled to a BIRD template.",
	Fields: append([]schema.Field{
		req("name", nameT, live, general, "The name peers use to refer to this template."),
		f("instance", schema.Ref(BGPInstancePath), nil, flap, general, "The BGP instance used by peers that name this template and no instance of their own."),
	}, templateSettings()...),
	Status: []schema.StatusField{
		st("used-by", list, "The peers that name this template."),
		st("bird-name", anyStr, "The routing daemon's name for this template."),
	},
}

// templateSettings are the peer's settings with nothing required and no defaults: unset in a
// template means the peer's own default.
func templateSettings() []schema.Field {
	out := peerSettings()
	for i := range out {
		out[i].Default = nil
		out[i].Required = false
	}
	return out
}

// / keepDefaults marks a peer's settings so that one set to its default stays set: the template it names
// may hold another value, and the peer's own wins (BGP-REQROUTE-1).
func keepDefaults(fs []schema.Field) []schema.Field {
	for i := range fs {
		fs[i].KeepDefault = true
	}
	return fs
}

// Peer is one BGP neighbour.
var Peer = schema.Object{
	Path: BGPPeerPath, Title: "BGP peers", Kind: schema.Collection, Key: "name",
	Help: "One BGP neighbour: its session, policy and limits. Live state is in /routing/bgp/session.",
	Fields: append([]schema.Field{
		req("name", nameT, live, general, "A name for the peer."),
		f("instance", schema.Ref(BGPInstancePath), nil, schema.Restart, general, "The BGP instance (AS and router id) this peer belongs to. Taken from the template when unset, and required then. Changing it restarts the peer."),
		f("template", schema.Ref(BGPTemplatePath), nil, flap, general, "A /routing/bgp/template whose settings this peer inherits for anything it does not set itself."),
		req("remote-address", PeerAddress, schema.Restart, gSession, "The peer's address: an IP, fe80::1%eth0 for a link-local one, or peer%ppp0 for the far end's link-local address on a PPP session, taken at each connect. Changing it restarts the peer."),
	}, keepDefaults(peerSettings())...),
	Status: []schema.StatusField{
		st("session", anyStr, "The peer's live state, in /routing/bgp/session."),
		st("compiled-filter-names", list, "The routing daemon functions this peer's channels call as import and export filters."),
		st("resolved-interface", anyStr, "The interface the session actually uses, or waiting while it does not exist yet."),
		st("resolved-remote-address", anyStr, "The address that a peer%interface remote address stands for right now."),
		st("effective-receive-limit", list, "The receive limit in force for each family, and where it came from (set here, inherited, or worked out by auto)."),
		st("inherited", list, "Each setting taken from the template, with its value. A user who may not read the template sees the names only."),
		st("bird-name", anyStr, "The routing daemon's name for this peer's protocol, as used in its logs."),
	},
	Actions: []schema.Action{
		{Name: "enable", Scope: schema.ScopeRow, Help: "Enables the session now. A down health check still keeps it disabled."},
		{Name: "disable", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Disables the session until it is enabled again or the next commit.", Args: []schema.Field{{Name: "message", Type: schema.String(255), Help: "Text sent to the peer in the Cease notification (RFC 9003)."}}},
		{Name: "show-config", Needs: "read", Shows: schema.ShowsLines, ShowsKey: "config", ReadOnly: true, Scope: schema.ScopeRow, Help: "Shows this peer's generated routing daemon config, with secrets masked."},
	},
}

// AOKey is one TCP-AO key of a peer.
var AOKey = schema.Object{
	Path: BGPAOKeyPath, Title: "BGP TCP-AO keys", Kind: schema.Collection,
	Help: "TCP-AO keys for a peer with authentication=ao. Adding or deprecating a key reconfigures without a flap. To roll over, add the new key, then deprecate the old one on both sides.",
	Fields: []schema.Field{
		req("peer", schema.Ref(BGPPeerPath), flap, general, "The BGP peer these keys protect, which must have authentication=ao."),
		f("key-id", schema.Int(0, 255), nil, live, general, "The key's id, used for both sending and receiving. Instead of this, set send-id and recv-id when they differ."),
		f("send-id", schema.Int(0, 255), nil, live, general, "The id this side puts on packets it sends. Use with recv-id instead of key-id."),
		f("recv-id", schema.Int(0, 255), nil, live, general, "The id this side expects on packets it receives. Use with send-id instead of key-id."),
		req("secret", schema.Secret, live, general, "The shared key. Stored as a secret."),
		f("algorithm", schema.Enum("hmac-md5", "hmac-sha1", "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512", "cmac-aes128"), "hmac-sha1", live, general, "The MAC algorithm, which the peer must also use for this key."),
		f("preferred", schema.Bool, false, live, general, "Send with this key. Only one key of a peer should be preferred."),
		f("deprecated", schema.Bool, false, live, general, "Keep accepting packets signed with this key but never send with it, as a step before removing it."),
	},
	Status: []schema.StatusField{
		st("current", schema.Bool, "The routing daemon is sending with this key now."),
		st("rnext", schema.Bool, "The peer has asked this side to send with this key next."),
	},
}

var routeArgs = []schema.Field{
	{Name: "peer", Type: schema.String(64), Help: "The peer's name."},
	{Name: "view", Type: schema.Enum("received", "accepted", "filtered", "candidates-out", "advertised", "rejected-out", "sent"), Default: "accepted", Help: "Where in the path to look: received, accepted or filtered on import, or candidates-out, advertised, rejected-out or sent on export."},
	{Name: "family", Type: schema.Enum("ipv4", "ipv6"), Help: "Only this family."},
	{Name: "prefix", Type: schema.Prefix, Help: "Only this prefix and longer ones inside it."},
	{Name: "limit", Type: schema.Int(1, 100000), Default: 1000, Help: "Show at most this many routes."},
	{Name: "after", Type: schema.Prefix, Help: "Continue after this prefix, as the reply's next-after gives it, to page through a long list. An error if no route for it is found."},
}

// Session is the live state of each peer.
var Session = schema.Object{
	Path: BGPSessionPath, Title: "BGP sessions", Kind: schema.Collection, View: true,
	Help: "Each peer's live state, read from the routing daemon's control socket and the kernel's socket counters.",
	Status: []schema.StatusField{
		st("name", anyStr, "The peer's name."),
		{Name: "state", Type: schema.StateWords("Idle=ok,Connect=info,Active=ok,OpenSent=info,OpenConfirm=info,Established=ok,Close=info,unknown=unknown"), Help: "The BGP session state: Idle, Connect, Active, OpenSent, OpenConfirm, Established or Close. Only Established carries routes.", Watchable: true},
		st("protocol-state", schema.StateWords("up=ok,down=error,start=info,stop=off,flush=info,unknown=unknown").Detailed(), "The routing daemon's protocol state: up, down, start or stop, with its own extra information."),
		st("uptime", schema.Timespan("s"), "How long the session has been Established. Left out while it is not."),
		st("last-started", schema.Time, "When the session was last started."),
		st("last-stopped", schema.Time, "When the session last stopped."),
		st("last-error", schema.FromNetwork(anyStr), "The routing daemon's full text for the last error."),
		st("last-error-class", anyStr, "The kind of the last error: Error, Socket, Received, BGP Error or Automatic shutdown."),
		st("last-notification-received", schema.FromNetwork(anyStr), "The last NOTIFICATION from the peer: code and subcode by name, with any shutdown message."),
		st("last-notification-sent", anyStr, "The last NOTIFICATION this box sent: code and subcode by name."),
		st("notification-history", list, "Every notification sent or received, from the routing daemon's log."),
		st("neighbor-address", anyStr, "The peer's address, as the routing daemon has it."),
		st("neighbor-as", schema.ID, "The peer's AS number."),
		st("local-as", schema.ID, "The AS number this box uses for the session."),
		st("neighbor-id", anyStr, "The peer's router id."),
		st("source-address", schema.LinkIP, "The local address the session uses."),
		st("session-flags", list, "Properties of the session: external, internal, multihop, route-reflector and AS4."),
		st("local-capabilities", list, "The capabilities this side offered."),
		st("neighbor-capabilities", schema.FromNetwork(list), "The capabilities the peer offered."),
		st("negotiated-role", anyStr, "The BGP role agreed with the peer (RFC 9234)."),
		st("hold-time", schema.Timespan("s"), "The negotiated hold time, in seconds."),
		st("hold-timer-remaining", schema.Timespan("s"), "Time left before the hold timer expires and the session drops."),
		st("keepalive-time", schema.Timespan("s"), "The negotiated keepalive interval, in seconds."),
		st("keepalive-timer-remaining", schema.Timespan("s"), "Time left until the next keepalive is sent."),
		st("send-hold-timer", anyStr, "Time left on the send hold timer, which drops a session the peer is not reading."),
		st("tx-pending", schema.Gauge("bytes"), "Bytes waiting to be sent to the peer. A growing value means a stalled peer."),
		st("error-wait-timer", anyStr, "Time left of the wait after an error before the session restarts."),
		st("connect-delay-timer", anyStr, "Time left of the delay before the first connection attempt."),
		st("restart-timer", anyStr, "Time left before the session is restarted automatically."),
		st("neighbor-graceful-restart", anyStr, "Whether the peer is restarting, so its routes are held as stale."),
		st("ll-stale-timer", anyStr, "Time left of the long-lived stale period for the peer's routes."),
		st("tcp-ao-state", anyStr, "The TCP-AO keys in use: the current key and the one the peer wants next."),
		st("channel-state", list, "The state of each family's channel."),
		st("import-state", list, "The import state of each family."),
		st("export-state", list, "The export state of each family."),
		st("channel-table", list, "The table each family's channel uses."),
		st("channel-preference", list, "The route preference each family's channel gives its routes."),
		st("input-filter-name", list, "The import filter function each family uses."),
		st("output-filter-name", list, "The export filter function each family uses."),
		st("limits", list, "Each limit, its action, and whether it was hit."),
		st("prefixes-received", list, "Routes received, per family, from the import table."),
		{Name: "prefixes-accepted", Type: list, Help: "Routes accepted by the import chain, per family.", Watchable: true},
		st("prefixes-filtered", list, "Routes rejected by the import chain, per family."),
		st("prefixes-advertised", list, "Routes sent to the peer, per family."),
		st("prefixes-preferred", list, "Routes from this peer that won best-path selection, per family."),
		st("route-change-stats", list, "How many routes were imported, filtered, exported and withdrawn, per family."),
		st("updates-in", schema.Gauge("count"), "Route changes received. Not the count of UPDATE messages."),
		st("updates-out", schema.Gauge("count"), "Route changes sent."),
		st("bytes-in", schema.Counter("bytes"), "Bytes received on the session's TCP socket."),
		st("bytes-out", schema.Counter("bytes"), "Bytes sent on the session's TCP socket."),
		st("segments-in", schema.Gauge("count"), "TCP segments received on the session's socket."),
		st("segments-out", schema.Gauge("count"), "TCP segments sent on the session's socket."),
		st("established-transitions", schema.Counter("count"), "How many times the session has become Established, counted from the routing daemon's log so a fast flap is not missed."),
		st("bfd-state", schema.StateWords("Up=ok,Down=error,Init=off,AdminDown=off,none=off,unknown=unknown"), "The state of the BFD session serving this peer: Up, Down, Init or AdminDown, none when no session serves it, unknown when the sessions could not be read."),
		{Name: "limit-hit", Type: schema.Bool, Help: "A limit has acted, and neither clear-limit nor limit-restart-after has undone it yet.", Watchable: true},
	},
	Actions: []schema.Action{
		{Name: "show-routes", Needs: "read", Shows: schema.ShowsTable, ShowsKey: "routes", ReadOnly: true, Scope: schema.ScopeObject, Help: "Lists a peer's routes, at a chosen point in the path, as the route inspector.", Args: routeArgs},
		{Name: "reset", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Restarts the session, which drops its routes until it is Established again.", Args: []schema.Field{{Name: "message", Type: schema.String(255), Help: "Text sent in the Cease notification and kept in the audit log."}}},
		{Name: "refresh-in", Scope: schema.ScopeRow, Help: "Asks the peer to send all its routes again, without resetting the session."},
		{Name: "resend-out", Scope: schema.ScopeRow, Help: "Sends this side's routes to the peer again."},
		{Name: "reload-filters", Scope: schema.ScopeRow, Help: "Runs the import or export chains again over the routes already held, without asking the peer.", Args: []schema.Field{{Name: "direction", Type: schema.Enum("in", "out", "both"), Default: "both", Help: "Which chain to run again: in, out or both."}}},
		{Name: "clear-limit", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Enables a peer that a limit disabled or stopped."},
		{Name: "stop", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Disables the session until it is reset or the next commit.", Args: []schema.Field{{Name: "message", Type: schema.String(255), Help: "Text sent to the peer in the Cease notification."}}},
		{Name: "lookup", Needs: "read", Shows: schema.ShowsTable, ShowsKey: "routes", ReadOnly: true, Scope: schema.ScopeObject, Help: "Lists every candidate route for an address or prefix, from every peer, with its attributes.", Args: []schema.Field{
			{Name: "address", Type: schema.PrefixType{AllowHost: true, AllowBare: true}, Required: true, Help: "The address or prefix to look up."},
			{Name: "limit", Type: schema.Int(1, 10000), Default: 100, Help: "Show at most this many candidates."},
		}},
	},
}

// History is one row per established period of a session.
var History = schema.Object{
	Path: BGPHistoryPath, Title: "BGP session history", Kind: schema.Collection, View: true,
	Help: "One row per period in which a session was established, kept on the state dataset so it survives a reboot.",
	Status: []schema.StatusField{
		st("peer", anyStr, "The peer's name."),
		st("start", anyStr, "When the session became established."),
		st("end", anyStr, "When the session ended. Empty while it is still up."),
		st("duration", schema.Timespan("s"), "How long the session lasted."),
		st("end-reason", anyStr, "What ended the session."),
		st("notification-code", anyStr, "The code of the notification that ended it, by name."),
		st("notification-subcode", anyStr, "The subcode of the notification that ended it, by name."),
		st("shutdown-message", schema.FromNetwork(anyStr), "The text sent with a shutdown notification (RFC 9003), if any."),
		st("down-before", anyStr, "How long the session was down before this period began."),
	},
}
