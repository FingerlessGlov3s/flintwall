---
title: "BGP peers"
description: "One BGP neighbour: its session, policy and limits."
object: "/routing/bgp/peer"
generated: true
---

Path: `/routing/bgp/peer`

One BGP neighbour: its session, policy and limits. Live state is in /routing/bgp/session.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 64 characters |  | live | **required** A name for the peer. |
| `instance` | reference to `/routing/bgp/instance` |  | restart | The BGP instance (AS and router id) this peer belongs to. Taken from the template when unset, and required then. Changing it restarts the peer. |
| `template` | reference to `/routing/bgp/template` |  | flap | A /routing/bgp/template whose settings this peer inherits for anything it does not set itself. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Session {#group-session}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `remote-address` | text, up to 80 characters |  | restart | **required** The peer's address: an IP, fe80::1%eth0 for a link-local one, or peer%ppp0 for the far end's link-local address on a PPP session, taken at each connect. Changing it restarts the peer. |
| `remote-port` | int, 1 to 65535 | `179` | flap | TCP port to connect to on the peer, and to expect it to call from. Almost always 179. |
| `remote-as` | int, 1 to 4294967295, or one of internal, external |  | flap | The peer's AS number, or internal (the same AS as this box) or external (any other AS). Taken from the template when unset, and required then. Changing it restarts the session. |
| `local-as` | int, 1 to 4294967295 |  | flap | The AS number this box presents to this peer. The instance's AS when unset; set it to take part in an AS migration. |
| `local-address` | text, up to 80 characters | `auto` | flap | The source address of the session: an address, or an interface, which is written as its one static address of the peer's family in /ip/address (a pool, interface@pool, is refused: its address changes and the routing daemon's config takes only an address). auto uses the source address the kernel picks for the neighbour, which the core looks up and writes as the session's source address, so the status and the wire agree; it follows an address or route change (the session restarts when it changes) and keeps the applied address while there is no route. Each box of an HA pair keeps its own, so both can use their real address. Stays on this box and isn't sent to an HA peer. |
| `local-port` | int, 1 to 65535 | `179` | flap | The TCP port this box listens on for the neighbour's own connections. Connections this box opens leave from a port the system picks, whatever this says. Almost always 179. |
| `source-interface` | text, up to 15 characters |  | flap | The interface the session runs over, needed for a direct session or a link-local peer. The session waits for the interface's address to appear. |
| `onlink` | yes or no | `false` | flap | Treat the peer as directly on the link even with no covering prefix on it. Needs source-interface. |
| `multihop` | one of auto, no, yes | `auto` | flap | Whether the peer is more than one hop away. auto is no on eBGP and yes on iBGP; no is a direct session, with the peer on a connected network. |
| `ttl` | int, 1 to 255 |  | flap | How many router hops a multihop session may cross, counted as links. 64 when unset. |
| `ttl-security` | yes or no | `false` | flap | Send with TTL or hop limit 255 and drop anything lower, so only a directly attached peer can reach the session (RFC 5082). Both sides must agree, and the firewall's row for this peer then matches 255 too. |
| `password` | secret |  | flap | TCP MD5 signature key for the session, which the peer must also use. Stored as a secret. A secret: shown as a reference, never as its value. |
| `authentication` | one of auto, none, md5, ao | `auto` | flap | How the TCP session is signed. auto is md5 when a password is set and none otherwise; ao is TCP-AO, with its keys in /routing/bgp/ao-key. |
| `passive` | yes or no | `false` | flap | Only accept connections from the peer and never start one. The other side has to be the active one. |
| `check-link` | one of auto, yes, no | `auto` | flap | Drop the session as soon as the interface loses carrier. auto is yes for a direct session and no for multihop. |
| `strict-bind` | yes or no | `false` | flap | Listen for this peer on its own local address only, in a socket of its own, rather than on every address. |
| `free-bind` | yes or no | `false` | flap | Listen even before the local address exists on the box, so a session can come up as soon as the address appears. |
| `tx-size-warning` | size, 1048576 to 2147483647 bytes | `2097152` | flap | Raise the bgp-tx-queue alarm while the data waiting to be sent to this peer is at or over this size. That is what the routing daemon has queued for the session (its tx-pending) and what the kernel holds in the connection's send queue, where a peer that stopped reading piles up, so it can only be seen up to the box's TCP send buffer (4 MiB unless the kernel's tcp_wmem is raised): a warning above that never fires, so the default is 2M. A growing queue means a stalled peer. The routing daemon itself raises nothing for this. The most the daemon takes is 2147483647. |
| `check` | reference to `/routing/check` |  | live | A /routing/check that controls the peer: while it is down, the peer is disabled, both live and in the generated config. |
| `debug` | list of one of states, routes, filters, interfaces, events, packets, no repeats, at most 6 |  | live | What the routing daemon logs for this peer, in addition to the defaults. |

### Tables {#group-tables}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `keep-filtered` | yes or no | `true` | flap | Keep routes the import chain rejected, so they can be counted and viewed. Uses memory. |
| `import-table` | yes or no | `true` | flap | Keep every received route before the import chain (Adj-RIB-In), so a chain change needs no refresh from the peer. Uses memory. |
| `export-table` | yes or no | `true` | flap | Keep the routes as sent (Adj-RIB-Out), so what was announced can be inspected. Uses memory. |

### Policy {#group-policy}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `address-families` | list of one of ipv4, ipv6, no repeats, at most 2 |  | flap | Which families this session carries. The family of the remote address when unset; both families run over one session. |
| `family-mandatory` | list of one of ipv4, ipv6, no repeats, at most 2 |  | flap | Refuse the session if the peer does not offer all of these families. |
| `routing-table` | reference to `/routing/table`, or one of main, local, default |  | flap | The table this peer's routes go in and come from. The instance's table when unset. |
| `in-filter` | text, up to 64 characters |  | live | The /routing/filter chain applied to routes received from this peer. Required on eBGP, which otherwise accepts nothing (RFC 8212). A change applies live by reloading filters, with no session reset. |
| `in-filter-ipv6` | text, up to 64 characters |  | live | The import chain for the IPv6 channel, when it differs from in-filter. |
| `out-filter` | text, up to 64 characters |  | live | The /routing/filter chain applied to routes sent to this peer. When unset only the prefixes in network are announced. |
| `out-filter-ipv6` | text, up to 64 characters |  | live | The export chain for the IPv6 channel, when it differs from out-filter. |
| `network` | list of prefix, at most 1024 |  | live | Prefixes to announce to this peer. Each is announced only while a route for it exists, unless network-require-route is off. The default prefix is announced with default-originate, not here. |
| `network-require-route` | yes or no | `true` | live | Announce a network prefix only while a route for it exists. Off announces it always, which can attract traffic the box cannot deliver. |
| `network-blackhole` | yes or no | `false` | live | Also install a blackhole route for each network prefix, so the box drops traffic for it that no other route or interface takes, instead of sending it away on the default route. |
| `default-originate` | one of never, if-installed, always | `never` | live | Whether to send this peer a default route. never sends none; if-installed sends one while the box has a default route; always sends one regardless. |
| `redistribute` | list of one of connected, static, ospf, bgp, dhcp, ppp, slaac, addon, no repeats, at most 8 |  | live | Route origins to announce to this peer, ahead of out-filter. Prefer network on an edge router, which announces only what it names. |
| `route-reflector-client` | yes or no | `false` | flap | Treat this iBGP peer as a route reflection client: routes from other peers are reflected to it, and its routes to the others. |
| `cluster-id` | IPv4 address |  | flap | The route reflection cluster this peer belongs to, written as an IPv4 address. The instance's cluster id when unset. |
| `route-server-client` | yes or no | `false` | flap | Treat this peer as a route server client: its routes are passed on without adding this box's AS to the path. |
| `confederation-member` | yes or no | `false` | flap | This peer is in another sub-AS of the same confederation. |
| `input-local-pref` | int, 0 to 4294967295 |  | live | Set this LOCAL_PREF on every route received from this peer, after in-filter. A higher value wins best-path selection. |
| `default-local-pref` | int, 0 to 4294967295 | `100` | flap | The LOCAL_PREF given to routes that arrive with none, such as from an eBGP peer. |
| `allow-local-pref` | yes or no | `false` | flap | Accept the LOCAL_PREF a peer sends on eBGP, which is normally ignored. |
| `output-med` | int, 0 to 4294967295 |  | live | Set this MED on every route sent to this peer. A lower value is preferred by the peer. |
| `default-med` | int, 0 to 4294967295 | `0` | flap | The MED given to routes that arrive with none. |
| `allow-med` | yes or no | `false` | flap | Pass a MED received from one AS on to another AS, which is normally not done. |
| `output-prepend` | int, 0 to 16 | `0` | live | Add this box's AS to the path of every route sent, this many extra times, to make a backup path less preferred. |
| `output-communities` | list of text, up to 32 characters, at most 256 |  | live | Standard communities added to every route sent to this peer. |
| `output-large-communities` | list of text, up to 40 characters, at most 256 |  | live | Large communities added to every route sent to this peer. |
| `output-ext-communities` | list of text, up to 64 characters, at most 256 |  | live | Extended communities added to every route sent to this peer. |
| `remove-private-as` | yes or no | `false` | live | Take private AS numbers out of the path of routes sent to this peer. |
| `as-override` | yes or no | `false` | live | Replace the peer's own AS number in the path of routes sent to it with this box's, so a customer using the same AS at two sites accepts them. Each copy is replaced where it stands, so the path keeps its length and its origin. A route whose path holds the peer's AS together with an AS set or a confederation segment is not sent to the peer, since the path can't be rebuilt with those kept; the peer would refuse it anyway with its own AS in the path. |
| `role` | one of none, provider, rs-server, rs-client, customer, peer | `none` | flap | This peer's BGP role (RFC 9234), which also turns on the only-to-customer route leak protection. eBGP only; none uses no role. |
| `require-role` | yes or no | `false` | flap | Refuse a peer that does not send a role. |
| `allow-as-in` | int, 0 to 255, or one of any | `0` | flap | Accept routes whose path already contains this box's AS up to this many times. any turns the loop check off, which can create routing loops. |
| `allow-as-sets` | yes or no | `false` | flap | Accept paths with an AS_SET, which is deprecated. Otherwise such routes are treated as withdrawn. |
| `enforce-first-as` | yes or no | `true` | flap | Require the first AS in a received path to be the peer's own. Turn off for a route server, which does not add its AS. |
| `blackhole-communities` | list of text, up to 32 characters, at most 256 |  | live | Communities to announce a blackhole with. A blackhole /ip/route or /ipv6/route inside a network prefix, or longer, is announced to this peer with these and NO_EXPORT, and to no other peer. |

### Next hop {#group-next-hop}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `next-hop-self` | one of no, yes, ibgp, ebgp | `no` | flap | Set this box as the next hop of routes sent to this peer. yes is for every route, ibgp or ebgp only for routes going to that kind of peer. |
| `next-hop-keep` | one of no, yes, ibgp, ebgp | `no` | flap | Pass a route's next hop on to this peer unchanged. yes is for every route, ibgp or ebgp only for routes going to that kind of peer. |
| `next-hop-address` | list of address, at most 2 |  | flap | The next hop to send instead of the default, at most one per family. |
| `next-hop-prefer` | one of global, local | `global` | flap | Which IPv6 next hop to install when a route arrives with both a global and a link-local one. |
| `link-local-next-hop-format` | one of native, single, double | `native` | flap | How an IPv6 link-local next hop is encoded when sent: native (follow the session), single or double (one or two addresses). Some peers accept only one form. |
| `gateway-mode` | one of auto, direct, recursive | `auto` | flap | How this session's next hops are resolved. direct uses them as given and needs them on a connected network; recursive resolves them through other routes. auto is direct on a direct session and recursive on multihop. |
| `igp-table` | reference to `/routing/table`, or one of main, local, default |  | flap | The table recursive next hops are resolved in. The channel's own table when unset. |
| `extended-next-hop` | yes or no | `false` | flap | Carry IPv4 routes with an IPv6 next hop (RFC 8950), installed in the kernel as a route via an IPv6 gateway. Both sides must support it. |

### Capabilities {#group-capabilities}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `add-paths` | one of no, rx, tx, yes | `no` | flap | Exchange more than one path per prefix (ADD-PATH): rx receives them, tx sends them, yes does both. Both sides must agree. |
| `require-add-paths` | yes or no | `false` | flap | Refuse a session in which ADD-PATH is not negotiated. |
| `extended-messages` | yes or no | `false` | flap | Offer BGP messages longer than 4096 bytes (RFC 8654). Both sides must support it. |
| `require-extended-messages` | yes or no | `false` | flap | Refuse a session in which extended messages are not negotiated. |
| `route-refresh` | yes or no | `true` | flap | Offer route refresh, so the peer can ask this box to resend its routes. |
| `enhanced-route-refresh` | yes or no | `true` | flap | Offer enhanced route refresh, which marks the start and end of a resend. |
| `enable-as4` | yes or no | `true` | flap | Use four-octet AS numbers. Turn off only for a peer that cannot. |
| `capabilities` | yes or no | `true` | flap | Send capabilities in the OPEN message at all. If the peer rejects them the session falls back to none. |
| `interpret-communities` | yes or no | `true` | flap | Act on well-known communities such as no-export and no-advertise. Off ignores them. |
| `advertise-hostname` | yes or no | `false` | flap | Send the /routing/bird hostname to the peer. Raises a warning on eBGP, where it leaks the name. |

### BFD {#group-bfd}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `use-bfd` | one of no, yes, graceful | `no` | flap | Run BFD to this peer for quick failure detection. graceful keeps the peer's routes, as in a graceful restart, when BFD reports it down; yes drops them. |
| `bfd-min-rx` | duration, 1ms to 1h |  | flap | The slowest receive interval this peer's BFD session asks for. Overrides the matching /routing/bfd block; unset takes it from there. |
| `bfd-min-tx` | duration, 1ms to 1h |  | flap | The transmit interval of this peer's BFD session once it is up. Overrides the matching /routing/bfd block. |
| `bfd-idle-tx` | duration, 1ms to 1h |  | flap | The transmit interval of this peer's BFD session while it is not up. Overrides the matching /routing/bfd block. |
| `bfd-multiplier` | int, 1 to 255 |  | flap | How many BFD packets in a row may be missed before this peer's session is declared down. Overrides the matching /routing/bfd block. |
| `bfd-passive` | yes or no |  | flap | Send no BFD packets until the peer sends first. Overrides the matching /routing/bfd block. |

### Timers {#group-timers}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `hold-time` | int, 0 to 65535 s | `180` | flap | Seconds without a message from the peer before the session is declared dead. 0 turns keepalives off. The lower of both sides' values is used. |
| `keepalive-time` | int, 1 to 65535 s |  | flap | Seconds between keepalive messages. One third of hold-time when unset. |
| `min-hold-time` | int, 3 to 65535 s |  | flap | Refuse a session whose negotiated hold time would be lower than this many seconds. |
| `min-keepalive-time` | int, 1 to 65535 s |  | flap | Refuse a session whose negotiated keepalive interval would be lower than this many seconds. |
| `send-hold-time` | int, 0 to 65535 s |  | flap | Seconds this side waits for the peer to take data before closing the session (RFC 9687). Double the hold time when unset; 0 turns it off. |
| `startup-hold-time` | int, 0 to 65535 s | `240` | flap | The hold time, in seconds, used before the two sides have exchanged OPEN messages and agreed on the real one. |
| `connect-retry` | int, 1 to 65535 s | `120` | flap | Seconds between connection attempts while the session is down. A PPP reconnect starts an attempt at once. |
| `connect-delay` | int, 1 to 65535 s | `5` | flap | Seconds to wait after the session starts before the first connection attempt. |
| `error-wait-time` | text, up to 13 characters | `60,300` | flap | min,max in seconds: how long to wait before restarting after an error. The wait doubles with each repeated error, from min up to max. |
| `error-forget-time` | int, 0 to 65535 s | `300` | flap | Seconds without an error after which the earlier errors are forgotten and the wait before restarting goes back to its minimum. |
| `disable-after-error` | yes or no | `false` | flap | Leave the session disabled after an error, until it is reset or enabled by hand. Off, it retries by itself. |
| `disable-after-cease` | list of one of all, admin-shutdown, prefix-limit, peer-deconfigured, admin-reset, connection-rejected, configuration-change, connection-collision, out-of-resources, no repeats, at most 9 |  | flap | Leave the session disabled when the peer ends it with a Cease notification for one of these reasons. Empty, it retries by itself. |

### Graceful restart {#group-graceful-restart}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `graceful-restart` | one of no, aware, yes | `aware` | flap | How graceful restart is handled. aware keeps a restarting peer's routes while it comes back (helper only); yes also lets this box restart gracefully, which needs the kernel protocol's graceful restart, always on. |
| `graceful-restart-time` | int, 1 to 4095 s | `120` | flap | Seconds this box announces to the peer as the time it needs to restart. |
| `require-graceful-restart` | yes or no | `false` | flap | Refuse a session in which graceful restart is not negotiated. |
| `min-graceful-restart-time` | int, 0 to 4095 s |  | flap | Keep a restarting peer's routes for at least this many seconds, whatever time the peer asks for. |
| `max-graceful-restart-time` | int, 0 to 4095 s | `120` | flap | Keep a restarting peer's routes for at most this many seconds, so a peer cannot make this box hold stale routes longer than you choose. |
| `long-lived-graceful-restart` | one of no, aware, yes | `no` | flap | Keep a dead peer's routes marked stale for much longer than graceful restart allows (RFC 9494). Off by default because the RFC forbids it being on by default; aware only keeps others' routes, yes also announces it. |
| `long-lived-stale-time` | int, 0 to 16777215 s | `3600` | flap | Seconds this box announces to the peer as the stale time it can offer for long-lived graceful restart. |
| `require-long-lived-graceful-restart` | yes or no | `false` | flap | Refuse a session in which long-lived graceful restart is not negotiated. |
| `min-long-lived-stale-time` | int, 0 to 16777215 s |  | flap | Keep long-lived stale routes for at least this many seconds, whatever the peer asks. |
| `max-long-lived-stale-time` | int, 0 to 16777215 s | `0` | flap | Keep long-lived stale routes for at most this many seconds. 0 means never keep them, whatever the peer asks. |

### Limits {#group-limits}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `input-limit` | int, 1 to 4294967295 |  | flap | The most routes accepted from this peer after in-filter, per family. Past it, input-limit-action runs. |
| `input-limit-action` | one of warn, block, restart, disable | `disable` | flap | What happens past the limit: warn logs only, block drops new routes, restart restarts the session and retries, disable disables the session until cleared. |
| `receive-limit` | int, 1 to 4294967295, or one of auto, none | `auto` | flap | The most IPv4 routes received from this peer, counting filtered ones. auto is 1,000 for a peer whose chain takes only defaults or named prefixes and 1,200,000 otherwise; none sets no limit and raises a warning. |
| `receive-limit-ipv6` | int, 1 to 4294967295, or one of auto, none | `auto` | flap | The same limit on IPv6. auto is 1,000 or 300,000. |
| `receive-limit-action` | one of warn, block, restart, disable | `disable` | flap | What happens past the limit: warn logs only, block drops new routes, restart restarts the session and retries, disable disables the session until cleared. |
| `export-limit` | int, 1 to 4294967295 |  | flap | The most routes sent to this peer. Marked experimental in BIRD. |
| `export-limit-action` | one of warn, block, restart, disable | `disable` | flap | What happens past the limit: warn logs only, block stops sending new routes, restart restarts the session and retries, disable disables the session until cleared. |
| `limit-warning` | int, 1 to 100 percent | `80` | live | Raise an alarm when a limit reaches this percentage of its value, before the limit acts. |
| `limit-restart-after` | duration, 0s to 1d | `15m` | live | A peer disabled by a limit is enabled again after this long. 0 leaves it disabled until clear-limit is run. |

### Guard {#group-guard}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `guard` | yes or no | `true` | flap | Apply the generated inbound checks on eBGP before in-filter: bogon and length checks, own prefixes, private AS and own communities (RFC 7454). Off raises a warning. |
| `guard-special-purpose` | yes or no | `true` | live | Drop prefixes from the IANA special-purpose registries. |
| `max-prefix-length` | int, 8 to 32 | `24` | live | Drop IPv4 prefixes longer than this. |
| `max-prefix-length-ipv6` | int, 16 to 128 | `48` | live | Drop IPv6 prefixes longer than this. |
| `guard-own-prefixes` | yes or no | `true` | live | Drop routes for the prefixes in network that the peer sends back. |
| `guard-private-as` | one of auto, yes, no | `auto` | live | Drop paths containing private AS numbers. auto is yes unless role is customer or rs-client. |
| `scrub-own-communities` | one of auto, yes, no | `auto` | live | Remove received communities, standard and large, that have this box's AS in the first part, so a peer cannot set them. auto is yes unless role is customer or rs-client, whose own communities are how they ask for something. |
| `keep-own-communities` | list of text, up to 32 characters, at most 256 |  | live | Standard communities with this box's AS that are kept despite scrub-own-communities, for signalling. |
| `keep-own-large-communities` | list of text, up to 40 characters, at most 256 |  | live | Large communities with this box's AS as the first part that are kept despite scrub-own-communities, for signalling. Each is written in full, as a:b:c. |
| `honour-graceful-shutdown` | yes or no | `true` | live | Give paths carrying the GRACEFUL_SHUTDOWN community LOCAL_PREF 0, so traffic moves away before the peer goes down (RFC 8326). |
| `accept-blackhole` | yes or no | `false` | live | Install routes carrying the BLACKHOLE community as blackhole routes (RFC 7999), only inside what the peer may announce, and with NO_EXPORT. |
| `rov` | one of auto, yes, no | `auto` | live | Reject routes that RPKI marks invalid, whether or not guard is on. auto follows /routing/bird rov on eBGP and is no on iBGP; yes turns it on for an iBGP peer too. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `session` | text, up to 256 characters | The peer's live state, in /routing/bgp/session. |
| `compiled-filter-names` | list of text, up to 256 characters, at most 4096 | The routing daemon functions this peer's channels call as import and export filters. |
| `resolved-interface` | text, up to 256 characters | The interface the session actually uses, or waiting while it does not exist yet. |
| `resolved-remote-address` | text, up to 256 characters | The address that a peer%interface remote address stands for right now. |
| `effective-receive-limit` | list of text, up to 256 characters, at most 4096 | The receive limit in force for each family, and where it came from (set here, inherited, or worked out by auto). |
| `inherited` | list of text, up to 256 characters, at most 4096 | Each setting taken from the template, with its value. A user who may not read the template sees the names only. |
| `bird-name` | text, up to 256 characters | The routing daemon's name for this peer's protocol, as used in its logs. |

## Actions

### `enable` {#action-enable}

Enables the session now. A down health check still keeps it disabled.

### `disable` {#action-disable}

Disables the session until it is enabled again or the next commit.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `message` | text, up to 255 characters |  | live | Text sent to the peer in the Cease notification (RFC 9003). |

### `show-config` {#action-show-config}

Shows this peer's generated routing daemon config, with secrets masked.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/bgp/peer` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/routing/bgp/peer` | Stage a new row. |
| `GET` | `/rest/routing/bgp/peer/{selector}` | Read one row. |
| `PATCH` | `/rest/routing/bgp/peer/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/routing/bgp/peer/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/routing/bgp/peer/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/routing/bgp/peer/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/routing/bgp/peer/{selector}/action/enable` | Run `enable`. |
| `POST` | `/rest/routing/bgp/peer/{selector}/action/disable` | Run `disable`. |
| `POST` | `/rest/routing/bgp/peer/{selector}/action/show-config` | Run `show-config`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/bgp/peer/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/routing/bgp/peer/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/routing/bgp/peer` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "remote-address": "192.0.2.1",
  "remote-as": 65551
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/routing/bgp/peer/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `enable` {#rest-action-enable}

Takes no arguments: send no body, or `{}`.

#### `disable` {#rest-action-disable}

Every argument is optional; one is shown.

```json
{
  "message": "example"
}
```

#### `show-config` {#rest-action-show-config}

Takes no arguments: send no body, or `{}`.

