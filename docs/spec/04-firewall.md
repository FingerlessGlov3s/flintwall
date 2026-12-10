# Firewall: zones, stateful and stateless

The firewall's core promise is that **policy follows where traffic actually goes, not what its addresses look like.**

Settings are in [settings/firewall.md](settings/firewall.md). This document covers the model and how it compiles.

## Why zones decide by interface

Take `TRUST -> INTERNET`, written with addresses as `192.0.2.0/24 -> 0.0.0.0/0`. If a route sends `203.0.113.9/32` through a VPN, the address rule still passes it, even though that traffic never reaches the internet zone. A zone rule doesn't, because the firewall checks the real egress interface from the routing decision. The VPN interface is in zone `VPN`, so the traffic is evaluated as `TRUST -> VPN`.

The same check gives fail-closed VPN egress. If a VPN client's route disappears and traffic falls back to the WAN, it becomes `VPNCLIENTS -> INTERNET`, which has no accept, so it's dropped.

## Concepts

| Concept | Meaning |
|---|---|
| **Zone** | A named set of interfaces. An interface belongs to at most one zone (D-07). |
| `self` | Built-in zone: the router itself. |
| `any` | Matches any zone in a rule, for rules that apply widely. |
| **Pair** | An ordered `from -> to`. `TRUST -> INTERNET` and `INTERNET -> TRUST` are different pairs. |
| **Policy** | Settings per pair: `default-action`, `tracking`, `log-default`, `offload`. |
| **Rule** | An ordered row in a pair. Matches hosts, lists, services, marks, interfaces and more. First match terminates (R-13). |
| **Interface narrowing** | A rule can add `in-interface` or `out-interface` to narrow to one interface in the zone. |

**Ordering:** `/firewall/rule` is one globally ordered list, and each pair sees its rules in that order. So a rule with `to=any` has one well-defined position.

**Same-zone traffic:** `A -> A` is an ordinary pair, and denied by default. Traffic between ports of one bridge stays at layer 2 and doesn't reach the forward hook, so zones don't filter it. That holds while the kernel's `br_netfilter` module isn't loaded, and Flintwall never loads it ([interfaces-l2](settings/interfaces-l2.md)). Being in one zone doesn't let two routed interfaces talk, and the matrix says so on the pair's row.

**Defaults:** every pair starts as `default-action=drop`, including stateless pairs (D-06). The exception is `self -> any`, which defaults to accept with tracking, so the router can reach its own upstreams. That's shown as a normal, editable policy row.

**Address lists and families:** a list naming only the other family's addresses narrows a rule to that family. A list only negating the other family's says nothing about this family, so a deny applies to all of it, and an accept stays on the family it names, which can only deny more (D-38). A protocol of the other family in a list narrows the same way, and doesn't lose the rule.

**Interfaces in no zone** can't pass traffic. A commit warns about them, and drops from them are logged with the prefix `fw:unzoned:deny`.

## Chain layout

One nftables table, `inet flintwall`, holds everything. Two verdict-map lookups per packet route it to the right pair chain, so about 20 zones (400 possible pairs) costs no more than a few. The listing here is a simplified view, and the exact chain names and order are in [settings/firewall.md](settings/firewall.md).

```text
prerouting  raw     (-300)   stateless notrack
prerouting  mangle  (-150)   marks: routing marks, DSCP, TTL
prerouting  dstnat  (-100)   destination NAT
forward     mangle  (-150)   MSS clamp, SYN and SYN-ACK
forward     filter  (0)      offload, then dispatch by zone pair
input       filter  (0)      dispatch: <zone> -> self
output      raw     (-300)   per-rule notrack from the router
output      filter  (0)      dispatch: self -> <zone>
postrouting srcnat  (100)    source NAT, masquerade
```

### Forward path

```text
chain forward {
  type filter hook forward priority filter; policy drop;
  iifname vmap @dispatch_in              # miss: unzoned
  log prefix "fw:unzoned:drop " drop
}

chain from_TRUST {
  oifname vmap { "wan0": jump pair_TRUST.INTERNET, "vpn0": jump pair_TRUST.VPN, ... }
  log prefix "fw:unzoned:drop " drop
}

chain pair_TRUST.INTERNET {              # tracking=stateful
  ct state new ct mark set ct mark & ~$zones | $pair comment "implicit: record zones"
  ct state established,related ct mark & $zones == $pair accept comment "implicit: established, pinned"
  ct state invalid drop comment "implicit: invalid"
  ...operator rules, with names as comments...
  log prefix "fw:TRUST>INTERNET:default-drop " drop comment "default-action"
}
```

### Established flows are pinned to their zone pair

This is the most important decision in the layout. It takes two parts to get right, and the first alone leaves a hole.

1. **The established accept sits inside each pair, not at the top of the forward chain.** A global accept would pass an established flow wherever it now routes.
2. **That accept only matches flows that started in this pair** (`established-pin=yes`, the default). The kernel's connection state doesn't record interfaces, so the first packet writes its zones into reserved connection mark bits, and the established row checks them.

Part 1 alone isn't enough. Take a VPN client flow whose route falls back to the WAN. If `VPNCLIENT -> INTERNET` has any rule at all, even one host exception, a plain established row in that pair would pass the moved flow out of the WAN. With the pin, the moved flow isn't established *for this pair*, so it falls through to the rules and the default action. As a new-looking packet in the middle of a connection, it's dropped unless a rule explicitly accepts it.

| Case | Result |
|---|---|
| Flow moves between interfaces in the same zone, such as primary and backup WAN | Unaffected. The zone pair is unchanged, which is what lets failover keep flows alive |
| Flow moves to a different zone | Evaluated by the new pair's rules, without an established shortcut |
| Reply direction | The pin covers both directions of a flow |
| Related traffic such as ICMP errors | Carries its parent connection's mark |
| Flows from before an upgrade or rule change | Unset pin: treated as not matching, so they re-establish. Documented in the commit preview |

Cost is one mask and compare per packet, after the two map lookups. Six bits per zone in the mark limits a box to 63 zones plus unset. Five more bits hold the [return path](#return-traffic-leaves-by-the-wan-it-arrived-on), limiting a box to 31 interfaces with one. `established-pin=no` is available per pair for anyone who needs flows to cross zones.

**Offloaded flows skip every rule,** so an offloaded flow doesn't see the pin. A commit that changes a pair's verdict purges its offloaded flows, and one that moves an interface between zones purges the flows of that interface only, by the records the packet path keeps of each flow's interfaces (A-2104, A-2105), and lint warns about offload on a kill-switch pair (W-FW-07). The leak tests (T-LEAK-1) cover this case on a pair that has rules, with and without offload. **The bug this prevents hasn't been reproduced yet.** It was found by reasoning about conntrack, so M0 includes a test proving it happens without the pin and doesn't with it.

### Interface names, not indexes

Rules match on names, using `iifname` and `oifname`, because PPP and WireGuard interfaces come and go. Rules load before an interface exists, and a reconnect needs no reload. Zone membership compiles into the verdict maps.

### Partial reloads

An nftables transaction replaces only the chains that changed, atomically. It doesn't flush the table, so:

- Sets keep their contents, including dynamic entries (R-07). Sets are updated [as below](#updating-a-set).
- Named counters survive, with one counter object per rule keyed by rule id. So history isn't lost on commit.
- Conntrack is untouched, because it's independent of the ruleset.

### Updating a set

The control plane updates sets through netlink itself, not through `nft`. The [alias speed tests](../../test/spikes/alias-speed/README.md) measured these for 400,000 ranges with 1% changed, on IPv4 and IPv6:

| Method | Time | Result |
|---|---|---|
| Netlink, whole-range difference | 485 ms | Atomic |
| Netlink, flush and reload | 1.31 s | Atomic |
| `nft -f`, flush and reload | 3.89 s | Atomic |
| `nft -f`, difference | 172 s at 200,000 | Fails. nft's time grows with deletes times set size, and it repeats elements at its message boundary, so a statement of about 1,640 IPv4 or 1,024 IPv6 deletes errors. Real data can hit this |

The rules, each from a measurement:

1. **One transaction.** Send the difference if the kernel's contents are known, and otherwise flush and reload. Both had 0 leaks and 0 false blocks under traffic. Chunks in separate transactions leak: 3,146 packets in one test.
2. **Canonical input.** Sort and merge first, so ranges neither overlap nor touch.
3. **Ascending order.** Descending into a full set took 270 s against 207 ms, and random order is refused.
4. **At most 1,500 elements per message,** all in one batch. An oversized IPv4 message reported success and loaded almost nothing, so the set is read back afterwards.
5. **A range that changes is deleted and re-added whole.** A smaller element-level difference is refused about 40% of the time.
6. **Never create a set and point a rule at it in one transaction.** That leaked for up to 75 ms at 400,000. A new set is committed first, unreferenced, and the rule changes in a second transaction, which didn't leak. So a commit adding a large alias and a rule using it is two nft transactions, in that order, and if the second fails, the first left only an unused set.

It costs about 150 bytes per range held, and a reload peaks about 100 MB above that at 400,000, so large reloads are budgeted against memory. A one-CPU box loses 25-30% of its forwarding rate during an update. A lookup adds 0.5-1.2 µs per packet.

## Stateful and stateless

### Stateful pairs

The default. Connection tracking runs, the established accept comes first, NAT is allowed, and flow offload can be enabled per pair.

### Stateless pairs

For traffic the firewall forwards without tracking, such as `INTERNET <-> PUBLIC`, where another firewall behind it does the real work.

- No conntrack entry is created, so a flood can't fill the table and NAT is impossible.
- Rules evaluate per packet, with no established shortcut.
- Both directions are separate pairs. A `both-directions` helper creates the mirror rule, linked so they stay in step.
- The default action is still drop, so a plain forwarding path is `default-action=accept` on each direction (D-06).

**Compiled form:** the notrack decision must happen before conntrack, but the normal forward hook runs after it. So a raw-priority chain asks the routing table where the packet is going, using the `fib` expression.

```text
chain raw_prerouting {
  type filter hook prerouting priority raw;
  iifname @z_INTERNET fib daddr . mark oifname @z_PUBLIC notrack
  iifname @z_PUBLIC   fib daddr . mark oifname @z_INTERNET notrack
}

chain pair_INTERNET.PUBLIC {             # tracking=stateless
  ...operator rules...
  accept comment "default-action"
}
```

These lines exist only for pairs that are stateless, so stateful-only traffic pays for no route lookup. Validity of this `fib` form at raw priority is checked in the settings research, and is covered by T-STATELESS-1.

**Limits and rules, enforced at commit:**

| Situation | Handling |
|---|---|
| NAT rule matching a stateless pair | Error |
| `tracking=stateful` rule features on a stateless pair (`connection-state`, connection marks) | Error, naming the field |
| Reply traffic | The reverse pair must also be stateless. If only one direction is, the commit warns, because replies create half-open entries. |
| Policy routing | The `fib` lookup includes the packet mark, so marks must be set before raw priority. Address-based marks can be, in a chain at a lower priority. Connection marks can't, because conntrack hasn't run. Using one for a stateless pair is an error. |
| Reverse-path filtering | Asymmetric paths are common on these pairs, so commit warns if `rp_filter` is strict on a member interface. |
| `self` in a stateless pair | Commit error in 1.0. The route lookup returns nothing usable for local traffic, so it needs a different compile form, planned for later. |
| Route lookup differences | The classifier's lookup can't see L4 ports, input-interface route selectors or marks set later, so it can occasionally name a different egress from the real one. This fails closed in forward: the packet is tracked and evaluated normally, the miss is counted, and detectable cases are linted. |
| Flow offload | Not applicable, since flowtables need conntrack. |
| MSS clamp | Still works, since it doesn't need conntrack. |

**Seeing what a stateless pair does** (A-4722). With no connections there are no connection records, so the History has no allowed rows for a stateless pair. What it drops is logged as any pair's drops are: `log-default` logs the default action's drops, rate-limited by `log-default-rate`, and the stateless-miss row logs a tracked packet that reached the pair. What it accepts is not logged unless a rule sets `log=yes`, and then within the rule's `log-rate` (or the settings' `log-rate`), so per-packet logging never floods. Those lines are the History's denied rows and rows of kind packet. **To tell whether a rule is used**, read its counters and its **last hit**: every rule, NAT row, mangle row and pair default shows its packets, bytes and when its counter was last seen to move. The core compares the counters it already reads for a status with the read before, so there is no read of its own and the time is "about", to within the time between two reads; a counter never seen to move says never since when the core began watching it (its start, or the counter's last reset by `reset-counters` or a reload of the whole table; a commit keeps a rule's counter). The rules window shows it beside each counter, with a Hit filter.

### Per-rule exceptions

- `track=no` on a rule in a stateful pair: this one flow bypasses tracking, such as a busy public NTP service. It compiles to the same raw form, with the rule's matches. Only that decision runs early: first match still holds, so a drop or a reject above it applies to its traffic, and one below it doesn't.
- `track=yes` on a rule in a stateless pair: this flow is tracked anyway, such as monitoring traffic that needs stateful handling. The raw rule gains an exception before the general notrack.

## Where a match can be true

A row compiles into one place, and what reaches it there decides which of its matches can be true. A match that never can is a row that never matches, so it is refused, and so is one that always holds (A-4760). The full table, with the lab counts behind each line, is in [settings/firewall.md](settings/firewall.md#where-a-match-can-be-true).

| Where the row compiles | What reaches it | So |
|---|---|---|
| A rule in a stateful pair | New connections, after the established accept, the invalid drop and the untracked drop. An established, related or reply packet only for a flow that moved here from another pair (the pin), or with the implicit rows off | established, related, reply and srcnat are refused only where the pair's settings take them all first; invalid needs implicit-invalid-drop off; untracked a `track=no` rule below |
| A rule to self | As above, delivered to the box | Nothing is source-translated before local delivery: no srcnat |
| A rule from self | The box's own packets | No input interface, no link-layer header, every packet host |
| A rule in a stateless pair | Untracked packets only | Connection matches refused (E-FW-10); untracked always true |
| A `track=` rule, `stage=raw` | Raw priority, before conntrack and marks | No connection match, untracked included, and no mark |
| A NAT row | A connection's first packet, and never an invalid or untracked one | new or related only, original only (no direction), dstnat only after destination NAT, an owner only on the source side, only ICMP types that start a connection |
| A mangle row | Every packet of its hook | Everything but raw-prerouting's connection matches, output's interface, MAC and packet type, and an owner where no socket is |

## Implicit rules are visible

Every implicit behaviour appears as a read-only row in the pair's rule list, with counters, marked `implicit`, and can be turned off where that's safe.

| Implicit row | Where | Can turn off? |
|---|---|---|
| Established and related accept | Stateful pairs | Yes, with a warning |
| Invalid drop | Stateful pairs | Yes |
| ICMP errors needed for PMTUD (`related`) | Stateful pairs | Yes, with a warning |
| ICMPv6 for neighbour discovery | `<zone> -> self`, `self -> <zone>` on interfaces with IPv6 | No: IPv6 breaks without it |
| DHCP servers, DHCP relays and RA, on interfaces where the service runs | `<zone> -> self`, and `self -> <zone>` for DHCP's replies, which conntrack can't pair. A relay's servers' side follows their addresses (A-428) | Follows the service and its access list |
| DNAT companion accept | The pair a NAT rule's traffic actually uses, only for that rule's translated tuple | Yes, per NAT rule (`companion-accept`) |
| WireGuard listen port | `<zone> -> self`, only when a tunnel sets `allow-from` | Follows the setting |
| Management access | `<zone> -> self`, only for services named in the zone's `management` setting | Follows the setting |
| BGP (`routing-protocol`) | `<zone> -> self` in every zone: TCP to the local port from each enabled peer's address, with TTL or hop limit 255 when `ttl-security` is on (RFC 5082). A `peer%<interface>` peer is any link-local address on that interface (A-357) | Follows the peers. Turning it off, with a warning, is still to build |
| BFD (`routing-protocol`) | `<zone> -> self`: UDP 3784 with TTL or hop limit 255 from a single-hop session's neighbour (RFC 5881), or 4784 from a multihop one (RFC 5883), only while a peer, `/routing/bfd` neighbour or `check-gateway=bfd` route asks for that session | Follows the clients |
| OSPF (`routing-protocol`) | `<zone> -> self`: protocol 89 to 224.0.0.5 and 224.0.0.6, or ff02::5 and ff02::6, and to the box's own addresses, arriving on an OSPF interface that isn't passive. OSPF's unicast to the DR and on NBMA needs the second | Follows the interfaces |
| ACME http-01 (`acme-http-01:<certificate>`) | `<zone> -> self` for each of the certificate's `acme-http-zones`, TCP 80, only while a challenge is open (A-473) | Follows the challenge: compiled from `/system/certificate/challenge` |
| Default action | End of every pair | Set by policy |

**Management access is never implicit for a zone unless granted (R-27).** Lockout protection works differently from an open default. The installer grants management to the chosen management port's zone, and the lockout check, safe mode and confirm protect it from then on.

## Aliases and services

An alias is a named set of addresses that rules can use. Each has a **type**, which says where its addresses come from.

| Type | Example |
|---|---|
| `host` | `192.0.2.10`, `printer.example.org` |
| `network` | `192.0.2.0/24` |
| `url-import` | Fetch a list once, and keep it as normal entries you can review and edit |
| `url-refresh` | A blocklist fetched daily |
| `geoip` | `GB`, or `GB,FR` |
| `dynamic-ipv6-host` | `::10` on `vlan10`, following prefix changes |
| `bgp-asn` | Every network announced by AS64500 |
| `nested` | Made of other aliases, of any type |

```text
/firewall/alias-list add name=office type=host entries=192.0.2.10,192.0.2.11
/firewall/alias-list add name=geo-uk type=geoip geoip-country=GB
/firewall/alias-list add name=geo-fr type=geoip geoip-country=FR
/firewall/alias-list add name=nas type=dynamic-ipv6-host interface=vlan10 entries=::10
/firewall/alias-list add name=feed type=url-refresh url=https://lists.example.org/bad.txt refresh-interval=1d
/firewall/alias-list add name=transit type=bgp-asn asn=64500,64501
/firewall/alias-list add name=trusted type=nested members=office,geo-uk

/firewall/alias-list lookup address=192.0.2.10
```

Rules use them with `src-alias` and `dst-alias`, including negation:

```text
# Allow only the UK. The pair's default drop handles the rest.
/firewall/rule add from=INTERNET to=DMZ src-alias=geo-uk dst-service=https action=accept

# Block France, and allow everyone else
/firewall/rule add from=INTERNET to=DMZ src-alias=geo-fr action=drop
/firewall/rule add from=INTERNET to=DMZ dst-service=https action=accept
```

**How they work.**

- Each alias holds IPv4 and IPv6 together, and compiles to one nft set per family. Sets exist only for aliases that something references, and only hold what the alias selects, with neighbouring prefixes merged.
- Static entries are in config. Everything else, from an owner such as a lease, an addon, a feed, the database or a prefix change, is dynamic: it changes in one atomic transaction with no commit, and survives commits.
- Nft sets can't contain other sets, so a nested alias has its own flattened union, recomputed when any member changes. All affected sets change in one transaction. Cycles are a commit error.
- **Cost, measured on 4 GB:** about 150 bytes an entry, and 400,000 entries replaced in 3.2 seconds with no gap. Real country data will be merged, so usually smaller.
- **`/firewall/alias-list lookup address=<ip>` shows every alias an address is in** and why, including through nesting, plus the rules using them. It can check the candidate too, before you commit.

**`url-import` and `url-refresh` differ on purpose.** An import happens once, and its result goes into the candidate as normal entries, so you can review the diff and it's in your history. A refresh is outside data that changes by itself, so it's dynamic and isn't in history.

**A feed in an accept rule gives its publisher a way to open your firewall.** Commit warns about this. Feeds are also limited in size, can't shrink too far at once, and can't contain very broad prefixes.

### When an alias's data isn't available

A failure mustn't open anything. This matters most for block rules: with an empty set, "block France" would match nothing, and France would get through. It applies to `url-refresh`, `geoip`, `bgp-asn` and `dynamic-ipv6-host`.

| Situation | What happens |
|---|---|
| A download fails, or the file looks wrong | The last good data stays in use, and an alarm is raised after a limit |
| Normal boot | Saved data loads before the firewall is applied, so rules are right from the first packet |
| No usable data yet | **An alias can only make a rule deny more.** A `drop` or `reject` rule treats it as matching everything. An `accept` rule treats it as matching nothing. An alarm is raised |

A commit using an alias in this state gets a warning that says exactly this, since it can block a lot of traffic until the first fetch completes.

### Country and AS data

- The project ships no data. Users supply their own MaxMind account ID and licence key, kept in the secret store. One key covers both the country and ASN databases.
- Downloads use MaxMind's MMDB editions, read directly with no CSV join. Networks arrive in address order, so one pass merges them: 70 ms and 15 MB for one country, and 582 ms and 73 MB for every country. A `HEAD` request checks for a new version, and doesn't count against the download limit. The check runs at `check-interval`; one that fails is tried again after 30 seconds, doubling up to an hour (or `check-interval` if shorter), and a `429` waits the full interval. At the boot the first check can run before the routes are in: a failure that is only no route (network or host unreachable, or the name server not reached, on either family) in the first 5 minutes after the core's start is said in `last-error` and the log and tried again, with no alarm. Any other failure, or no route after that, raises `ip-database-failed`, and the retry that works clears it (A-5531).
- Real sizes on one database, merged, IPv4 and IPv6: about 22,500 and 7,600 for the UK, 53,600 and 47,300 for the largest country, and 8,600 and 69,800 for all countries together. IPv4 space is nearly contiguous and IPv6 isn't, so "everywhere except one country" is cheap on IPv4 and not on IPv6.
- **Old versions must go.** MaxMind's GeoLite terms require destroying old versions within 30 days of a new release, and restrict sharing the data. So it has its own dataset, which is excluded from snapshots, backups, exports and support bundles, and superseded versions are deleted once the new one is in use. A box that can't download for over 30 days raises an alarm saying so.
- MaxMind's attribution appears in the UI, as its terms require.
- `provider=file` loads the same format from a file, for offline boxes and other data sources.

**Limits.** This data is approximate, and a VPN gets around it, so it's useful for reducing noise and not as a sole control on anything important. Private addresses have no country or AS number, and lint warns about that. And "allow only the UK" to management also blocks you when you're abroad.

### Services

`/firewall/service-list` names protocols and ports, for use in rules and NAT. Common services are built in and can't change, so `dst-service=https` means the same thing on every box, and you can add your own or copy a built-in to change it. A service can also contain other services.

An addon can publish a dynamic port number into a service, such as a VPN's forwarded port. NAT and filter rules that reference it change instantly, with no commit.

## TLS SNI matching (nice to have)

A rule can match the hostname a client asks for in its TLS handshake:

```text
/firewall/rule add from=IOT to=INTERNET dst-service=https tls-sni=*.example.org action=accept
```

**How it would work.** nftables can't parse this field, because it sits at a varying offset in the packet. So a rule with `tls-sni` lets the TCP handshake through, and sends only the first data packets to a small, unprivileged helper, using `nft queue`. The helper is written in Rust, like the connection log helper (A-765): a static binary with no capabilities, started and restarted by the core, which hands it the queue socket. Its per-connection cost sets the new-connection rate for matching flows, which is why it is not Go. It reads the hostname and returns a verdict. The result is saved as a connection mark, so the rest of the connection goes through normally, and can use flow offload. Other traffic never goes near the queue.

| Case | Behaviour |
|---|---|
| Hostname matches | The rule applies |
| Hostname doesn't match | Evaluation carries on with the next rule, which needs care, because the TCP handshake has already completed. A later drop rule resets the connection |
| No hostname, or it's encrypted (ECH), or not TLS | Doesn't match, so the pair's later rules decide |
| ClientHello split across packets | Reassembled, up to a limit. Beyond it, no match |
| The process isn't running | Queued packets are dropped. It fails closed, and an alarm is raised |

**Limits worth being upfront about:**

- **It isn't proof of identity.** A client can claim any name, so an allow by SNI can be bypassed by a client that lies. It's good for steering well-behaved devices, and weak against something trying to get out. Certificates aren't checked.
- **ECH hides the name.** Browsers increasingly encrypt it, so "allow by SNI" will often fall through to the default.
- **QUIC isn't covered at first.** HTTP/3 needs its initial packet decrypted, which is more work. Blocking `http3` makes clients fall back to TCP.
- **It isn't deep packet inspection.** Nothing is decrypted, and only this one field is read.

This is the only firewall feature that sends packets to userspace, so it stays separate from the fast path. It needs `nft_queue` and `nfnetlink_queue` added to the module allowlist.

The scope of the work, the design choices still open and the order to build it in are tracked in the roadmap.

## NAT

- Source NAT and masquerade, destination NAT, redirect, netmap and NPTv6 are all one object type, chosen by `action`.
- Every rule has source and destination filters (R-30). Two rules differing only by destination aren't a conflict.
- First match terminates.
- Zones or interfaces can be used on either side.
- Masquerade is true masquerade and follows a changing address.
- NAT is decided by these rules alone. A forward needs its accept: either an explicit filter rule, or the visible DNAT companion row, which is off unless a rule sets `companion-accept`, and shows up in the pair it applies to.

## MSS clamping

- A separate chain at mangle priority runs before any accept, so it sees both SYN and SYN-ACK (R-31).
- It's configured per interface or per rule, using a fixed value or clamp-to-path-MTU.
- It can be set on an interface as a one-line setting: `/interface/wireguard set vpn0 mss-clamp=pmtu`.
- It's a mangle action, too, for the less common case: matching a TCP MSS range and changing it.
- Replies arriving on the interface are clamped using its own MTU, as `rt mtu` can't see a link that's only in another routing table. That's the VPN case, where spike 11 found the SYN-ACK left too large.
- A connection record says what was clamped, from what to what, for each direction, read from the packets. So do its other mangle changes.

## Return traffic leaves by the WAN it arrived on

With two WANs and the default route on WAN1, take a port forward on WAN2. The first packet arrives on WAN2 and reaches the server. The server's reply is routed by destination, so it heads for the default route and leaves by WAN1, with WAN2's address as its source. WAN1's ISP normally drops that, so the port forward fails, and a capture on WAN2 shows nothing wrong. This isn't only NAT: a routed public host behind WAN2, a service on the router itself and a WireGuard listener on IPv6 all fail the same way. Spike 13 reproduced each on IPv4 and IPv6, against ISP links that filter sources as a real ISP would.

So a connection's replies leave by the interface the connection arrived on (R-83). `return-path` in [/ip/settings](settings/routing.md#ipsettings) controls it, and it's on automatically whenever a box has more than one interface with a default route.

```text
# First packet, in prerouting at mangle priority, after conntrack and before NAT and routing
ct state new iifname "wan2" ct mark set ct mark & ~$return | $wan2

# Replies, in prerouting for forwarded traffic and output for the router's own
ct direction reply ct mark & $return vmap { $wan1 : jump to_wan1, $wan2 : jump to_wan2 }
chain to_wan2 { meta mark set meta mark & ~$route | $route_wan2 }

# Routing, ahead of every /routing/rule
fwmark $route_wan2/$route lookup return-wan2

# The managed table
default via <wan2's gateway> dev wan2
blackhole default metric 4294967295
```

| Point | Why |
|---|---|
| **It's a property of the connection** | So it covers TCP, UDP, ICMP errors belonging to a connection, and anything else tracked. Traffic started on the LAN never gets the mark, and keeps following routes and policy |
| **The mark is set before routing, and only applies in the reply direction** | Packets arriving from the WAN still route to their destination normally |
| **Output has its own `type route` chain** | So the router's own answers are routed again once marked. That covers ping, TCP services and WireGuard on the WAN's address |
| **Each table ends in a blackhole** | When WAN2 dies, a server still sending would otherwise fall through to the main table and leak out WAN1 with WAN2's addresses. Spike 13 measured 6 packets leaked without it, and 0 with it. A reply that can't go back the way it came is dropped |
| **One managed table per interface, per family** | The reconciler keeps it current as a DHCP gateway, a PPP session or an IPv6 link-local router changes, and restores it when the link returns. Tables are visible in `/routing/table`, read-only |
| **With one WAN, nothing is compiled** | Don't disturb what doesn't need it |
| **Implicit rows are visible** | As `return-path` rows in `compile`, and in `/routing/rule` |
| **An error the box makes takes the WAN's address** | Its source came from the route it first had, which is another WAN's, and that WAN's ISP is the only one that would take it. So a pinned connection's errors are given this WAN's own address, and T-RETURN-3 reads it from a capture |

**A LAN using one WAN's addresses** has the same problem for traffic it starts: a host numbered from WAN2's delegated IPv6 prefix or routed block follows the default route to WAN1, whose ISP drops it. So a delegated prefix gets source rules automatically, and `routed-prefix` in `/ip/settings/interface` does the same for a routed block:

```text
from <prefix> lookup main suppress_prefixlength 0    # Local networks stay local
from <prefix> lookup return-wan2                     # Everything else leaves by WAN2
```

Spike 13 showed each line is needed: without the first, that host can't reach other local networks.

**Limits.**

- A stateless pair has no connection to record this on, so replies can't be pinned. Commit warns (W-FW-36), and a `/routing/rule` with `src-address` does the job for a routed block.
- Strict `rp-filter` on the interface drops the first packet, because the main table points at another WAN, so commit warns. The default is loose.
- A port forward from a WAN into a zone with a VPN kill switch sends replies out that WAN. That's what the port forward asks for, and commit warns, as it crosses the kill switch.
- Flow offload keeps the path on both families (T-RETURN-3). Offload works out the way back with the WAN as the output and no mark, and main answers that with the other WAN's default, which IPv6 refuses, so spike 13 never saw it offloaded, and IPv4 only takes on-link, so a client behind a gateway would have been lost. So each pinned interface also has `oif <wan> lookup return-<wan>` (A-59).

## Policy routing and kill switches

Steering is two parts, kept apart so each is simple:

1. `/firewall/mangle` marks traffic, using lists and any other match, with a `mark-routing` action.
2. `/routing/rule` matches the mark, or a plain source and destination, and picks a table.

For a VPN-only network, safety is layered, and any one layer holds on its own.

| Layer | How |
|---|---|
| Rule | `action=lookup-only-in-table` never falls through |
| Table | A terminal blackhole, applied before the rule (R-10) |
| Zone | `VPNCLIENTS -> INTERNET` has no accept |
| Established | Per-pair accept, so a moved flow is evaluated again |

T-LEAK runs each failure with the others removed, and with a positive control.

## Lint

Warnings can be acknowledged at commit. Errors can't. Each warning names the objects involved. There's one list of codes, in [settings/firewall.md](settings/firewall.md#lint-codes), and it says which earlier `L-` number each replaced.

## Connection logging

You can see what allowed a connection and what NAT did to it, in one record, written when the connection starts:

```text
12:01:03 TRUST>INTERNET vlan10>wan0 rule=trust-internet nat=wan-nat tcp
  192.0.2.10:51515 -> 198.51.100.20:443 became 203.0.113.1:40001 -> 198.51.100.20:443
```

A log rule alone can't do this. **In forward,** the rule is known, but source NAT hasn't happened. **At the end of postrouting,** the NAT is known, but the packet can't say which rule allowed it. So each accept and NAT rule logs a connection's first packet with its id, and the control plane joins those with the kernel's conntrack events using the connection id. Conntrack events fire at the very end of postrouting, after all NAT. Details are in [settings/firewall.md](settings/firewall.md#firewallconnection-log).

The compile view shows these log statements like any other.

**One place to look.** The web UI's History shows these records with the packet log's lines merged in, one row a decision: a rule's `log=yes` line of a connection it allowed is that connection's row, not a second row, and denied attempts and packets with no connection come from the packet log (A-4721). A rule's `log` switch is per packet and is mainly for stateless pairs; a stateful pair's connections are in the History without it.

## Debug tools

| Tool | What it answers |
|---|---|
| `/firewall/policy matrix` | Verdict and rule count per pair, unzoned interfaces, lint findings |
| `/firewall/rule compile <id>` | The exact nft for this rule or pair, from the candidate, without applying (R-33) |
| `/firewall/simulate src= dst= proto= dport= in-interface=` | Which route, which zones, which pair, which rule, which NAT. Offline, from the candidate or running config. |
| `/tool/firewall-trace` | Real packets, using nft trace, shown rule by rule with a filter and a time limit. Off by default. |
| `/firewall/alias-list lookup address=<ip>` | Every alias an address is in, why, and which rules use them |
| `/firewall/connection` | Live table with zones, the rule and NAT rule behind each connection, and kill by match |
| `/firewall/connection-log` | History of connections: what allowed them, what NAT did, for how long, and how much |
| Rule counters | Packets, bytes, last hit, per rule, surviving commits |

## Worked example

Mirrors the feature a real network needs. Addresses are documentation ranges.

```text
/firewall/zone add name=TRUST     interfaces=vlan10,mgmt-wg
/firewall/zone add name=INTERNET  interfaces=wan0
/firewall/zone add name=VPN       interfaces=vpn0
/firewall/zone add name=VPNCLIENT interfaces=vlan40
/firewall/zone add name=PUBLIC    interfaces=vlan123,vlan124

/firewall/policy add from=INTERNET to=PUBLIC tracking=stateless default-action=accept
/firewall/policy add from=PUBLIC to=INTERNET tracking=stateless default-action=accept

/firewall/rule add from=TRUST to=INTERNET action=accept name=trust-internet
/firewall/rule add from=VPNCLIENT to=VPN action=accept name=clients-vpn

/firewall/nat add action=masquerade out-zone=INTERNET src-alias=rfc1918 name=wan-nat
/commit message="base policy"
```

Results:

- A TRUST host reaching a public address routed through `vpn0` is **not** covered by `trust-internet`, and is dropped until `TRUST -> VPN` is allowed.
- A VLAN 40 client whose VPN route is gone is dropped, as `VPNCLIENT -> INTERNET` doesn't exist.
- Traffic between `wan0` and the public VLANs creates no conntrack entries and can't be NATed. Trying to add a NAT rule there fails the commit with E-FW-05.

## VRF interaction

Each VRF has its own routing, but one firewall table. Zones still work by interface. Interfaces in a VRF can belong to any zone, and a rule can additionally match a VRF. Conntrack zones keep overlapping addresses in different VRFs apart. See [settings/routing.md](settings/routing.md).
