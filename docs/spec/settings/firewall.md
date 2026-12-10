# Firewall settings

Zones, zone-pair policy, ordered rules, stateless pairs, NAT, mangle, aliases, services, connection tracking and flow offload. All of it compiles to one nftables table, `table inet flintwall`, applied as one atomic transaction.

Format and column meanings are in [README.md](README.md). Shaping is in [qos.md](qos.md).

**Evidence.** Sources are nft(8), the nftables wiki, the kernel `nf_conntrack-sysctl` and `nf_flowtable` docs, conntrack(8), and the reference docs of widely used routing platforms for the "Known as" names. `(code)` means confirmed by reading mainline kernel source on 2026-11-04, not by running it. Alpine's `linux-lts` may differ, and these points need a test on the shipped kernel. `(unverified)` means no primary source was found.

**Notation.** Any match accepts a leading `!` to negate it. `{list}` means an nft set or a list of values.

## Open problems

The zone model was checked while specifying it, and these problems came out. Each row gives the problem and the decision taken.

| # | Problem | Evidence | Proposed handling |
|---|---|---|---|
| P1 | **Established traffic can cross into a different zone pair.** A flow starts as `TRUST -> VPN`. The VPN route goes away and the route falls back to the WAN. The next packet reaches forward with `ct state established`, now as `TRUST -> INTERNET`. If that pair has a row at all, even one for a single host exception, its `established,related accept` passes the packet out the WAN. This breaks the kill switch and the core promise. | Reasoned from conntrack and hook behaviour. Conntrack state does not record the interface. Not yet reproduced on a test box; M0 includes that test. | Record the first-seen zones in the ct mark and make the established row check them: `established-pin` on `/firewall/policy`. **Decided: `yes` is the default on every stateful pair.** The pin is per zone, so failover between interfaces in one zone keeps working. See [04-firewall.md](../04-firewall.md). |
| P2 | **The stateless classifier's route lookup is not the real route lookup.** It uses loopback as the input interface and passes no L4 ports, and at raw priority it sees no mark set later. So it can name a different egress from the one the packet really takes. | `(code)` `nft_fib_ipv4.c`, `nft_fib_ipv6.c`. See [Classifier caveats](#classifier-caveats). | Fail closed in forward, count the misses, and lint the cases that can be detected. See E-FW-11 and W-FW-05. |
| P3 | **An alias is not always two sets.** nft(8) says the `interval` flag cannot be combined with `dynamic`, and that a set cannot both store ranges and take inserts from the packet path. A list that holds CIDRs and is also the target of `add-src-to-alias` needs four sets, and each rule using it becomes two nft rules. | nft(8) set flags table. | Compile to two sets normally and four for a packet-path target. The user sees one list, and the compile view shows the expansion. |
| P4 | **Stateless pairs involving `self` cannot use the classifier.** `fib ... oifname` returns empty for a local destination, and `oifname` as a fib result is rejected in the output hook. | `(code)` `nft_fib_ipv4.c` (`RTN_LOCAL`), `nft_fib.c` (`nft_fib_validate`). | Commit error in MVP (E-FW-12). Later compile forms: `fib daddr type local notrack` for `to=self`, and raw output with `oifname @zone notrack` for `from=self`. |
| P5 | **Lockout protection against "no management is opened implicitly".** A lockout row that accepts management traffic would be an implicit opening. | The two requirements conflict as worded. | Lockout protection opens nothing new. It is a commit guard and adds no row (A-05). See [Implicit rows](#implicit-rows). |
| P6 | **Offloaded flows skip every rule, and some flows skip route checks too.** Software-offloaded packets are not seen by any later hook. Flows sent with direct transmit (PPPoE, bridge) hold no cached route, so a route change does not tear them down. A policy commit also does not affect flows already offloaded. | Kernel `nf_flowtable` doc ("entries might get stale"). `(code)` `nf_flow_table_core.c`, `nf_flow_dst_check`. | Commit purges offloaded flows on any pair whose verdict changed, reading only the offloaded entries (the kernel filters the dump on the offload bit), and nothing at all where the table had no flowtable (A-816). An interface moved between zones ends only the offloaded flows that use it, by the records `offrec_v4` and `offrec_v6` keep of each flow's interfaces, and every flow with no record (A-2104, A-2105). W-FW-07 warns on `offload=yes` for a kill-switch pair. |
| P7 | **`any` needs a defined order, and same-zone traffic needs a defined pair.** A rule with `to=any` belongs to many pairs, and "visible order" must still mean one thing. Traffic between two interfaces of one zone is a pair too. Bridged traffic between ports never reaches the inet forward hook, so zones do not filter it. | The model as worded does not cover these. | `/firewall/rule` is one globally ordered list, and each pair sees its rules in that order. `A -> A` is an ordinary pair, denied by default. Intra-bridge filtering is listed in Omitted. |

## What the reference deployment needs

Each row marks the settings the deployment depends on. All are MVP.

| Need | Settings |
|---|---|
| About 20 zones, full matrix | `/firewall/zone`, `/firewall/policy`, matrix status |
| Host exceptions on most pairs | `/firewall/rule` with `src-address`, `dst-address`, the list matches, `in-interface`, `out-interface` |
| Public hosts through stateless pairs | `tracking=stateless`, `both-directions`, classifier, `track=` exceptions, E-FW-05 |
| VPN egress with kill switch | Real-egress zone matching, `established-pin` (P1), `/firewall/connection` purge, W-FW-07 |
| Lists filled from DHCP leases | Dynamic entries with `owner`, surviving commits |
| Addon changing forwarded ports at runtime | Dynamic `/firewall/service-list` with `set-ports`, `dst-service=<name>` on `/firewall/nat` |
| CAKE with custom overhead on PPPoE both ways | See [qos.md](qos.md), and E-FW-13 for how it interacts with offload here |
| PPPoE MSS | `/firewall/mangle` `action=change-mss` with `clamp-interface` |

## Compile model

### Chain order

Lower priority runs first in a hook. Kernel entries are listed so the order is complete.

| Hook | Priority | Chain | Holds |
|---|---|---|---|
| ingress | 0 (`filter`) | flowtable `ft` | Offloaded packets leave the normal path here, if `flow-offload` is on |
| prerouting | -400 | kernel defrag | Reassembly (`NF_IP_PRI_CONNTRACK_DEFRAG`) |
| prerouting | -300 (`raw`) | `raw_pre` | `chain=raw-prerouting` mangle rows, then `track=yes` exceptions, then `track=no` rules, then stateless pair notrack |
| prerouting | -200 | kernel conntrack | Packets not marked notrack get a conntrack entry |
| prerouting | -150 (`mangle`) | `mangle_pre` | `restore-mark`, `chain=prerouting` mangle rows |
| prerouting | -100 (`dstnat`) | `nat_pre` | dest-nat, redirect, netmap and nptv6 inbound |
| | | routing decision | Sets the real egress interface |
| forward | -150 (`mangle`) | `mangle_fwd` | **MSS clamp first**, then `chain=forward` mangle rows |
| forward | 0 (`filter`) | `forward`, policy drop | Zone dispatch to pair chains, then `unzoned-deny` |
| input | -150, 0 | `mangle_in`, `input` | `chain=input` mangle rows, then `to=self` pair chains, policy drop |
| output | -300, -150, 0 | `raw_out`, `mangle_out`, `output` | Router-originated traffic. `mangle_out` is `type route` so a mark change reroutes. Policy drop |
| postrouting | -150, 100 | `mangle_post`, `nat_post` | `chain=postrouting` mangle rows, then source-nat, masquerade, netmap and nptv6 outbound |

The raw and mangle chains are written only when they hold a rule (A-771): an empty one still costs every packet a pass through its hook. The nat chains and `input`, `forward` and `output` are always there; a connection already translated is translated from within the nat hooks.

**Why MSS clamp goes there.** A SYN-ACK is already `ct state established` in the reply direction, so a clamp placed after the established row would never see it. `mangle_fwd` runs before `forward` in the same hook, so the clamp sees SYN and SYN-ACK in every pair, stateful or stateless. `rt mtu` needs the route, so the clamp cannot go in prerouting.

**Why rules always see the real egress.** `forward` runs after the routing decision and before `nat_post`. So `out-interface` is the real egress, and an outbound rule matches the destination and the source before source NAT. It sees the destination after dest-nat. To match the destination as the client sent it, use `orig-dst-address`.

**Single filter chain.** `accept` ends only the current base chain, and a later base chain in the same hook still sees the packet. Flintwall generates exactly one filter-priority base chain per hook, so first-match-terminates holds.

**A rule's match is tested once (A-767).** A rule with a connection record, `log=yes` or an `add-*-to-alias` would need its match on each of those lines. Instead its match is one line in the pair chain, `<match> goto rl_<rule>_<from>.<to>`, and that chain holds the log, record and alias lines and then the verdict, in that order, with the rule's own tags, so a new packet that doesn't match the rule tests it once. A rule with `limit` or `quota` keeps its lines in the pair chain, as its record has to be decided on the same line as its verdict. The pair chain still reads in the rule list's order.

**A run of port rules is one map (A-769).** Four or more rules in a row whose whole match is a protocol and destination ports (literal ports and ranges, or a service whose ports are all in config) become one line, `meta l4proto . th dport vmap { tcp . 443 : goto rl_..., ... }`. Each protocol and port goes to the first rule in the run that holds it, so the first match still decides, and what a later rule shares with an earlier one is left out of its elements. A rule with anything else in its match (an address, a time, a source port, a service an owner sets the ports of) stays a line of its own and ends the run. The compile view shows the map; the lines it stands for are what a packet meets.

### Stateless pairs

For `tracking=stateless` on `TRUST -> PUBLIC`, the compile view shows this:

```text
chain raw_pre {
    type filter hook prerouting priority raw;
    iifname @z_TRUST fib daddr . mark oifname @z_PUBLIC notrack
}
chain pair_TRUST.PUBLIC {
    ct state != untracked counter log prefix "fw:TRUST>PUBLIC:stateless-miss " drop
    # ICMP error row, then the pair's rules, per packet:
    ct state untracked ip daddr 203.0.113.10 tcp dport 443 counter accept
    counter drop
}
```

Replies need their own pair: `PUBLIC -> TRUST` must also be stateless, with its own rules. The `both-directions` helper writes the mirror rule. With no conntrack there is no established shortcut and no `related`, so ICMP errors need the explicit `icmp-errors` row.

**Seeing what a stateless pair does** (A-4722). A stateless pair has no connections, so nothing of it is in the connection log, and the History's allowed rows are not there for it. What it drops is logged as any pair's is: `log-default` logs the default action's drops, and the stateless-miss row logs a tracked packet that reached the pair, each within `log-default-rate`; those lines are the History's denied rows and packet rows. What it accepts is not logged unless a rule sets `log=yes`, and then every packet it accepts is a line, within the rule's `log-rate` (or the settings' `log-rate`), so it never floods the log; those lines are the History's rows of kind packet, allowed. To tell whether a rule is used at all, read its counters and its **last hit**: every rule, NAT row and mangle row, and a pair's default action, shows its packets, bytes and when its counter was last seen to move (`last-hit`, about, to within the time between two reads), or since when it has not moved. The rules window shows it beside each counter, with a Hit filter.

**Validity of `fib daddr . mark oifname` at raw priority: confirmed from documentation and kernel source, not yet executed.**

- nft(8): "The oif and oifname result is only valid in the prerouting, input and forward hooks."
- `(code)` `nft_fib_validate` checks only the hook, never the chain priority.
- `(code)` `nft_fib_init` accepts the flags `DADDR | MARK` with the `OIFNAME` result.
- nft(8) shows `.mark` without `iif` in its own example: `meta mark set 0xdead fib daddr . mark type vmap {...}`.
- nft(8) requires `notrack` in a prerouting or output chain at priority -300 or lower.

The nft(8) grammar line reads `[ . { iif | oif } . mark ]`, which suggests `mark` needs `iif` or `oif`, but the page's own example contradicts that. Run `nft -c` on the shipped version as an acceptance test. Using `oifname` on the right-hand side of a named set lookup is `(unverified)` by example.

### Classifier caveats

All are `(code)` unless marked.

| Caveat | Effect |
|---|---|
| **Marks set later are not seen.** Raw is -300 and `mangle_pre` is -150. | `. mark` sees only a mark from `chain=raw-prerouting` or from tc ingress. |
| **Conntrack mark restore is not available.** Conntrack runs at -200, after raw. | A connection-mark-based route cannot be classified. |
| **Input interface is loopback** (`flowi4_iif` and `flowi6_iif` are `LOOPBACK_IFINDEX`). | A `/routing/rule` that selects on input interface does not match in the classifier's lookup, though it does in the real one. |
| **L4 ports are not in the lookup key.** | A `/routing/rule` with a port selector does not match. Source address, mark, IPv4 DSCP and L4 protocol are in the key. |
| **Multipath.** IPv4 takes `FIB_RES_DEV(res)` with no hash selection in this file. IPv6 behaviour is `(unverified)`. | For an ECMP route spanning zones, the classifier may name a different nexthop's interface from the real one. E-FW-11. |
| **Link state is ignored** (`FIB_LOOKUP_IGNORE_LINKSTATE`). | A route over a link-down nexthop can still be returned. |
| **Local destinations return empty** (`RTN_LOCAL`). | Traffic to the router is never classified. A port forward on a local address is safe from this notrack. |
| **Destination is pre-DNAT.** Raw runs before `nat_pre`. | A dest-nat on a routed non-local address is classified by its original destination. W-FW-06. |
| **Fragments.** Defrag at -400 runs before raw (nftables wiki priority table). | Stateless rules probably see reassembled packets when defrag is loaded `(unverified for notrack traffic)`. |
| **Cost.** Each classifier rule does a route lookup. | `iifname` comes first so only packets from relevant zones pay for it. |

**What a mismatch does.** Forward always evaluates the real pair, so a mismatch never passes traffic the real pair denies.

- Notrack set, but the real pair is stateful: the packet hits `untracked-drop`, unless a `track=no` rule matches.
- Notrack not set, but the real pair is stateless: the packet hits `stateless-miss`.

Both rows drop and count, and they appear in the matrix.

### Marks

Marks are named. A name gets a value the first time it is committed, and the registry stores that mapping. It never depends on rule position, and a value is not reused while the name exists. Layout (design, not a backend constraint):

| Field | Bits | Used by |
|---|---|---|
| packet mark | skb 0-11 | `mark-packet`, `packet-mark` |
| routing mark | skb 12-19 | `mark-routing`, `routing-mark`, `/routing/rule` |
| tin mark | skb 20-23 | `mark-tin`, and CAKE `fwmark=tin-mark` in [qos.md](qos.md). A tin by its number, not a name (A-492) |
| connection mark | ct 0-11 | `mark-connection`, `connection-mark` |
| from-zone and to-zone | ct 12-17, 18-23 | Connection zone display, `established-pin`, purge by zone |
| return path | ct 24-28 | [`return-path`](routing.md#ipsettings), up to 31 interfaces |
| no offload | ct 29 | A rule with `offload=no`, on its connections, which the offload rows skip (A-157) |
| spare | ct 30-31 | Nothing yet. Saved DSCP needs 7 bits, so if it's ever built it takes these, and 5 from the connection mark, or this bit back (A-53, A-157) |

## Shared match properties

`/firewall/rule`, `/firewall/nat` and `/firewall/mangle` all use these, except where a note limits one. Family-specific nft forms are generated per family. "Stateful only" means a commit error in a stateless pair and in a rule with `track=no`, because no conntrack entry exists.

A match of one family narrows the row to it: `ttl`, `ipv4-options` and `realm` are IPv4's, `hop-limit`, `flow-label` and `ip-header` IPv6's. On a row whose `family` is the other family alone it could never match, so it is refused (E-WHEN), and a form does not offer it there (A-4500).

### Settings

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| src-address | list of IP, CIDR, range; v4 and v6 mixed | any | src-address | `ip saddr`, `ip6 saddr` | MVP | yes | A literal of one family narrows the rule to that family |
| dst-address | list, as src-address | any | dst-address | `ip daddr`, `ip6 daddr` | MVP | yes | In forward this is the post-DNAT address |
| src-alias | list name | none | src-alias | `ip saddr @l_v4`, `ip6 saddr @l_v6` | MVP | yes | Dual stack, compiles once per family |
| dst-alias | list name | none | dst-alias | `ip daddr @l_v4`, `ip6 daddr @l_v6` | MVP | yes | |
| orig-dst-address | list, as dst-address | any | - | `ct original ip daddr`, `ct original ip6 daddr` | MVP | yes | Stateful only. Destination before dest-nat |
| orig-src-address | list, as src-address | any | - | `ct original ip saddr`, `ct original ip6 saddr` | MVP | yes | Stateful only. Source before source NAT |
| src-address-type | unicast, local, broadcast, multicast, blackhole, prohibit, unreachable | any | src-address-type | `fib saddr type` | MVP | yes | |
| dst-address-type | unicast, local, broadcast, multicast | any | dst-address-type | `fib daddr type` | MVP | yes | Needed for port forwards on a changing address |
| dst-interface | interface name | none | - | Owned dynamic set of that interface's addresses | MVP | yes | Destination is an address of this interface. Follows PPP address changes |
| protocol | list: a name or a number up to 255 | any | protocol | `meta l4proto` | MVP | yes | See [protocol on both families](#protocol-on-both-families). The names nft looks up in the C library rather than knowing itself (gre, esp, ah, ipip, ipv6, ospf, vrrp, pim, igmp, l2tp) compile as numbers: musl has no vrrp or l2tp, and its ipip is 94, where Linux's ipip tunnels are protocol 4, which is what `ipip` means here |
| src-port | list of ports and ranges | any | src-port | `th sport` | MVP | yes | Needs a port-bearing protocol |
| dst-port | list of ports and ranges | any | dst-port | `th dport` | MVP | yes | |
| dst-service | list of `/firewall/service-list` names | none | service | `meta l4proto . th dport @svc` | MVP | yes | Traffic to a service's ports and protocols. Live for dynamic services (A-115) |
| src-service | list of `/firewall/service-list` names | none | - | `meta l4proto . th sport @svc` | MVP | yes | Traffic from a service's ports, such as DNS replies from port 53 in a stateless pair. Live for dynamic services (A-115) |
| in-interface | interface name in the `from` zone | any | in-interface | `iifname` | MVP | yes | Name match, so it survives a PPP reconnect |
| out-interface | interface name in the `to` zone | any | out-interface | `oifname` | MVP | yes | Real egress. Not valid in `nat_pre` or `mangle_pre` |
| in-zone | list of zone names | any | in-interface-list | `iifname @z_<name>` | MVP | yes | NAT and mangle only. Rules use `from` |
| out-zone | list of zone names | any | out-interface-list | `oifname @z_<name>` | MVP | yes | NAT and mangle only. Rules use `to` |
| src-mac-address | MAC | any | src-mac-address | `ether saddr` | MVP | yes | Valid only where a link-layer header exists. Not on PPP or WireGuard ingress, and not on the box's own packets: refused on a rule from self and in mangle output (E-FW-96). Measured: a forwarded packet keeps it into postrouting (A-4765) |
| dscp | int, 0-63 | any | dscp | `ip dscp`, `ip6 dscp` | MVP | yes | |
| ttl | string: a number from 0 to 255, a range, or `gt:`, `lt:` or `ne:` and a number | any | ttl | `ip ttl` | MVP | yes | IPv4, so it narrows the rule to IPv4 |
| hop-limit | string, as ttl | any | hop-limit | `ip6 hoplimit` | MVP | yes | IPv6, so it narrows the rule to IPv6 |
| packet-size | string: 0-65535, or a range, with `!` | any | packet-size | `meta length` | MVP | yes | The whole packet, IP header included |
| tcp-flags | list: fin, syn, rst, psh, ack, urg, ecn, cwr, each with `!` | any | tcp-flags | `tcp flags` | MVP | yes | |
| tcp-mss | 0-65535, range | any | tcp-mss | `tcp option maxseg size` | MVP | yes | Also narrows `change-mss` |
| icmp-type | list: a name, or `type:code` per family | any | icmp-options | `icmp type`, `icmp code`, `icmpv6 type`, `icmpv6 code` | MVP | yes | Numeric form requires `family=ipv4` or `ipv6` |
| limit | rate/unit, burst, in packets or bytes | none | limit | `limit rate [over] N/unit burst N packets` | MVP | yes | Default nft burst is 5 packets. One bucket for the line, under a lock every CPU takes for each packet that reaches it: one-way small packets through a limited rule stopped at about 380 kpps on 4 CPUs in the [scaling runs](../../design/throughput-baseline.md#step-12c-the-rest-of-the-firewall) whatever the rate, so it belongs on traffic meant to be limited |
| dst-limit | string: rate[:burst],key[,expire[,ipv4-prefix[,ipv6-prefix]]], key one of src-address, dst-address, src-and-dst-address, dst-address-and-port, addresses-and-dst-port | none | dst-limit | Dynamic set of the row's own: `update @dl_<row>_<hash>_v4 { <key> timeout T limit rate N/unit burst B packets }`, the hash of the rate, burst, key, expiry and prefix | MVP | yes | Per-key rate limit. A key unseen for expire, 1m by default, is forgotten. Measured on 6.18.60: a burst of 4 let exactly 4 through per source, on each family. On a rule with a connection record, the record and the verdict are one line, so a packet uses the limit once A source address in the key is grouped by the prefixes, each IPv4 address and each IPv6 /64 by default, as a host's addresses are many in one /64; a key with no source address takes none. An element keeps the limit it was made with, and a set keeps its type, so a changed rate, burst, key, expiry or prefix is a new, empty set (A-2975): a source already in the old one is held to the new limit at once. A full set (65,536 keys) adds nothing, and the rule then does not match a new key: the next line counts it in `limit-untracked` and, with `limit-when-full`, refuses it. A rule's status says how many keys it tracks |
| nth | string: every:index, such as `3:0` | none | nth | `numgen inc mod N R` | MVP | yes | A counter of this row's packets |
| random | int, 1-99 | none | random | `numgen random mod 100 < N` | MVP | yes | |
| hash-split | string: keys:denominator:remainder, keys of src-address, dst-address, src-port, dst-port and protocol joined by `+` | none | per-connection-classifier | `jhash <keys> mod N seed 0x0 R` | MVP | yes | |
| symmetric-hash | string: denominator:remainder | none | - | `symhash mod N R` | MVP | yes | Same value both directions |
| ip-header | list: hop, dst, route, mh, each with `!` | any | header | `exthdr <type> exists` | MVP | yes | IPv6, so it narrows the rule to IPv6. `frag`, `ah` and `esp` are in Omitted |
| ipv4-options | list: lsrr, ssrr, rr, ra, each with `!` | any | ipv4-options | `ip option <name> exists` | MVP | yes | nft(8) names these four only. Other values are in Omitted |
| priority | int, 0-4294967295 | any | priority | `meta priority`, written as major:minor | MVP | yes | |
| packet-mark | name or `no-mark` | any | packet-mark | `meta mark & mask` | MVP | yes | |
| routing-mark | name or `no-mark` | any | routing-mark | `meta mark & mask` | MVP | yes | |
| connection-mark | name or `no-mark` | any | connection-mark | `ct mark & mask` | MVP | yes | Stateful only |
| connection-state | list: new, established, related, invalid, untracked | any | connection-state | `ct state` | MVP | yes | Stateful only, except `untracked`. On a NAT row only new and related. On a rule, refused where the pair's implicit rows make a value never true, or always true: see [Where a match can be true](#where-a-match-can-be-true) |
| connection-nat-state | list: srcnat, dstnat | any | connection-nat-state | `ct status snat`, `ct status dnat` | MVP | yes | Stateful only. On a NAT row only dstnat, on a source-side row. srcnat never on a rule to self. See [Where a match can be true](#where-a-match-can-be-true) |
| connection-type | list: ftp, tftp, sip, h323, irc, pptp, sane, snmp, snmp-trap, amanda, netbios-ns | any | connection-type | `ct helper "<kernel name>"`, or a set of them | MVP | yes | Stateful only. Connections a helper of these `/firewall/helper` types let in, such as FTP's data connection: nft's `ct helper` reads the helper of the connection's master, so it's the expected connection that matches, not the control connection. `h323` is `RAS`, `Q.931` and `H.245`. By type, as the kernel knows no row's name: two rows of one type can't be told apart. W-FW-60 says when no rule attaches that type (A-112, A-250) |
| connection-bytes | string: bytes or a range, with `!` | any | connection-bytes | `ct bytes` | MVP | yes | Stateful only. Both directions. Needs `acct=yes`. A pair accepts what's established ahead of its rules, so it's mainly for mangle rows, where a flow's later packets are seen. Measured on 6.18.60 by T-REACH-1 with `acct=yes` from boot: a connection's first packet is already counted (`ct bytes 1-1000000000` held for every first packet in a rule and in a NAT chain, IPv4 and IPv6); an earlier note said it saw 0, which was not reproduced |
| connection-limit | string: count, or count,ipv4-prefix,ipv6-prefix | none | connection-limit | Dynamic set of the row's own, the count and prefix in its name: `add @cl_<row>_<count>_<prefix>_v4 { ip saddr & <mask> ct count over N }` | MVP | yes | Stateful only. Matches when a source, or its prefix, has more than count connections, this one among them, so with `action=drop` count is what it can hold. Measured: 2 held per source at 2, and 2 across a /24 at 2,24,64. An element keeps the limit it was made with, measured on 6.18.60, so a new count or prefix is a new, empty set: before A-821 the set kept its name, and a source already in it kept the old limit until it held no connection. Only connections opened since then count. A rule's status says how many sources it tracks. For a pair's whole traffic, with a view of who's over, see `source-connection-limit` on `/firewall/policy` IPv4 sources are each address and IPv6 sources each /64 unless the setting gives a prefix (A-2975), as the pair's own limit does. A full set adds nothing and the rule then does not match a new source: the next line counts it in `limit-untracked` and, with `limit-when-full`, refuses it |
| connection-direction | original, reply | any | - | `ct direction` | MVP | yes | Stateful only. Not on a NAT row, which sees only a connection's first packet (always original). On a rule, reply reaches it only for a flow that moved from another pair or with the reverse pair's implicit-established off |
| ipsec-policy | in or out, ipsec or none | any | ipsec-policy | `meta secpath exists`, `ipsec {in\|out} ...` | Later | yes | No IPsec path exists yet. `meta secpath` is `(unverified)` |
| realm | int, 1-65535 | any | realm | `meta rtclassid` | MVP | yes | IPv4, so it narrows the rule to IPv4 |
| flow-label | int, 0-1048575 | any | - | `ip6 flowlabel` | MVP | yes | IPv6, so it narrows the rule to IPv6 |
| packet-type | host, broadcast, multicast, other | any | - | `meta pkttype` | MVP | yes | Not for the box's own packets, which are all host (measured: multicast and broadcast pings from the box counted 0 as multicast or broadcast): refused on a rule from self and in mangle output (E-FW-96) |
| owner-user | string: a user's name, a number, or `addon:<name>` | any | - | `meta skuid` | MVP | yes | `from=self` only, E-FW-15. On a NAT row source-side only, and on a mangle row not in raw-prerouting, prerouting or forward (E-FW-96). Measured: in mangle input it can hold, for a packet the kernel has already matched to a local socket. `addon:<name>` is resolved to the addon's uid; for an addon that isn't installed the rule matches nothing, with the reason in the compile view (M9) |
| os-fingerprint | name, ttl mode | any | - | `osf [ttl {loose\|skip}] name` | Later | yes | Needs a loaded signature database |
| socket-match | transparent, mark, wildcard | any | - | `socket {transparent\|mark\|wildcard}` | Later | yes | |
| sctp-chunk | list of chunk types | any | - | `sctp chunk <type> exists`, any of them | MVP | yes | |
| time | string: days, a time of day, or both, such as `mon,fri 08:00-17:30` | any | time | `meta day`, `meta hour`, written in UTC | MVP | yes | In the box's time zone, and a range past midnight runs into the next day. One space separates days from hours (`mon08:00-17:00` is refused, as the compiler once read it as every day), a range can't start and end at the same minute, and the compiler refuses any text it can't read exactly, so the rule matches nothing instead of a wider window. The kernel compares the day and the hour in UTC, and nft moves only the hour into UTC as it loads them, so the compiler writes both in UTC itself, cut at UTC's midnight, and runs nft in UTC. When the zone's offset changes, at a daylight saving change or when the zone does, the text changes, and those rows reload with no commit, within a second (A-117, A-158) |
| tls-sni | list of hostnames, with `*.` wildcards, or an alias of type `host` holding names | any | tls-host | Userspace check through `nft queue`. See [04-firewall.md](../04-firewall.md) | Later | yes | Nice to have. TCP only, and stateful pairs only |

### Protocol on both families

`protocol=icmp` on `family=both` matches ICMP **and** ICMPv6. It is never silently IPv4 only. It compiles to `meta l4proto { icmp, ipv6-icmp }`.

- `icmp-type` by name compiles once per family with the right numbering. Example: `echo-request` becomes `icmp type echo-request` and `icmpv6 type echo-request`.
- A name that exists in only one family, such as `nd-neighbor-solicit`, narrows the rule to that family and shows that in `effective-family`.
- A numeric `type:code` on `both` is a commit error (E-FW-08), because the numbers differ between families.
- `protocol=ipv6-icmp` with `family=ipv4` is a commit error.

### Omitted

| Setting | Where it comes from | Why it is left out |
|---|---|---|
| content | Payload string match | No string match statement in nft(8). Raw payload offsets cannot search, and matching a payload is unreliable under encryption and segmentation |
| tls-host | TLS SNI match | Same limit as content. Needs a userspace queue or external DPI |
| layer7-protocol | Regex over the first packets of a connection | No nftables equivalent. Slow, easy to evade, and blind to encrypted traffic |
| psd | Port scan detection heuristic | No nftables equivalent. Approximate it with `dst-limit` and an alias-list add rule |
| p2p | Peer-to-peer signature match | No nftables equivalent, and documented elsewhere as deprecated |
| hotspot | Captive portal state match | No captive portal feature exists to supply this state |
| in-bridge-port, out-bridge-port, and their list forms | Bridge port match in the IP firewall | Needs bridged traffic passed through IP hooks. Flintwall keeps L2 out of the zone model |
| ingress-priority | Priority taken from VLAN, WMM or MPLS on receive | Linux has no such packet field in the inet family. Use `dscp` or `vlan-id` |
| connection-rate | Live per-connection byte rate | No nftables match. `ct avgpkt` and `ct bytes` are not rates |
| in-interface-list, out-interface-list | Named groups of interfaces | Zones are the interface groups, and a second grouping would break the "one zone per interface" model. Mapped to `in-zone` and `out-zone` |
| ipv4-options values no-record-route, no-router-alert, no-source-routing, no-timestamp, timestamp, any, none | IPv4 option match | nft(8) `ip option` lists only lsrr, ra, rr and ssrr. `!` covers the negative forms |
| vlan-id | VLAN tag match | Measured on 6.18.60: `vlan id 10` in an inet prerouting chain counted 0 of 8 packets that arrived tagged, with receive VLAN offload on and off, IPv4 and IPv6, while `iifname` of the VLAN interface counted them. The tag is gone before an inet hook sees the packet. Match the VLAN interface by `in-interface` or a zone (A-156) |
| connection-label | Conntrack label match | nft names labels only from `/usr/share/connlabel.conf`, which nothing here writes, and a bit number from 0 to 127 matches only what something else set, as no row here sets a label of its own. The labels are a port forward's with a companion (A-820), each a number of the `companion-label` pool, so a bit there would match whichever forwards hold it. Measured with nft 1.1.6: a name is refused, a bit number taken (A-156) |
| fragment, and ip-header value frag | Whether a packet is a fragment | Measured on 6.18.60, IPv4 and IPv6, through a router whose table uses conntrack, as every Flintwall table does: of 3,000-byte datagrams the sender fragmented, `ip frag-off & 0x1fff != 0`, `ip frag-off & 0x2000 != 0` and `exthdr frag exists` counted 0 in raw prerouting and 0 in forward, tracked or not, as the kernel reassembles at -400 first. With no conntrack in the namespace the same rules counted every fragment, so the match works, and could never be true here (A-156) |
| ip-header values ah, esp | IPv6 AH and ESP as extension headers | nft 1.1.6 refuses `exthdr ah` and `exthdr esp` as a syntax error. `protocol=ah` and `protocol=esp` match them as the packet's protocol (A-156) |

## Where a match can be true

A match the place its row compiles into can never see true is a row that never matches, which for a drop is a deny that silently never happens; a match that is always true there says something the row doesn't do. Each is refused (A-4760): where the row itself says enough (its `from`, `to`, `action`, `chain`, `track`, `stage`), the form doesn't offer the field or the value and says why, and the core refuses it with the object's own code; where it depends on the pair's policy rows, the core refuses it at commit (E-FW-96, E-FW-97). The table is `fw.Reachability` (`internal/schema/firewall/reach.go`), held complete by T-REACH-4, and each line is evidence from T-REACH-1, which puts the compiler's own match text where a row would sit and counts what the kernel lets through, IPv4 and IPv6, with a control at the same place or the same packets one hook earlier.

What reaches a rule in a stateful pair is what its implicit rows leave: new connections, and established and related packets only of a connection the established accept doesn't take, which with `established-pin=yes` (the default) is a flow that moved here from another pair (its route changed), or anything with `implicit-established=no`. Measured: a moved flow's packets reached the rules as established, original, source-translated and related, and its replies as reply; with `established-pin=no` none did; with `implicit-established=no` and `implicit-invalid-drop=no` established and invalid did.

| Object | Field or value | Never true in | Always true in | Why | Evidence |
|---|---|---|---|---|---|
| rule | `connection-state` established, related | a pair with `established-pin=no` and `implicit-established=yes`, both ways; stateless; raw | | The established accept takes them first | Moved flow 4 of 4, pin off 0, implicit off 4 |
| rule | `connection-state` invalid | a pair with `implicit-invalid-drop=yes`; stateless; raw | | The invalid drop runs first | 0 at the rules, 2 above them; 4 with the drop off |
| rule | `connection-state` untracked | a stateful pair with no `track=no` rule below; raw | a stateless pair | The untracked drop runs first; notrack is decided after raw | 0 below a `track=no` rule, 2 above; every stateless packet |
| rule | `connection-state` new | stateless; raw | where nothing else can reach the rules | | |
| rule | `connection-direction` reply | where the reverse pair's established accept takes every reply; stateless; raw | | | Moved flow 4, pin off 0 |
| rule | `connection-direction` original | stateless; raw | where no reply can reach the rules | A connection's first packet is original | |
| rule | `connection-nat-state` srcnat | to self; where established can't reach the rules | | Source NAT is applied after the rules | 0 for first packets, to self 0, moved flow 8 |
| rule | `connection-nat-state` dstnat | from self, unless established can reach the rules | | The box's own connections are never destination-translated | A port forward's first packet 1, a redirect to the box 2 |
| rule | `connection-type` | where established can't reach the rules | | An expected connection's packets are related, then established | By reading |
| rule | `in-interface` | from self | | | 0 for the box's own packets |
| rule | `out-interface` | to self; raw | | | By reading |
| rule | `owner-user` | from a zone (E-FW-15) | | Only the box's own traffic has a local socket | |
| rule | `src-mac-address` | from self | | No link-layer header yet | 0, and 0 negated |
| rule | `packet-type` | from self (host always, others never) | | | host every packet, multicast and broadcast 0 |
| NAT | `connection-state` established, invalid, untracked | everywhere (not offered) | | A NAT chain runs for a connection's first packet only | 0 in the NAT chain, 23, 4, 6 at the same hook |
| NAT | `connection-direction` | (not offered) | original | | reply 0 |
| NAT | `connection-nat-state` srcnat | everywhere (not offered) | | Nothing is source-translated before it | 0, 0 |
| NAT | `connection-nat-state` dstnat | a destination-side row | | It's the row itself that would translate | prerouting 0, postrouting 1 |
| NAT | `owner-user` | a destination-side row | | A packet that arrives has no local socket | prerouting 0, postrouting 2 |
| NAT | `icmp-type` of a type that can't start a connection | everywhere | its negation | Only echo, timestamp, information and address mask requests start one (IPv6: echo request, node information query) | echo-reply 0 and destination-unreachable 0 in the NAT chain, 8 and 7 at the hook |
| mangle | connection matches, untracked too | raw-prerouting | | Conntrack and the stateless classifier come after | untracked 0 at -301 |
| mangle | `owner-user` | raw-prerouting, prerouting, forward | | | 0, 0; input 2 (a socket matched early), output 11 |
| mangle | `src-mac-address`, `packet-type` | output | | | 0; postrouting keeps a forwarded packet's MAC |
| mangle | `in-interface`, `in-zone` | output | | | 0 |
| mangle | `out-interface`, `out-zone` | raw-prerouting, prerouting, input | | Ahead of routing | By reading (E-FW-17) |

Every other match field reads only what the packet carries, or the box's own state (a rate, a time, a route lookup), the same in every context (`fw.Anywhere`; T-MATCH-1).

**The either-port match is gone** (schema version 6, A-5072). `port` matched the source port or the destination port; there is one way to say a port now, `src-port` and `dst-port`. Both on one row is an and, the source port and the destination port, so an either is two rows. **On upgrade** a stored row with `port` becomes two rows with every other field and its disabled state kept: the first with the ports as `src-port`, the second, right after it, as `dst-port`, a name suffixed `-src` and `-dst`, each with a comment that starts `Split on upgrade:` which N-FW-2 shows until the comment changes. A negated port (`!53`) held for both sides at once, so it stays on both: a row whose port was negated alone is one row with it on `src-port` and `dst-port`. A row that cannot be split to two rows meaning the same, as it has `src-port` or `dst-port` of its own, or a `src-service` or `dst-service`, is disabled with the port in its comment, never widened. A packet with the port on both sides now matches both rows, which has no effect on a terminal action. A text export or a staged change that still gives `port` is refused with the way to write it: it cannot be two rows without the row it is part of. 

**On upgrade** (schema version 5, A-4764): a stored row with a condition that could never be true where it compiles, decided by the row alone, is disabled, the condition taken out and written into its comment with why, and N-FW-1 names it until the comment changes; a condition that was always true is dropped; a list item that was never true is dropped from the list. A row is never widened. What depends on the pair's policy rows is not migrated, as a staged change hasn't got them: the next commit refuses it (E-FW-96, E-FW-97) and names the row.

## /firewall/zone

A zone is a named set of interfaces, compiled to one nft `ifname` set. `self` (the router) and `any` (every zone) are built in. Every interface is in at most one zone.

**Backend:** nftables named set `z_<name>` of type `ifname`. Elements are updated within the commit transaction.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, `[A-Za-z0-9_-]`, 1-16 chars | required | zone name | Set name `z_<name>` | MVP | yes | Length keeps log prefixes short. `self` and `any` are reserved |
| interfaces | list of interface names | empty | interface list members | Set elements, `ifname` | MVP | yes | A name need not exist yet. PPP interfaces come and go, and the name stays valid |
| color | none, red, orange, yellow, green, teal, blue, purple, pink, grey | none | - | Control plane | MVP | yes | How this zone is shown across the UI. It has no effect on the firewall |
| comment | string | empty | comment | Control plane | MVP | yes | |
| management | list from `/system/service` (ssh, web, api, snmp) | empty; ssh, web, api on a zone with `role=management` | - | Visible `management` row in `<zone> -> self` | MVP | yes | Explicit, per zone. Nothing opens by default on a zone of any other role. Unset on a zone with `role=management`, it's `ssh`, `web` and `api`, not `snmp`, and an empty list there opens nothing (A-839). sshd's `allowed-zones`, the failsafe, the simulator, the box CA's names and the lockout and session checks all read the same value. `snmp` is snmpd's listen ports from the enabled `/system/snmp/user` rows' `allowed-from`, one line for each family, and none for a family no user allows (A-231) |
| management-src-alias | list name | none | - | `ip saddr @l_v4`, `ip6 saddr @l_v6` on that row | MVP | yes | Narrows the zone's built-in management accept to the alias's sources. Unset, it's any source arriving on the zone's interfaces, from beyond its subnet too (the match is the interface, not an address). A service's own `allowed-from`, and snmp's users' sources, narrow it further either way. A rule of the operator's own to `self` isn't limited by it. Traced in the lab, IPv4 and IPv6, by `TestManagementSourceAliasTraced` (A-2640) |
| ct-zone | int, 1-65535 | none | - | `ct zone set` in `raw_pre`, `raw_out` | Later | flap | For overlapping address space. nft(8): must be set at raw priority |
| rpf | no, strict, loose | no | reverse path filter | `fib saddr . iif oif missing drop`, or `fib saddr oif missing drop`, first in `raw_pre`, counted in `p_rpf_<zone>` | MVP | yes | Sysctl-based filtering is in `/ip/settings`. Strict breaks asymmetric paths. The unspecified source, `0.0.0.0` or `::`, is let by for DHCP and duplicate address detection. `TestZoneRPF` reads each mode from traffic on both families |
| role | internal, wan, vpn, management | internal | - | Control plane | MVP | yes | What the zone is, for the checks and defaults that need to know (A-720, A-839). `internal`, the default, is the inside. `wan` is an internet-facing zone, and any number of zones may carry it: no addon may listen on it (E-ADDON-1), its pairs have a per-source connection limit and rate by default (`source-connection-limit`, `source-connection-rate`, A-821, A-835), and LLDP is off on its ports. `vpn` is a tunnel's zone: LLDP is off on its ports, and otherwise it's as `internal`. `management` is an out-of-band management port: its `management` defaults to ssh, web and api, its pairs have no per-source default, LLDP runs on it as on `internal`, and a WAN zone accepting into it is W-FW-68. A zone left at the default that looks like a WAN is W-FW-62; any role set, `internal` included, silences it. No other effect on the rules. The setup checklist's WAN item (A-326) sets `wan` on the zone it makes (A-720) |

**The failsafe table's ICMPv6 (A-1200).** The failsafe is what is loaded when a revert has failed: drop everything, except loopback, replies, and the ways in that the ssh management row gave. Its ICMPv6 is narrow. On every interface it accepts: the error types (destination unreachable, packet too big, time exceeded, parameter problem), neighbour solicitation and advertisement at hop limit 255 (the box resolves neighbours and answers duplicate address detection), and multicast listener discovery (query, report, done, version 2 report) from link-local sources, as a snooping switch stops delivering the solicited-node group to a host that does not answer queries, and the box then cannot be resolved. On the management interfaces only (those of the enabled zones that manage ssh while ssh is on, or web while web is on, so a box managed over the web UI alone keeps its addresses and default route, A-4060): echo request, router solicitation, router advertisement and redirect, the last two from a link-local source at hop limit 255. A router advertisement on any other interface is dropped, so the kernel's `accept_ra` has nothing to learn from there, and a WAN's advertised default route ages out while the failsafe holds. Nothing else is accepted: the firewall settings have no knob for the failsafe, by design.

**What the failsafe holds back in output, and how it combines with the boot table.** Its output chain drops what the core's table holds back: the helper users (the login helper, the web side, the capture user, the connection log's user and the pairing account), each installed addon's uid, and the virtual-MAC macvlans (nothing says this box is their master, as in the core's table with its speak set empty). The web side's answers to connections it was handed go out ahead of its drop, as in the core's table, so the failsafe's web way in (A-1562) answers; a new connection from it is still dropped (A-4060). It accepts the replies to the box's own DHCP clients on the management interfaces, DHCPv4 (UDP 67 to 68) and DHCPv6 from a link-local source (UDP 547 to 546), as conntrack cannot pair them. Once the failsafe table has loaded, it removes the boot table (`flintwall_bootstrap`) in a transaction of its own (A-3613): both hook at the same priority, so a packet must pass both, and the boot table lets in port 22 only.

**Where the failsafe's ways in come from (A-3949, A-4062).** The ways in are those of the config last applied, the one an apply was on its way to, and the last running config compiled, so a restore that failed after the compile and before the firewall's apply still knows them. When none of the three is known (a restore that failed before anything compiled, as when the number pools or a compile failed at boot), the boot table's own SSH line on the management port is read back from the kernel and becomes the failsafe's way in, its port the management interface, and the boot table stays. With no boot table either, the failsafe loads with no way in, and its alarm says only the console reaches the box.

**The other subsystems in the failsafe state (A-3948, A-4061).** The HA subsystem faults every VRRP instance through its track file, and the routing daemon is stopped, for as long as the failsafe alarm stands: see [ha.md](ha.md#the-failsafe-state-a-3948) and [routing.md](routing.md#the-failsafe-state).

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| interfaces-present | netlink link list | - | MVP | Which member names exist now |
| interfaces-absent | netlink link list | - | MVP | Members with no live interface, such as a PPP link that is down |
| pair-count | Compiled policy | - | MVP | Explicit pairs that involve this zone |
| builtin | Control plane | - | MVP | True for `self` and `any` |

### Actions
| Action | What it does | Tier |
|---|---|---|
| compile | Show the nft set and the dispatch entries for this zone, from the candidate, without applying | MVP |

### Validation
- **E-FW-01:** an interface listed in two zones is an error. `Interface "{if}" is in both zone "{a}" and zone "{b}". An interface can be in only one zone.`
- **E-FW-02:** a zone named `self` or `any`, or an interface assigned to either, is an error.
- **W-FW-01:** an existing interface in no zone is a warning. `Interface "{if}" is in no zone. All traffic through it is denied. A zone alone won't let traffic through: each pair needs a rule or an accepting policy, and that includes between a zone's own interfaces.` A port of a bridge or a member of a bond is never warned about, as the firewall never sees it: it sees the bridge or the bond. The Ethernet parent of an enabled PPPoE client is never warned about either: the session's frames on it aren't IP, and the session's own interface is the one that has a zone (A-862). A disabled client's parent is warned about, as it carries IP then. Every PPPoE and L2TP client's own session interface is warned about when it is in no zone, with or without an address row (a session's address comes from its peer; A-879), and a disabled client's is listed as any disabled interface is.
- **W-FW-02:** a zone with no interfaces is a warning. Its rules match nothing.
- **W-FW-62:** a zone whose `role` is left at the default, `internal`, that looks like a WAN is a warning (A-720): `zone {z} looks like a WAN but its role is left at the default, internal`. It looks like one when an interface in it has a DHCP or DHCPv6 client, is a PPPoE or L2TP client or the interface one runs over, or carries a default route of the main table on either family, by its gateway's connected prefix, its interface by name, or a link-local gateway on it (A-720). Set `role=wan`, or set `role=internal`, `management` or `vpn` to say what it is; any role set silences it.
- **W-FW-68:** a pair from a zone with `role=wan` to one with `role=management` that accepts anything is a warning (A-839): the policy row's `default-action=accept`, or an enabled `accept` rule in that pair, a rule from or to `any` or with `both-directions` among them. One warning a row. `zone {wan} has role=wan and zone {mgmt} role=management, and {how}, so the management port can be reached from the internet`.
- **W-FW-69:** a `masquerade` row that covers IPv6 (`family` `ipv6` or `both`) and leaves by a PPP client whose IPv6 is delegation-only is a warning (A-861). A PPPoE or L2TP client is delegation-only when IPv6CP is on and it has no SLAAC address, `ipv6-autoconf=no` or `accept-ra=no`, and no enabled `/ipv6/dhcp-client` on it requests `address`: the session then has a link-local address and the delegated prefix, and nothing for the translation to use, so the LAN's IPv6 fails with nothing said. The row leaves by the client when `out-interface` names it or `out-zone` includes a zone holding it. `masquerade {name} includes IPv6 and leaves by {interface}, a PPP client whose IPv6 is delegation-only ... turn ipv6-autoconf on, or have a /ipv6/dhcp-client on {interface} request address; or give the row family=ipv4`. The live half is the `no-address` status and the `masquerade-no-address:<row>` alarm.
- **W-FW-70:** a `source-nat` row whose `to-addresses` is held on an interface (`/ip/address`), or is in its `routed-prefix`, and that has no `out-interface` naming that interface or `out-zone` whose interfaces all hold it, is a warning (A-1302): when that interface's default fails over, even new flows would leave by the next WAN with its address, which that provider drops. An address on a loopback, such as one of a block announced by BGP over every WAN, is valid by any of them and isn't warned of. `{to} is on {interfaces}, and this rule can translate traffic leaving by another interface: ... Set out-interface to {interface}, or an out-zone of it alone`
- `self` and `any` cannot be deleted or edited.

## /firewall/policy

One row per ordered zone pair: default action, tracking mode, logging and offload. A pair with no row is deny, with no implicit accept rows, and the matrix shows it as such. So an unconfigured pair, or a new interface, passes nothing.

**Backend:** one nft chain `pair_<from>.<to>`, as a zone's name can't hold a dot, plus a dispatch entry in `forward`, `input` or `output`. Stateless pairs also add a classifier rule in `raw_pre`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| from | zone or `self`. `any` is refused by E-FW-04 | required | source zone | Dispatch on `iifname @z_<from>` | MVP | yes | `any` is not valid on a policy row |
| to | zone or `self`. `any` is refused by E-FW-04 | required | destination zone | Dispatch on `oifname @z_<to>` | MVP | yes | `from=to` is the same-zone pair |
| default-action | accept, drop, reject | drop | zone default action | Last row of the pair chain | MVP | yes | |
| reject-with | icmp-admin-prohibited, icmp-no-route, icmp-address-unreachable, icmp-port-unreachable | icmp-admin-prohibited | reject-with | `reject with ...` | MVP | yes | With `default-action=reject`. No `tcp-reset`: a pair's default row matches every protocol, so the answer is an ICMP error; a TCP reset is a rule's own choice (`protocol=tcp`). W-FW-74 when it is set and `default-action` is not `reject` |
| tracking | stateful, stateless | stateful | - | Stateful: `ct state` rows. Stateless: `notrack` in `raw_pre` | MVP | flap | Existing connections stop matching. Reply pair must match, see W-FW-03 |
| log-default | yes, no | no | log | `log prefix "fw:<from>><to>:default-<action> "` on the default row | MVP | yes | Stable prefix, see `/firewall/settings` |
| log-default-rate | rate/unit | from `log-rate` | limit | `limit rate` before `log` | MVP | yes | Protects logs during a flood |
| log-default-per-source | `none`, or a rate such as `1/second`, with an optional `:<burst>` | none | per-source log limit | A dynamic set per family, `ls_<from>.<to>_<budget>_v4` and `_v6`, size 65,536, timeout 60 s, keyed on `ip saddr and 255.255.255.0` and `ip6 saddr and ffff:ffff:ffff:ffff::`. The log line counts what reached it and jumps to a chain of its own: `update @set { <key> limit rate over <budget> } counter return`, then `<key> != @set counter` for a network the full set had no room for, then the line's shared `limit rate` and `log` | MVP | yes | On `log-default` and the pair's rules' `log=yes` lines, not the invalid, untracked or stateless-miss rows. Each source network, its /24 or /64, spends its own budget first, so one source, or a flood spoofed inside one network, can't take the shared limit and hide another network's drops. Burst 2 unless given. A network with no room in a full set is counted and left to the shared limit alone. A new budget is a new, empty set. Sources spread over many networks still share the shared limit (A-763) |
| offload | yes, no | no | flow offload | `flow add @ft` on `ct state established`, TCP and UDP | MVP | yes | Needs `flow-offload` on. Stateful only. Hits skip all rules, see P6. An L2TP session's flows are never offloaded (A-842) |
| established-pin | yes, no | yes | - | Established row becomes `ct state established,related ct mark & <zones> == <pair> accept`, per direction | MVP | yes | Decided, see P1. With `yes`, a flow that moves to another pair gets no established shortcut there. Zone-level, so failover within a zone is unaffected |
| implicit-established | yes, no | yes | - | `ct state established,related accept` | MVP | yes | Stateful only. Turning it off is allowed but breaks most traffic, so W-FW-08 |
| implicit-invalid-drop | yes, no | yes | - | `ct state invalid drop` | MVP | yes | Stateful only |
| implicit-icmp-errors | yes, no | yes | - | `icmp-errors` row | MVP | yes | Turning it off breaks PMTUD, so W-FW-08 |
| log-invalid | yes, no | no | log | `log prefix "fw:<from>><to>:invalid-drop "` | MVP | yes | |
| comment | string | empty | comment | Control plane | MVP | yes | |
| helpers | - | - | - | - | Omitted | - | Replaced by `helper=` on a rule, with `/firewall/helper` (A-112), so a helper applies to the traffic one rule names, not a whole pair |
| ct-timeout-policy | list of `/firewall/ct-timeout-policy` names, up to 4 | none | timeout policy | `ct timeout set "<object>"` on each line of the pair that accepts a new connection: its rules, after each one's own, its default if that's accept, and its implicit accepts | MVP | yes | Every connection this pair accepts, at most one per protocol and family (E-FW-46). The first set is what a connection keeps, measured, so a rule's own comes first on its line and wins. Not on a stateless pair (E-FW-47) (A-171) |
| source-connection-limit | `auto`, `none`, or a count, 1-9999999 | auto | connection limit per source | A dynamic set per family, `pcl_<from>.<to>_<count>_<prefix>_<size>_v4` and `_v6`: `ct state new add @set { ip saddr and <mask> ct count over <count> } goto pclo_<from>.<to>`, after the pair's implicit drops and ahead of its implicit accepts and rules | MVP | yes | The most connections one source, or its prefix, holds in this pair: its next new ones are refused, while the ones it has carry on (what's established is accepted ahead of this line), and so does every other source. `auto` is 1,024 on a pair from a zone with `role=wan`, whether the pair has a row or only rules, and none on every other pair, a management port's (`role=management`) always among them, so the operator's way in isn't held by a limit they didn't set (A-839); `none` turns it off, which W-FW-65 warns about on a WAN pair. Only connections opened since the limit last changed count: a change is a new, empty set, as an element keeps the limit it was made with (measured on 6.18.60). conntrack takes a connection off its source's count when it's gone, and counts none in `TIME_WAIT` or `CLOSE`, so a source that opens and closes quickly isn't held by this: its closed entries still fill the table for `tcp-time-wait-timeout`. Each pair counts its own: a source's connections through two pairs are two counts. Stateful only (E-FW-58). It bounds a flood from one place, not one from many: see [a full table](#a-full-table) (A-821) |
| source-connection-limit-ipv4-prefix | int, 1-32 | 32 | - | The set's key, `ip saddr and <mask>` | MVP | yes | 32 counts each address; 24 has a /24 share one count |
| source-connection-limit-ipv6-prefix | int, 1-128 | 64 | - | `ip6 saddr and <mask>` | MVP | yes | 64 by default: a host's privacy addresses are many and change, all in its /64, so a count per address would be no limit. 56 or 48 counts a whole site, where one subscriber holds many /64s. Measured: two addresses in one /64 share a count, one in another /64 doesn't |
| source-connection-limit-family | both, ipv4, ipv6 | both | - | Which family's line is written | MVP | yes | |
| source-connection-limit-action | drop, reject | drop | - | In `pclo_<from>.<to>`: `drop`, or `meta l4proto tcp reject with tcp reset` then `reject with icmpx type admin-prohibited` | MVP | yes | A reject answers each refused packet, so a flood gets as many back |
| source-connection-limit-log | yes, no | no | log | `log prefix "fw:<from>><to>:source-connection-limit "` in `pclo_<from>.<to>`, behind `log-default-rate` and the pair's `log-default-per-source` budget | MVP | yes | Counted on both sides of its limit, as the pair's other log lines are |
| source-connection-limit-size | int, 1024-1048576 | 65536 | - | Each family's set's `size` | MVP | yes | Sources or prefixes tracked at once. An entry goes when its source holds no connection. A source past that adds nothing and isn't limited: the next line counts it in `source-connection-limit-untracked` |
| source-connection-limit-when-full | accept, drop | accept | - | `ct state new <key> != @set counter [drop]`, after the count's line | MVP | yes | What a new source gets while the set is full: `accept` leaves it to the rules, unlimited and counted; `drop` refuses it, which turns a flood from more sources than the set holds into refusing every new source, as a full table would |
| source-connection-rate | `auto`, `none`, or a rate, `<n>/second` or `<n>/minute` (1-9999999), with an optional `:<burst>` | auto | connection rate per source | A dynamic set per family with a timeout, `pcr_<from>.<to>_<n><s or m>_<burst>_<prefix>_<size>_v4` and `_v6`: `ct state new update @set { ip saddr and <mask> limit rate over <n>/<unit> burst <burst> packets } goto pcro_<from>.<to>`, after the pair's implicit drops and ahead of the count, its implicit accepts and rules | MVP | yes | The most new connections one source, or its prefix, opens in this pair a second or a minute: past its rate and burst, its next new ones are refused, while the ones it has carry on, and so does every other source. It's what the count can't see: connections opened and closed quickly, which the count doesn't hold, while each closed one keeps its table entry for `tcp-time-wait-timeout` (120 s), so 1,000 a second from one address is 120,000 entries. With no burst, the burst is one unit's worth (`50/second` is `50/second:50`). `auto` is `25/second:1000` on a pair from a zone with `role=wan`, whether the pair has a row or only rules, and none on every other pair (a management port's among them, A-839), picked from a lab measurement (A-835): one source at it keeps at most 25 × 120 + 1,000 = 4,000 closed entries, under a sixteenth of the 65,536 a 1 GiB box's table holds (the line W-FW-64 and W-FW-66 draw), while a page of 100 objects fetched without keep-alive, 500 connections at once, and a NAT'd office's 30 such pages every 4 s were never refused; the same office every 2 s (52 a second) is held once its burst is spent. `none` turns it off, which W-FW-67 warns about on a WAN pair. Every packet in state `new` is counted, so a refused SYN's retransmissions are too, and a UDP flow's packets until its first reply. A source's token bucket lives in its element, so a change is a new, empty set (the count's lesson). An element goes once its source has been quiet a minute, or longer if its burst takes longer to refill. Each pair counts its own. Stateful only (E-FW-59) (A-835) |
| source-connection-rate-ipv4-prefix | int, 1-32 | 32 | - | The set's key, `ip saddr and <mask>` | MVP | yes | 32 counts each address; 24 has a /24 share one rate |
| source-connection-rate-ipv6-prefix | int, 1-128 | 64 | - | `ip6 saddr and <mask>` | MVP | yes | 64 by default, as for the count: a host's privacy addresses are many in its /64 |
| source-connection-rate-family | both, ipv4, ipv6 | both | - | Which family's line is written | MVP | yes | |
| source-connection-rate-action | drop, reject | drop | - | In `pcro_<from>.<to>`: `drop`, or `meta l4proto tcp reject with tcp reset` then `reject with icmpx type admin-prohibited` | MVP | yes | A reject answers each refused packet, so a flood gets as many back |
| source-connection-rate-log | yes, no | no | log | `log prefix "fw:<from>><to>:source-connection-rate "` in `pcro_<from>.<to>`, behind `log-default-rate` and the pair's `log-default-per-source` budget | MVP | yes | |
| source-connection-rate-size | int, 1024-1048576 | 65536 | - | Each family's set's `size` | MVP | yes | Sources or prefixes tracked at once: those that opened a connection in the last minute or so. A source past that adds nothing and isn't limited: the next line counts it in `source-connection-rate-untracked` |
| source-connection-rate-when-full | accept, drop | accept | - | `ct state new <key> != @set counter [drop]`, after the rate's line | MVP | yes | As the count's: `accept` leaves a source the full set has no room for to the rules, counted; `drop` refuses it |

### Status (read-only)

The matrix is the main view of this path: one row per ordered pair, including pairs with no explicit row.

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| verdict | Compiled policy | - | MVP | `deny (no row)`, or the `default-action` |
| explicit | Compiled policy | - | MVP | Whether the row exists |
| rule-count, exception-count | Compiled rules | - | MVP | Exception means a rule narrowed by address, list or interface |
| implicit-row-count | Compiled rules | - | MVP | |
| packets, bytes | nft counters on dispatch | - | MVP | |
| default-hits | nft counter on the default row | - | MVP | |
| default-last-hit, default-last-hit-within, default-last-hit-since, default-last-hit-before | The default row's counter, compared between reads | - | MVP | The default action's last hit, as a rule's `last-hit` (A-4807) |
| stateless-miss, untracked-drop | nft counters | - | MVP | Nonzero means a classifier mismatch |
| log-lines, log-suppressed | nft counters on each side of the log rows' `limit` | - | MVP | What the pair's own log rows wrote (`log-default`, `log-invalid`, untracked, stateless-miss), and what reached them that their rate limit kept out of the log, so a flood's missing lines are counted, not silent (A-760) |
| log-per-source-held, log-per-source-set-full | nft counters in the default log's budget chain | - | MVP | What a source network's budget kept out of the log, and packets from a network the full set had no room for, left to the shared limit. Both are within `log-suppressed`'s count or the lines (A-763) |
| log-per-source-networks | Element count of the pair's two budget sets (`nft -j list set`) | - | MVP | Networks tracked now, both families, of 65,536 each; 0 with the budget set to none (A-763) |
| source-connection-limit-effective | Compiled policy | - | MVP | The limit as compiled, such as `1024 new connections held per an IPv4 /32 and an IPv6 /64, then drop (auto, from WAN, a zone with role=wan)`, or `none:` and why (A-821) |
| source-connection-limit-refused | nft counter in `pclo_<from>.<to>` | - | MVP | Packets of new connections the limit refused, both families |
| source-connection-limit-sources | Element count of the pair's count sets | - | MVP | Sources or prefixes holding connections the limit counts now, both families |
| source-connection-limit-untracked | nft counter on the line after each count | - | MVP | Packets of new connections from a source the full set had no room for |
| source-connection-limit-over | Elements of `pclo_<from>.<to>_v4` and `_v6`, each with a counter, kept 60 s after its last refusal, 4,096 a family | - | MVP | Who's over: each source or prefix refused in the last minute, with the packets refused and how long ago the last was, such as `198.51.100.7: 12 refused, last 3s ago` |
| source-connection-rate-effective | Compiled policy | - | MVP | The rate as compiled, such as `25 new connections a second, 1000 at once, per an IPv4 /32 and an IPv6 /64, then drop (auto, from WAN, a zone with role=wan)`, or `none:` and why (A-835) |
| source-connection-rate-refused | nft counter in `pcro_<from>.<to>` | - | MVP | Packets of new connections the rate refused, both families |
| source-connection-rate-sources | Element count of the pair's rate sets | - | MVP | Sources or prefixes that opened a connection in this pair lately (their element hasn't timed out), both families |
| source-connection-rate-untracked | nft counter on the line after each rate | - | MVP | Packets of new connections from a source the full set had no room for |
| source-connection-rate-over | Elements of `pcro_<from>.<to>_v4` and `_v6`, each with a counter, kept 60 s after its last refusal, 4,096 a family | - | MVP | Who's over its rate, as for the count |
| unreadable | Counts above whose set `nft` or the netlink read could not give | - | MVP | Each as `<field>: <why>`. The field is left out of the status, not shown as 0, so "nothing tracked" and "cannot be read" differ. A set that is not loaded (ENOENT) is 0, not unreadable (A-1206) |
| findings | Lint | - | MVP | Warnings and errors for this pair |
| interfaces, note | Zones | - | MVP | On `A -> A` only. Which interfaces the pair is between, and in words whether they can talk, as being in one zone suggests they can. Says that a bridge's ports aren't filtered |
| unzoned-interfaces | netlink minus zone members, bridge ports and bond members | - | MVP | Top of the view, each with its deny counter |
| lint-findings | Lint | - | MVP | Every finding, with code and text. Rechecked when dynamic lists change |

### Actions
| Action | What it does | Tier |
|---|---|---|
| matrix | Print the matrix from the running config, or with `candidate` from the candidate | MVP |
| compile | Show the exact nft for one pair from the candidate, without applying. Runs `nft -c` to check it. Besides the lines, `rows` gives each line in the kernel's order with its tag, its kind (`implicit`, `rule` or `other`), the rule's id and part for a rule's line, and its counter's packets and bytes where the running table has that counter; a counter that could not be read is left out, never 0, and `counters-unreadable` says why. The web UI's rule list draws the implicit rows from it (A-4304) | MVP |
| reset-counters | Zero the counters for one pair or all | MVP |
| test-packet | Report the matching row for a described packet, using a route lookup and the rules. Does not send anything | Later |
| trace | Enable `meta nftrace` for a filter and stream the result, for a limited time | Later |

### Validation
- **E-FW-03:** a duplicate `from` and `to` is an error.
- **E-FW-04:** `any` in `from` or `to` is an error.
- **E-FW-05:** NAT in or across a stateless pair is an error. `NAT rule "{nat}" can apply to stateless zone pair {from} -> {to}. Stateless traffic has no connection tracking, so NAT cannot translate it. Set tracking=stateful on that pair, or narrow the rule with in-zone, out-zone or an address match so it cannot apply.`
- **E-FW-06:** `offload=yes` with `tracking=stateless` is an error. Flow offload needs a conntrack entry.
- **E-FW-07:** a rule with `helper` in a pair with `tracking=stateless` is an error, as a helper needs conntrack.
- **E-FW-12:** `tracking=stateless` on a pair involving `self` is an error in MVP. See P4.
- **W-FW-03:** mismatched directions are a warning. `Zone pair {a} -> {b} is stateless but {b} -> {a} is stateful. Replies will be tracked as new connections. Set tracking=stateless on {b} -> {a}.`
- **W-FW-04:** a stateless pair with no rule in the reverse direction is a warning. `Zone pair {a} -> {b} is stateless and {b} -> {a} has no accept rule. Replies will be denied. Add rules in both directions, or use both-directions.`
- **W-FW-05:** a classifier mismatch risk is a warning. `Zone pair {a} -> {b} is stateless, but route "{route}" or rule "{rule}" selects on {selector}, which the stateless classifier cannot see. Some traffic may be denied as stateless-miss or untracked-drop.` It fires for a `/routing/rule` with an input-interface or port selector, or a mark set after raw priority, whose source could overlap zone `{a}`.
- **W-FW-07:** offload on a kill-switch pair is a warning. `Zone pair {a} -> {b} has offload on and established-pin on. Offloaded packets skip the pin check, and a flow sent over PPPoE or a bridge is not torn down by a route change. Set offload=no for a strict kill switch.`
- **W-FW-08:** an implicit row turned off is a warning that names what breaks.
- **E-FW-13:** offload over a shaped path needs care. See the offload section of [qos.md](qos.md) for the check on PPPoE.
- **E-FW-58:** a `source-connection-limit` count on a stateless pair is an error: it counts conntrack's connections, which a stateless pair doesn't have. `auto` there is off, and status says why.
- **W-FW-64:** a pair's `source-connection-limit`, set or `auto`'s 1,024, more than a sixteenth of a set `max-entries` is a warning: that few sources could fill the table, and a full table refuses the box's own new connections too. Not checked with `max-entries` unset, as the RAM it follows isn't known to the check.
- **W-FW-65:** `source-connection-limit=none` on a stateful pair from a zone with `role=wan` is a warning: one source can then fill the table.
- **E-FW-59:** a `source-connection-rate` on a stateless pair is an error, as for the count. `auto` there is off, and status says why.
- **E-FW-60:** a match or mangle number out of range is an error: `tcp-mss` and `packet-size` over 65535, `ttl` and `hop-limit` over 255, a range written high to low, `nth`, `hash-split` or `symmetric-hash` with a divisor of 0 or an index at or above it (such a row can never match), a `connection-limit` prefix over 32 (IPv4) or 128 (IPv6), `new-dscp` over 63, `new-ttl` or `new-hop-limit` `set:` over 255. `port` gets E-FW-18 like `src-port` and `dst-port`. `{field} {value} is out of range: {why}`
- **W-FW-66:** a pair's `source-connection-rate`, set or `auto`'s, at which one source leaves more closed connections in the table than a sixteenth of a set `max-entries` is a warning: the closed ones are the rate a second times `tcp-time-wait-timeout`, plus the burst. Not checked with `max-entries` unset.
- **W-FW-67:** `source-connection-rate=none` on a stateful pair from a zone with `role=wan` is a warning: one source opening and closing quickly can then fill the table with closed entries.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Tracking on or off globally | Global connection tracking switch | Tracking is decided per pair and per rule. Turning it off globally would break every stateful pair |

## /firewall/rule

Ordered rules, each in a `from` and `to` zone pair, evaluated first match terminates. One globally ordered list holds them. A pair sees its rules in list order, after its implicit rows. Rules run in the pair chain, so zone matching uses the real egress.

**Backend:** nft rules in `pair_<from>.<to>`. A rule on `family=both` that uses aliases compiles to one rule per family. A `track=` rule also adds a rule in `raw_pre`.

### Settings

Match settings are in [Shared match properties](#shared-match-properties). These settings are specific to rules.

The web form draws a rule's from, src-address, src-alias, src-port, src-service and in-interface (with the advanced src-mac-address, orig-src-address and src-address-type) in a Source section, and to, dst-address, dst-alias, dst-port, dst-service and out-interface (with orig-dst-address, dst-address-type and dst-interface) in a Destination section beside it, in the same order. The address, alias, port, service and interface rows of both sides are common; the others are behind Show advanced. The General section holds the name, the comment, the action, the family and the protocol (A-5070, A-5071); the section that held the protocol alone is More matches, which holds the matches a rule rarely sets and is drawn only with Show advanced. The family is a common field, both by default: ipv4 makes a rule for IPv4 packets only and ipv6 one for IPv6 only. The protocol words `icmp`, `ipv6-icmp`, `ipv6` and `ipip` say what they are in the picker: `ipv6` is IPv6 carried inside another IP packet, not the IP family. Only where the fields are drawn changed, not what any of them does.

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | auto id | name | Control plane, nft rule comment | MVP | yes | Used in log prefixes and findings |
| comment | string | empty | comment | nft `comment` | MVP | yes | |
| disabled | yes, no | no | disabled | Not compiled | MVP | yes | |
| from | zone, `self` or `any` | required | chain, in-interface-list | Pair chain placement | MVP | yes | `to=self` replaces an input chain. `from=self` replaces an output chain |
| to | zone, `self` or `any` | required | chain, out-interface-list | Pair chain placement | MVP | yes | `any` expands into every matching pair at this list position |
| family | both, ipv4, ipv6 | both | - | `meta nfproto`, or per-family expansion | MVP | yes | A common field, in General. `icmp` is ICMP on an IPv4 row and ICMPv6 on an IPv6 row; `ipv6-icmp` on an `ipv4` row is E-FW-08 |
| action | accept, drop, reject | accept | action | `accept`, `drop`, `reject` | MVP | yes | Always terminates. See [mapping](#action-mapping) |
| reject-with | icmp-admin-prohibited, icmp-no-route, icmp-address-unreachable, icmp-port-unreachable, tcp-reset | icmp-admin-prohibited | reject-with | `reject with icmpx type {admin-prohibited, no-route, host-unreachable, port-unreachable}`, or `reject with tcp reset` | MVP | yes | nft's own default is port-unreachable. `tcp-reset` requires `protocol=tcp` |
| record-connections | inherit, start, both, no | inherit | - | `ct state new ct status ! confirmed log group`, with the rule id as prefix: the first packet only (A-745) | MVP | yes | The connection record for what this rule allows. See [/firewall/connection-log](#firewallconnection-log). Separate from `log`, which logs every matching packet. `start` and `both` don't override the settings: no record while `connection-log` is off, for a deny rule without `connection-log-denied`, on a stateless pair, or for a deny rule on a pair in `connection-log-drop-noise` (an accept rule there is recorded as on any pair; A-2662). Traced in the lab by `TestLogConnectionTraced` (A-2642). Called `log-connection` before schema version 5, which renames it on upgrade (A-4766). Its form shows it as Record connections, in a Logging section closed on a stateful rule (A-4768) |
| log | yes, no | no | log | `log` | MVP | yes | Per packet. Stateful traffic is already in History, so it is for stateless pairs mainly (A-4768) |
| log-prefix | string, up to 64 chars | `fw:<from>><to>:<name> ` | log-prefix | `log prefix` | MVP | yes | Kernel limit is believed to be 127 chars `(unverified)` |
| log-level | emerg, alert, crit, err, warn, notice, info, debug, audit | warn | - | `log level` | MVP | yes | nft default is warn. With `log-target=kernel`, as nflog has no levels. W-FW-51 says so |
| log-flags | list: tcp-sequence, tcp-options, ip-options, skuid, ether, all | none | - | `log flags` | MVP | yes | With `log-target=kernel`, as nflog has no flags. W-FW-51 says so |
| log-rate | rate/unit | from `log-rate` | - | `limit rate` guarding `log` | MVP | yes | This limits logging only, not the rule's match |
| counters | yes, no | yes | bytes, packets | `counter` | MVP | yes | |
| add-src-to-alias | list name | none | action add-src-to-alias | `add @l_<list>_dyn_v4 { ip saddr timeout T }`, and v6 | MVP | yes | Side effect before the terminating action. Keeps first match terminates |
| add-dst-to-alias | list name | none | action add-dst-to-alias | `add @l_<list>_dyn_v4 { ip daddr timeout T }`, and v6 | MVP | yes | |
| alias-timeout | duration, 0 = none | 1h | alias-timeout | Set element `timeout` | MVP | yes | Default differs from other platforms, so an add rule cannot grow forever |
| track | default, no, yes | default | action notrack | `no`: `notrack` in `raw_pre`. `yes`: `accept` in `raw_pre`, ahead of the pair's notrack | MVP | flap | See below |
| both-directions | yes, no | no | - | Generates a linked mirror rule in the reverse pair | MVP | yes | Stateless helper. Swaps src and dst, addresses and ports |
| offload | default, no | default | - | `no` marks the rule's connections, ct bit 29, and the pair's offload rows skip what has it | MVP | yes | Default follows the pair (A-157) |
| stage | forward, raw | forward | raw table | `raw`: a drop in `raw_pre`, by the classifier's route lookup for the pair, or `raw_out` for `from=self` | MVP | yes | Drop-only, saves conntrack work under flood. Only matches valid ahead of conntrack, E-FW-09. Measured: a mangle row counting new connections saw none of what it dropped, and saw all of them with `stage=forward` |
| ct-timeout-policy | list of `/firewall/ct-timeout-policy` names, up to 4 | none | timeout policy | `ct timeout set "<object>"` on the accept line | MVP | yes | The connections this rule accepts keep these timeouts, in place of the pair's and `/firewall/conntrack`'s, at most one per protocol and family (E-FW-46). Accept only, and not with `track=no` or in a stateless pair (E-FW-47). See [/firewall/ct-timeout-policy](#firewallct-timeout-policy) (A-171) |
| helper | `/firewall/helper` name | none | helper | `ct helper set "<object>"` on the accept line, for each object the helper makes | MVP | yes | The connections this rule accepts are tracked by the helper, so what they expect gets in as `related`. The kernel takes only an object of the connection's own protocol and family, and only on its first packet, so one line can name all of a type's objects. Accept only, not with `track=no` or `stage=raw` (E-FW-54), and not in a stateless pair (E-FW-07). See [/firewall/helper](#firewallhelper) (A-112, A-250) |
| limit-when-full | accept, drop | by action | - | `<the rule's matches> <key> != @<set> counter name "c_<row>.limit-untracked" [drop]`, after the rule's own line | MVP | yes | What a new source or key gets while the set of the rule's `dst-limit` or `connection-limit` is full and the rule could not count it: `accept` leaves it to the rules below, unlimited and counted in `limit-untracked`; `drop` refuses it. Unset, it is `drop` on a rule that drops or rejects, so a flood from more sources than the set holds cannot turn the rule off, and `accept` on any other. A set holds 65,536 sources or keys, and whoever can show a rule that many (spoofed first packets on IPv4, one /48 on IPv6 at the default /64 grouping) makes a drop or reject rule refuse every new source until the entries expire: the one who fills the set denies the service to everyone else. An alarm (`rule-limit-set-full`) is raised while `limit-untracked` rises on a row that refuses (A-3160). On `/firewall/rule` only. A NAT or mangle row with a limit has the counting line alone, with no verdict to refuse with (A-3059) |
| quota | bytes | none | - | A named nft `quota` object, `until N bytes`, per row and size | MVP | yes | One budget across both families and every pair the row is in, kept across commits, as it's an object, not part of the chain. A new size is a new object, which starts again. Measured: 3000 let three 1000-byte packets through, and then nothing on either family |
| unresolved-hostname | match-nothing, match-everything | match-nothing | - | Compile: with `match-nothing` the rule names the alias's sets, which hold what it has without the name; with `match-everything` the alias match is left out of the rule | MVP | yes | In General, behind Show advanced. What a hostname in the rule's `src-alias` or `dst-alias` does to a drop or reject while it has no answer and none kept. See [Hostnames with no answer](#hostnames-with-no-answer) (A-2100) |
| port-map | `/firewall/port-map` name | none | - | IPv4: `ct status dnat meta l4proto . ip daddr . th dport @pmapt_<name>`. IPv6: `meta l4proto . ip6 daddr . th dport @pmaph_<name>` | MVP | yes | The filter row for a port map: what its dest-nat row translated, to the inside address and port each entry names, and its IPv6 pinholes. Only those: the same inside host reached another way isn't this row's. A stateful match. Not with `protocol`, `dst-port`, `dst-service` or `port`, E-FW-57, as the entries say them. A map that's disabled stops the row matching anything (A-333) |

**`track=no`** in a stateful pair: one flow goes untracked. The rule compiles twice, once as `iifname @z_a fib daddr . mark oifname @z_b <match> notrack` in `raw_pre`, and once as `ct state untracked <match> accept` in the pair chain. Replies need their own `track=no` rule. Only matches valid at raw priority are allowed (E-FW-09). The rate and gates (`limit`, `nth`, `random`, `dst-limit`) are in the raw line only, as they decide whether the packet is untracked; the pair's line holds the state and the other matches, so a packet that passed at raw is accepted and not dropped by the untracked row (A-3387). `quota` and `log` are the raw line's too (A-3950, A-4065).

First match holds for it, as for any other rule. Only the decision not to track has to run early. Every row above the last `track=no` row in a pair is also compiled for untracked traffic, in the list's order, ahead of `untracked-drop`: a drop or a reject as it stands, and an accept in a chain of its own, `tk_<row>_<from>.<to>`, holding only what the `track=no` rows below it would take. So a drop above one applies to its traffic, a drop below it doesn't, and anything else untracked still reaches `untracked-drop`, whatever an ordinary row says. A row needing a connection can't match what has none (W-FW-47), and an untracked deny has no connection for a connection record to come from, so it shows in the row's counter and in its log line.

**`track=yes`** in a stateless pair: one flow stays tracked. A rule in `raw_pre` accepts it ahead of the pair's notrack, and the pair chain accepts it with `ct state new,established,related <match>`, ahead of `stateless-miss`. The reverse pair needs the matching `track=yes` rule, or replies are notracked and the flow breaks (W-FW-09). Rows above the last `track=yes` row apply to its traffic first, in the same way.

### Implicit rows

Every implicit behaviour appears as a read-only rule row, with counters, in place in the pair's list. Rows are in the order shown, with two exceptions found by running it: `nd` and `mld` come first, as the kernel calls neighbour discovery invalid, so they'd never get past `invalid-drop`, and `offload` comes ahead of `established`, checking the pin itself. A pair with no row and no rule has only the reply half of `established`, for what started in its reverse, and then `default`. A pair with a rule and no row is an ordinary stateful pair, with `default-action=drop`.

| Row | Appears in | nft | Default | Can be turned off |
|---|---|---|---|---|
| `loopback` | `input`, `output` | `iifname "lo" accept`, `oifname "lo" accept` | On | No |
| `mss-clamp` | All pairs, shown from `mangle_fwd` | `tcp flags & (syn \| rst) == syn tcp option maxseg size set ...` | Per mangle config | Delete the mangle row |
| `offload` | Pair with `offload=yes` | `meta l4proto { tcp, udp } ct state established flow add @ft`, with two lines above it recording the flow: `meta nfproto ipv4 add @offrec_v4 { ct id . ct original ip saddr . meta iif . meta oif ct count over 0 }`, and the same for IPv6 into `offrec_v6` | Per pair | `offload=no`. The records say which interfaces each offloaded flow uses, so moving an interface between zones ends only its flows. Each holds its connection's count, so the kernel drops it with the connection; 65,536 a family, and a flow the full set has no record of ends on any zone change of its pair (A-2104, A-2105) |
| `established` | Stateful pair with an explicit row | `ct state established,related accept` | On | `implicit-established` |
| `helper-related` | A stateful pair whose reverse has a rule with `helper=`, and that pair itself | In this pair, `ct direction original ct state { established, related }` with the reverse pair's zones in the mark and `ct helper` of the types attached there. In the attaching pair, the replies: `ct direction reply ct state established` with its own zones and types | While a rule attaches a helper | Remove the rule's `helper`. An expected connection that goes the other way to its master, as active FTP's data and TFTP's answer do, carries its master's zones, so neither pair's `established` row takes it (A-250) |
| `invalid-drop` | Stateful pair | `ct state invalid drop` | On | `implicit-invalid-drop` |
| `record-zones` | Stateful pair | `ct state new ct mark set ct mark & ~<zones> \| <pair>`. Does not terminate | On | No. Supplies `from-zone` and `to-zone` on `/firewall/connection`, `purge-zone` and `established-pin` |
| `reject-reply` | `self -> <zone>` | `ct state { invalid, untracked }` with a TCP reset or an ICMP or ICMPv6 unreachable, accepted, ahead of `invalid-drop` | On | No. What a reject of untracked traffic sends belongs to no connection, and without this it would never leave |
| `untracked-drop` | Stateful pair | `ct state untracked drop`, after any `track=no` accept | On | No, it fails closed |
| `stateless-miss` | Stateless pair | `ct state != untracked drop`, after any `track=yes` accept | On | No, it fails closed |
| `icmp-errors` | Every explicit pair | `icmp type { destination-unreachable, time-exceeded, parameter-problem } accept`, `icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept` | On | `implicit-icmp-errors` |
| `nd` | `<zone> -> self`, `self -> <zone>`, when the zone has IPv6 | `icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } ip6 hoplimit 255 accept` | On | `/firewall/settings` `implicit-nd` |
| `mld` | Same as `nd` | `icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } ip6 saddr fe80::/10 accept` | On | `/firewall/settings` `implicit-nd` |
| `dhcp-client` | `<zone> -> self`, `self -> <zone>`, for the zone's interfaces a DHCP client runs on | IPv4: `udp sport 67 udp dport 68` in, and 68 to 67 out. IPv6: `ip6 saddr fe80::/10 udp sport 547 udp dport 546` in, and 546 to 547 out to `ff02::1:2` or a link-local address | While a client runs there | Remove or disable the client. A DHCPv6 answer comes from the server's link-local address, which conntrack can't pair with the multicast solicit, so with no row no delegation arrives, measured (A-225) |
| `stale-prefix` | First in `forward` | `ip6 saddr { <replaced prefixes> } ip6 daddr != { <the pools' prefixes> }` counted as `dhcp6-stale-source`, then `reject with icmpv6 type policy-fail` | While a delegated prefix the ISP replaced is still valid | No. RFC 7084 L-14: such traffic can't get an answer, so the host is told at once, with code 5 (A-227) |
| `dnat-companion` | The pair a NAT rule's traffic lands in | See `/firewall/nat` | Off per NAT rule | `companion-accept` |
| `management` | `<zone> -> self` | Per `/firewall/zone` `management` | Only if configured | Clear `management` |
| `takeover-gate` | Forward | `ct state new` drop while a flag element says the gate is closed: on a standby, and during takeover until `conntrackd -c` returns | Only on an HA pair | `/system/ha` `takeover-gate=no`. See [ha.md](ha.md) |
| `vrrp` | `<zone> -> self`, `self -> <zone>`, for each interface with a `/system/ha/vrrp` instance | IPv4: `ip protocol vrrp ip ttl 255` from the peer's real address, or its `unicast-peer`, in, and to `224.0.0.18` or the peer out. IPv6: `meta l4proto vrrp ip6 hoplimit 255` from the peer's link-local address, held in a set the replicator fills from the peer's hello, and to `ff02::12` or the peer out. Until paired, from `fe80::/10` with hop limit 255 on that interface | While HA is enabled | No. Disable the instance |
| `ha-state-sync` | `ha-sync -> self`, `self -> ha-sync` | `udp dport <port>` from and to `/system/ha/sync` `peer-address` only, or the multicast group with `transport=multicast`, or TCP with `transport=tcp` | While `conntrack-sync=yes` | `conntrack-sync=no` |
| `ha-config-sync` | `ha-sync -> self`, `self -> ha-sync` | `tcp dport <config-port>` in and `tcp sport <config-port>` replies, and the same out, from and to `peer-address` only. The pair's channel: heartbeats, roles, checks and the runtime stream, and config when `config-sync=yes` | While HA is enabled, whatever `config-sync` says | No. `config-sync=no` stops config copying, not the channel (A-812) |
| `wireguard-listen` | `<zone> -> self` | `udp dport <listen-port> accept`, per `/interface/wireguard` `allow-from` | Only if configured | Clear `allow-from` |
| `check-probe` | `self -> <zone>` | What a `/routing/check` of that type sends to its target, and nothing else. A `/container` with `health-probe=tcp` gets one too: TCP from the box to its address and `health-port`, from the manager's uid | While the check exists | Remove the check. A check that couldn't probe would withdraw its route, whatever the policy meant |
| `container-source` | An ingress chain of `table inet flintwall` on each container's host end, `ct<n>`, ahead of every pair | Accepts only the container's own `address` and `address6`, its link-local, and DAD from `::`, and drops the rest, counted. With no `address6`, every IPv6 source but its link-local and `::` is dropped | While the container's host end exists | No. A container with `CAP_NET_RAW` or `CAP_NET_ADMIN` could otherwise forge another's address, and rules naming container addresses would match the wrong one (A-404). Its neighbour half is a netdev table of its own, `flintwall-ct`, an accepted exception to one table, as an `inet` hook doesn't see ARP: each host end's chain drops ARP and neighbour advertisements for addresses the container doesn't own, and router advertisements |
| `return-source` | `to_<interface>_o`, from `mangle_out` | An ICMP error this box makes about a pinned connection takes that interface's own address | With `return-path` in effect | `return-path=routes`. It first took another WAN's address from its route, which that WAN's ISP would drop |
| (user rules) | | | | |
| `default` | Every explicit pair | `default-action`, optional log | Per pair | Change `default-action` |
| `unzoned-deny` | End of `forward`, `input`, `output` | `log prefix "fw:unzoned:deny " drop`, plus the base chain's drop policy | On | No |

**Lockout protection** opens nothing new. It is a commit guard: a candidate that would cut the session running the commit is warned about (W-FW-38) and commits only under commit-confirm, whose timeout brings the session back. No row is added for the session (A-05). A fresh session still needs an explicit `management` entry.

### Action mapping

| Action elsewhere | Here |
|---|---|
| accept, drop, reject | `action` |
| add-src-to-alias, add-dst-to-alias | `add-src-to-alias`, `add-dst-to-alias`, as side effects |
| notrack (raw table) | `track=no` |
| software flow offload action | `offload` on the policy row, per-rule exclusion on the rule |
| log (non-terminating) | `log=yes` on any rule. See Omitted |
| jump, return, passthrough | See Omitted |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| packets, bytes | nft `counter` | packets, bytes | MVP | Summed across the rule's nft expansions |
| last-hit, last-hit-within, last-hit-since, last-hit-before | The row's nft counter, compared between reads | - | MVP | When the counter was last seen to move: the read that saw it (`last-hit`), within `last-hit-within` seconds of the read before; `last-hit-since`, from when it is watched (the core's first read of it, or the read after a reset); `last-hit-before`, it had packets when the watch began. No read of its own: each read of the counters for a status (a list, the rules window, a pair's rows) is compared with the one before, in the core's memory, so the resolution is how often they are read. A commit keeps a row's counter; `reset-counters`, the table loaded anew at a start, and removing the row reset it (A-4722, A-4807) |
| implicit | Compiled policy | - | MVP | True for rows from [Implicit rows](#implicit-rows) |
| dynamic, owner | Control plane | dynamic | MVP | Rows contributed by an addon or service |
| effective-family | Compile | - | MVP | Narrowed by a literal or a family-specific match |
| expansions | Compile | - | MVP | How many nft rules this rule became |
| pairs | Compile | - | MVP | Which pairs an `any` rule landed in |
| stateless | Config: the pairs' policy rows | - | MVP | True when one of the rule's pairs is stateless. Opens the form's Logging section (A-4768) |
| log-lines, log-suppressed | nft counters on each side of `log=yes`'s `limit` | - | MVP | What `log=yes` wrote, and what matched that `log-rate`, or the pair's `log-default-per-source`, kept out of the log (A-760, A-763) |
| log-per-source-held, log-per-source-set-full | nft counters in the line's budget chain | - | MVP | With the pair's `log-default-per-source` on: what a source network's budget kept out, and packets from a network the full set had no room for, left to `log-rate` alone (A-763) |
| connection-limit-sources | Element count of the row's `cl_` sets | - | MVP | With `connection-limit`: sources or prefixes holding connections it counts now, both families (A-821) |
| dst-limit-sources | Element count of the row's `dl_` sets | - | MVP | With `dst-limit`: keys it tracks now, both families (A-2975) |
| limit-untracked | nft counter `c_<row>.limit-untracked` | - | MVP | Packets of the rule that `dst-limit` or `connection-limit` had no room for, a full set (A-2975) |
| unresolved-hostnames | Compile, as applied | - | MVP | For each alias of the rule with a hostname that has no answer and none kept: the names, and which way the rule went, matching nothing for them or every address in their place (A-2100) |
| unreadable | As on the policy | - | MVP | As on a policy: `connection-limit-sources` when its sets cannot be read (A-1206), and the packet, byte, log and `limit-untracked` counts when nft's counters cannot be read |
| last-hit | nft `last` statement | - | Later | Statement not confirmed in the sections of nft(8) read `(unverified)` |

### Actions
| Action | What it does | Tier |
|---|---|---|
| compile | Show the exact nft for a rule from the candidate, including expansions and raw rules, without applying. Runs `nft -c` | MVP |
| reset-counters | Zero counters for one rule, a pair or all | MVP |

### Validation
- **E-FW-08:** a numeric `icmp-type` on `family=both` is an error. `Rule "{rule}" uses a numeric ICMP type on family=both. ICMP and ICMPv6 use different numbers. Use a type name, or set family=ipv4 or family=ipv6.`
- **E-FW-09:** a `track=no` or `track=yes` rule using a match not valid at raw priority is an error: any `connection-*` match, `connection-state=untracked` too (the notrack decision is made there, A-4760), `connection-mark`, `orig-*`, a mark not set by `chain=raw-prerouting`, or `out-interface`, as nothing has one ahead of routing. So is a `track=` rule whose action isn't `accept`: it decides tracking for what it passes, and a drop has nothing to decide. So are `add-src-to-alias` and `add-dst-to-alias` on it: it adds nothing to an alias at raw priority (A-3950). `track=yes` in a stateful pair and `track=no` in a stateless one are ordinary rows, as a `to=any` rule can land in both.
- **E-FW-10:** a stateful-only match in a stateless pair is an error. `Rule "{rule}" matches {match}, but zone pair {from} -> {to} is stateless and has no connection state.`
- **E-FW-11:** a stateless pair whose egress route is an ECMP route spanning more than one zone is an error, because the classifier cannot predict the real nexthop.
- **E-FW-14:** `in-interface` not in the `from` zone, or `out-interface` not in the `to` zone, is an error. `self` and `any` skip this check.
- **E-FW-96:** a match that can never be true where the rule compiles is an error, so a row never silently never matches ([Where a match can be true](#where-a-match-can-be-true), A-4760): `src-mac-address` or `packet-type` on `from=self`; `connection-nat-state=srcnat` on `to=self`; and, by the rule's pairs' policy rows, `connection-state=established` or `related`, `connection-direction=reply`, `connection-nat-state=srcnat` (or `dstnat` from self) and `connection-type` where the pair's established accept takes every such packet (`established-pin=no` with `implicit-established=yes`, both ways), `invalid` with `implicit-invalid-drop=yes`, and `untracked` in a stateful pair with no `track=no` rule below it. Each in every pair the rule lands in; a disabled row is not checked. `<field>=<value> can never be true in zone pair <from> -> <to>: <why>`
- **E-FW-97:** a match that is always true where the rule compiles is an error: `connection-state=untracked` in a stateless pair, and `new` or `connection-direction=original` where nothing else reaches the rules. `<field>=<value> is always true in zone pair <from> -> <to>, as <why>: leave it out`
- **N-FW-2 (a notice, not a refusal):** a row the schema version 6 upgrade made from a row with the removed `port` match, or disabled for it, is named with the comment the upgrade wrote, until the comment changes (A-5072). `this row was changed when the box was upgraded, as port is gone: <the comment>`
- **N-FW-1 (a notice, not a refusal):** a row the schema version 5 upgrade disabled, as a condition it had could never be true, is named with the comment the upgrade wrote, until the comment changes (A-4764). `this row was disabled when the box was upgraded, as it could never match: <the comment>`
- **E-FW-15:** `out-interface` on `to=self`, `in-interface` on `from=self`, or `tcp-reset` without `protocol=tcp`, is an error. `reject-with`'s `tcp-reset` carries that condition as data, so a form offers it only with `protocol=tcp` alone (A-4500).
- **E-FW-16:** `track=` on a pair involving `self` is an error in MVP, for the reason in P4.
- **E-FW-09** also covers `stage=raw`: it only drops, and takes no connection match, mark, `out-interface` other than `from=self`'s, `track=`, `both-directions`, `add-src-to-alias` or `add-dst-to-alias` (A-3950). `quota` and `log` work on it and on a `track=` row: the log line is ahead of the raw line by the row's matches, and the quota is on the raw line that decides, so a `track=` row past its quota is tracked and goes to the rows below, and a `stage=raw` drop past it lets the packet on.
- **W-FW-51:** `log-level` or `log-flags` with `log-target=nflog` is a warning that they do nothing.
- **W-FW-06:** a dest-nat on a routed non-local address, where the original destination would route into a stateless pair, is a warning. `NAT rule "{nat}" matches destination {dst}, which routes to stateless pair {a} -> {b}. The classifier sees the address before NAT, so these packets get no connection tracking and NAT will not apply.`
- **W-FW-09:** `track=yes` with no matching reverse rule is a warning.
- **W-FW-10, the address family hole:** this fires when a rule meets all of these:
  - `family=both` and `action=drop` or `reject`.
  - It matches an alias that has no entries of one family at lint time, static and dynamic both counted.
  - A later rule in the same pair accepts traffic and has an address match of `any` on that side.

  The exact text is:

  `Alias "{list}" has no {family} entries. Rule "{rule}" ({from} -> {to}) blocks these hosts on {other-family} only, and rule "{next}" then passes {family} traffic to any. {family} stays open. Add {family} entries to the list, or set family={other-family} on rule "{rule}" if this is intended.`

  Setting `family` explicitly clears the warning. The check reruns when a dynamic list changes and the result appears in the matrix.
- **W-FW-11:** a service bound on an interface with no rule allowing it is a warning. `Service {service} listens on {if} in zone {zone}, but {zone} -> self does not allow it.` It covers the resolver on an interface it is told to listen on, by name or by an address of it. An interface in no zone is another rule's. Nothing opens implicitly for the resolver. The DHCP servers are not covered: the firewall opens their ports on their own interface (an implicit row of the zone's pair), so they are never blocked by a pair with no rule of their own.
- **W-FW-12:** a rule after an unconditional match in the same pair can never hit, and is a warning.
- **W-FW-71:** `unresolved-hostname=match-everything` on a rule it can't change is a warning: an accept, or a rule whose aliases are all negated or that names none. `Rule "{rule}" sets unresolved-hostname=match-everything, which only changes a drop or reject on an alias that isn't negated. Set it back to match-nothing, or check the rule's action and aliases.`
- **W-FW-74:** `reject-with` written on a rule whose `action` is not `reject`, or on a pair whose `default-action` is not `reject`, is a warning: it is stored and does nothing. Only a written value counts, not the default, and a disabled row is not checked. `Row "{row}" sets reject-with, which only answers a packet the row rejects, and its action is {action}. Unset reject-with, or change the action to reject.` The form shows the field only where it works, so a row gets here by the API or the command line, or by an action changed after the answer was chosen.
- **W-FW-72:** the rules are estimated to compile to more than 50,000 lines of nft text (A-2976). A rule from or to `any` is written once for each pair of zones, and a rule that logs, matches a port or a service, or adds to an alias gets a chain of its own in each, so 2,000 of them on 8 zones are about 450,000 lines and 100 MB of text. The warning names the rules with the most pairs. **E-FW-62** is the same above 500,000 lines: the commit is refused, as nft would take minutes and gigabytes to check and load it. Name the zones a rule is for, or fold rules together. The estimate is one line a pair and two more where a rule has a chain of its own

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| place-before, move, enable, disable | Other ways to place or disable a row | One way each, as A-39 has it: `?before=`, `/move` and the `disabled` field |
| action jump, return, jump-target, user-defined chains | Chain-based firewall | The zone pair replaces chains. Arbitrary jumps would break "first match terminates, in visible order" |
| action passthrough | Count and continue | Breaks first match terminates. Every rule already has counters. Kept on `/firewall/mangle` only, where it is the normal model |
| action log (non-terminating) | Log and continue | Same reason. Use `log=yes` |
| non-terminating add-to-list action | Add to a list and continue | Same reason. The add is a side effect of a terminating rule, so staged lists still work: each stage's rule adds to the next list and then drops or accepts |
| action tarpit | Hold a TCP connection open | No tarpit statement in nft(8). Holds state on the router under attack |
| reject-with icmp-not-neighbour, icmp-err-src-routing-header, icmp-headers-too-long | IPv6 reject codes | The nft icmpx and icmpv6 reject types found do not include them `(unverified)` |
| Software flow offload as a rule action | A per-rule action that bypasses later processing | Offload is a visible pair setting, so its bypass stays in one known place |
| Rule-level `queue` to userspace | nft `queue` | No userspace dataplane exists. A failed consumer would break traffic |
| `dup`, `fwd`, `tproxy`, `secmark` | nft statements | No feature needs them yet. `fwd` works only in netdev hooks, and `secmark` needs an LSM that Alpine does not run here |
| schedule | A rule's days and time range | The same as `time`, which every rule has as a shared match. Two spellings for one thing went, as with A-115 (A-158) |
| `synproxy` | nft statement | Useful but specialised. Add it with a real need and a test plan. Needs `ct` and exact window settings |

## /firewall/nat

Ordered NAT rules. Source-side actions run in `nat_post`, destination-side in `nat_pre`. Only the first packet of a connection traverses these chains. All NAT needs connection tracking.

**Backend:** nft `type nat` chains at `dstnat` and `srcnat`. The inet family supports stateful NAT since Linux 5.2.

### Settings

The [shared match properties](#shared-match-properties) apply wherever the chain can evaluate them. A source filter and a destination filter are available on every rule, port forwards included, so two forwards that differ only by destination are separate valid rules.

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | auto id | name | nft comment | MVP | yes | |
| comment | string | empty | comment | nft comment | MVP | yes | |
| disabled | yes, no | no | disabled | Not compiled | MVP | yes | |
| family | both, ipv4, ipv6 | ipv4 | - | `ip`, `ip6` forms | MVP | yes | Default is IPv4 because IPv6 NAT is the exception. `both` only for masquerade and no-nat |
| action | source-nat, masquerade, dest-nat, redirect, netmap, nptv6, no-nat | required | src-nat, masquerade, dst-nat, redirect, netmap, accept | `snat`, `masquerade`, `dnat`, `redirect`, `snat prefix` or `dnat prefix`, `accept` | MVP | yes | `no-nat` is an exemption, ahead of a broader rule. `nptv6` is IPv6 alone and needs `family=ipv6`, E-FW-49, see below |
| inside-prefix | IPv6 prefix | required for nptv6 | - | the map's key | MVP | yes | nptv6 only. The prefix hosts use, usually a ULA. The length of `outside-prefix`, not overlapping it, and IPv4 refused, E-FW-49 (A-108, A-173) |
| outside-prefix | IPv6 prefix | required for nptv6 | - | the map's value | MVP | yes | nptv6 only. The prefix the world sees, routed to the box or on `out-interface`'s own link (A-108, A-173) |
| inside-pool, outside-pool | `/ipv6/pool` name, or `<interface>@<pool>` | none | - | the map's key or value, replaced as dynamic data | MVP | yes | nptv6 only, in place of `inside-prefix` or `outside-prefix`: the prefix a pool holds, or the piece it gives that interface, followed with no commit. While the pool has none the row isn't compiled, and the compile view says it waits for its pool. Lengths a delegated pool only knows at runtime are checked then (A-107, A-108, A-227) |
| proxy-ndp | yes, no | no | - | `ip -6 neigh add proxy`, per outside address in use | MVP | yes | nptv6 only. For an outside prefix on the WAN's own link rather than routed to the box. Needs `proxy-ndp=yes` on `out-interface` in `/ip/settings/interface`, E-FW-50, and W-FW-55 says when it's missing. See below (A-173) |
| proxy-ndp-hold | 30s to 365d, or `unlimited` | 5m | - | how long a proxy entry outlives its last connection | MVP | yes | nptv6 with `proxy-ndp=yes` only, E-WHEN otherwise. `forever` keeps answering until the row changes or the box restarts. See below (A-339) |
| proxy-ndp-max | int, 16-1048576 | 8192 | - | the most outside addresses this row answers for at once | MVP | yes | nptv6 with `proxy-ndp=yes` only, E-WHEN otherwise. Counted over this row's own addresses, held connections and held-for-the-hold-time together. A new address past it is refused and counted, the alarm says so (the wording is unchanged, naming the cap), and the addresses already held keep answering. There is no "no limit": a host on the link chooses its source addresses, so an unbounded table is a way to fill the box (A-2350, A-2382) |
| proxy-ndp-addresses | list of IPv6 addresses | none | - | `ip -6 neigh add proxy`, always | MVP | yes | nptv6 with `proxy-ndp=yes` only, E-WHEN otherwise. Hosts the box always answers for, with or without a connection: a server inside that must be reachable before it has talked out. At most 256. Each is a host's inside address or its outside one, and one in neither prefix is refused, E-FW-49. See below (A-339) |
| in-interface, out-interface | interface name | any | in-interface, out-interface | `iifname`, `oifname` | MVP | yes | `out-` only in `nat_post`. `in-` works in both: `(code)` `ip_output` and `ip6_output` pass the input device to postrouting for forwarded packets |
| to-addresses | address, range or CIDR, or for `dest-nat` a `dynamic-ipv6-host` alias | none | to-addresses | `snat ip to A-B`, `dnat ip to A`, and `ip6` | MVP | yes | Required for source-nat, dest-nat and netmap. An alias follows the prefix with no commit, and must hold one address (A-107) |
| to-ports | port or range, or `same` | same | to-ports | `... to A:P-Q`, `redirect to :P` | MVP | yes | |
| persistent | yes, no | yes | same | `persistent` | MVP | yes | With more than one address in `to-addresses`, each client always gets the same one, whatever it connects to. Some sites refuse a session whose address changes (A-110) |
| static-port | yes, no | yes | static port | `no` adds `random` | MVP | yes | source-nat and masquerade. `yes` keeps the client's source port, unless another connection already has it on that address, when the kernel picks another and `ports-changed` counts it. `no` picks a random port for every connection. `random` and `fully-random` are the same on current kernels, so there's one setting (A-110) |
| hairpin | no, auto | no | hairpin NAT, NAT loopback | Generated extra rules | MVP | yes | See below |
| companion-accept | yes, no | no | - | Visible `dnat-companion` row, matching the conntrack label this row's translation sets (A-820) | MVP | yes | Explicit per rule. Never bypasses another pair, and accepts only this row's own translations |
| companion-from, companion-to | zone | none | - | Row placement | MVP | yes | Required if the derivation is ambiguous |
| log | yes, no | no | log | `log` | MVP | yes | Logs only the first packet |
| log-prefix | string | none | log-prefix | `log prefix` | MVP | yes | |
| counters | yes, no | yes | bytes, packets | `counter` | MVP | yes | |
| port-map | `/firewall/port-map` name | none | - | `meta l4proto { tcp, udp } dnat ip to meta l4proto . th dport map @pmap_<name>` | MVP | yes | dest-nat only, `family=ipv4`, E-FW-19. The map's IPv4 entries are the targets, so no `to-addresses`, `to-ports`, `hairpin` or `companion-accept`, E-FW-57: a filter row with `port-map` is the accept. A protocol and port not in the map isn't translated, and goes on to the next row, so an empty map matches nothing (A-333) |

**Masquerade** picks the address at the first packet of each connection, so it follows a changing interface address. `(code)` `nf_nat_masquerade.c` purges entries when the device goes down, or when the address in use is removed, for IPv4 and IPv6. So a PPP reconnect with a new address does not keep stale mappings.

**Ports and address ranges**, measured on 6.18.60 on IPv4 and IPv6, from the router's conntrack table (A-110):

- **With no flags, the kernel keeps the source port** if no other connection has it on that address, for source NAT and masquerade alike. A second client using the same port to the same destination gets another one. That's the only way `static-port=yes` can change a port, and it's counted.
- A client's address and port kept one mapping when it went on to another port on the same destination.
- **`random`** gave a random port every time, even when the original was free.
- **A range or CIDR** in `to-addresses` works on both families, and nft takes a CIDR as the range it covers. The compiler writes a prefix as its range, and nft lists a range that is a prefix back as the prefix, as `TestEveryFirewallSetting` reads. The address is picked by a hash of the client and destination, or of the client alone with `persistent`. On a clash the kernel changes the port, not the address, so a larger range makes clashes rarer without ruling them out.
- **Replies to a range have to reach the box.** A range routed to it by the ISP just works. A range on the WAN's own subnet needs the box to answer ARP or neighbour discovery for each address, so they have to be addresses on the interface.

**Netmap** compiles to `snat ip prefix to ip saddr map { 192.0.2.0/24 : 198.51.100.0/24 }` or the `dnat` form. nft(8): "The optional prefix keyword allows one to map n source addresses to n destination addresses."

**nptv6** maps one IPv6 prefix to another, keeping each host's interface part, such as a ULA `fd00:db8:1::/48` inside to a delegated `2001:db8:2::/48` out on a WAN (A-108). It compiles to `oifname <out-interface> ip6 saddr <inside> snat ip6 prefix to ip6 saddr map { <inside> : <outside> }` in `nat_post`, and `iifname <out-interface> ip6 daddr <outside> fib daddr type != local dnat ip6 prefix to ip6 daddr map { <outside> : <inside> }` in `nat_pre`, so a host inside is reachable at its outside address where a rule allows it, and the box's own addresses in the outside prefix stay its own. It's stateful, through conntrack, and the UI says so: spike 10 measured hosts keeping their host part, and each connection keeps its mapping until it ends. `TestNPTv6BothWays` reads both directions from captures on each side and from conntrack (A-173).

- **IPv6 alone.** A NAT row's `family` is `ipv4` unless it says otherwise, so an `nptv6` row has to say `ipv6`, and anything else, or an IPv4 prefix, is E-FW-49, which names netmap and source NAT as IPv4's way.
- **It translates everything between its prefixes** on `out-interface`, so it takes no other match, E-WHEN, and a `no-nat` row above it is how to leave some traffic out.
- **Prefixes written in config** are built, and so is taking one from a pool, `inside-pool` and `outside-pool`, through the dynamic layer (A-227).

- **A pool on either side,** at M7, is followed with no commit. When the delegated prefix changes, the map is replaced as dynamic data, and connections mapped to the old prefix end, as masquerade's do.
- **The two prefixes must be one length,** as the kernel maps n addresses to n. With a pool, that's only known once a prefix is delegated: until then, or if it's a different length, the rule waits with an alarm, and the inside prefix's traffic out of that WAN is dropped rather than leaving with its inside source.
- Traffic between two inside prefixes, such as another site's ULA over a tunnel, isn't translated, as the rule only applies out of `out-interface`. A `no-nat` row above it covers the rest.
- With HA, the mapping itself needs no sync: it's stateless, so a flow's new packets map the same way on the new active. conntrackd's wire format carries IPv4 NAT attributes only, so whether a committed entry is rebuilt cleanly is tested in T-HA-1, and the new active builds its proxy NDP entries from the committed table at takeover. NAT66 flows don't survive failover (W-HA-7).
- **Replies have to reach the box.** A delegated prefix is routed to it, so that just works. An outside prefix on the WAN's own link needs the box to answer neighbour discovery for each translated address, which `proxy-ndp` on the rule does, with one proxy entry per address in use. W-FW-55 warns when an outside prefix is on a connected subnet and `proxy-ndp` is off.
- **How `proxy-ndp` works.** The kernel answers only for exact addresses, never a prefix, and only on an interface with `proxy_ndp` on, which `/ipv6/settings/interface` owns, so E-FW-50 asks for it there rather than a second owner setting it. The control plane follows conntrack's new and ended connections, with a dump when the rows change: an outside address a translated connection uses gets a proxy entry on `out-interface`, and keeps it for `proxy-ndp-hold` (5 minutes by default) after its last connection ends, so a host that has just talked out can be reached back. That alone never lets a connection in to a host that hasn't talked out, as nothing answers for its address until it has: a host that serves is named in `proxy-ndp-addresses`, by its inside or its outside address, and has an entry from the moment the row applies. With a pool on a side, an address in neither of the prefixes the pools hold now is left out, and the compile view says so. It touches only the entries it made, and they go with their row. `proxy-entries` shows them. Measured: the far end's neighbour entry for the outside address had the box's MAC, and a host's first connection out took about a second, as the far end asked again once the entry was there and the kernel delays a proxy's answer by up to `proxy_delay`, 0.8 s by default. A host that has never connected out has no entry, so a connection in reaches it only once it has, or with its outside prefix routed to the box, or a `/ip/neighbor` row with `published`.

**DNAT companion accept** adds one visible row in exactly one pair: from `companion-from` to `companion-to`. The row is `ct status dnat <original match> ct label == <label> accept`. `companion-from` is derived from `in-interface` or `in-zone`. `companion-to` is derived from the route to `to-addresses` at commit, and the derivation is rechecked on a route change. The row cannot affect another pair, and without it the pair's rules decide.

**A companion takes only its own row's connections** (A-820). The row's own line in `nat_pre` (or its chain, folded) sets a conntrack label of the row's where it translates, `... ct label set <label> dnat ip to ...`, and the companion compares the whole label, so another row's translation to the same host and port, such as an earlier forward with no companion on a port inside this row's ports, isn't let in by it. The label is the row's number from the identity pool `companion-label`, kept for the row's life (disabled or not) and never given to another row, as old connections may still carry it: numbers 1 to 128 are one bit each (`ct label set 5`), and past that the number less 128 in binary with bit 127 as well (`ct label set 0 | 2 | 127`), two bits or more, so no two rows share a label however many forwards there are. The kernel lists a whole-label compare without its `==`, as `ct label 0 | 2 | 127`, which still compares the whole label. A row with no number yet has no companion, and the compile view says so. `hairpin=auto`'s copy sets the row's label too, and its masquerade takes only connections with that label (A-2616); no companion reads it there, as its traffic lands in the inside zone's own pair. A forward with `hairpin=auto` has a number from the pool whether or not it has a companion. Labels take 16 bytes more in every conntrack entry while any companion exists, as the kernel adds the label to every new entry once a rule sets one. Nothing else in Flintwall sets a label (`connection-label` is omitted); the connection mark's fields are untouched. W-FW-63 warns where an earlier forward with no companion takes a later one's ports to the same target.

**Many forwards are a map** (A-819). A dest-nat or redirect row that matches an in-interface, protocols and destination ports and nothing else is a line in `nat_pre`, and its companion two in its pair's chain. A run of at least four such rows, with nothing between them, is one verdict map in `nat_pre`, `meta nfproto . iifname . meta l4proto . th dport vmap { ... : goto nr_<row>_<family> }`, and its companions one map for both families in the pair's chain, keyed on each row's label (A-820), `ct status dnat ct label vmap { <label> : jump nc_<row>, ... }`, the row's translation having set the label where it matched its interface, protocol and port and translated to its address. Each element goes to a chain of the row's own holding the lines it had: in `nat_pre`'s, the translation with its label; in the companion's, its record and accept lines behind `iifname <interface>`, the one part of the match a later packet can change, so it's jumped to, and a packet on another interface goes on to the line after the map. A port that two rows hold goes to the first in `nat_pre`, as the lines did, and what no row holds goes on to the line after the run. A row with anything more (a source, an address, a service, `hairpin=auto`'s copy beside it, a negated field) stays a line and ends the run, and a pair with a timeout policy keeps its companions as lines. The compile view shows the folded lines. Measured with 250 forwards a family (scaling round 2): a new connection through the last forward cost the router 84 to 100 µs as lines, against 36 with one forward or a port map.

**Hairpin** with `hairpin=auto` adds two things:

- A dest-nat copy, with the row's `in-interface` and `in-zone` dropped, that matches `iifname @z_<inside>`, on the same destination (and `fib daddr type local` when the row names no destination). The inside zone is the zone the route to `to-addresses` leaves by, or `companion-to`.
- A source rewrite, `ct status dnat ct label == <label> iifname @z_<inside> oifname @z_<inside> masquerade`: only the connections this row's hairpin copy translated, by the row's label. Another row's translated connection inside the zone keeps its source address, and the connection log names the right row (A-2616). With no label number yet the rewrite is left out and the compile view says so.

The traffic then appears as a pair of the inside zone with itself, so `A -> A` must allow it. W-FW-13 fires if it does not. Hosts in another zone get no hairpin. With `hairpin=no` and `in-interface` or `in-zone` set, the inside's traffic to the public address isn't translated. A row with neither translates it all the same, with no source rewrite, so a server on the client's own subnet answers the client directly and the connection fails. Traced in the lab, IPv4 and IPv6, on one subnet, by `TestHairpinTraced` (A-2641).

**Runtime port changes:** a forward using `dst-service=<name>` matches a named set, so an addon's `set-ports` takes effect without a commit. With `to-ports=same`, the translated port follows automatically. Mappings that differ per port, each to its own host and port, are a [port map](#firewallport-map) (A-333). W-FW-61 warns when a forward on an addon's dynamic service has no `in-interface` or `in-zone`, as the port is then open on every WAN, not only the addon's tunnel.

A VPN provider's forwarded port is such a service (A-710). The provider picks the port and changes it; a peer-to-peer program behind it has to listen on that same port, as it tells its peers where to reach it, so the default is no remapping, and any other mapping is the operator's own rule:

```text
/firewall/service-list add name=vpn-port protocol=tcp,udp owner=addon:vpn-manager
/addon/vpn-manager/tunnel set vpn1 port-forward=yes port-service=vpn-port notify-url=https://torrent.example.net/port
/firewall/nat add action=dest-nat in-interface=vpn0 dst-service=vpn-port to-addresses=192.0.2.50 to-ports=same
/firewall/rule add from=VPN to=LAN dst-service=vpn-port dst-address=192.0.2.50 action=accept
```

`notify-url` tells the program the new port when it changes, so it can listen there.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| packets, bytes | nft `counter` | packets, bytes | MVP | First packets only, unless offload hides more |
| last-hit, last-hit-within, last-hit-since, last-hit-before | The row's nft counter, compared between reads | - | MVP | When the counter was last seen to move: the read that saw it (`last-hit`), within `last-hit-within` seconds of the read before; `last-hit-since`, from when it is watched (the core's first read of it, or the read after a reset); `last-hit-before`, it had packets when the watch began. No read of its own: each read of the counters for a status (a list, the rules window, a pair's rows) is compared with the one before, in the core's memory, so the resolution is how often they are read. A commit keeps a row's counter; `reset-counters`, the table loaded anew at a start, and removing the row reset it (A-4807) |
| active-connections | ctnetlink by `ct status` and tuple | - | Later | |
| companion-row | Compile | - | MVP | Pair and row name |
| limit-untracked | nft counter `c_<row>.limit-untracked` | - | MVP | With `dst-limit` or `connection-limit`: packets the row did not match because the set was full. Counted only: a NAT or mangle row has no `limit-when-full`, and they carry on to the rows below (A-3059) |
| unreadable | As on a rule | - | MVP | The counts above (packets, bytes, limit-untracked) left out when nft's counters cannot be read, each as `<field>: <why>`, not shown as 0 |
| ports-changed | conntrack events, original against translated source port | - | MVP | Connections this rule gave another port, with `static-port=yes`. Climbing means clashes: more addresses in `to-addresses` makes them rarer (A-110). Which rule translated a connection comes from its first packet's log message, so this needs `connection-log=yes`, and counts from when the daemon started |
| resolved-to-zone | Compile plus route lookup | - | MVP | Where `to-addresses` routes now |
| no-address | Kernel addresses (netlink) | - | MVP | masquerade: each interface it leaves by that is up and holds no usable global address (not link-local, not deprecated) of a family the row translates, such as `ppp0 ipv6`; empty when none. Raises the alarm `masquerade-no-address:<row>` while it lasts, and clears when the address arrives or the row changes (A-861). An interface that is down is not listed here: its own subsystem says so |
| proxy-entries | The control plane's proxy entries | - | MVP | nptv6 with `proxy-ndp`: the outside addresses it answers for now (A-173) |

### Actions
| Action | What it does | Tier |
|---|---|---|
| compile | Show the exact nft, including hairpin and companion rows, from the candidate, without applying | MVP |
| reset-counters | As on `/firewall/rule` | MVP |
| purge-connections | Delete existing conntrack entries this rule created, its hairpin's too, so a change takes effect on them. Refused while another NAT rule has the same name, as the connection table names rules, not rows (A-2619) | MVP |

### Validation
- **E-FW-05** (see `/firewall/policy`) applies to every NAT rule. A rule with no `in-zone` or source match can apply to every source, so it fails if any such pair into its `out-zone` is stateless.
- **E-FW-17:** `out-interface` or `out-zone` on a destination-side action is an error, because the route is not known yet.
- **E-FW-96:** on a destination-side row (dest-nat, redirect, a netmap of the destination), `owner-user` and `connection-nat-state` are errors: in prerouting a packet has no local socket and no translation yet. So is an `icmp-type` that can't start a connection, as a NAT row sees only a connection's first packet: only echo, timestamp, information and address mask requests start one, and on IPv6 echo request and node information query (139) (A-4762, A-4763). `icmp-type <type> can never be true on a NAT row: ...`
- **E-FW-97:** a negated `icmp-type` of a type that can't start a connection is always true on a NAT row, and an error. `icmp-type !<type> is always true on a NAT row ...: leave it out`
- **N-FW-1:** as on a rule.
- **E-FW-18:** `dst-port` or `to-ports` without a port-bearing `protocol` or `dst-service` is an error.
- **E-FW-19:** `to-addresses` of the wrong family for the rule is an error. A rule of `family=both` cannot take `to-addresses`. The actions and families that go together are conditions on the values, which a form reads: `nptv6` needs `family=ipv6` (E-FW-49), `source-nat`, `dest-nat`, `redirect` and `netmap` a family other than `both`, and `family=both` a `masquerade` or `no-nat` action (A-4500). Each action's own fields (the NPTv6 group, `to-addresses`, `hairpin`, `port-map`, `companion-accept`, `to-ports`, the out side on a destination action) say which actions they belong to the same way, so a form shows only those.
- **E-FW-20:** `companion-accept=yes` where `companion-from` or `companion-to` cannot be derived is an error. `NAT rule "{nat}" has companion-accept on, but {side} is ambiguous. Set companion-{side}.`
- **E-FW-21:** two rules with an identical full match and a different target are an error. Rules differing in any match field, including only `dst-address`, are **not** a conflict.
- **W-FW-13:** `hairpin=auto` on a rule whose inside zone's `A -> A` pair does not allow the translated traffic is a warning.
- **W-FW-14:** a dest-nat with neither `dst-address`, `dst-alias`, `dst-interface`, `dst-address-type`, `in-interface` nor `in-zone` is a warning (`dst-address-type=local`, as a container's `publish` writes, limits it to the box's own addresses). `NAT rule "{nat}" has no destination or interface match, so it applies to all routed traffic on this port.`
- **W-FW-15:** `companion-accept` whose derived pair has a default of accept is a warning that the row is redundant.
- **W-FW-63:** a `dest-nat` or `redirect` with no companion, ahead of one of the same action and family with `companion-accept`, whose interface, protocols and destination ports can match the same connection and whose targets overlap, is a warning (A-820): the earlier row translates those connections, and the later row's companion takes only its own. `NAT rule "{a}" has no companion, and translates ports of NAT rule "{b}" to the same target ahead of it: "{b}"'s companion accepts only what "{b}" translates, so these connections need a rule, or companion-accept here.` A negated item counts as overlapping. Once a row, at the first such later row.
- **E-FW-43:** `dst-service` with `dst-port`, or `src-service` with `src-port`, on one rule or NAT row is an error, as it isn't clear whether both must match. Use a service of your own.
- **E-FW-42:** a CIDR in `to-addresses` with host bits set, such as `203.0.113.127/29`, is an error that names the prefix it's in, `203.0.113.120/29`, and the range form for the addresses meant. A range whose end is below its start is an error too.
- **W-FW-48:** an address of `to-addresses` inside a connected subnet of `out-interface` that isn't an address of the box is a warning: replies won't arrive, as nothing answers ARP or neighbour discovery for it.
- **W-FW-49:** a CIDR in `to-addresses` on IPv4 shorter than /31 includes its network and broadcast addresses. That's fine for a range routed to the box, and a warning when it's on a connected subnet.
- **W-FW-50:** `static-port` on `dest-nat`, `redirect` or `netmap` is a warning that it does nothing there.
- **E-FW-49:** an `nptv6` row that isn't `family=ipv6`, an IPv4 prefix, prefixes of different lengths, or prefixes that overlap.
- **E-FW-50:** `proxy-ndp` on an `nptv6` row whose `out-interface` doesn't have `proxy-ndp=yes` in `/ipv6/settings/interface`.
- **W-FW-55:** an `nptv6` outside prefix on a subnet of `out-interface`, with `proxy-ndp` off, so replies won't arrive.
- **E-FW-57:** `port-map` with `to-addresses`, `to-ports`, `hairpin`, `companion-accept`, `protocol`, `dst-port` or `dst-service`, as the map's entries are the targets and say the ports. `port-map` on anything but `dest-nat` is E-WHEN, and on another family E-FW-19.
- **W-FW-61:** a `dest-nat` using a dynamic service whose owner is an addon, such as a VPN provider's forwarded port, with no `in-interface` or `in-zone`. The port is open wherever the row applies, so on every WAN as well as the addon's tunnel. `Set in-interface to the tunnel`.
- **W-FW-73:** a `masquerade` row, or a `dest-nat` row, that translates IPv4 only (`family` `ipv4`, written or by default) on an interface that carries IPv6 addresses is a warning (A-4426). The interface is the row's `out-interface` for a masquerade and its `in-interface` for a dest-nat, or an interface of the zones the row names. It carries IPv6 when an enabled `/ip/address` on it is IPv6 (not link-local, A-5344) or from a pool, an enabled `/ipv6/dhcp-client` on it asks for an address, or it is a PPP client with an address of its own. It does not warn when another enabled row of the same kind, `family` `ipv6` or `both`, covers the same interface or names none. `Masquerade row "{row}" translates IPv4 only (family ipv4 is the default), and traffic leaves by {if}, which has IPv6 addresses, so its IPv6 connections are not translated. Add a second row with family ipv6 for IPv6, or set family both on a masquerade row. If IPv6 is meant to pass untranslated, acknowledge this warning.`

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| action same, same-not-by-dst | Sticky address from a range | Covered by `source-nat` with a range and `persistent`, which measured gave each client one address whatever the destination |
| action endpoint-independent-nat, randomize-port | UDP full-cone mapping and filtering | No nft statement found in the sections read `(unverified)`. The kernel's conntrack NAT is endpoint-dependent |
| action socksify, socks5-server, socks5-port | Redirect through a SOCKS proxy | Would need a userspace proxy. Out of scope |
| RFC 6296 stateless NPTv6 | Stateless, checksum-neutral prefix translation | The kernel has it, as `ip6t_NPT` (`SNPT` and `DNPT`), built as a module in `linux-lts`, but only as an xtables target. Using it means iptables in the image and a second owner of rules beside nft. Stateful `nptv6` covers the normal case. Worth adding if multihoming with asymmetric paths needs it (A-108) |
| connection-direction | Shared match | A NAT chain sees only a connection's first packet, which is always original, so reply could never match and original always does (A-4762). A version 4 row is migrated: original dropped, reply disabled |
| input and output NAT chains | NAT on router-terminated or originated traffic | `dnat` in `output` and `snat` in `input` exist in nft but no feature needs them yet. Add with a real need |
| Automatic port mapping protocols | UPnP IGD, NAT-PMP, PCP | Not in the core, as a client-driven opening conflicts with "no implicit access". The `port-mapping` addon does it within limits, at M9 (A-113), through a [port map](#firewallport-map) |
| hairpin with port-map | Reaching a mapped port on the public address from inside | Later. Hairpin finds the inside zone from the route to `to-addresses`, which a port map's row doesn't have, as each entry has its own. E-FW-57 refuses it until then |

## /firewall/helper

Connection tracking helpers, for protocols that carry addresses or ports inside their traffic, such as FTP, SIP, TFTP and PPTP, so they work through NAT and a stateful pair (A-112). **None is on by default.** A helper is attached to the traffic that needs it, by a rule, as the kernel's maintainers advise, rather than to a port everywhere.

**Backend:** an nft `ct helper` object for each of the type's kernel helpers and protocols, and `ct helper set` on the accept line of each rule that names the row. The kernel has no automatic assignment by port any more: Linux 6.0 removed the `nf_conntrack_helper` sysctl and module parameter, and on 6.18.60 `sysctl -w net.netfilter.nf_conntrack_helper=1` is an unknown key, measured. Nothing here relies on it. An object's name holds a hash of what it says, so a change is a new object, as nft's `add` of one that exists changes nothing and one a rule names can't be deleted (A-250).

**Modules.** nft loads a helper's conntrack module itself as it makes the object, and never its NAT module, measured: with only `nf_conntrack_ftp` in, FTP through NAT would send the inside address in its `PORT` command. Every helper module, conntrack's and NAT's, is loaded at boot by `fw-modules`, before the seal, used or not, as `core` in `modules.allow`, so adding a helper of a new type never waits for a reboot. A loaded helper does nothing until a row is attached by a rule (A-251). `conntrack-helpers`, a subsystem ahead of the firewall, loads any that are missing with the parameters `/firewall/conntrack` gives them, keeps the live ones written, and writes the `boot` ones for the next boot. A module never unloads, but by `reload-helper` (A-408). A sealed box with one missing means the boot failed to load it, and a commit needing it is refused, saying so, before nft is asked.

**What a helper opens.** It lets the expected second connection in as `related`, such as FTP's data connection, and only that, to the addresses and ports the first connection named. The kernel gives an expected connection its master's mark, so it carries the master's pair. When it goes the master's way, as passive FTP's data does, the pair's `established` row takes it. When it goes the other way, as active FTP's data and TFTP's answer do, the implicit `helper-related` row takes it, and its replies, by that mark and by `ct helper`, which reads the master's helper. `/firewall/connection` shows `uses-helper` and `connection-type`, and the row's status shows its expectations.

**The kernel's helpers.** Measured on 6.18.60 with nft 1.1.6, by making an object of each name, protocol and family in an inet table. `h323` isn't a name the kernel knows: H.323 registers `RAS` and `Q.931`, and an H.245 channel gets a helper of its own from Q.931's expectation. An inet object for a helper the kernel has for IPv4 only loads, and does nothing on IPv6, so those need `l3proto=ipv4` (E-FW-52).

| type | Kernel helpers, protocol | IPv6 | Modules | Usual ports |
|---|---|---|---|---|
| ftp | `ftp` tcp | yes | `nf_conntrack_ftp`, `nf_nat_ftp` | tcp 21 |
| tftp | `tftp` udp | yes | `nf_conntrack_tftp`, `nf_nat_tftp` | udp 69 |
| sip | `sip` udp, `sip` tcp | yes | `nf_conntrack_sip`, `nf_nat_sip` | udp and tcp 5060 |
| h323 | `RAS` udp, `Q.931` tcp, and `H.245` by expectation | yes | `nf_conntrack_h323`, `nf_nat_h323` | udp 1719, tcp 1720 |
| irc | `irc` tcp | no | `nf_conntrack_irc`, `nf_nat_irc` | tcp 6667 |
| pptp | `pptp` tcp | no | `nf_conntrack_pptp`, `nf_nat_pptp` | tcp 1723, and GRE |
| sane | `sane` tcp | yes | `nf_conntrack_sane` | tcp 6566 |
| snmp | `snmp` udp | no | `nf_conntrack_snmp`, `nf_nat_snmp_basic` | udp 161 |
| snmp-trap | `snmp_trap` udp, NAT's own | no | `nf_conntrack_snmp`, `nf_nat_snmp_basic` | udp 162 |
| amanda | `amanda` udp | yes | `nf_conntrack_amanda`, `nf_nat_amanda` | udp 10080 |
| netbios-ns | `netbios-ns` udp | no | `nf_conntrack_netbios_ns` | udp 137 |

`snmp` and `netbios-ns` are broadcast helpers, through `nf_conntrack_broadcast`: they take the answers to a query the box itself sends to a broadcast address, so they belong on a `from=self` rule.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | name | `ct helper` object name, with the kernel helper, protocol and a hash | MVP | yes | |
| type | ftp, tftp, sip, h323, irc, pptp, sane, snmp, snmp-trap, amanda, netbios-ns | required | protocol | `type "<kernel name>"` | MVP | yes | The kernel's helpers in `linux-lts`, in the table above. `snmp-trap` was missing: it's `nf_nat_snmp_basic`'s own helper, which rewrites the addresses inside a trap |
| protocol | tcp, udp | from `type` | - | `protocol` | MVP | yes | Unset, an object for each protocol the type has: `sip` makes two, and `h323` one for RAS and one for Q.931. Set, only that protocol's (E-FW-51) |
| l3proto | both, ipv4, ipv6 | both | - | `l3proto inet`, `ip` or `ip6` | MVP | yes | `irc`, `pptp`, `snmp`, `snmp-trap` and `netbios-ns` need `ipv4` (E-FW-52) |
| comment | string | empty | comment | control plane only | MVP | yes | nft 1.1.6 has no comment on a `ct helper` object |
| disabled | yes, no | no | disabled | object omitted | MVP | yes | A rule naming it attaches nothing (W-FW-56) |

A `/firewall/rule` row takes `helper=<name>`, on an accept in a stateful pair, so `dst-port=21 helper=ftp` uses it for FTP to that server on that port, or on any port another rule names. The parameters of the helpers' modules are global to the kernel, so they're on [`/firewall/conntrack`](#firewallconntrack), not on a row.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| objects | Compile, and nft's listing | - | MVP | Each object with its kernel helper, protocol and family, and whether the kernel has it |
| loaded | nft's listing | - | MVP | Every object is there |
| modules | `/sys/module` | - | MVP | Each module the type needs, loaded or not |
| ports | The table above | - | MVP | The protocol's usual ports. Nothing assigns a helper by port |
| expectations | ctnetlink expectations | - | MVP | Live, each with its tuple, time left and the connection it belongs to |
| expect-count | ctnetlink expectations | - | MVP | |
| connections | ctnetlink, by helper | - | MVP | Connections the type's kernel helpers track now |
| referenced-by | Config | - | MVP | The rules that attach it |

### Actions
| Action | What it does | Tier |
|---|---|---|
| compile | The nft objects and the lines that attach them, without applying | MVP |

### Validation
- **E-FW-51:** `protocol` the type doesn't have, such as `ftp` with `udp`.
- **E-FW-52:** `l3proto` with IPv6 on a type the kernel has for IPv4 only.
- **E-FW-53:** a rule's `helper` names no helper.
- **E-FW-54:** `helper` on a rule that isn't an accept, with `track=no`, or with `stage=raw`, as a helper needs the connection the rule accepts.
- **E-FW-07:** `helper` on a rule in a stateless pair.
- **W-FW-23:** a helper that's new in this commit, as it opens expected connections from what the traffic says.
- **W-FW-56:** a rule names a disabled helper.
- **W-FW-57:** `sip`, `h323`, `snmp` or `snmp-trap`, which parse and through NAT rewrite payloads in the kernel, which is fragile. Most SIP clients do better with their own NAT traversal. `nf_nat_snmp_basic`'s parser has SNMPv2c's trap and not SNMPv1's, so an SNMPv1 trap through NAT with `snmp-trap` is dropped, measured, and the warning says so (A-250).
- **W-FW-58:** a helper no rule uses.
- **W-FW-59:** a helper whose family or protocol the rule can't match, so it attaches nothing.
- **W-FW-60:** `connection-type` names a type no rule attaches, so it matches nothing.
- A `type` whose module isn't in the image can't be written: the type is an enum of the modules `modules.allow` has, and T-OS-1 reads them from the image.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Assignment by port everywhere | `nf_conntrack_helper=1` | Removed from the kernel in 6.0, measured gone on 6.18.60, and unsafe anyway, as a helper can open ports for any traffic on its port |
| ports | Each helper module's `ports` parameter | It only said which ports the removed automatic assignment used. An explicit helper applies on whatever port its rule matches |
| Userspace helpers | `nfct helper`, conntrack-tools | No protocol here needs one |
| `ct expectation` objects | nft | An expectation made by a rule, for a protocol with no helper. `Later`: no protocol here needs one yet |
| Per-helper expectation limits | Each helper's built-in `max_expected` | Built into each module, with no knob. `expect-max` on `/firewall/conntrack` is the global limit, and its alarm says when it's reached |

## /firewall/mangle

Packet changes: marks, DSCP, TTL, MSS. Ordered per chain. Unlike rules, a row continues to the next row by default (`passthrough=yes`), because setting a mark is not a verdict. Mangle never accepts or drops traffic in the zone-policy sense.

**Backend:** nft chains `raw_pre`, `mangle_pre`, `mangle_in`, `mangle_fwd`, `mangle_out` (`type route`) and `mangle_post`.

### Settings

All [shared match properties](#shared-match-properties) apply, plus `in-zone` and `out-zone`.

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | auto id | name | nft comment | MVP | yes | |
| comment | string | empty | comment | nft comment | MVP | yes | |
| disabled | yes, no | no | disabled | Not compiled | MVP | yes | |
| chain | raw-prerouting, prerouting, input, forward, output, postrouting | required | chain | Selects the base chain | MVP | yes | `raw-prerouting` is the only place a mark can affect the stateless classifier |
| family | both, ipv4, ipv6 | both | - | Per-family expansion | MVP | yes | |
| action | mark-packet, mark-connection, mark-routing, mark-tin, restore-mark, save-mark, change-dscp, change-ttl, change-hop-limit, change-mss, set-priority, clear-df | required | action | See below | MVP | yes | `mark-tin` is A-492 |
| new-packet-mark | name, or `no-mark` to clear | none | new-packet-mark | `meta mark set meta mark & ~mask \| value` | MVP | yes | Allocated stably per name. Masked, so it cannot disturb other fields |
| new-connection-mark | name, or `no-mark` | none | new-connection-mark | `ct mark set ct mark & ~mask \| value` | MVP | yes | Not valid in `raw-prerouting` |
| new-routing-mark | name, or `no-mark` | none | new-routing-mark | `meta mark set`, with `/routing/rule` matching the name | MVP | yes | Set before the route decision, in prerouting or output |
| new-tin | int, 0-15 | none | - | `meta mark set meta mark & 0xff0fffff \| tin << 20` | MVP | yes | The mark's tin field, which a `/queue/shaper` with `fwmark=tin-mark` reads: 1 is its first tin, 0 clears it (A-492). Tins are by number, as CAKE's are, so it isn't a named mark |
| new-dscp | 0-63, or a name such as `ef`, `cs1` | none | new-dscp | `ip dscp set`, `ip6 dscp set` | MVP | yes | nft updates the checksum |
| new-ttl | `set:N`, `decrement`, `increment` | none | new-ttl | `ip ttl set N`, or relative to `ip ttl` | MVP | yes | Relative form `(unverified)` by example. `set:N` is MVP. A TTL that reaches 0 is dropped by forwarding |
| new-hop-limit | `set:N`, `decrement`, `increment` | none | new-ttl | `ip6 hoplimit set` | MVP | yes | Same note |
| new-mss | 536-65495, or `clamp-to-pmtu` | clamp-to-pmtu | new-mss | `tcp option maxseg size set N`, or `set rt mtu` | MVP | yes | `(code)` Only ever lowers: `nft_exthdr.c` skips the write if the old value is not larger |
| counters | yes, no | yes | bytes, packets | `counter` | MVP | yes | |
| clamp-interface | interface name | none | - | Two rules, `oifname X` and `iifname X`. See below | MVP | yes | Per-interface clamp, both directions. An alternative to writing matches |
| passthrough | yes, no | yes | passthrough | `no`: adds `accept`, which ends this mangle chain only | MVP | yes | It cannot skip a later chain or the zone policy |
| set-priority | int | none | new-priority | `meta priority set`, as major:minor | MVP | yes | With `action=set-priority`, or beside another action. `from-dscp` is in Omitted |
| clear-df | yes, no | no | clear-df | `ip frag-off set ip frag-off & 0xbfff` | MVP | yes | IPv4, with `action=clear-df`, or beside another action. IPv6 routers don't fragment, so there's nothing to clear. Beside `change-ttl` it is on the same IPv4 line; beside `change-hop-limit` the row writes its hop limit for IPv6 and a separate IPv4 line that only clears the bit, and each family's line holds that family's header alone (A-2619) |

**MSS clamp.** Value or `clamp-to-pmtu`, per interface or per rule, in stateful and stateless pairs. It always compiles with `tcp flags & (syn \| rst) == syn`, which matches both SYN and SYN-ACK, in `mangle_fwd` ahead of the established row (see [Chain order](#chain-order)). The nftables wiki says both packets must be changed, since MSS is not negotiated. It also runs on `mangle_out` for `from=self`. Combine with `tcp-mss` for a range: `tcp-mss=1453-65535 new-mss=1452`. Example for PPPoE, using the wiki's 1452 value:

```text
add action=change-mss chain=forward clamp-interface=pppoe-wan0 new-mss=clamp-to-pmtu
```

**What `clamp-to-pmtu` compiles to.** `rt mtu` takes the smaller of the route the packet is about to use and a lookup of the route back to its sender, in the main table with no mark. That covers ordinary routing, but under policy routing it misses a link that's only in another table. Spike 11 showed this on IPv4 and IPv6: with a tunnel of MTU 1420 reached by a routing rule, the SYN was clamped and the SYN-ACK arriving from the tunnel wasn't, leaving 1460 or 1440. So with `clamp-interface`, the two directions compile differently:

| Direction | Compiles to | Why |
|---|---|---|
| Leaving the interface, `oifname X` | `set rt mtu` | It also honours a smaller MTU set on a route |
| Arriving on the interface, `iifname X` | `set <MTU - 40>` for IPv4 and `set <MTU - 60>` for IPv6, in two rules | Taken from the interface's own MTU, as no route lookup can be relied on. The reconciler updates them when the MTU changes, such as a PPP renegotiation |

A clamp only ever lowers, so a lower MSS passes through unchanged, and the record says so. A rule using its own matches instead of `clamp-interface` has no interface to take a value from, hence W-FW-35.

**Mark names.** `/firewall/mangle` shows marks by name. Numbers appear only in the compile view and in the registry status.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| packets, bytes | nft `counter` | packets, bytes | MVP | |
| last-hit, last-hit-within, last-hit-since, last-hit-before | The row's nft counter, compared between reads | - | MVP | When the counter was last seen to move: the read that saw it (`last-hit`), within `last-hit-within` seconds of the read before; `last-hit-since`, from when it is watched (the core's first read of it, or the read after a reset); `last-hit-before`, it had packets when the watch began. No read of its own: each read of the counters for a status (a list, the rules window, a pair's rows) is compared with the one before, in the core's memory, so the resolution is how often they are read. A commit keeps a row's counter; `reset-counters`, the table loaded anew at a start, and removing the row reset it (A-4807) |
| limit-untracked | nft counter `c_<row>.limit-untracked` | - | MVP | With `dst-limit` or `connection-limit`: packets the row did not match because the set was full. Counted only: a NAT or mangle row has no `limit-when-full`, and they carry on to the rows below (A-3059) |
| unreadable | As on a rule | - | MVP | The counts above (packets, bytes, limit-untracked) left out when nft's counters cannot be read, each as `<field>: <why>`, not shown as 0 |
| mark-registry | Control plane | - | MVP | Name, kind, allocated value, and rules that use it |
| marks-free | Control plane | - | MVP | Left per field |

### Actions
| Action | What it does | Tier |
|---|---|---|
| compile | Show the exact nft from the candidate, without applying | MVP |
| reset-counters | As on `/firewall/rule` | MVP |
| purge-mark | Remove an unused name from the registry, freeing its value | Later |

### Validation
- **E-FW-22:** the setting for an action is required: `new-packet-mark` with `mark-packet`, and so on. Each `new-*` setting is a condition on `action`, which a form reads, and `change-ttl` on `family=ipv6` or `change-hop-limit` on `family=ipv4` is E-FW-22 too, a condition on the values of both (A-4500).
- **E-FW-23:** connection matches, `new-connection-mark`, `restore-mark` or `save-mark` in `chain=raw-prerouting` is an error, because conntrack has not run yet. So is `connection-state=untracked` there, as the stateless classifier's notrack comes after the row (A-4760).
- **E-FW-96:** `owner-user` in raw-prerouting, prerouting or forward, and `src-mac-address` or `packet-type` in output, are errors: they can never be true there ([Where a match can be true](#where-a-match-can-be-true)).
- **N-FW-1:** as on a rule.
- **E-FW-24:** `new-routing-mark` in `forward`, `input` or `postrouting` is an error, because the route is already decided.
- **E-FW-25:** `change-mss` in a chain before routing with `clamp-to-pmtu` is an error, because `rt mtu` needs a route. `change-mss` needs `protocol=tcp`, which is added automatically for `clamp-interface`.
- **E-FW-26:** `new-mss` above the existing range match can never fire, and is an error.
- **E-FW-27:** a mark name used with two kinds is an error. Each name has one kind.
- **W-FW-16:** `mark-routing` outside `raw-prerouting` whose traffic overlaps a stateless pair is a warning, using the W-FW-05 text.
- A mark field with no free value left is refused by the allocator, as an error.
- **W-FW-36:** a stateless pair whose traffic arrives on an interface with `return-path` in effect is a warning: with no connection, replies can't be pinned, and will follow routes. Use a `/routing/rule` with `src-address`.
- **W-FW-37:** a destination NAT rule on a WAN into a zone behind a VPN kill switch is a warning: its replies leave by that WAN, as the port forward asks.
- **W-FW-35:** `new-mss=clamp-to-pmtu` without `clamp-interface`, while `/routing/rule` is in use, is a warning: replies arriving on a link that's only in another routing table won't be clamped. Use `clamp-interface`, or a fixed value.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| restore-marks, save-marks | Which marks a connection saves | The packet mark is all that fits. A connection mark has 12 bits and a routing mark's 8 have nowhere to go, so a connection's routing is `connection-mark` matched, then `mark-routing` (A-58) |
| action route, route-dst | Force a packet to a gateway | Conflicts with the "real egress" promise unless done through routing. Use `mark-routing`. nft `forward` is netdev only |
| Streaming matched packets to a remote collector | Send a copy of matching packets, in an encapsulation a collector reads, to another host | nft has no statement for it. `dup-to` and `/tool/capture` cover the need |
| Interception tap action | A rule action that taps matching traffic for lawful interception | No such feature in scope |
| dup-to | Copy a packet to another address | nft 1.1.6 refuses `dup` in an inet table, as "unsupported family", with or without `meta nfproto` or a family word, in forward and prerouting. It would need a table of the ip or ip6 family of its own, outside the one table everything else is in (A-159) |
| set-priority from-dscp | Priority from the packet's DSCP | nft refuses `meta priority set ip dscp`: a DSCP isn't a TC class id (A-159) |
| action strip-ipv4-options | Replace options with NOP | No nft statement found. `ip option` matches and can drop them instead |
| new-priority from-dscp-high-3-bits, from-ingress | Priority derived from received markings | No direct nft expression found. Add with a real need |
| Software flow offload counters in mangle | Count packets that would be offloaded | Offload is a pair setting with its own counters |

## /firewall/alias-list

Named sets of addresses for use in rules, NAT and marks. An alias has one **type**, which says where its addresses come from. Each alias holds IPv4 and IPv6 together. Ports aren't aliases: they belong in [/firewall/service-list](#firewallservice-list).

**Backend:** two nft sets per alias that something references, `l_<name>_v4` and `l_<name>_v6`, with `flags interval`. An alias nothing references uses no kernel memory. A host alias that's the target of a packet-path add also gets `ld_<name>_v4` and `ld_<name>_v6`, with `flags dynamic, timeout` (P3). Runtime changes are one atomic nft transaction. A large alias is flushed and reloaded whole inside that transaction: spike [06](../../../test/spikes/06-alias-scale.sh) replaced 400,000 entries in 3.2 s with no gap, while applying a 1% difference to 200,000 took 176 s. A small alias, such as DHCP entries, can change element by element.

| Type | Holds | Addresses come from | Changes without a commit? |
|---|---|---|---|
| `host` | Addresses, ranges, FQDNs | `/entry` rows | Dynamic entries and FQDN results |
| `network` | CIDRs | `/entry` rows | Dynamic entries |
| `url-import` | Whatever the URL returned | One fetch. The result becomes normal `/entry` rows in the candidate | No |
| `url-refresh` | Whatever the URL returns | Fetched every `refresh-interval` | Yes |
| `geoip` | Country codes | [/firewall/ip-database](#firewallip-database) | Yes, on database update |
| `dynamic-ipv6-host` | Host parts, such as `::10` | Combined with the current prefix on `interface` | Yes, on prefix change |
| `bgp-asn` | AS numbers | [/firewall/ip-database](#firewallip-database) | Yes, on database update |
| `nested` | Other aliases | The union of its `members` | Yes, when a member changes |

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, `[A-Za-z0-9_-]`, 1-32 chars | required | alias name | Set name | MVP | yes | |
| type | host, network, url-import, url-refresh, geoip, dynamic-ipv6-host, bgp-asn, nested | required | alias type | Control plane | MVP | yes | Can't change once created |
| comment | string | empty | comment | Control plane | MVP | yes | |
| disabled | yes, no | no | disabled | Empties the sets | MVP | yes | A warning if referenced, as its rules stop matching |
| family | both, ipv4, ipv6 | both | - | Filters entries from every source | MVP | yes | |
| entries | list | none | - | Shorthand at `add` | MVP | yes | Creates `/entry` rows, for `host`, `network` and `dynamic-ipv6-host` |
| url | URL | required for URL types | url | Fetcher | MVP | yes | HTTPS, unless `allow-http=yes` |
| allow-http | yes, no | no | - | Fetcher | MVP | yes | |
| url-auth | secret, write-only | none | - | `Authorization` header | MVP | yes | URL types. Sent as written, such as `Bearer <token>` or `Basic <base64>`, and read from the secret store only for each fetch. Go's client doesn't send it on to another host that a redirect names. Over plain HTTP, W-FW-54 (A-174) |
| format | lines | lines | - | Fetcher | MVP | yes | `csv-column` and `json-path` are Later. `lines` is one address or CIDR per line, with `#` and `;` comments and anything after the address ignored |
| refresh-interval | duration, 5m-30d | 1d | update interval | Fetcher | MVP | yes | `url-refresh`. Uses `If-Modified-Since` and `ETag` where offered |
| max-entries | int, 1-1000000 | 200000 | - | Fetcher | MVP | yes | A larger result is refused, and the old data stays |
| max-shrink | int, percent | 50 | - | Fetcher | MVP | yes | `url-refresh`. A result with this many fewer entries is refused, as it's probably damaged |
| min-prefix-v4, min-prefix-v6 | int | 8, 19 | - | Fetcher | MVP | yes | URL types. Refuses entries broader than this, so a bad feed can't cover half the internet |
| geoip-country | list of ISO 3166-1 alpha-2 codes, or `unknown` | none | geo country | Bulk elements from `/firewall/ip-database` | MVP | yes | `geoip` needs this or `geoip-continent`. History keeps the codes, not the prefixes. `unknown` is networks with no country data |
| geoip-continent | list of continent codes: AF, AN, AS, EU, NA, OC, SA | none | - | As above, from the country database's `continent.code` | MVP | yes | Every network located in one, beside any countries. Where the network is, whatever `match-on` says, as the database gives no continent for a registered or represented country (A-174) |
| asn | list of AS numbers, 1-4294967295 | required for `bgp-asn` | - | Bulk elements from `/firewall/ip-database` | MVP | yes | |
| asn-source | database | database | - | See below | MVP | yes | `ripestat` and `bgp` are Later, see below |
| interface | interface name | required for `dynamic-ipv6-host` | - | Prefixes on this interface | MVP | yes | |
| include-ula | yes, no | no | - | Control plane | MVP | yes | `dynamic-ipv6-host`. Global prefixes only, unless set |
| include-deprecated | yes, no | yes | - | Control plane | MVP | yes | `dynamic-ipv6-host`. During a prefix change hosts still use the old one until it expires, so it stays in the set |
| members | list of alias names | required for `nested` | content | Union computed by the control plane | MVP | yes | Any alias type, including `nested`. Nft sets can't nest, so each parent has its own flattened sets |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| data-state | Control plane | - | MVP | `ok`, `stale`, `unavailable`. See below |
| count-v4, count-v6, count-dynamic | Control plane | - | MVP | Used by W-FW-10 |
| referenced-by | Compile | - | MVP | Rules, NAT, mangle rows and parent aliases |
| member-of | Compile | - | MVP | Parent aliases |
| unresolved-hostnames | Resolver | - | MVP | Hostnames among its entries and its members' with no answer and none kept. What a rule does with them is the rule's `unresolved-hostname` (A-2100) |
| last-fetch, last-success, last-error, next-fetch | Fetcher | - | MVP | URL types |
| current-prefixes | Netlink | - | MVP | `dynamic-ipv6-host` |
| countries, as-names | `/firewall/ip-database` | - | MVP | Names for what's selected |
| kernel-memory | Estimated from set sizes | - | Later | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| lookup | **Which aliases is this address in?** `address=<ip>`. See below | MVP |
| refresh | `url-refresh`: fetch now. `url-import`: fetch again, and put the difference in the candidate for review | MVP |
| show-entries | Lists the effective addresses, paged, including the expansion of any alias type. `offset` and `limit` are the page, and `filter` keeps the entries that hold an address or whose text holds some text; `total` counts what the filter leaves. The three are paging arguments a window's table drives, never form fields (A-4661) | MVP |
| expand | The tree of a `nested` alias, with counts | MVP |
| compile | Show the nft sets, from the candidate, without applying | MVP |

### Looking up an address

`/firewall/alias-list lookup address=203.0.113.9` searches every alias, including ones that nothing references, and shows why the address matched.

```text
203.0.113.9
  country    GB
  network    AS64500 Example Networks
  aliases
    office      host         entry 203.0.113.9 "front door"
    trusted     nested       via office
    geo-uk      geoip        GB
    blocklist   url-refresh  203.0.113.0/24, fetched 2h ago
  rules using these
    trusted-to-dmz    TRUST -> DMZ          accept
    block-feed        INTERNET -> DMZ       drop
```

| Option | Meaning |
|---|---|
| address | An IPv4 or IPv6 address. Required |
| source | `running` (default) or `candidate`, to check pending changes before committing |

It works from an index in the control plane, so it doesn't depend on whether an alias is loaded in the kernel. Country and network come from the database files. In the web UI it has its own window, and any IP address in a table or log has a "Which aliases?" menu item.

### Data that isn't available yet

Types that depend on outside data can be unavailable: before the first fetch or the first database load, or for `dynamic-ipv6-host` when the interface has no prefix. A failure mustn't open anything, and an empty set would make a block rule match nothing. So **an unavailable alias can only make a rule deny more:**

| Rule action | Treats an unavailable alias as | Effect |
|---|---|---|
| `drop`, `reject` | Matching everything | The rule's other matches decide what's denied |
| `accept` and everything else | Matching nothing | The rule doesn't apply |
| A negated match | Decided by the same table, by the rule's action | |

A nested alias with an unavailable member is unavailable to deny rules. For other rules, it uses the members it has. Once a fetch has succeeded, the last good data is saved on disk and stays in use through failures and reboots, and `data-state` becomes `stale`.

#### Hostnames with no answer

A hostname in a `host` alias, as an entry or an entry row, is the one exception to the table above (A-2100). Its last good answer is saved, with the name it answered, and kept through failures and reboots for the entry's `fqdn-keep-on-failure`, and the name is looked up again on its interval, so a reboot with a late WAN changes nothing. A name with no answer and none kept, because it has never answered or it failed for longer than it was kept, is decided by the rule that uses it, with the rule's `unresolved-hostname`:

| Rule | `match-nothing` (default) | `match-everything` |
|---|---|---|
| `drop`, `reject`, alias not negated | The name matches nothing: the rule uses the rest of the alias, which may be nothing, so the deny may match nothing at all | The alias matches everything: the rule's other matches decide what's denied, as D-38 has it |
| `drop`, `reject`, alias negated | Every address in the alias's place is denied until the name answers, whatever the setting: leaving the name out of a negated deny would deny less | The same |
| `accept`, alias not negated | The name matches nothing, and the rule uses the rest of the alias | The same |
| `accept`, alias negated | The rule matches nothing until the name answers: leaving the name out would accept its addresses | The same |

- An alias that also lacks other outside data, such as a feed member that hasn't been fetched, makes a deny match everything with either value: the feed's rule still holds.
- A rule names at most two aliases, `src-alias` and `dst-alias`, and each is decided on its own by the same setting.
- NAT and mangle rows have no deny, so a name with no answer matches nothing there, as on an accept, and a negated alias waits. A `/firewall/zone` `management-src-alias` is an accept.
- A name that has never answered raises the alarm `alias-hostname-failed:<name>`, with either value, cleared when it answers or leaves the configuration.
- The rule's `unresolved-hostnames` status and the simulator's `unresolved-hostnames` say which way each rule went.

## /firewall/alias-list/entry

Rows of `host`, `network` and `dynamic-ipv6-host` aliases.

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| alias | alias name | required | - | Control plane | MVP | yes | |
| address | Depends on type | required | address | `add element`, family inferred | MVP | yes | `host`: address, range or FQDN. `network`: CIDR. `dynamic-ipv6-host`: host part such as `::10` |
| timeout | duration, 0 = none | none | timeout | Control-plane expiry for interval sets, kernel `timeout` for packet-path sets | MVP | yes | See below |
| comment | string | empty | comment | Control plane | MVP | yes | |
| disabled | yes, no | no | disabled | Not added to the set | MVP | yes | |
| fqdn-min-ttl | duration | 30s | - | Resolver scheduling | MVP | yes | Floor for re-resolving |
| fqdn-max-ttl | duration | 1h | - | Resolver scheduling | MVP | yes | Ceiling, so a long TTL still refreshes |
| fqdn-family | both, ipv4, ipv6 | both | - | A and AAAA queries | MVP | yes | Resolved through the local unbound |
| fqdn-keep-on-failure | duration | 1h | - | Control plane | MVP | yes | Keep old addresses this long if resolving fails. Answers are kept across a restart. A name with no answer and none kept matches nothing in a drop or reject rule, or everything with the rule's `unresolved-hostname=match-everything`. See [Hostnames with no answer](#hostnames-with-no-answer) |

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| dynamic | Control plane | dynamic | MVP | |
| owner | Control plane | - | MVP | |
| family | Inferred | - | MVP | |
| creation-time | Control plane | creation-time | MVP | |
| expires-after | Control plane or `nft list set` | timeout | MVP | Countdown |
| resolved-addresses, last-resolved, resolve-error | Resolver | - | MVP | FQDN entries |
| hits | nft per-element `counter` | - | Later | Costs memory per element |

| Action | What it does | Tier |
|---|---|---|
| add-dynamic | Add an entry with an `owner` and optional timeout, without a commit. The route for addons and services. `host` and `network` only | MVP |
| remove-dynamic | Remove an entry, owner only | MVP |
| flush-owner | Remove all entries of one owner | MVP |
| resolve-now | Re-resolve an FQDN entry | MVP |

**Timeouts.** Interval sets merge and reject overlaps, so timeouts on them are held by the control plane: it computes the non-overlapping union of live entries across all owners and applies the difference. Whether the kernel's per-element timeout could do this on overlapping entries is `(unverified)`, so it is not relied on. Packet-path sets are exact-match and use the kernel's timeout directly. After a control plane restart, entries are re-read from its store and re-applied.

**Dynamic entries.** Each has an `owner`, such as `dhcp-lease:<server>`, `fqdn:<name>`, `rule:<name>` or `addon:<name>`. Only the owner changes or removes them. DHCP leases add through `/ip/dhcp-server`, as defined in [services.md](services.md). An owner that stops is responsible for its entries, and `flush-owner` removes them.

**Family on a list.** A rule on `family=both` compiles against both sets. An empty set matches nothing, which is exactly what makes the W-FW-10 hole possible.

**Packet-path adds** hold single addresses only. A list that is a target can also hold static CIDRs, in which case each rule compiles to two nft rules per family (P3). A negated match becomes two matches in one rule: `ip saddr != @l_a_v4 ip saddr != @ld_a_v4`.

### Dynamic IPv6 hosts

For a host whose address changes with a delegated prefix. The alias names the interface and the fixed host part, and the control plane combines them.

```text
/firewall/alias-list add name=nas type=dynamic-ipv6-host interface=vlan10 entries=::10
```

With a prefix of `2001:db8:1:10::/64` on `vlan10`, the alias holds `2001:db8:1:10::10`. When the prefix changes, the set follows with no commit. Multiple global prefixes give one address each.

### AS numbers

Data for `bgp-asn` can come from three places, chosen by `asn-source`.

| Source | How | Notes |
|---|---|---|
| `database` | MaxMind's ASN database, using the same key as GeoIP | A snapshot of who announces what, updated with the database. Includes the organisation's name |
| `ripestat` | RIPE's announced-prefixes API, per AS number | Needs no MaxMind key. Each query tells an outside service which networks you're interested in (Later) |
| `bgp` | Routes this box has learned, by origin AS | Live, but only complete with a full BGP feed. A default-only feed has nothing to offer (Later) |

### Validation
- **E-FW-28:** an entry duplicated in an alias is an error.
- **E-FW-36:** a cycle in `members` is an error, naming the cycle. Nesting is limited to 8 levels.
- **E-FW-37:** an entry that doesn't suit the alias type is an error, such as a host address with bits beyond its mask in a `network` alias.
- **E-FW-38:** removing an alias something references is an error, listing what references it.
- **W-FW-28:** an alias referenced by a rule, NAT or mangle row, with no entries and no owner ever registered, is a warning and not an error, because it may be filled at runtime.
- **W-FW-18:** an FQDN entry (a host alias's `entries` or an entry row) with no resolver path is a warning: `/ip/dns` is off and lists no `servers`, so the name resolves only if a WAN supplies servers. Until it resolves, rules that drop or reject on the alias match nothing for it, or everything with `unresolved-hostname=match-everything`.
- **W-FW-47:** a rule with a `connection-*` or `orig-*` match above a `track=no` rule in the same stateful pair is a warning. It can't match what has no connection, so it doesn't apply to that rule's traffic, though the list reads as if it does.
- **W-FW-19:** a rule that adds to an alias with `alias-timeout=0` is a warning. Packet-path sets without a timeout grow until the set size limit, which is 65,536 addresses on each family. A full set adds nothing more, and the rule's verdict doesn't depend on it.
- **W-FW-31:** `Alias {alias} has outside data that isn't available yet. Until it is, drop and reject rules using it match everything, and accept rules match nothing.`
- **W-FW-32:** `Rule {rule} accepts from {alias}, whose contents come from {url}. Whoever controls that source can open this firewall.`
- **W-FW-33:** `Private addresses have no country or AS number, so {rule} may not match what you expect.` Raised on a `geoip` or `bgp-asn` alias on a pair whose source is an internal zone.
- **W-FW-34:** a `dynamic-ipv6-host` entry whose host part is longer than a /64 leaves room for, or is zero. Where a shorter prefix has room it's used, and where it doesn't, it's left out.
- `add-src-to-alias` and `add-dst-to-alias` can only target a `host` alias.
- A rule takes one alias per field. To match several, nest them. Rules can negate one with `!`.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Port aliases | Common alias feature | Ports belong in `/firewall/service-list`, so there's one place for them |
| timeout `none-static`, `none-dynamic` modes | Persistence of added entries | Replaced by `owner`. An entry that must persist is a static entry in config |
| Exclusions inside a nested alias | Set subtraction | A negated rule match covers the common case. May come later |
| MAC aliases | Layer 2 match | Rules can already match a MAC. A dedicated type isn't needed for 1.0 |

## /firewall/ip-database

The country and AS number databases behind `geoip` and `bgp-asn` aliases. One object per box. Design and licensing are in [04-firewall.md](../04-firewall.md).

**Backend:** an unprivileged fetcher downloads and checks the data, and the control plane expands what each alias selects into its sets, as dynamic entries with the owner `ip-database`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| provider | none, maxmind, file | none | - | Control plane | MVP | yes | |
| country-edition | GeoLite2-Country, GeoIP2-Country | GeoLite2-Country | - | Download permalink | MVP | yes | GeoIP2 is MaxMind's paid edition |
| asn-edition | GeoLite2-ASN, none | GeoLite2-ASN | - | Download permalink | MVP | yes | |
| city-edition | none, GeoLite2-City, GeoIP2-City | none | - | Download permalink | MVP | yes | Adds a city, a region and its code to `info` and the address details, from `city.names.en` and the first of `subdivisions`. For display only, in no alias, and much larger than the others. Its own `state` and alarms (A-175) |
| account-id | string | none | - | HTTP Basic user | MVP | yes | The CLI's listings show it as `(set)`; `get` shows it (A-5365) |
| license-key | secret, write-only | none | - | HTTP Basic password | MVP | yes | |
| url | URL, with `{edition}` | MaxMind permalink | - | Control plane | MVP | yes | For a private mirror, with `provider=maxmind`. `{edition}` is each edition's name, as each is a file of its own (E-FW-48). The same `HEAD`, `Last-Modified` and checks as MaxMind's. It carries the licence key, so plain HTTP is W-FW-54 (A-175) |
| allow-http | yes, no | no | - | Control plane | MVP | yes | Lets `url` be `http://`. The account id and licence key go to the mirror in clear, so without this an `http://` url is an error (E-FW-48), and with it W-FW-54 still warns. The alias feeds' `allow-http` is the same choice |
| file | path | none | - | Control plane | MVP | yes | With `provider=file`. A country MMDB file. Other formats are Later |
| asn-file | path | none | - | Control plane | MVP | yes | With `provider=file`. An ASN MMDB file |
| city-file | path | none | - | Control plane | MVP | yes | With `provider=file`. A city MMDB file, for the details, as `city-edition` is for a download (A-175) |
| match-on | location, registered, represented | location | - | MMDB `country`, `registered_country`, `represented_country` | MVP | yes | Where the network is, who registered it, or whose users it serves. A network with no location falls back to its registered country |
| check-interval | duration, 1h-7d | 12h | - | `HEAD`, reading `Last-Modified` | MVP | yes | `HEAD` doesn't count against the download limit |
| max-age | duration | 14d | - | Control plane | MVP | yes | Raises an alarm when the database is older than this |
| max-shrink | int, percent | 25 | - | Control plane | MVP | yes | Refuse a new file with this many fewer networks than the current one, as it's probably damaged |
| comment | string | empty | comment | Control plane | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | Control plane | - | MVP | Per database: off, no-database, ok, stale |
| database-date, edition | `Last-Modified`, file name | - | MVP | Per database |
| last-check, last-download, last-error | Fetcher | - | MVP | Including `429 Too Many Requests`. A check that found no route in the first 5 minutes after the core's start says so here, with when it is tried again, and raises no alarm (A-5531) |
| next-check | Fetcher | - | MVP | When the next check runs: `check-interval` after one that worked; after a failure 30 s, doubling with each failure in a row up to 1 h or `check-interval` if shorter, so the alarm clears itself once one works. A `429` waits the full interval (A-5531) |
| networks-v4, networks-v6 | Parsed file | - | MVP | |
| prefixes-loaded | Control plane | - | MVP | Per alias and in total |
| attribution | Static | - | MVP | Required by MaxMind's terms |
| memory | Control plane | - | MVP | How the core holds each database. Country and AS, which aliases read, are read in whole and locked in memory (`MAP_POPULATE`, `mlock`) when loaded, before they replace the last ones, with the size, or why locking was refused; city is read in whole too, not locked, as only `info` uses it (A-759); no database is mapped from its file, so an operator who copies a new file over the old one in place cannot fault the core. `flintwall-connlog` is sent the country and AS files when they change and locks its own copy, shown in the connection log's `ip-database-locked` |
| lookup-cache | - | - | Omitted | Removed 2026-11-12 (A-802): it was the Go connection log's cache of records' lookups, and that engine is gone. `flintwall-connlog` keeps its own, emptied whenever the files it's sent change, shown in `/firewall/connection-log` `stats` as `geo-cache-hits`, `geo-cache-misses` and `geo-cache-held` |

### Actions
| Action | What it does | Tier |
|---|---|---|
| info | `addresses=<list>`. Country, country name, AS number, organisation and network, and with a city database a city, region and region code, for up to 500 addresses. Read from the local database files, with nothing sent outside. This is what flags and the details window use | MVP |
| update | Check and download now | MVP |
| delete-data | Remove all database files | MVP |

### Validation
- An unknown country code is an error.
- `provider=maxmind` without `account-id` and `license-key` is an error.
- A downloaded file must be a valid MMDB of the expected edition, and is limited in size before it's unpacked.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| City or region matching in rules | Other MaxMind databases | Country is what's needed, and these need far larger sets. A city database for display only is `city-edition` above |
| Bundled database | | MaxMind's terms restrict redistribution |
| Anonymous proxy matching | `is_anonymous_proxy` | Deprecated by MaxMind |

## /firewall/service-list

Named protocols and ports, for use in rules and NAT: `dst-service=https` for traffic to a service, and `src-service=dns` for traffic from one. Common services are built in, and you can add your own. A service can also be dynamic: an addon owns it and changes its ports at runtime without a commit.

### Built-in services

These always exist and can't be changed, so `dst-service=https` means the same thing on every box. To change one, use `copy` to make your own. They use no kernel memory until a rule references them.

| Group | Services |
|---|---|
| Web | `http` 80/tcp, `https` 443/tcp, `http3` 443/udp, `http-alt` 8080/tcp, `https-alt` 8443/tcp |
| DNS and time | `dns` 53/tcp+udp, `dot` 853/tcp, `ntp` 123/udp, `mdns` 5353/udp |
| Remote access | `ssh` 22/tcp, `telnet` 23/tcp, `rdp` 3389/tcp+udp, `vnc` 5900/tcp |
| Mail | `smtp` 25/tcp, `submission` 587/tcp, `smtps` 465/tcp, `imap` 143/tcp, `imaps` 993/tcp, `pop3` 110/tcp, `pop3s` 995/tcp |
| File transfer | `ftp` 21/tcp, `tftp` 69/udp, `smb` 445/tcp, `nfs` 2049/tcp+udp, `rsync` 873/tcp |
| Infrastructure | `dhcp` 67-68/udp, `dhcpv6` 546-547/udp, `snmp` 161/udp, `snmp-trap` 162/udp, `syslog` 514/udp, `ldap` 389/tcp, `ldaps` 636/tcp, `radius` 1812-1813/udp, `kerberos` 88/tcp+udp |
| VPN and tunnels | `wireguard` 51820/udp, `ipsec-ike` 500,4500/udp, `openvpn` 1194/udp, `l2tp` 1701/udp, `pptp` 1723/tcp, `vxlan` 4789/udp, `ipip` protocol 4, `sit` protocol 41 |
| Media | `googlecast` 8008-8009/tcp and 8443/tcp |
| Databases and apps | `mysql` 3306/tcp, `postgres` 5432/tcp, `redis` 6379/tcp, `mqtt` 1883/tcp, `mqtts` 8883/tcp, `sip` 5060/tcp+udp |
| Routing | `bgp` 179/tcp, `bfd` 3784 and 4784/udp (RFC 5881 single-hop and RFC 5883 multihop; 3785 is echo, which BIRD doesn't implement, A-357), `ospf` protocol 89, `vrrp` protocol 112, `gre` protocol 47, `esp` protocol 50, `ah` protocol 51 |
| ICMP | `ping` echo request and reply, on both families |
| Groups | `web` is `http`, `https`, `http3`. `mail` is every mail service |

If a new release adds a built-in whose name you've already used, yours stays as it is, and a health note says so.

### Example

```text
/firewall/service-list add name=plex protocol=tcp dst-port=32400
/firewall/service-list add name=game protocol=tcp,udp dst-port=27015-27030 comment="game servers"
/firewall/service-list add name=media members=plex,http
/firewall/rule add from=INTERNET to=DMZ dst-service=plex action=accept
```

**Backend:** a named nft set `svc_<name>`, type `inet_proto . inet_service`, `flags interval`, matched as `meta l4proto . th dport @svc_<name>`, or with `src-port` anywhere in it `svcs_<name>`, with the source port as a third part. Port-less entries such as ICMP compile to separate rule matches. Concatenated interval sets of two and three parts work on 6.18.60 with nft 1.1.6, measured by `TestServices` and `TestServiceSourcePorts`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, `[A-Za-z0-9_-]`, 1-32 chars | required | service object | Set name | MVP | yes | Built-ins cannot be changed, only copied |
| protocol | list: tcp, udp, sctp, udplite, dccp, icmp, ipv6-icmp, or a number | none | protocol | `meta l4proto` | MVP | yes | `icmp` follows the [both-families rule](#protocol-on-both-families) |
| dst-port | list of ports and ranges | none | dst-port | Set element | MVP | yes | |
| src-port | list of ports and ranges | none | src-port | A third part of each element: `svcs_<name>`, `inet_proto . inet_service . inet_service`, matched as `meta l4proto . th dport . th sport` on `dst-service`, and `th sport . th dport` on `src-service` | MVP | yes | The service's own source ports, such as 123 for NTP between servers, or 1024-65535 for a client. Only for this row's protocols and ports, not its members', and kept by `set-ports`. A row with `src-port` and no `dst-port` is every destination port. A service with any becomes a set of three, with 0-65535 where a row has none, under a name of its own, as a set's type can't change in place. A policy routing rule gets it as `sport` beside `dport` (A-172) |
| icmp-type | list of names | none | icmp-options | `icmp type`, `icmpv6 type` | MVP | yes | |
| members | list of other service names | none | - | Flattened at compile | MVP | yes | A group of services. Cycles are an error |
| helper | - | - | connection-type | - | Omitted | - | A service doesn't carry a helper. A rule with `dst-service=ftp helper=ftp` says both, so nothing is attached by a name alone (A-112) |
| comment | string | empty | comment | Control plane | MVP | yes | |
| owner | string | none | - | Control plane | MVP | yes | Set means dynamic: only this owner can call `set-ports`. It can be created in config and then handed to an addon, `owner=addon:<name>`, with a row of the addon's granting it, such as `vpn-manager`'s `port-service`. An addon's ports count only while its `/system/addon` row runs it, and while it's still the owner: disabled, removed or replaced, the service has no ports and matches nothing (A-710) |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| builtin | Control plane | - | MVP | See the table above |
| referenced-by | Compile | - | MVP | Rules and NAT using it |
| current-ports | `nft list set` | - | MVP | For a dynamic service, what is live now |
| last-changed, changed-by | Control plane | - | MVP | For a dynamic service |

### Actions
| Action | What it does | Tier |
|---|---|---|
| builtins | List every built-in, with its protocols and ports. They have no rows | MVP |
| copy | `from=<built-in> name=<new> candidate=<id>`. Make an editable copy of a built-in, in a candidate | MVP |
| set-ports | Replace a dynamic service's ports, owner only, in one atomic nft transaction, with no commit. Existing connections are unaffected. An addon calls it through `POST /addon/set-ports` on its own socket, for a service it's granted (A-710) | MVP |
| compile | Show the nft set and the elements, from the candidate, without applying | MVP |

### Validation
- **E-FW-31:** `dst-port` with a protocol that has no ports is an error.
- **E-FW-32:** a cycle in `members` is an error.
- **E-FW-33:** deleting or changing a built-in, or calling `set-ports` from a non-owner, is an error.
- **W-FW-20:** a dynamic service whose `dst-port` overlaps a static NAT or `to=self` rule is a warning, and `set-ports` reports it in its response.

### Omitted

Nothing is left out.

## /firewall/port-map

A named map of protocol and external port to an inside address and port, filled by [its entries](#firewallport-mapentry), such as the `port-mapping` addon's mappings. A VPN provider's forwarded port isn't one: `vpn-manager` puts it in a [dynamic service](#firewallservice-list), and the operator's own rules map it (A-710). The operator writes one `dest-nat` row and one filter rule that name it with `port-map=<name>`, so the rules stay visible and the operator's, and an addon only writes data (A-333). An empty map matches nothing.

```
/firewall/port-map add name=upnp
/firewall/nat add action=dest-nat in-interface=wan0 port-map=upnp
/firewall/rule add from=WAN to=LAN port-map=upnp
```

**Backend:** three objects of the compiler's own, each with its map's name:

- `pmap_<name>`, an nft map, `type inet_proto . inet_service : ipv4_addr . inet_service`, of each IPv4 entry's protocol and external port to its inside address and port. The `dest-nat` row is `dnat ip to meta l4proto . th dport map @pmap_<name>`: a protocol and port not in the map isn't translated, and the next row decides.
- `pmapt_<name>`, `inet_proto . ipv4_addr . inet_service`, what those entries translate to. The filter row matches it with `ct status dnat`, so only what a dnat translated.
- `pmaph_<name>`, `inet_proto . ipv6_addr . inet_service`, the IPv6 entries: pinholes on the host's own address and port, as nothing translates IPv6 here. The same filter row matches them.

A changed entry is a flush and fill of that one set, in one transaction, with no chain touched. A map no row names isn't compiled. Published entries go through the managed layer like any other managed write, so each is checked, audited and rate-limited (A-113), and they go when the addon's grant ends. An addon is granted a map by a row of its own config naming it, which grants publishing `/firewall/port-map/entry` rows with `map` set to it, and no other.

`(unverified)` The dnat map with a concatenated key and value is nft's documented form, `dnat ip to <key> map { <key> : <address> . <port> }`, and is first loaded on the box by T-PMAP-1.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, `[A-Za-z0-9_-]`, 1-32 chars | required | - | The sets' names | MVP | yes | |
| comment | string | empty | comment | Control plane | MVP | yes | |
| disabled | yes, no | no | - | Not compiled | MVP | yes | Rows naming it stop matching anything, rather than matching more |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| mappings | Control plane | - | MVP | IPv4 entries enabled |
| pinholes | Control plane | - | MVP | IPv6 entries enabled |
| referenced-by | Compile | - | MVP | Rules and NAT rows naming it |

### Actions

None. Its entries are rows.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Remote-address filtering | PCP's FILTER option, UPnP IGD's `NewRemoteHost` | Later. A mapping open to one remote address needs another part in the map's key, and the addon refuses a filtered request until then, as both protocols allow |

## /firewall/port-map/entry

One mapping or pinhole. Usually published by the addon the operator granted the map to, and an operator can write one too.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| map | `/firewall/port-map` name | required | - | Which sets it's in | MVP | yes | An addon may publish only into the map its grant names |
| protocol | tcp, udp | required | protocol | The key's first part | MVP | yes | |
| external-port | int, 1-65535 | required | external port | The key's second part | MVP | yes | On IPv6, the host's own port |
| to-address | IPv4 or IPv6 address | required | internal client | IPv4: the map's value. IPv6: a pinhole | MVP | yes | An IPv4 address must be a host's, and an IPv6 one global, not ULA or link-local, E-FW-55 |
| to-port | int, 1-65535 | none | internal port | The value's second part | MVP | yes | IPv4: `external-port` when unset. IPv6 takes none, or the same port, E-FW-55 |
| description | string, up to 256 chars | empty | description | Control plane | MVP | yes | What asked for it, such as a UPnP client's description |
| disabled | yes, no | no | - | Left out of the sets | MVP | yes | |

### Status (read-only)
Shown by the port map's own status, under [/firewall/port-map](#firewallport-map).

### Validation
- **E-FW-55:** an IPv6 entry with a `to-port` other than `external-port`, an IPv6 address that isn't global unicast, or an IPv4 address that isn't a host's, such as multicast.
- **E-FW-56:** two enabled entries in one map with the same protocol and external port on IPv4, or the same protocol, address and port on IPv6 (nft would refuse the second element), or an enabled entry on a protocol and port the box itself uses: the web and API services (and the web redirect), an enabled WireGuard tunnel's listen port, a local port an enabled addon's manifest declares in `network.listen`, or a port an enabled dest-nat row publishes for an enabled container (a row whose `to-addresses` is the container's own address). A destination NAT runs before the box's own input, so a mapping of such a port would send the service's traffic to a device. Both families. A service that is off, a disabled tunnel, addon, container or row listens on nothing here. A listener no row or manifest names is still the port-mapping instance's `reserved-ports`.
- **N-PORTMAP-1 (a notice, not a refusal):** a commit makes the box listen on a protocol and port that an addon has published a port map entry for (a tunnel on `auto` given the port, a service moved onto it, an addon that declares it enabled). The entry is ended, as it would otherwise send the service's traffic to a device, and the report names each, in a dry run too (A-4041). The addon ends the device's mapping and says so in its status.

## /firewall/ct-timeout-policy

Named timeouts for one protocol's connection tracking states, set on the connections a rule or a pair accepts, in place of `/firewall/conntrack`'s, such as a short `tcp-established-timeout` for a busy service with many idle connections, or a long `udp-stream-timeout` for a game or a VPN that sends little. A rule names it in `ct-timeout-policy`, and so can a pair (A-171).

**Backend:** an nft `ct timeout` object per row, and `ct timeout set "<object>"` on the rule or pair line. The object's name is `ctt_<name>_<hash>`, the hash of what it holds, as the kernel can't delete one a rule names, and nft's `add` of one that exists changes nothing and reports success, measured. So a change is a new object, loaded beside the old one, and the old one goes in the same transaction as the lines that named it.

**What was measured,** on 6.18.60 with nft 1.1.6, on IPv4 and IPv6, reading each connection's timeout from conntrack:

- **nft takes only `tcp` and `udp`** as an object's protocol: `sctp`, `dccp`, `udplite`, `gre`, `icmp` and `icmpv6` are refused by its parser, in text and in JSON alike, though the kernel has timeouts for them. They're set globally on `/firewall/conntrack`.
- **TCP's states** are `syn_sent`, `syn_recv`, `established`, `fin_wait`, `close_wait`, `last_ack`, `time_wait`, `close`, `syn_sent2`, `retrans` and `unack`, and **UDP's** are `unreplied` and `replied`. `replied` applies only once a flow with replies has lasted 2 seconds, as the kernel's own stream timeout does.
- **`l3proto` isn't checked by the kernel:** an `ip` object set on an IPv6 connection applies to it. So Flintwall sets a policy of one family only on that family's connections, by the family of the line, and splits a rule of both families into two lines where it has to.
- **A policy for the other protocol does nothing:** a UDP policy on a TCP connection left it at the default. So one line can set a TCP and a UDP policy, and each connection keeps its own.
- **The first one set wins:** of two rules in a row each setting one, with 50 and 90 seconds, a connection matching both kept 50. So a pair's policy can't be a line of its own ahead of the rules, as it would beat theirs. It goes on each of the pair's accepting lines, after a rule's own.
- **It's set on a new connection only,** before conntrack confirms it, so it's in force from the first packet.
- **Deleting an object takes it off its connections,** which go back to the global timeouts at their next packet: one with 8 seconds left read 431,999 a second later, with traffic. So a changed policy applies to new connections, and the ones the old version set carry on under `/firewall/conntrack`'s until they end. In a table with nothing else using conntrack, deleting the last object stopped refreshing connections at all, presumably as conntrack's hooks went with it `(unverified)`. Flintwall's table always uses conntrack, so that case can't arise here.
- **A state the object doesn't give** would take nft's built-in default, which needn't be `/firewall/conntrack`'s. So the compiler writes every state, with the policy's value or `/firewall/conntrack`'s, and the object changes when that does.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | name | Part of the object's name | MVP | yes | |
| comment | string | empty | comment | Control plane | MVP | yes | |
| disabled | yes, no | no | disabled | Not compiled | MVP | yes | What names it keeps `/firewall/conntrack`'s timeouts, W-FW-52 |
| protocol | tcp, udp | required | protocol | `protocol` | MVP | yes | One per object, as nft has it. The other protocols nft refuses here are in Omitted |
| l3proto | both, ipv4, ipv6 | both | l3proto | `l3proto inet`, `ip` or `ip6`, and the family of the line that sets it | MVP | yes | The kernel doesn't check it, so the compiler does |
| tcp-syn-sent-timeout | int, 1-2147483647 | none | syn-sent | `policy = { syn_sent: N }` | MVP | yes | Seconds. TCP only: a condition on `protocol`. Unset, `/firewall/conntrack`'s value |
| tcp-syn-received-timeout | int, 1-2147483647 | none | syn-received | `syn_recv` | MVP | yes | The same |
| tcp-established-timeout | int, 1-2147483647 | none | established | `established` | MVP | yes | The same |
| tcp-fin-wait-timeout | int, 1-2147483647 | none | fin-wait | `fin_wait` | MVP | yes | The same |
| tcp-close-wait-timeout | int, 1-2147483647 | none | close-wait | `close_wait` | MVP | yes | The same |
| tcp-last-ack-timeout | int, 1-2147483647 | none | last-ack | `last_ack` | MVP | yes | The same |
| tcp-time-wait-timeout | int, 1-2147483647 | none | time-wait | `time_wait` | MVP | yes | The same |
| tcp-close-timeout | int, 1-2147483647 | none | close | `close` | MVP | yes | The same |
| tcp-syn-sent2-timeout | int, 1-2147483647 | none | - | `syn_sent2` | MVP | yes | A simultaneous open. No sysctl sets it globally, so unset is the kernel's 120 |
| tcp-max-retrans-timeout | int, 1-2147483647 | none | - | `retrans` | MVP | yes | After `tcp-max-retrans` retransmits with no ACK. Unset, `/firewall/conntrack`'s |
| tcp-unacked-timeout | int, 1-2147483647 | none | - | `unack` | MVP | yes | Data not acknowledged. Unset, `/firewall/conntrack`'s |
| udp-timeout | int, 1-2147483647 | none | udp-timeout | `unreplied` | MVP | yes | Seconds. UDP only: a condition on `protocol`. Unset, `/firewall/conntrack`'s |
| udp-stream-timeout | int, 1-2147483647 | none | udp-stream-timeout | `replied` | MVP | yes | Once a flow with replies has lasted 2 seconds. Unset, `/firewall/conntrack`'s |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| object | Compile | - | MVP | The nft object's name now |
| loaded | nft listing | - | MVP | Whether the kernel has that object |
| timeouts | Compile | - | MVP | Every state, with its seconds and whether it's set here, from `/firewall/conntrack`, or the kernel's |
| referenced-by | Config | - | MVP | Rules and pairs naming it |

### Actions
| Action | What it does | Tier |
|---|---|---|
| compile | The object, and every line that sets it, without applying | MVP |

### Validation
- A state of the other protocol, such as `udp-timeout` on a TCP policy, which nft refuses, is a condition on `protocol` (E-WHEN).
- **E-FW-45:** `ct-timeout-policy` naming no policy.
- **E-FW-46:** two policies in one list for the same protocol on a family both cover, as a connection keeps only the last.
- **E-FW-47:** `ct-timeout-policy` where there's no connection to set it on: a rule that doesn't accept, one with `track=no`, or a stateless pair.
- **W-FW-52:** a disabled policy that something names, which then sets nothing.
- **W-FW-53:** a policy that can't apply to what the rule matches: for another protocol, or another family.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Policies for SCTP, DCCP, UDP-Lite, GRE, ICMP and ICMPv6 | The kernel's `nf_conntrack_timeout`, and `nfct timeout` from conntrack-tools | nft 1.1.6 refuses any protocol but `tcp` and `udp` in a `ct timeout` object, measured, in text and JSON. `nfct` would be a second tool owning conntrack objects, and an `xt_CT` target the way to use them, which means iptables. Their global timeouts are on `/firewall/conntrack`. Worth adding when nft takes them |
| A policy on a connection after it starts | `conntrack -U` | The kernel only takes one on a new connection, before it's confirmed |

## /firewall/conntrack

Connection tracking settings. Each maps to one `net.netfilter` sysctl. Sysctl defaults are from the kernel `nf_conntrack-sysctl` doc unless the note says Flintwall differs.

**Every field is written, set or not** (A-822). An unset field is written as its default here, so removing a setting puts the kernel back, whatever an earlier setting or anything else left there, and status and drift read the kernel against that default. Three have no fixed default, as the kernel's depends on the box: `max-entries` and `buckets` follow their rules from RAM below, and `expect-max` is the kernel's own boot value, worked out from RAM by the kernel's rule. An unset field the namespace can't write (`max-entries`, `buckets` and `expect-max` outside the initial namespace, as for a box in a test) is left to the kernel. Before this, only set fields were written (and `acct`, `timestamp` and `max-entries`), so in the lab a `buckets` of 32,768 from one case stayed when the next had none, at 47 entries a bucket.

**Backend:** sysctl, and the helper modules' parameters. The helpers themselves are [`/firewall/helper`](#firewallhelper).

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| max-entries | int | none | max-entries | `nf_conntrack_max` | MVP | yes | Unset, it's RAM / 16 KiB, written at boot: 262,144 at 4 GB, which costs about 105 MiB of kernel memory at 416 B per entry. The kernel's own default there is only 65,536. See the [memory spike](../../../test/spikes/memory/README.md) |
| buckets | int, 1024-1048576 | none | - | `nf_conntrack_buckets` | MVP | flap | Unset, it follows `max-entries` as it is, set or by its rule, within 1,024 to 1,048,576: one bucket an entry, as the kernel's own sizing has, so 1,048,576 on a 24 GiB box and 262,144 at 4 GiB, 8 MiB and 2 MiB of bucket heads (A-822). Before, unset left the kernel's boot size, 262,144 above 4 GiB, whatever `max-entries` was. Writable only in the initial namespace. 1,048,576 was accepted and worked on the memory spike, so 262,144 isn't the kernel's limit. The kernel rounds it up to whole pages of bucket heads, a multiple of 512 with 4 KiB pages (1,000,000 is 1,000,448), and that's the size wanted, so it isn't drift (A-772). Each write rehashes the whole table. Live effect `(unverified)` |
| expect-max | int | none | - | `nf_conntrack_expect_max` | MVP | yes | Unset, the kernel's own boot value, which it works out from its boot table's size, 4 for every 256 buckets and at least 4, and doesn't change with `buckets`: Flintwall works the boot table out from RAM by the kernel's rule (RAM / 16 KiB of 8-byte heads, 65,536 above 1 GiB, 262,144 above 4 GiB), so 4,096 above 4 GiB, measured on the lab's 24 GiB VMs (A-822). Writable only in the initial namespace |
| acct | yes, no | yes | - | `nf_conntrack_acct` | MVP | yes | Needed for bytes and packets in `/firewall/connection`, and for `connection-bytes` |
| timestamp | yes, no | yes | - | `nf_conntrack_timestamp` | MVP | yes | Needed for `age` in `/firewall/connection`. With HA, `age` starts again after a failover, as conntrackd doesn't sync it (A-84) |
| events | no, yes, auto | auto | - | `nf_conntrack_events` | MVP | yes | 0, 1 or 2. Auto enables them only when a listener exists |
| checksum | yes, no | yes | - | `nf_conntrack_checksum` | MVP | yes | Bad checksums are marked invalid |
| log-invalid | none, 1, 6, 17, 41, 136, 255 | none | - | `nf_conntrack_log_invalid` | MVP | yes | Protocol number, 255 for all |
| loose-tcp-tracking | yes, no | yes | loose-tcp-tracking | `nf_conntrack_tcp_loose` | MVP | yes | Lets established TCP be picked up mid-flow, for example after a mode change |
| liberal-tcp-tracking | yes, no | no | liberal-tcp-tracking | `nf_conntrack_tcp_be_liberal` | MVP | yes | Marks only out-of-window RST as invalid. Troubleshooting setting |
| ignore-invalid-rst | yes, no | no | - | `nf_conntrack_tcp_ignore_invalid_rst` | MVP | yes | |
| tcp-max-retrans | int | 3 | - | `nf_conntrack_tcp_max_retrans` | MVP | yes | |
| tcp-syn-sent-timeout | int, seconds | 120 | tcp-syn-sent-timeout | `nf_conntrack_tcp_timeout_syn_sent` | MVP | yes | Other platforms use much shorter values. Kernel default kept |
| tcp-syn-received-timeout | int, seconds | 60 | tcp-syn-received-timeout | `nf_conntrack_tcp_timeout_syn_recv` | MVP | yes | |
| tcp-established-timeout | int, seconds | 432000 (5 days) | tcp-established-timeout | `nf_conntrack_tcp_timeout_established` | MVP | yes | Other platforms commonly use 1 day. Kernel default kept |
| tcp-fin-wait-timeout | int, seconds | 120 | tcp-fin-wait-timeout | `nf_conntrack_tcp_timeout_fin_wait` | MVP | yes | |
| tcp-close-wait-timeout | int, seconds | 60 | tcp-close-wait-timeout | `nf_conntrack_tcp_timeout_close_wait` | MVP | yes | |
| tcp-last-ack-timeout | int, seconds | 30 | tcp-last-ack-timeout | `nf_conntrack_tcp_timeout_last_ack` | MVP | yes | |
| tcp-time-wait-timeout | int, seconds | 120 | tcp-time-wait-timeout | `nf_conntrack_tcp_timeout_time_wait` | MVP | yes | |
| tcp-close-timeout | int, seconds | 10 | tcp-close-timeout | `nf_conntrack_tcp_timeout_close` | MVP | yes | |
| tcp-max-retrans-timeout | int, seconds | 300 | tcp-max-retrans-timeout | `nf_conntrack_tcp_timeout_max_retrans` | MVP | yes | |
| tcp-unacked-timeout | int, seconds | 300 | tcp-unacked-timeout | `nf_conntrack_tcp_timeout_unacknowledged` | MVP | yes | |
| udp-timeout | int, seconds | 30 | udp-timeout | `nf_conntrack_udp_timeout` | MVP | yes | |
| udp-stream-timeout | int, seconds | 120 | udp-stream-timeout | `nf_conntrack_udp_timeout_stream` | MVP | yes | |
| icmp-timeout | int, seconds | 30 | icmp-timeout | `nf_conntrack_icmp_timeout` | MVP | yes | |
| icmpv6-timeout | int, seconds | 30 | icmp-timeout | `nf_conntrack_icmpv6_timeout` | MVP | yes | |
| generic-timeout | int, seconds | 600 | generic-timeout | `nf_conntrack_generic_timeout` | MVP | yes | |
| gre-timeout | int, seconds | 30 | - | `nf_conntrack_gre_timeout` | MVP | yes | |
| gre-stream-timeout | int, seconds | 180 | - | `nf_conntrack_gre_timeout_stream` | MVP | yes | |
| sctp-closed-timeout | int, seconds | 10 | - | `nf_conntrack_sctp_timeout_closed` | MVP | yes | |
| sctp-cookie-wait-timeout | int, seconds | 3 | - | `nf_conntrack_sctp_timeout_cookie_wait` | MVP | yes | |
| sctp-cookie-echoed-timeout | int, seconds | 3 | - | `nf_conntrack_sctp_timeout_cookie_echoed` | MVP | yes | |
| sctp-established-timeout | int, seconds | 210 | - | `nf_conntrack_sctp_timeout_established` | MVP | yes | |
| sctp-shutdown-sent-timeout | int, seconds | 3 | - | `nf_conntrack_sctp_timeout_shutdown_sent` | MVP | yes | |
| sctp-shutdown-recd-timeout | int, seconds | 3 | - | `nf_conntrack_sctp_timeout_shutdown_recd` | MVP | yes | |
| sctp-shutdown-ack-sent-timeout | int, seconds | 3 | - | `nf_conntrack_sctp_timeout_shutdown_ack_sent` | MVP | yes | |
| sctp-heartbeat-sent-timeout | int, seconds | 30 | - | `nf_conntrack_sctp_timeout_heartbeat_sent` | MVP | yes | |
| frag6-high-thresh | int, bytes | 4194304 | - | `nf_conntrack_frag6_high_thresh` | MVP | yes | IPv6 reassembly memory limit. 4 MiB, as measured on 6.18.60 in a namespace: the kernel doc's 262144 is from older kernels |
| frag6-low-thresh | int, bytes | 3145728 | - | `nf_conntrack_frag6_low_thresh` | MVP | yes | 3 MiB, measured, as above |
| frag6-timeout | int, seconds | 60 | - | `nf_conntrack_frag6_timeout` | MVP | yes | |
| offload-tcp-timeout | int, seconds | 30 | - | `nf_flowtable_tcp_timeout` | MVP | yes | Idle time before a flow leaves the flowtable |
| offload-udp-timeout | int, seconds | 30 | - | `nf_flowtable_udp_timeout` | MVP | yes | |
| helper-ftp, helper-sip, helper-tftp, helper-h323, helper-irc, helper-pptp, helper-amanda, helper-netbios-ns, helper-sane, helper-snmp | - | - | - | - | Omitted | - | Replaced by [`/firewall/helper`](#firewallhelper), attached rule by rule (A-112). A helper on for everything would need the kernel's assignment by port, which Linux 6.0 removed |
| helper-ports | - | - | - | - | Omitted | - | A helper's ports are the rule's own match, with `/firewall/helper` (A-112) |
| ftp-loose | yes, no | no | - | `nf_conntrack_ftp` `loose`, written to `/sys/module` | MVP | yes | Takes a `PORT` or `PASV` reply's address even when it isn't the control connection's peer, which lets a third host in. Measured mode 0600, so live |
| sip-direct-media | yes, no | yes | - | `nf_conntrack_sip` `sip_direct_media` | MVP | yes | Media only to and from the signalling's own peers |
| sip-direct-signalling | yes, no | yes | - | `nf_conntrack_sip` `sip_direct_signalling` | MVP | yes | Incoming calls only from the registrar |
| sip-external-media | yes, no | no | - | `nf_conntrack_sip` `sip_external_media` | MVP | yes | Media may take another route than the signalling |
| sip-timeout | int, 1-2147483647 | 3600 | - | `nf_conntrack_sip` `sip_timeout` | MVP | yes | Seconds a SIP signalling connection is kept |
| h323-default-rrq-ttl | int, 1-2147483647 | 300 | - | `nf_conntrack_h323` `default_rrq_ttl` | MVP | yes | Seconds, for a registration that gives none |
| h323-gkrouted-only | yes, no | yes | - | `nf_conntrack_h323` `gkrouted_only` | MVP | yes | Only calls routed through the gatekeeper |
| h323-callforward-filter | yes, no | yes | - | `nf_conntrack_h323` `callforward_filter` | MVP | yes | No expectation for a call forwarded to the same side |
| irc-max-dcc-channels | int, 1-65535 | 8 | - | `nf_conntrack_irc` `max_dcc_channels`, given to `modprobe` | MVP | boot | DCC offers one IRC connection may have open. Measured mode 0400: read at load only, so a change to a loaded module waits for the next boot, with the `helper-parameter` alarm until then (A-251) |
| irc-dcc-timeout | int, 1-2147483647 | 300 | - | `nf_conntrack_irc` `dcc_timeout`, given to `modprobe` | MVP | boot | Seconds an offer waits. Read at load only, as above |
| amanda-master-timeout | int, 1-2147483647 | 300 | - | `nf_conntrack_amanda` `master_timeout` | MVP | yes | Seconds the control connection is kept |
| amanda-text-search | kmp, bm | kmp | - | `nf_conntrack_amanda` `ts_algo`, given to `modprobe` | MVP | boot | The kernel's text search for the protocol's words. Read at load only |
| netbios-ns-timeout | int, 1-2147483647 | 3 | - | `nf_conntrack_netbios_ns` `timeout`, given to `modprobe` | MVP | boot | Seconds the box's broadcast query waits for answers. Read at load only |
| snmp-timeout | int, 1-2147483647 | 30 | - | `nf_conntrack_snmp` `timeout`, given to `modprobe` | MVP | boot | Seconds the box's broadcast query waits for answers. Read at load only |

**Helper parameters.** These are the parameters of the helpers' modules, which the kernel has once, for every namespace, so they're here rather than on a `/firewall/helper` row. The defaults are the kernel's, read from `/sys/module` on 6.18.60. Each is written for every helper module, as all are loaded (A-251): a live one to `/sys/module/<module>/parameters/` at once, and one marked `boot` given to `modprobe` as the module loads. A loaded module keeps a `boot` one, so a change waits for the next boot, said by the alarm `helper-parameter:<module>` and in `helper-parameters`, unless `reload-helper` reloads the module now, which drops what it tracks, so it asks first (A-251, A-408). The `boot` ones are also written to `bootstrap/module-options` beside the config, a line a module, which `fw-modules` gives `modprobe` at the next boot.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| total-entries | `nf_conntrack_count` | total-entries | MVP | |
| usage-percent | count / max | - | MVP | |
| active-ipv4, active-ipv6 | ctnetlink count by family | active-ipv4, active-ipv6 | Later | |
| stats-found, stats-invalid, stats-insert, stats-insert-failed, stats-drop, stats-early-drop, stats-error, stats-search-restart | ctnetlink's per-CPU counters, as `conntrack -S` | - | MVP | Per-CPU values summed. From ctnetlink: the image's kernel has no `/proc/net/stat/nf_conntrack` (`CONFIG_NF_CONNTRACK_PROCFS` is off), which is read only where ctnetlink fails, and reading only that left every field 0 (A-818). `stats-drop` is new connections conntrack refused, which with a full table of entries it can't replace is the box's sign of it. `stats-error` is ICMP and ICMPv6 the kernel's error check turned away (`nf_conntrack_handle_icmp`): an error quoting no tracked connection, or a packet too short or, with `checksum` on, with a bad checksum, of any ICMP type. Those go untracked, so rules see `ct state invalid`, and `stats-invalid` doesn't count them. Traced in the lab, IPv4 and IPv6, by `TestConntrackErrorCounterTraced` (A-2643) |
| expect-count | `/proc/net/nf_conntrack_expect` | - | MVP | At `expect-max`, a helper's next expected connection fails with nothing said, so the alarm `conntrack-expect-full` is raised while it's there |
| expect-max | `nf_conntrack_expect_max` | - | MVP | What the kernel has |
| helper-parameters | `/sys/module/<module>/parameters/` | - | MVP | Each helper parameter the kernel has, and whether the config's value waits for the next boot |


### Actions
| Action | What it does | Tier |
|---|---|---|
| apply-recommended | Size `max-entries` and `buckets` from RAM, in the candidate | Later |
| reload-helper | `type=<helper type> confirm=yes`. Unloads the type's modules, conntrack's and NAT's, and every type sharing one, and loads them again now with the `boot` parameters set here (A-408). The table is applied without those types' objects first, as nft's objects hold the modules, and whole again after. Without `confirm` it says the modules and how many expectations and helped connections it would drop, and does nothing: their expected connections aren't let in after, and NAT stops rewriting them. Refused on a sealed box | MVP |

### Validation
- `buckets` outside 1024-1048576 is refused by its type, as `E-TYPE`.
- **E-FW-61:** `frag6-high-thresh` below `frag6-low-thresh` (counting the default of whichever is unset) is an error, because the kernel refuses a high threshold under the low one and the commit would fail at apply.
- **W-FW-21:** `max-entries` much greater than `buckets` (more than 8 entries a bucket) is a warning, because long hash chains slow lookups. Unset, `buckets` follows `max-entries`, so the defaults hold it (A-822), up to `buckets`' limit, 1,048,576, which `max-entries` passes by 8 times only above 8,388,608.
- **W-FW-22:** `acct=no` is a warning that bytes and packets disappear from `/firewall/connection`. `timestamp=no` is the same for `age`.
- **W-FW-23:** a helper new in this commit is a warning that it opens expected connections from packet content. See [/firewall/helper](#firewallhelper).
- **W-FW-24:** `liberal-tcp-tracking=yes` is a warning. It is for troubleshooting.

### A full table

conntrack's table is one for the whole box, and the kernel keeps no room back for anyone. **A table full of established connections refuses every new connection, the box's own too**: a new SSH session to the management port, the box's own pings, DNS lookups and NTP, a new BGP session, each needs an entry like any other connection, and none gets one until enough connections end and their closed entries time out. What was already open carries on, an SSH session among them. The core's API, on its Unix socket, isn't tracked and keeps answering, so **the console is the way in**: a serial or screen console login works whatever the table holds, and from there `/firewall/connection summary` says what holds it, and `tcp-time-wait-timeout` or `max-entries` can be changed. Measured on linux-lts 6.18.60, both families ([scaling round 2](../../design/scaling.md#2-a-full-conntrack-table)). `conntrack-full` says it, with how many were refused.

What keeps one place from filling it is a pair's [`source-connection-limit`](#firewallpolicy): `auto`, the default, holds each source on a pair from a zone with `role=wan` to 1,024 connections, an IPv4 address or an IPv6 /64, so filling a 262,144-entry table (4 GiB of RAM) takes 256 of them. It bounds a flood from one place, not one from many: sources spread over more addresses or prefixes than the table divided by the limit still fill it (A-821). Connections opened and closed quickly aren't counted, as conntrack counts none in `TIME_WAIT` or `CLOSE`, while each keeps its entry for `tcp-time-wait-timeout`; a pair's [`source-connection-rate`](#firewallpolicy) bounds those, `25/second:1000` by default on the same pairs, so one source keeps 4,000 closed entries at most (A-835). Keeping management reachable through a deliberate fill from many sources would need a path conntrack doesn't see (a `notrack` path for management SSH, or a management namespace with a table of its own), which A-821 left for later.

### Omitted
**Near the limit.** Two alarms, each raised when one of the kernel's counters moves and cleared after 10 minutes with no more, read from ctnetlink (A-818). Neither is based on the count alone, nor on "table full" in the kernel's log, which is rate-limited and says nothing of which. `conntrack-early-drop`, from `early_drop`: a table full of unreplied entries replaces them rather than refusing, so it logs nothing, and that counter is the only sign. The memory spike saw 50,000 more flows make 50,002 early drops, with the count staying at the limit. `conntrack-full`, from `drop` while the table holds 90% of its maximum or more (below that, `drop` is a race between two CPUs making one entry, which the kernel counts there too): a table full of entries the kernel can't replace, established connections, refuses every new connection, the box's own too, a new SSH session to it among them, while `early_drop` moves little or not at all. Measured on linux-lts 6.18.60 with 131,072 entries of held connections, both families ([scaling round 2](../../design/scaling.md#2-a-full-conntrack-table)): new connections through the box and a new SSH session to it were refused, the ones it had and an SSH session opened before carried on, and `drop` moved by about 150,000 against `early_drop`'s 400. Room comes back as the connections end, and closed ones hold theirs until `tcp-time-wait-timeout` and `tcp-close-timeout` pass, 2 minutes by default.

| Setting | Where it comes from | Why it is left out |
|---|---|---|
| enabled (auto, on, off) | Global tracking switch | Decided per pair and per rule. See `/firewall/policy` |
| hash-size-boot | The `nf_conntrack` module's `hashsize` option, at boot | `buckets` sets the same table size live, through `/sys/module/nf_conntrack/parameters/hashsize`'s sysctl, and the memory spike measured it there up to 1,048,576. A module option would need the image to load `nf_conntrack` with it, for a size `buckets` already gives before any traffic, so it would be a second way to set one number (A-155) |
| Automatic helper assignment | `nf_conntrack_helper`, the old sysctl and module parameter | Removed from the kernel in Linux 6.0: on 6.18.60 `sysctl -w net.netfilter.nf_conntrack_helper=1` says it's an unknown key, measured. Unsafe anyway. Helpers are assigned by rule, with `/firewall/helper` |
| Quake 3 helper | Game helper | Not a module in Alpine's `linux-lts` 6.18.60, whose `net/netfilter` modules were listed: the helpers there are the eleven types of `/firewall/helper` |
| Port-knocking helpers | Add-on matching | Not in Alpine's `linux-lts` 6.18.60, listed as above. Reproducible with staged aliases and `add-src-to-alias` |
| Conntrack DCCP timeouts | Older kernels | Not in the current `nf_conntrack-sysctl` doc |
| `nf_hooks_lwtunnel` | Kernel doc | Lightweight tunnels are not used. It cannot be disabled once enabled |

## /firewall/connection

The live conntrack table: status, plus kill actions. No settings.

**Backend:** ctnetlink, equivalent to `conntrack -L` and `conntrack -D`.

### Settings

None.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| protocol | ctnetlink tuple | protocol | MVP | |
| src-address, src-port, dst-address, dst-port | Original tuple | same | MVP | Before NAT |
| reply-src-address, reply-src-port, reply-dst-address, reply-dst-port | Reply tuple | same | MVP | NAT tuple: difference from the original shows the translation |
| srcnat, dstnat | `status` SRC_NAT, DST_NAT | srcnat, dstnat | MVP | |
| tcp-state | Proto info | tcp-state | MVP | |
| timeout | ctnetlink | timeout | MVP | Seconds until expiry |
| age | ctnetlink timestamp | - | MVP | Needs `timestamp=yes` |
| orig-bytes, orig-packets, repl-bytes, repl-packets | ctnetlink counters | same | MVP | Left out of a row while `acct` is off, read once for each listing, or when its switch can't be read: zeroes would say nothing was sent. Offloaded traffic counts only with `flow-offload-counter` |
| orig-rate, repl-rate | Control plane, delta between reads | same | MVP | Live, for rows on screen. Left out while `acct` is off |
| orig-packet-rate, repl-packet-rate | Control plane, delta between reads | - | MVP | |
| total-bytes | Sum of both directions | - | MVP | For sorting. Left out while `acct` is off |
| service | Port and protocol, from `/firewall/service-list` | - | MVP | Shows `https` rather than 443 |
| in-interface, out-interface | Log message at the first packet | - | MVP | The kernel doesn't record interfaces, so this needs `connection-log=yes` |
| src-country, src-as, dst-country, dst-as | `/firewall/ip-database` | - | MVP | For the flags |
| src-host, dst-host | DHCP leases and static DNS | - | MVP | Local names, with no outside lookup |
| connection-mark | ctnetlink mark, name from registry | connection-mark | MVP | Named part only |
| mark-raw | ctnetlink mark | - | MVP | Full value |
| return-interface | ct mark bits | - | MVP | Which interface replies are pinned to, if any |
| ct-zone | ctnetlink zone | - | MVP | Conntrack zone |
| from-zone, to-zone | ct mark bits | - | MVP | Firewall zones recorded on the first packet, so unset for flows from before the rule. The kernel records no interface, so this comes from the mark (P1) |
| rule, src-nat-rule, dst-nat-rule | Joined from `/firewall/connection-log` by connection id | - | MVP | What allowed this connection, and what translated it. `unknown` if it began before a restart, or with `connection-log=no` |
| assured, seen-reply, confirmed, dying, expected | `status` | same | MVP | |
| connection-id | ctnetlink | - | MVP | The kernel's id, for joining with the log |
| flags | Derived from the fields here | flags | MVP | One letter each, shown as a column: `A` assured, `R` seen reply, `E` expected, `D` dying, `O` offloaded, `H` hardware offloaded, `s` source NAT, `d` destination NAT, `T` tracked by a helper |
| offload, hw-offload | `status` OFFLOAD, HW_OFFLOAD | hw-offload | MVP | |
| uses-helper | ctnetlink helper | same | MVP | The kernel's helper tracking this connection, such as `ftp` or `Q.931`, which a rule's `helper=` set |
| connection-type | ctnetlink helper of the master | same | MVP | For an expected connection, its master's helper, found by the master's tuple: what let it in, and what `connection-type` matches (A-250) |
| icmp-type, icmp-code, icmp-id | Tuple | same | MVP | |
| gre-key, gre-version | Tuple | gre-key, gre-version | Later | |
| label | ctnetlink label | - | Later | |

**Size.** The table is walked a netlink batch at a time and only what matches is held, so its size costs time, not the core's memory: before, `print` held every entry and a row for each, and 131,072 entries took the core from 70 MB to 1.8 GB, 1.58 million had it killed for memory (A-817). `print` answers at most 10,000 rows: with more matching and no `limit`, it refuses, saying how many match, rather than answer some of them as if they were all, E-VIEW-SIZE. `limit` is 1 to 10,000, and with `sort=` it's the greatest of the whole table. `print where` gives the view its `field=value` terms that must hold for the whole expression, so it answers from the whole table, and the CLI applies the rest. `summary`, `group-by`, `kill` and `purge-zone` walk the whole table however large, holding only what they count or end. Rates are kept for the rows answered, as their row says ("for rows on screen"), so `sort=orig-rate` with `interval=` ranks among the rows answered the time before; the busiest of the whole table is `sort=total-bytes`.

**Filter.** `print` accepts any of `src-address`, `dst-address`, `reply-src-address`, `reply-dst-address`, CIDR or exact, `protocol`, `src-port`, `dst-port`, `reply-src-port`, `reply-dst-port`, `tcp-state`, `connection-mark`, `mark`, `ct-zone`, `from-zone`, `to-zone`, `srcnat`, `dstnat`, `offload`, `assured`, `seen-reply`, `min-age`, `max-timeout`, `src-service`, `dst-service`. conntrack(8) can filter on addresses, protocol, ports, mark, zone, status, NAT type, state, and CIDR masks. The rest are filtered by the control plane. A filter value that does not parse is refused as that argument (400), never read as `no` or 0: `srcnat`, `dstnat`, `offload`, `assured` and `seen-reply` take `yes`, `true`, `no` or `false`. `min-age=0` passes every connection, one whose age is not known too; `min-age` past 0 is refused while the kernel records no start times (`timestamp=no`), as nothing could be shown to be that old (A-4068).

### Actions
| Action | What it does | Tier |
|---|---|---|
| print | List with filter, sort and limit. The filter takes the shared match fields, `src-service` and `dst-service` among them, so `kill` can end every connection to one service | MVP |
| watch | Connection records newer than `since`, waiting up to `wait` for one. A client follows with the `sequence` it's given back. It needs the connection log on. Conntrack's own events aren't streamed: `/firewall/connection-log` is what's kept of them | MVP |
| group-by | `field=<field>`. Counts and bytes per value of a field, such as top talkers | MVP |
| summary | Table used and maximum, counts by protocol, state and zone pair | MVP |
| kill | Delete entries by the same match as the filter, as `conntrack -D`. A match with no fields is an error. Shows a count first (`would-kill`, and with `reset` `would-reset`), then acts on `confirm`. Deleting an entry ends no flow: a TCP connection the rules accept is tracked again by its next packet (`nf_conntrack_tcp_loose`). `reset` (yes/no, default no) ends open TCP connections too (A-4423): the box's own sockets are destroyed through sock_diag (`SOCK_DESTROY`, as `ss -K`), and a forwarded one gets, for at most 2 s, a rule in a table of its own (`flintwall_reset`, forward hook, priority -200) that answers its packets either way with `reject with tcp reset`, while each end is sent one bare SYN at the link layer to make it answer. The rule's set counts what it answered, by entry and direction; the result gives `reset` (both ends, or a box socket), `reset-one-end`, `removed-only` with `removed-only-why` (`not-tcp`, `offloaded`, `not-open`, `no-answer`, `over-limit`, `box-socket-not-found`, `probe-not-sent`), and a `note`. UDP and other protocols, and offloaded entries, are removed only. At most 4096 are reset per kill. The table goes on every path; each element lapses after 10 s by itself, and a reconcile removes a table no kill owns (A-4424) | MVP |
| kill-all | Flush the table, as `conntrack -F`. Warns that this disrupts all NAT flows | MVP |
| purge-zone | Failover purge: kill entries with `to-zone=X` and/or `from-zone=Y`, using `conntrack -D -m value/mask`. Run manually, or from a `/routing/check` hook. Also covers offloaded flows, since a dying entry is removed from the flowtable `(code)` | MVP |

### Validation
- **E-FW-35:** `kill` with no match is an error. `kill-all` is the only unfiltered form.
- **E-FW-95:** `kill reset=yes` while another kill with reset runs is refused, as the second would remove the first one's table. `a kill with reset is already running, and a second would remove its rule; try again in a few seconds`
- **W-FW-25:** `purge-zone` with `from-zone` or `to-zone` while no flow has recorded zones reports a count of 0 and a warning.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Separate offloaded byte and packet counters, both directions | Per-connection counters for offloaded traffic | No separate kernel counter was found. Offloaded bytes go into the normal counters |
| Create or update entries by hand | `conntrack -I`, `conntrack -U` | No operator use. Risks state confusion |

## Helper users' output chains

Not settings: rows the compiler writes for the image's fixed helper users (A-3043, A-2984). Each is a chain `helper_<name>` that `output` jumps to for the user's uid, after the addons' and ahead of the loopback accept and the zone dispatch, so nothing the operator writes for `self` to a zone reaches it first. The chain drops everything with a counter `helper_<name>.deny`, loopback included, on both families.

| Name | uid | What it is | Chain |
|---|---|---|---|
| connlog | 992 | The connection log: netlink sockets and logd's unix socket | Drops all |
| capture | 989 | `tcpdump` and the traffic helper: a packet socket | Drops all |
| web | 988 | The web and API side | Lets what answers an open connection go on to the rows that cover it, drops the rest |

The users with network work of their own have none: the logging daemon (990), the container fetch (991), the webhook sender (993), the updater (994, with its own rules) and the bandwidth test (987).

## /firewall/connection-log

A history of connections, with one record per connection, **written when the connection starts**: what allowed it, and what NAT did to it. Status only.

```text
/firewall/connection-log print where src=192.0.2.10
 TIME      ZONES           INTERFACES    RULE            NAT RULE  SRC               DST                TRANSLATED
 12:01:03  TRUST>INTERNET  vlan10>wan0   trust-internet  wan-nat   192.0.2.10:51515  198.51.100.20:443  from 203.0.113.1:40001
 12:01:09  INTERNET>DMZ    wan0>vlan20   web-from-uk     dnat-web  198.51.100.7:4242 203.0.113.1:443    to 192.0.2.80:443
 12:01:40  TRUST>DMZ       vlan10>vlan20 lan-to-web      dnat-web, hairpin-src  192.0.2.10:34117  203.0.113.1:443  from 192.0.2.65:34117 to 192.0.2.80:443
 12:02:11  TRUST>INTERNET  vlan10>wan0   deny-smtp       -         192.0.2.10:51600  198.51.100.9:25    denied, not tracked
```

Logging at the start means a connection is on record as it happens, however long it runs, and in the order things happened. It's a record that a connection was allowed, not that it succeeded: one the far end never answers is still there. For what's happening right now, including rates and bytes, use [/firewall/connection](#firewallconnection).

**How it works.** Logging in forward misses source NAT, which happens later. Logging at the end of postrouting sees the NAT, but by then the packet can't say which rule allowed it. So a record joins two things on the kernel's connection id:

1. Each accept and NAT rule compiles with a `log group` on a connection's first packet, carrying the rule's id. The connection id comes attached to that message. "First packet" is `ct state new ct status ! confirmed`: `ct state new` alone holds for every packet until a reply is seen, so one-way UDP, or a flood to an allowed port, sent every packet to the log, which cut small-packet forwarding by more than half in the [throughput baseline](../../design/throughput-baseline.md) and wrote the flow again every few seconds as a lost event (A-745). A connection is confirmed once its first packet passes the last hook. Packets of one new flow that arrive together, before the first is confirmed, each get a connection of their own, and the ones that lose the race to be inserted never have an event: they're counted in `first-packet-races`, not written (A-756). The record line tests the state before the rule's own match, so a flow's later packets, still `new` until a reply, stop at the first test (A-758); since A-767 a rule's record line is in the rule's own chain, behind one test of its match.
2. A conntrack event follows once the connection is confirmed, at the very end of postrouting, holding both address pairs after all NAT. The record is complete at that point, a moment after the first packet.

Spike [04](../../../test/spikes/04-connection-log.sh) showed this working. Prefixes carry a permanent rule id, not a name, so renaming a rule doesn't confuse history, and records keep the name it had at the time.

**Backend:** `nfnetlink_log` with conntrack attached, and conntrack netlink new and destroy events (not updates), both on sockets the core opens and hands to `flintwall-connlog`, which reads them (see [The Rust connection log](#the-rust-connection-log)), each with a 32 MiB receive buffer forced past `rmem_max` (A-756). The log group copies the first 256 bytes of a packet, which holds every header a record reads, IPv6 extension headers included (A-757), with the group's sequence numbers on, in batches of up to 64 messages or 10 ms. A gap in the sequence numbers is messages the kernel couldn't hand over: it's counted, and said once in the records as a `messages-lost` record with the number lost, so a missing record is never silent. A full event socket is counted and reading carries on. Records go in the log pipeline under the `connection` topic, written in batches.

### Fields

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| sequence | Control plane | - | MVP | Up by one per record, so a gap shows records were lost |
| time | Conntrack new event | - | MVP | When the connection started |
| rule-id | Log prefix | - | MVP | Permanent, so a rename changes nothing |
| connection-id | Conntrack | - | MVP | The kernel's id, linking a start and an end |
| commit | Control plane | - | MVP | Which configuration was in force |
| from-zone, to-zone | Rule id | - | MVP | |
| rule | Rule id | - | MVP | Includes implicit rows and default actions |
| src-nat-rule, dst-nat-rule | Rule id | - | MVP | Separate, because both can apply to one connection |
| nat | Compared tuples | - | MVP | none, source, destination or both, for filtering |
| mangle | Mangle rules' log messages | - | MVP | What each mangle rule that matched really did, such as `wan-clamp mss 1460>1380`, or `wan-clamp mss 1200 unchanged` |
| mss, mss-before, reply-mss, reply-mss-before, mss-clamped | The logged SYN and SYN-ACK | - | MVP | Read from the packets, so they're what was really sent. `mss-clamped` is yes if either direction was lowered |
| dscp-set, ttl-set, marks-set | Mangle rules' log messages | - | MVP | Filled in only if a rule changed them. Marks are shown by name |
| count | Control plane | - | MVP | Denied attempts only: how many packets this one attempt sent, such as retransmitted SYNs |
| event | Control plane | - | MVP | connection-start, connection-end, or connection-denied, for filtering; or messages-lost, with `count` the log messages the kernel couldn't hand over since the last (A-756) |
| protocol | Log message | - | MVP | |
| in-interface, out-interface | Log message, at the rule that decided it | - | MVP | Where it arrived and where it left, as well as the zones. Names are resolved when the record is made, because a PPP interface's index changes on every reconnect. Denied traffic has them too |
| src, dst | Original direction of the conntrack tuple | - | MVP | As the client sent it |
| translated-src, translated-dst | Reply direction, reversed | - | MVP | The source and destination after NAT, each filled in only if it changed |
| src-country, src-as, src-org, dst-country, dst-as, dst-org | `/firewall/ip-database`, looked up when the record is written | - | MVP | Built (A-451, A-511). For public addresses on either side, so an incoming connection's source has its flag as an outgoing one's destination does. Recorded at the time (A-451), and empty for private addresses or with no database |
| ended, duration, orig-bytes, orig-packets, reply-bytes, reply-packets | Destroy event | - | MVP | Only with `connection-log-send=both`, and byte counts need `nf_conntrack_acct` |
| verdict | Rule | - | MVP | accepted, or dropped or rejected |
| src-alias, dst-alias | Lookup at display time | - | Later | |

### Settings, on `/firewall/settings`

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| connection-log | yes, no | yes | - | Compiled into rules; `no` also stops `flintwall-connlog` (A-768) | MVP | yes | Whether first packets log at all. Off, no line logs to the group, so the conntrack events the helper would still be sent have nothing to join: at 100,000 new connections a second it spent a quarter of a CPU on them |
| connection-log-retention | duration | 7d | - | Rotation | MVP | yes | Who talked to whom is sensitive, so it's limited by default |
| connection-log-quota | size | 536870912, which is 512M | - | Dataset quota | MVP | yes | Oldest records go first |
| connection-log-send | start, both | start | - | Log pipeline | MVP | yes | `both` adds a record at the end, with duration and bytes, on the box and to remote log actions. Needs `nf_conntrack_acct`, which it turns on |
| connection-log-denied | yes, no | yes | - | Compiled into deny rows | MVP | yes | Denied attempts, rate-limited, as there's no connection to summarise them. Retransmits of one attempt are one record, with a `count` |
| connection-log-mangle | yes, no | yes | - | Compiled into mangle rows | MVP | yes | Whether mangle rules add to connection records. Each costs two log messages per connection, on the first packet only (`ct state new ct status ! confirmed`; a new flow's later packets and all others change on lines of their own with no log, A-754), or the SYN and SYN-ACK for a clamp |
| connection-log-drop-noise | list of pairs | none | - | Compiled into pair chains | MVP | yes | Pairs whose denied packets are left out of history as noise. Accepted connections on them are recorded as on any other pair (A-2662), read in the lab by `TestLogConnectionTraced` with a denied probe as its positive control |
| connection-log-engine | - | - | - | - | Omitted | - | Removed 2026-11-12 (A-802, the owner's decision): one engine, `flintwall-connlog`, so only the Rust one is kept equal to the records and maintained. The core's own Go engine, which this chose, is in the git history; there's no fallback to it. A core whose helper is missing or can't start makes no records and says so: the `connection-log-helper` alert, `helper-state` `failed` and `listening` false in `stats` |

A rule can override this with `record-connections` (called `log-connection` before schema version 5): `start`, `both` or `no`. So `both` can add duration and bytes for only the traffic you care about, and `no` leaves out very chatty traffic such as DNS. Using `both` anywhere turns on `nf_conntrack_acct`.

### Actions, on `/firewall/connection-log`

| Action | What it does | Tier |
|---|---|---|
| print | Filter by zone, rule, address, `src-service`, `dst-service` and event, and by `since=<sequence>`, which is how a client follows it live | MVP |
| export | CSV or JSON, for a selection | MVP |
| stats | `engine`: `rust`, or `off` while `connection-log=no`, when the helper isn't run (A-768, A-802); the helper's `helper-state` (starting, running, restarting, failed, stopped), `helper-pid`, `helper-restarts`, `helper-last-exit`, `lost-at-helper-restart` (connections helpers that stopped held and never wrote) and `logd-lost-at-helper-restart`, its `logd-sent`, `logd-dropped` and `logd-queued`, and its IP database cache (`geo-cache-hits`, `geo-cache-misses`, `geo-cache-held`, `ip-database-locked` bytes, `ip-database-lock-failures`, and `ip-database-errors`, lookups whose record the reader refused as malformed, A-814). Records written, and messages and events lost: `lost-log-messages` from the group's sequence numbers, exact; `log-overruns` and `event-overruns`, the times either socket was full; `lost-events`, records made from a log message whose event never came; `first-packet-races` and `late-messages`, counted and not written (A-756); `reused-ids`, new connections given the id of one whose destroy event hadn't been read yet, recorded as new (A-764); `held-denied`, the denied attempts being counted, and `denied-not-held`, those written at once with a count of one as 200,000 were held (A-814); `denied-dropped`, denied attempts that made no record, because no connection details came within 2.5 s or the connection ended before it was written; `log-reader-waited-ms` and `event-reader-waited-ms`, how long each socket's reader waited because the join was behind (its bytes at their limit or its channel full), and `writing-records-ms`, how long the join spent handing records to the core: a loss while a reader waited is the join falling behind, one while neither waited is the reader not reaching its socket (A-858); and both sockets' receive buffers as the kernel gave them | MVP |

### The Rust connection log

The connection log's work is done by `flintwall-connlog`, a static Rust binary in `/usr/libexec/flintwall` that the core starts and supervises (A-765), and nothing else: it's the only engine since 2026-11-12 (A-802). It reads the two sockets, joins each connection, looks up its country and AS, and writes each record's line for the disk, which the core writes and keeps as the history, and its entry for logd, which it sends itself. One trace of every kind of record on both families is replayed by `cargo test`, which must write the records committed for it, and `TestConnLogTraceGolden` checks those records against what the scenario means.

- **Always run, never replaced.** The core's `--connection-log-helper` defaults to `/usr/libexec/flintwall/flintwall-connlog`, and the core runs it whenever `connection-log` is on. A helper that's missing or can't start is the `connection-log-helper` alert saying no records are being made, tried again backing off to every 30 s, with `helper-state` `failed` and `listening` false in `stats`: `listening` is true only once a helper has started on the bound sockets, and the firewall waits for that before it loads a ruleset that logs (A-790). There's no other engine to fall back to.

- **Least privilege.** It runs as `flintconn` (uid 992) with no capabilities, `no_new_privs`, no supplementary groups and an empty environment. Before it reads anything it limits itself to a short list of system calls, and the kernel ends it on any other, and to 4 GiB of address space (its busiest measured flood used 0.8 GiB), so a fault in it is a stop and a restart and nothing more. A helper that cannot install the filter or the limit does not run unconfined: it says so and exits, and the stop is the `connection-log-helper` alert. The core, which has `CAP_NET_ADMIN`, opens and configures both netlink sockets and hands them over; the helper opens nothing of the box's. The IP database's files are sent to it by the core, so it needs no access to them, and it locks them in memory (the core raises its `RLIMIT_MEMLOCK` for that). It sends to logd on a socket of its own, `/run/flintwall/logd-connlog.sock`, root's and `flintconn`'s group's, where logd takes only `submit`, only from uid 992, and only connection records and the line saying how many it dropped.
- **Supervised, never silent.** A helper that stops is started again after 1 s, doubling to 30 s while it keeps stopping within a minute. A helper that is running but sends no stats frame (it sends one every tick) for 5 seconds is ended and started again, and said in `helper-last-exit`. Each stop is logged, counted in `helper-restarts` with `helper-last-exit`, and an alert (`connection-log-helper`) until a new one has run for a minute; a helper that can't start at all, such as a missing binary, is an alert saying no records are being made.
- **Across a restart.** The sockets are the core's, so what arrives while no helper runs waits in their 32 MiB buffers and the new helper reads on, with the log group's numbering unbroken: what overflows is a gap, counted exactly in `lost-log-messages` and said in a `messages-lost` record. The new helper is told where the numbering had got to, so messages the old one read and never used are a gap too, and how many connections it held and never wrote (and, after a crash, its denied attempts still being counted), which it says in a `messages-lost` record and adds to `lost-at-helper-restart`. Entries it had waiting for logd are counted in `logd-lost-at-helper-restart` and said to logd in a `dropped` line.
- **Bounded, and what's past a bound counted** (A-814). It holds at most 200,000 connections waiting for their message or event (`lost-starts` past that), 200,000 live connections joined to their rules (the oldest tenth goes, `lost-joins`), and 200,000 denied attempts being counted, past which an attempt is written at once with a count of one (`denied-not-held`), so it's never lost, only summed less. What waits for the join is bounded in bytes: 256 MiB from the log's socket and 64 MiB from the events', with 64 batches each kept for reuse between bursts, about 370 MiB at most for both. A flood can back up for seconds and the join catches up after, which is what that room is for (256 MiB lost no more than no limit in the lab's overload, and smaller limits lost more); past it, the backlog stays in the kernel's queue, where what overflows is counted (`lost-log-messages`, `event-overruns`). A tick, ten a second, looks only at the connections a message or event changed and those whose wait is up, so a box holding many costs no more each tick than one holding few.
- **An IP database can't stop it** (A-814). The files come from a download, maybe over plain `http:`, so they're read as hostile: a value nested more than 32 deep, a pointer to a pointer, a value that runs past the end of the file, more than 20,000 values in one record, or a record inside the tree's separator is no answer, counted in `ip-database-errors`, never a crash. A release whose file won't open at all keeps the one loaded before, with a warning.
- **To logd** it sends up to 2,000 entries a submit with up to four submits on their way, so logd is never idle waiting a round trip, holding at most 32 MiB; past that the oldest go, counted in `logd-dropped` and said to logd.

### What mangle did to a connection

Each record includes what mangle really did to that connection, on IPv4 and IPv6:

```text
TRUST>INTERNET vlan10>wan0 tcp 192.0.2.10:51515 -> 198.51.100.20:443, rule trust-internet, mss 1460>1380, reply mss 1460>1380, voice dscp 0>46
```

**How it works.** A mangle row compiles with a log message on each side of its change, using the connection-log group: `log prefix "<id> before"`, the change, `log prefix "<id> after"`. These logged packets show the real values, so the record says what happened, not what the rule was set to. Comparing them also shows a rule that matched and changed nothing, such as a clamp on a connection already below the limit. Spike 11 checked each value against a capture at the far end: MSS in both directions, DSCP, TTL and hop limit, a routing mark and a connection mark, each with a control connection that matched no rule.

**The record waits for the SYN-ACK.** A clamp on the reply can only be seen when the reply comes, and one connection should still make one record. So a TCP record that a reply clamp could apply to is held until the SYN-ACK, or for at most 2 seconds. If none comes, it's written without a reply MSS. `time` is still when the first packet arrived. On a live link that's about a round trip, and the kernel also holds log messages for up to a second by default, to batch them. Spike 11 saw 1 s with the default and 0.15 ms between namespaces with `qthreshold 1`. What to use under load is measured in M5.

**Limits.** Only what applies to a connection's first packet, or to the SYN and SYN-ACK, is in the record. A rule that only matches later packets, such as one on packet length, isn't there: use its counters. Logging every packet would defeat the purpose.

### Sending to Graylog for long-term history

The box keeps a short history. For months or years of it, send connection records to a log server, where you can look back later and see that a LAN address went to a public resolver, was translated to your public address, and which rule allowed it.

```text
/system/logging/action add name=graylog target=remote remote=logs.example.org remote-port=12201 \
    remote-protocol=tls remote-log-format=gelf queue-to-disk=yes
/system/logging/rule add topics=connection action=graylog
```

Graylog then receives something like this, with each item a searchable field:

```json
{
  "version": "1.1", "host": "fw1", "timestamp": 1793750463.114, "level": 6,
  "short_message": "TRUST>INTERNET vlan10>wan0 tcp 192.0.2.10:51515 -> 198.51.100.20:443 became 203.0.113.1:40001 -> 198.51.100.20:443, rule trust-internet, snat wan-nat",
  "_event": "connection-start", "_action": "accept", "_nat": "source",
  "_from_zone": "TRUST", "_to_zone": "INTERNET",
  "_rule": "trust-internet", "_src_nat_rule": "wan-nat", "_commit": 124,
  "_protocol": "tcp", "_service": "https",
  "_in_interface": "vlan10", "_out_interface": "wan0",
  "_src_ip": "192.0.2.10", "_src_port": 51515, "_src_host": "laptop.lan.example.org",
  "_dst_ip": "198.51.100.20", "_dst_port": 443, "_dst_country": "GB", "_dst_as": 64500, "_dst_org": "Example Networks Ltd",
  "_nat_src_ip": "203.0.113.1", "_nat_src_port": 40001,
  "_mangle": "wan-clamp mss 1460>1380, wan-clamp reply mss 1460>1380, voice dscp 0>46",
  "_mss_clamped": "yes", "_mss_before": 1460, "_mss": 1380, "_reply_mss_before": 1460, "_reply_mss": 1380, "_dscp_set": 46,
  "_connection_id": "7f3a-2865578121", "_sequence": 884213
}
```

**What's built, at M7 (A-302):** the core sends each record to `flintwall-logd` as it's made, under topic `connection`, and GELF carries each of the record's fields as its own, by its name in `/firewall/connection-log`: `_from-zone`, `_rule`, `_src`, `_translated-src` and so on, with an address and its port together, the record's own number as `_record` and the action's as `_sequence`. The country, AS and organisation of each public end are fields too (A-511). Splitting addresses into `_src_ip` and `_src_port`, the summary line above as `short_message`, and the host and service fields wait for T-CONNLOG-4. A denied attempt's later count isn't sent, as the record goes when it's made.

**With both kinds of NAT,** such as a LAN device using the public address of a port-forwarded server, one record holds it all. Spike 04 showed this on real traffic:

```text
TRUST>DMZ vlan10>vlan20 tcp 192.0.2.10:34117 -> 203.0.113.1:443 became 192.0.2.65:34117 -> 192.0.2.80:443, rule lan-to-web, dnat dnat-web, snat hairpin-src
```

`"_nat": "both"`, with `_src_ip` and `_dst_ip` as the client sent them, `_nat_src_ip` and `_nat_dst_ip` as they became, and `_src_nat_rule` and `_dst_nat_rule` naming each rule. The zones are the real ones: this is `TRUST>DMZ`, not `TRUST>INTERNET`, because that's where it really went.

**Filtering in Graylog** uses these fields directly. Graylog drops the leading underscore, so searches look like this:

| You want | Search |
|---|---|
| Everything a device did | `src_ip:192.0.2.10` |
| What a rule allowed | `rule:lan-to-web` |
| Everything through a zone pair | `from_zone:TRUST AND to_zone:INTERNET` |
| What left by one interface | `out_interface:wan0` |
| Only start records, or only end records | `event:connection-start`, `event:connection-end` |
| Denied attempts | `event:connection-denied` |
| Anything translated both ways | `nat:both` |
| Connections that got clamped | `mss_clamped:yes` |
| Clamped to one value | `mss:1380 OR reply_mss:1380` |
| What one mangle rule touched | `mangle:wan-clamp` |
| An IPv6 address | `src_ip:"2001:db8:1::2"`, quoted, as `:` is part of the search syntax |

| Rule | Why |
|---|---|
| **Field names are stable, and documented** | So saved searches and dashboards still work after an update. A change is treated as a breaking change, with release notes |
| **Details are recorded at the time** | Rule names, interface names, host names from DHCP, country and AS number are written into the record. In five months, a rule may be renamed, a device may have a different address, and a network may have moved. What matters is what was true then. `_commit` also says which configuration was in force |
| **One record, at the start** | So a connection is on record as it happens, and logs stay in order. Duration and bytes would need waiting for the end, which for a long connection could be hours, or never. A second record at the end can be turned on per rule, per pair or for everything, with `log-connection=both`, linked by `_connection_id`. It's off by default |
| **Delivery survives outages** | With `queue-to-disk` over TCP or TLS, records wait on disk through a collector or WAN outage, then arrive with their original times. UDP can lose records, so commit warns about it for this topic |
| **Gaps are visible** | `_sequence` increases by one per record, so a gap in the server shows records were lost. The box's status also counts anything dropped |
| **Denied connections** | Sent too, rate-limited, with `_action` set to drop or reject. Retransmits of one attempt are one record, with `_count`. A denied port forward shows the public address the client used as well as the real target, as spike 10 showed |
| **IPv6 addresses** | Always in RFC 5952 form. `_src_ip` holds only the address. With a port, `[2001:db8::1]:443`, as `2001:db8::1:443` is ambiguous. A protocol with no ports, such as ICMPv6, shows only the address, not `:0` |
| **Volume** | One record per connection, unlike per-packet logging. Chatty traffic such as DNS can be left out with `log-connection=no`. A busy home network might produce hundreds of thousands a day, so size the log server's storage to match |

The same fields go out over RFC 5424 as structured data, and over CEF as far as CEF allows, for other collectors.

### Limits

- **Stateless pairs have no connections,** so they appear only through per-rule packet logs.
- **A denied connection isn't one record per attempt.** Each retransmitted SYN gets a new id, so the same client appears several times, rate-limited.
- **Flows from before a daemon restart** show `rule=unknown`, if the log message was missed.
- **Conntrack events can be lost under heavy load,** because netlink drops them if the reader falls behind. Status counts this, so a gap is visible, and forwarding isn't affected.
- **With `connection-log-send=both`,** offloaded flows only report bytes if the flowtable has a counter, which it then does.
- **Cost at a high connection rate isn't measured yet.** T-CONNLOG-2 covers this, and the default may change.

## /firewall/history

The Firewall window's History: what the firewall allowed and denied, newest first, one row a decision (A-4721, A-4800 to A-4806). Status only. The core merges two sources, a page at a time:

- **The connection log's records** (`/firewall/connection-log`): each allowed connection's start record is a row of kind `connection`, naming the rule that allowed it, its zones, NAT and both addresses; with `connection-log-send=both` its end record is folded into it (`ended`, `duration`, bytes and packets), and a connection still in the kernel's table is `state=open` with its `age`. Each denied attempt the log counted (`connection-log-denied`) is a row of kind `denied` with its `count`.
- **The packet log's lines** (logd's `firewall` topic): a line of a decision a record already is (a `log=yes` rule's line of the connection it allowed, the same tuple, rule and pair within a few seconds; the pair's `log-default` lines of a counted denied attempt) is folded into that row (`logged`, `log-lines`, `log-prefix`, `log-text`) and is never a row of its own. A denied line with no record (`connection-log-denied=no`, a pair in `connection-log-drop-noise`, a stateless pair) is a row of kind `denied`. A line of a packet with no connection (an invalid packet, an untracked one, a stateless pair's miss, a source limit's refusal, or an allowed packet with no record: a stateless pair's `log=yes` accept, or a rule with `record-connections=no`) is a row of kind `packet`.

A row's `id` is `c` and a record's sequence, or `p` and a line's id; rows are ordered by `time` and then `id`, and a page's cursor is that pair, so pages across both sources hold each row once. Each source is read for the page's range and 15 s past its edges, the newest of what matches; a row less than 15 s from where a full read stopped waits for the next page, so a line and its record are always read together; a page that finds less than its size while a source has more reads further back, at most 20,000 of each. The asker's own turn at logd's disk search is kept (A-4280), and a source the asker may not read is not read: without the connection log there are no record rows, without the log no line rows, and the window says which.

```text
/firewall/history print where kind=denied
```

### Query

| Parameter | Takes | Notes |
|---|---|---|
| from, until | RFC 3339 time | The range; open at either end when not given |
| kind | allowed, open, denied, packet, comma separated | allowed is a connection, open a connection still tracked |
| decision | allowed, denied | |
| state | open, ended | |
| src, dst | address or prefix | Either family |
| rule, from-zone, to-zone | name | |
| protocol, port, interface, nat | text; `nat` takes yes, no, source, destination, both | |

E-FW-98 refuses a value that does not read: a time that is not RFC 3339, an address that is not one.

### Live

A page follows the History on its event socket (kind `history`, A-4805): the core follows logd's `firewall` topic and the connection log's new records, merges them as a page is merged, and sends each new row four times a second; a line waits up to 4 s for its record before it is sent as a row of its own, and a row sent again (a denied attempt's count, a line folded in later) has the same `id`. Nothing is read on a timer: with no socket the window says it is not live and offers Refresh.

### Fields

The connection log's fields (see [/firewall/connection-log](#firewallconnection-log)), and:

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| id | Merge | - | MVP | `c<sequence>` or `p<log id>` |
| kind | Merge | - | MVP | connection, denied or packet |
| decision | Merge | - | MVP | allowed or denied |
| action | Record's verdict or line's action | - | MVP | accept, drop or reject |
| state, age | The helper's join table | - | MVP | open while the kernel tracks it, with its age; ended once it is gone; left out when not known (a connection older than the connection log's helper) |
| logged, log-lines, log-id, log-prefix, log-text, log-severity | Packet log | - | MVP | The kernel's own text, for the details only |
| len, ttl, tcp-flags, icmp-type, icmp-code, ct-state | Packet log | - | MVP | From the line, where there is one |
| sequence, event, time, commit, connection-id, count, protocol, src, dst, from-zone, to-zone, in-interface, out-interface, rule, rule-id, verdict | Connection log | - | MVP | A record's own fields as the connection log writes them: the sequence is the record's, `time` is when it happened, `count` how many denied attempts a denied row stands for |
| nat, src-nat-rule, dst-nat-rule, translated-src, translated-dst, src-as, src-country, src-org, dst-as, dst-country, dst-org | Connection log | - | MVP | What NAT did to the connection and where its ends are, as the record has them |
| ended, duration, orig-bytes, orig-packets, reply-bytes, reply-packets | Connection log | - | MVP | An ended connection's end record folded in (with `connection-log-send=both`) |
| mss, mss-before, mss-clamped, reply-mss, reply-mss-before, ttl-set, dscp-set, mangle, marks-set | Connection log | - | MVP | What mangle rows did to the connection, from its record |

## /firewall/listener

Every socket the box is listening on, read from the kernel, with the zones whose input policy lets traffic reach it. Status only (A-1353). It answers "what is the box serving, and to whom", and it is what the update trial compares (A-1355).

**Backend:** `sock_diag` over netlink (the table `ss -ltu` reads), for TCP sockets in LISTEN and for bound, unconnected UDP sockets, each family, with `INET_DIAG_SKV6ONLY` for IPv6 sockets. The process comes from the open files of `/proc/<pid>/fd`. The zones come from the simulator ([/firewall/simulate](#firewallsimulate)) run for each zone's interfaces and each family the socket takes, from a host in the interface's connected prefix and from an address elsewhere, so the rules are read as the compiler reads them.

### Settings

None.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| name | Protocol, address and port | - | MVP | `tcp 0.0.0.0:22`, `tcp [::]:443`. The row's name |
| protocol | sock_diag | - | MVP | `tcp` or `udp` |
| address | sock_diag | - | MVP | The bound address. `0.0.0.0` and `::` are every address. An IPv6 socket bound to a v4-mapped address is shown as the IPv4 address |
| port | sock_diag | - | MVP | |
| family | sock_diag, `IPV6_V6ONLY` | - | MVP | `ipv4`, `ipv6`, or `both` for an IPv6 wildcard socket that also takes IPv4 (as v4-mapped) |
| scope | The address | - | MVP | `loopback` (only the box itself reaches it), `address` (one address: the kernel takes a packet for any local address from any interface, so every zone can try it), `wildcard` |
| process | /proc/<pid>/fd | - | MVP | The process holding the socket, or empty when none could be found |
| pid | /proc | - | MVP | 0 when no process was found |
| user-id | sock_diag | - | MVP | The socket's owner |
| address-zone | Interface addresses, zones | - | MVP | The zone of the interface that holds the bound address, empty for a wildcard |
| exposed-to | Simulator | - | MVP | Zones that are not management zones whose input policy lets traffic reach the socket: an accepting rule, a default. A row the simulator can't decide (it needs a mark, a rate, a DSCP) counts as letting traffic in when taking it could (an accept, or a chain that has one), and so does a simulation that fails: it fails closed. One that could only deny more, such as a `wan` zone's per-source connection rate, doesn't (A-1354) |
| management-to | Simulator | - | MVP | Zones that reach it as management: a zone with `role=management`, or the management services of any zone (the `management` row) |
| exposure | exposed-to, management-to | - | MVP | `exposed` when `exposed-to` is not empty, `management` when only `management-to` is, `none` otherwise, including every loopback socket |
| ephemeral | ip_local_port_range | - | MVP | The port is in the kernel's range for clients. A UDP socket there is a client's, and its port changes at each boot, so the update trial leaves it out |
| detail | Simulator | - | MVP | One line for each zone that reaches it: the interface, the source tried and the rule |

### Actions

None. `print` takes `exposure=` to show one kind.

### Validation

None. It reads, and changes nothing.

### Limits

- **A rule that selects on a source outside the zone's connected prefixes** is tried from one address in each prefix and from one outside them, so a rule that lets one other host in is not seen. This is the same limit the simulator has.
- **NAT is read as the simulator reads it:** a destination NAT rule that moves the port elsewhere stops the socket being reached by that port.

## /firewall/simulate

What would happen to a described packet: which route, which zones, which pair, which rule, which NAT. It sends nothing. It reads running or a candidate, and asks the kernel for the route, unless told.

The packet is the first of a new connection (a TCP one is its SYN). The simulator compiles the config as the box would and walks the packet through the compiled table itself, chain by chain, in the order the kernel's hooks run: ingress, prerouting (raw, connection tracking, mangle, destination NAT), the route decision, then input, or forward and postrouting (source NAT, the WAN guard), or for what the box sends, output and postrouting (A-2263, A-2310). So the box's own rows (neighbour discovery, its DHCP client, management, a tunnel's `allow-from`, routing peers, a certificate challenge, health check probes, the DHCP server and relay, VRRP), `stage=raw`, `track=no`, a redirect (after which the pair is `<zone> -> self`), a zone's `rpf`, the stale-prefix reject and the WAN guard are all met where the kernel meets them. What connection tracking makes of the packet is followed too: neighbour discovery and multicast listener messages are untracked, an ICMP error or reply with no connection is invalid, and only a new, tracked packet meets the NAT chains (A-2311).

### Status (read-only)
Nothing to show: it is a question put to the rules, and the answer is what its action returns.

### Actions
| Action | What it does | Tier |
|---|---|---|
| evaluate | `src= dst= proto= sport= dport= src-service= dst-service= icmp-type= in-interface= out-interface= mark= ttl= candidate=`. A service fills in protocol and port, and one with several gives one answer for each (A-115); a service of a whole ICMP protocol is asked about as an echo request, and says so in `icmp-type`. ICMP needs `icmp-type`. `ttl` is the TTL or hop limit, for rows that match it. Returns the route, zones, pair, each operator row looked at, the rule, the NAT rules and the verdict, and `path`: each base chain the packet went through, in order, and how it left it. The rule is an operator row's name, `management`, `dnat-companion:<name>`, `default`, `default (no row)`, `unzoned-deny`, `no-route`, or the box's own row in words (`neighbour discovery`, `tunnel wg0's listen port`, `reverse path filtering on zone WAN`, `the WAN guard on wan0` and so on). `tracking` is `stateful`, `stateless`, `untracked` or `invalid`. A line that needs what a described packet doesn't carry (a DSCP, a TTL not given, a rate or a count kept as packets pass, the time of day, a set the packet path fills such as the takeover gate's or an alias a rule adds to, the program that sent it) is never decided: it is listed in `may-match` with what it needs, and the walk goes on as if it didn't match. A line with nothing but a counter or a log is passed silently. A row looked at that names an alias with a hostname that has no answer is listed in `unresolved-hostnames`, saying which way it went (A-2100) | MVP |

### Limits

- **The first packet only.** A reply, or a packet of a connection already open, needs the connection's record, which a described packet doesn't have. Rows for those states don't match the packet it is asked about.
- **Flintwall's own table.** Another table (an addon's own, the trace's) isn't walked. The flowtable isn't either, as a new connection isn't offloaded.
- **An address type other than local or multicast** (a subnet's broadcast address) isn't known from an address alone, so a row on `dst-address-type` of another type is listed in `may-match`.

## /tool/firewall-trace

Shows what the firewall does with real packets as they pass: for each packet matching the filter, every chain and rule it meets, in order, and the verdict that ends it. It is the tool for finding why traffic is blocked or let through, and which rule did it. It watches live traffic, so the packets must be flowing while it runs; `/firewall/simulate` answers the same question for a packet that is only described. Off unless run, and it stops itself after its duration or its line limit. Its rule sets the trace bit in a table of its own, ahead of everything, so the ruleset being traced isn't touched, and the table goes when the trace ends. One trace runs at a time. The lines are nft's own trace output.

A command, not a table (A-5500): in the CLI `/tool/firewall-trace dport=53` runs it, as `run` does. It takes no target, so `/tool/firewall-trace` alone prints its usage, and `run` starts a trace with no filter.

### Status (read-only)
Nothing to show: a trace is the output of its action, kept nowhere.

### Actions
| Action | What it does | Tier |
|---|---|---|
| run | Needs the `tools` permission (A-3601). `src= dst= proto= dport= dst-service= duration= max-lines=`. Every argument is optional; with no filter every packet is traced. Traces for up to a minute (5 seconds unless told), and returns the lines and whether they were cut short at `max-lines` | MVP |

## Lint codes

One list. The earlier `L-` numbers are retired, and `/commit acknowledge=` takes these. Every code has a case that fires it, and a near miss, in `internal/schema/firewall/lint_test.go`, or says here why it can't yet.

| Code | Level | Check | Was |
|---|---|---|---|
| E-FW-01 | error | An interface is listed in two zones, but an interface may belong to only one zone. |
| E-FW-02 | error | A zone is named self or any, or an interface is assigned to one of them, but those names are built in. |
| E-FW-03 | error | Two policy rows have the same from and to zone pair, so only one policy per pair is allowed. |
| E-FW-04 | error | A policy row names any as a zone, or self to self, but a policy row is for one real pair of zones. |
| E-FW-05 | error | A NAT rule is in or across a stateless zone pair, but NAT needs connection tracking, so use a stateful pair. |
| E-FW-06 | error | A policy has offload=yes with tracking=stateless, or involving self, but flow offload needs a connection tracking entry for forwarded traffic. |
| E-FW-07 | error | A rule uses a helper in a zone pair with tracking=stateless, but a helper needs connection tracking to work. |
| E-FW-08 | error | An ICMP match is not valid: a numeric icmp-type on family=both, a negated type with a code, an unknown type or protocol, or ipv6-icmp on family=ipv4. |
| E-FW-09 | error | A rule with track= or stage=raw uses a match or setting that is not valid before connection tracking and routing, such as a connection match, a mark or an out-interface. |
| E-FW-10 | error | A rule uses a stateful-only match in a stateless zone pair, which has no connection state to match on. |
| E-FW-11 | error | A stateless zone pair's egress route is an ECMP route spanning more than one zone, so the classifier cannot predict the real next hop. |
| E-FW-12 | error | A policy involving self cannot be stateless yet, because the route lookup returns nothing usable for local traffic. |
| E-FW-13 | error | Flow offload includes a device beneath a shaped interface, so offloaded traffic would bypass the shaper; remove that device from flow-offload-devices. |
| E-FW-14 | error | A rule's in-interface is not in its from zone, or its out-interface is not in its to zone. |
| E-FW-15 | error | A rule uses an interface or setting that does not fit its direction: an out-interface to self, an in-interface from self, owner-user not from self, or tcp-reset without protocol=tcp. |
| E-FW-16 | error | A rule with track= involves self, which is not supported yet because the route lookup returns nothing usable for local traffic. |
| E-FW-17 | error | A destination-side action or mangle chain runs before the route is known, so an out-interface or out-zone cannot be used there. |
| E-FW-18 | error | A port setting such as dst-port or to-ports is used without a protocol that has ports or a service, or a port is outside 0 to 65535 or runs high to low. |
| E-FW-19 | error | A NAT row has a family problem: to-addresses of the wrong family, family=both where not allowed, or a port-map row that is not IPv4. |
| E-FW-20 | error | A NAT row has companion-accept on, but the companion zone or service cannot be worked out, or the row is not destination NAT. |
| E-FW-21 | error | Two NAT rules have an identical full match but different targets, so the later one could never apply. |
| E-FW-22 | error | A mangle or NAT action is missing a setting it needs, such as new-packet-mark for mark-packet, or to-ports for redirect. |
| E-FW-23 | error | A mangle row in the raw-prerouting chain uses a connection match or connection mark action, but connection tracking has not run yet there. |
| E-FW-24 | error | The new-routing-mark setting is used in the forward, input or postrouting chain, but the route is already decided there. |
| E-FW-25 | error | A change-mss action with clamp-to-pmtu is set in a chain before routing, but the path MTU needs a route that is not known yet. |
| E-FW-26 | error | A new-mss above the matched MSS range can never take effect, because a clamp only lowers the value. |
| E-FW-27 | error | One mark name is used with two kinds of mark in different mangle rows, but each name may have only one kind. |
| E-FW-28 | error | An alias entry is a duplicate of another entry already in the same alias. |
| E-FW-31 | error | A service-list row is not valid: an unknown protocol, a port on a protocol with no ports, a bad port range, an unknown ICMP type, or nothing to match. |
| E-FW-32 | error | The members of a service-list row form a cycle, so a service would include itself. |
| E-FW-33 | error | A built-in service cannot be changed or deleted, and only its owner may change its ports. |
| E-TYPE | error | A value is not of the type the field needs, such as a duration for a confirm timeout or one of a fixed list of words. |
| E-FW-35 | error | A connection kill or purge needs a match or a zone to select connections, as only kill-all is unfiltered. |
| E-FW-36 | error | An alias's members form a cycle or nest too deeply, and the message names the cycle. |
| E-FW-37 | error | An alias entry or feed does not suit the alias type, such as a host address with bits beyond its mask in a network alias, or a missing field. |
| E-FW-38 | error | A rule, zone or alias names an alias that does not exist, or an alias still in use by something is being removed. |
| E-FW-39 | error | Two firewall rules have the same name, but rule names must be unique. |
| E-FW-41 | error | A rule, NAT row or service names a service that does not exist. |
| E-FW-42 | error | A NAT to-addresses CIDR has host bits set, or a range ends below where it starts, and the message gives the prefix or range that was probably meant. |
| E-FW-43 | error | A rule has both a service and a port for the same side, and it is unclear whether both must match; make a service of your own with what you mean. |
| E-FW-45 | error | A rule or NAT row names a ct-timeout-policy that does not exist. |
| E-FW-46 | error | Two timeout policies in one list cover the same protocol and address family, but a connection can have only one. |
| E-FW-47 | error | A ct-timeout-policy is set where no connection exists to apply it to: a rule that does not accept, one with track=no, or a stateless pair. |
| E-FW-48 | error | An IP database url is not valid: it must start with https:// (or http:// with allow-http), contain {edition}, and not send a licence key over plain HTTP. |
| E-FW-49 | error | An nptv6 row is not valid: it must be family=ipv6, with IPv6 prefixes of the same length that do not overlap. |
| E-FW-50 | error | An nptv6 row uses proxy-ndp, but its out-interface does not have proxy-ndp=yes in /ipv6/settings/interface. |
| E-FW-51 | error | A connection helper is given a protocol its type does not support, such as ftp with udp. |
| E-FW-52 | error | A connection helper is set to IPv6, but the kernel has that helper type for IPv4 only, so l3proto must be ipv4. |
| E-FW-53 | error | A rule names a helper that does not exist. |
| E-FW-54 | error | A rule uses a helper but does not accept, has track=no or has stage=raw, but a helper needs the connection the rule accepts. |
| E-FW-55 | error | A port-map entry's address or port is not valid: an IPv6 to-port that differs from external-port, a non-global IPv6 address, or an IPv4 address that is not a host's. |
| E-FW-56 | error | Two enabled entries in a port map clash on protocol and external port, or the external port is one the box itself listens on. |
| E-FW-57 | error | A port-map NAT row sets targets, ports or a protocol itself, but the map's entries supply those, so remove them from the row. |
| E-FW-58 | error | A source-connection-limit is set on a stateless zone pair, which has no connection table for it to count. |
| E-FW-59 | error | A source-connection-rate is set on a stateless zone pair, which has no connection tracking to count new connections. |
| E-FW-60 | error | A match or mangle number is out of range, such as a DSCP above 63, a TTL or hop limit above 255, a packet size above 65535, or a range written high to low. |
| E-FW-61 | error | The frag6-high-thresh setting is below frag6-low-thresh, counting the default of whichever is unset, and the kernel refuses a high threshold under the low one. |
| E-FW-62 | error | The firewall rules would compile to more than 500,000 lines of nft text, mostly from rules to or from any across many zone pairs, which is refused. |
| E-FW-94 | error | A mangle rule in prerouting or output that stops later rules cannot carry both connection-limit and dst-limit, as the stop could skip one of them. |
| E-FW-96 | error | A match can never be true where the row compiles, so the row would never match. See [Where a match can be true](#where-a-match-can-be-true). |
| E-FW-97 | error | A match is always true where the row compiles, so it says something the row doesn't do. |
| W-FW-01 | warning | An existing interface is in no zone, so all traffic through it is denied. |
| W-FW-02 | warning | A zone has no interfaces, so its rules match nothing. |
| W-FW-03 | warning | The zone pair is stateless in one direction and stateful in the other, so replies are tracked as new connections. |
| W-FW-04 | warning | The zone pair is stateless and the reverse pair has no accept rule, so replies will be denied. |
| W-FW-05 | warning | A rule in a stateless pair selects on something the stateless classifier cannot see, so some traffic may be denied. |
| W-FW-06 | warning | A NAT rule matches a destination that routes into a stateless pair, where the classifier sees the address before NAT, so these packets get no tracking and NAT will not apply. |
| W-FW-07 | warning | A zone pair has offload and established-pin both on, but offloaded packets skip the pin check, so it is not a strict kill switch. |
| W-FW-08 | warning | An implicit row is turned off, which has a consequence the message names, such as IPv6 stopping on the router when neighbour discovery is dropped. |
| W-FW-09 | warning | A rule with track=yes has no track=yes rule in the reverse pair, so replies are not tracked and the flow breaks. |
| W-FW-10 | warning | An alias has no entries of one address family, so a rule that blocks its hosts on the other family is followed by a rule that passes the missing family to anyone. |
| W-FW-11 | warning | A service listens on an interface whose zone's pair to the box does not allow it, so clients there cannot reach it. |
| W-FW-12 | warning | A rule after an earlier rule in the same pair that already covers it can never match. |
| W-FW-13 | warning | A rule has hairpin=auto but its inside zone's pair with itself does not allow the translated traffic, so hairpinned connections are dropped. |
| W-FW-14 | warning | A dest-nat has no destination or interface match, so it applies to all routed traffic on the port. |
| W-FW-15 | warning | A row has companion-accept but its derived pair already defaults to accept, so the row is redundant. |
| W-FW-16 | warning | A mangle row that sets a routing mark outside raw-prerouting overlaps a stateless pair, and the classifier runs first, so some traffic may be denied. |
| (the allocator) | error | A mark field out of values. The allocator refuses it when none are left | |
| W-FW-18 | warning | An alias holds a hostname while the resolver is off with no servers listed, so the name can only resolve if a WAN supplies servers. |
| W-FW-19 | warning | A rule adds to an alias that has an alias-timeout of 0, so the set grows until its limit. |
| W-FW-20 | warning | A dynamic service's dst-port overlaps a static NAT or to=self rule; set-ports reports it in its response. |
| W-FW-21 | warning | With max-entries much greater than buckets, long hash chains slow every lookup. |
| W-FW-22 | warning | Either acct or timestamp is off in the connection tracking settings, so bytes, packets or age disappear from /firewall/connection. |
| W-FW-23 | warning | A helper is new in this commit, and it opens expected connections from what the traffic says, to the addresses and ports it names. |
| W-FW-24 | warning | With liberal-tcp-tracking on, only out-of-window resets are invalid, which is for troubleshooting. |
| W-FW-25 | warning | The purge-zone action with from-zone or to-zone was run while no flow has recorded zones, so it reports a count of 0. |
| W-FW-26 | warning | A pair has offload yes but flow-offload is no in the firewall settings, or implicit-established is no, so the offload does nothing. |
| W-FW-27 | warning | Hardware flow offload is chosen, but it is not built, so it behaves as software offload. |
| W-FW-28 | warning | An alias used by a rule, NAT or mangle row has no entries and no owner has registered one, or is disabled, so the rules that use it match nothing or stop matching. |
| W-FW-31 | warning | An alias has outside data that is not available yet, so until it is, drop and reject rules using it match everything and accept rules match nothing. |
| W-FW-32 | warning | A rule accepts traffic from an alias whose contents are downloaded from a feed, so whoever controls that source can open the firewall. |
| W-FW-33 | warning | A rule matches on country or AS number for private addresses, which have neither, so it may not match what you expect. |
| W-FW-34 | warning | A dynamic-ipv6-host entry has a host part that is zero or longer than a /64 leaves room for, so the address may be left out. |
| W-FW-35 | warning | MSS clamping to the path MTU has no clamp-interface while policy routing is in use, so replies on a link in another routing table are not clamped. |
| W-FW-36 | warning | A stateless zone pair carries traffic arriving on an interface with return-path in effect, so replies cannot be pinned and follow the routes instead. |
| W-FW-37 | warning | A port forward from a WAN into a zone behind a VPN kill switch sends its replies out by that WAN, as the forward asks, not through the VPN. |
| W-FW-38 | warning | This commit may block the session making it from reaching the box, so it is accepted only under commit-confirm, which restores access if it times out. |
| W-FW-39 | warning | A WireGuard interface listens on a port that no zone allows in, so no peer can reach it until allow-from is set or a rule accepts it. |
| W-FW-40 | warning | An interface in a stateless zone pair has strict rp-filter, which drops the asymmetric paths such pairs often have; use loose. |
| W-FW-41 | warning | A destination NAT rule has no accept path: the translated address has no accept rule and companion-accept is off, so the traffic is dropped. |
| W-FW-42 | warning | A rule accepts from an alias that holds addresses of only one family, so the rule applies to that family alone. |
| W-FW-43 | warning | A routing rule matches a routing mark that no mangle row sets, so the rule never matches. |
| W-FW-44 | warning | Strict rp-filter on an interface drops a connection first packet when the main table points at another WAN, so return-path cannot work; use loose. |
| W-FW-45 | warning | A logging rule sends the connection topic to a UDP action, which can lose records without saying so; tcp or tls with queue-to-disk keeps them. |
| W-FW-46 | warning | A release added a built-in service with the same name as one of yours, which stays as it is and keeps hiding the built-in. |
| W-FW-47 | warning | A rule that matches on connection state or original-direction fields sits above a track=no rule in the same stateful pair, so it cannot apply to that untracked traffic. |
| W-FW-48 | warning | A source NAT to-addresses value lies in a subnet connected to out-interface but is not an address of the box, so nothing answers for it and replies will not arrive. |
| W-FW-49 | warning | An IPv4 CIDR in to-addresses shorter than /31 includes its network and broadcast addresses, which should not be used for translated traffic. |
| W-FW-50 | warning | The setting static-port is set on a destination NAT, redirect or netmap row, where it does nothing because it applies only to source-nat and masquerade. |
| W-FW-51 | warning | The setting log-level or log-flags is set while log-target is nflog, and those settings belong to the kernel log, so they do nothing. |
| W-FW-52 | warning | A rule names a ct-timeout-policy that is disabled, so the rule sets no timeouts. |
| W-FW-53 | warning | A rule names a ct-timeout-policy for a different protocol or address family from what the rule matches, so the policy does nothing for it. |
| W-FW-54 | warning | A feed url-auth, or the IP database licence key, is sent over plain HTTP, where anyone on the path can read it; use https. |
| W-FW-55 | warning | An nptv6 outside prefix lies on the out-interface own subnet with proxy-ndp off, so nothing answers neighbour discovery for it and replies will not arrive. |
| W-FW-56 | warning | A rule names a helper that is disabled, so it attaches nothing and the related traffic it would let in is denied. |
| W-FW-57 | warning | A sip, h323, snmp or snmp-trap helper parses and, through NAT, rewrites payloads in the kernel, which is fragile; most clients do better with their own NAT traversal. |
| W-FW-58 | warning | No rule attaches this helper, so it does nothing. |
| W-FW-59 | warning | A rule attaches a helper made for another address family or protocol than the rule matches, so the helper attaches to nothing. |
| W-FW-60 | warning | A helper row sets connection-type to a helper type that no rule attaches, so it matches nothing. |
| W-FW-61 | warning | A destination NAT uses a dynamic service whose ports an addon sets, with no in-interface or in-zone, so those ports are open on every interface. |
| W-FW-62 | warning | A zone looks like a WAN but its role is left at the default, internal; set role=wan so no addon listens on it and it gets the WAN limits. |
| W-FW-63 | warning | A destination NAT or redirect with no companion sits ahead of one for the same target with companion-accept, whose companion accepts only what that earlier rule translates. |
| W-FW-64 | warning | The source-connection-limit of a pair is more than a sixteenth of conntrack max-entries, so that few sources could fill the table and refuse the box own new connections. |
| W-FW-65 | warning | The setting source-connection-limit is none on a stateful pair from a wan zone, so one source can fill the conntrack table and refuse the box own new connections. |
| W-FW-66 | warning | The source-connection-rate of a pair lets one source leave closed connections in the table above a sixteenth of max-entries, so a few sources could fill it. |
| W-FW-67 | warning | The setting source-connection-rate is none on a stateful pair from a wan zone, so one source opening and closing connections quickly can fill the conntrack table. |
| W-FW-68 | warning | A pair from a wan zone to a management zone accepts traffic, through its default-action or a rule, which exposes the management side to the internet. |
| W-FW-69 | warning | A masquerade row that covers IPv6 leaves by a PPP client whose IPv6 is delegation-only, with no SLAAC or delegated address to translate to. |
| W-FW-70 | warning | A source-nat to-addresses value is held on one interface while the rule can translate traffic leaving by another, so after a WAN failover its flows leave with that address. |
| W-FW-72 | warning | The rules are estimated to compile to more than 50,000 lines of nft text, and past the limit a commit is refused. |
| W-FW-74 | warning | A rule or a pair sets reject-with while its action (or default-action) is not reject, so the setting is stored and does nothing. |
| W-FW-73 | warning | A masquerade or dest-nat row translates IPv4 only on an interface that carries IPv6 addresses, with no IPv6 row of the same kind beside it, so its IPv6 connections are not translated. |

The rest of the old list lives where its check is: L-07 and L-11 at M7, with DNS and router advertisements. L-10 is `E-WG-LOOP`. L-12 is `W-ADDR-DISABLED`. L-13 is `E-RULE-TABLE`. L-14 is `W-WG-PATHMTU`. L-24 is `W-ROUTE-ARP`. L-25 is `W-WG-NOPEER`.

## /firewall/settings

Global firewall settings, including flow offload.

**Backend:** nft flowtable definition, and control plane behaviour.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| flow-offload | no, software, hardware-if-available | no | flow offload | `flowtable ft { hook ingress priority 0; devices = {...}; }`, `flags offload` for hardware | MVP | yes | Software is MVP. Hardware is Later, and applies only per device where supported. Flows use it only in pairs with `offload=yes` |
| flow-offload-devices | `auto`, or interface list | auto | - | flowtable `devices` | MVP | flap | Auto: the real devices beneath zoned interfaces. nft(8) allows a trailing `*` wildcard. Excludes a lower device whose upper has a shaper, see E-FW-13 |
| flow-offload-priority | int | 0 | - | flowtable `priority` | MVP | flap | Kernel doc: must run before any nft ingress chain |
| flow-offload-counter | yes, no | yes | - | flowtable `counter` | MVP | yes | Flag exists in the kernel API as `NFT_FLOWTABLE_COUNTER` `(code)`. nft keyword `(unverified)` in the sections read |
| log-rate | rate/unit | 10/second | - | `limit rate` guarding each `log` | MVP | yes | Applies where a row has no own limit |
| log-target | kernel, nflog | nflog | - | `log prefix`, `log group N prefix` | MVP | yes | How log lines reach `/system/logging` |
| log-group | int, 0-65533 | 0 | - | `log group` | MVP | yes | With `nflog` |
| log-snaplen | int, bytes | 0 | - | `log snaplen` | MVP | yes | |
| log-queue-threshold | int | 0 | - | `log queue-threshold` | MVP | yes | |
| log-unzoned-deny | yes, no | yes | - | `log` on `unzoned-deny` | MVP | yes | |
| implicit-nd | yes, no | yes | - | `nd` and `mld` rows | MVP | yes | Turning it off stops IPv6 on the router, so W-FW-08 |
| set-size-warn | int | 1000000 | - | Control plane | MVP | yes | Warn when a list passes this |

**Stable log prefixes.** Tools can parse these, and they do not change between releases.

| Row | Prefix |
|---|---|
| Default deny or reject | `fw:<from>><to>:default-<action> ` |
| Invalid drop | `fw:<from>><to>:invalid-drop ` |
| Untracked drop | `fw:<from>><to>:untracked-drop ` |
| Stateless miss | `fw:<from>><to>:stateless-miss ` |
| Unzoned deny | `fw:unzoned:deny ` |
| User rule with `log=yes` | `fw:<from>><to>:<rule-name> `, unless `log-prefix` is set |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| flowtable-devices | `nft list flowtable` | - | MVP | Current devices |
| offloaded-flows | Count of `status` OFFLOAD entries | - | MVP | Read with the kernel filtering on the offload bit, so a full table of others costs nothing (A-816) |
| hardware-offload-available | `ethtool -k`, per device | - | Later | Exact feature flag `(unverified)` |
| ruleset-hash | Hash of the applied ruleset | - | MVP | Compares with `candidate` |
| last-commit | Control plane | - | MVP | Time, user, result |
| nft-version, kernel-version | `nft -v`, `uname -r` | - | MVP | Stated in bug reports |

### Actions
| Action | What it does | Tier |
|---|---|---|
| compile | Show the entire `table inet flintwall` from the candidate, without applying. Runs `nft -c` | MVP |
| show-running | Show the applied table, from `nft list table inet flintwall` | MVP |
| flush-flowtable | End offload for all flows, so they return to the normal path. Only the offloaded entries are read (A-816) | MVP |
| recent-log | The firewall's most recent log lines, read from `flintwall-logd`. `/log` has them with everything else | MVP |

### Validation
- **E-FW-13:** a shaped upper device with its lower device in the flowtable is an error, since the shaper would be bypassed. See [qos.md](qos.md). `Interface "{upper}" has a shaper, but flow offload includes its lower device "{lower}". Offloaded traffic would bypass the shaper. Remove "{lower}" from flow-offload-devices, or set offload=no on pairs using "{upper}".` With `flow-offload-devices=auto`, the lower device is left out automatically, and this appears as an info finding.
- `flow-offload=hardware-if-available` with no capable device behaves as `software`, with an info finding.
- **W-FW-26:** `offload=yes` on any pair with `flow-offload=no` is a warning that it has no effect.
- **W-FW-27:** a hardware-offload flow bypasses the host stack, including shapers, so hardware offload on a shaped path is a warning. Exact behaviour per NIC is `(unverified)`.
- A flowtable device removed at runtime is re-added by the control plane on link-up. Mainline tracks hooks by name `(code: nf_tables_api.c)`, but the shipped kernel may not, so this must be tested.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| commit-confirm-timeout | A default rollback timer | `/commit confirm=` says how long, each time |
| Hardware offload flags by NIC vendor | Per-chip switch offload | Flintwall is x86_64 and generic. `flags offload` is the only control |
| IP accounting, traffic-flow export | Older accounting features | Not firewall settings. Flow export would belong in `/system` if added |

## Codes with no section of their own

Codes the checks raise that no object section above describes, in order. Each says what it is about; the object or setting is in the message the operator sees.

| Code | Kind | What it says |
|---|---|---|
| E-REF | error | A row refers to a zone or another row that does not exist, such as a NAT rule naming an unknown zone. |
| E-FW-63 | error | The firewall is not running yet, so this action cannot read or change its live state. |
| E-FW-64 | error | This firewall action needs a row to act on, such as a zone, alias, helper, timeout policy, NAT rule, entry or service, and none was named. |
| E-FW-65 | error | The firewall action names a zone pair that does not exist. |
| E-FW-66 | error | The firewall action names a service, helper or timeout policy that does not exist. |
| E-FW-67 | error | The firewall has nothing loaded yet, so there is no compiled ruleset to show. |
| E-FW-68 | error | Another NAT rule has the same name, and the connection table names rules, so purging would end its connections too; give the rules different names first. |
| E-FW-69 | error | A firewall url-import writes its result into a candidate configuration, so the action needs the name of a candidate. |
| E-FW-70 | error | The firewall action needs the candidate configuration, and the engine could not reach one from where it was run. |
| E-FW-71 | error | Refresh was asked of an alias that is not a URL alias, and only URL aliases can be refreshed. |
| E-FW-72 | error | The firewall action needs an address and was given none, or the value given is not an address. |
| E-FW-73 | error | The firewall action names an alias that does not exist in the running configuration. |
| E-FW-74 | error | Dynamic entries were added to an alias that is not a host or network alias, and only those two kinds take them. |
| E-FW-75 | error | The action names a built-in firewall list or set that does not exist, so there is nothing to act on. |
| E-FW-76 | error | A value given as a port is neither a single port number nor a range of ports. |
| E-FW-77 | error | A connection kill was given a filter it cannot match on, which would have ended every connection, so it was refused. |
| E-FW-78 | error | A value given for the firewall action is not an IP address or a prefix. |
| E-FW-79 | error | The protocol named in the request is not one the firewall knows, so it was refused. |
| E-FW-80 | error | A firewall trace is already running, and a second would remove the first one's table, so wait until it has ended. |
| E-FW-81 | error | A service already says its own protocols and ports, so proto and dport cannot be given alongside it. |
| E-FW-82 | error | The packet simulation needs src and dst to be IP addresses, and one of them is not. |
| E-FW-83 | error | The packet simulation was given a src and a dst of different address families, which cannot be one packet. |
| E-FW-84 | error | The packet simulation was given both dst-service and src-service, and only one of them can be used at a time. |
| E-FW-85 | error | The packet simulation needs proto, unless a service is given that says the protocol itself. |
| E-FW-86 | error | A service in the simulation says its own protocols, so proto cannot be given together with it. |
| E-FW-87 | error | A service in the simulation says its own ports, so give dport with src-service, or sport with dst-service. |
| E-FW-88 | error | The packet simulation names a service that does not exist in the running configuration. |
| E-FW-89 | error | The service named in the simulation has no protocol or port that a packet of the given address family could use. |
| E-FW-90 | error | The connection tracking helper type named in the request is not one that exists. |
| E-FW-91 | error | Module loading is sealed until the next boot, so the helper modules cannot be reloaded and the new parameters apply at the next boot. |
| E-FW-92 | error | A dynamic alias entry can only be removed by the owner that added it, so this removal was refused. |
| E-FW-93 | error | The address to remove from a dynamic alias has no entry there, so there is nothing to remove. |
| E-QOS-25 | error | A queue action was given a name that is an action on one row, but the call did not select a row to act on. |
| E-QOS-26 | error | A queue action was refused because the row is not carried out: it is disabled or the configuration refuses it. |
