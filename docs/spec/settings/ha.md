# High availability settings

A two-box active/passive pair. VRRP moves the virtual addresses, connection state sync moves the firewall state, and config sync keeps both boxes on the same committed configuration.

Format and column meanings are in [README.md](README.md). HA is M12. Every keepalived and conntrackd knob that's a line of config is `MVP`, as are the owner's answers to M12's audit (A-391 to A-398, D-78). What stays `Later` says why.

**Evidence.** Checked 2026-11-04, and again for M12's audit on 2026-11-06. Sources are listed at the end of this file. `(code)` means confirmed by reading source: mainline kernel, or conntrack-tools through a public mirror because upstream git refused automated fetches. `(unverified)` means no primary source was found. Design choices that are Flintwall's own are labelled **Proposal**, because the control plane's commit log, safe mode and addon bus are specified by this project and not by any external source.

## Decisions

### Daemon: use keepalived

**Recommendation: keepalived for the first release, VRRP subsystem only (`keepalived --vrrp`), with the control plane talking to it through three narrow interfaces: a generated config file, `vrrp_notify_fifo` and `track_file`.** A Go implementation can replace it later without changing any setting in this file.

| | keepalived | Small Go VRRP implementation |
|---|---|---|
| Alpine | `community`, 2.3.4-r2 on v3.24, 2.4.3-r0 on edge | Not a package. Part of the control plane |
| Size | 0.55 MiB installed. 5 packages and 1.6 MiB beyond `alpine-base`: `keepalived`, `keepalived-common`, `libmnl`, `libnftnl`, `libnl3` | Adds to the control plane binary (unverified size) |
| Maturity | Protocol, GARP and unsolicited NA, sync groups, trackers and unicast all exist and are documented | All of it must be written and tested here. Search found Go VRRP modules, one listing last updated four years ago. No maintained one was confirmed (unverified) |
| Scheduling | `vrrp_rt_priority` and automatic realtime escalation when timers run late | A garbage-collected runtime sharing a process with the control plane. Whether it holds sub-second adverts under load is (unverified) |
| Memory safety | Root C that parses packets from the network | Go, which matches the choice of go-l2tp in `interfaces-vpn-ppp.md` |
| Known CVEs | 7 NVD records name keepalived itself: CVE-2011-1784, CVE-2018-19044, -19045, -19046 (local temp files and pid files), CVE-2018-19115 (HTTP checker), CVE-2021-44225 (D-Bus), CVE-2024-41184 (`vrrp_ipsets` config parser, and the record itself doubts it is a vulnerability). From their descriptions, none is in VRRP packet parsing. Keyword search only, so a low bound | None yet, because none exists |
| Failure mode of a bug | Well-trodden code paths | Both boxes active, or neither, found first by the first user with a pair |

Why keepalived wins for now: a wrong election takes down the whole network, and this project would be the only tester of its own implementation. What keeps the risk acceptable:

- The checker, BFD, D-Bus and SNMP subsystems are not run. `--vrrp` starts only the VRRP subsystem.
- No operator or generated scripts. Notify goes through a FIFO and tracking through a file, so `script_user` and shell execution never arise.
- Generated firewall input rules accept protocol 112 only from the peer on VRRP interfaces. They appear in the commit preview. keepalived itself writes no rules; see below.
- Revisit Go after the first release if keepalived is the only root C parser left on the data path.

**The build (D-78).** keepalived is built by the project, as BIRD is, from Alpine's newest recipe at the newest upstream release, with `--disable-nftables --disable-iptables --disable-lvs` and no SNMP. keepalived.conf(5) says that with VMACs or `no_accept`, and neither `vrrp_nftables` nor `vrrp_iptables` set, "keepalived will use nftables if it is available", creating its own table at priority -1. Built without either, it can't write a rule whatever its config says, which is fail closed rather than relying on the generator, and virtual MACs become possible (A-10). The generator still never writes `no_accept` or `vrrp_strict`, and status reports any foreign nftables table. `community` is supported only "until next stable release", so building it ourselves also frees it from Alpine's release cycle. conntrack-tools is in `main`, 1.4.9-r0 on both v3.24 and edge, 0.42 MiB.

**Packaging.** Both daemons ship in the base image, about 2.2 MiB in total, with no process running while `disabled=yes`. Delivering them as an optional component like `/container` is possible if that size matters. (Proposal.)

**Protocol notes.** RFC 9568 obsoletes RFC 5798. VRRPv3 has no authentication, requires TTL or hop limit 255, uses `224.0.0.18` and `ff02::12`, protocol 112, and treats IPv4 and IPv6 virtual routers as independent instances. Its text defines multicast only, so unicast is a keepalived extension. keepalived defaults to version 2, so Flintwall generates `version 3` explicitly.

### Connection state sync: conntrackd in FTFW mode over UDP on a dedicated link

**Cost and a limit, from the [memory spike](../../../test/spikes/memory/README.md).** conntrackd costs 165 MiB on the active box and 148 MiB on the standby at 262,144 entries, about 660 B per entry. Unpatched, it aborts when `nf_conntrack_timestamp=1`, with an assertion in `nfct_copy` and nothing in its log, so the image carries [our library patch](../../../image/patches/README.md) (A-84), and the supervisor reports conntrackd exiting either way. **Connection timestamps and counters don't sync,** so after a failover `age` starts again from the commit, and bytes and packets from zero. M12 rechecks it.

| Mode | Behaviour (conntrack-tools manual) | Verdict |
|---|---|---|
| FTFW | Reliable. Tracks messages and recovers from loss, reordering and corruption. "The preferred choice is FT-FW over UDP, or multicast alternatively" | **Default** |
| ALARM | Periodically resends flow state. "consumes a lot of bandwidth", but resolves sync problems quickly | `Later`. For a lossy link with bandwidth to spare |
| NOTRACK | Best effort, no recovery. Only reliable with TCP, which the manual discourages because of latency | `Later`. Not recommended |

**Naming trap.** conntrackd's `NOTRACK` is a replication protocol. It has nothing to do with nftables `notrack` or a stateless zone pair. Flintwall's UI spells the setting `sync-mode=notrack-replication`.

**Dedicated link.** The manual says "The use of a dedicated link is mandatory for security reasons", since state information could otherwise be intercepted. Use a direct cable with its own interface and addresses. Up to four redundant links are supported without bonding, one active at a time. Do not track this link for VRRP: when the peer powers off, a direct cable loses carrier, so tracking it would fault the surviving box too. That is a commit error below.

**Takeover sequence.** The control plane reads `vrrp_notify_fifo` and runs what the upstream `primary-backup.sh` runs:

| Transition | Commands |
|---|---|
| To MASTER | `conntrackd -c` (commit external cache to kernel), `-c expect` with `expectation-sync`, `-f` (flush caches), `-R` (resync internal cache from kernel), `-B` (bulk send to peer) |
| To BACKUP | `-t` (shorten kernel timers to clear zombie entries), `-n` (request resync from the new master) |
| To FAULT | `-t` |

Giving up the role is ordered too: the `active-only` list stops first, then the gate closes, keepalived removes the VIPs, then `conntrackd -t`. See [What runs on the standby](#what-runs-on-the-standby).

**Takeover race.** keepalived adds the VIP before the FIFO event reaches the control plane, so packets can arrive before `conntrackd -c` finishes. `loose-tcp-tracking` defaults to `yes` in `/firewall/conntrack`, so a mid-flow TCP packet in that gap would be picked up as a new connection and could get a fresh NAT mapping. `takeover-gate`, a flag element in `table inet flintwall`, makes forward drop `ct state new` until the commit returns. It stays closed on a standby. It's the `takeover-gate` implicit row in `firewall.md`, turned off with `/system/ha` `takeover-gate=no`. `disable-external-cache=yes` is the alternative, since the manual says it removes the need to commit at failover, at a CPU and kernel-slot cost on the backup.

### What survives failover

Wire format and behaviour below are `(code)` from conntrack-tools `include/network.h`, `src/build.c`, `src/netlink.c`, `src/filter.c` and `src/cache-ct.c`, and kernel `nf_nat_masquerade.c`, `nf_flow_table_core.c` and `nft_flow_offload.c`. **None of it has been tested on a real pair yet.** The acceptance test for this feature is to run each row.

| State | Survives? | Why, and what is needed |
|---|---|---|
| Forwarded TCP, UDP, ICMP, SCTP, DCCP flows, no NAT | Yes | Tuple, status, protocol state and timeout are replicated |
| IPv4 source NAT or dest NAT to a VIP | Yes | `NTA_SNAT_IPV4`, `NTA_DNAT_IPV4` and the NAT ports are replicated, and the mapped address moves with the VIP |
| IPv4 NAT to a box's own real address | No | The mapped address does not exist on the other box. Commit error below |
| `masquerade` | **No, treat as lost** | `inet_select_addr()` picks the interface's primary address, which is the real address and not the VIP. Entries are also purged when the device goes down or the address is removed. Use `action=source-nat to-addresses=<VIP>`. Commit error below |
| NAT66 flows | No | The wire format has IPv4 NAT attributes only. The commit preview says so for a NAT66 row on a pair (W-HA-7) |
| NPTv6 flows | Probably (unverified) | NPTv6's mapping is stateless, so a flow's new packets map the same way on the new active. Whether the committed entry is rebuilt cleanly is tested in T-HA-1. The new active builds its proxy NDP entries from the committed table at takeover |
| Plain routed IPv6 flows | Yes | As IPv4 |
| Connection marks and labels | Yes | `NTA_MARK`, `NTA_LABELS` |
| NAT sequence adjustment, helper name | Yes | `NTA_NAT_SEQ_ADJ`, `NTA_HELPER_NAME` |
| Expectations (FTP, SIP data channels) | Yes, with `expectation-sync`, `auto` by default | Off by default in conntrackd, so generated for the helpers in use. Needs kernel 3.5+ |
| TCP window tracking | Relaxed | With `TCPWindowTracking` off, the default, recovered entries get `IP_CT_TCP_FLAG_BE_LIBERAL`. So the new active does not check windows on recovered flows |
| Conntrack zones | No | No zone attribute in the wire format. Flintwall firewall zones are not conntrack zones, so this bites only if a rule sets `ct zone` |
| Offloaded flows | **Probably, as classic-path flows (unverified)** | The flowtable entry itself is not replicated. The flow's conntrack entry was replicated from its first packets on the classic path. On the new active, packets miss the empty flowtable, match the committed entry, and can be offloaded again by `flow add`. No primary source addresses conntrackd with flowtable offload |
| Offload accuracy | Degraded (unverified) | An offloaded flow stops refreshing state: the kernel sets a one-day timeout, and TCP FIN and RST still reach the classic path. The replica's timeout is therefore stale. With `CommitTimeout` unset, conntrackd derives the timeout from the age of the last update. Set `commit-timeout` to bound how long dead UDP flows linger |
| Hardware offload (`flow-offload=hardware-if-available`) | Unknown (unverified) | No source covers it with conntrackd. The same reasoning as software offload may apply, but flows in hardware are further from conntrack. Test before claiming it |
| Stateless zone pairs | Nothing to lose | `notrack` traffic has no conntrack entry, so nothing replicates and nothing is needed. It forwards as soon as the VIP and routes are in place |
| Connections to the box itself (SSH, web, API, DNS over TCP, BGP) | No | Kernel sockets do not move. conntrackd filters the box's own addresses for this reason |
| Web UI sessions, and API sessions started from the CLI | No (A-1564) | A web session lives in the core's memory, with only its token's hash, and a core restart or a failover ends it. The login page says "your session ended: the box restarted or failed over", and the user logs in again, as an SSH session ends. Replicating them is `Later`, after the secret channel's design, because a session token is a secret |
| PPPoE, L2TP, WireGuard sessions | No | See below |
| BGP session in active-only mode | No | See below |
| DHCP server leases | Replicated as runtime state (A-393) | Kea's memfile is per box. The control plane reads every lease through Kea's lease commands and writes them into the new active's Kea with `lease4-add` and `lease6-add` as it starts, before anything else is asked of it (A-421, A-651), and installs the delegations' routes from them. Kea answers from the moment its socket does, so a client asking in those milliseconds is covered by Kea's own conflict checks. Kea's own HA hook is `Later` |
| Alias entries added by rules | Yes, as runtime state (A-398) | With their remaining timeouts, over the runtime stream at `runtime-rate` at most. Status says how far behind it is |
| Rate-limit and meter state | No | Start again on the new active (A-398) |
| A DHCP client WAN's lease | Asked for again at once (A-394) | Its identity is shared, and its lease replicates, so the new active asks for the same address and prefix |
| CAKE and queue state, DNS cache, NTP state | No | Rebuilt on the new active. Harmless |

### Config sync

**Proposal.** The commit log replicates in one direction, as a log, over mutual TLS on the sync link.

**Two trees, one effective config.**

- The **shared tree** is replicated. Its commits form the replicated log, each with a sequence number, a parent hash, an epoch and per-object revisions.
- The **node overlay** is never replicated. Each box keeps its own overlay and its own local commit log.
- Effective config is shared plus overlay. A schema annotation on every field declares `scope: shared` or `scope: node`, and the build fails on a field with no annotation. So a new field cannot leak by default.
- A hash of the canonical shared tree is compared across the pair, which gives drift detection (`config-in-sync` in status).

**Node-scoped fields, excluded from replication:**

| Field | Why |
|---|---|
| `/system/identity` name | Each box has its own |
| `/system/ha` `config-role`, `/system/ha/vrrp` `priority`, `unicast-source`, `unicast-peer` | The roles differ by definition |
| `/system/ha/sync` `local-address`, `peer-address` | Mirror images |
| Hardware binding of `/interface/ethernet` (the interface mapping) | Shared config says `wan`. The overlay says which NIC on this box is `wan`. A validation error if a shared interface has no binding |
| `/ip/address` rows flagged node-scoped | Real addresses and management addresses |
| `/system/service` listen addresses | Management address per box |
| `/system/certificate` node certificate and key, the pair certificate, SSH host keys | Identity |
| `/routing/bird` `router-id` and `hostname`, `/routing/bgp/instance` and `/routing/ospf/instance` `router-id`, `/routing/bgp/peer` and `/routing/bgp/template` `local-address`, `/routing/rpki` `local-address`, `/routing/bfd` `neighbor-local-address` | Always node-scoped, as scope is a schema property. Each box is its own router to its neighbours, with its own id and source address: two OSPF routers with one id break the area, and a dual-session BGP pair's boxes each peer from their real address. An unset `local-address` is `auto` on each box, which is that box's own. Active-only BGP checks that both overlays hold the same `router-id` (not built yet) |
| `/ip/dhcp-client` and `/ipv6/dhcp-client` identity: client id, DUID, IAIDs | **Shared**, not node-scoped (A-394), so both boxes are one client to the ISP |
| Clock source overrides, console settings | Hardware-specific |

Everything else is shared: zones, rules, NAT, VIPs, routes, users, and **secrets including the WireGuard private key**, which is why the channel must be encrypted and pinned. Secrets travel inside the pair's mutual TLS, and the receiver re-encrypts each under its own master key (D-14), so no pair key is at rest. Each object type's scope is reviewed (M12-1): a test fails on an object type nobody has said is shared, node or never, so a new one can't leak by default. Node object types stay on their box whole: `/interface/ethernet` (the hardware binding), `/ip/address` (real addresses, as VIPs are `/system/ha/vrrp`'s), the box's certificates, master key and disks, `/system/service/ssh` (management on each box's own address) and backups. M11's routing objects were reviewed on merging into M12: their policy is shared (`/routing/filter`, the prefix, community and AS path lists, BGP instances, templates, peers and TCP-AO keys, OSPF instances, areas, interfaces and keys, BFD blocks, RPKI caches and static ROAs, and `/routing/bird`), with the router ids and source addresses above node-scoped, and BIRD's live views (`/routing/bgp/session` and its history, `/routing/ospf/neighbor`, `/routing/bfd/session`) never replicate. A singleton whose only fields set are node-scoped, such as `/routing/bird` with just a `router-id`, isn't in the shared tree at all, so its overlay is the whole row. The identity allocator's numbers (marks, table ids, zone numbers) are shared state, allocated on the primary and carried in the commit record, as replicated connection marks must mean the same on both boxes.

**Replication.**

1. Only the box with `config-role=primary` accepts shared commits. A commit on the secondary is refused with a pointer to the primary. Node-overlay commits work on either box.
2. `config-role` is separate from VRRP role. The config primary may be the forwarding standby for a while, and a commit there gets a warning, because safe mode there tests nothing on the forwarding path.
3. On confirmation, the primary streams the commit to the secondary.
4. The secondary validates against its own overlay, applies it atomically, runs it with its own short safe-mode timer, then acks. The timer is cancelled by the primary's confirmation over the sync link. So a commit that cuts the box off from its peer reverts itself.
5. If validation fails, the secondary stays on its last good sequence, reports `sync-blocked`, and refuses later commits until fixed. It never skips a commit.
6. If the secondary is down, the primary commits with a warning and queues. On reconnect the log replays. If the log has been pruned past that point, a full snapshot of the shared tree is sent.

**Safe mode and rollback across a pair.**

| Case | Behaviour |
|---|---|
| Commit in safe mode, then auto-revert | **Nothing replicates until confirmation**, so the standby never saw it. The standby is the last known good config, and this is deliberate |
| Primary dies or reboots during the safe-mode window | Standby takes over on the last confirmed config. The unconfirmed commit is lost, as safe mode already promises |
| Bad commit breaks forwarding and a tracked check fails during the window | Failover to the standby. The pair then runs the old config while the primary reverts. With `preempt=yes` it may return when healthy |
| Failover happens during the window | Operator sees the old config on the new active. Warned at commit time |
| Confirmed rollback | A new forward commit that restores the old content, replicated like any other. The standby's log is never rewound |
| Standby's local safe-mode timer fires | Standby reverts that commit, reports `sync-blocked`, primary keeps it. The operator must fix or revert it |
| Node-overlay commit | Local only. Safe mode is local only |

**Promotion and fencing.** With two nodes there is no quorum, so promotion is manual: the `promote-config` action on the secondary bumps the epoch. A returning old primary with a lower epoch cannot push. If it holds commits the new primary lacks, it reports `diverged`, keeps them as an exportable branch, and resyncs from the new primary. Commits are never merged automatically.

**Addon-managed runtime state.** Runtime state is not config, so it does not go in the commit log, and a rollback does not touch it. An addon manifest declares one of three policies per object class:

| Policy | Meaning |
|---|---|
| `replicate` | Goes over a second, best-effort stream on the sync channel. Per-object revision, last write wins by (epoch, revision), tombstones for deletes. A tombstone the peer sent is kept 10 minutes; each side holds at most 1,048,576 entries and queues at most 524,288 to send, and what does not fit is counted in `runtime-state-lag` (A-2050) |
| `rederive` | Not replicated. The addon rebuilds it from its own authority on takeover |
| `local` | Never leaves this box |

**Worked example: an addon's live WireGuard peer.**

- The addon adds the peer through wgctrl on the active box. It is not a commit.
- The peer's public key, allowed IPs and preshared key are `replicate`. The standby addon installs them on its WireGuard interface, which is held down. `(code)` `wg_stop()` clears handshakes and keypairs but keeps peers, so a held-down interface can hold them.
- The learned endpoint may replicate at a low rate, as a hint, so the new active can initiate.
- Session keys cannot replicate. wgctrl exposes none, and the handshake must happen again anyway.
- Last-handshake and counters are not replicated.
- **Revocation lag is a security issue.** A peer deleted on the active and then lost before replication would be valid on the new active. So deletes wait for the standby's ack, up to a timeout, and the addon must reconcile with its authority on every takeover before traffic is considered settled. The operator accepts a small window if the standby is unreachable when the delete happens.
- A config rollback that removes the parent interface drops its runtime peers on both boxes and raises an event to the addon.
- The standby addon runs passive. It opens no external connections until the role event, unless its manifest says otherwise.

### PPPoE, L2TP, BGP and WireGuard: what the operator has to accept

**PPPoE on an HA pair is best-effort, by decision (D-30).** It's supported, with the limits below stated plainly. HA is at its strongest with static or routed WANs.

The general rule: **a VIP needs a shared L2 segment and state a second box can adopt. These protocols have neither, so they are listed in `active-only`.** The control plane starts them on MASTER and stops them on BACKUP or FAULT. Their config exists on both boxes, and this is runtime state, not a commit.

**PPPoE WAN.** RFC 2516: the session ID "defines a PPP session along with the Ethernet SOURCE_ADDR and DESTINATION_ADDR", so the session belongs to one MAC. LCP and IPCP state live in pppd on the old active.

| Step | What happens |
|---|---|
| Clean failover | The old active's pppd stops and sends PADT, as `/interface/pppoe-client` `disabled` does |
| Crash | No PADT. The RFC notes that the access concentrator may not notice a host that vanished and recommends AC echo checks, but sets no limit. The ISP may hold the old session and refuse a second one until it times out, possibly for minutes (unverified, ISP-specific) |
| Takeover | The new active runs full discovery, LCP, authentication and IPCP. Duration depends on the ISP |
| Address | Dynamic: probably a new public IP. Static: same IP |
| Flows through it | With a new IP, all NATted flows die, because their mapping names the old address. With a static IP and `source-nat` to it, committed entries may survive if the remote ends tolerate the gap (unverified). `masquerade` flows are lost either way |

**The operator accepts:** a WAN outage on every failover in both directions, measured in seconds to minutes and set by the ISP. Failback causes a second outage, hence the warning below recommending `preempt=no`. A physical split of the WAN segment is also needed, typically a switch between the modem and both boxes. Some ISPs lock the session to the first MAC seen (unverified), and for those the WAN MAC needs cloning in the overlay on both boxes, with only the active's port up.

**WAN health on a PPPoE pair.** The standby has no PPP interface, so it cannot probe through it. A check bound to that interface would read `down` for ever. The check is treated as `not-applicable` on the standby and assumed good. So an ISP outage fails over, re-dials, and fails again. `failover-hold-down` stops the pair bouncing. Probing the access concentrator from the standby with PADI is `Later` (unverified).

**L2TP client.** RFC 2661: tunnels and sessions are "named by identifiers that have local significance only", and the control connection carries Ns and Nr sequence state. go-l2tp holds that state in one process. It does not move. The new active builds a new tunnel and session, then PPP inside it re-authenticates. The LNS only notices the old tunnel when its Hello fails ("the tunnel is declared down and is reset"). The source address can be a VIP if the underlay is an Ethernet WAN. **The operator accepts:** the same outage class as PPPoE, a possible new inner address, and the risk that the LNS refuses a second session for the same user until the old one expires.

**BGP.** A BGP session is a kernel TCP socket plus BIRD state. It cannot move. Two modes:

| | Dual-session (**default**, A-397) | Active-only, for peers over an `active-only` WAN |
|---|---|---|
| How | Each box has its own session from its own real address and its own `router-id` (node-scoped). Both stay up. BIRD's channel `next hop address` is set to the VIP, so the peer forwards to whichever box holds it | One session, sourced from the VIP, BIRD protocol enabled only on the active. Same `router-id` on both |
| Failover | No BGP event at all. Routes are already in the new active's kernel | Session drops and rebuilds |
| Convergence | VRRP time only | Bad by default. RFC 4271 says a new connection colliding with an Established one is closed, so the new active is refused until the peer's hold timer expires. BIRD's default hold time is 240 s, the Flintwall design default is 180 s. BFD on the peer shortens this |
| With graceful restart | Not needed | RFC 4724: "the previous TCP session MUST be closed, and the new one retained", and the peer keeps routes as stale. Needs the peer to support it. The new active does not hold the old RIB, so the F bit should be clear (unverified how BIRD handles this across boxes) |
| Needs from the peer | Two neighbours configured, and acceptance of a third-party next hop on the shared subnet | One neighbour |
| Cannot be used when | BGP runs over PPP, or the ISP allows only one neighbour | - |

**The operator accepts:** in active-only mode, up to the hold time of black-holed inbound traffic, plus full route relearn. In dual-session mode, two neighbours at the peer. BIRD itself keeps running on both boxes in both modes.

**WireGuard.** Three requirements, each `(code)` from `drivers/net/wireguard/`:

| Requirement | Evidence | Handling |
|---|---|---|
| **The same private key on both boxes**, so peers see one identity | A peer has one public key | Key is in the shared tree, sent inside the pair's TLS and stored under each box's own master key |
| **The standby must be silent** | The WireGuard paper: the endpoint is updated from any authenticated packet. A standby that handshakes from its real address would roam every peer to itself, stealing the session from the active | The interface is `active-only`, held admin-down on the standby with the same mechanism as `disabled` in `/interface/wireguard`. It keeps its peers, sends nothing, and holds no socket (`wg_stop`) |
| **The VIP as the source address** | WireGuard has no bind address setting. It listens on all addresses, and `send4` and `send6` use a cached `endpoint.src` taken from the destination of the last packet from that peer, falling back to a route lookup. If the cached source stops being local it is cleared | Replies to a peer use the VIP automatically once a peer has written to it. **For initiating, the route to the peer must carry `pref-src=<VIP>`** (`RTA_PREFSRC`, `/ip/route` or `/ipv6/route`). The kernel only accepts a local `pref-src`, so that route is installed by the control plane after the VIP appears |

**WireGuard failover timing.** From the WireGuard paper and `wg_open()`:

- Session keys do not transfer, so a new handshake is always needed.
- On interface up, the new active sends a keepalive to every peer with `persistent-keepalive` set, which triggers a handshake at once if it has an endpoint.
- A peer that keeps sending notices after Keepalive-Timeout + Rekey-Timeout, which is 10 + 5 = **15 s**, then retries every 5 s for up to Rekey-Attempt-Time, 90 s.
- A road-warrior peer whose endpoint was only learned, not configured, cannot be reached by the new active until it writes first, unless the endpoint hint was replicated.

**The clock matters.** A responder discards a handshake whose TAI64N timestamp is not greater than the greatest it has seen from that public key. Both boxes share the key, so a peer compares the new active's clock against the old active's. If the new active's clock is behind, its initiations are silently dropped until its clock passes the last one used. If a box ever ran with a clock far ahead, every peer stays poisoned until real time catches up. The peer can still initiate towards us, since that compares the peer's clock. So `clock-skew` in status is a warning above 1 s and a blocker for planned failover above 10 s. (Thresholds are a proposal.)

**WireGuard over a PPPoE WAN.** No VIP exists. The source is the PPP address and it may change. Peers with a static `Endpoint` must re-resolve DNS, which the kernel does not do by itself. **The operator accepts:** the WAN outage, plus the 15 s and more above, and a need for dynamic DNS where the address is dynamic.

**Stateless tunnels.** GRE, IPIP, SIT and VXLAN with `local=<VIP>` hold no session, so they resume when the VIP moves. They need the same care over `local` being valid on the standby, which is (unverified) for each type.

**Other per-box WAN.** A DHCP client WAN is `active-only` too, and no VIP is possible where the ISP gives one address. Its client id, DUID and IAIDs are shared scope, so both boxes are one client to the ISP, and its lease (address, prefix, server id, lifetimes) replicates as runtime state, so the new active asks for the same address and prefix at once (A-394): DHCPv6 Rebind with the replicated IA_NA and IA_PD, or Confirm when it holds no prefix, and DHCPv4 INIT-REBOOT with the replicated address. The lease travels as dhcpcd's own lease file, dated when the lease began, which dhcpcd reads as it starts and chooses from (A-652). Which of these each ISP honours is (unverified). The WAN MAC can be cloned in the overlay, as for PPPoE.

**LAN services must not answer from the standby.** Two DHCP servers or two RA senders on one segment is a fault that only appears once HA is on. So `/ip/dhcp-server` and `/ipv6/nd` rows on a VIP interface are `active-only`, and they must advertise the VIP as gateway. For IPv6, RAs come from the VIP's link-local address, through `ra-src-address` (`AdvRASrcAddress`), as RFC 9568 6.4.3 requires and radvd.conf(5) suggests for VRRP, so hosts' default router moves with the VIP (E-HA-7). On an interface with a VIP, radvd's `RemoveAdvOnExit`, `RemoveRoute` and `DeprecatePrefix` are generated off, so stopping it on the old active doesn't withdraw the router from every host. The DHCP server's leases replicate, and are written into Kea before it starts on the new active (A-393). Unbound must be able to answer on a VIP that appears after it starts, for which `ip-freebind` exists. That it is sufficient is (unverified).

### Rollback, updates and split-brain

**Config rollback** is covered above: always a forward commit.

**Update procedure, standby first.** The action is `/system/ha update-pair` (A-396), or the same steps by hand. It runs on the active box, which updates its standby first and itself last (A-654). It fetches and verifies the image once and sends it to the peer over the pair's channel, where it's verified again. Status shows the commit freeze and who started it, and `abort-update` lifts it and stops before the next step. If the second box fails its own health check after its update, its boot environment reverts as on any box, and the pair is left on mixed versions with the warning alarm `ha-mixed-versions`, raised from the peer's heartbeat whenever the two boxes run different releases and no `update-pair` is running. `update-pair` makes no offer to roll the first box back: its result says which box to revert. "Rolled back" is written only when the peer's heartbeat shows the old release with its update idle, and "done" only when this box's own trial has committed; until then `update-state` says what it waits for.

1. Precheck. Both healthy, `replication-lag=0`, no unconfirmed commit, `clock-skew` within limit. Commits are frozen for the duration.
2. Update the standby and reboot it. It must come up without preempting, since `preempt-delay` or `preempt=no` is respected and its initial state is never MASTER.
3. Wait for `conntrackd -n` resync. Check state-sync counters. Schema check: a newer box accepts older commits by migrating them forward. An older box must refuse a newer schema.
4. `failover`. The new version is now active. **PPPoE and L2TP re-dial, and active-only BGP rebuilds, at this step.** Plan it as an outage.
5. Soak, default 15 minutes. If health fails, fail back, then roll the updated box back to the previous release.
6. Update the old active. Failback is optional, and with PPPoE it costs a second outage.

During step 4 onward, the two boxes run different versions. VRRP is a stable protocol. conntrackd has a protocol version field (`CONNTRACKD_PROTOCOL_VERSION`, currently 1, `(code)`), and behaviour on mismatch is (unverified). If a release changes conntrack-tools across an incompatible version, the release notes must say that state is not preserved across that update. A release rollback runs the same procedure in reverse.

**Split-brain.** Two nodes cannot have quorum, so split-brain cannot be prevented, only made rare and made visible.

| Situation | What happens |
|---|---|
| Both boxes see each other on any VRRP segment | RFC 9568: an Active that hears a higher priority steps down. On equal priority, the higher primary address wins. Heals by itself |
| A shared segment partitions but others do not | Instances disagree. The sync group is meant to keep them together, but keepalived.conf(5) warns that instances in differing states can cause constant re-elections, so this can churn. Behaviour under partition is (unverified). Reported as `split-brain-suspected` |
| All shared segments partition | Both go MASTER. Duplicate VIP on each side of the partition. **Both dial PPPoE**, and the ISP keeps one or neither. State sync may still run, and both commit flows they do not own |
| Sync link down, VRRP fine | No failover. State and config replication stop, and status alarms `sync-link-down`. A takeover now loses recent state. Do not fail over on this signal |
| Both boxes down in sync-group FAULT | Avoided: `/routing/check` failures use relative health, see `track-check` |
| Link returns | The lower priority yields. Its old connections have diverged, so `conntrackd -t` and `-n` run. Some flows will break |

**Reducing it (A-391).** VRRP on at least two segments, and a direct sync cable that is not tracked. The sync channel is a second heartbeat: when both boxes say they're active for longer than `split-brain-hold`, `split-brain-action=fault-lower` faults the lower-priority box through `track_file`, with an alarm, and lifts the hold by itself once the other box has been the only active one for `split-brain-settle`. An optional `witness` check on a third host means a box that can reach neither peer nor witness goes to FAULT by itself. Config during a split: the secondary still refuses commits, so config cannot diverge without an explicit `promote-config`. While both boxes are active, each has run the whole takeover, so both run the DHCP servers and the active-only WAN clients, each handing out from the same pools without the other's leases (a server takes the peer's leases as it starts, not while it runs), and router advertisements leave both from the same link-local virtual address, which hosts take as one router; the box's own WAN lease from the peer is refused while its own client runs. This is the recorded design, and `split-brain-action=fault-lower` ends it by faulting the lower box. The role history says a split once, when it starts.

**The survivor announces itself (A-1665).** When the lower box leaves the active role because of the split, the box that stays active changes nothing as far as keepalived knows, so it would say nothing, and a host whose neighbour entry for a VIP came from the lower box would have no path until that entry timed out. The control plane therefore sends, once, a gratuitous ARP for each IPv4 VIP and an unsolicited neighbour advertisement (router and override set) for each IPv6 one, three times 250 ms apart, when the active sees the peer reachable and not active after it was active or not heard from. A box that has been active for under 10 s, and a pair where nothing changed, send nothing. `takeover-steps` shows `announce-vips` when it ran. Where the sync channel is also cut (the witness case) the active cannot know until it returns, so the hosts wait for that.

### The failsafe state (A-3948)

When the core is in its failsafe state (a revert that failed, or a boot whose restore failed), its firewall forwards nothing and takes in no VRRP advert, so a box left in VRRP would take the virtual addresses from the healthy one, or keep them as master, and draw traffic it drops. For as long as the `failsafe` alarm stands, every instance is faulted through the track file (its own bit, shown as `failsafe` in `failover-held` and the `ha-held` alarm), written as the failsafe loads and read again from the alarm on each poll, so a core restarted while the alarm stands faults them too. While it stands, the give-up's steps that would change the config or the table (the takeover gate, the active-only rows, the graceful shutdown) wait; the commit that leaves the state lets go of the fault, and the poll then runs what the role needs. The routing daemon is stopped in the same state: see [routing.md](routing.md#the-failsafe-state) (A-4061).

## What runs on the standby

One table for every object with a service or a session (audit, A-393 to A-397). `active-only` objects are listed in `/system/ha` `active-only`, and the control plane starts them on taking over and stops them on giving up. Passive objects run on both boxes and change behaviour by role. The rest run on both boxes as they are.

| Object | On the standby | Why |
|---|---|---|
| `/interface/pppoe-client`, `/interface/l2tp-client` | `active-only` | One session per MAC or user. A standby that dialled would take the session |
| `/interface/wireguard` | `active-only`, held admin-down with its peers kept | A standby that handshakes roams every peer to itself |
| `/ip/dhcp-client`, `/ipv6/dhcp-client` | `active-only`, one shared identity (A-394) | The lease and delegation are bound to the client's identity, which both boxes share, so the new active asks for the same address and prefix |
| `/ip/dhcp-server`, `/ipv6/dhcp-server` | `active-only`, with leases replicated (A-393) | Two servers on one segment hand out the same addresses twice |
| `/ipv6/nd` on an interface with a VIP | `active-only`, from the VIP's link-local, with no final advert | Two RA senders on one segment, and a final advert from the old active would withdraw the router just as the new active takes over |
| `/ip/mdns-relay` | `active-only` | Two relays reflect each packet twice |
| `/routing/bgp/peer` over an `active-only` WAN | `active-only` | Only the active box holds the WAN (A-397). Its instance's `ha-router-id` is its router id on whichever box is active, so the neighbour sees one BGP identifier across a failover; unset, each box's own, which W-HA-9 reports (A-659) |
| `/routing/bgp/peer` otherwise | Runs, dual-session, next hop the VIP | No BGP event at failover (A-397). W-HA-8 asks for the VIP. A planned failover first drains the active-only peers: GRACEFUL_SHUTDOWN on every eBGP announcement for `graceful-shutdown-wait` (A-359), applied with `configure`, never a restart of BIRD, and none when no active-only peer is enabled (A-658). The track file fails only after the wait and the give-up, so the VIPs and the drained sessions stay for the wait (A-2650) |
| OSPF | Runs, as a stub router (RFC 6987) with every interface at cost 65535 while standby | Neighbours prefer the active, and keep a path through the standby (A-397). The cost covers stub links, such as a passive LAN both boxes are on, which a stub router alone leaves at their cost (A-657). BIRD reads the role as it generates, so a box that boots as standby is a stub router from its first config, and a role change is a `configure` |
| `/container` | Per container, `active-only` when listed | Covered by M13's audit |
| DNS resolver, NTP, SNMP, SSH, the API | Run | Each answers on its own addresses, and on a VIP while it's there |
| Addons | `ddns` and `port-mapping` follow the role (A-3650): `ddns` sends nothing and shows `standby`; `port-mapping` serves the protocols but makes no mapping, so no port map entry, and answers a mapping with a network failure. Both start publishing on becoming the active box (`ddns` sends its addresses once, `port-mapping` starts a new epoch so devices map again). `vpn-manager` follows it too (A-3972): the active box holds the provider connection, and a standby withdraws its tunnel's peer, addresses, resolvers and forwarded port and asks the provider for nothing, since a provider caps the connections a subscriber has across its devices, and shows `standby`; it connects afresh on becoming active. Before the role is heard none of the three starts or lets go of anything, so a restart on the active box keeps what it holds (A-4040). Any other addon is passive unless its manifest says otherwise | The dynamic DNS addon on the standby would publish the wrong box's address, and a device would be told a mapping exists that nothing forwards to |
| `/ip/route` or `/ipv6/route` with `ha-role` | Installed on that role only | Role-bound routes, such as a standby's default route via a LAN VIP and WireGuard's `pref-src` |

**Order on taking over:** the VIPs (keepalived), `conntrackd -c` and `-c expect`, `-f`, `-R`, `-B`, the gate opened, role-bound routes, then the `active-only` list. **Order on giving up:** the `active-only` list stopped first, so radvd and the DHCP servers go quietly while the VIPs are still there, role-bound routes removed, the gate closed, keepalived removes the VIPs, then `conntrackd -t` and `-n`.

**The standby's own traffic.** With a PPPoE or DHCP WAN in `active-only`, the standby has no WAN. A `/ip/route` or `/ipv6/route` with `ha-role=standby` and a LAN VIP as gateway gives it one: the active forwards and NATs it like any LAN host, through its ordinary rules. The sync link stays dedicated.

## /system/ha

The pair as a whole. One row per box.

**Backend:** the Go control plane. It generates `keepalived.conf` and `conntrackd.conf` and supervises both daemons. keepalived is built by the project with `--disable-nftables --disable-iptables --disable-lvs` and no SNMP (D-78), so it can't write a firewall rule whatever its config says.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| disabled | yes, no | yes | enable | Starts `keepalived --vrrp`, `conntrackd -d`, the replicator | MVP | restart | Off means no HA process at all Changing it needs what a root key needs: a group that holds every permission, never an API token, and the current password from a web session or its terminal (schema guard `login`, A-3990). |
| config-role | primary, secondary | none | config sync role | Control plane | MVP | yes | Node-scoped. Required when enabled (E-HA-1). Changed through `promote-config` Changing it needs what a root key needs: a group that holds every permission, never an API token, and the current password from a web session or its terminal (schema guard `login`, A-3990). |
| peer-certificate | string, a SHA-256 fingerprint in hex | none | pair key | Control plane, TLS 1.3 pinning | MVP | yes | Node-scoped. Set by `pair`, after an operator confirms fingerprints on both boxes Changing it needs what a root key needs: a group that holds every permission, never an API token, and the current password from a web session or its terminal (schema guard `login`, A-3990). |
| active-only | list of `<path>:<name>`, from `/interface/pppoe-client`, `/interface/l2tp-client`, `/interface/wireguard`, `/ip/dhcp-client`, `/ipv6/dhcp-client`, `/ip/dhcp-server`, `/ipv6/dhcp-server`, `/ipv6/nd`, `/ip/mdns-relay`, `/routing/bgp/peer`, `/container` | empty | - | Control plane sets `IFF_UP`, stops pppd or go-l2tp, stops the client or service on that interface, runs BIRD `disable` and `enable`, stops the container | MVP | yes | Runtime state, never a commit. Order in [What runs on the standby](#what-runs-on-the-standby). Example: `/interface/pppoe-client:wan` |
| takeover-gate | yes, no | yes | - | Flag element in `table inet flintwall`, forward `ct state new` drop | MVP | yes | See takeover race |
| failover-hold-down | int, 0-86400 seconds | 300 | - | Control plane, through `track_file` | MVP | yes | After a check-driven failover, on either box, no further check-driven failover for this long, counted on each box's own clock: the peer's failover is taken as how long before its heartbeat it was, so a clock skew between the boxes does not change it. Stops bouncing when the ISP itself is down. Manual `failover` ignores it |
| split-brain-hold | int, 1-3600 seconds | 5 | - | Control plane, over the sync channel | MVP | yes | How long both boxes may say they're active before `split-brain-action` (A-391) |
| split-brain-action | fault-lower, alarm-only | fault-lower | - | Control plane, through `track_file` | MVP | yes | `fault-lower`: the box with the lower priority on the first instance faults itself, with an alarm, until the peer stops being active or the split-brain-settle time passes with one master (A-391). `alarm-only`: the alarm alone (A-391) |
| split-brain-settle | int, 0-3600 seconds | 30 | - | Control plane, over the sync channel | MVP | yes | How long the other box must have been the one active box, with this one held in fault by a split, before the hold lifts by itself, the alarm clears and a log line says so (A-391). Doubles (to at most an hour) each time a split returns within ten settle times of a lift, so a cut that VRRP cannot show does not flap the box. 0 keeps the hold until the peer stops being active |
| witness | `/routing/check` name | unset | witness, quorum host | Control plane | MVP | yes | A third opinion (A-391). A box that can reach neither its peer, on the sync link or any VRRP segment, nor the witness goes to FAULT. Any check target will do, a pingable address being enough. Pick one on the LAN side, never one only the active box can reach, such as a PPPoE gateway |
| clock-skew-warn | int, 0-60000 ms | 1000 | - | Control plane, compares over sync channel | MVP | yes | 0 is off. See the WireGuard clock note. A planned failover is refused above ten times this |
| startup-delay | int, 0-3600 seconds | 0 | - | `vrrp_startup_delay` | MVP | flap | For bonds and links that pass no traffic at first. Do not confuse with `preempt-delay` |
| rt-priority | int, 1-99 | unset | - | `vrrp_rt_priority` | MVP | flap | Realtime priority for the VRRP process |
| nice | int, -20-19 | unset | - | `vrrp_priority` | MVP | flap | |
| keep-vip-on-stop | yes, no | no | - | `keepalived --dont-release-vrrp` | MVP | restart | Default removes VIPs on daemon stop. With `yes`, a box whose keepalived stops keeps answering on the VIPs, so the peer may take over beside it: W-HA-12 |
| soak-time | int, 0-86400 seconds | 900 | - | Control plane, `update-pair` | MVP | yes | How long the updated box runs as active before the second box is updated (A-396) |

### Status (read-only)
Shown by [/system/ha/status](#systemhastatus), which holds all of it.

### Actions
| Action | What it does | Tier |
|---|---|---|
| pair | Exchanges and pins certificates over the sync link, after an operator confirms fingerprints on both boxes Guarded `login` (A-3990): a group that holds every permission, never a token, and `current-password` from a web session. | MVP |
| unpair | Stops HA on this box, keeps its config as a standalone, and removes the peer's pin. Replacing a box: install, set the overlay's interface bindings, `pair`, then a full snapshot from the primary | MVP |
| renew-pair-certificate | Makes a new pair certificate, pins it on the peer, then uses it. The end date is advice, not a cutoff (A-3446): the channel trusts the pinned fingerprint, so a pair is never cut off by an out-of-date certificate, and the alarm after the date says so. Alarm 30 days before expiry and after it, and on the peer until its `peer-certificate` names the new one (A-656) | MVP |
| failover | Hands the active role to the peer: graceful shutdown first (A-359), then this box's `track_file` to fail. Refuses if the peer is unhealthy, in maintenance or unreachable, or `clock-skew` is above ten times `clock-skew-warn`, unless `force`. Warns about re-dial when `active-only` holds PPP or L2TP | MVP |
| clear-failover | Returns the `track_file` to good, so this box may take over again | MVP |
| maintenance | Holds this box out of the active role until cleared. Survives a reboot. Refused while the peer is in maintenance, unhealthy or unreachable, unless `force` | MVP |
| clear-maintenance | Ends the hold | MVP |
| promote-config | Makes this box the config primary and bumps the epoch Guarded `login` (A-3990), as `pair`. | MVP |
| resync-config | Discards local shared state and pulls a snapshot from the primary. After a boot environment revert, a snapshot the box's schema can read; a config is never down-converted, so it's refused with E-HA-52 while the primary's schema is newer than this box's (A-1404) Guarded `login` (A-3990), as `pair`. | MVP |
| update-pair | The update procedure above: precheck, one image fetched and verified here and sent to the peer, verified again there, the commit freeze, standby first, failover, `soak-time`, then this box (A-396). The freeze refuses commits (E-HA-51) on this box, and on the peer while it has heard this box in the last 3 seconds, so not while this box reboots at `update-self`; dry runs and the replicator's own commits go through (A-2646) | MVP |
| abort-update | Lifts the commit freeze and stops `update-pair` before its next step | MVP |

### Validation
- E-HA-1: `disabled=no` with no `config-role`, no `/system/ha/sync` `interface`, `local-address` or `peer-address`, or no enabled `/system/ha/vrrp` row.
- The two boxes have the same `config-role`, detected on connect: replication stops and an alarm says so.
- E-HA-3: an enabled `/interface/pppoe-client`, `/interface/l2tp-client`, `/interface/wireguard`, `/ip/dhcp-client`, `/ipv6/dhcp-client` or `/ip/mdns-relay` that is not in `active-only`, while HA is enabled.
- E-HA-4: an `/ip/dhcp-server`, `/ipv6/dhcp-server` or `/ipv6/nd` on an interface with a VIP that is not in `active-only`.
- E-HA-5: a `/firewall/nat` `masquerade` out of an interface that has a VIP, or a `source-nat` whose `to-addresses` is this box's own address on such an interface. The message names the VIP to use, and the preview offers the change.
- E-HA-6: an `active-only` entry naming a row that doesn't exist, or a path not in the list.
- E-HA-7: an `/ipv6/nd` row on an interface with an IPv6 instance whose `ra-src-address` isn't that instance's first, link-local, `virtual-address`.
- `witness` naming a check that doesn't exist is refused by the schema's reference check, as any reference is.
- E-HA-9: a `/ip/dhcp-server/network` hands out a `gateway` or `dns-server`, or an `/ipv6/dhcp-server` a `dns-server`, that is this box's own address on an interface with a VIP of that family. `self` on such an interface means the VIP.
- E-HA-50: on the config secondary, a commit that changes the shared tree, compared by its hash. Node settings commit there as anywhere, and the replicator's own commits pass.
- E-HA-51: a commit while `update-pair`'s freeze holds, on this box or the peer, which each heartbeat carries. A dry run and the replicator's own commits pass. `abort-update` on the box running the update lifts it (A-654).
- W-HA-1: `/interface/pppoe-client` or `/interface/l2tp-client` in `active-only` with any `preempt=yes`. Every failback re-dials.
- W-HA-2: `/routing/check` bound, by `source-interface`, to an `/interface/pppoe-client`, `/interface/l2tp-client` or `/interface/wireguard` that is in `active-only`. It reads `not-applicable` on the standby. `the check {check} is bound to {interface}, which is in /system/ha active-only: on the standby the interface is held off, so the check reads not-applicable there`
- W-HA-3: an enabled WireGuard interface with a peer that has an `endpoint-address`, reached (by the longest enabled `/ip/route` or `/ipv6/route` holding the endpoint, or a default route for a host name) out of an interface that carries a VIP, and no enabled route holding the endpoint with `pref-src` set to a VIP. Its handshakes then leave from the box's own address, and the far end sees another source after a failover. `the tunnel {tunnel} reaches {endpoint} by {interface}, which has a shared address, and no /ip/route or /ipv6/route to it has pref-src set to one: ...`. Both families: an IPv6 endpoint is held by an IPv6 route and an IPv6 VIP.

- W-HA-4: `/firewall/policy` `offload=yes` while HA is enabled, because post-failover behaviour is (unverified) until T-HA-1's offload case runs.
- W-HA-5: HA enabled with no `/system/ntp/client`. Clock skew breaks WireGuard handshakes after failover.
- W-HA-6: a DHCP server on a VIP interface hands out, as `gateway`, a literal address on that segment that is neither a VIP nor an address of this box (an own address is E-HA-9), or, as `dns-server`, the peer's own address (a `unicast-peer` of an instance, or the sync link's `peer-address`). A resolver elsewhere on the segment is a choice and is not warned about. `{address} is on the segment of {interface}, which has a VIP, and is not a VIP: after a failover clients would still be sent to it. Use self, which means the VIP there`
- W-HA-7: an `/firewall/nat` NAT66 row while HA is enabled: its flows don't survive failover.
- W-HA-8: a `/routing/bgp/peer` not in `active-only` (so dual-session, on both boxes) that announces anything (`network`, an `out-filter`, `redistribute` or `default-originate`), with no VIP in `next-hop-address` for a family it runs. Each box would announce its own address as next hop, and a peer that picks the standby's path has its new connections dropped by the standby's gate.
- W-HA-9, detected on connect: an `active-only` `/routing/bgp/peer` whose router id differs between the boxes, so its neighbour sees another BGP identifier from the same address after a failover. Each heartbeat carries the router id each active-only peer uses on that box, the box's own made-once id included, and both boxes' `instance-mismatch` says it. `ha-router-id` on the peer's instance fixes it (A-659, [decisions](../14-decisions.md)).
- W-HA-10: a `/routing/bgp/instance` `ha-router-id` that is this box's own `/routing/bird`, BGP instance or OSPF instance `router-id`. Once the other box is active, both boxes would speak with it. Only ids set outright are compared, and each box checks its own.
- W-HA-12: `keep-vip-on-stop=yes`.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Active/active | conntrack-tools manual, keepalived with several VIP groups | The brief is active/passive. The manual says asymmetric active/active "goes against the design of stateful firewalls". Symmetric splits double the failure modes and do not help PPPoE |
| Clusters above two boxes | Common on larger platforms | No quorum design here, and config sync is primary-to-secondary |
| Automatic config promotion | Cluster managers | Two nodes cannot decide safely. Promotion is manual |
| Hardware fencing | Cluster managers: a switch port or a power controller | A-391. The sync channel as a second heartbeat and the witness do the work |
| Operator scripts on state change (`notify_master`, `notify_backup`, `notify_fault`, `notify_stop`, `notify`, `vrrp_script`) | keepalived.conf(5) | Root shell from a daemon on a firewall. FIFO events and the addon bus cover the need |
| `dbus`, SNMP subagent | keepalived.conf(5) | Not built (D-78). CVE-2021-44225 was in the D-Bus policy. Status comes from FIFO and netlink |
| `virtual_server`, IPVS, checkers | keepalived.conf(5) | Not built, `--disable-lvs`. Load balancing is not a feature here. CVE-2018-19115 was in the HTTP checker |
| `smtp_alert` | keepalived.conf(5) | Events go through `/system/logging` |
| `enable_script_security`, `script_user` | keepalived.conf(5) | No scripts are ever run |

## /system/ha/vrrp

One row per virtual router. That means one per interface per address family, because RFC 9568 treats IPv4 and IPv6 as independent instances. All instances join one sync group, so the box fails over as a whole. A single instance is written with no group, as keepalived's config test refuses a group of one (A-1703).

**Backend:** keepalived `vrrp_instance` and `vrrp_sync_group`, reloaded with `SIGHUP`. Each instance is named `fw_<row id>`, so a rename changes nothing keepalived sees (A-640).

**Reload warning.** keepalived(8) says `HUP` makes it "close down all interfaces, reload its configuration, and start up with the new configuration". Whether VIPs and role are retained without a re-election is (unverified). So every keepalived-backed setting is previewed as `flap` until the lab measures a reload on both families. Moving a VIP between instances needs two reloads, by the same man page, and the control plane does that as one commit. `fifo_write_vrrp_states_on_reload` and `notify_deleted` are generated, so the control plane learns every instance's state after each reload. keepalived writes nothing for an instance whose state the reload kept, and it matches an instance across a reload by interface, VRID and family, not by name: a row whose id changes, as every one does on the secondary at the config sync's first copy, keeps its state, and one renamed while master says nothing (the lab), and the role machine carries the state to the new id (A-2210).

**Adding an instance to a running pair** (A-811). A reload that adds a member to a sync group takes every member through backup, as the new one starts as backup and the group follows it: measured on keepalived 2.4.3, every VIP went for most of a second. So a reload that adds instances on an active or standby box writes them outside the sync group, where they start alone and touch nothing else, and once each is in the group's state (master on the active, backup on the standby), the box's role moves, or four advert intervals and 5 s pass, the control plane writes them into the group and reloads again, which changes no state (measured). Until they join they don't count towards the role. One that joins disagreeing with the rest makes the box `mixed`, as keepalived's group then says.

**Generated always, not settings:** `state BACKUP` (keepalived requires an initial state other than MASTER for `nopreempt` and `preempt_delay`), `version 3`, `accept`, and `track_file` for the control plane's own file. While this box isn't `takeover-ready` and `preempt=yes`, the instance is generated with `nopreempt`, so a returning box can't take over before its state resync is done (A-392). That's a reload, never a FAULT, as a FAULT would also stop it taking over from a dead active.

**IPv6.** VRRP for IPv6 goes to `ff02::12`, which a snooping switch must flood, as link-scope groups normally are (unverified for every switch). The `mld` implicit row covers the reports.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, 1-32 | required | name | Control plane. keepalived sees `fw_<row id>` | MVP | yes | |
| interface | interface name | required | interface | `interface` | MVP | restart | Advert interface. Implicitly tracked. Must not be the sync interface |
| virtual-router-id | int, 1-255 | required | vrid | `virtual_router_id` | MVP | flap | Same on both boxes. RFC range. IPv4 and IPv6 instances may reuse an ID |
| priority | int, 1-254 | 100 | priority | `priority` | MVP | flap | Node-scoped. RFC default 100. 255 means address owner and is in Omitted |
| preempt | yes, no | no | preempt-mode | `nopreempt` when no | MVP | flap | A-392: failback is a deliberate `failover`. With `yes`, preemption also waits for `takeover-ready` |
| preempt-delay | int, 0-1000 seconds | 300 | preempt delay | `preempt_delay` | MVP | flap | A-392. Only with `preempt=yes` |
| advert-interval | duration, 10ms-40950ms | 1s | advertisement interval, hello | `advert_int` | MVP | flap | RFC 9568 uses 12 bits of centiseconds, which gives this range, written in centiseconds. Failure detection is 3 x interval + skew, so about 3 s at the default. Sub-second under load is (unverified) on this hardware |
| virtual-address | list of IP/prefix | required | virtual IP, VIP | `virtual_ipaddress { <ip>/<len> dev <if> }` | MVP | flap | Example: `192.0.2.1/24`, `2001:db8:1::1/64`. All one family per instance. IPv6: the first must be link-local, by the RFC, and is the address hosts use as their router. A global IPv6 VIP goes to keepalived as `/128` when the box has its own address in its prefix on the interface, so BIRD doesn't drop the prefix when it goes (A-735, [decisions](../14-decisions.md)). A link-local VIP keeps its length, and OSPFv3 on the active speaks from it (A-736, [decisions](../14-decisions.md)): its adjacency moves with the VIP at a failover and forms again on the new active |
| virtual-address-extra | list of IP/prefix | empty | excluded VIP | `virtual_ipaddress_excluded` | MVP | flap | Not carried in the advert. Use for many VIPs |
| sync-group | string, 1-32 | flintwall | - | `vrrp_sync_group { group { } }` | MVP | flap | All instances must share one group. A setting only so the name is visible |
| track-interface | list of interface name | empty | interface tracking | `track_interface { <if> weight 0 }` | MVP | flap | Failing means FAULT for the whole group. Weight is 0 because keepalived requires weight 0 for sync-group members unless `sync_group_tracking_weight` is set, and its man page says that option "probably WON'T WORK" |
| track-check | list of `/routing/check` names | empty | gateway tracking | The control plane's `track_file`, which keepalived reads with `weight 0` | MVP | yes | No script runs. **Relative health:** the control plane writes fail only when this box's check is down and the peer's is up or `not-applicable`. If both are down, neither faults, so one box still serves the LAN. Honours `failover-hold-down` |
| track-check-mode | relative, absolute | relative | - | Control plane | MVP | yes | `absolute` faults on any local failure. Can fault both boxes and drop the LAN VIP: W-HA-11 |
| notify-event | list of master, backup, fault, stop, priority-change | master, backup, fault, stop | trap, event | Control plane, from `vrrp_notify_fifo` with `notify_priority_changes` | MVP | yes | Which FIFO events go to the addon bus as `system.ha.state` and to the log. The control plane reads every event whatever this says |
| notify-log-level | debug, info, warning, error | warning | - | Control plane | MVP | yes | |
| unicast-source | IP | unset | unicast source | `unicast_src_ip` | MVP | flap | Node-scoped. Needed with `unicast-peer`. The interface's own address |
| unicast-peer | list of IP | empty | unicast peer | `unicast_peer { <ip> }` | MVP | flap | Node-scoped. For segments that drop multicast, or a WAN segment shared with an ISP's own VRRP. A keepalived extension, not in the RFC |
| unicast-min-ttl | int, 0-255 | unset | - | `unicast_peer { <ip> min_ttl }` | MVP | flap | Adverts from a peer with a lower TTL are dropped |
| unicast-max-ttl | int, 0-255 | unset | - | `unicast_peer { <ip> max_ttl }` | MVP | flap | |
| unicast-ttl | int, 1-255 | unset | - | `unicast_ttl` | MVP | flap | RFC requires 255 in multicast mode |
| unicast-fault-no-peer | yes, no | no | - | `unicast_fault_no_peer` | MVP | flap | Enter FAULT with no peers configured |
| check-unicast-src | yes, no | yes | - | `check_unicast_src` | MVP | flap | Drops unicast adverts from anyone but `unicast-peer` |
| use-vmac | yes, no | no | virtual MAC | `use_vmac fwv<vrid>-<family>` | MVP | restart | A-10, A-3023: built. The macvlan is in its parent's zones, its sysctls are written, and the status and the takeover announcement use it (A-3060 to A-3063). A box that is not master sends nothing from the macvlan but adverts, ARP included, and the parent holds the VRRP group (A-3096, A-3110). The drops are counted as `ha-vmac-quiet` (inet table) and `ha-vmac-quiet-arp` (the `arp flintwall` table). The RFC's `00-00-5E-00-01-{VRID}` (IPv6 `00-00-5E-00-02-{VRID}`) on a macvlan keepalived makes, shown as an interface. Nothing upstream has to relearn a MAC. The `rp_filter` and ARP sysctls it needs are written by `/ip/settings`, never keepalived. The macvlan counts as its parent everywhere a name is matched (A-3173): a rule's, NAT row's or mangle row's `in-interface` and `out-interface`, the MSS clamp, the return-path mark, the WAN guard, a BGP or BFD peer's interface, `rpf=strict` (checked against the parent, A-3174), a `/routing/rule`'s `interface` and `oif` (written once more for the macvlan, A-3175; an inverted one is W-HA-44), and the flowtable (A-3176). An `/ipv6/nd` row whose `ra-src-address` is the instance's link-local VIP advertises on the macvlan (A-3177) |
| vmac-xmit-base | yes, no | no | - | `vmac_xmit_base` | MVP | restart | Send and receive adverts on the parent interface, not the macvlan. Only with `use-vmac` |
| garp-delay | int, 0-1000 seconds | 5 | GARP delay | `garp_master_delay` | MVP | flap | Second batch of gratuitous ARPs and unsolicited NAs after MASTER. 0 is off |
| garp-repeat | int, 1-100 | 5 | - | `garp_master_repeat` | MVP | flap | How many in each batch |
| garp-refresh | int, 0-86400 seconds | 0 | - | `garp_master_refresh` | MVP | flap | Repeat while MASTER, for upstream switches with short MAC ages. 0 is off |
| garp-refresh-repeat | int, 1-100 | 1 | - | `garp_master_refresh_repeat` | MVP | flap | |
| garp-interval | duration, 0ms-1s | 0ms | - | `garp_interval` | MVP | flap | Gap between gratuitous ARPs in a batch, for upstream devices that drop a burst. The instance form of `vrrp_garp_interval` (unverified until `keepalived -t` reads it) |
| na-interval | duration, 0ms-1s | 0ms | - | `gna_interval` | MVP | flap | The same for unsolicited NAs |
| lower-prio-no-advert | yes, no | no | - | `lower_prio_no_advert` | MVP | flap | |
| higher-prio-send-advert | yes, no | yes | - | `higher_prio_send_advert` | MVP | flap | On (A-1369): a master that hears a higher priority sends one last advert, so the active hears it and announces itself (`garp-lower-prio-repeat`) when a split heals. Off, hosts that last heard the lower box answer for a VIP wait out their neighbour table, 30 s and more (measured in T-HA-6) |
| garp-lower-prio-delay | int, 0-1000 seconds | 5 | - | `garp_lower_prio_delay` | MVP | flap | Second batch of gratuitous ARPs and unsolicited NAs after hearing an advert of lower priority. 0 is off (A-1369) |
| garp-lower-prio-repeat | int, 0-100 | 5 | - | `garp_lower_prio_repeat` | MVP | flap | How many the active sends when it hears an advert of lower priority: after a split heals, the hosts that last heard the other box answer for the VIPs learn the active is the router again, in seconds and not at the neighbour table's timeout. 0 is off (A-1369) |
| min-garp | yes, no | no | - | `vrrp_min_garp` | Later | flap | |
| link-down-delay | duration | unset | - | `interface_up_down_delays` | Later | flap | Debounce. Must stay under the advert timeout, checked at commit (audit) |
| link-up-delay | duration | unset | - | `interface_up_down_delays` | Later | flap | |
| down-timer-adverts | int, 1-100 | 3 | - | `down_timer_adverts` | Later | flap | Must be the same on every router of an instance |
| auth-mode | none, hmac | none | authentication | Nothing, or `auth_hmac { }` | Later | flap | D-78: our build has `auth_hmac`, `Later` until tested. VRRPv3 has no authentication and the RFC dropped it as ineffective |
| auth-key | write-only, 32-64 bytes, id 1-255 | none | auth key | `auth_hmac` `key`, `active_key` | Later | flap | Secret, shared scope |
| auth-anti-replay | time, monotonic | time | - | `auth_hmac` `anti_replay` | Later | flap | `time` needs clocks in sync. `time_window` 1-300 s |
| auth-enforce | enforce, permissive, receive-only | enforce | - | `auth_hmac` `mode` | Later | flap | The other modes exist for key rollout |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | `vrrp_notify_fifo` `INSTANCE` lines, and keepalived's state dump (`state_dump_file`, read once on SIGUSR1) when the core starts beside a keepalived already running, as the FIFO says nothing until the next transition (A-775) | state | MVP | init, backup, master, fault, stop, deleted. Watchable |
| effective-priority | FIFO with `notify_priority_changes` | priority | MVP | |
| vip | Netlink `RTM_GETADDR` | - | MVP | Each address with `present`, its flags (`tentative`, `dadfailed`), and when it last moved. True state, not the last event: disagreement raises `ha-vip-mismatch`, and a tentative or `dadfailed` VIP raises `ha-vip-dad` |
| last-transition | Control plane | last change | MVP | Time and reason |
| fault-reason | Control plane | - | MVP | Which interface or check |
| transitions | Control plane | - | MVP | Count since boot, to spot flapping |
| vmac-interface | Netlink | - | MVP | The macvlan keepalived made and its virtual MAC, with `use-vmac` (A-3062) |
| vmac-group | Core | - | MVP | Whether this box holds the VRRP group on the parent of the macvlan, with `use-vmac`: `joined`, or the reason it can't. A box that can't join is raised as `ha-vmac-group` (A-3441). The speak-set alarm `ha-vmac-speak` is cleared when the last virtual-MAC instance goes (A-3441) |
| heard-from | keepalived's JSON dump, on request | - | Later | The advert source and priority heard, to tell a stray third router from the peer (audit) |

### Actions
None. Use `/system/ha`.

### Validation
- E-HA-20: `virtual-router-id` duplicated on one interface for one family. On connect, an instance whose `virtual-router-id` differs from the peer's row of the same name, or a VRID used on one box and missing on the other, stops replication with an alarm, as the pair would never agree.
- E-HA-21: mixed IPv4 and IPv6 in `virtual-address` and `virtual-address-extra` for an instance.
- E-HA-22: an IPv6 instance whose first `virtual-address` is not link-local.
- E-HA-23: `interface` or `track-interface` naming the sync interface.
- E-HA-24: `track-interface` naming a PPP interface. It does not exist on the standby. Use `track-check`.
- E-HA-25: `interface` a `/interface/pppoe-client`, `/interface/l2tp-client` or `/interface/wireguard`. There is no shared L2 segment.
- E-HA-26: `unicast-peer` without `unicast-source`, or `unicast-source` that isn't an address of `interface`, or a `unicast-*` field set with no `unicast-peer`.
- E-HA-27: more than one `sync-group` value.
- `track-check` naming a check that doesn't exist is refused by the reference check.
- E-HA-29: `vmac-xmit-base` without `use-vmac`. `unicast-min-ttl` above `unicast-max-ttl`. With `use-vmac`, a `virtual-router-id` another instance of the same family on the box also uses, as the macvlan's name, `fwv<vrid>-<family>`, would be the same.
- A replication message is read up to 64 MiB, one commit's whole shared config with its secrets. A larger one ends the connection, is logged, and shows in `sync-blocked` on the secondary and, as the secondary's reason, on the primary (A-3020).
- W-HA-20: equal `priority` on both boxes, detected on connect. Works, by address tie-break, but makes the outcome hard to read.
- W-HA-21: `advert-interval` below 100ms. Risk of false failover on a loaded box (unverified threshold).
- W-HA-22: fewer than two interfaces carrying VRRP. A single segment partition gives split-brain.
- W-HA-43: an instance's `interface` is in no `/firewall/zone`. Its adverts' firewall rows are a zone's, so the firewall drops them both ways and both boxes go active (A-1705).
- W-HA-44: a `/routing/rule` with `invert=yes` whose `interface` or `oif` is the parent of a `use-vmac` instance. The kernel matches one name a rule and two inverted rules would match each other's traffic, so it is written for the parent alone, and the traffic the hosts send to the virtual MAC, which arrives on the macvlan, matches it as not the parent (A-3175). `the interface=lan0 with invert=yes: traffic the hosts send to the virtual MAC arrives on fwv1-4, which this rule takes as not lan0, so it matches. ...`
- W-HA-23: `preempt=yes` and `preempt-delay=0`.
- W-HA-24: `preempt-delay` set with `preempt=no`. It does nothing.
- W-HA-11: `track-check-mode=absolute`.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| priority 255, address owner | RFC 9568 | Trackers cannot lower it, so the box never yields. A pair needs a usable failover |
| `state` initial MASTER | keepalived.conf(5) | Breaks `nopreempt` and `preempt_delay`, and starts a rebooted box as active before it has state |
| `version 2`, `vrrp_version` | keepalived.conf(5) | No interop need. IPv6 always uses 3 anyway |
| `native_ipv6` | keepalived.conf(5) | Deprecated at 2.3.4: the addresses decide the family (audit, Wrong 6) |
| `authentication` PASS and AH | keepalived.conf(5) | Removed from VRRP by RFC 3768. Man page: "non-compliant". Only 8 characters of password. Sent in clear |
| `no_accept`, RFC Accept_Mode false | RFC 9568, keepalived.conf(5) | The VIP must accept traffic as a NAT target and tunnel endpoint. Firewall input policy decides what may reach a VIP. Our build couldn't write the rules it needs anyway (D-78) |
| `vrrp_strict`, `strict_mode` | keepalived.conf(5) | Sets `no_accept`. Also forbids unicast and authentication |
| `use_vmac` name, `use_vmac_addr`, `use_ipvlan` | keepalived.conf(5) | The macvlan's name is generated, `fwv<vrid>-4` or `-6`, so it's the same on both boxes and fits 15 characters. Keeping the parent's MAC defeats a virtual MAC. ipvlan shares the parent's MAC |
| `nftables`, `vrrp_iptables`, `vrrp_ipsets` | keepalived.conf(5) | Not built (D-78). CVE-2024-41184 was in the ipsets parser |
| `track_script`, `vrrp_script` | keepalived.conf(5) | Runs shell as root. `track-check` does the same through a file |
| `track_process` | keepalived.conf(5) | Daemon health is the control plane's job. It writes `track_file` |
| `track_bfd`, `bfd_instance` | keepalived.conf(5) | BFD is BIRD's in this platform. `/routing/check` and `/routing/bfd` cover it, and a second BFD daemon is not wanted |
| `virtual_routes`, `virtual_rules` | keepalived.conf(5) | `/ip/route` or `/ipv6/route` owns the kernel table. Two writers to one table is the failure. Role-bound routes are `/ip/route` or `/ipv6/route` `ha-role` |
| `weight` other than 0, `sync_group_tracking_weight`, `global_tracking` | keepalived.conf(5) | Weighted tracking is forbidden in a sync group, and the man page says the override "probably WON'T WORK" |
| `dynamic_interfaces`, `allow_if_changes` | keepalived.conf(5) | Only non-dynamic interfaces carry instances. PPP is handled by `active-only` |
| `garp_group` | keepalived.conf(5) | Per-interface timing across instances. `garp-interval` and `na-interval` per instance cover it |
| `debug` | keepalived.conf(5) | "not implemented yet" |
| `v3_checksum_as_v2`, `old_unicast_checksum` | keepalived.conf(5) | Interop with old peers. Both boxes run the same code |
| `mcast_src_ip`, `mcast_dst_ip`, `kernel_rx_buf_size`, `vrrp_rx_bufs_*` | keepalived.conf(5) | Defaults are correct. No known need |

## /system/ha/sync

The sync link, connection state sync and config replication. One row per box.

**Backend:** conntrackd in sync mode, `Sync { }` and `General { }` in `conntrackd.conf`, plus the control plane's replicator. No reload is documented for conntrackd, so its settings restart it. On restart the caches are lost and a resync runs. Traffic is not affected, but a failover in that window loses state. Each generated file is checked by the daemon's own parser at commit, and a refusal fails the commit with its message.

The sync interface sits in a built-in zone, `ha-sync`, with no forward pairs, and the implicit rows `ha-state-sync` and `ha-config-sync` let conntrackd and the replicator through, to and from `peer-address` only. A link-local `local-address` or `peer-address` is refused: conntrackd's config has no field for a scope.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| interface | interface name | none | sync interface | `Sync { UDP { Interface } }` | MVP | restart | Dedicated. Must not carry a VIP or be tracked. Required when HA is enabled |
| local-address | IP | none | sync address | `IPv4_address` or `IPv6_address` | MVP | restart | Node-scoped. Example: `192.0.2.1`, `2001:db8:ff::1` |
| peer-address | IP | none | sync peer | `IPv4_Destination_Address` or `IPv6_Destination_Address` | MVP | restart | Node-scoped. Example: `192.0.2.2`. The upstream man page misspells the IPv6 keyword in one heading, so the generated keyword is tested against 1.4.9 |
| port | int, 1-65535 | 3780 | - | `Port`, or `Group` with multicast | MVP | restart | Flintwall's choice: conntrackd.conf(5) has no documented default, and 3780 is its example |
| sync-mode | ftfw, alarm, notrack-replication | ftfw | - | `Sync { Mode FTFW }`, `ALARM`, `NOTRACK` | MVP | restart | See decisions. Naming avoids confusion with `notrack` |
| transport | udp, multicast, tcp | udp | - | `UDP`, `Multicast`, `TCP` blocks | MVP | restart | The manual prefers UDP. `tcp` allowed only with `notrack-replication`, as the manual advises |
| multicast-group | IP | unset | - | `Multicast { IPv4_address }` or `IPv6_address` | MVP | restart | Required with `transport=multicast`. Same family as `local-address` |
| checksum | yes, no | yes | - | `Checksum on` | MVP | restart | Recommended by the man page |
| conntrack-sync | yes, no | yes | - | Whether conntrackd runs | MVP | restart | `no` gives failover with config sync but no flow survival, for a box where flows do not matter, and is T-HA-1's control |
| config-sync | yes, no | yes | config sync | Control plane replicator | MVP | yes | Whether the shared config is copied. `no` stops config copying only: the primary sends no commit and the secondary applies none. The pair's channel stays open either way, for heartbeats, each box's role, checks and health, the runtime stream and the checks at connect, E-HA-47 among them, and the firewall's `ha-config-sync` rows stay with it (A-655, A-812) |
| config-port | int, 1-65535 | 8731 | - | Control plane listener, TLS 1.3 | MVP | restart | Flintwall's own port, not an assignment. Bound on `local-address` only |
| startup-resync | yes, no | yes | - | `StartupResync on` | MVP | restart | conntrackd defaults to no. On here, so a rebooted standby is ready |
| commit-timeout | int, 0-86400 seconds | unset | - | `CommitTimeout` | MVP | restart | Unset is automatic. Low values can hang idle TCP such as SSH without keepalive (man page). Set it if offload is on, to bound stale UDP entries |
| purge-timeout | int, 0-86400 seconds | 60 | - | `PurgeTimeout` | MVP | restart | Flush after going primary to backup |
| ignore-protocol | list of tcp, udp, icmp, ipv6-icmp, sctp, dccp, udplite, gre | empty | - | `Filter { Protocol Ignore { } }` | MVP | restart | Conntrack table filter |
| ignore-address | list of IP/prefix | empty | - | `Filter { Address Ignore { IPv4_address IPv6_address } }` | MVP | restart | Added to the automatic list: this box's configured node-scoped addresses, loopback and the sync subnet. An address taken from a prefix pool or given by a lease is not in the list, so a delegation that changes does not change the file or restart conntrackd; it is taken in at the next restart. **Not VIPs**, because `src/filter.c` tests the original source and the reply source, so a VIP in this list would drop flows terminating on it. Example: `198.51.100.0/24` |
| filter-state | list of syn-sent, syn-recv, established, fin-wait, close-wait, last-ack, time-wait, close, listen | empty | - | `Filter { State Accept { } for TCP }` | MVP | restart | Empty syncs every state. Cuts CPU. The man page says it makes the replica lazier |
| filter-location | kernel, userspace | kernel | - | `Filter From Kernelspace`, `From Userspace` | MVP | restart | |
| expectation-sync | auto, yes, no | auto | - | `Options { ExpectationSync { <helpers> } }` or `ExpectationSync On` | MVP | restart | `auto`: the helpers `/firewall/helper` rows use, so an FTP or SIP data channel being set up at failover isn't refused on the new active. The takeover commits expectations as well |
| tcp-window-tracking | yes, no | no | - | `Options { TCPWindowTracking }` | MVP | restart | Off means recovered flows are `BE_LIBERAL` `(code)` |
| link-redundant | list of (interface, local, peer), up to 4 | empty | redundant sync links | Several `UDP { }` blocks, `Default` on the first | Later | restart | One active at a time. No bonding needed. Until then, `sync-link-down` is the alarm |
| disable-external-cache | yes, no | no | - | `Sync { Mode FTFW { DisableExternalCache } }` | MVP | restart | Injects directly to the kernel. No commit step and no race, more CPU on the standby. Not in `notrack-replication`'s sense of the word |
| disable-internal-cache | yes, no | no | - | `Mode NOTRACK { DisableInternalCache }` | MVP | restart | Only in `notrack-replication` |
| resend-queue-size | int, 1-16777216 | 131072 | - | `ResendQueueSize` | MVP | restart | FTFW only |
| ack-window | int, 1-65535 | 300 | - | `ACKWindowSize` | MVP | restart | FTFW only |
| refresh-time | int, 1-86400 seconds | unset | - | `Mode ALARM { RefreshTime }` | MVP | restart | Required in `alarm` |
| cache-timeout | int, 1-86400 seconds | unset | - | `Mode ALARM { CacheTimeout }` | MVP | restart | Required in `alarm` |
| send-buffer | size, bytes | unset | - | `SndSocketBuffer` | MVP | restart | Unset is the system default. Raise if `conntrackd -s network` shows loss |
| receive-buffer | size, bytes | unset | - | `RcvSocketBuffer` | MVP | restart | |
| hash-size | int, 1-16777216 | unset | - | `General { HashSize }` | MVP | restart | Unset is the package default |
| hash-limit | int, 1-67108864 | unset | - | `General { HashLimit }` | MVP | restart | Unset is twice `/firewall/conntrack` `max`, as the man page suggests |
| netlink-buffer | size, bytes | unset | - | `NetlinkBufferSize` | MVP | restart | The default, about 100 KB, is too small for busy boxes, by the man page |
| netlink-buffer-max | size, bytes | unset | - | `NetlinkBufferSizeMaxGrowth` | MVP | restart | |
| netlink-reliable | yes, no | no | - | `NetlinkEventsReliable` | MVP | restart | If on, consider turning off overrun resync |
| netlink-overrun-resync | int, 1-3600 seconds, or none | 30 | - | `NetlinkOverrunResync` | MVP | restart | CPU-expensive |
| event-iteration-limit | int, 1-100000 | 100 | - | `EventIterationLimit` | MVP | restart | |
| scheduler | rr, fifo | rr | - | Control plane: `sched_setattr` on conntrackd's threads | MVP | restart | conntrackd is realtime by default. conntrackd's own `Scheduler` block is not written: it uses `sched_setscheduler`, which musl does not implement, so the policy never applied. (With no block conntrackd still asks for the default policy and logs one "scheduler configuration failed" line at each start, which musl's refusal makes harmless and unavoidable.) The core sets the policy on conntrackd's process and every thread after each start and after it takes over a running one, reads it back, and says in `conntrackd-state` what it read or what the kernel refused (HA-SCHED-1) |
| scheduler-priority | int, 0-99 | 99 | - | Control plane: `sched_setattr` priority | MVP | restart | Check that this cannot starve forwarding on a low core count. The kernel takes 1-99 for rr and fifo, so 0 is refused and shown in `conntrackd-state` |
| commit-queue-depth | int, 1-100000 | 1000 | - | Control plane | MVP | yes | Queued commits for an unreachable secondary before forcing a full snapshot |
| runtime-state-sync | yes, no | yes | - | Control plane second stream | MVP | yes | Leases (A-393), a DHCP client WAN's lease (A-394), alias entries added by rules (A-398), and addon state, when addons' `ha` lists are acted on (nothing reads them yet; install says so) |
| runtime-delete-ack-timeout | int, 1-60 seconds | 5 | - | Control plane | MVP | yes | How long a revocation waits for the standby. Not yet built: nothing waits on it until an addon revocation uses the stream |
| runtime-rate | int, 10-100000 | 1000 | - | Control plane | MVP | yes | Messages a second on the runtime stream at most, so a burst of alias entries can't crowd out config. Status says how far behind it is (A-398) |

### Status (read-only)
Shown by [/system/ha/status](#systemhastatus), which holds all of it.

### Actions
| Action | What it does | Tier |
|---|---|---|
| resync-state | `conntrackd -n`. Request a resync from the peer | MVP |
| commit-state | `conntrackd -c`. Commit the external cache to the kernel. Normally automatic. For recovery | MVP |
| dump-caches | `conntrackd -i`, `conntrackd -e`, with `-x` for XML, parsed into the API | MVP |
| flush-caches | `conntrackd -f`. Destructive, confirmation required | MVP |

### Validation
- E-HA-40: `interface` is a member of a zone, or carries a VIP. It sits in `ha-sync`.
- E-HA-41: `interface` is listed in any `track-interface`.
- E-HA-42: `local-address` not on `interface`, `peer-address` not in its subnet, the two of different families, or either link-local.
- E-HA-43: `transport=tcp` with `sync-mode=ftfw` or `alarm`.
- E-HA-44: `disable-internal-cache=yes` outside `notrack-replication`, or `disable-external-cache=yes` outside `ftfw`.
- E-HA-45: `refresh-time` or `cache-timeout` unset with `sync-mode=alarm`, or set without it.
- E-HA-46: `ignore-address` contains a VIP.
- E-HA-47: `config-sync=no` with `conntrack-sync=yes` and a different ruleset hash on the peer, detected on connect. Flows would commit into a firewall that disagrees about them.
- E-HA-48: `transport=multicast` with no `multicast-group`, or one of the other family.
- E-HA-49: `port` and `config-port` the same.
- W-HA-40: `interface` is a VLAN, a bridge or a bond rather than a direct link. The manual calls a dedicated link mandatory.
- W-HA-41: `commit-timeout` below 180 s. The man page warns about low values. The threshold is a proposal.
- W-HA-42: `expectation-sync=no` with a `/firewall/helper` in use.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| `TCP` transport with FTFW | conntrackd.conf(5) | The manual discourages TCP and says it only makes sense with NOTRACK |
| `Stats` section, stats mode | conntrackd.conf(5) | A different daemon mode from sync, for logging destroyed connections. Flow logging belongs to the logging pipeline |
| `Helper` section, user-space helpers | conntrackd.conf(5) | Unrelated to sync. Helpers are in `/firewall/helper` |
| `PollSecs` | conntrackd.conf(5) | Reduces traffic but also recovery. A dedicated link does not need it |
| `Nice`, `Backlog` | conntrackd.conf(5) | Deprecated and ignored |
| `Systemd` | conntrackd.conf(5) | Alpine uses OpenRC |
| `LogFile`, `Syslog` flow logging on the sync daemon | conntrackd.conf(5) | Logging goes through `/system/logging`. conntrackd's own messages go to the `ha` topic |
| `Lockfile`, `UNIX Path` | conntrackd.conf(5) | Fixed by the supervisor. Nothing to choose |
| `IPv4_interface`, `IPv6_interface` | conntrackd.conf(5) | Derived from `local-address`, so they can't disagree |
| User-editable node-scope exclusions | Other config-sync designs | Scope is a schema property. Letting an operator exclude a field makes drift invisible |
| Replicating from secondary to primary, merge | Two-way config sync | Merge of firewall rules has no safe meaning. Primary only, with explicit promotion |
| A key shared at pairing | Other config-sync designs | Secrets travel inside the pair's mutual TLS, and the receiver re-encrypts each under its own master key, so no pair key is at rest on either box |

## /system/ha/status

Read-only view of the pair. No settings. Every field is watchable by a trigger.

**Backend:** `vrrp_notify_fifo`, netlink for addresses and links, `conntrackd -s`, and the control plane replicator. Per-instance state is on each `/system/ha/vrrp` row.

### Settings
None.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| role | Derived from instances | status, state | MVP | active, standby, fault, mixed, disabled. `mixed` means instances disagree. An instance keepalived hasn't reported on yet, as one just added, doesn't change the role: an active box stays active and a standby standby until it reports. A role change a commit causes, such as removing the one backup instance of a mixed box, runs the same steps an event would (A-811) |
| config-role | Overlay | - | MVP | |
| peer-state | Replicator | peer status | MVP | up, down, or `unreachable-on-sync` |
| peer-role | Replicator | - | MVP | |
| takeover-ready | Replicator and conntrackd | - | MVP | Config in sync, and conntrackd's bulk resync finished, with how many entries came. With `preempt=yes`, preemption waits for it (A-392) |
| track-check-state | `/routing/check` | - | MVP | Each check: up, down, `not-applicable` |
| peer-track-check-state | Replicator | - | MVP | Input to relative health |
| hold-down-remaining | Control plane | - | MVP | |
| failover-held | Control plane | - | MVP | Set by `failover`, until `clear-failover`. With any hold, it names what the track file holds: `maintenance`, `failover`, `check`, `split-brain`, `isolated` or `failsafe` |
| maintenance | Control plane | - | MVP | Which box is held, by whom and since when, on both boxes |
| active-only-state | Control plane | - | MVP | Per object: running, held, failed, with re-dial time |
| last-failover | Control plane | - | MVP | When, why, which instance, and how long it took, on both boxes |
| takeover-last-duration | Control plane | - | MVP | FIFO event until gate open |
| takeover-last-commit | `conntrackd -c` | - | MVP | Its result, the number committed, and the number in the external cache before it. An alarm when they differ by more than 5% |
| takeover-steps | Control plane | - | MVP | Each step of the last takeover and give-up, with its time |
| sync-link-state | Netlink | - | MVP | |
| sync-mode | Config | - | MVP | |
| sync-internal-entries | `conntrackd -s cache` | - | MVP | Left out when the cache could not be read, never -1 |
| sync-external-entries | `conntrackd -s cache` | - | MVP | Roughly matches the peer's internal count when healthy. Left out when the cache could not be read |
| sync-network | `conntrackd -s network` | - | MVP | Messages, bytes, errors |
| sync-resend-queue | `conntrackd -s rsqueue` | - | Later | Man page does not describe this output (unverified) |
| sync-link | `conntrackd -s link` | - | Later | Man page does not describe this output (unverified) |
| sync-overruns | `conntrackd -s runtime` | - | MVP | |
| conntrackd-state, keepalived-state | Supervisor | - | MVP | running, stopped, failed, with restarts since the core started. conntrackd's also says when it started, each end the core didn't ask for and each start that failed, with how it ended (the signal or exit status) and what it last printed, the scheduling policy the core set on it as read back or the kernel's refusal (HA-SCHED-1), while a start is under way, that it is starting and since when, not yet up (a SIGABRT with no failed assertion printed before it is said to have come from another process), and while it's held, when it may start again: the first end is restarted at once, the next after 10 s, doubling to 5 minutes, forgotten once it has stayed up 2 minutes (A-774). keepalived's says when a keepalived left running by an earlier run of the core was adopted, its states read from its own dump (A-775) |
| conntrackd-version, keepalived-version | Binary | - | MVP | |
| peer-conntrackd-version, peer-keepalived-version | Replicator | - | MVP | `update-pair` says before it starts whether state survives this update |
| config-sequence, peer-config-sequence | Replicator | commit id | MVP | |
| replication-lag | Replicator | - | MVP | Commits, and seconds behind |
| config-in-sync | Shared tree hash comparison | in sync | MVP | Across two schema versions the hashes never match, so the secondary says which of the primary's hashes it last applied, as sent, and the primary reads in sync while that is its current one; `update-pair` also goes on at `peer-ready` where the peer is the config primary on a newer schema and its tree has not changed since the precheck, and the step's record has a `note` saying so. A hand `failover` there still needs `force` (A-4091) |
| config-epoch | Replicator | - | MVP | `promote-config` sets it one above the higher of the two boxes'; the secondary takes the primary's with each tree it applies; a tree from a lower epoch is refused, and a primary whose peer's epoch is higher stops pushing and keeps its own tree for export; `resync-config` sets it to 0. Code-traced; lab pending (A-2646) |
| sync-blocked | Replicator | - | MVP | With the validation error from the secondary, in plain words: a replicated commit the secondary's engine rejects, refuses or reverts is an error with the report's reason, on both boxes and as the primary's `ha-sync-blocked` alarm, and nothing of it is applied (A-778) |
| totp-sync | Replicator | - | MVP | `ok`, or why the peer's TOTP enrolments could not be merged or this box's could not be read. Enrolments are not config: each box sends its confirmed ones, with their secrets, inside the pair's channel whenever its hash of them differs from the peer's, and the receiver keeps the newer change per user (a removal is a change), the later last step and the recovery codes both still hold (SECUSER-12) |
| instance-mismatch | Replicator, comparing both boxes' heartbeats | - | MVP | E-HA-20: an instance on one box only, or with a different family or VRID, which the pair would never agree on. W-HA-20: equal priorities. E-HA-47: the firewall's config differs with `config-sync=no` and `conntrack-sync=yes`. W-HA-9: an active-only BGP peer's router id differs between the boxes. Each raises `ha-instance-mismatch` |
| diverged | Replicator | - | MVP | Says where this box's shared config, which the promoted peer lacks, is kept on the state dataset for export, once per revision. Nothing merges it |
| schema-version, peer-schema-version | Replicator | - | MVP | |
| clock-skew | Replicator | - | MVP | Warned above `clock-skew-warn` |
| split-brain-suspected | Peer role over sync, and instance state | - | MVP | Both active, or a higher-priority peer on some segments only |
| witness-state | `/routing/check` | - | MVP | up, down, or `not-applicable` while the check is bound to an interface held on the standby (W-HA-2) |
| foreign-nft-table | `nft list tables` | - | MVP | Any table other than `inet flintwall`. Must always be empty |
| pair-certificate-expiry, peer-certificate-expiry | Certificates | - | MVP | Alarm 30 days before |
| update-state | `update-pair` | - | MVP | The step it's at, the commit freeze and who started it |
| runtime-state-lag | Replicator | - | MVP | Per class: entries waiting to be sent, and how many were not kept or were dropped because a table was full (A-398, A-2050) |

### Actions
None. Use `/system/ha` and `/system/ha/sync`.

### Validation
None. Read-only.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| `keepalived --signum=DATA`, `STATS` | keepalived(8) | Writes files on signal, an area with past CVEs (CVE-2018-19044 to -19046). The FIFO and netlink give the same facts. The JSON dump is built (`--enable-json`) and used only by `heard-from`, `Later` |
| VRRP MIB counters | RFC 6527, SNMP subagent | SNMP isn't built (D-78) |
| `garp-sent` per takeover | Audit | keepalived reports no count. The capture in T-HA-4 shows them |

## Sources

- keepalived.conf(5) and keepalived(8), at tags v2.3.4 and v2.4.3: https://github.com/acassen/keepalived/tree/v2.3.4/doc/man
- conntrackd.conf(5), conntrackd(8): https://man.archlinux.org/man/conntrackd.conf.5.en
- conntrack-tools user manual: https://conntrack-tools.netfilter.org/manual.html
- `doc/sync/primary-backup.sh`, `include/network.h`, `src/build.c`, `src/netlink.c`, `src/filter.c`, `src/cache-ct.c` in conntrack-tools.
- RFC 9568 (VRRPv3): https://www.rfc-editor.org/rfc/rfc9568
- RFC 2516 (PPPoE), RFC 2661 (L2TP), RFC 4271 (BGP), RFC 4724 (BGP graceful restart): https://www.rfc-editor.org/
- BIRD 2 manual, BGP section: https://bird.network.cz/?get_doc&v=20&f=bird-6.html
- WireGuard paper, sections 2.1, 5.1, 6: https://www.wireguard.com/papers/wireguard.pdf
- Linux source: `drivers/net/wireguard/socket.c`, `drivers/net/wireguard/device.c`, `net/netfilter/nf_nat_masquerade.c`, `net/netfilter/nf_flow_table_core.c`, `net/netfilter/nft_flow_offload.c`.
- Kernel docs: https://docs.kernel.org/networking/nf_flowtable.html, https://docs.kernel.org/networking/nf_conntrack-sysctl.html
- Alpine packages and sizes, v3.24 `APKINDEX` and https://pkgs.alpinelinux.org/, support policy at https://alpinelinux.org/releases/
- NVD keyword search, filtered by hand: https://nvd.nist.gov/
