# Discovery and tools: audit and build design (batch M, item 5)

The audit and build design for `/system/lldp`, `/tool/netwatch`, `/tool/wol`, `/tool/capture`, `/tool/traffic` and `/tool/dns-lookup` (A-1362), the fifth area of batch M. Written before any of this code. Shape as [system-state-design.md](system-state-design.md).

Decisions here are A-1535 to A-1539. The open questions, TOOLS-1 to TOOLS-5, are in [section 0](#0-questions). The build is **one branch, `tools`**, one Sonnet agent, one lab pass at the end ([section 3](#3-build-steps)).

## 0. Questions

Each has a recommendation. The build proceeds on the recommendation unless answered otherwise; none blocks steps 1 to 4.

| Id | Question | Recommendation | Blocks |
|---|---|---|---|
| TOOLS-1 | `/tool/netwatch` duplicates `/routing/check`: same worker, same probes, and a check that nothing points at already only raises events (`event=yes`, its default). Build netwatch as its own object, or omit it and point at `/routing/check`? | **Omit** (moves to Omitted with that reason; its gap entry goes). Two objects probing one host disagree briefly, the catalogue already says so, and every netwatch field has a check field or a reasoned omission ([audit](#toolnetwatch)). Fallback if wanted: a thin object over the same worker, rows refused as a route's `check`, about half a day | Step 5 only |
| TOOLS-2 | Where saved captures live. They hold traffic contents | **A dataset of their own**, `zroot/data/capture` at `/var/lib/flintwall/capture`: quota, no snapshots, never in a backup, export, support bundle or HA sync, owned by a capture user (mode 0700). Made by the installer and by `fw-mounts` on an existing box. Without it, saving is refused (no fallback to another dataset). Alternative: tmpfs, which costs RAM and loses a capture at reboot | Step 2's `save` |
| TOOLS-3 | Capture and traffic limits | **Duration** default 5 min, at most 1 h; **size** default 100 MB, at most the free quota; **runs** one per user and two in total for each of capture and traffic, inside the eight-run cap of all tools; **quota** 1 GiB; **kept** 24 h, then deleted and audited. Long ring captures that wait for an intermittent fault (`file-count`, `rotate-seconds`, no 1 h cap) stay Later | Defaults only |
| TOOLS-4 | Who sees a saved capture | **Every holder of `capture`** may list, download and delete every capture, each audited with the maker named. `capture` already means "sees traffic contents", and an operator often hands over a capture. Alternative: the maker only, plus `full` | Step 2's download |
| TOOLS-5 | `/tool/dns-lookup` needs a DNS codec that prints every record type and speaks TCP, TLS and EDNS. Add `github.com/miekg/dns` v1 (vendored, pure Go, widely used), or write one on `x/net/dns/dnsmessage`? | **Add miekg/dns v1**, pinned and vendored, recorded in the deps skill. `dnsmessage` can't print DS, DNSKEY, RRSIG, NSEC, HTTPS, SVCB or CAA, so we'd write a presentation printer for each. DoH stays our own `net/http` code | Step 1's lookup |

## What was read

- The catalogue: `/system/lldp` and `/system/lldp/settings`, `/tool/netwatch`, `/tool/wol` in [settings/services.md](../spec/settings/services.md); `/tool/ping`, `/tool/traceroute`, `/tool/capture`, `/tool/traffic`, `/tool/dns-lookup` and the group permissions in [settings/system.md](../spec/settings/system.md); `/routing/check` in [settings/routing.md](../spec/settings/routing.md); the tcpdump window in [06-webui.md](../spec/06-webui.md#tcpdump); T-LLDP-1 and T-TOOL-1 to 3 in [12-testing.md](../spec/12-testing.md); A-720, A-839, A-1362, A-1440; [secrets-users-design.md](secrets-users-design.md) (groups gate `capture` "when area 5 lands").
- The code: `internal/recon/tool` (ping, traceroute, iperf, the run cap, streaming, `remember`), `internal/schema/tool`, `internal/commit/reconcile.go` (`RunAction`: `tool.Paths` need `tools`, audit `action.<name>`, `tool.server.start`), `internal/recon/recon.go` (`ActionEnv` now carries `User`), `internal/auth` (`PermCapture` exists, gates nothing), `internal/recon/netdev/checks.go` (`CheckSpec`), `internal/recon/mdns` (own wire codec, raw sockets in the core), `internal/recon/dhcpd/proc_linux.go` (unprivileged uid with ambient `CAP_NET_RAW`), `internal/doh`, `internal/termsafe`, `internal/schema/firewall` (`ZoneRole`, merged), `internal/schema/catalog/gaps.go`.
- The image: `tcpdump` 4.99.6 ships (packages.txt), `af_packet` is loaded (modules.allow). No `lldpd`, no LLDP code, no `mdlayher/lldp` or `mdlayher/packet` (not in go.mod or vendor), no DNS client codec, no `drill`, `dig` or `kdig`. Fixed uids 990 to 993 are taken (build-rootfs.sh).
- Backends, from their documentation as known here; anything that decides the design and wasn't run is (unverified) and is measured in the lab pass: IEEE 802.1AB-2016 (LLDPDU, mandatory and basic TLVs, txFast, shutdown LLDPDU, the statistics counters), 802.1Q and 802.3 org TLVs; `tcpdump(1)` 4.99 (`--print`, `-Q`, `-U`, `-l`, `--immediate-mode`, `-C`/`-W`/`-G`, `-d`, the `-v`/`-e`/`-X`/`-A`/`-t` families) and `pcap-filter(7)` (`proto`, `vlan`, `ifindex`); `packet(7)` (`TPACKET_V3`, `PACKET_STATISTICS`, `PACKET_ADD_MEMBERSHIP`, `PACKET_IGNORE_OUTGOING`, aux VLAN data); the Linux receive path (taps before a bridge's or bond's rx handler and before the netfilter ingress hook); RFC 8484 (DoH), RFC 7858 (DoT), RFC 8914 (extended DNS errors), RFC 5001 (NSID); the AMD magic packet format.
- Mature platforms, described generically: neighbour tables with the switch's port, VLAN and capabilities; per-port LLDP mode; a packet capture page with interface, filter, size and time limits and a pcap download; a live flow view by address, port and protocol; a DNS lookup page with server, type and transport; wake-on-LAN from a list of hosts or DHCP leases.

## 1. The audit

**State**: **in** (catalogue right), **in, wrong** (catalogue disagrees with the backend, the code or the safety model), **missing**, **omit** (leave out, with reason). **Built** is what exists today; for all six objects it's nothing, so the column is left out.

### /system/lldp

| Row | Kind | State | Notes |
|---|---|---|---|
| interface | setting | in, wrong | Only an ethernet port or a bond. A bond row applies to its members: LLDP is per physical link, and a switch with LACP expects a frame on each member. A VLAN, bridge, tunnel or PPP row is refused (E-LLDP-2): LLDP is untagged and per link |
| mode | setting | in | |
| tx-interval | setting | in | Default from settings (below), so ports with no row have one |
| tx-hold | setting | in | 802.1AB msgTxHold, default 4 (range 2-10 kept; the standard's own range unverified) |
| advertise-mgmt-address | setting | in, wrong | Also `<interface>` (A-107), and each address must be the box's own (E-LLDP-4). One Management Address TLV per address, IPv4 subtype 1 and IPv6 subtype 2 |
| system-description | setting | in | |
| comment | setting | in | |
| port-description | setting | missing | Port Description TLV. Default the interface's `comment`, else its name |
| port-id-subtype | setting | missing | `interface-name` (default, subtype 5) or `mac` (subtype 3). Some switch tools key on one |
| capabilities sent | setting | omit | Fixed: router, enabled. Bridge too on a bridge port. Nothing an operator gains by lying |
| txFast (fast start on link up) | setting | missing (Later) | Built fixed at 802.1AB's 4 frames 1 s apart; a setting is Later |
| /settings default-mode | setting | in | |
| /settings system-name | setting | in | |
| /settings tx-interval, tx-hold | setting | missing | The defaults for ports with no row, which the catalogue lacked |
| /settings chassis-id | setting | missing (Later) | Built fixed: the lowest permanent MAC of the box's physical ports (subtype 4), stable across reboots, bonding and renames |
| neighbor-chassis-id, -port-id, -system-name, -mgmt-address, -ttl, last-seen | status | in, wrong | Right fields, wrong place: a port with no row has neighbours, and a port can have several. They move to a view, `/system/lldp/neighbor`, one row per neighbour |
| neighbor port-description, system-description, capabilities (system, enabled), chassis and port id subtypes | status | missing | Basic TLVs every switch sends |
| neighbor port-vlan-id, mac-phy (autoneg, speed, duplex), max-frame-size | status | missing | 802.1 and 802.3 org TLVs, read only. Shows a VLAN or MTU mismatch with the switch |
| neighbor unknown-tlvs | status | missing | Count of TLVs not decoded, so nothing is dropped silently |
| frames-sent, frames-received | status | in, wrong | Per port, so they move to a view, `/system/lldp/port` |
| port mode, why | status | missing | The mode in force and why: `row`, `zone roles: all wan`, `zone roles: internal`, `default-mode`, `not an ethernet port` |
| port frames-discarded, tlvs-discarded, neighbors-aged-out, too-many-neighbors, rate-limited | status | missing | 802.1AB's counters, plus ours |
| port sending-as | status | missing | The chassis id, port id and TTL actually sent |
| actions | action | in | None needed. Clearing neighbours is Later |
| two rows for one interface | validation | in | E-LLDP-1 |
| tx on a port whose zones are all wan or vpn | validation | in | W-LLDP-1 |
| tx on a bridge port with LLDP on the bridge | validation | in, wrong | Moot: a bridge row is refused. Replaced by W-LLDP-2: the bridge or port forwards LLDP (`group-fwd-mask` bit 14), so the switch also hears the far side's |
| a row on a bond and one of its members | validation | missing | E-LLDP-3 |
| omitted rows (proprietary protocols, MED, PoE, DCBX, dying-gasp, add-dns-entries, optional TLVs) | omit | in | `lldp-vlan-info` and `lldp-max-frame-size` are now received, not sent; sending stays omitted |
| Backend: `mdlayher/lldp`, `mdlayher/packet` | backend | in, wrong | Neither is vendored. A codec of our own (about 300 lines, as mDNS has) and `x/sys/unix` sockets, no new dependency (A-1539) |

### /tool/netwatch

With TOOLS-1's recommendation every row is **omit**, covered by `/routing/check`. The mapping is also the build list for the fallback.

| Row | Kind | State | `/routing/check` equivalent |
|---|---|---|---|
| name, comment, disabled | setting | omit | same names |
| host | setting | omit | `target`. A host name for `icmp` isn't offered there: a name with many addresses would probe one at random |
| type (icmp, tcp-conn, http-get, https-get, dns) | setting | omit | `type` icmp, tcp, http (+`http-tls`), dns |
| interval, timeout, startup-delay | setting | omit | same names |
| start-delay (Later) | setting | omit | `startup-delay` |
| ignore-initial-up, ignore-initial-down (Later) | setting | omit | `initial-state` and `startup-delay` |
| src-address, interface, routing-table (Later) | setting | omit | `source-address`, `source-interface`, `routing-table`, all MVP there |
| up-event, down-event | setting | omit | `event=yes` emits `routing.check.state`; a trigger names what to do |
| packet-count, packet-interval, packet-size, ttl | setting | omit | same names |
| thr-avg, thr-jitter, thr-loss-percent | setting | omit | `latency-threshold`, `jitter-threshold`, `loss-threshold` |
| thr-max, thr-stdev, thr-loss-count | setting | omit | Specialist; average, jitter and loss cover the need |
| accept-icmp-time-exceeded, early-success-detection, early-failure-detection | setting | omit | Omitted from `/routing/check` already, with reasons |
| port, thr-tcp-conn-time, thr-http-time, http-codes, check-certificate, certificate | setting | omit | `port`, `latency-threshold`, `http-expect-status`, `http-tls-verify`, `http-tls-ca` |
| record-type, dns-server | setting | omit | `dns-type`, `target` |
| status, since, done-tests, failed-tests | status | omit | `state`, `last-change`, `probes-done`, `probes-failed` |
| sent-count … loss-percent, rtt-* | status | omit | `sent`, `received`, `loss`, `latency-*`, `jitter` |
| tcp-connect-time, http-status-code, http-resp-time | status | omit | `latency`, `last-http-status` |
| ip, ip6, name-servers, mail-servers | status | omit | Omitted there; `/tool/dns-lookup` shows answers |
| test-now | action | omit | `probe-now` |
| the five validation rules | validation | omit | Each has its check counterpart |

### /tool/wol

| Row | Kind | State | Notes |
|---|---|---|---|
| mac | arg | in | |
| interface | arg | in | |
| port | arg | in, wrong | Later in the catalogue; one line of code, so MVP. Default 9 |
| password | arg | in, wrong | Later; trivial, so MVP. Write-only: never in status, audit or log |
| method | arg | missing | `udp` (default) or `ethernet` (ethertype 0x0842, a raw frame) |
| address | arg | missing | The UDP destination: default `255.255.255.255` bound to `interface`; `ff02::1` for IPv6 (all nodes on the link); or a directed broadcast or unicast address, to wake through another router |
| destination-mac | arg | missing | With `method=ethernet`: `broadcast` (default) or `target` (the frame sent to `mac` itself) |
| count | arg | missing | 1-5, default 1, 100 ms apart: some NICs miss the first |
| status | status | in, wrong | "None"; every tool keeps its last run: `sent-at`, `method`, `destination`, `packets`, `notice` |
| wake | action | in, wrong | Tools run with `run` (A-520): `run` it is, and the CLI's `wol` is `/tool/wol run` |
| wake-lease | action | in | Later |
| mac not a valid unicast MAC | validation | in | E-WOL-1 |
| interface doesn't exist or is down | validation | in | E-WOL-2 |
| interface in a WAN zone | validation | in, wrong | An action has no commit warning. It's sent, and the result's `notice` says the interface's zones are all `wan` or `vpn`, as LLDP's rows refuse nothing (A-720) |
| password not 4 or 6 bytes; `address` of a family the interface has no address in | validation | missing | E-WOL-3, E-WOL-4 |
| Backend: `mdlayher/wol` or plain UDP | backend | in, wrong | Not vendored. Plain UDP and an `AF_PACKET` frame, 30 lines (A-1538) |

### /tool/capture

| Row | Kind | State | Notes |
|---|---|---|---|
| interface | arg | in | Any interface, or `any`. Refused if missing (E-CAPTURE-2, missing from the catalogue) |
| filter | arg | in | Passed after `--`, so a filter can never be read as an option |
| direction | arg | in | |
| output (file, stream, both) | arg | in, wrong | The catalogue streams pcap frames for the UI to decode; 06-webui says the text is tcpdump's own. One tcpdump: `-l` text to the caller, and `-w <file> --print` when `save=yes`. Replaced by `save` |
| save | arg | missing | yes (default), no. A run nobody watches needs `save=yes` (E-CAPTURE-3) |
| file-name | arg | in | `[A-Za-z0-9._-]`, 1-64, no leading dot, not already there (E-CAPTURE-4). Generated otherwise: `<interface>-<utc time>.pcap` |
| size-limit | arg | in, wrong | `-C` with `-W 1` truncates and starts the file again at the limit, losing what was captured. The core stops the run at the limit (checked 4 times a second), and the dataset's quota is the hard stop. Range 1 MB to the free quota |
| file-count, rotate-seconds | arg | in | Later (TOOLS-3) |
| count | arg | in | `-c` |
| duration | arg | in | Default 5 min, at most 1 h |
| max-packet-size | arg | in | `-s` |
| only-headers | arg | in, wrong | `-s 96` cuts IPv6: 14 + 4 + 40 + extension headers + 60 for TCP is past 96. `-s 192` |
| promiscuous, buffer-size | arg | in, wrong | Later; each one flag, so MVP |
| verbosity | arg | missing | 0-3, `-v` to `-vvv`. In the tcpdump window |
| link-header | arg | missing | `-e`. In the tcpdump window |
| payload | arg | missing | none, hex (`-X`), hex-with-link (`-XX`), ascii (`-A`). In the tcpdump window |
| timestamp | arg | missing | default, absolute (`-tttt`), delta (`-ttt`), since-start (`-ttttt`), none (`-t`) |
| use-dns | arg | missing | No by default, `-nn`. Yes drops `-n`: each address seen sends a query from the box, which the capture then sees |
| quiet | arg | missing | `-q` |
| exclude-own-session | arg | missing | Yes by default. Adds `and not (host <caller> and tcp port <service port>)` for the API or SSH session asking, so a streamed capture of that interface doesn't capture its own output without end. Shown in `command`. Replaces the catalogue's warning |
| timestamp-precision, timestamp-type, zone | arg | missing (Later) | `--time-stamp-precision=nano`, `-j`; a zone as `-i any` with `ifindex` terms (libpcap support unverified) |
| src/dst/ip-address, ports, services, mac-address, size | arg | in | Helpers. Prefixes of either family compile to `net` |
| ip-protocol | arg | in, wrong | `ip proto` is IPv4 only. Compiles to `proto <p>`, which pcap-filter reads as IPv4 or IPv6 |
| vlan | arg | in | Compiled first: `vlan` moves the offsets of what follows |
| running, command, packets, dropped-by-kernel, bytes-written | status | in | |
| captures | status | in, wrong | Lists filters and users, which hold addresses: moves to the `list` action, which needs `capture` |
| received-by-filter, dropped-by-interface | status | missing | tcpdump's exit summary |
| stopped-by | status | missing | count, size, duration, stop, caller-gone, quota, error (with tcpdump's words) |
| lines-skipped | status | missing | Lines a slow caller missed; the pcap still has them (06-webui) |
| runs | status | missing | Each run going: user, interface, started, bytes |
| start, stop | action | in, wrong | Tools use `run` and `stop` (A-520) |
| download | action | in | Streamed in 64 KiB chunks with `?stream=1`; `offset` and `length` (≤ 4 MiB) when not; `sha256` at the end |
| delete | action | in | |
| list | action | missing | The saved captures: name, size, user, start, end, interface, command, packets |
| filter fails `tcpdump -d` | validation | in | E-CAPTURE-1, with tcpdump's words |
| size-limit over free space | validation | in, wrong | Over the capture dataset's free quota (E-CAPTURE-5) |
| file-name with a separator | validation | in | Part of E-CAPTURE-4 |
| own management session | validation | in, wrong | `exclude-own-session` |
| file-count above 1 overwrites | validation | in | Later, with file-count |
| one per user, two in total | limit | in | E-CAPTURE-6 (TOOLS-3) |
| omitted rows (TZSP streaming, memory modes, filter-cpu, operator, quick) | omit | in | |

### /tool/traffic

| Row | Kind | State | Notes |
|---|---|---|---|
| interface | arg | in | Any interface, PPP and tunnels included (raw IP links) |
| src-address, dst-address, src-address6, dst-address6 | arg | in, wrong | Four fields because the first pass copied a platform's. A prefix knows its family: `src-address` and `dst-address` take either, with `!`, and `address` matches either end. The six rows become three |
| family | arg | missing | any, ipv4, ipv6 |
| direction | arg | missing | any, rx, tx (from `sll_pkttype`) |
| ip-protocol, port | arg | in | `port` matches either end |
| mac-protocol | arg | in | Later |
| vlan-id, dscp | arg | in, wrong | Later; read from the header anyway, so MVP |
| group-by, max-flows | arg | in | max-flows 10-10000, default 1000 |
| interval | arg | missing | How often a table is sent: 1 s default, 1-10 s |
| duration | arg | in | Default 5 min, at most 1 h |
| src/dst-address, ports, protocols, tx, rx, packets | status | in | |
| vlan-id, dscp | status | in, wrong | Later; MVP with the args |
| dropped-by-kernel | status | in, wrong | Later; a traffic run that drops undercounts, so it's MVP (`PACKET_STATISTICS` read directly, no library) |
| total, other, flows-folded | status | missing | The interface's totals, the folded remainder and how many flows it holds |
| family, first-seen | status | missing | Per flow |
| start, stop | action | in, wrong | `run`, `stop` |
| interface doesn't exist | validation | in | E-TRAFFIC-1 |
| v4 and v6 filters together | validation | in, wrong | With one field per end: `src-address` and `dst-address` of different families, or a family that contradicts `family` (E-TRAFFIC-2) |
| one per user, two in total | limit | in | E-TRAFFIC-3 |
| omitted rows (cpu, freeze-frame) | omit | in | |
| Backend: in the core with `mdlayher/packet` | backend | in, wrong | Not vendored; and parsing a busy link's headers in the core risks the core. A helper process (A-1537) |

### /tool/dns-lookup

| Row | Kind | State | Notes |
|---|---|---|---|
| name | arg | in | An address makes a PTR query |
| type | arg | in, wrong | Add HTTPS, SVCB, CAA, NAPTR, TLSA, SSHFP, DNAME, RRSIG, NSEC, NSEC3, CDS, CDNSKEY, and `TYPE<n>` |
| class | arg | missing | IN (default), CH: `version.bind` and `id.server` say which instance of a server answered |
| server | arg | in | Default the box's resolver on loopback |
| port | arg | in | 53, 853 for tls, 443 for https |
| protocol | arg | in, wrong | Add `https`: `/ip/dns doh-upstream` exists, so the omitted row's reason is stale |
| url | arg | missing | DoH URL, with `protocol=https`, as `doh-upstream` takes |
| tls-name | arg | in, wrong | Not required when `server` is a name (it's the name); required with an address and `tls-verify=yes` |
| tls-verify | arg | missing | Yes by default, against the same trust as the resolver's upstreams |
| recursion-desired, dnssec, timeout | arg | in | timeout 1-30 s |
| checking-disabled, edns-buffer-size | arg | in, wrong | Later; one flag each, MVP |
| src-address | arg | in, wrong | Later; MVP with `interface` and `table` below |
| interface, table, ipv6 | arg | missing | As `/tool/ping`: `SO_BINDTODEVICE`, the reserved marks with a temporary rule, the family of a server name. An IPv6 link-local server needs `interface` |
| edns, nsid | arg | missing | EDNS on (default) or off; ask for NSID (RFC 5001) |
| tcp-fallback | arg | missing | Yes by default: a truncated UDP answer is asked again over TCP, and `truncated` says so |
| answer, authority, additional, rcode, flags, time, server-used | status | in | Presentation format, one record a line |
| answered-from | status | in | Later |
| extended-error | status | missing | RFC 8914 code and text: why a SERVFAIL happened |
| nsid, size, truncated, edns-udp-size | status | missing | |
| tls | status | missing | Version, certificate subject, verified or why not |
| run | action | in | |
| name invalid | validation | in | E-LOOKUP-1 |
| tls without tls-name | validation | in, wrong | See tls-name (E-LOOKUP-2) |
| resolver access would refuse | validation | in | Notice in the result, not a warning (an action has no commit) |
| link-local server without interface; `interface` with `table` | validation | missing | E-LOOKUP-3, E-LOOKUP-4 |
| zone transfer | omit | in | |
| DNS over HTTPS | omit | in, wrong | Now MVP, above |
| client-subnet, cookie, trace from the root | arg | missing (Later) | Specialist |

### Counts

| Object | in | in, wrong | missing | omit |
|---|---|---|---|---|
| /system/lldp | 11 | 6 | 12 | 1 |
| /tool/netwatch | 0 | 0 | 0 | 20 |
| /tool/wol | 5 | 6 | 5 | 0 |
| /tool/capture | 18 | 9 | 14 | 0 |
| /tool/traffic | 9 | 7 | 5 | 0 |
| /tool/dns-lookup | 10 | 7 | 11 | 0 |
| **Total (156 rows)** | **53** | **35** | **47** | **21** |

Rows that group several fields count once. "missing (Later)" counts as missing.

## 2. The build design

### The safety model (A-1535)

| Tool | Permission | Audited | Limits | Captured data | Runs as |
|---|---|---|---|---|---|
| `/system/lldp` | path rules and commit, as any config; the views need read | config commits; each neighbour seen and gone is a log line under `system` (rate-limited) | tx 5-3600 s per port; rx at most 10 frames/s per port, 4 neighbours per port, 256 in all, over it counted | Neighbour fields are in memory only, shown through `termsafe` (a neighbour's name is hostile input) | the core, `AF_PACKET` |
| `/tool/capture` | `capture`, and write on the path for `run`, `stop`, `delete`; read for `list`, `download` | `tool.capture.start` before tcpdump runs (interface, the whole command, save file, limits), `tool.capture.stop` (by whom, why, counts), `tool.capture.download`, `tool.capture.delete` (user, or `expired`) | TOOLS-3; nice 10; one tcpdump per run | Text goes to the caller only; never kept in status, the log or the audit. pcap on the capture dataset only (TOOLS-2), 0600, deleted after 24 h | uid `flintcap` (uid and gid 989, fixed) with ambient `CAP_NET_RAW` only, `no_new_privs`, its own process group |
| `/tool/traffic` | `capture` | `tool.traffic.start`, `tool.traffic.stop`, as above | TOOLS-3; nice 10; ring of 4 MiB; snap 128 bytes; `max-flows` | Aggregates only, no payload; in the helper's memory while it runs | `flintwalld traffic`, re-executed as `flintcap` with `CAP_NET_RAW` |
| `/tool/wol` | `tools` | `action.run` with mac, interface, method, destination (never the password) | 1-5 packets per run, inside the eight-run cap | none | the core |
| `/tool/dns-lookup` | `tools` | `action.run` with name, type, server, protocol | one query (and one TCP retry), timeout ≤ 30 s, inside the eight-run cap | the answer, in the last run's status | the core |

Shared rules:

- **Permission in the engine.** `RunAction` maps `tool.CapturePaths` to `PermCapture` as it maps `tool.Paths` to `PermTools`. `stop` of another user's run is allowed to a `capture` holder and audited naming both. The `read` group has neither.
- **Who asked.** `ActionEnv` gains `Source` (the caller's address and the service port it came in on), filled from the actor, for `exclude-own-session` and the per-user caps. Console and system callers have none.
- **Nothing in status that holds packet contents.** `remember` for capture and traffic keeps the command, counts and `stopped-by`; never `lines`. A unit test fails if a stored status has `lines`.
- **Fail closed.** No capture dataset, no `flintcap` user, an unreadable quota, tcpdump missing: refused with the reason, nothing runs. A tcpdump or helper that dies ends the run with `stopped-by=error` and its stderr (through `termsafe`).
- **Nothing silent.** Kernel drops, interface drops, skipped lines, folded flows, rate-limited LLDP frames and too-many-neighbours are all counted and shown.
- **Restart of the core.** A run's processes are in the core's session and die with it; a capture file left behind is listed with `stopped-by=core-restart` from its sidecar. The sweep at start kills any `flintcap` process with no run (by recorded pid, command line checked).
- **HA.** Tools act on the node asked. Captures aren't synced. LLDP rows sync as interface config; each node announces its own identity.

### /system/lldp (A-1539)

- **Package** `internal/recon/lldp`, a recon subsystem. Desired: for each ethernet port (bond members in place of the bond), the mode from its row, else the zone-role rule (A-720: the zones of the port and of every interface on top of it, by `firewall.ZoneRole`; all `wan` or `vpn` is off, otherwise on), else `default-mode`. Actual: the sockets open. A change of zone role, interface, VLAN, bridge or bond membership reconciles it.
- **Socket.** One `AF_PACKET`, `SOCK_RAW`, `ETH_P_ALL` per port, bound to its ifindex, with a classic BPF filter for ethertype 0x88cc to 01:80:c2:00:00:0e, `PACKET_ADD_MEMBERSHIP` for that group and `PACKET_IGNORE_OUTGOING`. `ETH_P_ALL`, because a protocol-specific handler on a bond member doesn't see frames the bond takes, while taps run before a bond's or bridge's rx handler (unverified; T-LLDP-1 measures both).
- **Sent.** Chassis ID (MAC subtype, the lowest permanent MAC of the physical ports), Port ID (name or MAC), TTL (`tx-interval` × `tx-hold` + 1, at most 65535), Port Description, System Name (`system-name`, else `/system/identity`), System Description (`system-description`, else image name and version), System Capabilities (router; bridge on a bridge port), Management Address per `advertise-mgmt-address`, End. Fast start: 4 frames 1 s apart on link up and on a change. A **shutdown frame** (TTL 0) when a port stops sending: mode change, a zone turning all-WAN, interface removal, a clean core stop.
- **Received.** Our own decoder, bounds-checked TLV by TLV, unknown TLVs counted; neighbours keyed by port, chassis id and port id, aged by their TTL, removed by TTL 0. Strings are kept as bytes and shown through `termsafe`.
- **Views.** `/system/lldp/neighbor` (port, every received field, `last-seen`, `expires`) and `/system/lldp/port` (mode, why, sending-as, the counters).
- **Codes.** E-LLDP-1 two rows for one interface; E-LLDP-2 a row on an interface that isn't an ethernet port or a bond; E-LLDP-3 rows on a bond and on its member; E-LLDP-4 a management address that isn't the box's; W-LLDP-1 tx on a port whose zones are all `wan` or `vpn`; W-LLDP-2 the port or its bridge forwards LLDP (`group-fwd-mask` bit 14).
- **Hardware note.** Some NICs run an LLDP agent in firmware that takes the frames before the kernel. `frames-received 0` with a switch that sends is the symptom. Recorded for the real-hardware list, not built.

### /tool/capture (A-1536)

- **One tcpdump per run**, as `flintcap`: `tcpdump -i <if> -Q <dir> -s <snap> [-p] [-B <KiB>] -U -l --immediate-mode -nn [-v…] [-e] [-X…] [-t…] [-q] [-c <n>] [-w <file> --print] -- <filter>`. The filter is the helpers then `filter`, each bracketed, `vlan` first, joined with `and`, as one argv element. `command` is this line. `--print` needs tcpdump 4.99 (shipped; unverified on Alpine's build until the lab pass).
- **Before it runs:** `tcpdump -d -i <if> -- <filter>` as `flintcap`; a failure is E-CAPTURE-1 with its words. The quota's free space is read; E-CAPTURE-5 over it.
- **Stopping:** `count` (tcpdump), duration and size (the core, SIGINT), `stop`, the caller going (a watched run), the quota (tcpdump's write error). SIGINT, then SIGKILL after 3 s. The exit summary fills `packets`, `received-by-filter`, `dropped-by-kernel`, `dropped-by-interface`.
- **Streaming:** stdout lines go to `recon.Emit` as ping's do, through a bounded queue of 1,000 lines; past it lines are skipped and a `skipped <n> lines` line is sent, counted in `lines-skipped`.
- **Saved captures:** `<name>.pcap` and a `<name>.json` sidecar (user, times, interface, command, counts, `stopped-by`) on the capture dataset (TOOLS-2), the directory `flintcap`'s, 0700. `list`, `download`, `delete` (TOOLS-4). A sweep at start and hourly deletes those older than 24 h, audited.
- **Codes.** E-CAPTURE-1 filter refused by tcpdump; E-CAPTURE-2 no such interface; E-CAPTURE-3 an unwatched run with `save=no`; E-CAPTURE-4 a bad or taken file name; E-CAPTURE-5 over the free quota; E-CAPTURE-6 over the run caps; E-CAPTURE-7 no capture dataset or capture user.

### /tool/traffic (A-1537)

- **A helper**, `flintwalld traffic` (hidden subcommand), run as `flintcap` with ambient `CAP_NET_RAW`, nice 10, arguments as JSON on stdin, one JSON table per `interval` on stdout, which the core relays through `recon.Emit` as a run's lines. A panic or a hostile packet takes down the helper, not the core.
- **Socket.** `AF_PACKET`, `SOCK_DGRAM`, `ETH_P_ALL`, `TPACKET_V3` ring (4 blocks of 1 MiB), a BPF that returns 128 bytes. `SOCK_DGRAM` gives the network header on every link type (ethernet, PPP, WireGuard), with the protocol in `sll_protocol` and the VLAN in the aux data (the kernel untags before taps). Direction from `sll_pkttype`.
- **Parsed:** IPv4 (fragments past the first have no ports and count as `fragment`), IPv6 with the extension-header chain inside the 128 bytes (hop-by-hop, routing, fragment, destination options, AH; ESP ends it), one inner 802.1Q tag (QinQ), TCP, UDP, SCTP ports, ICMP and ICMPv6 type and code, DSCP. Others by ethertype.
- **Aggregation** by `group-by`, top `max-flows` by rate, the rest folded into `other`; `total` from every packet; `dropped-by-kernel` from `PACKET_STATISTICS` each interval.
- **Flow offload.** A software flowtable's packets pass the taps on both sides (unverified; measured). Hardware offload is invisible, and said so in Help.
- **Codes.** E-TRAFFIC-1 no such interface; E-TRAFFIC-2 address filters of different families, or against `family`; E-TRAFFIC-3 over the run caps.

### /tool/wol and /tool/dns-lookup (A-1538)

- **WoL** in `internal/recon/tool/wol.go`. The packet: 6 × 0xff, 16 × the MAC, then the password. `udp`: a socket bound to `interface` with `SO_BROADCAST`, to `address:port`; `ff02::1%<if>` for IPv6. `ethernet`: an `AF_PACKET` frame, ethertype 0x0842, to ff:ff:ff:ff:ff:ff or to the MAC. An output-policy drop (`EPERM`) is an error naming the firewall. The result's `notice` says when the interface's zones are all `wan` or `vpn`. Codes E-WOL-1 to E-WOL-4 as in the audit.
- **DNS lookup** in `internal/recon/tool/lookup.go`, with miekg/dns (TOOLS-5) for udp, tcp and tls, and `net/http` for https (RFC 8484 POST, the resolver's trust store). Binding as ping: `interface` by `SO_BINDTODEVICE`, `table` by the tools' reserved marks and temporary rule, `src-address`. The answer as presentation-format lines, one record each, plus the status fields. Codes E-LOOKUP-1 to E-LOOKUP-4.

### /tool/netwatch

Per TOOLS-1: catalogue rows move to Omitted, pointing at `/routing/check`; the gap entry goes. If the object is wanted: rows are `CheckSpec`s with `event=yes` on the existing worker, refused as any route's or peer's `check`, status read from the worker.

### IPv4 and IPv6

| Tool | IPv4 | IPv6 |
|---|---|---|
| LLDP | Management Address subtype 1 | subtype 2, a link-local refused as a management address. The frames themselves are layer 2 |
| capture | filters, helpers | `proto` not `ip proto`, `net` with a v6 prefix, snap 192 for `only-headers`, ICMPv6 seen |
| traffic | header parse | extension-header chain, v6 prefixes, WireGuard and PPP raw IPv6 |
| WoL | `255.255.255.255`, directed broadcast | `ff02::1%if`, a unicast v6 address |
| dns-lookup | v4 server | v6 server, link-local with `interface`, AAAA and PTR in `ip6.arpa` |

### Failure modes

| Failure | What happens |
|---|---|
| A port's LLDP socket can't open (interface gone, module missing) | That port's view says why; other ports carry on; drift retries each pass |
| A hostile LLDP frame | Dropped at the first bad length, counted in `frames-discarded`; the neighbour's other frames still count |
| tcpdump refuses the filter | E-CAPTURE-1 before anything runs |
| The capture dataset fills | tcpdump stops on its write error, `stopped-by=quota`, the file kept up to that point |
| The traffic helper dies | The run ends, `stopped-by=error` with its stderr |
| The core restarts mid-capture | tcpdump dies with it (same session); the file and sidecar remain, listed as `core-restart` |
| A caller too slow for the stream | Lines skipped and counted; the pcap is whole |

### The test plan

Expected values come from an independent reader: tcpdump at the peer (its own LLDP and WoL decoders), `tcpdump -r` on a saved pcap, iperf3's own rates, unbound's zone files. Every deny has a positive control. Both families everywhere.

| Test | What | Control | Break check |
|---|---|---|---|
| T-LLDP-1 (update) | A peer netns reads the box's frames with `tcpdump -v -e`: identity, rename followed, each role, a mixed trunk, a DHCP client on an internal port, a row on a wan port, both members of a bond, a bridge port; IPv4 and IPv6 management addresses; a shutdown frame on disable | The same port at role `internal` sends (vs `wan` silent); a `wan` row with `mode=tx-and-rx` sends | Role rule inverted; TTL 0 never sent |
| T-LLDP-2 (new) | Frames written as bytes in the test (not by our encoder) sent from the peer: neighbour fields, TTL expiry, TTL 0, a fifth neighbour counted, rate limit, truncated and overlong TLVs, escape codes in names shown safely; on a bond member and a bridge port | A frame to another group or ethertype is ignored | Length check off by one; termsafe skipped |
| T-TOOL-4 (new) | Capture on both families: N pings of each family from the peer and `tcpdump -r` counts N; helpers including `ip-protocol=tcp` catching IPv6 TCP; count, duration and size stop; quota stop; filter `-w /tmp/x` refused with no file; `exclude-own-session`; caps; tcpdump's uid and capabilities from `/proc/<pid>/status`; a payload marker sent in the captured packets is absent from status, log, audit and a backup export | The pcap has the marker; a user with `capture` runs it where `read` is refused; `ip-protocol=udp` doesn't catch the TCP | Filter placed before `--`; `lines` remembered; size check removed |
| T-TOOL-5 (new) | Traffic on both families against iperf3 flows through the box: rate within 10% of iperf3's; prefix filters with `!`; a WireGuard interface (raw IP); a flow in the software flowtable; `dropped-by-kernel` at line rate; helper uid and capabilities | A filter for the other family shows nothing; the flow with the filter removed shows | Direction swapped; v6 extension headers skipped wrong |
| T-TOOL-6 (new) | dns-lookup against unbound in a peer netns with known zones: A, AAAA, MX, TXT, CAA, HTTPS, PTR (v4 and v6), CH `id.server`, SERVFAIL with an extended error, truncation to TCP, tls and https with verification, a v6 link-local server with `interface`, `table` with its rule gone after; the DO, CD and RD bits read at the peer | A bad certificate refused vs a good one; without `interface` the link-local query refused | Truncation retry removed |
| T-TOOL-7 (new) | WoL read at the peer with `tcpdump -XX`: 6 × ff, 16 × MAC, password, port; udp to broadcast, `ff02::1` and a directed address; ethernet broadcast and to the MAC | The peer on another interface sees nothing; a down interface refused; `read` refused vs `full` allowed | MAC repeated 15 times |
| Unit | LLDP codec, traffic parser and capture argv builder fuzzed with hostile input; `TestSchemaMatchesCatalogue`; `noids_test.go`; each E-/W- code with a near miss | | `mutate.pl` on the new packages |

Costs measured once, not gated: forwarding throughput with a capture (no filter) and a traffic run on the forwarding interface at line rate, against none.

## 3. Build steps

One branch, one agent, a commit after each step, one lab pass at the end (an image build for the user and dataset, then T-LLDP-1/2 and T-TOOL-4 to 7 on one net VM).

1. **Shared and the two simple tools.** `CapturePaths` and `PermCapture` in `RunAction`; `ActionEnv.Source`; per-user caps; the audit events; `flintcap` uid and gid 989 in build-rootfs.sh; the capture dataset in the installer and `fw-mounts`. `/tool/wol` and `/tool/dns-lookup` (miekg/dns vendored, per TOOLS-5). Unit tests.
2. **`/tool/capture`**: argv builder, `-d` check, run, stream, stop, limits, sidecar, `list`, `download`, `delete`, the sweep.
3. **`/tool/traffic`**: the helper, the ring, the parser, aggregation, relay.
4. **`/system/lldp`**: codec, sockets, the role rule, tx and rx, views, codes.
5. **Netwatch** per TOOLS-1, then the catalogue: every row above made true, test rows T-LLDP-2 and T-TOOL-4 to 7 in 12-testing.md, the six `gaps.go` entries removed, `noids_test.go`, break checks.
6. **Lab pass**, then a progress row.
