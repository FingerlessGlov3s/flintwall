# Status and observability

If you can't see why something is broken, a feature isn't finished. Each object's status fields are as much a part of its spec as its settings, and are listed in [settings/](settings/README.md).

## Principles

1. **Status shows the kernel's truth, not config.** If they differ, show both and flag it.
2. **Every failure gives a reason:** the last error, when it happened, and how often.
3. **Everything is reachable the same way:** the same data in a UI window, `monitor` in the CLI, and `/rest/.../status`.
4. **Silence is a bug.** Nothing is dropped, skipped or ignored without something visible saying so.

## Status examples

These are the depth expected. The full lists are in the catalogue.

| Object | Status includes |
|---|---|
| PPPoE client | State, uptime, service name, AC name, AC MAC, session id, MTU, MRU, local and remote address, auth method, DNS offered, IPv6 interface id, last disconnect reason, reconnect count |
| L2TP client | State, uptime, peer host name, vendor name, firmware revision, peer IP and port, tunnel and session ids, MTU, MRU, addresses, retransmits, last result and error code |
| WireGuard peer | Current endpoint, last handshake, rx, tx, rates, allowed addresses, owner |
| Any interface | Live RX and TX rate, packet rate, utilisation, peak, and a small graph of the last 5 minutes |
| Ethernet | Link, negotiated speed and duplex, driver, firmware, errors per type, per-queue counters, last link change, link-down count |
| BGP peer | State, uptime, last error and notification, prefixes received, accepted, filtered and advertised, capabilities, timers |
| Route | Active or not, origin, reason if inactive, gateway reachability, health check state |
| Zone pair | Tracking mode, offload, rule counts, drops, connections |
| Rule | Packets, bytes, last hit |
| CAKE shaper | Tin stats, drops, marks, delay, backlog, flows |
| DHCP lease | State, expiry, hostname, vendor class, classes, relay information, DNS names registered, aliases populated, a delegation's route. Events `dhcp.lease.bound`, `renewed`, `changed`, `removed` and `dhcp.address.registered` on the bus, and a history row per binding (A-421) |
| DHCP server and relay | Kea's own statistics, its config hash, sockets and version, other servers seen on a LAN, and each relay's counters, with a reason for every drop |

## Logging

**`flintwall-logd` does it,** a process of its own, so logs keep flowing with the core stopped, crashing or not yet started (A-302). It owns `/dev/log`, reads the kernel's log and the firewall's NFLOG group, and runs by the last config the core gave it, kept on the state dataset. How it talks to the core, its privileges and its place in the boot are in [02-architecture.md](02-architecture.md#logging).

Topics are listed in [settings/system.md](settings/system.md#systemloggingrule), with where each comes from.

**Rules route topics and severities to actions:** memory ring, disk with rotation, remote syslog (RFC 3164, RFC 5424, CEF, or GELF for Graylog, over UDP, TCP or TLS). Remote actions can queue on disk through an outage, and deliver in order afterwards, each message numbered so a collector sees a gap. The worker may use half the box's memory (at least 1 GiB), and a commit warns (W-LOG-7) when remote `queue-size` plus `memory-lines` over memory actions, at an estimated 1 KiB a line, could pass half of that.

**Nothing silent, for the log itself:** a message dropped anywhere is counted where it was dropped. At the sources: `/dev/log` when logd is behind, the kernel's ring overrunning, and NFLOG, from the gap in its sequence numbers. At each action: its rate limit, a full queue, a failed send. Each count is in status, rising counts raise an alarm, and an action that dropped messages gets a line saying how many. A writer on `/dev/log` is never held up waiting for logd (A-433).

**Firewall logs** follow one format, so external tools can extract fields:

```text
fw:<from>><to>:<rule name or default-action> ...
```

Logging is per rule, and per pair for the default action (`log-default`). Both are off by default, as an internet-facing pair would otherwise fill the logs. Everything is rate-limited, with rate-limit drops counted. **The zone matrix shows which pairs have logging off,** so a silent drop is something you can see and change. Logs from the router itself use the configured source address.

**Disk logs** live on their own dataset with a quota, so a log flood can't fill the root or config. Compression is on, and sync is standard: logd syncs only what it acknowledges, and writes the rest in batches each second (A-432).

## The Log section

`/log` is where you answer "what happened, and when?". PPPoE and L2TP drops and reconnects, link changes, stale WireGuard handshakes, BGP changes and trigger firings all appear there with reasons and durations, and survive a reboot. Each PPPoE and L2TP client also keeps a [session history](settings/interfaces-vpn-ppp.md): one row per session, with how long it lasted, why it ended, and how long it was down before. See [settings/system.md](settings/system.md).

## Firewall log and connections

The web UI's Firewall window has two tabs (A-4721). **History** is what the firewall allowed and denied over time: each new connection from its connection record, with its zones, the rule that allowed it, the NAT rule and both the original and translated addresses, marked open while the kernel still tracks it; each denied attempt; and each logged packet with no connection. The core merges the connection log and the packet log into it, one row a decision, so a rule's `log=yes` line of a connection it allowed is that connection's row and not a second one, and the log prefix is in the details only ([/firewall/history](settings/firewall.md#firewallhistory)). **Connections** is what the kernel tracks now, with bytes and rates. The menu's System log is everything the box logs, the firewall's packet log among it.

See [06-webui.md](06-webui.md#firewall-window-history) for search, grouping and event details.

**Is a rule used?** Every rule, NAT row and mangle row, and each pair's default action, shows its packet and byte counters and its last hit: when its counter was last seen to move, about, to within the time between two reads of the counters, or never since the core began watching it (A-4722). This is what tells you a rule on a stateless pair is used, as a stateless pair has no connections to record.

**Long-term history:** the box keeps about a week of connection records. Sending the `connection` topic to Graylog keeps them for as long as you like, as searchable fields: which address went where, what it was translated to, and under which rule, recorded when each connection starts. See [settings/firewall.md](settings/firewall.md#firewallconnection-log).

## Audit log

Separate from general logs and never rotated silently. It records who, when, from where, and what changed:

- Commits, rollbacks, safe mode events, reverts
- Managed-layer writes, with the owner
- Logins, failures, tokens used, sessions killed
- Addon install, enable, disable, capabilities approved
- Secret writes, by reference only
- Shell access
- Updates and boot environment changes

It can be sent off-box in real time. Entries are hash-chained, so gaps are detectable.

## Metrics

| Where | What |
|---|---|
| UI graphs | 30 days on box: 1-minute resolution for 48 hours, 5-minute for 30 days (D-10) |
| Prometheus | `/metrics` on an explicitly granted zone, with a read-only token |
| SNMP | Interface counters, CPU, memory and temperature, for existing systems |

Stored series: interface traffic and errors, zone pair traffic, tunnel handshake age and traffic, route-check latency and loss, BGP prefixes, conntrack use, CPU, memory, temperature, disk and pool health. Per-connection data isn't stored.

**Cost:** fixed size, about 50 MB for a box with 40 interfaces (estimate, to be measured). Written in batches every few minutes, on a dataset with its own settings, to limit SSD wear. Losing a few minutes on power failure is acceptable.

**Built so far:** interfaces' traffic, average and peak each way, fed by the one-second sampler and read at `/rest/metrics/traffic` (A-4320, A-4321). The other series and the Prometheus endpoint are owed (M8-4B-METRICS).

## Health and alarms

`/system/health` lists current problems with a severity, cause and link to the relevant window. The UI's top bar shows the count.

A sensor the board does not really have (the fan header of a fanless unit reads 0 RPM, and a case with no switch reports its intrusion switch as set) is set to be ignored with a row of `/system/health/sensor`, named by the sensor's id as `/system/health/sensor-reading` lists it. It raises nothing from then on, an alarm it had clears at the next reading, and it stays in the list as ignored with the reason. Removing the row, or setting `ignore=no`, brings the alarms back. The web interface offers it on a sensor's row and on an alarm about one (Ignore this sensor).

```
/system/health/sensor add sensor="it8786/it8786.2608/fan1" ignore=yes comment="fanless unit"
/system/health/sensor add sensor="it8786/it8786.2608/intrusion0" ignore=yes comment="no chassis switch"
/system/health/sensor-reading print
```

An input that reads what nothing wired to it reads (-70 C) is shown with no value, as no probe, and is left out of `/system/resource`'s temperatures.

Sources: drift, failed verify, commits needing attention, degraded addons, WAN or BGP down, certificate expiry, disk or pool problems, mirror degraded, temperature, conntrack near full, update available, security update overdue, and an Alpine branch nearing end of support.

Alarms go to log actions, and [triggers](15-triggers.md) can watch the same states and send webhooks. The event stream is available to addons.

## Debug tools

| Tool | What it does |
|---|---|
| `/firewall/simulate` | Offline decision: route, zones, pair, rule, NAT |
| `/tool/firewall-trace` | Real packets traced through the rules |
| `/firewall/rule compile` | The real nft, from the candidate |
| `/routing/bgp/peer received-routes`, `advertised-routes` | Before and after filter |
| `/tool/capture` | Capture with a BPF filter, streamed to the UI or saved as pcap, with limits on size and time |
| `/tool/traffic` | Live per-flow traffic on an interface |
| `/firewall/alias-list lookup` | Which aliases an address is in, and why, including through nesting |
| `/tool/ping`, `/tool/traceroute`, `/tool/dns-lookup` | Choose source, interface, table, size, DF |
| `/interface/pppoe-client scan` | Which concentrators and services answer on this port |
| `/system/drift` | What differs between desired and actual state |
| `/system/health` action `support-bundle` | Status, logs and config, with secrets excluded, for bug reports |

The web UI is built around this: open Interfaces, Routes and the firewall log side by side, on one screen ([06-webui.md](06-webui.md)).
