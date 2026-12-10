# Addons

An addon extends the firewall by managing parts of it, as a first-class citizen. A VPN manager addon owns a WireGuard tunnel's current peer and address. The UI shows those live values with a "managed by" badge, and no commit is involved.

## Principles

1. **An addon is a process, not a script.** No embedded language.
2. **Addons change the firewall only through the API,** the same one the UI and CLI use. They never run `ip`, `wg` or `nft`.
3. **Ownership is declared and visible.** What an addon can touch is in its manifest, granted by the operator, and shown in the UI.
4. **The platform keeps state correct.** Commits, rollbacks and reboots preserve what addons set, so addons don't need repair loops (R-50).
5. **Least privilege.** Unprivileged, sandboxed, signed.

## Why a process and not an embedded language

The obvious alternative is embedding a scripting language such as Lua, Starlark or WASM in the daemon. We chose separate processes for these reasons:

| | Separate process | Embedded language |
|---|---|---|
| Isolation | Enforced by the kernel: uid, namespaces, seccomp, cgroups | Depends on the sandbox being correct, inside a process with root-level reach |
| A bug or crash | Takes down the addon | Can take down or stall the control plane |
| Real clients | Full language, TLS pinning, sockets, long-running loops | Limited by what the host exposes. Real work tends to move to a binary anyway |
| Testing | Normal unit tests, on a dev machine, against a fake API | Needs the host runtime |
| Language | Any that can do HTTP over a Unix socket, with a Go SDK provided | One |
| Long-running | Natural | Awkward |

The cost is a little more memory per addon, which is acceptable on a box with gigabytes of RAM. WASM has real isolation and was the closest alternative, but it would still need its own host API and networking story, and would add a runtime to the base OS.

## What an addon package contains

A signed archive (`.fwa`), the format `fw-addon` packs. It holds plain files only, each listed with its hash in a signed index, and nothing of it runs at install:

```text
manifest.json        identity, API version, capabilities, resources, objects and UI
bin/x86_64/<binary>  static binary
docs/                optional, shown in the UI
```

An addon's own config objects, their status fields and their grants are inside `manifest.json`, under `objects`. There is no separate schema directory.

### Manifest

`manifest.json`, read strictly: a key the core does not know is an error, not ignored. This is the shipped `vpn-manager`'s, shortened:

```json
{
  "name": "vpn-manager",
  "version": "1.2.0",
  "api-version": 1,
  "publisher": "example",
  "description": "Keeps VPN WireGuard tunnels connected, with forwarded ports",
  "min-platform": "1.0.0",
  "processes": [{"name": "main", "binary": "bin/x86_64/vpn-manager"}],
  "capabilities": {
    "claims": [{"path": "/interface/wireguard", "fields": ["private-key"]}],
    "publish": ["/interface/wireguard/peer", "/ip/address"],
    "events": ["interface.state", "managed.release"],
    "read": ["/interface/wireguard", "/addon/vpn-manager"],
    "secrets": true,
    "notify": true,
    "set-ports": true,
    "network": {
      "outbound": [{"ports": ["tcp/443", "udp/any"], "why": "the provider's API, and its WireGuard servers"}],
      "listen": [{"proto": "udp", "port": 5351, "why": "what it listens for"}]
    }
  },
  "resources": {"memory-max": "64M", "cpu-weight": 50, "pids-max": 32},
  "objects": [{"path": "tunnel", "kind": "collection", "key": "name", "title": "Managed tunnels", "help": "...", "fields": [], "status": [], "grants": []}],
  "ui": {"section": "VPN", "label": "VPN Manager"}
}
```

The capabilities, each shown at install for approval: `claims` (rows and fields it may ask to own), `publish` (dynamic entries it may write), `routes`, `events` (from the catalogue below), `read` (paths it may read), `secrets`, `notify` (queue webhooks to URLs set in its own config rows, A-717), `set-ports` (A-710), `host-metrics` (A-815), and `network`: `outbound` (what it may send off the box, each with its reason), `listen` (the ports and multicast groups it listens on), `bind-to-device` (A-780), `ping` and `local`. `cache` and `ha` are in the format and checked, but nothing acts on them yet, and install says so.

A manifest of `api-version` 1 that names a path schema version 7 split (`/ip/address`, `/ip/neighbor`, `/ip/settings`, `/ip/settings/interface`) in `claims`, `publish` or `read`, or reads a prefix over one, is read as naming its `/ipv6` twin too, and nothing else of `/ipv6`, so an approved addon may do what it could when the table held both families (A-5222). The built-in addons name both tables.

## The two kinds of addon state

An addon uses two kinds of state, and each works the same way as the rest of the system.

| Kind | Example | Goes through commit? | In rollback? |
|---|---|---|---|
| **Addon config:** what the operator wants | Region, which tunnels to manage, port names | Yes | Yes |
| **Managed state:** what the addon does at runtime | Current server, peer key and endpoint, tunnel address, forwarded port number | No | No |

This is the answer to "it should manage the tunnel, without needing a commit". The operator commits *intent* through normal config, and the addon handles *runtime* with no commit (D-03).

### Addon config

The addon's schema adds paths such as `/addon/vpn-manager/tunnel`. They get `add`, `set`, `print`, tab completion, REST and a UI window automatically, and go through the normal commit pipeline, including validation, diff, safe mode and rollback. Validation can call the addon, with a time limit, for checks only it can do.

### Claims

```text
/addon/vpn-manager/tunnel add interface=vpn0 region=uk
/commit
```

Committing this grants the addon a claim on `/interface/wireguard/vpn0`, for the fields in its manifest. Revoking the config releases the claim.

After that:

- The addon writes `address` and `peer` directly: `PATCH /rest/managed/interface/wireguard/vpn0`. Each write is atomic, validated, audit-logged and reconciled only for that object.
- `mtu`, `comment`, zone membership and all other unclaimed fields stay with the operator and go through commit.
- A person can't edit a claimed field: `field is managed by vpn-manager`.
- A commit never disturbs claimed state. A rollback never restores an old peer.

### Publishing lists and services

An addon writes dynamic entries with its name as the owner, such as a forwarded port in `/firewall/service-list vpn_torrent`. Normal, operator-owned NAT and filter rules reference that service, and pick up changes at once, without a commit.

A VPN's forwarded port is always a dynamic service (A-710). The operator makes the service, hands it over with `owner=addon:vpn-manager`, and names it in the tunnel row's `port-service`, which grants the addon `set-ports` on it. The addon sets its ports to the provider's port through `POST /addon/set-ports` on its socket, and empties them when there's no port. The operator's own `dest-nat` and filter rows name it with `dst-service`, mapping the port to anything they like, or keeping it the same with `to-ports=same`, which is what a peer-to-peer program needs, as it tells its peers the port it listens on. `notify-url` tells the program inside when the port changes. The ports count only while the addon runs and owns the service, so a disabled addon's port closes.

A device's UPnP or PCP mapping goes in a [port map](settings/firewall.md#firewallport-map) instead: protocol and external port to an inside address and port, which one `dest-nat` row and one filter row of the operator's name (A-333).

An addon that publishes rows can list the ones it has published under a path, with `GET /addon/published?path=<object path>` on its socket (the SDK's `Published`), which answers `{"ids": [...]}`. The owner is the addon's, from its socket, so the list holds its own rows only and never another addon's, and a path it has not published under is an empty list. `port-mapping` uses it at start and after each event connection is made again to withdraw entries no instance holds, such as ones whose ids were lost with its state file (A-2490).

The local ports an addon's manifest declares in `network.listen` are kept out of every port map while the addon is enabled: the core refuses an entry on one as `E-FW-56`, as it does the web, API and WireGuard ports, and a container's published ports (A-2491).

This is how an addon affects policy without writing firewall rules (R-53). The rules stay visible, in one place, and owned by the operator. If a list or service is empty, its rules match nothing, so the failure is closed.

### Routes

An addon can declare routes, in tables granted to it. They're stored in the managed layer and treated by the reconciler like any other route: re-installed when an interface returns, and shown in `/ip/route` or `/ipv6/route` with origin `addon:vpn-manager`. The table's terminal blackhole is added by the platform, so there's nothing for the addon to get wrong.

### Secrets

An addon asks for its secrets through the API and gets them only at runtime. Operators enter them through a normal secret field. Addons can write secrets too, such as a generated private key. The store keeps them encrypted, and nothing returns them to anyone but the owning addon. A secret field may be on any of its own objects, its settings row `/addon/<name>` included (A-782).

What an addon reads is bound to where it got it (A-793). Of a field it claims, it reads only a value it wrote itself, plain, to that row and field: the core records the reference it made for that value in the addon's managed record, and serves that reference and no other, and only while the claim stands, not while a value is held frozen under `on-release=keep`. A managed write or publish that gives `{"secret-ref": ...}` is refused, as a reference learned from a read would point the field at a secret the addon was never given; its own current reference sent back is no change. Of its own objects, it reads what the operator set there. Every read, and each refusal, is in the audit log without the value.

## Status and UI

An addon's UI is **generated from its schema**, using the same components as every other window: tables, forms, status panels, graphs and action buttons. An addon can't ship its own JavaScript in v1, which keeps a third party's code out of the admin's browser session.

Status is published through the API. It appears in the addon's window, the object's window (an owned tunnel's window shows the addon's status), and `/system/addon` for health.

## Lifecycle

| Action | What happens |
|---|---|
| Install | Verify signature, show requested capabilities for approval, create the user and data dataset, register the schema. Doesn't start it. |
| Enable | Start under the supervisor. Claims and published data activate. |
| Disable | Stop it. Published list entries and routes are removed, and claimed fields follow `on-release`: `keep` or `clear`. Nothing is left loaded (R-55). |
| Upgrade | Verify, then keep the data and managed state as they are: the core runs no migration of its own, so an addon that changes its data does so itself on start. If the new version fails its health check, return to the previous version. |
| Uninstall | Refused while its config objects exist. Data kept unless `purge=yes`. |
| Crash | Restart with backoff. Managed state stays in the kernel, so a VPN tunnel keeps working while its manager restarts. Status shows `degraded`. |

## Sandbox

Each addon runs with:

- Its own uid and gid, and no capabilities.
- A mount namespace: read-only system, a private ZFS dataset at `/data`, private `/tmp`.
- Only its own API socket, scoped to its manifest and grants. Through it an addon reaches objects within its read scopes, read-only actions on them included, and its managed state, and nothing that spans the box: export, history, diffs, the audit log, status, alarms and the commit pipeline answer 403 (A-794). A read scope never covers secrets, users or another addon's objects, whatever prefix the manifest names (A-795).
- Its calls are bounded on the core's side (A-800): at most 32 connections at once, idle ones closed after two minutes, 64 KiB of headers, 1 MiB event frames and 64 problems a validate reply; secret reads and `set-ports` spend from its write bucket and log lines from one of 20 a second; an addon's `error` is logged as a warning; row status is kept only for its own rows that exist, 4096 at most.
- seccomp with a default profile, and Landlock where available: TCP binds only to its listen ports and an ephemeral port, as a client socket from a chosen source address takes (A-787), and TCP connects to its outbound ports, the box's resolver on 53 and its `local` ports (A-798). The socket options that pick an interface are the manifest's to grant, below. The filter also holds `socket` to stream and datagram sockets (and sequenced-packet on Unix), with TCP, UDP, ICMP or ICMPv6, `ioctl` to a short list of requests, and refuses `TCP_ULP` and the socket filter options to every addon (A-798).
- A bind hook on its cgroup, an eBPF program the core attaches before it starts, refuses with `EPERM` a TCP or UDP bind on any port but its listen ports and port 0, on both families, so it can't take a port the box's own services use, such as a WireGuard listen port (A-799). Landlock has no UDP rules on 6.18.
- `/sys/class/net` and `/sys/devices` are masked, so the box's interfaces are the interface events' to give (A-798).
- No `/proc` (A-815). procfs shows every reader its own network namespace, which an addon shares with the box, so a `/proc` would give it the box's sockets, neighbours and routes, and no mount can hide them. An addon reads its own ids and limits by syscalls. The manifest's `host-metrics`, below, is the one way to any of it.
- cgroup limits for memory, CPU and pids.
- Outbound network filtered by `self -> <zone>` firewall rules, which can match this addon by uid: `addon=vpn-manager`. The operator may narrow it to some interfaces of those zones with `outbound-interfaces` (A-781).

Binding a socket to an interface doesn't need root when the socket isn't already bound (Linux 5.7 and later; read on 6.18 in the lab), so an addon can reach a VPN server's internal address through its tunnel without a route. Since any process may, the sandbox decides which addons can (A-780). The seccomp filter refuses, with `EPERM`, `setsockopt` of each option that picks an interface unless the manifest grants it:

| Option | Granted by |
|---|---|
| `SO_BINDTODEVICE`, `SO_BINDTOIFINDEX` (both families) | `bind-to-device` |
| `IP_UNICAST_IF`, `IPV6_UNICAST_IF` | `bind-to-device` |
| `IPV6_PKTINFO` set as an option, which later sends on an unbound socket leave by | `bind-to-device` |
| `IP_MULTICAST_IF`, `IPV6_MULTICAST_IF` | `bind-to-device`, or a `listen` with a `multicast` group, whose joins on an interface send from it |

Reading an option back, receive flags such as `IP_PKTINFO`, multicast joins and every other option are let through. The grant names no interface. An addon with `bind-to-device` may bind to any, as the approval says (`bind sockets to any interface`), because nothing at the bind can hold it to some: seccomp can't read a name or index passed by pointer, and the firewall can't see which interface a socket is bound to. Where its packets leave by is the firewall's, below.

Some ways to pick an interface aren't socket options, and seccomp can't see them: a send's `IP_PKTINFO` or `IPV6_PKTINFO` control message, and an IPv6 link-local address's scope id, both in memory the filter can't read. They work for a datagram socket (UDP, ping) with no grant. For those, as for a bound socket, the firewall holds: the addon's own chain lets it out only to its `outbound-zones`, by the interface a packet actually leaves by, and a kill switch for its uid needs the uid's `from=self` drop as well as its routing (A-779).

The operator holds an addon to some interfaces with `/system/addon outbound-interfaces` (A-781). It's the one place that sees every way of picking an interface, since it reads the interface each packet actually leaves by: the addon's own chain drops, and counts in `addon_<name>.iface`, anything the addon sends off the box by an interface the list doesn't name, bound or not, by a control message or a scope id, on both families. The drop comes before the chain's established accept, so a connection whose route moves to another interface, as when a tunnel goes down and the default takes over, is held too: for an addon, the list is a kill switch that doesn't depend on routing. Before it come only replies to what the addon serves and its announcements from its listen ports, which are its `listen-zones` grant, and traffic to the box itself is the chain's resolver and local lines, as before. A packet with no connection tracked is no reply, so it meets the drop. Empty, the default, is any interface of the granted zones, and the chain is as it was. A listed name need not exist: nothing leaves by it until it does, as with a zone's interfaces, and an interface renamed or removed stops matching. The name is the one the packet leaves by in the output path: a VLAN's or a tunnel's own, a bridge rather than its ports. A tunnel whose driver keeps the sending socket, as GRE does, sends its encapsulated packets as the addon's, so they meet its chain again by the underlay (T-ADDONIF-2): an addon's traffic into a GRE tunnel leaves by the tunnel, and its GRE packets are dropped by the underlay, by the interface drop when only the tunnel is listed, and otherwise by the chain's final drop, as GRE isn't a port a manifest can ask for. So an addon can't use a GRE tunnel today, list or not; WireGuard's packets weren't tested this way. Status shows what's held, a line a granted zone, and W-ADDON-2 warns of a listed interface in none of its zones.

### Host metrics

A monitoring addon may ask for `host-metrics` (A-815). The approval screen shows it as "read the box's CPU, memory, load, uptime, disk and interface counters", and an upgrade that adds it asks again. It gives the addon exactly these six files, read-only, at their usual paths, and nothing else of `/proc`:

| File | What it holds |
|---|---|
| `/proc/stat` | CPU time by state, interrupts, context switches, forks since boot, boot time |
| `/proc/meminfo` | The box's memory |
| `/proc/loadavg` | Load averages and running tasks; the last pid is its own pid namespace's |
| `/proc/uptime` | Uptime and idle time |
| `/proc/diskstats` | Each block device's I/O counters |
| `/proc/net/dev` | Each interface's byte, packet, error and drop counters, IPv4 and IPv6 together, as the counters have no family |

Each is a read-only bind of the host's own file, not a procfs, so nothing else can be reached through it, and Landlock lets the addon read the six files but not list `/proc`. `/proc/net/dev` is the network namespace the addon shares, the box's, so it shows the box's interfaces, which is the point. Interface addresses aren't in it: those are the `interface.address` event's.

What stays out, with the grant or without, for good (owner, 2026-11-13): the connection tables (`/proc/net/tcp`, `udp`, `raw`, `unix` and the rest, both families), routes (`route`, `ipv6_route`, `fib_trie`), the neighbour table (`arp`; IPv6's isn't in procfs), addresses (`if_inet6`), protocol counters (`snmp`, `snmp6`, `netstat`, `sockstat`, `sockstat6`), multicast groups, and every process, the addon's own included. Per-process data would need a separate grant of its own, which isn't built.

## Signing

- Each install has a trust store. The project's key is included by default, and users can add their own.
- An unsigned or unknown-signer addon needs `/system/addon/settings allow-unsigned=yes`. This shows a permanent warning in the UI and is recorded in the audit log.
- Capabilities are shown and approved at install, and again if an upgrade asks for more or comes from another signer, or none (A-797). An approval is for one package: its hash covers the capability list, the signer, the publisher and the signed index's hash, so another package with the same list isn't installed by it.
- A manifest's text holds no control characters, and the CLI shows any it prints from the box escaped, so nothing a package or a running addon writes acts on the operator's terminal (A-796).

## API

- REST and WebSocket over a Unix socket, the same API as everything else, plus the managed and events endpoints.
- SDK: Go, Apache-2.0 (D-01), so addons can use any licence. It includes a fake server, so addon tests run with no firewall.
- Versioned with `api-version`. Breaking changes need a new major version, and the previous one stays supported for at least one release cycle.
- Events, each gated by the manifest's `events`: `commit.applied`, `interface.state`, `interface.address`, `routing.check.state`, `system.ha.state` (the box's HA role and its peer's), `managed.release`, `dhcp.lease`, `neighbor` and `trigger.addon-event`. There is no BGP session event.

## Reference addon: vpn-manager

The first addon, shipped in this repo, keeps VPN tunnels connected and forwarded ports alive. It proves the model, and it's the test for R-50 to R-56.

| Requirement | How it's met |
|---|---|
| Set the peer and address at runtime | Claim on the tunnel's `peer` and `address` |
| Survive commits with no repair loop | Managed layer. The tunnel's ifindex and session don't change on unrelated commits |
| Tunnel visible in UI with real address and peer | Normal interface window, with `managed by` badges |
| Publish forwarded ports | The ports of the [dynamic service](settings/firewall.md#firewallservice-list) its tunnel row is granted, set with `set-ports`, used by the operator's `dest-nat` and filter rows with `dst-service`, mapped however the operator says (A-710) |
| Reach the server's in-tunnel address | A socket from the tunnel's own address, so it doesn't ask for `bind-to-device` (A-780) |
| `0.0.0.0/0` must not capture the box | Allowed addresses never create routes, on any setting |
| Clients' route through the tunnel | A policy table with a route via the tunnel, plus the platform's terminal blackhole |
| Kill switch | Layers in [04-firewall.md](04-firewall.md). Nothing in the addon is needed |
| Addon crash | Tunnel keeps running. Status shows `degraded` |
| Standby of an HA pair | Holds no provider connection (A-3972): the peer, addresses, resolvers and forwarded port are withdrawn and the provider is asked for nothing; status shows `standby`. The active box connects |
| Addon disabled | Peer cleared by `on-release=clear`, so the table's blackhole drops client traffic |
| Credentials | Secret fields |

Its behaviour: keep the current server on restart; change server after 190 seconds without a handshake, at most every 5 minutes; refresh each port every 599 seconds; replace a port when its signature nears expiry or the provider refuses it; empty a port's service entry when it isn't active. These come from a working implementation, which will be reimplemented here against this API, without its workarounds.

## Other addons this model should support

**Port mapping,** UPnP IGD, NAT-PMP and PCP, is an addon built at M9, `port-mapping` (A-113). It's off until installed and configured, and works within limits: the zones it serves, the services, ports and port ranges a device may ask for, how many mappings each device may hold, and the longest lifetime. A device can only map to itself. Each mapping is a dynamic rule through the managed layer, shown in the firewall with its owner, device and expiry, and logged. PCP also opens IPv6 pinholes, within the same limits. `miniupnpd-nftables` 2.3.10 is in Alpine 3.24, but writes its own nft tables, so it could only be used if its rules went through the managed layer instead.

**Dynamic DNS** is built with `vpn-manager`, at M9: a box on a PPPoE WAN with WireGuard peers dialling in needs it, and so does a tunnel broker's record of the far end (A-107).

Used as a design check, not a commitment: ACME certificates, DNS blocklists, IDS output feeding an alias, a monitoring agent, and failover logic too complex for a [trigger](15-triggers.md).

## Not in v1

- Custom UI code in addons
- Addons writing firewall rules or chains directly
- A public addon catalogue, though the signing and format are ready for one
- Addons in languages needing a runtime on the base OS, unless they bring it in their own package
