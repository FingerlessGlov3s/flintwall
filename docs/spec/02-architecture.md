# Architecture

How the processes fit together. The single idea underneath: **one schema defines every setting, and one reconciler makes the kernel match it.**

## Processes

```mermaid
flowchart TB
  subgraph clients [Clients]
    browser[Browser]
    ssh[SSH client]
    tools[Monitoring and automation]
  end
  subgraph unpriv [Unprivileged]
    web[flintwall-web: TLS, sessions, static UI]
    flint[flint: CLI]
    addon[Addons: one uid each]
    logd[flintwall-logd worker: syslog, kernel log, NFLOG, delivery]
  end
  subgraph root [Privileged]
    core[flintwalld: schema, commit, reconciler]
    logdp[flintwall-logd parent: CAP_NET_ADMIN only]
  end
  subgraph daemons [Supervised daemons]
    bird[BIRD]
    pppd[pppd per session]
    dns[unbound]
    dhcp[Kea DHCP, both families]
    ra[radvd]
    ntp[chrony]
    sshd[sshd]
    ha[VRRP and conntrackd, if enabled]
  end
  kernel[(Kernel: links, routes, nftables, tc, WireGuard, L2TP)]
  browser --> web
  tools --> web
  ssh --> sshd --> flint
  web -->|Unix socket| core
  flint -->|Unix socket| core
  addon -->|Unix socket, scoped token| core
  core -->|Unix socket: config, own lines, reads| logd
  daemons -->|/dev/log| logd
  logdp -->|NFLOG sockets| logd
  core --> kernel
  core --> daemons
  daemons --> kernel
```

| Component | Runs as | Job |
|---|---|---|
| `flintwalld` | root, with only the capabilities it needs | Schema registry, config store, commit pipeline, reconciler, state watcher, secrets, event bus, supervisor |
| `flintwall-web` | `flintweb`, uid 988, no capabilities, `no_new_privs`, no supplementary groups | The web UI's and the REST API's network side (A-1531): TLS, the Host and origin checks, the headers, the connection and login limits, the login pages, and a proxy to the core's web socket. It gets its listening sockets from the core, and its certificate, key and settings on a tmpfs. The core checks passwords and holds the sessions (A-1560) |
| `flint` | The logged-in user | CLI. A thin client with no logic or privileges |
| `flintwall-logd` | `flintlog`: a parent with `CAP_NET_ADMIN` alone, and a worker with no capabilities | Rust (`rust/logd`, A-801). Owns `/dev/log`, reads `/dev/kmsg` and the firewall's NFLOG group, and delivers to memory, disk and remote collectors, with or without the core. See [Logging](#logging) |
| `flintwall-connlog` | `flintconn`, uid 992, no capabilities, `no_new_privs`, no supplementary groups | The connection log (A-765), its only engine (A-802), started and supervised by the core whenever `connection-log` is on: reads the netlink sockets the core opens and hands it, joins each connection, writes its line for the core to store and its entry to logd's socket for it. See [the Rust connection log](settings/firewall.md#the-rust-connection-log) |
| `flintwall-ctr fetch` | `flintwall-ctr`, uid 991, no capabilities and `no_new_privs` | A container pull's downloads, started by the containers component's manager for one pull and gone after it. See [containers.md](settings/containers.md) |
| Addons | One uid each, sandboxed | See [07-addons.md](07-addons.md) |
| Daemons | Each with its own user where it supports that | See [08-os-platform.md](08-os-platform.md) |

**Why split web from core:** the web server parses untrusted input from the network. A bug there shouldn't be a root compromise. It holds no secrets, and has only an authenticated session's access through the socket. Binding port 443 uses a socket handed to it at start, or `CAP_NET_BIND_SERVICE`.

## Schema registry

The most important component. Every path, field, type, default, range, help text and impact class is declared once, in Go, in a typed definition.

```go
var WireGuard = schema.Object{
    Path: "/interface/wireguard",
    Fields: []schema.Field{
        {Name: "mtu", Type: schema.Int(1280, 65456), Default: 1420,
         Impact: schema.Live, Group: "General",
         Help: "Tunnel MTU. Must fit inside the underlay's MTU."},
        {Name: "private-key", Type: schema.Secret, Impact: schema.Peer},
        // ...
    },
    Status: WireGuardStatus,
    Validate: validateWireGuard,
}
```

Everything else is generated or driven from it:

| Consumer | How |
|---|---|
| REST API and OpenAPI | Generated. Served at `/rest/schema` and `/rest/openapi.json` |
| CLI | Reads the schema at start: menus, completion, parsing, help |
| Web UI | Reads the schema at start: windows, forms, tables, validation hints |
| Docs reference | Generated at build |
| Test harness | Generates a read-back test per field (T-APPLY-4) |
| Catalogue check | Compares schema with [settings/](settings/README.md) (T-SCHEMA-3) |
| Addons | Register their schema at runtime, in the same format |

So a setting can't exist on one surface and not another. A hand-written Go definition was chosen over a separate schema language, so the compiler checks references, and the definitions sit next to the code that applies them.

## Config flow

```mermaid
flowchart LR
  cand[Session candidate] --> pipeline[Commit pipeline]
  pipeline --> running[Running config]
  managed[Managed layer] --> compile
  running --> compile[Compile: pure function]
  dyn[Dynamic state] --> compile
  compile --> desired[Desired state]
  desired --> rec[Reconciler]
  actual[Actual kernel state] --> rec
  rec --> ops[Minimal operations]
  ops --> kernelb[(Kernel and daemons)]
  kernelb -->|netlink events| actual
```

Details of commit and safe mode are in [03-config-and-commit.md](03-config-and-commit.md).

## Reconciler

One subsystem per kernel or daemon area, each implementing the same small interface.

```go
type Subsystem interface {
    Name() string
    DependsOn() []string
    Desired(*Effective) (State, error)      // pure
    Actual(context.Context) (State, error)  // reads kernel or daemon
    Plan(desired, actual State) []Op        // pure, minimal diff
    Check(context.Context, []Op) error      // daemon validators, no changes
    Apply(context.Context, []Op) error      // idempotent
    Verify(context.Context, State) []Drift
}
```

| Rule | Why |
|---|---|
| `Desired` and `Plan` are pure | Tests, previews and dry runs use the same code as real apply (R-05) |
| Plans contain only differences | R-01: a commit that doesn't touch WireGuard makes no WireGuard calls |
| Dependencies come from one graph | R-02: nothing can apply out of order |
| Verify reads the kernel | R-02: success means it's there, not that we asked |
| Each subsystem only owns what it created | Flintwall's routes carry a dedicated `proto` number. BIRD's and the kernel's routes aren't touched |
| A plan includes what an op destroys | Recreating a link takes its tunnel and routes with it, so that op lists them, later subsystems plan to remake them, and the preview says why (R-02, R-28) |

Optional interfaces sit beside this one. `Cascader` lets a subsystem drop from its actual state what an earlier op will destroy, in time for its own `Plan`, and take note of what one is about to make. An op says which with `Destroys` and `Makes`, by object or by scope, such as everything on one interface. `IDNeeder` asks for permanent numbers for things with no row of their own, such as a managed table per interface. `Failsafer` gives a last-resort state for when a revert has failed. `StatusSource` reports live status for rows, `ViewSource` answers read-only views such as `/interface`, and `ActionSource` carries out actions. `Preparer` fetches what compile will need, such as a hostname's address, so `Desired` stays pure. `ForeignReporter` lists what nobody here made, and `Alerter` reports conditions an operator has to hear about though nothing failed. `Plan` with a nil actual returns everything, for the full non-differential apply a failed revert uses. An object's own `Apply` then works out what's different from the kernel as it is by then, so even that disturbs nothing that's already right.

An apply runs creations and changes in dependency order, then removals in reverse, so the new is in place before the old goes.

### Subsystems and how each is applied

| Subsystem | Backend | Applied by |
|---|---|---|
| Links, GRE, IPIP, SIT, VXLAN | Kernel | Netlink, comparing each attribute byte for byte with what the kernel reports, and the ethtool ioctl. A WAN port's MTU or MAC change kills its PPPoE session, and the preview says so |
| WireGuard | Kernel | wgctrl, per peer. Never `wg-quick` |
| PPPoE | pppd, kernel PPPoE | Config file, supervised process per session |
| L2TP | Kernel L2TP, `go-l2tp` compiled in | Library, with pppd for the PPP session |
| Addresses, routes, rules, neighbours | Kernel | Netlink. Rules are written out, as the netlink package drops `suppress_prefixlength` on a table above 255 |
| IP settings | Kernel | `/proc/sys/net`, in three steps: box-wide and `conf/default` first, each interface before its addresses, and forwarding last, as IPv4 forwarding is decided per device (A-35) |
| Firewall | nftables | `nft -f -` as one atomic transaction, validated first with `nft -c` |
| Shaping | tc | Netlink through `florianl/go-tc`, which includes CAKE. If that falls short, the `tc` binary from `iproute2-tc` |
| BGP, OSPF, BFD | BIRD, built by us | Generated config, `birdc configure`, socket for status. It has no JSON output, so the parser is tested against the real binary |
| DHCP servers | Kea, `kea-dhcp4` and `kea-dhcp6` | Generated config, checked with Kea's own parser, applied by `config-reload` over a unix control socket, which also gives leases and statistics. Lease events from its `run_script` hook (A-301, A-420) |
| DHCP relays | The core | Sockets of its own, one relay per interface (A-304, A-427) |
| DNS | unbound | Generated config, `unbound-control` for live data |
| RA | radvd | Generated config, reload |
| NTP | chrony | Generated config, `chronyc` |
| VRRP, state sync | See [settings/ha.md](settings/ha.md) | Generated config |
| Containers | See [settings/containers.md](settings/containers.md) | Optional component |

**Why text for nftables:** `nft -f` gives atomic transactions, can be validated without applying, and its input is the same readable thing shown by the compile view. It does mean shipping the `nft` binary, which is small.

### Live events

A state watcher subscribes to netlink. When something changes outside a commit:

| Event | Reaction |
|---|---|
| PPP or tunnel interface appears | Apply its addresses, routes, shaper, MSS and sysctls. Rules already match by name |
| Interface vanishes | Routes through it show inactive and stay in desired state |
| Link down | Routes follow kernel behaviour. Status updates, health checks react |
| A route, address or rule we own disappears or changes | Restore and log it as drift. A subsystem whose repair fails doesn't hold back the rest: the pass skips only what follows it in the graph, and the `reconcile` alarm names each failure and each skip (A-1358). A commit still stops at its first failure and reverts |
| What a subsystem builds from the kernel changes, with the kernel still as the core left it | The pass applies the new build and logs it at info as following a change of our own, not as drift. The firewall's build reads the interfaces and addresses, and a commit or boot builds it before the links and addresses it makes are in, so the pass after them adds that interface's WAN guard, chains and sets; drift is only a table that differs from the firewall's own record of its last apply (A-5530) |
| Something we don't own appears (someone in a shell) | Shown under `/system/drift`, left alone |
| An interface's MTU drops under 1280 | The kernel removes its IPv6 with no error. An alarm is raised, and addresses, settings and routes come back when the MTU recovers, with no commit (D-73) |

### The periodic pass

Beside the events, a reconcile pass runs every 30 seconds (`--reconcile-interval`), so a change no event reports is found and put right within that period. It reads every subsystem once for its plan. When the plan is empty nothing was applied, so a subsystem that can verify against a read already made (`ReadVerifier`) is verified against that read rather than read again; when anything was applied every subsystem is read back after the apply (A-4601). The health check's persistent-drift alarm takes the drift the last pass noted, when it is under two periods old and of the running revision, and reads the kernel itself otherwise (A-4602).

The firewall's table is read again by a pass only when the kernel's ruleset generation has moved, an interface has come, gone or changed its MTU, or the core's own alias sets have changed, and in any case at least every 5 minutes (A-4605). The kernel moves the generation on every change to any table by anyone, so a rule removed or changed by hand is still found by the next pass. A rule's packet and byte counters for status are read from the kernel by netlink, with no `nft` process (A-4604). The boot menu's command line is read from its `.cmdline` section alone, not the whole 69 MB image (A-4600).

## Identity allocation

Marks, routing table ids and conntrack zones come from one persistent allocator (R-12). An id is assigned once to an object's permanent `id`, and never moved or reused.

Mark bits are split so features don't collide. The layout is in [settings/firewall.md](settings/firewall.md): packet, routing and CAKE tin marks on the packet, and connection marks, zone pins and the return path on the connection.

## Daemon supervision

`flintwalld` supervises its child daemons rather than leaving this to the init system. It knows when a child's config changed, can order restarts by the dependency graph, and can report state in `/system/service`. OpenRC handles early boot and starts `flintwalld`. If `flintwalld` crashes, the kernel keeps forwarding with the current rules, and children keep running. OpenRC restarts it, and it adopts existing state by reading the kernel, rather than resetting anything.

## Boot sequence

The firewall loads before any interface carries traffic, so there's no open window at boot (T-APPLY-6). The one port up before the core starts is the management port, behind a small fixed table, so a core that fails still leaves a way in. See [The core at boot](08-os-platform.md#the-core-at-boot).

1. Kernel boots. `ip_forward` is off. Root mounts.
2. Load modules from the allowlist. Set `modules_disabled` once the firewall has loaded and the watchdog driver is in (see [08-os-platform.md](08-os-platform.md#sealing)).
3. `flintwall-logd` starts, with the logging config it kept, and owns `/dev/log` from here on (A-435).
4. `flintwalld` starts, and loads the running config.
5. If a commit was interrupted or safe mode was active, resolve to the correct revision first.
6. Apply the firewall, and give logd the running revision's logging config.
7. Bring up links, tunnels, addresses, routes and rules, in graph order.
8. Set `ip_forward=1`.
9. Start the daemons: BIRD, DHCP, DNS, RA, NTP, SSH, web.
10. Start addons.
11. Report boot health for the update system ([09-updates.md](09-updates.md)).

## Logging

`flintwall-logd` is its own process, in Rust (`rust/logd`, A-801), so logs keep flowing when they matter most: with the core stopped, crashing or not started yet (A-302). It owns `/dev/log`, reads `/dev/kmsg`, and reads the firewall's NFLOG group. It routes each message by topic and severity to memory rings, files on the log dataset and remote collectors, and the core reads it for `/log`. Settings are in [settings/system.md](settings/system.md#systemloggingsettings).

| Part | Design |
|---|---|
| Protocol | A Unix stream socket, `/run/flintwall/logd.sock`, mode 0600, one JSON object a line each way: `hello`, `get-config`, `set-config`, `submit`, `read`, `follow`, `status`, `act`. Who may do what is from `SO_PEERCRED`: the core's uid everything, a reader group's members reading, and nobody else anything (A-430) |
| Config | Sent by the core after each commit that changes it, validated whole, kept on the state dataset and synced before it's used. logd starts with the last one it was given, or with the built-in rules if it's never had one (A-430, A-436) |
| The core down | logd carries on by its kept config: disk, remote, spools and all. A commit while logd is down writes the config where logd keeps it, and an alarm says logd isn't answering (A-431) |
| Back-pressure | Nothing waits on logd. `/dev/log`'s reader only copies into a bounded queue, every source hands over without waiting, and each remote action has its own queue and sender, so a dead collector holds up only itself. Every drop is counted where it happens, at the source, at the intake and at each action, and shown in status, with an alarm while it's rising (A-433) |
| Delivery | At least once to collectors, by the far end's TCP acknowledgement, with a sequence number in every format and the gap said where it is. An acknowledged `submit` is synced to disk (A-432) |
| Privilege | Two processes: a parent that keeps only `CAP_NET_ADMIN`, as `flintlog`, to bind NFLOG groups, and a worker with no capabilities and `no_new_privs` that does everything else (A-434) |
| Boot | In the boot runlevel, after the datasets and modules, before everything else that logs, and the core comes after it without needing it (A-435) |

## API

- **REST:** `/rest/<path>` with GET, PUT, POST, PATCH, DELETE. JSON. Field names are the same as the CLI's.
- **Candidates:** `X-Flintwall-Candidate: <id>` targets a session's candidate, and without it writes are refused. Reads default to running. `?view=effective` includes managed and dynamic with provenance. `/rest/candidate` starts and lists them, and a user can only see their own.
- **Sessions:** `POST /rest/session` starts one, and `X-Flintwall-Session` names it. Safe mode needs one, and a session belongs to the user who started it. `GET /rest/session/attach` holds a guard alive for as long as that connection stays open.
- **Control paths:** `/rest/commit`, `/rest/commit/confirm`, `/rest/diff`, `/rest/discard`, `/rest/rollback`, `/rest/history`, `/rest/safe-mode`, `/rest/safe-mode/heartbeat`, `/rest/export`, `/rest/import`, `/rest/audit`, `/rest/alarm`, `/rest/status` and `/rest/managed/<path>`. These are reserved, so no object can use them as a first path segment.
- **Selectors:** a row is named by its permanent id or its key, percent-encoded where it holds a slash: `/rest/routing/route/2001:db8::%2F32`. Any spelling of an address finds its row. The longest schema path wins, so `/a/b/peer` is the peer object, not row `peer` of `/a/b`.
- **Commit results:** a dry run and a commit return the same report. Its status code can't be mistaken for success: 200 for `applied`, `ok` and `no-change`, 409 for refused or unacknowledged, 422 for rejected, 500 for reverted.
- **Status:** `/rest/<path>/<id>/status` for one row; `/rest/<path>?view=status` for every running row of a path in one request, each with its status or the problems that kept it from being read. A listing is one read of what the rows share: a subsystem whose rows' status comes from one table or daemon answers it with one read (A-2930). `fields=` names status fields there, and keeps only those inside each row's `status`; a name the object has no status field of is refused (A-4261).
- **Subscriptions:** one WebSocket multiplexes live status, logs, commit events and safe-mode heartbeats.
- **Auth:** session cookie for the UI, scoped bearer tokens for tools.
- **Errors:** RFC 9457 problem JSON, with the path and field.
- The local Unix socket uses the same API, with peer credentials as the identity.

## Metrics store

A small fixed-size round-robin store on its own dataset, for interface, zone-pair, tunnel, route-check and system metrics, kept for 30 days at falling resolution (D-10). Written in batches to limit SSD wear. `/metrics` serves Prometheus format. See [10-observability.md](10-observability.md).

## HA seams

HA is a 1.0 feature, so its needs shape things now:

| Seam | Design |
|---|---|
| Commit log | Records are self-contained and ordered, so a peer can apply them in sequence |
| Node-specific fields | Marked in the schema, such as identity, management address, VRRP priority. Excluded from replication |
| Managed layer | Replicated separately, on its own stream, per [settings/ha.md](settings/ha.md) |
| Secrets | Sent inside the pair's mutual TLS, and stored by the receiver under its own master key (D-14). No pair key at rest |
| Safe mode | A guard is held on the primary only. Revert replicates as a normal commit |

## VRF seams

Routes, rules, routing protocol instances and addresses carry a VRF reference from the start, defaulting to `main`, so adding VRF doesn't reshape every object.

## Repository layout

```text
cmd/flintwalld/       core daemon
cmd/flintwall-web/    web front end
cmd/flint/            CLI
rust/connlog/         flintwall-connlog, the connection log (A-765)
rust/logd/            flintwall-logd: /dev/log, /dev/kmsg, NFLOG, delivery (A-302, A-801)
cmd/flintwall-ctr/    the container manager and shim, built only into the containers component, never the base image
internal/schema/      registry, with one package per config area, and catalog/ for T-SCHEMA-3
internal/store/       commit log, candidates, managed store, secrets
internal/commit/      pipeline, merge, lint, safe mode
internal/recon/       reconciler, with netdev/ for interfaces, tunnels, addresses, IP settings, routes, rules and health checks
internal/compile/     pure compilers: nft, BIRD, Kea, unbound, radvd, chrony
internal/daemon/      wires engine, reconciler and API, shared by flintwalld and the crash tests
internal/logd/        the core's end of flintwall-logd's protocol: its types, the client, the shipper, and logdtest's stand-in
internal/testbox/     a whole engine on a temporary directory, for tests only
internal/state/       netlink watcher, which asks the engine to reconcile
internal/api/         REST and WebSocket
internal/addon/       host side of addons
internal/container/   the containers component's pure parts: runtime config, seccomp, images, signatures, layers, lifecycle, logs
internal/metrics/     on-box store and Prometheus
sdk/                  addon SDK (Apache-2.0)
addons/vpn-manager/   reference addon
ui/                   web UI source
image/                image build: package manifest, module allowlist, overlay, and the containers component's build
installer/            ISO and wizard
test/                 lab, topology, matrix harness
docs/                 this spec, then user docs
```

## Key library choices

To be confirmed at implementation, by a short spike for each one. See [platform-facts.md](../design/platform-facts.md).

| Need | Choice |
|---|---|
| Netlink | `vishvananda/netlink` |
| WireGuard | `wgctrl-go`. Quiet upstream, but the kernel interface is stable |
| nftables | Generated text through `nft`, not a library |
| Ethtool | The ioctl directly, as `mdlayher/ethtool` has no pause or feature calls (A-30) |
| Shaping | `florianl/go-tc` |
| Connection log | `florianl/go-nflog`, `ti-mo/conntrack`, both used in spike 04 |
| Logging | `flintwall-logd` is Rust: std and system calls declared by hand for NFLOG, `/dev/kmsg` and the privilege split, as A-439's reader of its own, and rustls with the RustCrypto provider for TLS to a collector, the only crates, pinned in `rust/Cargo.lock` (A-801) |
| DNS lookup | `miekg/dns` v1, vendored unmodified (A-1574): the codec for `/tool/dns-lookup` over udp, tcp and tls. DoH is our own `net/http` code |
| TPM | `go-tpm` |
| L2TP | `go-l2tp`, vendored with patches for the status fields we need |
| HTTP | Standard library |
| UI build | Vite. Output embedded in `flintwall-web` with `embed.FS`. No Node on the box |
