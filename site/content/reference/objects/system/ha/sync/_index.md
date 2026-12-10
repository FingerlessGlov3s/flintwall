---
title: "HA sync"
description: "The dedicated sync link: conntrackd's connection state sync, and the replicator's config and runtime streams."
object: "/system/ha/sync"
generated: true
---

Path: `/system/ha/sync`

The dedicated sync link: conntrackd's connection state sync, and the replicator's config and runtime streams.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `interface` | text, up to 15 characters |  | restart | The interface of the dedicated sync link between the two boxes. It sits in the built-in zone ha-sync, and must carry no virtual address and not be tracked. A config secondary takes its users, groups, tokens and keys from the primary, so this needs a group that holds every permission, never an API token, and the current password from a web session. |
| `local-address` | address |  | restart | This box's address on the sync link. Different on each box. Not link-local. A config secondary takes its users, groups, tokens and keys from the primary, so this needs a group that holds every permission, never an API token, and the current password from a web session. Stays on this box and isn't sent to an HA peer. |
| `peer-address` | address |  | restart | The peer's address on the sync link, in the same subnet as local-address. Different on each box. A config secondary takes its users, groups, tokens and keys from the primary, so this needs a group that holds every permission, never an API token, and the current password from a web session. Stays on this box and isn't sent to an HA peer. |
| `port` | int, 1 to 65535 | `3780` | restart | The port conntrackd syncs connection state on: UDP, or the multicast group's. |
| `conntrack-sync` | yes or no | `true` | restart | Run conntrackd to sync connection state. Off gives failover with config sync, but established connections do not survive it. |
| `config-sync` | yes or no | `true` | live | Replicate the shared config from the primary to the secondary. The pair's channel runs either way, for heartbeats, the runtime stream and the checks made at connect. |
| `config-port` | int, 1 to 65535 | `8731` | restart | The TCP port of the config replicator (TLS), listening on local-address only. |

### conntrackd {#group-conntrackd}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `sync-mode` | one of ftfw, alarm, notrack-replication | `ftfw` | restart | How connection state is synced. ftfw is reliable and the default. alarm resends the whole state periodically. notrack-replication is conntrackd's best-effort NOTRACK mode. |
| `transport` | one of udp, multicast, tcp | `udp` | restart | How the sync messages travel: udp, multicast (needs multicast-group) or tcp. tcp works only with notrack-replication. |
| `multicast-group` | address |  | restart | The multicast group address, used with transport=multicast. |
| `checksum` | yes or no | `true` | restart | Add a checksum to the sync messages, so a corrupted one is dropped. |
| `startup-resync` | yes or no | `true` | restart | Ask the peer for its whole connection state when conntrackd starts (conntrackd StartupResync). |
| `commit-timeout` | int, 0 to 86400 s |  | restart | Seconds conntrackd allows for committing the synced state into the kernel at takeover (CommitTimeout). Unset is automatic. |
| `purge-timeout` | int, 0 to 86400 s | `60` | restart | Seconds after which conntrackd removes an entry it has not heard about again (PurgeTimeout). |
| `expectation-sync` | one of auto, yes, no | `auto` | restart | Which connection-helper expectations (such as FTP data channels) are synced. auto: those of the helpers /firewall/helper rows use. yes: all helpers. no: none. |
| `tcp-window-tracking` | yes or no | `false` | restart | Sync TCP window tracking state too (conntrackd TCPWindowTracking). Off means flows recovered after failover are accepted liberally, with no sequence checks. |
| `disable-external-cache` | yes or no | `false` | restart | Put synced entries into the kernel at once, so there is no commit step at takeover (conntrackd DisableExternalCache). ftfw only. |
| `disable-internal-cache` | yes or no | `false` | restart | Do not keep conntrackd's own copy of this box's state (conntrackd DisableInternalCache). notrack-replication only. |
| `resend-queue-size` | int, 1 to 16777216 count | `131072` | restart | How many unacknowledged messages ftfw keeps for resending (conntrackd ResendQueueSize). |
| `ack-window` | int, 1 to 65535 count | `300` | restart | How many messages ftfw sends before it expects an acknowledgement (conntrackd ACKWindowSize). |
| `refresh-time` | int, 1 to 86400 s |  | restart | With alarm: seconds between resends of the whole state (conntrackd RefreshTime). |
| `cache-timeout` | int, 1 to 86400 s |  | restart | With alarm: seconds an entry is kept without a refresh (conntrackd CacheTimeout). |
| `send-buffer` | size, 1024 to 1073741824 bytes |  | restart | The send socket buffer size (conntrackd SndSocketBuffer). Unset is the system default. |
| `receive-buffer` | size, 1024 to 1073741824 bytes |  | restart | The receive socket buffer size (conntrackd RcvSocketBuffer). Unset is the system default. |
| `hash-size` | int, 1 to 16777216 count |  | restart | The size of conntrackd's hash table (HashSize). Unset is the package default. |
| `hash-limit` | int, 1 to 67108864 |  | restart | The most entries conntrackd holds (HashLimit). Unset is twice /firewall/conntrack max. |
| `netlink-buffer` | size, 1024 to 1073741824 bytes |  | restart | The netlink socket buffer conntrackd uses to read kernel conntrack events (NetlinkBufferSize). Unset is conntrackd's default. |
| `netlink-buffer-max` | size, 1024 to 1073741824 bytes |  | restart | The most the netlink buffer may grow to when events arrive faster than they are read (NetlinkBufferSizeMaxGrowth). |
| `netlink-reliable` | yes or no | `false` | restart | Ask the kernel to report conntrack events reliably, at some cost to forwarding when conntrackd falls behind (NetlinkEventsReliable). |
| `netlink-overrun-resync` | int, 1 to 3600, or one of none | `30` | restart | Seconds between full resyncs after conntrackd loses events, or none (NetlinkOverrunResync). |
| `event-iteration-limit` | int, 1 to 100000 | `100` | restart | How many kernel events conntrackd handles before checking its other work (EventIterationLimit). |
| `scheduler` | one of rr, fifo | `rr` | restart | The scheduling policy of conntrackd: rr (round robin) or fifo. |
| `scheduler-priority` | int, 0 to 99 | `99` | restart | The realtime priority of conntrackd, 0 to 99. |

### Filter {#group-filter}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `ignore-protocol` | list of one of tcp, udp, icmp, ipv6-icmp, sctp, dccp, udplite, gre, no repeats, at most 8 |  | restart | Protocols whose connections are not synced. |
| `ignore-address` | list of prefix, no repeats, at most 256 |  | restart | Addresses whose connections aren't synced, beside the automatic list. Never a VIP. |
| `filter-state` | list of one of syn-sent, syn-recv, established, fin-wait, close-wait, last-ack, time-wait, close, listen, no repeats, at most 9 |  | restart | TCP states synced. Empty is every state. |
| `filter-location` | one of kernel, userspace | `kernel` | restart | Where the sync filter runs: in the kernel, which is cheaper, or in conntrackd. |

### Replicator {#group-replicator}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `commit-queue-depth` | int, 1 to 100000 | `1000` | live | How many commits are queued for an unreachable secondary before a full snapshot is sent to it instead. |
| `runtime-state-sync` | yes or no | `true` | live | Replicate runtime state to the standby: DHCP leases, a DHCP client WAN's lease, alias entries added by rules, and addon state. |
| `runtime-delete-ack-timeout` | int, 1 to 60 s | `5` | live | Seconds a revocation (such as a deleted lease) waits for the standby's acknowledgement. |
| `runtime-rate` | int, 10 to 100000 count/s | `1000` | live | The most runtime-state messages sent a second. |

## Actions

### `resync-state` {#action-resync-state}

Ask the peer to send its connection state again (conntrackd -n).

### `commit-state` {#action-commit-state}

Commit the synced entries held in conntrackd's external cache into the kernel (conntrackd -c).

### `dump-caches` {#action-dump-caches}

Show conntrackd's internal cache (this box's state) and external cache (the peer's), with conntrackd -i and -e.

### `flush-caches` {#action-flush-caches}

Empty both conntrackd caches (conntrackd -f). Synced state is lost until it is synced again.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `confirm` | yes or no |  | live | Must be set to confirm, as emptying the caches is destructive. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/ha/sync` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/ha/sync` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/ha/sync` | Stage a whole-form save: fields left out go back to their defaults. |
| `POST` | `/rest/system/ha/sync/action/resync-state` | Run `resync-state`. |
| `POST` | `/rest/system/ha/sync/action/commit-state` | Run `commit-state`. |
| `POST` | `/rest/system/ha/sync/action/dump-caches` | Run `dump-caches`. |
| `POST` | `/rest/system/ha/sync/action/flush-caches` | Run `flush-caches`. |

### Changing a row

`PATCH /rest/system/ha/sync` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "send-buffer": 1024
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `resync-state` {#rest-action-resync-state}

Takes no arguments: send no body, or `{}`.

#### `commit-state` {#rest-action-commit-state}

Takes no arguments: send no body, or `{}`.

#### `dump-caches` {#rest-action-dump-caches}

Takes no arguments: send no body, or `{}`.

#### `flush-caches` {#rest-action-flush-caches}

Every argument is optional; one is shown.

```json
{
  "confirm": true
}
```

