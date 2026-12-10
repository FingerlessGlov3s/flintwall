---
title: "DHCP server settings"
description: "What every DHCPv4 server shares: kea-dhcp4's lease handling, threads, sockets, logging and the forensic log."
object: "/ip/dhcp-server/settings"
generated: true
---

Path: `/ip/dhcp-server/settings`

What every DHCPv4 server shares: kea-dhcp4's lease handling, threads, sockets, logging and the forensic log.

There is exactly one of these, and it always exists.

## Fields

### Leases {#group-leases}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `decline-probation` | duration, 0s to 365d | `1d` | live | How long an address a client declined is held before it's used again. |
| `reclaim-interval` | duration, 1s to 1d, or one of none | `10s` | live | How often expired leases are reclaimed. none leaves them until a client wants the address. |
| `max-reclaim-leases` | int, 0 to 1000000 | `100` | live | Leases reclaimed at most in one go. 0 is no limit. |
| `max-reclaim-time` | int, 0 to 100000 ms | `250` | live | The longest one reclaiming pass may take, in milliseconds. 0 is no limit. |
| `unwarned-reclaim-cycles` | int, 0 to 1000 | `5` | live | Reclaiming cycles that leave leases behind before Kea warns. |
| `hold-reclaimed-time` | duration, 1s to 365d, or one of none | `1h` | live | How long a reclaimed lease is kept, so a returning client gets its address back. none removes it at once. |
| `flush-reclaimed-interval` | duration, 1s to 1d, or one of none | `25s` | live | How often reclaimed leases past hold-reclaimed-time are removed. |
| `lfc-interval` | duration, 1s to 7d, or one of none | `1h` | live | How often kea-lfc compacts the lease file, which stops it growing without limit. |
| `lease-checks` | one of none, warn, fix, fix-del, del | `warn` | live | What Kea does with a stored lease that no longer fits its subnet when it loads the leases: none ignores it, warn logs it, fix moves it to a fitting subnet, fix-del does that or deletes it, and del deletes it. |

### Clients {#group-clients}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `echo-client-id` | yes or no | `true` | live | Send the client's identifier back in replies, as RFC 6842 asks. |
| `other-server-probe` | duration, 1m to 7d, or one of none | `1h` | live | How often each served interface is probed for other DHCP servers, besides at start. |

### Performance {#group-performance}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `multi-threading` | yes or no | `true` | live | Process packets on several threads. |
| `thread-pool-size` | int, 1 to 256 count, or one of auto | `auto` | live | Threads, with multi-threading. auto is one per CPU. |
| `packet-queue-size` | int, 1 to 65535 count | `64` | live | Packets queued per thread before more are dropped, with multi-threading. |
| `parked-packet-limit` | int, 0 to 65535 | `256` | live | Packets held while a hook, such as conflict detection's ping, works. 0 is no limit. |

### Sockets {#group-sockets}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `socket-type` | one of raw, udp | `raw` | live | raw answers clients that have no address yet directly. udp only works for relayed clients. |
| `outbound-interface` | one of same-as-inbound, use-routing | `same-as-inbound` | live | Where replies leave: back where the request came in, or wherever the routing table says. |

### Statistics {#group-statistics}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `statistic-sample-count` | int, 0 to 1000 | `20` | live | Samples Kea keeps of each statistic. 0 keeps by age only. |
| `statistic-sample-age` | duration, 0s to 1d | `0s` | live | The age of the oldest sample kept. 0 keeps by count only. |

### Logging {#group-logging}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `log-level` | one of error, warn, info, debug | `warn` | live | How much Kea logs: error, warn, info or debug. debug is very verbose. |
| `log-dhcp` | yes or no | `false` | live | Log every packet and lease decision, at info. |

### Forensic log {#group-forensic-log}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `forensic-log` | yes or no | `false` | live | Write a line for every lease handed out, renewed or released, to the log dataset, as some jurisdictions require. |
| `forensic-log-days` | int, 1 to 3650 | `90` | live | Days of forensic log kept. A file is written each day. |
| `forensic-request-format` | text, up to 1024 characters |  | live | A Kea expression whose value each line logs from the request, in place of the default text. |
| `forensic-response-format` | text, up to 1024 characters |  | live | The same for the response. |

### Compatibility {#group-compatibility}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `lenient-option-parsing` | yes or no | `false` | live | Take a packet with a badly formed option rather than dropping it. |
| `ignore-server-identifier` | yes or no | `false` | live | Answer a request naming another server's identifier, for a network that moved. |
| `ignore-link-selection` | yes or no | `false` | live | Ignore a relay's link selection sub-option, using giaddr instead. |
| `exclude-first-last-24` | yes or no | `false` | live | Never hand out .0 or .255 in a prefix wider than a /24. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | running, stopped (no server is configured), starting or failed. |
| `pid` | id | Kea's process id. |
| `uptime` | timespan | How long Kea has run, from status-get. Left out while it is not running. |
| `reloads` | timespan | Seconds since Kea's configuration was last reloaded, from status-get. Left out when it could not be read. |
| `sockets` | text, up to 256 characters | ready, retrying or failed, from status-get, with what failed. Left out when it could not be read. |
| `multi-threading` | yes or no | Whether Kea runs multi-threaded, from status-get. Left out when it could not be read. |
| `thread-pool-size` | gauge | Threads Kea runs, from status-get. Left out when it could not be read. |
| `packet-queue-size` | gauge | Packets Kea queues per thread, from status-get. Left out when it could not be read. |
| `config-hash` | text, up to 256 characters | Kea's hash of the config it runs, which the core checks against what it wrote. |
| `version` | text, up to 256 characters | Kea's version. |
| `last-error` | text, up to 256 characters | The last thing that went wrong starting or reloading it. |
| `lease-file` | text, up to 256 characters | Where its leases are. |
| `config-file` | text, up to 256 characters | The generated config, as written. |

## Actions

### `restart` {#action-restart}

Restart kea-dhcp4. Leases are kept; clients mid-transaction retry.

### `reclaim` {#action-reclaim}

Reclaim expired leases now.

### `reset-statistics` {#action-reset-statistics}

Set Kea's counters back to zero.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dhcp-server/settings` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/ip/dhcp-server/settings` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/dhcp-server/settings` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/ip/dhcp-server/settings/status` | Read the live status. |
| `POST` | `/rest/ip/dhcp-server/settings/action/restart` | Run `restart`. |
| `POST` | `/rest/ip/dhcp-server/settings/action/reclaim` | Run `reclaim`. |
| `POST` | `/rest/ip/dhcp-server/settings/action/reset-statistics` | Run `reset-statistics`. |

### Changing a row

`PATCH /rest/ip/dhcp-server/settings` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "forensic-request-format": "option[60].text == 'PXEClient'"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `restart` {#rest-action-restart}

Takes no arguments: send no body, or `{}`.

#### `reclaim` {#rest-action-reclaim}

Takes no arguments: send no body, or `{}`.

#### `reset-statistics` {#rest-action-reset-statistics}

Takes no arguments: send no body, or `{}`.

