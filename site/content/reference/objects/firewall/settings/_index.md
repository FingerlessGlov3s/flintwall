---
title: "Firewall settings"
description: "Global firewall settings: flow offload, logging and the connection log."
object: "/firewall/settings"
generated: true
---

Path: `/firewall/settings`

Global firewall settings: flow offload, logging and the connection log.

There is exactly one of these, and it always exists.

## Fields

### Logging {#group-logging}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `log-rate` | text, up to 32 characters | `10/second` | live | The most log lines a second, minute, hour or day, such as 10/second:20 with a burst. Used wherever a rule or policy row has no limit of its own. |
| `log-target` | one of kernel, nflog | `nflog` | live | Where firewall log lines go: kernel (the kernel log) or nflog (the log service, which keeps them and shows them in /log). |
| `log-group` | int, 0 to 65533 | `0` | live | With nflog: the netlink group number the lines are sent to, which the log service reads. |
| `log-snaplen` | int, 0 to 65535 bytes | `0` | live | With nflog: how much of each packet goes with its line. 0 is all of it. |
| `log-queue-threshold` | int, 0 to 65535 | `0` | live | With nflog: how many lines the kernel batches before sending. 0 sends each at once. |
| `set-size-warn` | int, 0 to 2147483647 count | `1000000` | live | Raise an alarm when one of an alias's sets holds more ranges than this, as huge sets use a lot of memory. 0 is never. |
| `log-unzoned-deny` | yes or no | `true` | live | Log packets dropped because they arrived on or were headed for an interface that is in no zone. |

### Forwarding {#group-forwarding}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `implicit-nd` | yes or no | `true` | live | Let IPv6 neighbour discovery and router advertisements through the box's own input and output, ahead of the rules. Turning this off stops IPv6 on the router. |
| `flow-offload` | one of no, software, hardware-if-available | `no` | live | Flow offload lets established connections skip the rules through a flowtable, for speed. no disables it. software uses the kernel's flowtable. hardware-if-available asks the NIC too, but behaves as software for now. Connections use it only in pairs with offload=yes. |
| `flow-offload-devices` | list of text, up to 15 characters, at most 256, or one of auto | `auto` | flap | The devices the flowtable covers. auto is the real devices beneath the interfaces that are in zones. |
| `flow-offload-counter` | yes or no | `true` | live | Count the bytes and packets of offloaded connections. Without it they stop counting once offloaded. Costs a little CPU. |
| `flow-offload-priority` | int, -1000 to 1000 | `0` | flap | The flowtable's priority in the ingress hook, -1000 to 1000. It has to come ahead of any other ingress chain that must see the traffic. |

### Connection log {#group-connection-log}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `connection-log` | yes or no | `true` | live | Keep the connection log: one record for each new connection. no keeps none, and the connection list stops showing which rule let each in. |
| `connection-log-retention` | duration, 0s to 365d | `7d` | live | How long connection records are kept, then deleted. Who talked to whom is sensitive, so it is limited by default. |
| `connection-log-quota` | size, 1048576 to 4398046511104 bytes | `536870912` | live | The most disk space the connection log may use. Past it, the oldest records are deleted first. |
| `connection-log-send` | one of start, both | `start` | live | start writes a record when a connection starts. both also writes one when it ends, with its duration and bytes. |
| `connection-log-denied` | yes or no | `true` | live | Also record denied connection attempts, rate-limited. Retransmits of one attempt make one record, with a count. |
| `connection-log-mangle` | yes or no | `true` | live | Add what mangle rows did, such as marks set and MSS clamped, to the records. |
| `connection-log-drop-noise` | list of text, up to 40 characters, at most 256 |  | live | Zone pairs, written FROM>TO, whose denied packets are left out of the connection log as only noise. Accepted connections on them are logged as on any other pair. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `flowtable-devices` | list of text, up to 256 characters, at most 4096 | The devices the flowtable covers now. Left out when it could not be read. |
| `offloaded-flows` | counter | How many connections are offloaded to the flowtable now. Left out when it could not be read. |
| `ruleset-hash` | text, up to 256 characters | A hash of the nft ruleset now applied, to compare two boxes or two times. |
| `last-commit` | time | When the firewall's ruleset was last changed. |
| `nft-version` | text, up to 256 characters | The version of nft on the box. |
| `kernel-version` | text, up to 256 characters | The version of the running kernel. |

## Actions

### `compile` {#action-compile}

Show the whole nft table the configuration compiles to, without applying it. Checks it with nft -c.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | A candidate's id. Without one, this compiles what's running. |

### `show-running` {#action-show-running}

Show the nft table that is applied now, as nft lists it.

### `flush-flowtable` {#action-flush-flowtable}

End offload for all connections, so they go back through the rules.

### `recent-log` {#action-recent-log}

Show the firewall's most recent log lines, from the log service. /log has them with everything else.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `limit` | int, 1 to 10000 |  | live | The most lines to return. 100 if unset. |
| `since` | int, 0 to 4611686018427387904 |  | live | Only lines after this sequence number. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-FW-13` | A shaped upper device with its lower device in the flowtable is an error, since the shaper would be bypassed. See qos.md. `Interface "{upper}" has a shaper, but flow offload includes its lower device "{lower}". Offloaded traffic would bypass the shaper. Remove "{lower}" from flow-offload-devices, or set offload=no on pairs using "{upper}".` With `flow-offload-devices=auto`, the lower device is left out automatically, and this appears as an info finding. |
| `W-FW-26` | `offload=yes` on any pair with `flow-offload=no` is a warning that it has no effect. |
| `W-FW-27` | A hardware-offload flow bypasses the host stack, including shapers, so hardware offload on a shaped path is a warning. Exact behaviour per NIC is `(unverified)`. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/settings` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/firewall/settings` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/firewall/settings` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/firewall/settings/status` | Read the live status. |
| `POST` | `/rest/firewall/settings/action/compile` | Run `compile`. |
| `POST` | `/rest/firewall/settings/action/show-running` | Run `show-running`. |
| `POST` | `/rest/firewall/settings/action/flush-flowtable` | Run `flush-flowtable`. |
| `POST` | `/rest/firewall/settings/action/recent-log` | Run `recent-log`. |

### Changing a row

`PATCH /rest/firewall/settings` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "connection-log-quota": 1048576
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `compile` {#rest-action-compile}

Every argument is optional; one is shown.

```json
{
  "candidate": "example"
}
```

#### `show-running` {#rest-action-show-running}

Takes no arguments: send no body, or `{}`.

#### `flush-flowtable` {#rest-action-flush-flowtable}

Takes no arguments: send no body, or `{}`.

#### `recent-log` {#rest-action-recent-log}

Every argument is optional; one is shown.

```json
{
  "limit": 1
}
```

