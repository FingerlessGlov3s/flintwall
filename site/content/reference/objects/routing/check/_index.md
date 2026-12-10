---
title: "Health checks"
description: "Health probes."
object: "/routing/check"
generated: true
---

Path: `/routing/check`

Health probes. A check does not name what depends on it: a route, BGP peer or similar points at the check, and is held out while the check is down.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Stops the probe. Whatever depends on the check stays in its last state, with a warning. |
| `name` | text, up to 64 characters |  | live | **required** The name routes and other objects use to refer to this check. |
| `type` | one of icmp, tcp, dns, http | `icmp` | live | What to probe with: icmp (ping), tcp (connect), dns (a query) or http. Turn on http-tls for https. |
| `target` | list of address or name, or one of current-router, no repeats, at least 1, at most 16 |  | live | **required** The addresses to probe, one or more of one family, each probed on its own by the same path and settings. A host name for dns and http is refused until the box has its own resolver, so a check cannot depend on the route it controls. current-router, on its own, probes the router that holds the IPv6 default advertised to source-interface now (the check is named by ra-default-check of that interface's settings), and moves to the next router when the default does; until a router is heard the check is down. |
| `down-when` | int, 1 to 16, or one of majority, all | `majority` | live | How many targets must be failing for the check to go down: a number, majority (more than half) or all. With one target every value means one. |
| `up-when` | int, 1 to 16, or one of majority, all, auto | `auto` | live | How many targets must be passing for a down check to come back up: a number, majority, all, or auto, the fewest that rule out down-when (the number of targets less down-when, plus one). Raise it above auto so a set that flaps comes back only once more of it answers. |
| `port` | int, 1 to 65535 |  | live | The port to probe: 53 for dns, 80 for http (443 with TLS), required for tcp. Applies when `type` is not `icmp`. |
| `event` | yes or no | `true` | live | Emit a routing.check.state event and a log line each time the state changes. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Path {#group-path}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `source-address` | address, or one of auto | `auto` | live | The source address of the probes. auto lets the kernel choose. When set, the probe socket is bound to it. |
| `source-interface` | text, up to 15 characters |  | live | Bind the probe socket to this interface. A missing interface reports the check down. |
| `gateway` | address, or one of dhcp, current-router |  | live | Force the probe out through this gateway using a private route behind a rule at the top of the list, so the probe never depends on the route it controls. dhcp follows the router of the DHCP lease on source-interface, as the lease's default route does; until there is a lease the check has no path, and is down. current-router follows the router that holds the IPv6 default advertised to source-interface now, so a target past that router (such as one beyond the ISP's) is probed by whichever router has the default: it needs ra-default-check on that interface's settings to name this check, and until a router is heard the check is down. |
| `routing-table` | reference to `/routing/table`, or one of main, local, default | `main` | live | The table the probe's route is looked up in when gateway is unset. |
| `vrf` | text, up to 32 characters |  | live | The VRF to probe in. Anything other than main is refused until VRFs exist. |
| `fwmark` | int, 1 to 4294967295 |  | live | A firewall mark put on the probes, for the firewall or a rule of your own to act on. Not with gateway or a routing-table, which mark them already. |
| `dscp` | int, 0 to 63 | `0` | live | The DSCP value put on the probes, from 0 to 63. |
| `ttl` | int, 1 to 255 | `64` | live | The TTL or hop limit of the probes. |
| `flush-on-withdraw` | yes or no | `true` | live | When this check withdraws a route, end the connections NATed to the address of the interface that route went out by, as the route's own flush-on-withdraw does, unless the route sets its own. |

### TCP {#group-tcp}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `tcp-send` | text, up to 1024 characters |  | live | Bytes to send once the TCP connection is made. Applies when `type` is `tcp`. |
| `tcp-expect` | text, up to 1024 characters |  | live | Bytes the reply must contain for the probe to succeed. Applies when `type` is `tcp`. |

### DNS {#group-dns}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `dns-expect` | address |  | live | An address the answer must contain for the probe to succeed. Applies when `type` is `dns`. |
| `dns-name` | text, up to 253 characters |  | live | The name to ask for. The query goes to the target, not the local resolver. Applies when `type` is `dns`. |
| `dns-type` | one of A, AAAA, NS, MX, TXT, SOA | `A` | live | The record type to ask for. Applies when `type` is `dns`. |

### HTTP {#group-http}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `http-tls-ca` | text, up to 64 characters |  | live | A /system/certificate to check the server's certificate against. Refused for now, as the check does not read it yet: the system store is used. Applies when `type` is `http`. |
| `http-url-path` | text, up to 1024 characters | `/` | live | The path to fetch. Applies when `type` is `http`. |
| `http-host` | text, up to 253 characters |  | live | The Host header and TLS server name to send. The target when unset. Applies when `type` is `http`. |
| `http-tls` | yes or no | `false` | live | Use TLS for the http probe, which makes it https. Applies when `type` is `http`. |
| `http-tls-verify` | yes or no | `true` | live | Check the server's certificate. Off accepts any, which also accepts an impostor. Applies when `type` is `http`. |
| `http-expect-status` | text, up to 64 characters | `200-399` | live | The status codes that count as success: numbers and ranges such as 200-399. Applies when `type` is `http`. |

### Thresholds {#group-thresholds}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `loss-threshold` | int, 0 to 100 percent |  | live | Take the check down while loss over the window is above this percentage. Unset ignores loss. |
| `latency-threshold` | duration, 1ms to 1h |  | live | A reply slower than this counts as a failure. Unset ignores latency. |
| `jitter-threshold` | duration, 1ms to 1h |  | live | Take the check down while jitter over the window is above this. Unset ignores jitter. |

### Timing {#group-timing}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `interval` | duration, 1s to 1d | `10s` | live | Time between probe rounds, varied by up to 10% so checks do not synchronise. |
| `timeout` | duration, 100ms to 1h | `1s` | live | How long a probe waits for a reply before it counts as a failure. |
| `fail-threshold` | int, 1 to 100 | `3` | live | Failures in a row needed to take the check down. |
| `recover-threshold` | int, 1 to 100 | `3` | live | Successes in a row needed to bring the check back up. |
| `initial-state` | one of down, up | `down` | live | The state before any probe has answered. down keeps dependent routes out until the first success, so traffic does not start on an unproven path after a reboot. |
| `window` | int, 1 to 1000 count | `20` | live | How many recent samples loss, latency and jitter are worked out over. |
| `hold-down` | duration, 0s to 1d | `0s` | live | Once down, stay down at least this long, so a path that flaps does not take traffic each time it answers. |
| `packet-count` | int, 1 to 100 | `1` | live | Probes sent each interval, each counted as a sample, so loss shows within one interval. |
| `packet-size` | int, 0 to 65000 bytes | `56` | live | The ICMP payload size, in bytes. Applies when `type` is `icmp`. |
| `packet-interval` | duration, 1ms to 1m | `50ms` | live | Time between the probes of one round. |
| `startup-delay` | duration, 0s to 1d | `0s` | live | Hold the starting state for this long after the check starts, while samples still count. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | unknown, up or down. Can be used as a trigger condition. |
| `last-change` | time | When the state last changed. |
| `last-probe` | text, up to 256 characters | When the last probe ran, and its result. |
| `last-error` | text, up to 256 characters | Why the last probe failed, such as timeout, refused, wrong-status, no-route, blocked-by-firewall, invalid-argument or interface-missing. |
| `latency` | text, up to 256 characters | The last reply's time. Can be used as a trigger condition. |
| `latency-avg` | text, up to 256 characters | Average reply time over the window. Can be used as a trigger condition. |
| `latency-min` | text, up to 256 characters | Shortest reply time over the window. |
| `latency-max` | text, up to 256 characters | Longest reply time over the window. |
| `jitter` | text, up to 256 characters | Variation in reply time over the window. |
| `loss` | gauge | Percentage of probes lost over the window. Can be used as a trigger condition. |
| `sent` | counter | Probes sent since the check last restarted. |
| `received` | counter | Replies received since the check last restarted. |
| `probes-done` | counter | Probes finished since the check last restarted. |
| `probes-failed` | counter | Probes that failed since the check last restarted. |
| `last-http-status` | gauge | The status code of the last reply. http checks only. |
| `consecutive-failures` | counter | Failures in a row so far. |
| `consecutive-successes` | counter | Successes in a row so far. |
| `drives` | list of text, up to 256 characters, at most 4096 | Everything that depends on the check, and its state: each route, a DHCP or PPP default among them, by whether the kernel has it, and each BGP peer, HA tracker and shaper by what the check does to it. |
| `probe-path` | text, up to 256 characters | The source, interface, gateway and table the probes actually use, and the source addresses their replies are let back to. |
| `quorum` | text, up to 256 characters | How many targets are failing and passing, against down-when and up-when, such as 2 of 3 targets failing (down at 2 failing, up at 2 passing). |
| `targets` | list of record of target, state, last-probe, last-error, latency, latency-avg, loss, jitter, consecutive-failures, consecutive-successes, sent, received, at most 16 | Each target: its state, its last probe and error, latency, loss, jitter, failures and successes in a row, probes sent and replies. |

## Actions

### `probe-now` {#action-probe-now}

Runs one probe outside the schedule, and shows the result.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/check` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/routing/check` | Stage a new row. |
| `GET` | `/rest/routing/check/{selector}` | Read one row. |
| `PATCH` | `/rest/routing/check/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/routing/check/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/routing/check/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/routing/check/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/routing/check/{selector}/action/probe-now` | Run `probe-now`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/check/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/routing/check/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/routing/check` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "target": ["2001:db8::1"]
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/routing/check/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `probe-now` {#rest-action-probe-now}

Takes no arguments: send no body, or `{}`.

