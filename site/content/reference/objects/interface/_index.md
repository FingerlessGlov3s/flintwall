---
title: "Interfaces"
description: "Every interface the kernel has, whatever its type."
object: "/interface"
generated: true
---

Path: `/interface`

Every interface the kernel has, whatever its type. Writes go to the type's own path.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `name` | text, up to 15 characters | The kernel's name. |
| `default-name` | text, up to 15 characters | A physical port's name when first seen. |
| `type` | text, up to 128 characters | ethernet, vlan, bridge, bond, loopback, wireguard, gre, ipip, sit, vxlan and so on. |
| `flags` | text, up to 128 characters | X disabled, R running, S slave, D dynamic. |
| `disabled` | yes or no | The config asks for this interface down. |
| `running` | yes or no | Up, with a carrier. Can be used as a trigger condition. |
| `slave` | yes or no | A bond member or bridge port. |
| `dynamic` | yes or no | Not in the config: seen in the kernel only. |
| `owner` | text, up to 128 characters | What made it: static for a config row's, container/\<name> for a container's host end, kernel for a port or loopback no row names, external for anything else. |
| `mtu` | gauge | The MTU the kernel is using. |
| `l2mtu` | gauge | Linux has one device MTU, so this equals mtu. |
| `max-l2mtu` | gauge | The largest MTU the driver allows. |
| `mac-address` | MAC address | The address the kernel is using. |
| `rx-rate` | gauge | Bits per second received, sampled each second. |
| `tx-rate` | gauge | Bits per second sent. |
| `rx-packet-rate` | gauge | Packets per second received. |
| `tx-packet-rate` | gauge | Packets per second sent. |
| `rx-error-rate` | gauge | Receive errors per second. |
| `tx-error-rate` | gauge | Transmit errors per second. |
| `rx-drop-rate` | gauge | Receive drops per second. |
| `tx-drop-rate` | gauge | Transmit drops per second. |
| `utilisation` | text, up to 64 characters | Percent of the negotiated speed, each way. Empty with no real speed. |
| `peak-rx-rate` | gauge | Highest receive rate in the last 5 minutes. |
| `peak-tx-rate` | gauge | Highest transmit rate in the last 5 minutes. |
| `rate-history` | json | The last 5 minutes at one sample per second, for the small graph: a list of rx and tx bits per second. |
| `rx-byte` | counter | Bytes received, from a 64-bit counter, relative to the last reset-counters. |
| `tx-byte` | counter | Bytes sent. |
| `rx-packet` | counter | Packets received. |
| `tx-packet` | counter | Packets sent. |
| `rx-error` | counter | Receive errors. |
| `tx-error` | counter | Transmit errors. |
| `rx-drop` | counter | Receive drops. |
| `tx-drop` | counter | Transmit drops. |
| `link-downs` | counter | Times the carrier has gone down. |
| `last-link-up-time` | time | When the carrier last came up, as seen by the watcher. Left out until it has. |
| `last-link-down-time` | time | When the carrier last went down. Left out until it has. |

## Actions

### `reset-counters` {#action-reset-counters}

Stores a baseline, and shows counters relative to it. Raw values stay available to SNMP.

### `monitor-traffic` {#action-monitor-traffic}

Returns the current rates.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/interface` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/interface/{selector}` | Read one row, selected by its `name`. |
| `POST` | `/rest/interface/{selector}/action/reset-counters` | Run `reset-counters`. |
| `POST` | `/rest/interface/{selector}/action/monitor-traffic` | Run `monitor-traffic`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/interface/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `reset-counters` {#rest-action-reset-counters}

Takes no arguments: send no body, or `{}`.

#### `monitor-traffic` {#rest-action-monitor-traffic}

Takes no arguments: send no body, or `{}`.

