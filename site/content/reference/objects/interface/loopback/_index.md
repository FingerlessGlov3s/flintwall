---
title: "Loopback"
description: "A dummy interface for addresses that must stay up whatever the physical links do."
object: "/interface/loopback"
generated: true
---

Path: `/interface/loopback`

A dummy interface for addresses that must stay up whatever the physical links do. Not the kernel's lo.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 15 characters |  | live | **required** The kernel's name for this interface. |
| `mac-address` | MAC address |  | live | Without one, an address made once from this row's permanent id, so it's the same on every boot. |
| `mtu` | int, 68 to 65535 bytes | `1500` | live | The driver sets no limits of its own, so Flintwall enforces this range. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `running` | yes or no | Up. Can be used as a trigger condition. |
| `actual-mtu` | gauge | The MTU in use. |
| `mac-address` | MAC address | The address in use. |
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

Stores a baseline, see /interface.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/interface/loopback` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/interface/loopback` | Stage a new row. |
| `GET` | `/rest/interface/loopback/{selector}` | Read one row. |
| `PATCH` | `/rest/interface/loopback/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/interface/loopback/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/interface/loopback/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/interface/loopback/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/interface/loopback/{selector}/action/reset-counters` | Run `reset-counters`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/interface/loopback/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/interface/loopback/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/interface/loopback` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/interface/loopback/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `reset-counters` {#rest-action-reset-counters}

Takes no arguments: send no body, or `{}`.

