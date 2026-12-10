---
title: "Firewall trace"
description: "Shows what the firewall does with real packets as they pass through it."
object: "/tool/firewall-trace"
generated: true
---

Path: `/tool/firewall-trace`

Shows what the firewall does with real packets as they pass through it. For each packet that matches the filter you give, it lists every chain and rule the packet meets, in order, and the verdict that ends it: accepted, dropped, rejected or sent on. Use it to find out why traffic is blocked or let through, and which rule did it. It watches live traffic, so the packets must be flowing while it runs: start the trace, then make the connection you want to see. To ask what would happen to a packet you only describe, without sending one, use /firewall/simulate instead. A trace changes nothing in the ruleset: tracing is switched on by a temporary rule in a table of its own, which is removed when the trace ends. It stops by itself after its duration or its line limit, and only one runs at a time. The lines are nftables' own trace output.

There is exactly one of these, and it always exists. A command, not a table: in the CLI `/tool/firewall-trace [argument=value ...]` runs it, as `/tool/firewall-trace run` does, and it has none of the standard commands such as print, set or monitor. Over REST it is the `run` action, and a read of the path gives the last run's status.

## Actions

### `run` {#action-run}

Trace matching packets for a limited time, then return the lines that were seen. Every argument is optional, but on a busy box give at least an address or a port: with no filter every packet is traced and the line limit is reached at once. src and dst may be IPv4 or IPv6; a trace with neither covers both families.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `src` | address match |  | live | Only packets from this source address or prefix. |
| `dst` | address match |  | live | Only packets to this destination address or prefix. |
| `proto` | text, up to 16 characters |  | live | Only this protocol: tcp, udp, icmp, icmpv6 and so on. |
| `dport` | int, 0 to 65535 |  | live | Only this destination port, of any protocol unless proto is given. |
| `dst-service` | text, up to 32 characters |  | live | In place of proto and dport: the name of a /firewall/service-list row, to trace every protocol and port it holds. |
| `duration` | duration, 1s to 1m |  | live | How long to trace. 5 seconds if unset, a minute at most. |
| `max-lines` | int, 1 to 10000 |  | live | The trace stops early at this many lines, and says it was cut short. 1000 if unset. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/tool/firewall-trace` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/tool/firewall-trace` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/tool/firewall-trace` | Stage a whole-form save: fields left out go back to their defaults. |
| `POST` | `/rest/tool/firewall-trace/action/run` | Run `run`. |

### Changing a row

`PATCH /rest/tool/firewall-trace` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `run` {#rest-action-run}

Every argument is optional; one is shown.

```json
{
  "src": "192.0.2.0/24"
}
```

