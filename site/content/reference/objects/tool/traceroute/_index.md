---
title: "Traceroute"
description: "Path discovery by ICMP, UDP or TCP probes with rising TTLs, written in Go."
object: "/tool/traceroute"
generated: true
---

Path: `/tool/traceroute`

Path discovery by ICMP, UDP or TCP probes with rising TTLs, written in Go. With repeat it keeps probing and shows each hop's loss and latency.

There is exactly one of these, and it always exists. A command, not a table: in the CLI `/tool/traceroute <address> [argument=value ...]` runs it, as `/tool/traceroute run` does, and it has none of the standard commands such as print, set or monitor. Over REST it is the `run` action, and a read of the path gives the last run's status.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `running` | gauge | How many traceroutes are going. |
| `stopped` | yes or no | Whether the last run was ended by stop or Ctrl-C, rather than by finishing, its time or its caller going. |
| `command` | text, up to 256 characters | The settings the last run used. |
| `hop` | gauge | The number of the last hop probed. |
| `address` | address | The address that answered at that hop. |
| `name` | text, up to 256 characters | That address's name, when use-dns is set. |
| `time` | text, up to 256 characters | The last probe's round trip, in milliseconds. |
| `status` | text, up to 256 characters | reached, timeout, error when the probe could not be sent, or !H, !N, !X, !F, !P, !S from a router that refused. |
| `error` | text, up to 256 characters | Why a probe could not be sent, when it could not: a source port in use, the box's own output policy, no route, a size over the route's MTU with do-not-fragment. |
| `loss` | text, up to 256 characters | Percent of probes to the hop that got no answer. Only with repeat. |
| `sent` | counter | Probes sent to the hop. Only with repeat. |
| `avg` | text, up to 256 characters | Average round trip to the hop, in milliseconds. Only with repeat. |
| `best` | text, up to 256 characters | Shortest round trip to the hop, in milliseconds. Only with repeat. |
| `worst` | text, up to 256 characters | Longest round trip to the hop, in milliseconds. Only with repeat. |
| `std-dev` | text, up to 256 characters | Standard deviation of the round trips to the hop, in milliseconds. Only with repeat. |

## Actions

### `run` {#action-run}

Probes the path and returns each hop.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `address` | address or name |  | live | **required** **positional** An address or a name, IPv4 or IPv6. It can be given first without its name: /tool/traceroute 2001:db8::1. |
| `protocol` | one of icmp, udp, tcp |  | live | icmp if unset. |
| `port` | int, 1 to 65535 |  | live | The destination port: 33434 as the base for udp, 443 for tcp. |
| `max-hops` | int, 1 to 255 |  | live | 30 if unset. |
| `first-hop` | int, 1 to 255 |  | live | Start at this TTL. 1 if unset. |
| `queries` | int, 1 to 10 |  | live | Probes per hop. 3 if unset. |
| `timeout` | duration, 100ms to 1m |  | live | For each probe. 5s if unset. |
| `size` | int, 28 to 65000 |  | live | The packet's length, with its IP header. 60 for IPv4 and 80 for IPv6 if unset. |
| `do-not-fragment` | yes or no |  | live | Set the don't-fragment bit (IPv4), and send IPv6 unfragmented. |
| `src-address` | text, up to 80 characters |  | live | The source address: one of the box's own addresses, an interface (its address is used), or \<interface>@\<pool> for an address from a pool on that interface. |
| `interface` | text, up to 15 characters |  | live | Send out of this interface. |
| `table` | text, up to 64 characters |  | live | A routing table, as for ping. |
| `ipv6` | yes or no |  | live | Force the IP family when a name has both: yes for IPv6, no for IPv4. |
| `dscp` | int, 0 to 63 |  | live | The DSCP value (0 to 63) to set on the probes, to test QoS. Unset sends 0. |
| `use-dns` | yes or no |  | live | Look up each hop's name as the hop is found. A slow resolver never holds the probes up: a name not found within 2 seconds is left out. |
| `source-port` | int, 1 to 65535 |  | live | The source port, for udp and tcp. |
| `simultaneous` | int, 1 to 64 |  | live | Probes in flight at once. 16 if unset. |
| `send-wait` | duration, 0s to 10s |  | live | Between probes. 0 if unset. |
| `repeat` | yes or no |  | live | Keep probing every hop, and report loss and latency per hop. |
| `count` | int, 0 to 3600 |  | live | With repeat, rounds to send. Unset or 0 goes on until stopped for a caller watching, such as the CLI or the web interface. A caller that waits for the answer gets 10 if unset, and can't give 0. |
| `interval` | duration, 100ms to 1m |  | live | With repeat, between rounds. 1s if unset. |

### `stop` {#action-stop}

Stops the runs of this tool that are going, which then return what they have, as Ctrl-C does to one.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/tool/traceroute` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/tool/traceroute` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/tool/traceroute` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/tool/traceroute/status` | Read the live status. |
| `POST` | `/rest/tool/traceroute/action/run` | Run `run`. |
| `POST` | `/rest/tool/traceroute/action/stop` | Run `stop`. |

### Changing a row

`PATCH /rest/tool/traceroute` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `run` {#rest-action-run}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "address": "2001:db8::1"
}
```

#### `stop` {#rest-action-stop}

Takes no arguments: send no body, or `{}`.

