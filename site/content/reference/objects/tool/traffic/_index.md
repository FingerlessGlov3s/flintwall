---
title: "Live traffic"
description: "Live traffic on an interface, by flow: who talks to whom, on which port, how fast, in each direction."
object: "/tool/traffic"
generated: true
---

Path: `/tool/traffic`

Live traffic on an interface, by flow: who talks to whom, on which port, how fast, in each direction. A helper process reads the packets as an unprivileged account that can only read them, keeps the headers and never the data, and sends a table every interval. Nothing is stored. Traffic that a hardware offload carries past the CPU is not seen. Needs the capture permission.

There is exactly one of these, and it always exists. A command, not a table: in the CLI `/tool/traffic <interface> [argument=value ...]` runs it, as `/tool/traffic run` does, and it has none of the standard commands such as print, set or monitor. Over REST it is the `run` action, and a read of the path gives the last run's status.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `stopped` | yes or no | Whether the last run was ended by stop or Ctrl-C, rather than by finishing, its time or its caller going. |
| `running` | gauge | How many traffic runs are going. |
| `command` | text, up to 256 characters | The settings the last run used. |
| `total` | text, up to 256 characters | The last table's totals over every packet the filter let in, in bits and packets a second. |
| `other` | text, up to 256 characters | What the flows beyond max-flows came to. |
| `flows-folded` | counter | How many flows that was. |
| `dropped-by-kernel` | counter | Packets the kernel dropped for lack of room in the last run, which the rates under-count. |
| `malformed` | counter | Packets whose headers ran past what was captured. |
| `stopped-by` | text, up to 256 characters | Why it ended: duration, stop, caller-gone or error. |
| `runs` | list of text, up to 256 characters, at most 8 | Each run going: who, which interface and since when. |

## Actions

### `run` {#action-run}

Starts a traffic run and sends a table every interval until it is stopped or its duration ends.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `interface` | text, up to 15 characters |  | live | **required** **positional** The interface. A tunnel or PPP link is read as raw IP. It can be given first without its name: /tool/traffic eth1. |
| `src-address` | text, up to 60 characters |  | live | An address or prefix of either family, with ! to mean everything else. |
| `dst-address` | text, up to 60 characters |  | live | The same, for the destination address. |
| `address` | text, up to 60 characters |  | live | The same, matching either the source or the destination. |
| `family` | one of any, ipv4, ipv6 |  | live | any if unset. |
| `direction` | one of any, rx, tx |  | live | any if unset. |
| `ip-protocol` | text, up to 16 characters |  | live | tcp, udp, icmp, icmp6, a number... |
| `port` | int, 1 to 65535 |  | live | Only packets with this port at either end. |
| `mac-protocol` | text, up to 16 characters |  | live | ip, ip6, arp, lldp, vlan or a number. |
| `vlan-id` | int, 0 to 4095 |  | live | Only frames with this VLAN tag. |
| `dscp` | int, 0 to 63 |  | live | Only packets with this DSCP value. |
| `group-by` | list of one of src-address, dst-address, port, ip-protocol, mac-protocol, vlan-id, dscp, at most 7 |  | live | What makes a flow. src-address, dst-address, port and ip-protocol if unset. |
| `max-flows` | int, 10 to 10000 |  | live | Flows shown; the rest are folded into other. 1000 if unset. |
| `interval` | duration, 1s to 10s |  | live | How often a table is sent. 1s if unset. |
| `duration` | duration, 1s to 1h |  | live | Stop after this long. 5m if unset, an hour at most. |

### `stop` {#action-stop}

Stops the runs of this tool that are going, which then return what they have, as Ctrl-C does to one.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-TRAFFIC-1` | E-TRAFFIC-1: there is no interface {interface} |
| `E-TRAFFIC-2` | E-TRAFFIC-2: the address filters are of different families |
| `E-TRAFFIC-3` | E-TRAFFIC-3: {user} already has a run of this tool going |
| `E-TRAFFIC-4` | E-TRAFFIC-4: there is no capture user on this box |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/tool/traffic` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/tool/traffic` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/tool/traffic` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/tool/traffic/status` | Read the live status. |
| `POST` | `/rest/tool/traffic/action/run` | Run `run`. |
| `POST` | `/rest/tool/traffic/action/stop` | Run `stop`. |

### Changing a row

`PATCH /rest/tool/traffic` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `run` {#rest-action-run}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "interface": "eth0"
}
```

#### `stop` {#rest-action-stop}

Takes no arguments: send no body, or `{}`.

