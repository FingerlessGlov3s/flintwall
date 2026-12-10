---
title: "Ping"
description: "Sends ICMP or ICMPv6 echo with ping from iputils, or ARP and neighbour solicitation requests with arping and ndisc6."
object: "/tool/ping"
generated: true
---

Path: `/tool/ping`

Sends ICMP or ICMPv6 echo with ping from iputils, or ARP and neighbour solicitation requests with arping and ndisc6. Its lines show as they come, Ctrl-C stops it, and a run returns its summary when it ends.

There is exactly one of these, and it always exists. A command, not a table: in the CLI `/tool/ping <address> [argument=value ...]` runs it, as `/tool/ping run` does, and it has none of the standard commands such as print, set or monitor. Over REST it is the `run` action, and a read of the path gives the last run's status.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `running` | gauge | How many pings are going. |
| `stopped` | yes or no | Whether the last run was ended by stop or Ctrl-C, rather than by finishing, its time or its caller going. |
| `command` | text, up to 256 characters | The command line that ran, to copy to a shell. |
| `seq` | gauge | The last reply's sequence number. |
| `host` | text, up to 256 characters | Who answered. |
| `size` | gauge | Bytes in the last reply. |
| `ttl` | gauge | The last reply's TTL or hop limit. |
| `time` | text, up to 256 characters | The last reply's round trip, in milliseconds. |
| `status` | text, up to 256 characters | ok, timeout, duplicate, or what a router said: unreachable, fragmentation-needed, packet-too-big, ttl-exceeded. With discover-mtu, local-too-big is this box refusing to send the size because its own route is smaller, or local-mtu when it names it. |
| `sent` | counter | Packets sent. |
| `received` | counter | Packets answered. |
| `packet-loss` | text, up to 256 characters | Percent of probes that got no reply. |
| `min-rtt` | text, up to 256 characters | The shortest round trip, in milliseconds. |
| `avg-rtt` | text, up to 256 characters | The average round trip, in milliseconds. |
| `max-rtt` | text, up to 256 characters | The longest round trip, in milliseconds. |
| `error-from` | text, up to 256 characters | The router that sent an error instead of a reply. |
| `error-type` | text, up to 256 characters | What the router said, such as unreachable or ttl-exceeded. |
| `mtu` | gauge | The next-hop MTU a Packet Too Big or Fragmentation Needed carried. |
| `duplicate` | yes or no | Whether the last reply was a duplicate of one already seen. |
| `mac` | text, up to 256 characters | The link-layer address an ARP or neighbour solicitation was answered with. |
| `path-mtu` | gauge | With discover-mtu: the largest packet that got a reply, headers included. |
| `payload` | gauge | With discover-mtu: the largest data size that got a reply. |
| `mtu-source` | text, up to 256 characters | With discover-mtu: how it was found: full-size (the first size got through), router-hint (a router named the limit and a probe confirmed it), local (this box's own route named it, which the path beyond may have outgrown) or probing (where replies stopped, which a filter on large ICMP also looks like). |
| `probes` | gauge | With discover-mtu: how many sizes were tried, the first small ping included. |
| `mtu-tried` | gauge | With discover-mtu: the packet size a line tried, headers included, where size is its data bytes. |
| `step` | text, up to 256 characters | With discover-mtu: which probe a line was, where it is one of them: preflight (the small first ping), full-size (the start), check (the byte above a size a router named) or confirm (the answer asked again at the end). |

## Actions

### `run` {#action-run}

Sends the probes and returns the lines and the summary.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `address` | address or name |  | live | **required** **positional** An address or a name, IPv4 or IPv6. It can be given first without its name: /tool/ping 192.0.2.1. |
| `count` | int, 0 to 10000 |  | live | How many probes to send. Unset or 0 runs until stopped for a caller watching, such as the CLI or the web interface, as a shell's ping does. A caller that waits for the answer gets 4 if unset, and can't give 0. |
| `interval` | duration, 2ms to 1m |  | live | Between probes. 1s if unset, and 2ms is the floor. |
| `size` | int, 0 to 65507 |  | live | Data bytes. 56 if unset. |
| `do-not-fragment` | yes or no |  | live | Set the don't-fragment bit, and report the MTU a router names. |
| `discover-mtu` | yes or no |  | live | Find the path's MTU: a small ping first to show the target answers, then do-not-fragment pings from the biggest size down to the largest that gets a reply. It can't tell a small link from a path that filters large ICMP, and it says which way it found the answer. It sets its own sizes and ends when it has an answer, so size, count, pattern and deadline are refused, and Ctrl-C or stop returns what it tried and no MTU. |
| `max-mtu` | int, 100 to 65535 |  | live | With discover-mtu: the packet size to start from, headers included. The interface's MTU when interface is given, and 1500 if unset. |
| `tries` | int, 1 to 5 |  | live | With discover-mtu: how many pings at each size before it counts as not getting through. 2 if unset. |
| `src-address` | text, up to 80 characters |  | live | The source address: one of the box's own addresses, an interface (its address is used), or \<interface>@\<pool> for an address from a pool on that interface. |
| `interface` | text, up to 15 characters |  | live | Send out of this interface. |
| `ttl` | int, 1 to 255 |  | live | The TTL or hop limit. 64 if unset. |
| `table` | text, up to 64 characters |  | live | A routing table: probe by that table's routes, with a temporary rule on a reserved mark. |
| `ipv6` | yes or no |  | live | Force the family when a name has both: yes for IPv6, no for IPv4. |
| `dscp` | int, 0 to 63 |  | live | The DSCP value (0 to 63) to set on the probes, to test QoS. Unset sends 0. |
| `timeout` | duration, 1s to 1m |  | live | How long to wait for each reply. 10s if unset. With discover-mtu, a second or two worked out from how fast the path replies, and the one given if set. |
| `deadline` | duration, 1s to 1h |  | live | Stop after this long, whatever has been sent. |
| `pattern` | text, up to 32 characters |  | live | Fill the data with this pattern, up to 16 bytes in hex. |
| `use-dns` | yes or no |  | live | Show names for the replying hosts. |
| `arp-ping` | yes or no |  | live | Ask who has the address with ARP (arping). Needs interface, and an IPv4 address. |
| `nd-ping` | yes or no |  | live | Send a neighbour solicitation (ndisc6). Needs interface, and an IPv6 address. |

### `stop` {#action-stop}

Stops the runs of this tool that are going, which then return what they have, as Ctrl-C does to one.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/tool/ping` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/tool/ping` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/tool/ping` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/tool/ping/status` | Read the live status. |
| `POST` | `/rest/tool/ping/action/run` | Run `run`. |
| `POST` | `/rest/tool/ping/action/stop` | Run `stop`. |

### Changing a row

`PATCH /rest/tool/ping` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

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

