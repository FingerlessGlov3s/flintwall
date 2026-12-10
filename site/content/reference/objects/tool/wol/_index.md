---
title: "Wake-on-LAN"
description: "Sends a magic packet to wake a host: 6 bytes of ff, the MAC 16 times, and the password if one is set."
object: "/tool/wol"
generated: true
---

Path: `/tool/wol`

Sends a magic packet to wake a host: 6 bytes of ff, the MAC 16 times, and the password if one is set. By UDP, to the broadcast address of the interface, ff02::1 or an address you give, or as a raw Ethernet frame (ethertype 0x0842). The packet leaves by the interface named, never by the default route.

There is exactly one of these, and it always exists. A command, not a table: in the CLI `/tool/wol <mac> [argument=value ...]` runs it, as `/tool/wol run` does, and it has none of the standard commands such as print, set or monitor. Over REST it is the `run` action, and a read of the path gives the last run's status.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `running` | gauge | How many wake-ups are going. |
| `stopped` | yes or no | Whether the last run was ended by stop or Ctrl-C, rather than by finishing, its time or its caller going. |
| `sent-at` | time | When the last wake was sent. |
| `method` | text, up to 256 characters | udp or ethernet. |
| `destination` | text, up to 256 characters | Where it went: an address and port, or a MAC. |
| `packets` | counter | Packets sent. |
| `notice` | text, up to 256 characters | Anything worth knowing, such as an interface whose zones are all wan or vpn. |

## Actions

### `run` {#action-run}

Sends the magic packet.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `mac` | MAC address |  | live | **required** **positional** The MAC address of the host to wake. It can be given first without its name: /tool/wol 02:00:5e:00:53:01 interface=eth1. |
| `interface` | text, up to 15 characters |  | live | **required** The interface to send out of. Required, because a broadcast with no interface goes out of the default route. |
| `method` | one of udp, ethernet |  | live | udp if unset. |
| `address` | address |  | live | With udp, the destination: the interface's broadcast address (IPv4) or ff02::1 (IPv6) if unset. A directed broadcast or a unicast address wakes a host through another router. |
| `destination-mac` | one of broadcast, target |  | live | With ethernet, the frame's destination: broadcast if unset, or the target's own MAC. |
| `port` | int, 1 to 65535 |  | live | The UDP destination port. 9 if unset. |
| `password` | text, up to 12 characters |  | live | A SecureOn password, 4 or 6 bytes in hex, put after the MAC. Never shown, logged or audited. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |
| `ipv6` | yes or no |  | live | With udp and no address, send to ff02::1 (all nodes on the link) instead of the IPv4 broadcast. |
| `count` | int, 1 to 5 |  | live | Packets to send, 100 ms apart, as some NICs miss the first. 1 if unset. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-WOL-1` | E-WOL-1: mac must be a unicast MAC address |
| `E-WOL-2` | E-WOL-2: interface {interface} is down |
| `E-WOL-3` | E-WOL-3: password must be 4 or 6 bytes in hex |
| `E-WOL-4` | E-WOL-4: {interface} has no IPv4 address, so a packet to {address} can't leave it |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/tool/wol` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/tool/wol` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/tool/wol` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/tool/wol/status` | Read the live status. |
| `POST` | `/rest/tool/wol/action/run` | Run `run`. |

### Changing a row

`PATCH /rest/tool/wol` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `run` {#rest-action-run}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "mac": "02:00:00:00:00:01",
  "interface": "eth0"
}
```

