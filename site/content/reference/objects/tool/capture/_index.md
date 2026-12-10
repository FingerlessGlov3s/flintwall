---
title: "Packet capture"
description: "Captures packets with tcpdump, run as an unprivileged account that holds only the right to read packets."
object: "/tool/capture"
generated: true
---

Path: `/tool/capture`

Captures packets with tcpdump, run as an unprivileged account that holds only the right to read packets. Its text shows as it comes to whoever runs it, and the packets are saved as a pcap on a dataset of their own, kept for a day. The text is never kept in a status, the log or the audit, and the pcap is in no backup or export. Needs the capture permission.

There is exactly one of these, and it always exists. A command, not a table: in the CLI `/tool/capture <interface> [argument=value ...]` runs it, as `/tool/capture run` does, and it has none of the standard commands such as print, set or monitor. Over REST it is the `run` action, and a read of the path gives the last run's status.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `stopped` | yes or no | Whether the last run was ended by stop or Ctrl-C, rather than by finishing, its time or its caller going. |
| `running` | gauge | How many captures are going. |
| `command` | text, up to 256 characters | The tcpdump command line as it ran, with the filter built from every helper and filter, to copy to a shell. |
| `packets` | counter | Packets captured. |
| `received-by-filter` | counter | Packets the filter let through, from tcpdump's summary. |
| `dropped-by-kernel` | counter | Packets the kernel dropped for lack of buffer. |
| `dropped-by-interface` | counter | Packets the interface dropped. |
| `bytes-written` | gauge | Bytes in the saved pcap. |
| `file-name` | text, up to 256 characters | The saved capture's name. |
| `stopped-by` | text, up to 256 characters | Why it ended: count, size, duration, stop, caller-gone, quota or error. |
| `lines-skipped` | counter | Lines a caller too slow to read missed. The pcap has them. |
| `runs` | list of text, up to 256 characters, at most 8 | Each run going: who, which interface, since when and how many bytes. |

## Actions

### `run` {#action-run}

Starts a capture and shows its text as it comes. Ctrl-C or stop ends it.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `interface` | text, up to 15 characters |  | live | **required** **positional** The interface to capture on, or any for all of them. It can be given first without its name: /tool/capture eth1. |
| `filter` | text, up to 1024 characters |  | live | A tcpdump filter expression, as pcap-filter(7) writes it. It follows the helpers, joined with and. |
| `direction` | one of any, rx, tx |  | live | any if unset. |
| `save` | yes or no |  | live | Save the packets as a pcap on the capture dataset. Yes if unset. A run nobody watches must save. |
| `file-name` | text, up to 68 characters |  | live | The saved capture's name. \<interface>-\<time> if unset. |
| `size-limit` | size, 1048576 to 1073741824 bytes |  | live | Stop when the pcap reaches this. 100M if unset, at most the dataset's free quota. |
| `count` | int, 0 to 2147483647 |  | live | Stop after this many packets. 0 is no limit. |
| `duration` | duration, 1s to 1h |  | live | Stop after this long. 5m if unset, an hour at most. |
| `max-packet-size` | int, 64 to 262144 |  | live | Bytes kept of each packet. 262144 if unset. |
| `only-headers` | yes or no |  | live | Keep 192 bytes of each packet, which holds the headers of both families. |
| `promiscuous` | yes or no |  | live | Listen to frames for other hosts too. Yes if unset. |
| `buffer-size` | int, 1 to 1048576 |  | live | The kernel's buffer, in KiB. |
| `verbosity` | int, 0 to 3 |  | live | How much of each header tcpdump prints: 0, or -v to -vvv. |
| `link-header` | yes or no |  | live | Print the link-level header (-e). |
| `payload` | one of none, hex, hex-with-link, ascii |  | live | Print the packet's data. none if unset. |
| `timestamp` | one of default, absolute, delta, since-start, none |  | live | default if unset. |
| `use-dns` | yes or no |  | live | Show names for addresses. Each address seen then causes a DNS query from the box, which the capture itself sees. No if unset. |
| `quiet` | yes or no |  | live | Print less of each packet (-q). |
| `exclude-own-session` | yes or no |  | live | Leave out the API or SSH session asking, so a streamed capture of its own interface does not capture its own output. Yes if unset. |
| `src-address` | list of prefix, at most 16 |  | live | Only packets from these source addresses or prefixes, IPv4 or IPv6. |
| `dst-address` | list of prefix, at most 16 |  | live | Only packets to these destination addresses or prefixes. |
| `address` | list of prefix, at most 16 |  | live | Only packets with this address at either end. |
| `src-port` | list of text, up to 11 characters, at most 16 |  | live | Only packets from these source ports or port ranges. |
| `dst-port` | list of text, up to 11 characters, at most 16 |  | live | Only packets to these destination ports or port ranges. |
| `port` | list of text, up to 11 characters, at most 16 |  | live | Only packets with this port at either end. |
| `src-service` | list of text, up to 64 characters, at most 16 |  | live | Names from /firewall/service-list: traffic from their ports, such as DNS replies. |
| `dst-service` | list of text, up to 64 characters, at most 16 |  | live | Names from /firewall/service-list: traffic to their ports. |
| `mac-address` | text, up to 17 characters |  | live | Only frames with this MAC address as source or destination. |
| `ip-protocol` | text, up to 16 characters |  | live | tcp, udp, icmp, icmp6, a number... This matches IPv4 and IPv6. |
| `vlan` | int, 1 to 4094 |  | live | Only frames with this VLAN tag. |
| `size` | text, up to 12 characters |  | live | Only packets of this length, in bytes. |

### `stop` {#action-stop}

Stops the runs of this tool that are going, which then return what they have, as Ctrl-C does to one.

### `list` {#action-list}

The saved captures: name, size, who made it, start and end, interface, command and packets.

### `download` {#action-download}

Gives a saved capture as a file to fetch, with its sha256. The CLI fetches it itself and saves it as the capture's name, or to= another file.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `name` | text, up to 68 characters |  | live | **required** The capture. |

### `delete` {#action-delete}

Deletes a saved capture.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `name` | text, up to 68 characters |  | live | **required** The capture. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-CAPTURE-1` | E-CAPTURE-1: tcpdump refused the filter: {tcpdump's words} |
| `E-CAPTURE-2` | E-CAPTURE-2: there is no interface {interface} |
| `E-CAPTURE-3` | E-CAPTURE-3: a capture nobody watches has nowhere to go: set save=yes |
| `E-CAPTURE-4` | E-CAPTURE-4: a capture called {name} is there already |
| `E-CAPTURE-5` | E-CAPTURE-5: size-limit {n} bytes is over the {free} free on the capture dataset |
| `E-CAPTURE-6` | E-CAPTURE-6: {user} already has a run of this tool going |
| `E-CAPTURE-7` | E-CAPTURE-7: there is no capture dataset on this box |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/tool/capture` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/tool/capture` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/tool/capture` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/tool/capture/status` | Read the live status. |
| `POST` | `/rest/tool/capture/action/run` | Run `run`. |
| `POST` | `/rest/tool/capture/action/stop` | Run `stop`. |
| `POST` | `/rest/tool/capture/action/list` | Run `list`. |
| `POST` | `/rest/tool/capture/action/download` | Run `download`. |
| `POST` | `/rest/tool/capture/action/delete` | Run `delete`. |

### Changing a row

`PATCH /rest/tool/capture` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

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

#### `list` {#rest-action-list}

Takes no arguments: send no body, or `{}`.

#### `download` {#rest-action-download}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "name": "example"
}
```

#### `delete` {#rest-action-delete}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "name": "example"
}
```

