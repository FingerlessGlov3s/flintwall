---
title: "Bandwidth test"
description: "Throughput to an iperf3 server, as iperf3's client, from Alpine main."
object: "/tool/bandwidth-test"
generated: true
---

Path: `/tool/bandwidth-test`

Throughput to an iperf3 server, as iperf3's client, from Alpine main. Each second shows as it ends, Ctrl-C stops it, and a run returns its totals when it ends. /tool/bandwidth-server is the other end.

There is exactly one of these, and it always exists. A command, not a table: in the CLI `/tool/bandwidth-test <address> [argument=value ...]` runs it, as `/tool/bandwidth-test run` does, and it has none of the standard commands such as print, set or monitor. Over REST it is the `run` action, and a read of the path gives the last run's status.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `running` | gauge | How many bandwidth tests are going. |
| `stopped` | yes or no | Whether the last run was ended by stop or Ctrl-C, rather than by finishing, its time or its caller going. |
| `command` | text, up to 256 characters | The command line that ran. |
| `status` | state | done, failed or stopped. |
| `tx-current` | gauge | Bits a second sent, in the last second. |
| `rx-current` | gauge | Bits a second received, in the last second. |
| `tx-total-average` | gauge | Bits a second sent over the whole run. |
| `rx-total-average` | gauge | Bits a second received over the whole run. |
| `lost-packets` | counter | UDP datagrams lost. |
| `retransmits` | counter | TCP segments sent again. |
| `local-cpu-load` | text, up to 256 characters | CPU load on this box during the test, in percent. |
| `remote-cpu-load` | text, up to 256 characters | CPU load on the server during the test, in percent. |

## Actions

### `run` {#action-run}

Runs a test against a server and returns the seconds and the totals.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `address` | address or name |  | live | **required** **positional** The address or name of the iperf3 server to test against. It can be given first without its name: /tool/bandwidth-test 192.0.2.1. |
| `port` | int, 1 to 65535 |  | live | 5201 if unset. |
| `protocol` | one of tcp, udp |  | live | tcp if unset. |
| `direction` | one of transmit, receive, both |  | live | transmit if unset. |
| `local-tx-speed` | int, 0 to 1099511627776 |  | live | The most bits a second to send, 0 for unlimited. If unset: 0 for tcp and 1000000 for udp. |
| `duration` | duration, 1s to 1h |  | live | 10s if unset, and an hour at most. |
| `connection-count` | int, 1 to 255 |  | live | How many parallel streams to run. 1 if unset. |
| `size` | int, 1 to 1048576 |  | live | Bytes in each write or datagram. Unset uses iperf3's default. |
| `src-address` | text, up to 80 characters |  | live | The source address: one of the box's own addresses, an interface (its address is used), or \<interface>@\<pool> for an address from a pool on that interface. |
| `interface` | text, up to 15 characters |  | live | Bind the test to this interface. |
| `window` | int, 1 to 1073741824 |  | live | The socket buffer size, in bytes. Unset uses the system default. |
| `mss` | int, 88 to 65535 |  | live | The TCP maximum segment size, in bytes. Unset uses the path's. |
| `omit-seconds` | int, 0 to 3600 |  | live | Seconds at the start to leave out of the totals, to skip TCP slow start. |
| `zero-copy` | yes or no |  | live | Use sendfile for TCP, which copies less data in the host. |
| `ipv6` | yes or no |  | live | Force the IP family when a name has both: yes for IPv6, no for IPv4. |

### `stop` {#action-stop}

Stops the runs of this tool that are going, which then return what they have, as Ctrl-C does to one.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-BANDWIDTH-1` | E-BANDWIDTH-1: there is no unprivileged account for iperf3 on this box, so the bandwidth tools do not run as root |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/tool/bandwidth-test` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/tool/bandwidth-test` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/tool/bandwidth-test` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/tool/bandwidth-test/status` | Read the live status. |
| `POST` | `/rest/tool/bandwidth-test/action/run` | Run `run`. |
| `POST` | `/rest/tool/bandwidth-test/action/stop` | Run `stop`. |

### Changing a row

`PATCH /rest/tool/bandwidth-test` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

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

