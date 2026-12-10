---
title: "Bandwidth server"
description: "One iperf3 server, in the foreground of whoever runs it: its output shows as it comes, until Ctrl-C or the session ending stops it."
object: "/tool/bandwidth-server"
generated: true
---

Path: `/tool/bandwidth-server`

One iperf3 server, in the foreground of whoever runs it: its output shows as it comes, until Ctrl-C or the session ending stops it. Its port is open only while it runs, by one accept in the firewall's tool chain, from source and on zone's or in-interface's interfaces when those are set (with none of source, zone and in-interface, on the zones that are not WAN zones), and for at most max-run (an hour unless set; none for no end). It's never a background service.

There is exactly one of these, and it always exists. A command, not a table: in the CLI `/tool/bandwidth-server [argument=value ...]` runs it, as `/tool/bandwidth-server run` does, and it has none of the standard commands such as print, set or monitor. Over REST it is the `run` action, and a read of the path gives the last run's status.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `running` | gauge | How many bandwidth servers are going. |
| `stopped` | yes or no | Whether the last run was ended by stop or Ctrl-C, rather than by finishing, its time or its caller going. |
| `command` | text, up to 256 characters | The command line that ran, or is running. |
| `status` | state | running, stopped or failed. |
| `port` | gauge | The port it listens on, which is open while it runs. |
| `source` | text, up to 256 characters | Who the port is open to. Empty is anyone. |
| `zone` | text, up to 256 characters | The zone whose interfaces the port is open on. Empty is the zones that are not WAN zones, or the one in in-interface, or every interface when only source is set. |
| `in-interface` | text, up to 256 characters | The one interface the port is open on. Empty is the zone's, or the zones that are not WAN zones. |
| `max-run` | text, up to 256 characters | How long the run lasts at most, or unlimited. |
| `rule` | text, up to 256 characters | The accept in the tool chain while it runs, as nft shows it. |

## Actions

### `run` {#action-run}

Runs the server until it's stopped, showing what iperf3 prints, with the port open while it runs.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `port` | int, 1 to 65535 |  | live | 5201 if unset. TCP and UDP are opened, as a UDP test uses both. |
| `source` | prefix |  | live | Open the port to this address or prefix only. Anyone if unset. |
| `zone` | text, up to 64 characters |  | live | Open the port to hosts arriving on this firewall zone's interfaces only, IPv4 and IPv6. Read when the run starts. If unset (and no in-interface or source), the zones that are not WAN zones: name a WAN zone here to test from outside. Not with in-interface. |
| `in-interface` | text, up to 15 characters |  | live | Open the port to hosts arriving on this interface only, IPv4 and IPv6. If unset, see zone. Not with zone. |
| `max-run` | duration, 1m to 365d, or one of unlimited |  | live | How long the server runs at most: 1h if unset, or unlimited for no end but stop and the session ending. The first line of output says what is open, to whom, where and until when. |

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
| `GET` | `/rest/tool/bandwidth-server` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/tool/bandwidth-server` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/tool/bandwidth-server` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/tool/bandwidth-server/status` | Read the live status. |
| `POST` | `/rest/tool/bandwidth-server/action/run` | Run `run`. |
| `POST` | `/rest/tool/bandwidth-server/action/stop` | Run `stop`. |

### Changing a row

`PATCH /rest/tool/bandwidth-server` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `run` {#rest-action-run}

Every argument is optional; one is shown.

```json
{
  "port": 1
}
```

#### `stop` {#rest-action-stop}

Takes no arguments: send no body, or `{}`.

