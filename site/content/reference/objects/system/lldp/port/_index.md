---
title: "LLDP ports"
description: "Each port LLDP covers: the mode in force and why, what is being sent, and 802.1AB's counters."
object: "/system/lldp/port"
generated: true
---

Path: `/system/lldp/port`

Each port LLDP covers: the mode in force and why, what is being sent, and 802.1AB's counters.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `interface` | text, up to 65536 characters | The port. |
| `mode` | text, up to 65536 characters | The mode in force. |
| `why` | text, up to 65536 characters | row, zone roles: all wan, zone roles: internal, default-mode, or not an ethernet port. |
| `state` | state | running, off, or failed with why the socket is not open. |
| `sending-as` | text, up to 65536 characters | The chassis ID, port ID and TTL sent. |
| `frames-sent` | counter | Frames sent. |
| `frames-not-sent` | counter | Frames that were due and could not be sent, such as on a port that is down or unplugged. The log says why when it starts or changes, not for each frame. |
| `last-send-error` | text, up to 65536 characters | Why the last frame was not sent. Empty once one is. |
| `frames-received` | counter | Frames received and kept. |
| `frames-discarded` | counter | Frames dropped for being malformed. |
| `tlvs-discarded` | counter | TLVs dropped for being malformed. |
| `neighbors-aged-out` | counter | Neighbours forgotten because their TTL ran out. |
| `too-many-neighbors` | counter | Neighbours put out to make room for a newer one past the limit of four a port or 256 in all. |
| `rate-limited` | counter | Frames dropped for coming faster than ten a second. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/lldp/port` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/system/lldp/port/{selector}` | Read one row, selected by its `name`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/lldp/port/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.

