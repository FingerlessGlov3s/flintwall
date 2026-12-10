---
title: "L2TP sessions"
description: "One row per session of each L2TP client, kept across reboots."
object: "/interface/l2tp-client/session"
generated: true
---

Path: `/interface/l2tp-client/session`

One row per session of each L2TP client, kept across reboots.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `client` | text, up to 256 characters | The client's name. |
| `started` | time | When it came up. |
| `ended` | text, up to 256 characters | When it ended. Empty for the current session. |
| `duration` | timespan | How long it lasted. |
| `down-before` | text, up to 256 characters | How long it was down before. |
| `end-reason` | text, up to 256 characters | Why it ended. May hold text the peer sent. |
| `exit-status` | text, up to 256 characters | pppd's exit code, empty when it couldn't be seen. |
| `local-address` | address | From IPCP. |
| `remote-address` | address | From IPCP. |
| `local-ipv6-interface-id` | text, up to 256 characters | From IPv6CP. |
| `prefix` | prefix | The prefix delegated during the session. |
| `auth-method` | text, up to 256 characters | How it logged in. |
| `mtu` | gauge | What was negotiated. Can be used as a trigger condition. |
| `mru` | gauge | What was negotiated. |
| `rx-byte` | counter | Bytes received. |
| `tx-byte` | counter | Bytes sent. |
| `attempts-before` | counter | Failed attempts before it connected. |
| `first-failure-reason` | text, up to 256 characters | Why the first of those failed. |
| `peer-host-name` | text, up to 256 characters | Which server. |
| `peer-address` | address | Its address. |
| `peer-port` | gauge | Its port. Left out when it could not be read. |
| `result-code` | text, up to 256 characters | How it ended, if the protocol said. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/interface/l2tp-client/session` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/interface/l2tp-client/session/{selector}` | Read one row, selected by its `name`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/interface/l2tp-client/session/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.

