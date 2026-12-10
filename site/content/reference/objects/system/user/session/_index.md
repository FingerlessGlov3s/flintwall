---
title: "Sessions"
description: "Who's logged in, on every channel."
object: "/system/user/session"
generated: true
---

Path: `/system/user/session`

Who's logged in, on every channel. kill ends a session.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `id` | text, up to 64 characters | The session's id. |
| `user` | text, up to 64 characters | The user logged in. |
| `group` | text, up to 64 characters | The user's group. |
| `via` | text, up to 16 characters | console, ssh, shell, terminal, cli, web or api. |
| `address` | address | Where from. For a web session, the address of its last request, which may differ from the one it logged in from. An IPv4-mapped address shows as IPv4. Left out for a session that did not come from an address, such as the console. |
| `login-address` | address | Where the session logged in from, which does not change. Left out when it did not come from an address. |
| `key` | text, up to 64 characters | The fingerprint of the key that logged in, if one did. |
| `started` | time | When the session started. |
| `last-active` | time | The last input. |
| `parent` | text, up to 64 characters | For a shell, the CLI session that started it. For a terminal, the web session it belongs to. |
| `safe-mode` | yes or no | Whether this session holds safe mode. |
| `commit-mode` | one of staged, auto | staged, or auto when the session commits each change that validates at once. |

## Actions

### `kill` {#action-kill}

Ends the session and any shell it started. Audited.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/user/session` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/system/user/session/{selector}` | Read one row, selected by its `name`. |
| `POST` | `/rest/system/user/session/{selector}/action/kill` | Run `kill`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/user/session/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `kill` {#rest-action-kill}

Takes no arguments: send no body, or `{}`.

