---
title: "Sessions and safe mode"
description: "Sessions, an account's commit mode and safe mode, which belong to interactive clients."
generated: true
weight: 8
---

A session is a login that belongs to an interactive client, such as the command line or the console. It is what safe mode and an account's commit mode attach to. A request with a bearer token needs none, and its session headers are ignored: a token's requests are the token's own.

| Method | Path | What it does |
|---|---|---|
| `POST` | `/rest/session` | Start a session. Send its `id` as the X-Flintwall-Session header from then on. |
| `DELETE` | `/rest/session` | End the session in the header. |
| `PATCH` | `/rest/session` | Set the session's commit mode, staged or auto. |
| `POST` | `/rest/session/second-factor` | Give the one-time or recovery code a second-factor login needs first. |
| `GET` | `/rest/session/watch` | Held open until the session ends. |
| `GET` | `/rest/session/attach` | Held open: while it is, safe mode is kept alive. |
| `GET` | `/rest/safe-mode` | Who holds safe mode, and any commit waiting to be confirmed. |
| `POST` | `/rest/safe-mode` | Turn safe mode on or off, discard what it holds, or take it over. |
| `POST` | `/rest/safe-mode/heartbeat` | Keep safe mode alive. Counts only from the session that holds it. |

## Sessions

`POST /rest/session` takes optional `via`, `source`, `interactive` and `pid`, which a client uses to describe itself. What channel the session really came by is not the client's word: the box decides it.

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/session" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
  "via": "cli",
  "interactive": true
}'
```

Reply, `201 Created`:

```json
{
  "id": "01JD3G9D7F2L4N6Q8S0VXZ3CJM",
  "user": "admin",
  "via": "api",
  "started": "2026-11-16T09:30:00Z",
  "last-active": "2026-11-16T09:30:00Z",
  "interactive": true
}
```

`commit-mode` is `staged` (the default) or `auto`. In `auto` the client commits for itself after each change, and the commits are grouped so one `rollback` with `session` undoes them all.

```sh
curl -sS --cacert flintwall-ca.pem -X PATCH \
  "$FW/rest/session" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Session: 01JD3G9D7F2L4N6Q8S0VXZ3CJM" \
  -H "Content-Type: application/json" \
  -d '{
  "commit-mode": "auto"
}'
```

Reply, `200 OK`:

```json
{"id": "01JD3G9D7F2L4N6Q8S0VXZ3CJM", "commit-mode": "auto"}
```

`GET /rest/session/watch` and `GET /rest/session/attach` answer at once with `{"watching": true}` or `{"attached": true}` and then keep the connection open. `watch` ends with `{"ended": true}` when the session is killed, and the session ends when the client closes it. When an `attach` connection closes, the grace period of safe mode starts.

If the account's login needs a second factor, nothing works in the session except `POST /rest/session/second-factor` with `{"code": "123456"}`, ending the session, and watching it.

## Safe mode

Safe mode is how a box recovers from a change that cut its operator off: while it is on, the changes made in the session are held, and if the session is lost for longer than its grace period they are taken back. It needs a session that says it is interactive, because a script's session would end with the script and revert every time. `POST /rest/safe-mode` takes an `action`:

| Name | Where | What it does |
|---|---|---|
| `action` | body | on, off, discard (take back what safe mode holds) or takeover (take it over from another session). |
| `timeout` | body | With on: how long it may last, such as 5m. |

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/safe-mode" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Session: 01JD3G9D7F2L4N6Q8S0VXZ3CJM" \
  -H "Content-Type: application/json" \
  -d '{
  "action": "on",
  "timeout": "5m"
}'
```

Reply, `200 OK`:

```json
{
  "owner": "admin",
  "session": "01JD3G9D7F2L4N6Q8S0VXZ3CJM",
  "since": "2026-11-16T09:30:00Z",
  "checkpoint": 0,
  "commits": 0,
  "grace": "30s",
  "deadline": "2026-11-16T09:35:00Z"
}
```

`GET /rest/safe-mode` shows who holds it, and, as `confirm`, a commit that is waiting to be confirmed.

```sh
curl -sS --cacert flintwall-ca.pem \
  "$FW/rest/safe-mode" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `200 OK`:

```json
{
  "confirm": null,
  "safe-mode": {"owner": "admin", "session": "01JD3G9D7F2L4N6Q8S0VXZ3CJM", "grace": "30s"}
}
```

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/safe-mode" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Session: 01JD3G9D7F2L4N6Q8S0VXZ3CJM" \
  -H "Content-Type: application/json" \
  -d '{
  "action": "off"
}'
```

Reply, `200 OK`:

```json
{"safe-mode": null}
```

```sh
curl -sS --cacert flintwall-ca.pem -X DELETE \
  "$FW/rest/session" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Session: 01JD3G9D7F2L4N6Q8S0VXZ3CJM"
```

Reply, `200 OK`:

```json
{"ended": "01JD3G9D7F2L4N6Q8S0VXZ3CJM"}
```

