---
title: "Status, alarms, history and audit"
description: "What is running, what needs attention, who changed what, and checking the records."
generated: true
weight: 6
---

Read-only requests for what the box is doing and what was done to it. They need the `read` right.

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/status` | The running revision, the newest revision and the alarms. It never waits for a commit to finish. |
| `GET` | `/rest/alarm` | Problems that need an operator. |
| `GET` | `/rest/history` | Commits, newest first. |
| `GET` | `/rest/history/{rev}` | One commit, with its diff. |
| `GET` | `/rest/history/diff` | Compare two revisions. |
| `GET` | `/rest/history/verify` | Check the history's hash chain. |
| `GET` | `/rest/audit` | The audit log. |
| `GET` | `/rest/audit/verify` | Check the audit log's hash chain. |

## Status and alarms

`running` is the revision in force and `head` the newest recorded; they differ while a commit waits for confirmation. `alarms` is the open ones, and `/rest/alarm` adds a count by severity. Alarms are acknowledged with an action on [`/system/health`](../../objects/system/health/).

```sh
curl -sS --cacert flintwall-ca.pem \
  "$FW/rest/status" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `200 OK`:

```json
{"running": 1, "head": 1, "alarms": []}
```

```sh
curl -sS --cacert flintwall-ca.pem \
  "$FW/rest/alarm" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `200 OK`:

```json
{
  "alarms": [],
  "counts": {"critical": 0, "error": 0, "warning": 0, "info": 0, "acknowledged": 0, "highest": "none"}
}
```

## History

Every commit is a revision. `GET /rest/history` lists them newest first.

| Name | Where | What it does |
|---|---|---|
| `limit` | query | The most to return. 0 or none is all of them, up to 10000. |
| `session` | query | Only the commits one session made. |

```sh
curl -sS --cacert flintwall-ca.pem \
  "$FW/rest/history?limit=10" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `200 OK`:

```json
{
  "commits": [
    {
      "rev": 1,
      "parent": 0,
      "time": "2026-11-16T09:30:00Z",
      "author": "admin",
      "via": "api",
      "source": "api",
      "message": "Add eth0's address",
      "status": "applied",
      "prev-hash": ""
    }
  ]
}
```

`GET /rest/history/{rev}` adds the commit's `diff`, and `GET /rest/history/diff?from=A&to=B` compares any two revisions.

```sh
curl -sS --cacert flintwall-ca.pem \
  "$FW/rest/history/1" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `200 OK`:

```json
{
  "rev": 1,
  "parent": 0,
  "author": "admin",
  "message": "Add eth0's address",
  "status": "applied",
  "diff": [
    {
      "path": "/ip/address",
      "id": "01JD3G6A1R5M8X0P4C2KWYE7FH",
      "op": "add",
      "fields": [
        {"name": "address", "old": null, "new": "192.0.2.10/24", "impact": "flap"},
        {"name": "interface", "old": null, "new": "eth0", "impact": "flap"}
      ],
      "impact": "live"
    }
  ]
}
```

```sh
curl -sS --cacert flintwall-ca.pem \
  "$FW/rest/history/diff?from=0&to=1" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `200 OK`:

```json
{
  "from": 0,
  "to": 1,
  "rows": [
    {
      "path": "/ip/address",
      "id": "01JD3G6A1R5M8X0P4C2KWYE7FH",
      "op": "add",
      "fields": [
        {"name": "address", "old": null, "new": "192.0.2.10/24", "impact": "flap"},
        {"name": "interface", "old": null, "new": "eth0", "impact": "flap"}
      ],
      "impact": "live"
    }
  ]
}
```

Each commit records the hash of the one before it, so a change made to the record afterwards shows. `verify` checks the whole chain, and `ok` says whether it holds.

```sh
curl -sS --cacert flintwall-ca.pem \
  "$FW/rest/history/verify" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `200 OK`:

```json
{"ok": true, "detail": {}}
```

## Audit

The audit log records who did what: logins, staged changes, commits, refusals. `GET /rest/audit` lists it, oldest first, narrowed by any of these query parameters.

| Name | Where | What it does |
|---|---|---|
| `user` | query | Only this user's entries. |
| `event` | query | Only this event, or events starting with it: commit matches commit.start and commit.record. |
| `path` | query | Only entries about this object path. |
| `result` | query | Only this result, such as success or refused. |
| `via` | query | Only this channel, such as api or cli. |
| `from` | query | Only entries from this time on. |
| `to` | query | Only entries before this time. |
| `after` | query | Only entries after this sequence number, to read the next page. |
| `limit` | query | The most to return, up to 10000. |

```sh
curl -sS --cacert flintwall-ca.pem \
  "$FW/rest/audit?event=commit&limit=2" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `200 OK`:

```json
{
  "entries": [
    {
      "seq": 4,
      "time": "2026-11-16T09:30:00Z",
      "user": "admin",
      "via": "api",
      "event": "commit.start",
      "result": "success",
      "detail": "Add eth0's address",
      "prev-hash": "f96ea41dcb403f76112da20cebff35ad4bbffa0d8781299e97a8e7da480a445c",
      "hash": "66da0d7e2de296c2b1daa5d4a71560792077afc8cb30e6353ea365cedc1377f7"
    },
    {
      "seq": 5,
      "event": "commit.record",
      "commit-id": 1,
      "result": "success"
    }
  ]
}
```

The log is a hash chain too, and `GET /rest/audit/verify` checks it. `break` says where it fails, and is `null` when it holds.

```sh
curl -sS --cacert flintwall-ca.pem \
  "$FW/rest/audit/verify" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `200 OK`:

```json
{"ok": true, "break": null}
```

