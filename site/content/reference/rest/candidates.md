---
title: "Candidates and diffs"
description: "Starting, listing, undoing, rebasing and discarding candidates, and reading a diff."
generated: true
weight: 4
---

A candidate is a private copy of the configuration that changes are staged in. See [Making a change](../changes/) for how it is used. The `id` of a candidate goes in the `X-Flintwall-Candidate` header.

| Method | Path | What it does |
|---|---|---|
| `POST` | `/rest/candidate` | Start a candidate. |
| `GET` | `/rest/candidate` | List your candidates. |
| `GET` | `/rest/candidate/{id}` | Read one candidate. |
| `DELETE` | `/rest/candidate/{id}` | Discard a candidate. |
| `POST` | `/rest/candidate/{id}/undo` | Take back the last staged change. |
| `POST` | `/rest/candidate/{id}/redo` | Put back what undo took. |
| `POST` | `/rest/candidate/{id}/rebase` | Move the candidate onto the running revision. |
| `GET` | `/rest/diff` | What the candidate would change. |
| `POST` | `/rest/discard` | Discard a candidate, or only the changes to one object or row. |

## Start, list and read

`POST /rest/candidate` takes no body (or `{}`) and returns the candidate. `base` is the revision it started from, `pending` the number of staged changes, and `undo` and `redo` how many steps can be taken either way. `digest` changes whenever the staged content does.

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/candidate" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `201 Created`:

```json
{
  "id": "01JD3G5T8W4Q2N7V6B9ZXC1HMK",
  "owner": "admin",
  "base": 0,
  "created": "2026-11-16T09:30:00Z",
  "touched": "2026-11-16T09:30:00Z",
  "pending": 0,
  "via": "api",
  "undo": 0,
  "redo": 0,
  "digest": "4f53cda18c2baa0c"
}
```

The list is your own candidates, so a client that lost an id can find it again.

```sh
curl -sS --cacert flintwall-ca.pem \
  "$FW/rest/candidate" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `200 OK`:

```json
{
  "candidates": [
    {
      "id": "01JD3G5T8W4Q2N7V6B9ZXC1HMK",
      "owner": "admin",
      "base": 0,
      "created": "2026-11-16T09:30:00Z",
      "touched": "2026-11-16T09:30:05Z",
      "pending": 1,
      "via": "api",
      "undo": 1,
      "redo": 0,
      "digest": "27191f1aa332ef0a"
    }
  ]
}
```

## Diff

`GET /rest/diff` with the candidate header lists what the candidate would change, row by row and field by field, with the old and the new value and what changing each disturbs (`live`, `flap`, `restart` and so on). `?from=REV` compares against any past revision instead of the running one.

```sh
curl -sS --cacert flintwall-ca.pem \
  "$FW/rest/diff" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G5T8W4Q2N7V6B9ZXC1HMK"
```

Reply, `200 OK`:

```json
{
  "candidate": "01JD3G5T8W4Q2N7V6B9ZXC1HMK",
  "base": 0,
  "pending": 1,
  "rows": [
    {
      "path": "/ipv6/address",
      "id": "01JD3G6A1R5M8X0P4C2KWYE7FH",
      "op": "add",
      "fields": [
        {"name": "address", "old": null, "new": "2001:db8:1::10/64", "impact": "flap"},
        {"name": "interface", "old": null, "new": "eth0", "impact": "flap"}
      ],
      "impact": "live"
    }
  ]
}
```

## Undo and redo

Staging is an undo history, one step to a change. Both return the candidate.

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/candidate/01JD3G5T8W4Q2N7V6B9ZXC1HMK/undo" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{}'
```

Reply, `200 OK`:

```json
{"id": "01JD3G5T8W4Q2N7V6B9ZXC1HMK", "pending": 0, "undo": 0, "redo": 1}
```

## Rebase

If the running configuration has moved on since the candidate started, rebase moves the candidate's base to the running revision, so the next commit starts from what is running. Where a field changed both in the candidate and in the running configuration, rebase is refused and lists the conflicts, unless the body says who wins: `{"resolve": "ours"}` keeps the candidate's value and `{"resolve": "theirs"}` the running one.

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/candidate/01JD3G5T8W4Q2N7V6B9ZXC1HMK/rebase" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{}'
```

Reply, `200 OK`:

```json
{"id": "01JD3G5T8W4Q2N7V6B9ZXC1HMK", "base": 0, "pending": 1}
```

## Discard

`DELETE /rest/candidate/{id}` drops a candidate and everything staged in it. `POST /rest/discard` does the same for the candidate in the header; with `path`, and optionally `selector` (a row), in the body it drops only the changes under that object or to that row and leaves the rest, and returns the candidate.

| Name | Where | What it does |
|---|---|---|
| `path` | body | An object path, such as /ip/address. Only changes under it are dropped. |
| `selector` | body | With path: one row of it. |

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/discard" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G5T8W4Q2N7V6B9ZXC1HMK" \
  -H "Content-Type: application/json" \
  -d '{
  "path": "/ipv6/address",
  "selector": "01JD3G6A1R5M8X0P4C2KWYE7FH"
}'
```

Reply, `200 OK`:

```json
{"candidate": {"id": "01JD3G5T8W4Q2N7V6B9ZXC1HMK", "pending": 0}}
```

```sh
curl -sS --cacert flintwall-ca.pem -X DELETE \
  "$FW/rest/candidate/01JD3G5T8W4Q2N7V6B9ZXC1HMK" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `200 OK`:

```json
{"discarded": "01JD3G5T8W4Q2N7V6B9ZXC1HMK"}
```

