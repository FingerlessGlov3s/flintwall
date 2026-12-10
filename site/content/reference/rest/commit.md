---
title: "Commit, confirm and rollback"
description: "Committing a candidate, the replies it gives, the confirm timer, and rolling back."
generated: true
weight: 5
---

A commit checks a candidate, applies it and verifies the result, in that order, and records the new revision. The same request with `dry-run` stops before applying, so it is how you validate. `GET /rest/validate` is the same check with no body to send.

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/validate` | Check a candidate as a whole and apply nothing; the same report as a dry run. |
| `POST` | `/rest/commit` | Validate and, unless it is a dry run, apply a candidate. |
| `POST` | `/rest/commit/confirm` | Accept a commit made with a confirm timer. |
| `POST` | `/rest/rollback` | A new commit with an old revision's content. |

## Commit

`POST /rest/commit` with the candidate header.

| Name | Where | What it does |
|---|---|---|
| `message` | body | Text kept with the revision in the history. |
| `acknowledge` | body | A list of W- codes the caller accepts. A warning the commit introduces and that is not listed holds the commit. |
| `confirm` | body | A duration, such as 30s or 5m. The commit is taken back by itself unless it is confirmed within it. A commit that changes how the box is reached must have one. |
| `dry-run` | body | true goes through every step except applying, and changes nothing. It is the only difference. |
| `current-password` | body | The password of the session's own user, given again. A web session must send it when its commit changes its own user's SSH keys or adds a way for that user to log in by key; any other commit ignores it. |

The reply is the same report for a dry run and a commit:

| Field | Meaning |
|---|---|
| `status` | `applied` (a commit went through), `ok` (a dry run found nothing wrong), `no-change`, `needs-ack`, `refused` or `rejected`. |
| `rows` | The diff: what the commit changes, row by row. |
| `problems` | Errors, warnings and notices, each with its code. |
| `plan`, `impact` | What would be done to the system, and the largest disturbance in it. |
| `rev` | The new revision. A commit that applied only. |
| `conflicts` | Fields changed both in the candidate and since it began. Present when the commit is `rejected` for them. |
| `failed` | The step that stopped it, when the cause is not a list of problems. |

The status code follows the status, so a client that looks at nothing else cannot mistake a failure for a success:

| `status` | HTTP | Meaning |
|---|---|---|
| `applied`, `ok`, `no-change` | 200 | Done, or nothing to do. |
| `needs-ack` | 409 | Warnings need acknowledging. Add their codes to `acknowledge` and send it again. |
| `refused` | 403, 404 or 409 | Stopped before checking anything: no right, no such candidate, or a guard. |
| `rejected` | 422 | Validation found errors, or conflicts, or a step failed. |

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/commit" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G5T8W4Q2N7V6B9ZXC1HMK" \
  -H "Content-Type: application/json" \
  -d '{
  "dry-run": true
}'
```

Reply, `409 Conflict`:

```json
{
  "status": "needs-ack",
  "dry-run": true,
  "problems": [
    {
      "severity": "warning",
      "code": "W-ADDR-IFACE",
      "path": "/ip/address",
      "id": "01JD3G6A1R5M8X0P4C2KWYE7FH",
      "field": "interface",
      "rule": "unknown",
      "message": "no row defines this interface; a physical port is defined by an /interface/ethernet row with its default-name. It's saved, and applied if a port or tunnel of this name appears"
    },
    {
      "severity": "warning",
      "code": "W-FW-01",
      "path": "/firewall/zone",
      "field": "interfaces",
      "rule": "unzoned",
      "message": "interface \"eth0\" is in no zone. All traffic through it is denied. A zone alone won't let traffic through: each pair needs a rule or an accepting policy, and that includes between a zone's own interfaces"
    }
  ],
  "plan": [],
  "impact": {"max": "live", "count": {}}
}
```

Acknowledge the two warnings, and ask for a confirm timer:

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/commit" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G5T8W4Q2N7V6B9ZXC1HMK" \
  -H "Content-Type: application/json" \
  -d '{
  "message": "Add eth0'\''s address",
  "confirm": "5m",
  "acknowledge": ["W-ADDR-IFACE", "W-FW-01"]
}'
```

Reply, `200 OK`:

```json
{
  "status": "applied",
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
  ],
  "plan": [],
  "impact": {"max": "live", "count": {}},
  "rev": 1
}
```

A commit that validation stops answers `422` and applies nothing. This one staged a row with no `address`:

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/commit" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G7P2H5X9R4M0E6WQNA8VC" \
  -H "Content-Type: application/json" \
  -d '{
  "message": "A row with no address"
}'
```

Reply, `422 Unprocessable Entity`:

```json
{
  "status": "rejected",
  "problems": [
    {
      "severity": "error",
      "code": "E-REQUIRED",
      "path": "/ip/address",
      "id": "01JD3G8C4E6K0M2P7R9TWXH5BN",
      "field": "address",
      "rule": "required",
      "message": "must be set"
    }
  ],
  "plan": [],
  "impact": {"max": "live", "count": {}}
}
```

## Confirm

A commit with `confirm` is on trial. Until it is confirmed the box holds the way back, and `GET /rest/safe-mode` shows what is waiting and until when (`confirm.deadline`). `POST /rest/commit/confirm` accepts it, and sending nothing lets the box go back to the revision before when the time is up. With nothing waiting, confirm is refused with `409`.

```sh
curl -sS --cacert flintwall-ca.pem \
  "$FW/rest/safe-mode" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `200 OK`:

```json
{
  "confirm": {"rev": 1, "previous": 0, "deadline": "2026-11-16T09:35:00Z", "user": "admin"},
  "safe-mode": null
}
```

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/commit/confirm" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{}'
```

Reply, `200 OK`:

```json
{"confirmed": true}
```

## Rollback

`POST /rest/rollback` makes a new commit with the content of an old revision, so history is kept and the rollback can itself be rolled back. It takes `message`, `acknowledge` and `dry-run` as a commit does, and exactly one of:

| Name | Where | What it does |
|---|---|---|
| `to` | body | The revision to restore. |
| `session` | body | A session id: undo every commit that session made, in one rollback. |

Revision `0` is the empty configuration. This dry run shows the row the first commit added being removed:

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/rollback" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
  "to": 0,
  "dry-run": true
}'
```

Reply, `200 OK`:

```json
{
  "status": "ok",
  "dry-run": true,
  "rows": [
    {
      "path": "/ip/address",
      "id": "01JD3G6A1R5M8X0P4C2KWYE7FH",
      "op": "remove",
      "fields": [
        {"name": "address", "old": "192.0.2.10/24", "new": null, "impact": "flap"},
        {"name": "interface", "old": "eth0", "new": null, "impact": "flap"}
      ],
      "impact": "flap"
    }
  ],
  "plan": [],
  "impact": {"max": "live", "count": {}}
}
```


A rollback leaves every existing user's password, SSH keys, second factor and API tokens as they are now, and the same for the administrator's keys and `root-login`: it never brings back a credential that was removed. A user it brings back has the old row, and a user it removes is removed. The report says what was kept, in a notice, so a client should show the notices.
