---
title: "Making a change"
description: "A change from start to finish: a candidate, staged rows, a dry run, a commit with a confirm timer, and discarding."
generated: true
weight: 2
---

Nothing you send changes the box directly. A change is staged in a *candidate*, checked, and then committed, and a commit can take itself back unless you confirm it. This page follows one change end to end. It is the same flow the web interface and the command line use.

1. **Start a candidate.** It is your own scratch copy of the configuration, and nothing in it is live.
2. **Stage changes** into it, naming it in the `X-Flintwall-Candidate` header. Any number of rows, of any objects.
3. **Look and validate.** The diff shows what is staged. `GET /rest/validate` (or a dry run commit) checks the whole candidate as a commit would, without applying, and says what would go wrong. Both need the commit permission.
4. **Commit**, optionally with a confirm timer, and acknowledging the warnings you accept.
5. **Confirm**, if you set a timer, from a client that still reaches the box. Or **discard** the candidate instead.

The examples need the variables from the [overview](../), and a token that may write `/ip` and commit. The replies are shortened: a field that is not needed is left out and a long list is cut, and the ids, times and revision numbers will differ on your box. Everything shown here is run against the real API by the product's own tests.

## 1. Start a candidate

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

The `id` is the candidate. Keep it: every staged change names it in the `X-Flintwall-Candidate` header. `base` is the revision the candidate started from and `pending` counts its staged changes.

## 2. Stage a new row

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/ip/address" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G5T8W4Q2N7V6B9ZXC1HMK" \
  -H "Content-Type: application/json" \
  -d '{
  "interface": "eth0",
  "address": "192.0.2.10/24"
}'
```

Reply, `201 Created`:

```json
{"id": "01JD3G6A1R5M8X0P4C2KWYE7FH", "pending": 1}
```

The row is in the candidate only. Nothing on the box has changed. `id` is the new row's permanent id, which selects it from now on.

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/ipv6/address" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G5T8W4Q2N7V6B9ZXC1HMK" \
  -H "Content-Type: application/json" \
  -d '{
  "interface": "eth0",
  "address": "2001:db8:1::10/64"
}'
```

Reply, `201 Created`:

```json
{"id": "01JD3G6N9S3T7B1Y5D8ZGQV2XJ", "pending": 2}
```

A second row, for IPv6. The candidate now holds two staged changes.

## 3. Change a staged row

```sh
curl -sS --cacert flintwall-ca.pem -X PATCH \
  "$FW/rest/ip/address/01JD3G6A1R5M8X0P4C2KWYE7FH" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G5T8W4Q2N7V6B9ZXC1HMK" \
  -H "Content-Type: application/json" \
  -d '{
  "label": "lan"
}'
```

Reply, `200 OK`:

```json
{"changed": true, "id": "01JD3G6A1R5M8X0P4C2KWYE7FH", "pending": 2}
```

A change to a row that is not committed yet merges into the row's staged addition, so `pending` stays at 2. Staging checks that each value has the right type and range. It does not check the whole configuration, so this value, which is wrong, was accepted.

## 4. Look at what is staged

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
  "pending": 2,
  "rows": [
    {
      "path": "/ip/address",
      "id": "01JD3G6A1R5M8X0P4C2KWYE7FH",
      "op": "add",
      "fields": [
        {"name": "address", "old": null, "new": "192.0.2.10/24", "impact": "flap"},
        {"name": "interface", "old": null, "new": "eth0", "impact": "flap"},
        {"name": "label", "old": null, "new": "lan", "impact": "flap"}
      ],
      "impact": "live"
    }
  ]
}
```

Each row shows its fields with the old and new value and what changing that field disturbs (`impact`). The second row is left out here.

## 5. Validate with a dry run

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/commit" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G5T8W4Q2N7V6B9ZXC1HMK" \
  -H "Content-Type: application/json" \
  -d '{
  "dry-run": true,
  "message": "Add the LAN addresses"
}'
```

Reply, `422 Unprocessable Entity`:

```json
{
  "status": "rejected",
  "dry-run": true,
  "problems": [
    {
      "severity": "error",
      "code": "E-ADDR-LABEL",
      "path": "/ip/address",
      "id": "01JD3G6A1R5M8X0P4C2KWYE7FH",
      "field": "label",
      "rule": "starts-with-interface",
      "message": "a label has to start with the interface's name"
    }
  ],
  "plan": [],
  "impact": {"max": "live", "count": {}}
}
```

A dry run goes through every step of a commit except applying. `rejected` means an error stopped it: the answer is `422`, and the problem names the object, row, field and rule. Nothing was changed.

## 6. Fix it and check again

```sh
curl -sS --cacert flintwall-ca.pem -X PATCH \
  "$FW/rest/ip/address/01JD3G6A1R5M8X0P4C2KWYE7FH" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G5T8W4Q2N7V6B9ZXC1HMK" \
  -H "Content-Type: application/json" \
  -d '{
  "label": "eth0:lan"
}'
```

Reply, `200 OK`:

```json
{"changed": true, "id": "01JD3G6A1R5M8X0P4C2KWYE7FH", "pending": 2}
```

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/commit" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G5T8W4Q2N7V6B9ZXC1HMK" \
  -H "Content-Type: application/json" \
  -d '{
  "dry-run": true,
  "message": "Add the LAN addresses"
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

No errors now, but two warnings the commit will not go past until the caller names them in `acknowledge`: this status is `needs-ack`, answered with `409`. The list of problems also holds notices, which need no answer, and is shortened here. On a box where `eth0` exists and is in a zone, neither warning appears.

## 7. Commit with a confirm timer

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/commit" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G5T8W4Q2N7V6B9ZXC1HMK" \
  -H "Content-Type: application/json" \
  -d '{
  "message": "Add the LAN addresses",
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

`applied`: the configuration is now revision `rev`. Because of `confirm`, the box takes the commit back by itself after five minutes unless it is confirmed. `plan` lists what was done to the system, and is empty here because this box has nothing to change.

## 8. Confirm it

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

Confirm from a client that still reaches the box: that is the point of the timer. If a change had cut you off, you could not send this, and the box would go back to the revision before.

## 9. Read it back

```sh
curl -sS --cacert flintwall-ca.pem \
  "$FW/rest/ip/address" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `200 OK`:

```json
{
  "rows": [
    {"address": "192.0.2.10/24", "id": "01JD3G6A1R5M8X0P4C2KWYE7FH", "interface": "eth0", "label": "eth0:lan"}
  ]
}
```

A list read shows the running configuration, and `X-Flintwall-Candidate` on a read shows the candidate's version instead. Only fields that differ from their default are listed.

## 10. Read the IPv6 table

```sh
curl -sS --cacert flintwall-ca.pem \
  "$FW/rest/ipv6/address" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `200 OK`:

```json
{
  "rows": [
    {"address": "2001:db8:1::10/64", "id": "01JD3G6N9S3T7B1Y5D8ZGQV2XJ", "interface": "eth0"}
  ]
}
```

IPv4 and IPv6 addresses are separate tables, each with its own path.

## 11. Discard a candidate

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/candidate" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `201 Created`:

```json
{
  "id": "01JD3G7P2H5X9R4M0E6WQNA8VC",
  "owner": "admin",
  "base": 1,
  "pending": 0
}
```

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/ip/address" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G7P2H5X9R4M0E6WQNA8VC" \
  -H "Content-Type: application/json" \
  -d '{
  "interface": "eth1",
  "address": "198.51.100.10/24"
}'
```

Reply, `201 Created`:

```json
{"pending": 1}
```

```sh
curl -sS --cacert flintwall-ca.pem -X DELETE \
  "$FW/rest/candidate/01JD3G7P2H5X9R4M0E6WQNA8VC" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `200 OK`:

```json
{"discarded": "01JD3G7P2H5X9R4M0E6WQNA8VC"}
```

A candidate that is not committed changes nothing, so dropping one is always safe. A candidate is also removed when it is committed. `POST /rest/discard` with the header does the same, and with `path` and `selector` in the body drops only the changes to one object or row.

## Things to know

- **Staging is not validation.** A staged value is checked for its type and range, and an unknown field is refused at once, but rules between fields and between objects, and a field left out that must be set, are checked by `GET /rest/validate`, a dry run or a commit. Validate before you commit.
- **Warnings are acknowledged by code.** `acknowledge` lists the `W-` codes you accept. Only warnings that the commit itself introduces need it, and notices never do. A commit that changes how the box itself is reached, such as the management port, is refused unless it carries a `confirm` timer.
- **A commit may merge.** If the running configuration moved on after the candidate started, a commit merges the two field by field. Where both changed the same field the commit is `rejected` with `conflicts`, and [rebase](../candidates/) settles them.
- **A candidate is yours.** `GET /rest/candidate` lists your own, so a client that lost its id can find it again.
- **Rolling back is a commit.** [Rollback](../commit/) makes a new revision with an old one's content. It does not rewrite history.
- **Rows are named by id.** Each object's page says whether a row can also be selected by a key.
