---
title: "REST API"
description: "How to call the REST API: reaching it, signing in, the form of a request and a reply, and errors."
generated: true
weight: 1
hidechildren: true
ordered: true
---

Everything the web interface and the command line do goes through this API, and every object in the [settings reference](../objects/) is served by the same set of endpoints, made from the same schema, so an object cannot be in the interface and missing here. A running box also serves a machine-readable description of itself: the OpenAPI document at `/rest/openapi.json` and the schema, with every field, type, range and default, at `/rest/schema`. These pages are the readable version.

This page is what you need before the first request. [Making a change](changes/) then walks one change from start to finish, and each object's page in the settings reference ends with a REST API section: its endpoints, how to select a row, and example bodies.

## Reaching the API

On the box itself, the command line, the console and addons use this API on a local socket, where the kernel says who is asking and no token is needed. From the network it is served over HTTPS by the API service, which is off until you turn it on:

1. Make an API token, below. The service refuses to start with no token to check requests against.
2. Name `api` in the `management` list of the firewall zone your clients are in, so the zone lets them reach it. See [zones](../objects/firewall/zone/).
3. Turn on [`/system/service/api`](../objects/system/service/api/). Its `port` defaults to 443, and it shares the port with the web interface when both use the same one. `listen-address`, `allowed-from`, the TLS version and the certificate are set there too.

A request goes to `https://ADDRESS:PORT/rest/...`. An IPv6 address goes in square brackets: `https://[2001:db8::1]:8443/rest/status`. The name or address in the URL must be one the box answers to, its host name or one of its own addresses; any other gets `421`. The default certificate is the one the box's own certificate authority signed, so give curl that authority's certificate with `--cacert` (the examples on these pages use `flintwall-ca.pem`) rather than turning checks off. Only HTTPS is served: there is no plain HTTP API.

The examples on these pages assume two shell variables:

```sh
FW=https://192.0.2.1:8443    # or https://[2001:db8::1]:8443
TOKEN=fwt_EXAMPLE0000000000_replace-with-your-token
```

## Tokens

A request proves who it is with an API token in the `Authorization` header:

```
Authorization: Bearer fwt_ID_SECRET
```

A token in a query string or a cookie is refused, and counted as a bad attempt, because URLs end up in logs. A token that is wrong, expired, revoked or used from outside its `allowed-from` gets `401` with no word on which; repeated bad tokens from one source are locked out, and past the API service's `login-rate` a source gets `429`.

Tokens are rows of [`/system/user/api-token`](../objects/system/user/api-token/). A token acts as one Flintwall user, and its rights are the *intersection* of what it is given and what that user's group allows, never more:

- `scope` is a list of `PATH-PREFIX:VERBS` rules, such as `/ip:read,write`. A token has no default scope, so an unscoped token cannot exist. A prefix names a tree, and IPv6 has its own: `/ip` does not cover `/ipv6/address`, so a token for both families lists both, `/ip:read,write` and `/ipv6:read,write`.
- `permissions` are the permissions beyond reading and writing: `commit` to commit, and so on. A token that cannot commit can still stage changes and read the diff, but cannot validate them or run a dry commit either: both are a commit that does not apply, and are refused with 403 and E-PERM.
- `allowed-from` is the source prefixes the token works from, within the user's `allowed-address`.
- `expires` is a date or a duration, 90 days by default. `rotate` and `revoke` are actions on the row.

The user's group must allow the `api` channel. Adding a token makes its secret and shows it once, in the reply to the request that stages it. Nothing can read it back later, so save it then. This makes a group, a user and a token, as an administrator on the local socket:

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/system/user/group" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G5T8W4Q2N7V6B9ZXC1HMK" \
  -H "Content-Type: application/json" \
  -d '{
  "name": "api-ops",
  "path-rules": ["/ip:read,write", "/ipv6:read,write"],
  "permissions": ["commit"],
  "login-channels": ["api"]
}'
```

Reply, `201 Created`:

```json
{"pending": 1}
```

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/system/user" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G5T8W4Q2N7V6B9ZXC1HMK" \
  -H "Content-Type: application/json" \
  -d '{
  "name": "automation",
  "group": "api-ops",
  "allowed-address": ["192.0.2.0/24", "2001:db8::/32"]
}'
```

Reply, `201 Created`:

```json
{"pending": 2}
```

The token's reply carries the secret under `revealed`. The value here is a made-up example. The rows are staged, as every change is, and take effect when the candidate is [committed](changes/).

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/system/user/api-token" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G5T8W4Q2N7V6B9ZXC1HMK" \
  -H "Content-Type: application/json" \
  -d '{
  "name": "backup-script",
  "user": "automation",
  "scope": ["/ip:read,write", "/ipv6:read,write"],
  "permissions": ["commit"],
  "allowed-from": ["192.0.2.0/24", "2001:db8::/32"]
}'
```

Reply, `201 Created`:

```json
{
  "pending": 3,
  "revealed": [
    {
      "path": "/system/user/api-token",
      "field": "secret",
      "value": "fwt_EXAMPLE0000000000_this-is-not-a-real-token-this-is-not-a-real"
    }
  ]
}
```

## Requests

| Header | Use |
|---|---|
| `Authorization` | `Bearer` and the token. Needed on every request from the network. |
| `X-Flintwall-Candidate` | The candidate a change is staged in. Every write needs it. On a read it shows the candidate's version instead of the running configuration. |
| `Content-Type` | `application/json` for a body. Bodies are JSON objects, at most 16 MiB; an empty body is an empty object. |

A field the object does not have, or a key a control request does not take, is an error and never ignored, so a misspelt name cannot pass for no change. Changes are always staged in a candidate and never applied directly: [Making a change](changes/) shows how. A request that only reads needs the `read` right on the path.

Object lists come back whole, as `rows`: there is no paging and no filtering, apart from views, which take filters of their own, and the history and audit lists, which take `limit` and `after` (up to 10000 a request). A few requests are held open: an action with `?stream=1` sends its output line by line, as `application/x-ndjson`, each line `{"text": ...}` and at the end `{"result": ...}` or `{"error": ...}`. A caller that names the run in the `X-Flintwall-Run` header (16 to 64 letters, digits, - or _) stops it as Ctrl-C does with `POST /rest/stream/<name>/interrupt`: the run sends its summary and its result on its own stream. Only the same session can.

## Replies and errors

A reply is JSON, with a status code that says what happened. An error reply is a problem document ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)) with the type `application/problem+json`:

| Field | Meaning |
|---|---|
| `type` | `urn:flintwall:problem:` and the code of the first problem, such as `E-TYPE`. |
| `title`, `status` | The HTTP status, as text and as a number. |
| `detail` | The first problem, as a sentence. |
| `path`, `field`, `rule` | Where it is: the object, the field and the rule that was broken. Present when they apply. |
| `problems` | Every problem. Each has `severity` (`error`, `warning` or `notice`), `code`, `message` and, when they apply, `path`, `id`, `field` and `rule`. |

Codes starting `E-` are errors that stop a change, and `W-` are warnings that a commit holds until they are acknowledged (see [Commit](commit/)). Each object's page lists the codes its rules can raise.

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/ip/address" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G5T8W4Q2N7V6B9ZXC1HMK" \
  -H "Content-Type: application/json" \
  -d '{
  "interface": "eth0",
  "address": "nonsense"
}'
```

Reply, `400 Bad Request`:

```json
{
  "type": "urn:flintwall:problem:E-TYPE",
  "title": "Bad Request",
  "status": 400,
  "path": "/ip/address",
  "field": "address",
  "rule": "type",
  "problems": [
    {
      "severity": "error",
      "code": "E-TYPE",
      "path": "/ip/address",
      "id": "01M7HV81HCCGVMNR7NCAX086V2",
      "field": "address",
      "rule": "type",
      "message": "must be an IPv4 prefix with no zone, such as 192.0.2.0/24"
    }
  ]
}
```

An error that is not about one field comes without them:

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/ip/address" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
  "interface": "eth0",
  "address": "192.0.2.10/24"
}'
```

Reply, `400 Bad Request`:

```json
{
  "type": "urn:flintwall:problem:E-CANDIDATE",
  "title": "Bad Request",
  "status": 400,
  "detail": "/rest/ip/address: this needs a candidate: send X-Flintwall-Candidate. Changes are always staged",
  "rule": "candidate-required"
}
```

| Status | Usual meaning |
|---|---|
| `200`, `201` | Done. `201` is a new candidate or a newly staged row. |
| `400` | The request is wrong: a value of the wrong type or range, an unknown field, a missing candidate header, invalid JSON. |
| `401` | No token, or one that was not accepted. |
| `403` | The token is known, and its rights do not reach this path or action. |
| `404` | No such path, row or candidate. |
| `405` | This path does not take this method. |
| `409` | Held: a commit waiting for warnings to be acknowledged, or a guard such as a pending confirm. |
| `422` | A commit validated the candidate and found errors. Nothing was applied. |
| `429` | Too many bad tokens from this source. |
| `500` | A step failed on the box, or something unexpected. The reply says only that it did. |

More examples:

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/ip/address" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G5T8W4Q2N7V6B9ZXC1HMK" \
  -H "Content-Type: application/json" \
  -d '{
  "interface": "eth0",
  "adress": "192.0.2.10/24"
}'
```

Reply, `400 Bad Request`:

```json
{
  "type": "urn:flintwall:problem:E-UNKNOWN",
  "title": "Bad Request",
  "status": 400,
  "detail": "/ip/address adress: no such field on /ip/address",
  "path": "/ip/address",
  "field": "adress",
  "rule": "unknown-field"
}
```

```sh
curl -sS --cacert flintwall-ca.pem \
  "$FW/rest/ip/address/01JD3G6A1R5M8X0P4C2KWYE7FH" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `404 Not Found`:

```json
{
  "type": "urn:flintwall:problem:E-ROW",
  "title": "Not Found",
  "status": 404,
  "detail": "/ip/address: no row 01JD3G6A1R5M8X0P4C2KWYE7FH"
}
```

```sh
curl -sS --cacert flintwall-ca.pem -X DELETE \
  "$FW/rest/status" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `405 Method Not Allowed`:

```json
{
  "type": "urn:flintwall:problem:E-METHOD",
  "title": "Method Not Allowed",
  "status": 405,
  "detail": "/rest/status: DELETE isn't supported here"
}
```

## In this section

- [Making a change](changes/): A change from start to finish: a candidate, staged rows, a dry run, a commit with a confirm timer, and discarding.
- [Objects](objects/): How an object is read and written, and an index of every object's REST section.
- [Candidates and diffs](candidates/): Starting, listing, undoing, rebasing and discarding candidates, and reading a diff.
- [Commit, confirm and rollback](commit/): Committing a candidate, the replies it gives, the confirm timer, and rolling back.
- [Status, alarms, history and audit](status/): What is running, what needs attention, who changed what, and checking the records.
- [Export, import and schema](config/): Saving the configuration, loading one into a candidate, and the machine-readable schema and OpenAPI document.
- [Sessions and safe mode](sessions/): Sessions, an account's commit mode and safe mode, which belong to interactive clients.
- [Managed state](managed/): How an addon publishes and withdraws rows it owns.
