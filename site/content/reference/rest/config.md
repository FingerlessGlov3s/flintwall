---
title: "Export, import and schema"
description: "Saving the configuration, loading one into a candidate, and the machine-readable schema and OpenAPI document."
generated: true
weight: 7
---

Export reads the running configuration out, import loads one into a candidate, and the schema and OpenAPI document describe the API itself.

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/export` | The running configuration, as CLI commands or canonical JSON. Secrets are left out. |
| `POST` | `/rest/export` | The JSON form with secrets in it, encrypted under a passphrase. |
| `POST` | `/rest/import` | Load a configuration into a candidate. Nothing is applied. |
| `GET` | `/rest/schema` | Every object, field, type, default, range and impact. |
| `GET` | `/rest/schema/{path}` | One object's part of the schema: the same fields, for the one object. |
| `GET` | `/rest/openapi.json` | The OpenAPI 3.1 document. |

## Export

`GET /rest/export` answers with the configuration. The default and `format=cli` is text, one command to a line, that `import` takes back. `format=json` is the canonical JSON form.

| Name | Where | What it does |
|---|---|---|
| `format` | query | cli (the default) or json. |
| `path` | query | cli only: just this object and what is under it. Importing the result replaces only that. |
| `candidate` | query | cli only: export this candidate instead of the running configuration. |
| `verbose` | query | cli only: yes writes every field, defaults included. |
| `show-secrets` | query | cli only: yes writes secrets in clear text. Needs the right to see them. |

```sh
curl -sS --cacert flintwall-ca.pem \
  "$FW/rest/export?path=/ip/address" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `200 OK`:

```text
# Flintwall config, schema version 9, box flintwall, revision 1 (running), 2026-11-16T09:30:00Z
# subtree /ip/address: importing this replaces only what's under it
/ip/address add address=192.0.2.10/24 interface=eth0
```

```sh
curl -sS --cacert flintwall-ca.pem \
  "$FW/rest/export?format=json" \
  -H "Authorization: Bearer $TOKEN"
```

Reply, `200 OK`:

```json
{
  "format": "flintwall-config",
  "schema-version": 9,
  "objects": {
    "/ip/address": [
      {"id": "01JD3G6A1R5M8X0P4C2KWYE7FH", "fields": {"address": "192.0.2.10/24", "interface": "eth0"}}
    ]
  }
}
```

Neither form carries secrets by default. To move a configuration with its secrets, `POST /rest/export` with `{"format": "json", "passphrase": "..."}` encrypts them under the passphrase, which is sent in the body so it is never in a URL or a log.

## Import

`POST /rest/import` with the candidate header loads a configuration into the candidate, so it can be looked at with a diff and committed like any other change. It sends one of:

| Name | Where | What it does |
|---|---|---|
| `text` | body | A CLI export, as text. |
| `mode` | body | With text: merge adds to the configuration and replace (the default) makes the candidate match the text. |
| `doc` | body | A JSON export, as the object it is. |
| `passphrase` | body | With doc: the passphrase its secrets are encrypted under. |
| `keep-node-specific` | body | With doc: keep this box's own settings, such as its addresses, instead of taking the file's. |

```sh
curl -sS --cacert flintwall-ca.pem -X POST \
  "$FW/rest/import" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Flintwall-Candidate: 01JD3G7P2H5X9R4M0E6WQNA8VC" \
  -H "Content-Type: application/json" \
  -d '{
  "text": "/ip/address add address=198.51.100.10/24 interface=eth1\n",
  "mode": "merge"
}'
```

Reply, `200 OK`:

```json
{"candidate": {"id": "01JD3G7P2H5X9R4M0E6WQNA8VC", "base": 1, "pending": 1}}
```

## Schema and OpenAPI

`GET /rest/schema` and `GET /rest/openapi.json` need no token. They describe the version of the box that serves them: the schema as `{"schema-version": N, "objects": [...]}`, one entry for every object, and the OpenAPI document with the same objects as paths and schemas. They are large, so they are not shown here.
