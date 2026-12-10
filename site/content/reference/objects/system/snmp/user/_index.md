---
title: "SNMP users"
description: "SNMPv3 users and v2c communities, all read-only."
object: "/system/snmp/user"
generated: true
---

Path: `/system/snmp/user`

SNMPv3 users and v2c communities, all read-only.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | restart | Keep the user, and take it out of snmpd. |
| `name` | text, up to 64 characters |  | restart | **required** A v3 user's name. For v2c, the row's label: the community is a secret of its own. |
| `version` | one of v3, v2c | `v3` | restart | v3 is authenticated and can be encrypted. v2c sends its community and the data in the clear. |
| `community` | secret |  | restart | The v2c community, 8 characters or more. A secret: shown as a reference, never as its value. Applies when `version` is `v2c`. |
| `allowed-from` | list of prefix, no repeats, at most 64 |  | restart | **required** Sources. v2c's are enforced by snmpd, and every user's by the firewall's snmp row, as their union. Any is 0.0.0.0/0 or ::/0, written out. |
| `view` | list of text, up to 256 characters, at most 64 |  | restart | Subtrees the user reads. Empty is everything less hrSWRun, hrSWRunPerf and hrSWInstalled, which stay out unless named here. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### v3 {#group-v3}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `security` | one of noauth, auth, priv | `priv` | restart | The least protection a request must have: noauth, auth (signed) or priv (signed and encrypted). |
| `authentication-protocol` | one of MD5, SHA, SHA-224, SHA-256, SHA-384, SHA-512 | `SHA-256` | restart | The protocol that signs requests. MD5 and SHA (SHA-1) are weak and draw a warning. |
| `authentication-password` | secret |  | restart | The authentication password, write-only, 8 characters or more. A secret: shown as a reference, never as its value. |
| `encryption-protocol` | one of DES, AES, AES-192, AES-256 | `AES` | restart | The protocol that encrypts requests, for security priv. DES is weak and draws a warning. |
| `encryption-password` | secret |  | restart | The encryption password, write-only, 8 characters or more. Required for priv, and not the same as the authentication password. A secret: shown as a reference, never as its value. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `authentication-password` | text, up to 65536 characters | is-set only. |
| `encryption-password` | text, up to 65536 characters | is-set only. |
| `effective-sources` | list of text, up to 65536 characters | The union, when it's wider than this user's own list. |
| `effective-view` | list of text, up to 65536 characters | The view's lines as snmpd has them. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/snmp/user` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/snmp/user` | Stage a new row. |
| `GET` | `/rest/system/snmp/user/{selector}` | Read one row. |
| `PATCH` | `/rest/system/snmp/user/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/snmp/user/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/snmp/user/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/snmp/user/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/snmp/user/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/system/snmp/user/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/snmp/user` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "allowed-from": ["2001:db8::1/64"]
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/snmp/user/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

