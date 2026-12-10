---
title: "Notifications"
description: "Alarms by mail."
object: "/system/notification"
generated: true
---

Path: `/system/notification`

Alarms by mail. Each destination chooses alarms by severity and by source. A source that flaps sends one message per digest window, and mail waits in a queue through an outage. The SNMP trap for alarms is in /system/snmp.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the destination and send it nothing. |
| `name` | text, up to 64 characters |  | live | **required** The destination's name. It heads the subject. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Server {#group-server}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `server` | text, up to 253 characters |  | live | **required** The mail server, by host name or address. A name is resolved when sending. |
| `port` | int, 1 to 65535 | `587` | live | The mail server's port. 587 is the usual port for starttls, 465 for tls, 25 for none. |
| `security` | one of tls, starttls, none | `starttls` | live | tls is TLS from the first byte, starttls upgrades the connection and refuses to send if the server does not offer it, none sends in the clear. |
| `check-certificate` | yes or no | `true` | live | Check the server's certificate against the system's authorities and the server's name. |
| `user` | text, up to 128 characters |  | live | The account to log in with. Empty sends without logging in. |
| `password` | secret |  | live | The account's password, write-only. Stored encrypted. A secret: shown as a reference, never as its value. |
| `src-address` | address |  | live | The address to connect from, one of the box's own, of the server's family. |
| `allow-local` | yes or no | `false` | live | Allow mail to go to a server on the box itself: loopback or one of its own addresses. Off refuses it, whether the server is an address or a name that resolves to one. |
| `from` | text, up to 254 characters |  | live | **required** The address the mail comes from, as the recipient sees it. The server may require it to match the account. |
| `to` | list of text, up to 254 characters, at most 20 |  | live | **required** The addresses the mail goes to, up to 20. |

### Filter {#group-filter}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `min-severity` | one of info, warning, error, critical | `warning` | live | The least serious alarm to send. |
| `sources` | list of text, up to 32 characters, at most 32 |  | live | The parts of the box to send alarms from, such as disk or clock. Empty is all of them. |
| `digest` | duration, 0s to 1h | `5m` | live | Messages within this window are joined into one, and an alarm that came and went inside it is not sent. 0s sends each at once. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `queued` | gauge | Messages waiting to be sent. |
| `last-sent` | text, up to 64 characters | When one last went. |
| `last-error` | text, up to 512 characters | Why the last try failed, until one works. |
| `dropped` | counter | Messages thrown away because the queue was full. |

## Actions

### `test` {#action-test}

Sends one test message now, with this destination's settings, and answers with what happened.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `name` | text, up to 64 characters |  | live | The destination. Empty is each. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-NOTIFY-1` | `to` or `from` is not an email address. |
| `E-NOTIFY-2` | `src-address` is of another family than the server's address. |
| `E-NOTIFY-3` | A source in `sources` that no alarm comes from. |
| `W-NOTIFY-1` | `security=none`: the mail and the password cross the network unencrypted. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/notification` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/notification` | Stage a new row. |
| `GET` | `/rest/system/notification/{selector}` | Read one row. |
| `PATCH` | `/rest/system/notification/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/notification/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/notification/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/notification/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/system/notification/{selector}/action/test` | Run `test`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/notification/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/system/notification/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/notification` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "server": "example",
  "from": "ops@example.net",
  "to": ["ops@example.net"]
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/notification/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `test` {#rest-action-test}

Every argument is optional; one is shown.

```json
{
  "name": "example"
}
```

