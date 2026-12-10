---
title: "Logging actions"
description: "Where log messages go: a ring in memory, files on the log dataset, or a remote collector by syslog, CEF or GELF over UDP, TCP or TLS."
object: "/system/logging/action"
generated: true
---

Path: `/system/logging/action`

Where log messages go: a ring in memory, files on the log dataset, or a remote collector by syslog, CEF or GELF over UDP, TCP or TLS.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the action, but send nothing to it. |
| `name` | text, up to 64 characters |  | live | **required** The action's name, which rules use. |
| `target` | one of memory, disk, remote |  | live | **required** memory is a ring, read by /log. disk is files under /var/log/flintwall, which survive a reboot. remote is a collector. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Logging {#group-logging}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `memory-lines` | int, 1 to 65535 | `1000` | live | Lines kept. A new size keeps the newest. Applies when `target` is `memory`. |
| `disk-file-name` | text, up to 64 characters | `log` | live | The file, under /var/log/flintwall. Rotated files take .1, .2 and so on. Applies when `target` is `disk`. |
| `disk-max-size` | size, 65536 to 1099511627776 bytes | `10485760` | live | A file's size before it's rotated. Applies when `target` is `disk`. |
| `disk-file-count` | int, 1 to 65535 | `5` | live | Files kept, the one being written among them. Applies when `target` is `disk`. |
| `remote` | address or name |  | live | The collector: an address, or a name looked up at each connection, on both families. Applies when `target` is `remote`. |
| `remote-port` | int, 1 to 65535 |  | live | 514, or 6514 for tls, if unset. Applies when `target` is `remote`. |
| `remote-protocol` | one of udp, tcp, tls | `udp` | live | udp sends each message once, as it is. tcp and tls reconnect, and queue while they can't. Applies when `target` is `remote`. |
| `remote-log-format` | one of rfc3164, rfc5424, cef, gelf | `rfc5424` | live | gelf sends every field as its own, so a collector needs no extractors. Applies when `target` is `remote`. |
| `src-address` | text, up to 64 characters |  | live | The source address: an address of this box, or an interface's name. Empty is the settings', or the route's. Applies when `target` is `remote`. |
| `check-certificate` | yes or no | `true` | live | With tls, refuse a collector whose certificate doesn't verify for tls-server-name. Applies when `target` is `remote`. |
| `ca-certificate` | reference to `/system/certificate` |  | live | With tls, the /system/certificate CA the collector's certificate must chain to, in place of the system's certificate authorities. The row must be marked trusted. Applies when `target` is `remote`. |
| `tls-server-name` | address or name |  | live | The name the collector's certificate must have. Empty is remote. Applies when `target` is `remote`. |
| `syslog-facility` | one of kern, user, mail, daemon, auth, syslog, lpr, news, uucp, cron, authpriv, ftp, ntp, security, console, solaris-cron, local0, local1, local2, local3, local4, local5, local6, local7 | `daemon` | live | The facility in each message's priority. A rule can set its own. |
| `udp-max-size` | int, 480 to 65000 bytes | `2048` | live | The longest datagram sent. Longer syslog is cut and counted in truncated, as fragments get lost. GELF is chunked instead. Applies when `target` is `remote`. |
| `rate-limit` | int, 0 to 1000000 count/s | `0` | live | Messages a second this action takes, 0 for no limit. What it drops is counted, and said once a minute. |
| `rate-limit-burst` | int, 0 to 100000000 count |  | live | How many at once, past the rate. 10 times rate-limit if unset. |
| `queue-size` | int, 1 to 1000000 count | `10000` | live | Messages held in memory while the collector can't take them. The oldest go first, counted, and the gap is said where it was. Applies when `target` is `remote`. |
| `queue-to-disk` | yes or no | `false` | live | Hold the queue on the log dataset instead, through an outage or a reboot, sent later with the original times. tcp and tls only. Applies when `target` is `remote`. |
| `queue-disk-max` | size, 1048576 to 1099511627776 bytes | `268435456` | live | The queue on disk's limit. The oldest goes first when full, counted, so the gap is visible. Applies when `target` is `remote`. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `messages-sent` | counter | Delivered: kept in memory, written to disk, or acknowledged by the collector's TCP. |
| `dropped-rate-limit` | counter | Dropped by rate-limit. Can be used as a trigger condition. |
| `dropped-queue-full` | counter | Dropped from a full queue, oldest first. Can be used as a trigger condition. |
| `queued` | gauge | Waiting to be delivered. |
| `queued-on-disk` | gauge | The queue's size on disk. |
| `oldest-queued` | text, up to 64 characters | When the oldest waiting message was logged: how far behind delivery is. |
| `queue-depth` | gauge | The same as queued. |
| `send-errors` | counter | Sends that failed. Can be used as a trigger condition. |
| `connect-errors` | counter | Connections that could not be made: refused, no route, a name that does not resolve, a certificate that does not verify. |
| `unconnected-seconds` | timespan | tcp and tls only, while messages wait: how long the action has been away from its collector. After five minutes it is an alarm. |
| `truncated` | counter | UDP messages cut at udp-max-size. |
| `connected` | yes or no | Whether a connection to the collector is up. Can be used as a trigger condition. |
| `remote-address` | text, up to 64 characters | The collector's address and port in use. |
| `sequence` | gauge | The last sequence number given, which each message carries so a collector sees a gap. |
| `last-error` | text, up to 1024 characters | The last thing that went wrong, and when. |
| `last-sent` | text, up to 64 characters | When a message was last delivered to the collector. |
| `disk-used` | gauge | The action's files, together. |
| `write-errors` | counter | Writes to disk that failed. Can be used as a trigger condition. |
| `retention-removed` | counter | Rotated files removed because they were older than the retention. |
| `retention-held` | yes or no | Whether old files are being kept past their retention because the clock looks wrong: it moved forward by more than it should have, or most of the files seem old at once. It ends when the clock is put right, or after a day. Can be used as a trigger condition. |

## Actions

### `test` {#action-test}

Sends one test message through this action.

### `clear` {#action-clear}

Empties a memory action, or deletes a disk action's rotated files.

### `show` {#action-show}

Reads a memory or disk action. It is the log's lines, so it needs read on /log too.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `limit` | int, 1 to 100000 | `100` | live | The newest this many. |
| `text` | text, up to 256 characters |  | live | Only lines holding this. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/logging/action` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/logging/action` | Stage a new row. |
| `GET` | `/rest/system/logging/action/{selector}` | Read one row. |
| `PATCH` | `/rest/system/logging/action/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/logging/action/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/logging/action/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/logging/action/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/system/logging/action/{selector}/action/test` | Run `test`. |
| `POST` | `/rest/system/logging/action/{selector}/action/clear` | Run `clear`. |
| `POST` | `/rest/system/logging/action/{selector}/action/show` | Run `show`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/logging/action/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/system/logging/action/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/logging/action` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "target": "memory"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/logging/action/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `test` {#rest-action-test}

Takes no arguments: send no body, or `{}`.

#### `clear` {#rest-action-clear}

Takes no arguments: send no body, or `{}`.

#### `show` {#rest-action-show}

Every argument is optional; one is shown.

```json
{
  "limit": 1
}
```

