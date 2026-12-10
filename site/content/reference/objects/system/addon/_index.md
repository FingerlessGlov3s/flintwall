---
title: "Addons"
description: "Addons: separate programs, each sandboxed under its own user, that manage parts of the box through the API within what the operator approved."
object: "/system/addon"
generated: true
---

Path: `/system/addon`

Addons: separate programs, each sandboxed under its own user, that manage parts of the box through the API within what the operator approved. Install with the install action, then add a row to run it.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `true` | live | Off until turned on: a disabled addon isn't running, its published rows are gone, and its claimed fields follow on-release. |
| `name` | text, up to 32 characters |  | live | **required** The name of an installed addon. Adding a row with that name runs it. |
| `on-release` | one of keep, clear | `clear` | live | What its claimed fields do while it's disabled: keep holds its last values, clear returns them to config. Published rows always go. Uninstalling clears both. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Network {#group-network}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `outbound-zones` | list of text, up to 16 characters, no repeats, at most 64 |  | live | The zones it may reach, as its manifest's outbound ports. Its user is dropped everywhere else, the box's own services included, but for the resolver. |
| `outbound-interfaces` | list of text, up to 15 characters, no repeats, at most 64 |  | live | The interfaces what it sends may leave by, within its outbound-zones. Empty is any interface of those zones. Held by the firewall on every packet it sends off the box, whatever picked the interface: a route, a bound socket or a send's own choice. One need not exist yet: nothing leaves by it until it does. |
| `listen-zones` | list of text, up to 16 characters, no repeats, at most 64 |  | live | The zones that may reach the ports its manifest listens on. Never a zone tagged role=wan, for any addon. |

### Limits {#group-limits}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `memory-max` | size, 1048576 to 1099511627776 bytes |  | restart | The most memory it may use. Above it the out-of-memory killer stops it. Empty is the manifest's, else 64M. Applies at its next restart. |
| `memory-high` | size, 1048576 to 1099511627776 bytes |  | restart | A soft memory limit: above it the addon is slowed and its memory reclaimed, before memory-max is reached. Empty is none. |
| `pids-max` | int, 1 to 4096 |  | restart | The most processes and threads it may run together. Empty is the manifest's, else 64. |
| `cpu-weight` | int, 1 to 10000 |  | restart | Its share of a busy CPU, against 100 for the rest. Empty is the manifest's, else 100. |
| `cpu-max` | text, up to 24 characters |  | restart | A hard CPU cap as quota and period in microseconds, such as 50000 100000 for half a CPU. Empty is none. |
| `io-weight` | int, 1 to 10000 |  | restart | Its share of disk I/O against other work, 1 to 10000. Empty is the manifest's, else 100. A kernel without io.weight skips it, with a limit warning. |
| `nofile` | int, 16 to 65536 |  | restart | The most files it may have open at once. Empty is the manifest's, else 1024. Core dumps are always off. |
| `tmp-size` | size, 1048576 to 4294967296 bytes | `16777216` | restart | The size of its private /tmp, held in memory. |
| `data-quota` | size, 1048576 to 17592186044416 bytes |  | live | The most space its data dataset may use. Empty is the manifest's, else 256M. |

### Supervisor {#group-supervisor}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `start-timeout` | duration, 1s to 10m | `30s` | live | It must call ready within this of starting, or it's stopped and counted as an exit. |
| `settle-time` | duration, 0s to 1h | `1m` | live | After ready, it must run this long without exiting or reporting failure to be healthy. An upgrade that isn't healthy reverts. |
| `stop-timeout` | duration, 1s to 5m | `10s` | live | After SIGTERM, how long before every process in its cgroup is killed. |
| `backoff-max` | duration, 1s to 1h | `5m` | live | Restarts wait from 1s, doubling to this. Ten minutes up resets it. |
| `crash-loop-exits` | int, 2 to 100 | `5` | live | This many exits within crash-loop-window is crash-looping: an alarm, and restarts at backoff-max. |
| `crash-loop-window` | duration, 1m to 1d | `10m` | live | The window crash-loop-exits is counted in. |

### API {#group-api}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `write-rate` | int, 1 to 10000 count/s | `20` | live | Managed writes a second, as a token bucket. Over it is refused with 429, and counted in status. |
| `write-burst` | int, 1 to 100000 count | `100` | live | The bucket's size. |
| `max-published` | int, 0 to 100000 | `1000` | live | The most rows it may publish at once, across every path. Past it a publish is refused. |
| `validate-timeout` | duration, 1s to 1m | `5s` | live | How long a commit touching its paths waits for its own checks. No answer refuses the commit, with the reason. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `version` | text, up to 4096 characters | The installed version. |
| `previous-version` | text, up to 4096 characters | The version a revert returns to, if any. |
| `publisher` | text, up to 4096 characters | The publisher named in the installed package. |
| `signer` | text, up to 4096 characters | The key that signed it, or unsigned. |
| `signer-state` | state | trusted, key-removed (keeps running, can't be upgraded) or unsigned. |
| `state` | state | stopped, starting, running, degraded, crash-looping, stopping, failed or not-installed. Can be used as a trigger condition. |
| `uptime` | timespan | How long it has run since its last start. Left out while it is not running. |
| `restarts` | counter | Restarts after an exit. |
| `last-exit` | text, up to 4096 characters | Why it last stopped, such as killed by the OOM killer at memory-max. |
| `uid` | id | The numeric user id it runs as, allocated from 3000 and kept for as long as the box lives. |
| `memory` | gauge | Memory it uses now, in bytes. |
| `cpu-usage` | gauge | Total CPU time it has used, in microseconds. |
| `pids` | gauge | Processes and threads it runs now. |
| `capabilities` | text, up to 4096 characters | The capabilities the operator approved at install, one per line. |
| `outbound` | text, up to 4096 characters | What its firewall chain lets it send to, one line a zone: the interfaces it may leave by, and each listed one that isn't on the box now or is in none of its outbound-zones, by which nothing leaves. |
| `claims` | text, up to 4096 characters | The fields it holds now, from its config rows. |
| `published` | gauge | How many rows it has published now. |
| `last-write` | text, up to 4096 characters | Its last managed write, from the audit log. |
| `writes-refused` | counter | Managed writes refused by write-rate since it started. |
| `reported-status` | text, up to 4096 characters | What it last said of itself. |
| `limit-warnings` | text, up to 4096 characters | A limit its last start couldn't apply as set, such as io-weight on a kernel with no io.weight. The start goes on: memory, pids and cpu are never skipped. |
| `data-used` | gauge | Bytes used by its data dataset. |
| `quota` | gauge | The quota of its data dataset, in bytes. |

## Actions

### `upload` {#action-upload}

Puts a package on the box in chunks, for install or upgrade to name. Offset 0 starts the file; each later chunk's offset is where the file now ends, and a wrong one is refused with the size held, so a client carries on from there. The package is refused on its first bytes if it isn't one, and once its index and signature are in if no key this box trusts signed it (unless allow-unsigned is on). done=yes closes it. Over SSH, upload file=\<name> with no data reads standard input and sends the chunks itself.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `file` | text, up to 255 characters |  | live | **required** The package's name on the box, ending in .fwa. |
| `offset` | int, 0 to 1073741824 | `0` | live | Where this chunk starts in the file. |
| `data` | text, up to 12582912 characters |  | live | The chunk, as base64, at most 8 MiB before encoding. |
| `done` | yes or no | `false` | live | This is the last chunk: close the file. |
| `sha256` | text, up to 64 characters |  | live | With done, the whole file's SHA-256 in hex: a file that doesn't match is deleted. |

### `remove-upload` {#action-remove-upload}

Deletes an uploaded package, and any partial upload of the same name.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `file` | text, up to 255 characters |  | live | **required** The package's name on the box. |

### `install` {#action-install}

Checks a package, and shows what it asks for. Called again with approve= set to the hash shown, installs it. Doesn't start it.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `file` | text, up to 255 characters |  | live | **required** The package, uploaded to the box. |
| `approve` | text, up to 64 characters |  | live | The hash the first call showed, approving exactly that list. |
| `replace-data` | yes or no |  | live | Agree to destroy data kept from an addon of this name by a different publisher or signer. Without it such an install is refused; the first call's warning says when it applies. |
| `accept-key-change` | yes or no |  | live | Agree that the same publisher's package is signed by a different key than the one the kept data was installed under (a key rotation). The data is kept. Without it such an approved install is refused, naming both key fingerprints; the first call's warning and key-change show them, so check the new key with the publisher first. |

### `upgrade` {#action-upgrade}

Installs a new version beside the old, keeping data. Asking for more needs approval of what's added. Reverts if it isn't healthy.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `file` | text, up to 255 characters |  | live | **required** The new package, uploaded to the box. |
| `approve` | text, up to 64 characters |  | live | The hash the first call showed, if it asked for more. |
| `allow-downgrade` | yes or no |  | live | Allow installing an older version than the one installed. |

### `revert` {#action-revert}

Returns to the previous version, with its data as it was before the upgrade, and its signer. Code that asks for more than the running version does, or is signed by another key, is shown first and needs approve= as an upgrade does; one that reaches the box's accounts needs root or a user in the full group.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `approve` | text, up to 64 characters |  | live | The hash the first call showed, if the previous version asks for more or has another signer. |

### `uninstall` {#action-uninstall}

Removes it, clearing every managed value and published row it has. Refused while its config exists, so it's run on /system/addon with name=, once the row is gone. It also removes an addon that is set aside because its record could not be read; its data is kept for the publisher and key its record named, if it still names them.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `name` | text, up to 32 characters |  | live | **required** The name of the addon to remove. |
| `purge` | yes or no |  | live | Destroy its data too. |

### `restart` {#action-restart}

Stop it and start it again at once.

### `clear-managed` {#action-clear-managed}

Clears every value it has set and row it has published, now.

### `logs` {#action-logs}

Its log: stdout, stderr and what it sends through the API, in the addon topic as object addon:\<name>, the newest lines, or those after an id, to follow it.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `lines` | int, 1 to 1000 |  | live | How many, the newest: 100 unless set. |
| `after` | text, up to 32 characters |  | live | Only lines after this id, the last one a call gave. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-ADDON-1` | Any number of zones may be WANs. A zone that looks like a WAN with its role left at the default is warned of by W-FW-62, so a static WAN or one behind a policy table is caught by its tag, not missed. |
| `E-ADDON-2` | The operator hands a service to an addon by setting its owner; until then the addon couldn't set its ports, so the commit says so rather than leaving the forwarded port silently closed. |
| `E-ADDON-4` | A running addon with `listen-zones` whose manifest names a port the box's own services use: the SSH, web, API, resolver, NTP or SNMP ports, or an enabled WireGuard tunnel's `listen-port`, on the same protocol. The grant opens that port in the zone's pair to self for whatever listens on it, so a clash would open the box's own service to a zone it was never given to. `addon {name} listens on {proto} {port}, which {service} uses, so granting it listen-zones would open that service to those zones. |
| `W-ADDON-1` | A running addon's `listen-zones` holds a zone whose `rpf` is no. An addon that trusts a request's source, as `port-mapping` does (RFC 6887 18), can be fooled by a host using another's address, unless a rule checks sources there (audit: "Spoofed sources"). |
| `W-ADDON-2` |  |
| `E-ADDON-13` | `trusted-keys entry {n} can't be used: {reason}. Correct it or remove it`. A stored entry met at load is the alarm `addon-trusted-key-unreadable`. |
| `E-ADDON-3` | E-ADDON-3: {file}: {why}. The upload is refused and the partial file deleted |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/addon` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/addon` | Stage a new row. |
| `GET` | `/rest/system/addon/{selector}` | Read one row. |
| `PATCH` | `/rest/system/addon/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/addon/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/addon/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/addon/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/system/addon/{selector}/action/upload` | Run `upload`. |
| `POST` | `/rest/system/addon/{selector}/action/remove-upload` | Run `remove-upload`. |
| `POST` | `/rest/system/addon/{selector}/action/install` | Run `install`. |
| `POST` | `/rest/system/addon/{selector}/action/upgrade` | Run `upgrade`. |
| `POST` | `/rest/system/addon/{selector}/action/revert` | Run `revert`. |
| `POST` | `/rest/system/addon/{selector}/action/uninstall` | Run `uninstall`. |
| `POST` | `/rest/system/addon/{selector}/action/restart` | Run `restart`. |
| `POST` | `/rest/system/addon/{selector}/action/clear-managed` | Run `clear-managed`. |
| `POST` | `/rest/system/addon/{selector}/action/logs` | Run `logs`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/addon/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/system/addon/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/addon` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/addon/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `upload` {#rest-action-upload}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "file": "example.fwa"
}
```

#### `remove-upload` {#rest-action-remove-upload}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "file": "example.fwa"
}
```

#### `install` {#rest-action-install}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "file": "example.fwa"
}
```

#### `upgrade` {#rest-action-upgrade}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "file": "example.fwa"
}
```

#### `revert` {#rest-action-revert}

Every argument is optional; one is shown.

```json
{
  "approve": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}
```

#### `uninstall` {#rest-action-uninstall}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "name": "example"
}
```

#### `restart` {#rest-action-restart}

Takes no arguments: send no body, or `{}`.

#### `clear-managed` {#rest-action-clear-managed}

Takes no arguments: send no body, or `{}`.

#### `logs` {#rest-action-logs}

Every argument is optional; one is shown.

```json
{
  "lines": 1
}
```

