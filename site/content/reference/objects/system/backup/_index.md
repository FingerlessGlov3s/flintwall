---
title: "Backup"
description: "Backups of the configuration, sealed under a passphrase, kept on the box and pushed off it to the targets."
object: "/system/backup"
generated: true
---

Path: `/system/backup`

Backups of the configuration, sealed under a passphrase, kept on the box and pushed off it to the targets. A backup never holds the master key: on a new box, restoring puts the secrets under that box's own key.

There is exactly one of these, and it always exists.

## Fields

### Backup {#group-backup}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `passphrase` | secret |  | live | Write-only, at least 12 bytes. Every backup is sealed under it, and nothing can be read back without it. Lose it and the backups are lost, so keep it away from the box. Scheduled and on-commit backups need it set. While the backups carry secrets or volumes, changing it needs backup-secrets. A secret: shown as a reference, never as its value. |
| `include-secrets` | yes or no | `false` | live | Put the secrets in scheduled and on-commit backups, sealed under the passphrase. Without them a restore needs every secret entered again. Turning it on needs backup-secrets, as taking a backup with secrets by hand does. |
| `backup-datasets` | list of reference to `/container/mount`, no repeats, at most 64 |  | live | Container mounts of type dataset whose data goes in the backups: each backup holds a copy of the newest snapshot of each, so it is as old as that snapshot, and the status lists them with their sizes before a backup is made. Empty puts none in. Scheduled backups and backups by hand include them; the ones after a commit do not, as a commit would copy the data again. A backup with volumes needs backup-secrets, as a container may keep secrets in its data. There is no limit on their size but the box's disk: the backup is written to the box as a stream and pushed from there, and one that would not fit, with a margin, is refused before it starts. Restoring them is the restore-datasets action. |
| `local-keep` | int, 1 to 100 | `10` | live | Backups kept on the box. Older ones are removed when a new one is made, and only this box's own files are. |

### Schedule {#group-schedule}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `schedule` | yes or no | `false` | live | Make a backup every schedule-interval. |
| `schedule-interval` | duration, 1h to 30d | `1d` | live | Time between scheduled backups. Runs fall on schedule-time and then every interval from it, in the box's time zone. |
| `schedule-time` | text, up to 5 characters | `03:00` | live | The time of day a scheduled run falls on, in the box's time zone. |
| `on-change` | yes or no | `false` | live | Make a backup after each commit, a few seconds after the last of a burst of them. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `dataset-sizes` | list of text, up to 512 characters | The volumes in backup-datasets as the next backup would take them: container and mount, the snapshot it would send, when that was taken, and the size of the copy in bytes. A volume that can't go in says why, and a backup with one is refused. |
| `last-run` | time | When the last run began, UTC. |
| `last-result` | text, up to 4096 characters | ok, or failed with why, for the box's own copy and every target. |
| `next-run` | text, up to 4096 characters | When the next scheduled run falls, UTC, or empty with the schedule off. |
| `local-count` | gauge | Backups on the box. |
| `local-bytes` | gauge | Disk space they use on the box, in bytes. |
| `backups` | list of text, up to 512 characters | The backups on the box, newest first: name, size, time, revision, and whether it has secrets. |

## Actions

### `run-now` {#action-run-now}

Make a backup now, keep it on the box and push it to every enabled target. Needs the passphrase set; with include-secrets it also needs backup-secrets.

### `create` {#action-create}

Make a backup on the box without pushing it. The passphrase is the configured one unless given.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `passphrase` | text, up to 1024 characters |  | live | The passphrase to seal this backup under. Empty uses the configured one. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |
| `include-secrets` | yes or no |  | live | Put the secrets in this backup, sealed under the passphrase. Needs backup-secrets. Empty follows the include-secrets setting. |
| `include-datasets` | yes or no |  | live | Put the volumes of backup-datasets in this backup. Needs backup-secrets. Empty includes them when backup-datasets names any. |

### `list` {#action-list}

Lists the backups on the box.

### `download` {#action-download}

Gives a backup from the box as a file to fetch, of any size, to keep elsewhere. The answer names the file and where to fetch it from for ten minutes, by the session that asked; the CLI fetches it itself and saves it. Needs backup-secrets, as the file is only as safe as its passphrase.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `file` | text, up to 4096 characters |  | live | **required** The backup's file name, as the backups list shows it. |

### `upload` {#action-upload}

Puts a backup file on the box in chunks. Offset 0 starts the file; each later chunk's offset is where the file now ends, and a wrong one is refused with the size held, so a client carries on from there. The file is refused on its first bytes if it is not a backup of a version this image reads, and refused if one of that name is on the box. done=yes closes it. The passphrase isn't needed until it's restored. Over SSH, upload file=\<name> with no data reads standard input and sends the chunks itself.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `file` | text, up to 4096 characters |  | live | **required** The file name to keep it under on the box. Refused if one of that name exists. |
| `offset` | int, 0 to 1099511627776 | `0` | live | Where this chunk starts in the file. |
| `data` | text, up to 12582912 characters |  | live | The chunk, as base64, at most 8 MiB before encoding. |
| `done` | yes or no | `false` | live | This is the last chunk: close the file. |
| `sha256` | text, up to 64 characters |  | live | With done, the whole file's SHA-256 in hex: a file that doesn't match is deleted. |

### `delete` {#action-delete}

Removes a backup from the box.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `file` | text, up to 4096 characters |  | live | **required** The backup's file name, as the backups list shows it. |

### `restore-preview` {#action-restore-preview}

Loads a backup into a candidate and shows the diff, applying nothing. The secrets in it go under this box's own master key. A wrong passphrase loads nothing. Commit the candidate to restore; restore-personal then returns the users' preferences and TOTP enrolments.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | The candidate to load the backup into. The CLI fills in the one it has open; empty makes a new one, which the result names. |
| `file` | text, up to 4096 characters |  | live | **required** The backup's file name, on the box or at the target. |
| `passphrase` | text, up to 1024 characters |  | live | **required** The passphrase the backup was sealed under. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |
| `target` | text, up to 4096 characters |  | live | Read the file from this backup target instead of the box. Empty is the box. |
| `keep-node-specific` | yes or no |  | live | Leave this box's own node-specific settings as they are, rather than taking the backup's. Use it when restoring one box's backup onto another. |

### `restore-datasets` {#action-restore-datasets}

Puts the container volumes of a backup back, into the mounts that have the same ids, so run it after the restored config is committed. Each volume is received first while its container runs; once the whole file has been read and checked, each container with a volume in the backup is stopped, its volume replaced by the backup's copy, and the container started again if it was running. A volume whose dataset is not there yet, as on a box whose containers have not started, is made as the container manager makes it. A damaged or cut file, or a volume that can't be received, changes nothing. Needs write permission and backup-secrets.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `file` | text, up to 4096 characters |  | live | **required** The backup's file name, on the box or at the target. |
| `passphrase` | text, up to 1024 characters |  | live | **required** The passphrase the backup was sealed under. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |
| `target` | text, up to 4096 characters |  | live | Read the file from this backup target instead of the box. Empty is the box. |

### `restore-personal` {#action-restore-personal}

Puts back the users' preferences and, from a backup with secrets, their TOTP enrolments, for the users this box has now. Needs write permission, and backup-secrets when the backup holds TOTP enrolments.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `file` | text, up to 4096 characters |  | live | **required** The backup's file name, on the box or at the target. |
| `passphrase` | text, up to 1024 characters |  | live | **required** The passphrase the backup was sealed under. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |
| `target` | text, up to 4096 characters |  | live | Read the file from this backup target instead of the box. Empty is the box. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-BAK-8` | backup-datasets names the mount {name}, which is memory and has no dataset: name a mount of type dataset |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/backup` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/backup` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/backup` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/backup/status` | Read the live status. |
| `POST` | `/rest/system/backup/action/run-now` | Run `run-now`. |
| `POST` | `/rest/system/backup/action/create` | Run `create`. |
| `POST` | `/rest/system/backup/action/list` | Run `list`. |
| `POST` | `/rest/system/backup/action/download` | Run `download`. |
| `POST` | `/rest/system/backup/action/upload` | Run `upload`. |
| `POST` | `/rest/system/backup/action/delete` | Run `delete`. |
| `POST` | `/rest/system/backup/action/restore-preview` | Run `restore-preview`. |
| `POST` | `/rest/system/backup/action/restore-datasets` | Run `restore-datasets`. |
| `POST` | `/rest/system/backup/action/restore-personal` | Run `restore-personal`. |

### Changing a row

`PATCH /rest/system/backup` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `run-now` {#rest-action-run-now}

Takes no arguments: send no body, or `{}`.

#### `create` {#rest-action-create}

Every argument is optional; one is shown.

```json
{
  "passphrase": "example"
}
```

#### `list` {#rest-action-list}

Takes no arguments: send no body, or `{}`.

#### `download` {#rest-action-download}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "file": "example"
}
```

#### `upload` {#rest-action-upload}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "file": "example"
}
```

#### `delete` {#rest-action-delete}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "file": "example"
}
```

#### `restore-preview` {#rest-action-restore-preview}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "file": "example",
  "passphrase": "example"
}
```

#### `restore-datasets` {#rest-action-restore-datasets}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "file": "example",
  "passphrase": "example"
}
```

#### `restore-personal` {#rest-action-restore-personal}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "file": "example",
  "passphrase": "example"
}
```

