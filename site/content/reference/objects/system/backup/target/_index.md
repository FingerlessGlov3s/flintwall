---
title: "Backup targets"
description: "A place backups are pushed to after each run: an SFTP server or S3-compatible storage."
object: "/system/backup/target"
generated: true
---

Path: `/system/backup/target`

A place backups are pushed to after each run: an SFTP server or S3-compatible storage. Each keeps its own number of backups, and only this box's own files are ever removed. While the backups carry secrets or volumes, adding, changing or removing a target needs backup-secrets.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 32 characters |  | live | **required** The target's name, which status and logs show. |
| `type` | one of sftp, s3 |  | live | **required** sftp is a directory on an SSH server. s3 is a bucket on S3-compatible storage. |
| `push` | yes or no | `true` | live | Push backups to it. A target that is not pushed to keeps what it has and is not contacted, and stays listed so it can be restored from. To keep the row but not use it at all, set disabled. |
| `keep` | int, 1 to 100000 | `30` | live | Backups kept at the target. After a push, this box's older ones are removed, and nothing else. |
| `timeout` | duration, 5s to 1h | `1m` | live | How long a connection or request may take. |
| `src-address` | text, up to 64 characters |  | live | The source address: an address of this box, or an interface's name, whose address of the server's family it follows. Empty is the route's own. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### SFTP {#group-sftp}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `sftp-host` | address or name |  | live | The server: an address or a name, looked up at each push, on both families. Applies when `type` is `sftp`. |
| `sftp-port` | int, 1 to 65535 | `22` | live | The server's port. Applies when `type` is `sftp`. |
| `sftp-user` | text, up to 128 characters |  | live | The user to log in as. Applies when `type` is `sftp`. |
| `sftp-key` | secret |  | live | Write-only. Made on the box when the target is added, an ed25519 key: its public half is shown as the field's fingerprint, to put in the server's authorized_keys. Write a key of your own, or none to use only a password. A secret: shown as a reference, never as its value. Applies when `type` is `sftp`. |
| `sftp-password` | secret |  | live | Write-only. Tried after the key, for a server that has no key for this box. A secret: shown as a reference, never as its value. Applies when `type` is `sftp`. |
| `sftp-host-key` | text, up to 2048 characters |  | live | Required. The server's public key, as ssh-keyscan or authorized_keys writes it. Any other key is refused: there's no trust on first use, so the box can't be talked into sending its backups elsewhere. Applies when `type` is `sftp`. |
| `sftp-path` | text, up to 1024 characters |  | live | The directory backups go in, which must exist. Empty is the login directory. Applies when `type` is `sftp`. |

### S3 {#group-s3}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `s3-endpoint` | text, up to 512 characters |  | live | https://host[:port], or http:// for a server on a network you trust: the backup is sealed whatever the transport, but the requests aren't hidden. Applies when `type` is `s3`. |
| `s3-region` | text, up to 64 characters | `us-east-1` | live | The region requests are signed for. Applies when `type` is `s3`. |
| `s3-bucket` | text, up to 255 characters |  | live | The bucket, which must exist. Applies when `type` is `s3`. |
| `s3-prefix` | text, up to 512 characters |  | live | Put in front of every file's name, such as box1/. Must not start with a slash. Applies when `type` is `s3`. |
| `s3-access-key` | text, up to 256 characters |  | live | The access key id. Applies when `type` is `s3`. |
| `s3-secret-key` | secret |  | live | The S3 secret access key, write-only. Stored encrypted. A secret: shown as a reference, never as its value. Applies when `type` is `s3`. |
| `s3-path-style` | yes or no | `true` | live | Put the bucket in the path, as every S3-compatible server takes. Off puts it in the host name, which needs a name and not an address. Applies when `type` is `s3`. |
| `s3-ca-certificate` | text, up to 65536 characters |  | live | PEM. The CA that signed the server's certificate, for a server with a private CA. Empty uses the system's. Applies when `type` is `s3`. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | never-run, ok, failed or off. |
| `last-run` | time | When it was last pushed to, UTC. |
| `last-success` | time | When a push last worked, UTC. |
| `last-error` | text, up to 4096 characters | Why the last push failed. |
| `last-file` | text, up to 4096 characters | The file last pushed. |
| `last-size` | gauge | Its size in bytes. |
| `files` | gauge | This box's backups at the target after the last push. |
| `pruned` | gauge | Files removed by the last push. |

## Actions

### `test` {#action-test}

Connects, lists the directory, and writes, reads and removes a small file, to show the target works without waiting for a run.

### `list` {#action-list}

Lists the files at the target.

### `run-now` {#action-run-now}

Make a backup now and push it to this target alone.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/backup/target` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/backup/target` | Stage a new row. |
| `GET` | `/rest/system/backup/target/{selector}` | Read one row. |
| `PATCH` | `/rest/system/backup/target/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/backup/target/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/backup/target/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/backup/target/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/system/backup/target/{selector}/action/test` | Run `test`. |
| `POST` | `/rest/system/backup/target/{selector}/action/list` | Run `list`. |
| `POST` | `/rest/system/backup/target/{selector}/action/run-now` | Run `run-now`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/backup/target/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/system/backup/target/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/backup/target` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "type": "sftp"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/backup/target/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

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

#### `list` {#rest-action-list}

Takes no arguments: send no body, or `{}`.

#### `run-now` {#rest-action-run-now}

Takes no arguments: send no body, or `{}`.

