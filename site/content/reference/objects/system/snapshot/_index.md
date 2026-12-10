---
title: "Snapshots"
description: "ZFS snapshots of the config and data datasets."
object: "/system/snapshot"
generated: true
---

Path: `/system/snapshot`

ZFS snapshots of the config and data datasets. A backstop for the commit log, not a replacement for it. The schedule is /system/snapshot/settings.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `name` | text, up to 128 characters | The dataset and the snapshot, as dataset@snapshot. |
| `dataset` | text, up to 128 characters | config, state, log, metrics, addon:\<name> or container:\<name>. |
| `boot-environment` | text, up to 64 characters | For config: the boot environment whose config it is. |
| `created` | time | When the snapshot was taken, UTC. |
| `used` | gauge | Bytes held only by this snapshot, which deleting it would free. |
| `referenced` | gauge | Bytes the dataset held then. |
| `written` | gauge | Bytes that changed since the one before: the cost of keeping it. |
| `origin` | one of manual, schedule, update, addon, container, other | What took it. other is one nothing here took, and is never removed by retention. |
| `revision` | text, up to 32 characters | The commit revision at the time, for config. |
| `comment` | text, up to 512 characters | An operator's note. |
| `holds` | text, up to 256 characters | What keeps it from being removed. |
| `clones` | text, up to 256 characters | Datasets made from it. |
| `by` | text, up to 64 characters | The user who took it, or the box itself for one it took on its own. |

## Actions

### `add` {#action-add}

Takes a snapshot now. One command takes every dataset, so they are taken together.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `dataset` | text, up to 512 characters | `config` | live | config, state, log, metrics, addon:\<name> or container:\<name>, a comma-separated list of them, or all. |
| `name` | text, up to 128 characters |  | live | A name. Empty makes one from the time. It cannot hold @ or /, or start with fw-, update- or pre-. |
| `comment` | text, up to 512 characters |  | live | A note to keep with the snapshot. |

### `remove` {#action-remove}

Deletes a snapshot. Refused for one that is held, or that a boot environment or a clone depends on.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `name` | text, up to 128 characters |  | live | **required** The snapshot, as listed. |

### `hold` {#action-hold}

Keeps a snapshot past retention.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `name` | text, up to 128 characters |  | live | **required** The snapshot, as listed. |

### `release` {#action-release}

Lets retention have the snapshot again.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `name` | text, up to 128 characters |  | live | **required** The snapshot, as listed. |

### `comment` {#action-comment}

Sets a snapshot's note.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `name` | text, up to 128 characters |  | live | **required** The snapshot, as listed. |
| `text` | text, up to 512 characters |  | live | **required** The note. |

### `restore` {#action-restore}

Config goes through the commit pipeline as a new commit, with the usual preview. An addon's dataset, or a container's root and volumes together, is rolled back with it stopped and started again. State, log and metrics are refused: state holds the security floor and other records that must never go back.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `name` | text, up to 128 characters |  | live | **required** The snapshot, as listed. |
| `candidate` | text, up to 64 characters |  | live | For config: the candidate to stage the snapshot's config in. Empty makes a new one. |
| `ack` | text, up to 64 characters |  | live | destroy-newer for a dataset with newer snapshots, which a rollback destroys; auth for a config restore that changes users, passwords, keys or tokens. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-SNAP-1` | A name with `@` or `/`, one that starts with `fw-`, `update-` or `pre-`, or one over 64 characters. |
| `E-SNAP-2` | `remove` of a held snapshot or one with clones. |
| `E-SNAP-3` | `restore` of state, log or metrics; of an addon or container dataset when newer snapshots exist, unless `ack=destroy-newer`; or when the recorded version differs from the installed one. |
| `E-SNAP-4` | A config restore of a snapshot written by a newer schema. |
| `E-SNAP-5` | A config restore that needs a secret whose value is gone from the store and from the snapshot's store. |
| `E-SNAP-9` | An `add` of a dataset that is not `config`, `state`, `log`, `metrics`, `addon:\<name>` or `container:\<name>`, or a container with no datasets. **E-SNAP-10:** a `remove` of a name that is not a snapshot as listed (`dataset@snapshot`). |
| `W-SNAP-1` | A config restore changes users, passwords, keys or tokens; it needs `ack=auth`. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/snapshot` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/system/snapshot/{selector}` | Read one row, selected by its `name`. |
| `POST` | `/rest/system/snapshot/{selector}/action/add` | Run `add`. |
| `POST` | `/rest/system/snapshot/{selector}/action/remove` | Run `remove`. |
| `POST` | `/rest/system/snapshot/{selector}/action/hold` | Run `hold`. |
| `POST` | `/rest/system/snapshot/{selector}/action/release` | Run `release`. |
| `POST` | `/rest/system/snapshot/{selector}/action/comment` | Run `comment`. |
| `POST` | `/rest/system/snapshot/{selector}/action/restore` | Run `restore`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/snapshot/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `add` {#rest-action-add}

Every argument is optional; one is shown.

```json
{
  "dataset": "example"
}
```

#### `remove` {#rest-action-remove}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "name": "example"
}
```

#### `hold` {#rest-action-hold}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "name": "example"
}
```

#### `release` {#rest-action-release}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "name": "example"
}
```

#### `comment` {#rest-action-comment}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "name": "example",
  "text": "example"
}
```

#### `restore` {#rest-action-restore}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "name": "example"
}
```

