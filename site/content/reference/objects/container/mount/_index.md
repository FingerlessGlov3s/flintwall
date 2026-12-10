---
title: "Container mounts"
description: "Writable or persistent storage for one container: a ZFS dataset of its own, or a tmpfs."
object: "/container/mount"
generated: true
---

Path: `/container/mount`

Writable or persistent storage for one container: a ZFS dataset of its own, or a tmpfs.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `container` | reference to `/container` |  | restart | **required** The container. |
| `name` | label, 1 to 63 characters |  | live | **required** The mount's name, for display. The dataset is named by the row's id, so renaming does not move data. |
| `destination` | text, up to 1024 characters |  | restart | **required** The absolute path inside the container where it is mounted. |
| `type` | one of dataset, tmpfs | `dataset` | restart | dataset is a ZFS dataset of its own, kept across restarts. tmpfs is memory-backed and lost when the container stops. |
| `read-only` | yes or no | `false` | restart | Mount it read-only inside the container. |
| `noexec` | yes or no | `true` | restart | Forbid running programs from it: mounted noexec, and ZFS exec is off. |
| `owner` | text, up to 21 characters |  | live | The uid:gid that owns its top directory when the dataset is first made, inside the container's id range. Unset is the container's user. Applies only at creation. |
| `mode` | text, up to 5 characters | `0755` | live | The permission mode of its top directory when the dataset is first made. Applies only at creation. |
| `keep-on-remove` | yes or no | `true` | live | Keep the dataset (and its data) when this row is removed. It is then listed in orphan-datasets of /container/settings until the destroy action removes it. Off destroys it once the commit that removed this row is final: not while a confirm timer is running, so a revert finds it whole. A mount row that is only disabled is not removed, and keeps its dataset. Changing the type to tmpfs leaves the dataset as a removal does: it is kept, or destroyed once the commit is final, when keep-on-remove is off. Removing a mount row restarts a running container. |
| `tmpfs-size` | size, 1048576 to 17179869184 bytes | `16777216` | restart | The tmpfs size. What it holds counts against the container's memory-max. Applies when `type` is `tmpfs`. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Dataset {#group-dataset}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `quota` | size, 1048576 to 1125899906842624 bytes | `1073741824` | live | The most space the dataset may use, snapshots excluded (ZFS refquota). Applies when `type` is `dataset`. |
| `reservation` | size, 1048576 to 1125899906842624 bytes |  | live | Space set aside for the dataset so the pool cannot run out under it (ZFS refreservation). Unset reserves none. Applies when `type` is `dataset`. |
| `compression` | one of inherit, none, lz4, zstd | `inherit` | live | ZFS compression for the dataset. inherit takes the pool's. Applies when `type` is `dataset`. |
| `recordsize` | size, 4096 to 1048576 bytes |  | live | ZFS recordsize in bytes, such as 16K for a database. Unset inherits the pool's. Applies when `type` is `dataset`. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `dataset` | text, up to 65536 characters | The ZFS dataset behind this mount. |
| `used` | text, up to 65536 characters | Space the dataset uses, from ZFS. |
| `quota-used-percent` | text, up to 65536 characters | How much of the quota is used, in percent. Nothing is raised as it fills: read it, or watch the pool. |

## Actions

### `destroy` {#action-destroy}

Destroy a kept dataset whose row has gone. Can't be undone.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `dataset` | text, up to 256 characters |  | live | **required** The orphaned dataset to destroy, exactly as orphan-datasets of /container/settings shows it. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/container/mount` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/container/mount` | Stage a new row. |
| `GET` | `/rest/container/mount/{selector}` | Read one row. |
| `PATCH` | `/rest/container/mount/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/container/mount/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/container/mount/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/container/mount/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/container/mount/{selector}/action/destroy` | Run `destroy`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/container/mount/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/container/mount` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "container": "example",
  "name": "example",
  "destination": "/data"
}
```

`container` names a row of `/container`, by its key, or its id.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/container/mount/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `destroy` {#rest-action-destroy}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "dataset": "example"
}
```

