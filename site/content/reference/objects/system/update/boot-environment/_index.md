---
title: "Boot environments"
description: "Each version of Flintwall installed on the box, read from ZFS properties alone."
object: "/system/update/boot-environment"
generated: true
---

Path: `/system/update/boot-environment`

Each version of Flintwall installed on the box, read from ZFS properties alone. Filter with ?name=.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `name` | text, up to 4096 characters | The boot environment's name, fw-\<version>. |
| `version` | text, up to 4096 characters | The version it holds. |
| `alpine-branch` | text, up to 4096 characters | Its Alpine branch. |
| `kernel` | text, up to 4096 characters | Its kernel. |
| `state` | state | preparing, prepared, pending, committed or failed. |
| `reason` | text, up to 4096 characters | Why it failed. |
| `active` | yes or no | Whether this is the running version. |
| `default` | yes or no | Whether this is the version the boot menu boots by default. |
| `pinned` | yes or no | Whether the version is pinned: kept whatever keep-versions says. |
| `installed` | text, up to 4096 characters | When it was installed, UTC. |
| `by` | text, up to 4096 characters | Who started the install. |
| `counter` | gauge | The build's sequence number, shown for information only. The security floor, not this, decides what may be installed. |
| `schema` | gauge | The config schema version this version reads. |
| `size` | gauge | Bytes the version's dataset uses. |
| `config-size` | gauge | Bytes its cloned config dataset uses. |
| `frees` | gauge | Bytes removing it would free: its dataset and its config clone with their snapshots, worked out from ZFS's properties, which is less than size and config-size where versions share blocks. 0 when ZFS cannot say. |
| `config-revision` | gauge | The revision number of the config this version holds. |
| `note` | text, up to 4096 characters | The operator's label for the version, set with note. |
| `zfs` | text, up to 4096 characters | The OpenZFS version its image carries, which decides what a pool upgrade may enable. Empty for a version installed before this was recorded. |
| `boot-menu` | text, up to 4096 characters | The boot menu version its image carries. Empty for a version installed before this was recorded. |
| `commits-since` | gauge | Commits made on the running version after the revision of the config this version holds, which activating it would not have. |

## Actions

### `activate` {#action-activate}

Boot this version next, through a trial unless trial=no. preview=yes only lists what activating it does: the commits made since its config was cloned, each with its diff, and every user removed, password changed or key removed since, which would come back as they were. Those need ack=auth. A version that failed its trial needs force=yes. One older than the security floor is refused, and goes only through fw-update at the local console.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `preview` | yes or no | `false` | live | List what activating it would do, and do nothing. |
| `trial` | yes or no | `true` | live | Boot it through a trial, which reverts if it does not come up well. no boots it with none. |
| `force` | yes or no | `false` | live | Activate a version that failed its trial. |
| `keep-auth` | yes or no | `false` | live | Carry this box's users, groups, keys and API tokens over to the version activated, as they are when it boots: it applies them at its start, before any login, in place of its own. Without it, that version's own come back, and the preview's ack=auth is needed for them. Refused for a version whose config format is older than this one's, and for one whose config format is not known. |
| `ack` | list of text, up to 64 characters, no repeats, at most 16 |  | live | auth goes ahead although users, passwords or keys would be restored as they were. no-backup goes ahead although the backup-before push failed. degraded-pool goes ahead on a pool with a disk out, which the trial then accepts as it is. |

### `remove` {#action-remove}

Delete a version, its config and the snapshots only it needed. The running one, the default and one armed are refused.

### `pin` {#action-pin}

Keep this version whatever keep-versions says.

### `unpin` {#action-unpin}

Let keep-versions remove this version again.

### `note` {#action-note}

Set the label shown for this version.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `text` | text, up to 200 characters |  | live | The label. Empty clears it. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/update/boot-environment` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/system/update/boot-environment/{selector}` | Read one row, selected by its `name`. |
| `POST` | `/rest/system/update/boot-environment/{selector}/action/activate` | Run `activate`. |
| `POST` | `/rest/system/update/boot-environment/{selector}/action/remove` | Run `remove`. |
| `POST` | `/rest/system/update/boot-environment/{selector}/action/pin` | Run `pin`. |
| `POST` | `/rest/system/update/boot-environment/{selector}/action/unpin` | Run `unpin`. |
| `POST` | `/rest/system/update/boot-environment/{selector}/action/note` | Run `note`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/update/boot-environment/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `activate` {#rest-action-activate}

Every argument is optional; one is shown.

```json
{
  "preview": true
}
```

#### `remove` {#rest-action-remove}

Takes no arguments: send no body, or `{}`.

#### `pin` {#rest-action-pin}

Takes no arguments: send no body, or `{}`.

#### `unpin` {#rest-action-unpin}

Takes no arguments: send no body, or `{}`.

#### `note` {#rest-action-note}

Every argument is optional; one is shown.

```json
{
  "text": "example"
}
```

