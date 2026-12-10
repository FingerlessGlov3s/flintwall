---
title: "Container settings"
description: "The optional containers component: off by default, and with no process, socket or firewall row while no container is enabled."
object: "/container/settings"
generated: true
---

Path: `/container/settings`

The optional containers component: off by default, and with no process, socket or firewall row while no container is enabled.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `true` | restart | Keep the configuration, but don't run it. Off by default: with this on, the component is not mounted, no parent cgroup is made and flintwall-ctr does not run. yes stops every container. Rows stay. |

### Storage {#group-storage}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `pool-dataset` | text, up to 200 characters | `zroot/data/container` | restart | Where images and containers' datasets go. Can be on another pool, so container writes need not share the OS pool. Moving it is refused while the old dataset holds images or containers. |
| `total-quota` | size, 1048576 to 1125899906842624 bytes |  | live | ZFS quota on pool-dataset, descendants and snapshots included. Unset is none: strongly advised on a shared pool. |
| `component-keep` | int, 0 to 5 | `1` | live | Older component versions kept for rollback. |

### Limits {#group-limits}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `total-memory-max` | size, 16777216 to 17592186044416 bytes, or one of auto | `auto` | live | memory.max on the parent cgroup. auto is what the memory budget leaves free, at most 25% of RAM. |
| `total-cpu-max` | text, up to 10 characters, or one of auto | `auto` | live | cpu.max on the parent cgroup, in CPUs. auto is the CPU count minus one, at least 0.5, keeping a core for forwarding. |
| `total-pids-max` | int, 16 to 4194304 | `4096` | live | pids.max on the parent cgroup. |
| `manager-memory-max` | size, 16777216 to 4294967296 bytes, or one of auto | `auto` | live | memory.max on the manager's own cgroup, holding flintwall-ctr, every shim and a pull's fetch child, so a log flood can't grow them without bound. auto is 64 MiB and 24 MiB for each enabled container, from the first lab round's measures (a shim about 15 MiB, the manager and a fetch child about as much). |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `component-installed` | text, up to 65536 characters | yes when the signed component (crun and the container manager) is installed, otherwise no. |
| `component-version` | text, up to 65536 characters | The installed component's version, from the signed index it came from. |
| `crun-version` | text, up to 65536 characters | The version crun reports, which runs the containers. |
| `component-signature` | text, up to 65536 characters | The key that signed the installed component version. |
| `component-compatible` | text, up to 65536 characters | Whether the installed component supports this release of Flintwall. incompatible stops the containers but never the firewall. |
| `component-kept` | list of text, up to 65536 characters | Older component versions still on disk, which the rollback action can return to. |
| `manager-running` | text, up to 65536 characters | Whether the container manager process is running, read from the process table. It is never running while no container is enabled. |
| `containers-running` | text, up to 65536 characters | How many containers the manager reports as running. |
| `image-pulls-running` | text, up to 65536 characters | Image pulls and loads in progress now. At most two run at once. |
| `image-pulls-queued` | text, up to 65536 characters | Image pulls and loads waiting for one of the two slots. |
| `pending-removal-datasets` | list of text, up to 65536 characters | Datasets of a container whose row has gone, kept until the commit that removed it is final: a commit that is reverted brings the container back with them, and one that is final destroys them (except volumes kept on removal). Empty when nothing waits. |
| `orphan-datasets` | list of text, up to 65536 characters | Datasets kept after the container or the mount row that owned them was removed, by the exact name the destroy action of /container/mount takes. |
| `pool-used` | gauge | Space used on pool-dataset, from ZFS, including descendants and snapshots. |
| `memory-current` | gauge | Memory all containers use together now, from the parent cgroup. |
| `memory-max-effective` | text, up to 65536 characters | The memory limit now set on the parent cgroup, which is what auto came to when total-memory-max is auto. |
| `cpu-max-effective` | text, up to 65536 characters | The CPU limit now set on the parent cgroup, which is what auto came to when total-cpu-max is auto. |
| `user-namespaces-max` | text, up to 65536 characters | How many user namespaces the kernel allows (user.max_user_namespaces). Each container with userns=auto needs one. |
| `seccomp-profile-hash` | text, up to 65536 characters | SHA-256 of the default seccomp profile as it is sent to containers, to tell when it changes. |
| `uploaded` | list of text, up to 65536 characters | The files uploaded for install, update and load, with their sizes and times, and each upload in progress. |
| `foreign-nft-table` | list of text, up to 65536 characters | nftables tables on the box that are not Flintwall's, such as one a container runtime made. This should always be empty. |

## Actions

### `upload` {#action-upload}

Puts a component bundle (.fwc) or an image layout (.tar) on the box in chunks, for install, update and load to name. Offset 0 starts the file; each later chunk's offset is where the file now ends, and a wrong one is refused with the size held, so a client carries on from there. A file is refused on its first bytes if it isn't of its kind. done=yes closes it. Over SSH, upload file=\<name> with no data reads standard input and sends the chunks itself.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `file` | text, up to 255 characters |  | live | **required** The file's name on the box, ending in .fwc for a component bundle or .tar for an image layout. |
| `offset` | int, 0 to 8589934592 | `0` | live | Where this chunk starts in the file. |
| `data` | text, up to 12582912 characters |  | live | The chunk, as base64, at most 8 MiB before encoding. |
| `done` | yes or no | `false` | live | This is the last chunk: close the file. |
| `sha256` | text, up to 64 characters |  | live | With done, the whole file's SHA-256 in hex: a file that doesn't match is deleted. |

### `remove-upload` {#action-remove-upload}

Deletes an uploaded file, and any partial upload of the same name.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `file` | text, up to 255 characters |  | live | **required** The file's name on the box. |

### `install` {#action-install}

Verify an uploaded component bundle's signature and every file, then make its version dataset.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `file` | text, up to 4096 characters |  | live | **required** The uploaded bundle's path under the upload directory. |

### `update` {#action-update}

Install a new version beside the current one, restart containers on it, and keep the old until component-keep.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `file` | text, up to 4096 characters |  | live | **required** The uploaded bundle's path under the upload directory. |

### `rollback` {#action-rollback}

Return to the newest kept version.

### `uninstall` {#action-uninstall}

Refused while enabled. Destroy the component's datasets.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `purge-data` | yes or no | `false` | live | Destroy images, containers' roots and every mount's data as well. Can't be undone. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/container/settings` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/container/settings` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/container/settings` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/container/settings/status` | Read the live status. |
| `POST` | `/rest/container/settings/action/upload` | Run `upload`. |
| `POST` | `/rest/container/settings/action/remove-upload` | Run `remove-upload`. |
| `POST` | `/rest/container/settings/action/install` | Run `install`. |
| `POST` | `/rest/container/settings/action/update` | Run `update`. |
| `POST` | `/rest/container/settings/action/rollback` | Run `rollback`. |
| `POST` | `/rest/container/settings/action/uninstall` | Run `uninstall`. |

### Changing a row

`PATCH /rest/container/settings` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "total-quota": 1048576
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `upload` {#rest-action-upload}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "file": "containers-1.0.0.fwc"
}
```

#### `remove-upload` {#rest-action-remove-upload}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "file": "containers-1.0.0.fwc"
}
```

#### `install` {#rest-action-install}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "file": "example"
}
```

#### `update` {#rest-action-update}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "file": "example"
}
```

#### `rollback` {#rest-action-rollback}

Takes no arguments: send no body, or `{}`.

#### `uninstall` {#rest-action-uninstall}

Every argument is optional; one is shown.

```json
{
  "purge-data": true
}
```

