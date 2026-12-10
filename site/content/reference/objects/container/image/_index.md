---
title: "Container images"
description: "Images by digest."
object: "/container/image"
generated: true
---

Path: `/container/image`

Images by digest. A row is config: the commit adding it doesn't pull. pull and load fetch an image into the store and write its row into the candidate.

Any number of rows. A row is named by `digest`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `digest` | text, up to 71 characters |  | live | **required** The image's sha256 digest (its manifest or index), which containers pin. |
| `reference` | text, up to 512 characters |  | live | **required** registry/repo[:tag], from a listed /container/registry. |
| `source` | one of registry, upload | `registry` | live | Where the image came from: registry (pulled) or upload (loaded from a file with load, for a box with no registry access). |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | missing (row exists, image not in the store), pulling, verifying, unpacking, ready or failed. |
| `platform-digest` | text, up to 65536 characters | The digest of the linux/amd64 manifest actually used, when digest names a multi-platform index. |
| `size` | gauge | The image's compressed size, in bytes. |
| `unpacked-size` | gauge | Its size once unpacked, in bytes. |
| `size-on-disk` | gauge | Space it uses in the store, from ZFS, in bytes. |
| `architecture` | text, up to 65536 characters | The CPU architecture the image is built for. |
| `signature-state` | state | verified, unsigned, invalid or not-required (the registry's signature-policy does not ask for one). |
| `signed-by` | text, up to 65536 characters | The fingerprint of the registry's trusted-key that verified the signature. |
| `pulled-at` | time | When the image was pulled or loaded. |
| `used-by` | list of text, up to 65536 characters | The containers that use it. |
| `xattrs-dropped` | json | Extended file attributes in the image that were not kept when unpacking, counted by kind. |
| `image-config` | json | The image's own Entrypoint, Cmd, User and ExposedPorts, shown for information. A container's command, args and user override them. |
| `last-error` | text, up to 65536 characters | Why the last pull, load or check failed. |

## Actions

### `pull` {#action-pull}

Resolve the reference, verify the signature and then each layer's digest, unpack, and write the row into the candidate. Starts nothing.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `reference` | text, up to 512 characters |  | live | **required** The image to fetch: registry/repo[:tag] or registry/repo@sha256:..., on a registry in /container/registry. |
| `candidate` | text, up to 64 characters |  | live | The candidate configuration to write the changes into. Nothing changes until it is committed. |

### `load` {#action-load}

The same, from an uploaded OCI layout tar, which must carry the image's signature.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `file` | text, up to 4096 characters |  | live | **required** The path of the uploaded tar, under the upload directory. |
| `reference` | text, up to 512 characters |  | live | **required** The reference to record it under. That registry's signature policy applies. |
| `candidate` | text, up to 64 characters |  | live | The candidate configuration to write the changes into. Nothing changes until it is committed. |

### `verify` {#action-verify}

Check that the image is still in the store and that its registry still serves it with a signature one of the registry's trusted keys makes, and show the result.

### `remove` {#action-remove}

Delete the image from the store, destroying its dataset. Refused while a container uses it.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/container/image` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/container/image` | Stage a new row. |
| `GET` | `/rest/container/image/{selector}` | Read one row. |
| `PATCH` | `/rest/container/image/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/container/image/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/container/image/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/container/image/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/container/image/{selector}/action/pull` | Run `pull`. |
| `POST` | `/rest/container/image/{selector}/action/load` | Run `load`. |
| `POST` | `/rest/container/image/{selector}/action/verify` | Run `verify`. |
| `POST` | `/rest/container/image/{selector}/action/remove` | Run `remove`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/container/image/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `digest`: `/rest/container/image/sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/container/image` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "reference": "registry.example.org/apps/tool:1.0"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/container/image/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `pull` {#rest-action-pull}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "reference": "registry.example.org/apps/tool:1.0"
}
```

#### `load` {#rest-action-load}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "file": "example",
  "reference": "registry.example.org/apps/tool:1.0"
}
```

#### `verify` {#rest-action-verify}

Takes no arguments: send no body, or `{}`.

#### `remove` {#rest-action-remove}

Takes no arguments: send no body, or `{}`.

