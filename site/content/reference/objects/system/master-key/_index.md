---
title: "Master key"
description: "The secret store's master key: sealed to the TPM if the box has one, otherwise a root-only key file."
object: "/system/master-key"
generated: true
---

Path: `/system/master-key`

The secret store's master key: sealed to the TPM if the box has one, otherwise a root-only key file. The key itself is never shown.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `tpm-policy` | one of none, pcr7 | `none` | live | What the sealed key is bound to: none, so no update or revert can make the secrets unreadable, or pcr7, the Secure Boot state, after which a change to it needs the recovery key. A box with no TPM ignores it. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `mode` | one of tpm, file | tpm when the key is sealed to the TPM, file when it's a root-only key file. |
| `state` | one of unlocked, locked | locked when the TPM wouldn't unseal the key, as on new hardware: recover unlocks it. |
| `locked-reason` | text, up to 512 characters | Why it's locked. |
| `tpm-present` | yes or no | Whether the box has a TPM. |
| `tpm-policy-actual` | one of none, pcr7 | The policy the sealed key has now. |
| `tpm-identity` | one of recorded, unrecorded, changed | Whether the TPM the key is sealed to is known by the name of its storage root key. recorded: a TPM that names it otherwise is refused. unrecorded: sealed before the name was kept, so it is kept at the next start. changed: a TPM named it otherwise and was refused, and the key stays locked. |
| `recovery-key` | yes or no | Whether a recovery key exists. It's never shown again after it's made. |
| `recovery-key-created` | text, up to 64 characters | When the recovery key was made. |
| `recovery-key-id` | text, up to 16 characters | Tells one recovery key from the next, saying nothing about it. |

## Actions

### `new-recovery-key` {#action-new-recovery-key}

Makes a recovery key, retiring the old one, and shows it once, to print or store away from the box. TPM only. Needs backup-secrets.

### `seal-to-tpm` {#action-seal-to-tpm}

Moves a key kept in a file into the TPM, for a box whose TPM was not usable when the key was made. The new sealed key is checked before the file is replaced. The old key's blocks may remain on the copy-on-write dataset until they are overwritten. Make a recovery key afterwards. Needs backup-secrets.

### `recover` {#action-recover}

Unlocks a locked key with the recovery key and seals it to this box's TPM, or keeps it in a key file on a box with none. Needs backup-secrets.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `recovery-key` | text, up to 64 characters |  | live | **required** The recovery key, in any case, with or without its dashes. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/master-key` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/master-key` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/master-key` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/master-key/status` | Read the live status. |
| `POST` | `/rest/system/master-key/action/new-recovery-key` | Run `new-recovery-key`. |
| `POST` | `/rest/system/master-key/action/seal-to-tpm` | Run `seal-to-tpm`. |
| `POST` | `/rest/system/master-key/action/recover` | Run `recover`. |

### Changing a row

`PATCH /rest/system/master-key` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `new-recovery-key` {#rest-action-new-recovery-key}

Takes no arguments: send no body, or `{}`.

#### `seal-to-tpm` {#rest-action-seal-to-tpm}

Takes no arguments: send no body, or `{}`.

#### `recover` {#rest-action-recover}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "recovery-key": "example"
}
```

