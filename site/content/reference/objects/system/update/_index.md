---
title: "Update"
description: "Updates notify only: nothing installs without an operator."
object: "/system/update"
generated: true
---

Path: `/system/update`

Updates notify only: nothing installs without an operator. The box's work is fw-update, which the core runs for the check, and whose trial service runs the health check after a reboot. The release index is checked every check-interval, from a per-box offset.

There is exactly one of these, and it always exists.

## Fields

### Check {#group-check}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `channel` | one of stable, testing, none | `testing` | live | Which releases are offered. testing until public releases. Moving from testing to stable never offers a downgrade. off runs no check and shows a standing info alarm. |
| `source` | list of text, up to 512 characters, no repeats, at most 8 |  | live | Where the release index is: \<source>/index.json with index.json.minisig, tried in order, the newest valid index from any winning. Empty uses the image's own list (/usr/share/flintwall/update/sources), which is empty until public releases; with none, no check runs and update-no-source is raised at once. http:// is allowed with a warning: signatures give integrity, TLS only privacy. |
| `source-ca` | reference to `/system/certificate` |  | live | A CA a private mirror's certificate must chain to, beside the image's bundle. Unset is the bundle alone. |
| `proxy` | text, up to 512 characters |  | live | An HTTP proxy for the updater's traffic, used with CONNECT, as http://[user@]host[:port], with no password in it. Its password is proxy-password. |
| `proxy-password` | secret |  | live | Write-only. Passed to fw-update in a file, never as an argument. A secret: shown as a reference, never as its value. |
| `check-interval` | duration, 1h to 30d | `1d` | live | Time between checks. Each box checks at the same point in its interval, picked at random once and kept, so boxes don't fetch on the hour together. The fetch carries one fixed User-Agent and the whole index. |
| `check-stale` | duration, 1d to 90d | `7d` | live | An alarm after this long without a successful check, unless channel is none. An expired index is not a success. |
| `security-overdue` | duration, 1d to 90d | `14d` | live | How long a security release may stay uninstalled. It raises a warning at once, an error after this long and a critical alarm after 30 days. |
| `skip` | text, up to 48 characters, or one of none |  | live | A release version not to offer, until a newer one comes. A security release still raises its alarm. |
| `hold-below` | text, up to 48 characters, or one of none |  | live | Do not offer this version or any newer. A security release still raises its alarm. |

### Download {#group-download}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `download-rate` | rate, 1000 to 100000000000 bit/s, or one of unlimited |  | live | For a slow or metered WAN, bits per second such as 8M. Unset is unlimited. The download's traffic is marked CS1. |
| `download-via` | list of text, up to 80 characters, no repeats, at most 16 |  | live | Interfaces (wan1) or routing tables (table:backup) the updater's traffic may use, the index check included. Empty is any route. A table limits the updater's route lookups to the listed tables and never falls through to main; an interface drops what would leave by another, so a route that moves mid-download ends the connection. A download waits, in waiting-route, while the kernel's answer for the updater is a route not allowed. The name lookup for a source is the box's resolver, not the updater's, and may leave by any WAN. |

### Install {#group-install}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `backup-before` | list of reference to `/system/backup/target`, no repeats, at most 16 |  | live | The /system/backup targets a backup is pushed to before an update is armed. Unset is every enabled target. A failed push stops the update unless install is given ack=no-backup. |
| `reboot-delay` | duration, 0s to 10m | `30s` | live | How long the box waits, after warning every logged-in session, before it reboots to install, when install is started by hand. cancel stops it. 0 reboots at once. |

### Trial {#group-trial}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `health-strictness` | one of core, full | `full` | live | How strict the post-reboot health check is. full runs every check. core runs only the first five core checks. The operator's health-checks count under both. |
| `health-grace` | duration, 30s to 30m | `3m` | live | How long WAN sessions, leases, prefixes and tunnels that were up before the reboot have to come back. |
| `health-timeout` | duration, 1m to 1h | `5m` | live | How long, from the start of the health check after the reboot, the core checks and your health-checks have to pass. One still not passing then fails the trial, and the box reboots to the old version; a check that waiting can't put right fails it at once. At least health-grace. |
| `health-checks` | list of reference to `/routing/check`, no repeats, at most 32 |  | live | Your own /routing/check rows that must read up after the reboot, beside the automatic checks, whatever health-strictness says. One that isn't up, or doesn't exist, within health-timeout of the health check starting fails the trial, and the box reboots to the old version. The list is the one set when the update is armed. |
| `health-include-addons` | yes or no | `false` | live | Count addons in the health check: one that was running before the reboot has to be running after it, or the update reverts. Off lists addons only. |
| `trial-watchdog` | duration, 1m to 10m | `2m` | live | How long the hardware watchdog allows the trial to run without being fed before it resets the box and reverts to the old version. The value the driver really sets is read back and shown. |
| `confirm` | one of auto, manual | `auto` | live | How a version on trial is kept. auto keeps it as soon as every check that counts passes, health-strictness saying which count. manual stays on trial until the keep action, still feeding the watchdog, so a hang still reverts. An encrypted root forces manual, as its reboot may stop at the unlock prompt: arming says so, and the update's record and history show it. |
| `manual-confirm-timeout` | duration, 1m to 1d | `15m` | live | With confirm=manual: the trial reverts to the old version once every check that counts under health-strictness has passed for this long with no keep. A counted check that fails again starts it over, and a check that doesn't count is shown and never holds it. |
| `keep-versions` | int, 1 to 10 | `3` | live | How many previous versions are kept after an update is committed. Older ones are removed, except the running one, the default, pinned ones, and ones prepared or on trial. The newest by install time are kept. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `running-version` | text, up to 4096 characters | The version of the running image, from its manifest. |
| `alpine-branch` | text, up to 4096 characters | The Alpine branch the image is built on. |
| `kernel` | text, up to 4096 characters | The running kernel, from the manifest. |
| `zfs` | text, up to 4096 characters | The ZFS version the image carries. |
| `state` | state | unknown (fw-update could not be read, with why), unavailable (this build has no update tool), idle, checking, downloading, waiting-route (with the kernel's answer), preflight, preparing, prepared, scheduled, armed, rebooting, on-trial, unconfirmed (the default with no trial behind it: keep or revert it), committed, reverted or failed with the reason. |
| `progress` | text, up to 4096 characters | While a release downloads: bytes done and total, the rate, the time left and the source. Empty otherwise. |
| `download-via` | text, up to 4096 characters | What download-via allows, and the kernel's last answer for the updater's traffic on each family, as it gave it. |
| `available` | list of text, up to 1024 characters | Each release newer than this one: version, severity, advisories, Alpine branch, size, and available, skipped, held or step-first with the stepping-stone, then its release notes on the lines after (fetched within the size the signed index states and checked against its hash), or why they could not be shown. Empty when the newest index is expired. |
| `index` | text, up to 4096 characters | The kept index: its version, when it was issued and when it expires, whether it is expired by this clock, and where it came from. An expired index offers nothing. |
| `last-check` | time | When the last check ran, UTC. |
| `result` | text, up to 4096 characters | ok, or the error code and message of the last check. |
| `next-check` | text, up to 4096 characters | When the next scheduled check runs, UTC, from the box's kept offset. Empty when no check is scheduled. |
| `scheduled` | text, up to 4096 characters | An install waiting for its time: when (UTC), the file, and who asked. Empty when none. |
| `reboot-at` | time | When the box reboots to install, UTC, while the reboot-delay counts down. Empty otherwise. |
| `preflight` | list of text, up to 1024 characters | The last preflight: what check=yes or the last install found, a line a check with the value read and what it needs, and the refusal if there was one. Each daemon the new version runs has a line of its own, daemon and its name, from its own check of this box's config as the new version would write it: not in use for one the config does not run. |
| `security-floor` | text, up to 4096 characters | The oldest version this box will install or activate. It rises with security releases and never goes back. |
| `below-floor` | list of text, up to 1024 characters | Each install, check or activation that was refused or flagged for being below the security floor. |
| `trusted-keys` | list of text, up to 1024 characters | Each key an update may be signed by: its id, where it came from (project or operator), what it may sign (releases or the index) and for which channels. |
| `board-self-test` | text, up to 4096 characters | The result of the board self-test: whether the firmware honours BootNext (a one-off boot choice), and whether each watchdog timer really resets the box. |
| `watchdog` | text, up to 4096 characters | The watchdog timer that passed the self-test, which the trial uses. |
| `trial` | text, up to 4096 characters | The trial's stages reached and its checks, while one is armed or running. |
| `staged-files` | list of text, up to 1024 characters | Each file in staging: its size, where it came from (upload, a USB volume or the index), and the version its signed header says if it was checked on the way in. An upload in progress shows how far it has got. |
| `alpine-eol` | text, up to 4096 characters | When the running image's Alpine branch stops being supported. |
| `downtime` | text, up to 4096 characters | How long forwarding was down on the last update: from the reboot until the box forwarded again. |

## Actions

### `check` {#action-check}

Fetch the release index now, ignoring check-interval, and update available.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `file` | text, up to 255 characters |  | live | Read the staged index instead of fetching one (an offline box): index.json, with index.json.minisig beside it, both put on the box with upload or from a USB volume. It is verified like a fetched one: signed by an index key, never older than the last kept, and refused when expired. |

### `verify` {#action-verify}

Check a staged release file as an install would (signature, manifest, preflight), changing nothing.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `file` | text, up to 255 characters |  | live | The name of a staged release file to check. Without one, nothing is checked unless deep is set. |
| `deep` | yes or no | `false` | live | Compare the running version's files with the file list of the release it came from, and list each difference. A version installed without a kept list is compared with the image's snapshot instead. Hashing every file takes up to half an hour of the box's disk, so it needs the update permission; without deep, read is enough. |

### `install` {#action-install}

Install a staged release file: verify it, run preflight, prepare a boot environment, arm the trial, count down reboot-delay and reboot. Nothing installs without this action.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `file` | text, up to 255 characters |  | live | A staged release file's name, or usb:\<device>/\<name> for a file on a USB volume (scan-usb lists them), which is copied to staging first. Without one, whatever is prepared (or scheduled) is armed now. |
| `version` | text, up to 48 characters |  | live | A version the last check offers as available, downloaded first as the updater's own user, then installed as a staged file is. The file must be the one the index named: its size and SHA-256, and the version and channel its signed manifest states. |
| `check` | yes or no | `false` | live | Everything up to the reboot, then discard it. The preflight report is kept in status. |
| `prepare` | yes or no | `false` | live | Stop once the boot environment is prepared, for a later install with no file. |
| `at` | text, up to 64 characters |  | live | Arm and reboot at a time: an RFC 3339 UTC time such as 2026-12-01T03:00:00Z, or a duration from now such as 6h, at most 30 days away. The file is prepared now. |
| `ack` | list of text, up to 64 characters, no repeats, at most 16 |  | live | Acknowledgements for warnings preflight raised, each named by the warning. no-backup goes ahead although backup-before could not push. |

### `upload` {#action-upload}

Put a file on the box in chunks: a release (.fwi), or index.json and index.json.minisig for check file=, with a release notes file (.notes) for each release the index names beside them, so the check shows its notes. Offset 0 starts the file; each later chunk's offset is where the file now ends, and a wrong one is refused with the size held, so a client carries on from there. A release is refused on its first bytes if it is not one, and when its header is whole if no key this box trusts signed it. done=yes closes it and checks it whole. Over SSH, upload name=\<file> with no data reads standard input and sends the chunks itself.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `name` | text, up to 255 characters |  | live | **required** The file's name: a release ending in .fwi, a release notes file ending in .notes (up to 64 KiB, named as the index names it), index.json or index.json.minisig. |
| `offset` | int, 0 to 1073741824 | `0` | live | Where this chunk starts in the file. |
| `data` | text, up to 12582912 characters |  | live | The chunk, as base64, at most 8 MiB before encoding. |
| `done` | yes or no | `false` | live | This is the last chunk: close the file and check it whole. |

### `scan-usb` {#action-scan-usb}

List the release files and indexes on USB volumes. Each volume with a FAT or ISO 9660 filesystem is mounted read only, with no execution, listed, and unmounted. A FAT stick is always read. A disc (ISO 9660) is read only when its driver was loaded at boot, which needs preload-modules=all in /system/settings, because the kernel is sealed once the box is up.

### `remove-staged` {#action-remove-staged}

Delete a staged release file, and any partial upload of the same name. A file an update in progress is using is refused.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `name` | text, up to 255 characters |  | live | **required** The staged file's name. |

### `self-test` {#action-self-test}

The board self-test: prove that this firmware honours BootNext, then that each watchdog timer the board might have really resets it. It reboots the box once for the first and again for each timer that resets it, and waits about 50 seconds on each timer that does not, so the box is out of service for minutes. The result is board-self-test in the status, and a timer that reset the box is recorded for the boot to use. Only on an idle box.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `confirm` | yes or no | `false` | live | yes: the box reboots, more than once. |
| `accept` | text, up to 64 characters |  | live | Instead of starting a self-test: accept this timer as the board's watchdog. For a timer that resets the board but reports no reset flag, so no self-test can prove it. Allowed only after two self-tests in a row saw the box restart in time with this timer armed, on a boot it counts as unclean. It does not reboot the box, is written to the audit trail first, and is recorded for the board as a proved timer is, shown in board-self-test as accepted. |

### `cancel` {#action-cancel}

Stop an install before the reboot, including its reboot-delay countdown, and discard what was prepared. Does nothing once the box has rebooted.

### `keep` {#action-keep}

End the trial now and keep the new version. Only while it is on trial.

### `revert` {#action-revert}

End the trial now and go back to the version before it. Only while it is on trial, or the new version is the default with no trial behind it. In that second case the version before it holds the config it had then, so every commit made since is lost and its users, passwords and keys come back as they were: preview=yes lists what, and ack=auth goes ahead when that restores access.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `preview` | yes or no | `false` | live | yes: list what going back would restore and lose, and do nothing. |
| `ack` | list of text, up to 64 characters, no repeats, at most 16 |  | live | auth goes ahead although users, passwords or keys would be restored as they were. |

### `retry` {#action-retry}

Arm a version that failed its trial again, after saying why it failed, with its config cloned again and preflight run again.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `be` | text, up to 64 characters |  | live | The version that failed. The newest that failed if unset. |
| `ack` | list of text, up to 64 characters, no repeats, at most 16 |  | live | As for install. |

### `trust-key` {#action-trust-key}

Trust an operator key for private builds, kept on the state dataset so a revert can't drop it.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `key` | text, up to 512 characters |  | live | **required** The public key, or the contents of its .pub file. |
| `channels` | list of one of testing, stable, no repeats, at most 2 |  | live | Channels it may sign for. testing if unset. |
| `index` | yes or no | `false` | live | It may sign the index too. |
| `name` | text, up to 64 characters |  | live | A name for it. |

### `distrust-key` {#action-distrust-key}

Remove an operator key. A project key goes only through the key chain.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `id` | text, up to 16 characters |  | live | **required** The key id. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/update` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/update` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/update` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/update/status` | Read the live status. |
| `POST` | `/rest/system/update/action/check` | Run `check`. |
| `POST` | `/rest/system/update/action/verify` | Run `verify`. |
| `POST` | `/rest/system/update/action/install` | Run `install`. |
| `POST` | `/rest/system/update/action/upload` | Run `upload`. |
| `POST` | `/rest/system/update/action/scan-usb` | Run `scan-usb`. |
| `POST` | `/rest/system/update/action/remove-staged` | Run `remove-staged`. |
| `POST` | `/rest/system/update/action/self-test` | Run `self-test`. |
| `POST` | `/rest/system/update/action/cancel` | Run `cancel`. |
| `POST` | `/rest/system/update/action/keep` | Run `keep`. |
| `POST` | `/rest/system/update/action/revert` | Run `revert`. |
| `POST` | `/rest/system/update/action/retry` | Run `retry`. |
| `POST` | `/rest/system/update/action/trust-key` | Run `trust-key`. |
| `POST` | `/rest/system/update/action/distrust-key` | Run `distrust-key`. |

### Changing a row

`PATCH /rest/system/update` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "download-rate": 1000
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `check` {#rest-action-check}

Every argument is optional; one is shown.

```json
{
  "file": "example"
}
```

#### `verify` {#rest-action-verify}

Every argument is optional; one is shown.

```json
{
  "file": "example"
}
```

#### `install` {#rest-action-install}

Every argument is optional; one is shown.

```json
{
  "file": "example"
}
```

#### `upload` {#rest-action-upload}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "name": "example"
}
```

#### `scan-usb` {#rest-action-scan-usb}

Takes no arguments: send no body, or `{}`.

#### `remove-staged` {#rest-action-remove-staged}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "name": "example"
}
```

#### `self-test` {#rest-action-self-test}

Every argument is optional; one is shown.

```json
{
  "confirm": true
}
```

#### `cancel` {#rest-action-cancel}

Takes no arguments: send no body, or `{}`.

#### `keep` {#rest-action-keep}

Takes no arguments: send no body, or `{}`.

#### `revert` {#rest-action-revert}

Every argument is optional; one is shown.

```json
{
  "preview": true
}
```

#### `retry` {#rest-action-retry}

Every argument is optional; one is shown.

```json
{
  "be": "fw-1.1.0"
}
```

#### `trust-key` {#rest-action-trust-key}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "key": "example"
}
```

#### `distrust-key` {#rest-action-distrust-key}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "id": "0123456789abcdef"
}
```

