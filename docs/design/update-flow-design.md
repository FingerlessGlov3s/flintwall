# The update flow: audit and build design (batch M, item 1)

The audit and the build design for what finishes M10: `/system/update`, `/system/update/boot-environment` and `/system/update/history` in the core, the five `/system/settings` rows marked `MVP (M10)`, the release download with `download-rate` and `download-via`, the offline routes, and then T-HA-3 and T-HA-8 (A-1362, A-1363). Written before any of this code.

It builds on the M10 milestone audit (answered as A-340 to A-349 and A-341) and the M10 plan (stages 1 to 14), and doesn't repeat them. What's new here is a check of the catalogue against what is now built, the gaps that check found, and a design a Sonnet coder can build from, in branch-sized steps. Decisions made here are A-1393 to A-1398. The open questions, UPD-FLOW-1 to UPD-FLOW-8, are at the end.

## What was read

- The spec: [09-updates.md](../spec/09-updates.md), `/system/update`, `/system/update/boot-environment`, `/system/update/history` and `/system/settings` in [settings/platform.md](../spec/settings/platform.md), the `update` permission in [settings/system.md](../spec/settings/system.md), the update procedure, `update-pair`, `abort-update`, `resync-config` and `soak-time` in [settings/ha.md](../spec/settings/ha.md), T-UPD and T-HA in [12-testing.md](../spec/12-testing.md), and A-340 to A-349, A-396, A-469, A-463, A-610, A-654, A-809, A-810, A-829, A-1349 to A-1355, A-1362 and A-1363.
- The review of the trust chain, whose S-6 (index expiry and binding) was left for the downloader, and S-4 (revocations reach a box only inside a release).
- The code: `internal/update/{bootenv,box,efi,fetch,index,payload,preflight,release,sign,trial,trust}`, `cmd/fw-update` (commands `status`, `check`, `verify`, `install`, `arm`, `reboot`, `cancel`, `trial`, `keep`, `revert`, `boot-report`, `be`, `retain`, `trust-key`, `distrust-key`), `internal/ha/update` and `internal/recon/ha/update.go` (update-pair's procedure and its `Driver`, which waits for M10: `SetUpdater` is never called), `internal/ha/replica` (the pair's channel and `resync-config`), `internal/commit/engine.go` and `users.go` (the daemon options and the permissions), `internal/api/api.go` (a 16 MiB body cap), `internal/schema/catalog/gaps.go`, the image's `fw-mounts`, `fw-modules` and `fw-seal` services and `fwplatform/install.go` (which writes `/config/bootstrap/boot.conf`), and `build-rootfs.sh`'s fixed system users.
- Backends, from the M10 audit's reading of the documentation (ZFSBootMenu's `zfsbootmenu(7)`, OpenZFS's man pages, the update framework specification, minisign, the kernel's watchdog API) and from knowledge, marked (unverified) where it matters: Linux policy routing (`ip rule ... uidrange`), nftables `meta skuid` and `oifname`, `IP_TOS` and `IPV6_TCLASS` on an unprivileged socket, HTTP range requests (RFC 9110: `Range`, `206`, `Content-Range`, `If-Range`), Go's `net.Dialer` fallback between families.
- What mature appliance platforms commonly offer for updates, described generically: channels, scheduled checks, notifications, release notes before install, a download ahead of the reboot, a scheduled reboot with a warning to logged-in users and a cancel, a bandwidth cap and an interface choice for the download, a proxy, mirrors, an upload or USB stick for an offline box, an automatic config backup before the update, a list of installed images with labels, pinning and removal, a rollback to the previous image, a rolling update of a pair, and an update history.

## 1. The audit

Each row is a setting, status field or action the flow needs. **State** is one of: **in** (in the catalogue already, and right), **in, wrong** (in the catalogue, but the text or the code disagrees with what's built or what the backend does), **missing** (needed, not in the catalogue), **omit** (should be left out, with the reason). **Built** says what exists behind it today.

### /system/update settings

| Row | State | Built | Notes |
|---|---|---|---|
| channel | in | `fw-update check -channel` | |
| source | in, wrong | `-source` | "Project default" names a URL that doesn't exist yet (D-29). A-1393: the default list is the image's own file, empty until public releases, and empty is said, not silent |
| source-ca | in | `-source-ca` | |
| proxy, proxy-password | in | `-proxy`, `-proxy-password-file` | The download must use them too |
| check-interval | in | nothing | Scheduling and the kept offset are to build |
| download-rate | in | nothing | Type "rate" isn't defined here: bits per second with a suffix, as `/queue` `bandwidth` |
| download-via | in, wrong | nothing | "interface or table" needs a mechanism the catalogue doesn't give, and an unprivileged downloader. A-1394 |
| health-strictness, health-grace, health-timeout, trial-watchdog, confirm, manual-confirm-timeout, keep-versions | in | `fw-update` flags | |
| health-checks | in, wrong | the trial record has the field, and `before()` is always called with nil | No flag carries it. Needs `-health-check <name>` (repeatable) |
| health-include-addons | in | no flag | `MVP (M9)`: M9 is built, so it's now plain MVP |
| reboot-delay | in | nothing | Needs a message to every session: the core has no broadcast yet |
| security-overdue, check-stale | in | `-security-overdue` reaches the offers' urgency; no alarm | |
| skip, hold-below | in | flags | |
| staged-rollout | in (Later) | | Stays Later: no automatic installs (D-17) |
| backup-before | **missing** | | A config backup pushed to a remote target before arming, as mature platforms do. UPD-FLOW-7 |

### /system/update status

| Field | State | Built | Notes |
|---|---|---|---|
| running version, Alpine branch, kernel, ZFS | in | `fw-update status` | |
| state | in, wrong | `fw-update status` has `state` from the trial and the prepared BE only | `checking` and `downloading` are the core's, and `waiting-route` (download-via) and `scheduled` are missing from the list |
| progress | **missing** | | Bytes done and total, rate, source, time left, while `downloading`, and the upload's bytes |
| available | in, wrong | `fw-update check` | Missing the release notes: the index carries `notes` and `notes-sha256`, and notes matter before an install. Add `notes`, fetched and checked against the hash |
| index, last check, result | in | A-1351 | |
| next-check | **missing** | | When the next scheduled check runs, from the kept offset |
| scheduled | **missing** | | `install at=`: the time, version or file, and who. "Shown in status" says it exists |
| reboot-at | **missing** | | During `reboot-delay`'s countdown |
| preflight, trial, security-floor, below-floor, trusted keys, board self-test, watchdog, Alpine branch support ends, staged files, downtime | in | `fw-update status` | Self-test's record shape only |
| download-via | **missing** | | Which route the download would take now, on each family, and whether it is allowed, so `waiting-route` explains itself |

### /system/update actions

| Action | State | Built | Notes |
|---|---|---|---|
| check | in | `fw-update check` | |
| check file=<name> | **missing** | | An index imported offline (M10 audit: "An index offline", MVP), so an offline box still hears of a security release |
| install version=<v> | in | nothing | Needs the download. Binding to the index entry (review S-6): A-1395 |
| install file=<name> | in, wrong | `fw-update install <file>` | "SFTP's `update/`" names a tree that isn't built (A-129's SFTP tree is Later for backups too). UPD-FLOW-2 |
| install check=yes, ack=, prepare | in | flags | |
| install at=<time> | in | nothing | |
| cancel, keep, revert | in | `fw-update` | `cancel` doesn't stop a download yet: the core's |
| retry | in | nothing | No `fw-update retry` |
| upload | in | nothing | Over a 16 MiB API body cap: chunks with an offset |
| remove-staged name=<file> | **missing** | | The staging quota is 1 GiB, so files have to be removable |
| scan-usb | **missing** | | `install file=usb:<name>` needs a way to see the names |
| verify deep= | in, wrong | `payload.Verify` exists; nothing keeps the running BE's file list | The list must be kept per BE (step 4) |
| trust-key, distrust-key | in | `fw-update` | |
| self-test | in | record shape only | Stage 13 of the plan, not started |

### /system/update/boot-environment

| Row | State | Built | Notes |
|---|---|---|---|
| name, version, Alpine branch, kernel, state, reason, active, default, pinned, installed, by, counter, schema, sizes | in | `fw-update be list` | |
| zfs, boot-menu | **missing** | the manifest has both | The M10 audit asked for ZFS and the menu's version on each BE; they decide what a pool upgrade may enable (A-342) |
| note | **missing** | | An operator's label for a version, as mature platforms allow; a ZFS property, as the BE has no config row |
| config revision, commits since | in | | A-343's listing is still to build |
| activate trial=, activate keep-auth=yes | in | `fw-update be activate` without the preview | A-343's commit list and A-347's flags are still to build |
| remove, pin, unpin | in | `fw-update be` | |
| note text=<text> | **missing** | | Sets the label above |

### /system/update/history

| Row | State | Built | Notes |
|---|---|---|---|
| time, from, to, by, how, result, reason, stage reached, checks, downtime | in | trial records | 50 kept |
| id, source, preflight | **missing** | | The trial's id (logs carry it), where the file came from (URL or upload name), and the preflight rows with what was acknowledged. The M10 audit put the preflight report in history |

### /system/settings rows marked MVP (M10)

| Row | State | Built | Notes |
|---|---|---|---|
| module-lock | in | the image reads `MODULE_LOCK` from `/config/bootstrap/boot.conf`, written once by the installer | The core writes it. Per BE, as `/config` is the BE's clone, so a revert keeps the old version's choice |
| preload-modules | in, wrong | `PRELOAD_MODULES` in the same file; `in-use` loads `modules.core`, not what the config uses | `fw-modules` says "the core works this list out from the running config", which isn't built. UPD-FLOW-3 |
| safe-mode-grace | in | the daemon's flag | |
| candidate-retention | in | a code default | |
| history-retention | in, wrong | `int` only | The catalogue says "int commits, or duration" |
| module-lock-active, module-lock-next-boot, preload-next-boot | **missing** | | Status: the kernel's `modules_disabled` now, and what the next boot will do, as `smt` has (A-452) |

### Permissions, alarms, HA

| Row | State | Built | Notes |
|---|---|---|---|
| `update` permission | in (system.md) | no `PermUpdate` | `full` gets it. `activate`, `remove` and `activate force` also need `rollback` |
| update alarms | in (10-observability lists three sources) | box alarms in `alarm.json`, with severity; the core's `Alarm` has no severity | A-1397 |
| `/system/reboot` refused during a trial | in | no | |
| a commit during a trial warns | in (M10 plan) | no | W-UPDATE-TRIAL |
| commits held from the last clone to the reboot | **missing** | | A commit between the re-clone and the reboot is on neither side's record of the update |
| update-pair's Driver | in (ha.md) | the procedure only | Step 7 |
| update-pair's state across the reboot | in, wrong | `update.json` in `/config/ha/`, which is per BE | A-1396 |
| an older box refuses a newer schema | in (ha.md step 3) | no: the replicator decodes the tree and fails on whatever field it doesn't know | A-1398 |
| install on one box of a pair outside update-pair | **missing** | | UPD-FLOW-4 |

### Omitted, or Later

| Row | Where it comes from | Why |
|---|---|---|
| Automatic install, maintenance window | 09, mature platforms | D-17: notify only in 1.0. `install at=` covers a planned reboot |
| Staged rollout | 09 | Needs automatic installs. Stays Later |
| Delta updates, kexec in place of firmware | Other updaters | Already omitted in the catalogue |
| Metrics and SNMP for updates | M10 audit | Too rare for a time series; the version is in the SNMP system group. To add to the catalogue's Omitted table |
| Board and NIC firmware updates | Mature platforms | Omitted for 1.0 by the M10 audit: the firmware's own tool |
| A LAN cache of releases between boxes | Fleet tools | Only a pair needs it, and update-pair sends the file. A mirror is a static directory (09) |
| A diff of settings between versions before install | M10 audit, MVP there | Needs the new version's schema read from its BE. The migrations that will run are shown (preflight runs them); the settings diff is Later, in UPD-FLOW-8 |
| The SFTP `update/` directory | A-129 | With the SFTP tree, as backups have it. UPD-FLOW-2 |

### Counts

The tables have 71 rows, several naming a group of settings. **37 rows are in the catalogue and right, 10 are in it but wrong or disagree with the code, 16 are missing, and 8 are omitted or Later with a reason.** The 16 missing rows hold 22 additions, counting `notes`, which goes into the `available` row: `backup-before`; status `progress`, `next-check`, `scheduled`, `reboot-at`, `download-via` and `notes`; actions `check file=`, `remove-staged` and `scan-usb`; BE `zfs`, `boot-menu`, `note` and `note text=`; history `id`, `source` and `preflight`; the settings status `module-lock-active`, `module-lock-next-boot` and `preload-next-boot`; the commit hold before the reboot; and the guard on installing one box of a pair (UPD-FLOW-4). The replicator's schema check (A-1398) is in ha.md already, and not built. The 10 wrong: `source`'s default, `download-via`'s mechanism, `health-checks` never passed, `state`'s list, `available` without notes, `install file=`'s SFTP route, `verify` with no kept file list, `preload-modules=in-use`, `history-retention`'s type, and update-pair's state file being per version.

## 2. The build design

### The shape

Unchanged from A-601: `fw-update` does the box's work as root; the core holds the settings, runs `fw-update`, reads its state, raises alarms and serves the API. Three things are added:

| Piece | What | Runs as |
|---|---|---|
| `fw-update download` | Fetches one release file named by the kept index, resumable, rate-limited, marked CS1, into the staging dataset, and checks its size and SHA-256 against the index entry. Never opens it as a release | `flintwall-update`, uid 994, no capabilities (A-1394) |
| `internal/recon/update` | The core's subsystem: the schema object, the scheduler, the state machine below, the alarms, the download's routing rules, and update-pair's `Driver` | the core |
| `internal/schema/system/update.go` | `/system/update`, `/system/update/boot-environment`, `/system/update/history` | |

`fw-update check` moves to uid 994 as well, so a rule matching `owner-user=flintwall-update` covers every byte the updater fetches. The index state (A-1351) stays root's: `check` runs as 994 into a temporary file, and root's `fw-update check -accept <file>` verifies and keeps it (the verification is cheap and must be root's, as the state file is). Equivalently the core can run check as 994 with `-state-dir` pointing at a 994-owned directory and copy the accepted record; the coder picks one, and the test is the same: nothing the network sends reaches a root process before its signature is checked.

### State machine

One state at a time, kept by the core in `/var/lib/flintwall/update/flow.json` (state dataset, written atomically), so a core restart resumes or reports it, never forgets it:

```text
idle --check--> checking --> idle                      (result in index-check.json)
idle --install version=--> waiting-route <--> downloading --> verifying --> preflight
idle --install file=----------------------------------------> verifying --> preflight
preflight --fail--> failed(reason) --> idle
preflight --ok, check=yes--> idle                       (report kept, nothing else)
preflight --ok--> preparing --> prepared
prepared --prepare only--> prepared (waits for install, or cancel)
prepared --at=<t>--> scheduled --t reached--> armed
prepared --> armed --> rebooting (reboot-delay countdown; cancel goes back to prepared)
rebooting --> [reboot] --> on-trial --> committed | reverted       (the trial is fw-trial's)
any state before rebooting --cancel--> idle (download kept for resume, or BE discarded)
```

- `checking` is never blocked by another state: a check during a download is fine.
- A second `install` while not `idle` or `prepared` is E-UPDATE-BUSY, with the state named.
- `failed` keeps its reason in `flow.json` and the history (a record with `result=failed`, `stage reached=preflight` or `download`), then returns to `idle`, so a failure is in the history and never only in a log.
- After the reboot, the old version's `fw-report` or the new version's `fw-trial` owns the result. The core of whichever version booted reads `fw-update status` at start and moves `flow.json` to `idle`, recording what happened.

### Check scheduling

- **Offset.** At first start the core picks a random offset in `[0, check-interval)`, keeps it in `flow.json`, and checks at each time `t` where `t mod check-interval == offset` (Unix time). A changed `check-interval` picks a new offset. The same box always checks at the same point in its interval; different boxes spread out.
- **Catch-up.** At core start, if the last successful check is older than `check-interval`, one check runs after a random 1 to 10 minutes.
- **Failure.** A failed check retries after 15 minutes, doubling up to `check-interval`, and the next slot still runs.
- **Off.** `channel=off` runs nothing and shows a standing `info`, `update-off`. No source (A-1393) runs nothing and raises `update-no-source`, `warning`, at once.
- **Clock.** Scheduling uses the monotonic clock between checks and the wall clock for the slot. A jump in the wall clock moves the next slot, and never runs two checks in a row closer than 5 minutes.

### Alarms (A-1397)

Raised and cleared by the core's subsystem after every check, every state change and at start, from the check's result, the running manifest and `fw-update status`. Each kind once, with its severity; `Alarm` gets an optional `severity` field that `/system/health` (a later step) reads.

| Kind | Severity | Raised when | Cleared when |
|---|---|---|---|
| `update-available` | info | A release is `available` | None available |
| `update-security` | warning, then error after `security-overdue`, critical after 30 days, from the release's age (index `Urgency`) | A security release newer than this box, including a skipped or held one | The running version is at or above it |
| `update-check-stale` | warning | No successful check for `check-stale` (an expired index is not a success) and `channel` isn't `off` | A successful check |
| `update-off` | info | `channel=off` | Not off |
| `update-no-source` | warning | No source, channel not off | A source |
| `update-index-expired` | warning | The newest index is expired by this clock, with chrony's state in the detail | A fresh index |
| `update-alpine-eol` | warning at 90 days, error at 30 | The running image's `alpine-eol` | An update to a supported branch |
| `update-floor`, `update-below-floor`, `update-key-chain` (`update-reverted` and `update-no-watchdog` were dropped: a reverted trial is `update-trial`, and the timer is a status field) | as `fw-update` writes them in `alarm.json` | `fw-update` | `fw-update` clears its own |
| `update-schedule-missed` | warning | An `install at=` whose time passed while the core was down: not started late, cancelled | Acknowledged |
| `update-download` | warning | A download failed three times in a row, or waits on `download-via` for over an hour | A download completes, or cancel |

### The download (A-1394, A-1395)

`fw-update download -index-entry <version> -out <dir> [-rate <bps>] [-proxy ...] [-source-ca ...]`, run by the core as uid 994:

1. Reads the kept index (root writes it 0644 for this, or the core passes the entry as JSON on stdin: the entry's `file`, `size`, `sha256`, version, channel, arch).
2. Tries each `source` in order: `GET <source>/<file>` over HTTPS (or HTTP with the warning), the same client rules as the index fetch (A-1350: fixed User-Agent, no other headers, TLS 1.2+, no downgrade on redirect, three redirects, the proxy).
3. **Resume.** The partial file is `<sha256>.part` in `staging/download/` (a directory owned by 994, mode 0700). With bytes already there it sends `Range: bytes=<n>-`. A `206` whose `Content-Range` starts at `n` and ends at `size-1` appends; a `200` starts again from 0; any other range, or a total that isn't `size`, is refused for that source.
4. **Bounded.** Never more than `size` bytes in all; a body longer than promised is cut and refused. Hashed as it's written; at `size` the SHA-256 must equal the entry's, or the file is deleted and the source marked bad (E-UPDATE-DOWNLOAD). Then renamed to `<file>` in the staging directory.
5. **Rate.** A token bucket on reads at `download-rate`, bits per second; TCP's window then slows the sender. Unset is unlimited.
6. **CS1.** The dialer's `Control` sets `IP_TOS` 0x20 on IPv4 sockets and `IPV6_TCLASS` 0x20 on IPv6 ones, which an unprivileged socket may (unverified for every kernel config; the test reads it from a capture). The proxy's connection too.
7. **Families.** Go's dialer with its default fallback: both families, the resolver's order, the second family after 300 ms. A literal `https://[2001:db8::10]/` works.
8. **Progress.** Writes `progress.json` (bytes, total, rate, source) every second, which the core reads for `progress`.

Then root's `fw-update install <staged file> -expect-sha256 <entry's> -expect-version <v> -expect-channel <c>`: reads the file once into its private copy (A-809), checks the copy's SHA-256 against the entry before anything else, verifies the signature, and refuses a manifest whose version, channel or arch differ from the entry, E-UPDATE-INDEX-MATCH (A-1395, review S-6). A file by hand (`install file=`) has no entry and is checked by its signature alone, as today.

**`download-via` (A-1394).** Empty is any route. Otherwise each item is an interface name or a routing table:

- **Tables:** the core adds, for each family, `ip rule add uidrange 994-994 lookup <table> priority <p>` for each listed table in order, then `ip rule add uidrange 994-994 unreachable priority <p+n>`, so the updater's traffic uses only the listed tables and never falls through to `main`.
- **Interfaces:** an nftables chain in the core's output path, `meta skuid 994 oifname != { <list> } counter drop`, both families (an `inet` table), so a route that moves mid-download kills the connection rather than leaking it; the download resumes later.
- **Before starting**, the core asks the kernel `ip route get <source's address> uid 994` on each family the source resolves to, and if the answer's interface isn't allowed (or there's no route), the state is `waiting-route` with that route in `download-via` status, checked again every minute. The kernel's answer is shown as it is.
- DNS for the source's name goes through the box's resolver, whose own queries are not the updater's and may leave by any WAN. That's a few hundred bytes, and the notes say so.
- The index check uses the same rules, so a metered backup WAN isn't used for checks either.

### Install, arm and reboot

- `install` builds `fw-update install` flags from the settings, including the new `-health-check <name>` for each `health-checks` row and `-include-addons` for `health-include-addons`.
- **Commit hold.** From the moment `fw-update` re-clones the config for the reboot until the reboot or a cancel, the core's `SetCommitHold` refuses commits with E-UPDATE-BUSY ("an update is rebooting"), as HA's freeze does. A dry run still passes.
- **reboot-delay.** The core posts a notice to every open CLI and API session (a new engine broadcast, which the CLI prints at its prompt), writes the login banner line, waits, then runs `fw-update reboot`. `cancel` in the countdown goes back to `prepared`. A delay of 0 reboots at once.
- **install at=.** Kept in `flow.json` with who set it. At the time, the same as `install` with the delay. Missed while down: cancelled with `update-schedule-missed`, never run late.
- **backup-before** (UPD-FLOW-7, if agreed): before arming, a push to each named backup target; a failure stops the update, unless `ack=no-backup`.
- **During a trial:** `/system/reboot` is refused without `force` (E-REBOOT-2, "a reboot now reverts the update on trial"); a commit warns, W-UPDATE-TRIAL, "a revert loses this commit"; `keep` and `revert` are `fw-update keep` and `revert`.
- **retry** is a new `fw-update retry <be>`: re-clones the config, re-runs preflight, and arms the failed BE again, saying first why it failed.

### Offline routes

- **Upload.** `upload name=<file> offset=<n> data=<base64>`, up to 8 MiB per call, under the 16 MiB body cap. Offset 0 starts a file; a wrong offset is refused with the size held, so a client resumes from there. The first call must carry at least 4 KiB, and the core runs `fw-update verify -header` on it: no slot signed by a trusted key is refused at once, E-UPDATE-SIG, and the partial file deleted. `upload ... done=yes` closes it and runs the full verify. Over SSH, the CLI's `upload name=<file>` with no `data` reads stdin and sends the chunks itself (UPD-FLOW-2), so `ssh <box> /system/update upload name=f.fwi < f.fwi` works with no SFTP.
- **USB.** `scan-usb` mounts each USB block device with a FAT or ISO 9660 filesystem read-only, `nosuid,nodev,noexec`, under `/run/flintwall/usb/<dev>`, lists `*.fwi` and `index.json` files, and unmounts. `install file=usb:<dev>/<name>` mounts again, copies the file to staging (a size cap of the staging quota), unmounts, then installs it as an upload. The mount is root's (`fw-update usb list|copy`), never the core's.
- **An index offline.** `check file=<name>` reads a staged `index.json` and `index.json.minisig` through the same verification as a fetch (A-1350 to A-1352), so the version can't go down and an expired one offers nothing.
- **Staged files.** `staged files` lists each with its size, its manifest's version if it verifies, and where it came from. `remove-staged name=` deletes one.

### Boot environments (step 4)

- `activate` gains its preview: the commits on the running version since this BE's config was cloned, each with author, time, message and the CLI diff the newer version kept with the record (A-343), and every removed user, changed password, removed key and removed token flagged, needing `ack=auth` (A-347). `keep-auth=yes` writes the running `/system/user` subtree to the state dataset for the older core to apply after the boot.
- The file list each BE was extracted from is kept at `/var/lib/flintwall/update/be/<guid>/files` with its hash in the BE's `org.flintwall:files` property, so `verify` finds it. A BE with none (the installer's first) says so and still runs `zfs diff` against `@image`.
- `note text=` sets `org.flintwall:note`.
- The format versions in the managed store, the secrets file, the commit log's anchor and audit entries (M10 plan stage 12) come here too, each refusing a newer one.

### The five settings (step 5)

- `module-lock` and `preload-modules`: the core writes `MODULE_LOCK=` and `PRELOAD_MODULES=` into `/config/bootstrap/boot.conf` when they differ, atomically. Live is `restart`: the commit says "from the next boot", and status shows `module-lock-active` (`/proc/sys/kernel/modules_disabled`), `module-lock-next-boot` and `preload-next-boot` from the file. If UPD-FLOW-3 is answered yes, `in-use` means the modules the running config needs, which the core writes to `/config/bootstrap/modules.in-use` from a map of config objects to modules, and `fw-modules` loads it with the core set.
- `safe-mode-grace`, `candidate-retention`: read from the running config at each commit, the daemon flag being the default when the row is unset; out of range is E-SETTINGS-2.
- `history-retention`: `<n>` commits or a duration (`90d`), parsed into one of the two; both kinds tested. E-SETTINGS-3 for anything else.

### HA (step 7)

- **The Driver** (`internal/recon/update/pair.go`), given to `ha.Subsystem.SetUpdater` at start:
  - `Precheck`: this box's flow `idle`, no trial, a `available` release (or a staged file named), and the peer's update state `idle` from its heartbeat.
  - `Fetch`: download and verify here, as `install version=` up to `verifying`.
  - `Send`: the file over a **second TLS connection** to the peer's replicator listener, same pinned certificates, first message `{"type":"update-file","name","size","sha256"}`, then the bytes, resumable by offset, at `download-rate`, so heartbeats on the main connection aren't starved. The peer writes to its staging and runs its own `fw-update verify`; it never trusts the sender's verification.
  - `UpdatePeer`: a replicator message `update-install` with the file's name and hash; the peer runs its own `install file=` with `by=ha-peer:<name>` and `how=pair`, and its own preflight, and answers with the preflight rows. A failed preflight on the peer stops the procedure there.
  - `PeerReady`, `PeerHealthy`: from the peer's heartbeat, which gains `version` and `update-state`.
  - `RevertPeer`: `update-revert` to the peer, which activates its previous BE through a trial.
  - `UpdateSelf`: `install` here, with no `reboot-delay`.
- **State across the reboot (A-1396).** update-pair's `update.json` moves from `/config/ha/` (per BE) to `/var/lib/flintwall/ha/update.json` on the state dataset, read at start from either place for one release.
- **Schemas (A-1398).** Each `commit` message carries the sender's `schema.Version`. A box whose schema is older than the message's refuses it before decoding, E-HA-52, "the primary's config is schema N and this box reads M: update this box, or revert the primary", and status says it in `blocked`. A newer box migrates an older tree forward with the registry's migrations, then applies it. `resync-config` is refused with the same E-HA-52 while the peer's schema is newer.
- **A single install on a pair** (UPD-FLOW-4): `install` on a box with HA enabled and the peer reachable needs `ack=pair`, W-UPDATE-PAIR, "this box is one of a pair: update-pair updates the standby first".
- To test the schema rule before a real schema change, `schema.Version` becomes a variable set by a test build tag (`schematest`), with one test migration.

### Error and warning codes

New, each with a test that triggers it and a near-miss that doesn't:

- **E-UPDATE-DOWNLOAD:** the release file couldn't be fetched from any source, or a source sent more than the index's size, a bad range, or bytes whose SHA-256 isn't the entry's. `{source}: {what}. The partial file is kept for resume when its bytes so far can still be right`.
- **E-UPDATE-INDEX-MATCH:** the file's manifest says version, channel or arch other than the index entry it was fetched for. `{file} is {got}, the index offered {want}: refused`.
- **E-UPDATE-UPLOAD:** an upload chunk at the wrong offset, over the quota, or a first block with no slot from a trusted key.
- **E-UPDATE-USB:** no USB volume, an unsupported filesystem, or a name not on it.
- **W-UPDATE-TRIAL:** a commit during a trial.
- **W-UPDATE-PAIR:** an install on one box of a pair outside update-pair, needing `ack=pair`.
- **E-REBOOT-2:** `/system/reboot` during a trial without `force`.
- **E-SETTINGS-2, E-SETTINGS-3:** the duration rows out of range; `history-retention` neither a count nor a duration.
- **E-HA-52:** an older box given a newer schema's config.

### Failure modes

| Failure | What happens | Seen as |
|---|---|---|
| Every source down | Check fails, retries; after `check-stale` the alarm | `last check`, `update-check-stale` |
| A mirror serves an old or expired index | A-1351, A-1352 | E-UPDATE-INDEX-OLD or -EXPIRED per source |
| The link drops mid-download | Kept, resumed by range on the next try | `progress`, then `update-download` after three failures |
| A source ignores ranges | Starts again from 0 | Logged, not an error |
| A source sends the wrong bytes | Deleted at the end, source marked bad, next source | E-UPDATE-DOWNLOAD |
| An index key holder lists an old file as new | Manifest differs from entry | E-UPDATE-INDEX-MATCH |
| The default route moves to an excluded WAN | Connection dropped by the chain, `waiting-route` | `download-via` status, the chain's counter |
| Staging full | Refused before downloading, from the entry's size | E-UPDATE-SPACE |
| Power cut during download | Partial kept, resumed | `flow.json` |
| Power cut between arm and reboot | Old version boots; `fw-report` finds an armed record with no trial (existing) | history `failed`, stage `armed` |
| Core restart mid-flow | Reads `flow.json`, resumes a download, keeps `prepared`, reports anything else | log and status |
| A commit lands after the re-clone | Refused by the hold | E-UPDATE-BUSY |
| A scheduled install's time passes while down | Cancelled, not run late | `update-schedule-missed` |
| A peer's preflight fails during update-pair | Stops before the reboot, freeze lifted | update-pair's step record |
| The reverted box is older than the primary | Replication blocked with a reason | E-HA-52 |

### The test plan

**Unit, on any OS** (each fails with its part of the fix removed, break checks in `test/lab/mutations/update-flow.pl`):

- Scheduler: the offset kept across a restart, the slot from it, the catch-up, the backoff, a wall-clock jump, `off`, no source. Control: two boxes with different offsets check at different times.
- Alarms: each kind raised and cleared at its threshold, `update-security` escalating at exactly `security-overdue` and 30 days, still raised for a skipped and a held release. Control: a non-security release raises only `update-available`.
- Download, over `httptest` servers on `127.0.0.1` **and** `[::1]` (each case on both): resume by range; a `200` to a range; a short and a long body; a wrong total in `Content-Range`; a wrong hash; a redirect to `http`; the proxy; the rate (a 4 MiB file at 8 Mbit/s takes at least 3.5 s; control: unlimited is faster); an IPv6-only server reached by name with the AAAA alone; a dual-stack name whose IPv6 address blackholes, reached on IPv4 after the fallback. Control for each refusal: the honest server's file downloads and verifies.
- Binding: a file whose manifest version, channel or arch differs from the entry; control: the matching file installs.
- The state machine as a table: every state and event, with E-UPDATE-BUSY where it applies.
- Upload: chunks, a wrong offset, an unsigned first block refused at 4 KiB, resume after a gap. Control: a signed file assembles and verifies.
- HA: the Driver against a fake peer; E-HA-52 both ways (older refuses newer; newer migrates older) with the `schematest` build; `update.json` read from the state dataset after a simulated BE switch. Control: equal schemas apply.
- The settings: each of the five read from config, the flag as default, the `boot.conf` written only when it differs.

**Lab, on the net VMs** (namespaces, the real core and kernel; IPv4 and IPv6 in every case):

- **T-UPD-15** (download half): a mirror on an IPv6-only WAN; check and download complete. Control: with the IPv6 route removed, the check fails and says why (E-UPDATE-INDEX-FETCH with the route). The same on an IPv4-only WAN.
- **T-UPD-19, download-via (new):** two WANs, the mirror reachable through both. `download-via=wan1`: a capture on `wan2` sees no packet from uid 994 on either family, `nft list chain` shows the drop counter at 0 while the route is through `wan1`; with the default moved to `wan2`, the state is `waiting-route` and the counter rises only if a connection was open. Positive control: `download-via=wan2` downloads through `wan2`, read from the capture. The same with `download-via=<table>` and the `ip rule` lines read back with `ip -4 rule` and `ip -6 rule`.
- **T-UPD-20, rate and marking (new):** a 32 MiB file at `download-rate=8M` takes 30 s or more; control: unlimited is at least twice as fast. A capture reads DSCP CS1 on IPv4's TOS and IPv6's traffic class from the box's packets; control: another process's traffic to the same server is unmarked.
- **T-UPD-11** (download half): the link dropped at 40% with `ip link set down`, the download resumes from the kept size, read from the server's log of `Range` headers. Control: a file with one changed byte, by each route, is refused.

**OS tests, on the OS-test VMs** (the real image; the update's network on both families):

- `install version=` end to end from a mirror on the runner, both families, through commit; `install at=`; `reboot-delay` and `cancel` in the countdown; the commit hold (a commit in the window refused, read from the commit log); a commit during a trial warned and lost on revert (T-UPD-10).
- **T-UPD-11:** upload through the API and over SSH stdin, USB from a FAT image attached to the VM, and each with one changed byte refused.
- **T-UPD-13:** a power cut (the VM reset) during download, extraction, ESP write and trial, each ending on a working version with a record.
- **T-UPD-14:** a user removed on the new version, then `activate` of the old: the preview flags it.
- **T-UPD-16:** the self-test with `i6300esb` (records the timer), and with the watchdog device removed (records none and says so).
- The five settings: `module-lock=no` survives a reboot with `modules_disabled` 0; control: `yes` reads 1. `preload-modules=all` loads the allow list.

**HA (A-1363), on two OS-test VMs paired** (UPD-FLOW-6; a host and a server on each family, the VIPs on both):

- **T-HA-3:** `update-pair` from release A to B. Read from the host through it: a TCP flow on IPv4 and one on IPv6 survive the failover (conntrack on the new active), the standby updated first (its `BootCurrent` and version), the commit freeze holds on both boxes (a commit refused on each, E-HA-51), the soak, then the first box. Abort at each step: `abort-update` after each step leaves the pair consistent and the freeze lifted. A revert of the second box (a release B' whose health check fails on purpose): the pair is left on mixed versions with the alarm, and update-pair offers to roll the first back. Control: the same procedure with B on both succeeds with no alarm.
- **T-HA-8:** revert the secondary to A while the primary runs B: replication blocked with E-HA-52 on the secondary's status, and `resync-config` refused with the same reason; then revert the primary to A as well: both run A, `resync-config` brings the secondary back, read from both boxes' shared hash. Then the other order: revert the primary first, and the newer secondary migrates the older tree and applies it. Control: no revert, no block. Both families for the VIPs and the flows read during it.

## 3. Build steps

Each is one branch, Sonnet, with its own feature tests. Each takes its rows out of `gaps.go` (row-level keys `"/system/update <row>"` let the object enter the schema in step 1 with its unbuilt rows still listed).

| Step | Branch | Builds | Tests | Depends on |
|---|---|---|---|---|
| 1 | `upd-object` | The three schema objects with every row; the subsystem running `fw-update status` and `check`; the scheduler; the alarms and `Alarm.severity` (A-1397); `PermUpdate`; `trust-key`, `distrust-key`, `verify`; `-health-check` and `-include-addons`; A-1393's source file; `update-off`, `update-no-source`. Gaps left for install, download, offline, BE actions, self-test | Unit: scheduler, alarms, permission table, catalogue check. Lab: a check from a mirror on each family, alarms read from `/system/health`'s precursor (the alarm list) | none |
| 2 | `upd-install` | The state machine and `flow.json`; `install file=`, `check=yes`, `ack=`, `prepare`, `at=`, `cancel`, `keep`, `revert`, `retry` (`fw-update retry`); `reboot-delay` with the session broadcast; the commit hold; E-REBOOT-2 and W-UPDATE-TRIAL; history `id`, `source`, `preflight` | Unit: state table. OS: install from a staged file, `at=`, delay and cancel, the hold, T-UPD-10 | 1 |
| 3 | `upd-download` | `fw-update download` as uid 994 (image user), `check` as 994, resume, rate, CS1, the index binding (A-1395, E-UPDATE-INDEX-MATCH), `download-via` rules (A-1394), `progress`, `waiting-route`, `install version=` | Unit over both loopbacks. Lab: T-UPD-15, -19, -20, download half of -11. Break checks | 2 |
| 4 | `upd-offline` | `upload` (API and CLI stdin), `scan-usb`, `install file=usb:`, `check file=`, `remove-staged`, staged files' rows | Unit; OS: T-UPD-11 | 2 |
| 5 | `upd-be` | BE `activate` preview (A-343, A-347), `keep-auth`, `note`, `zfs` and `boot-menu` rows, file lists per BE and `verify deep`, format versions (M10 plan stage 12) | Unit; OS: T-UPD-14, T-UPD-13 | 2 |
| 6 | `upd-settings` | The five `/system/settings` rows and their status; `in-use` from config if UPD-FLOW-3 says so | Unit; OS: module-lock and preload across a reboot | 1 |
| 7 | `upd-selftest` | `fw-update self-test` and the action (M10 plan stage 13) | Unit decision table; OS: T-UPD-16 | 2 |
| 8 | `upd-ha` | The Driver, the file transfer on the pair's channel, `update-install` and `update-revert` messages, `update.json` on the state dataset (A-1396), E-HA-52 (A-1398), W-UPDATE-PAIR | Unit with a fake peer and `schematest`; lab: T-HA-3, T-HA-8 on two image VMs | 3, 5 |

Steps 4 to 7 can run in parallel after 2 (6 after 1). When 8 is merged, `gaps.go` has no update entries, and T-UPD-10, -11, -13 to -16, T-HA-3 and T-HA-8 lose "Not built".

## 4. Questions

All eight were decided, each as recommended: UPD-FLOW-1 to UPD-FLOW-8 are A-1400 to A-1407 in [14-decisions.md](../spec/14-decisions.md), and are off the open list. The text below is the question as it was put.

1. **UPD-FLOW-1, A-829's counter.** The download binds a file to its index entry by size and SHA-256, and refuses a manifest whose version, channel or arch differ (A-1395). Does the counter still do anything? **Recommendation:** keep it as a displayed build sequence number only, decide nothing by it, and drop it from the index and the trusted comment at the format freeze before the first public release, so nothing changes format twice.
2. **UPD-FLOW-2, the SFTP route.** `install file=` names "SFTP's `update/`", and A-129's SFTP tree isn't built. **Recommendation:** mark the SFTP route Later with the tree, as backups have it, and add `ssh <box> /system/update upload name=<f> < <f>`, the CLI reading stdin, which needs no new service and is the `/export` route in reverse.
3. **UPD-FLOW-3, `preload-modules=in-use`.** Today it loads a fixed core set, not what the config uses, and nothing maps config to modules (preflight's "modules the config needs" waits for the same map). **Recommendation:** build the map in step 6, written to `/config/bootstrap/modules.in-use`, as preflight needs it anyway; the alternative is renaming the value `core` and leaving the gap.
4. **UPD-FLOW-4, installing one box of a pair.** **Recommendation:** with HA on and the peer reachable, `install` needs `ack=pair` (W-UPDATE-PAIR), as update-pair is the safe order; refusing outright would block the manual steps A-396 keeps.
5. **UPD-FLOW-5, a newer config on an older box (T-HA-8).** ha.md says `resync-config` takes "a snapshot migrated down where the schema allows", and migrations are forward only (A-343). **Recommendation:** never down-convert: an older box refuses a newer schema (E-HA-52), `resync-config` is refused while it holds, and the pair comes back when both run the same version (A-1398 builds the refusal; the answer decides ha.md's wording). Rejected: taking a newer tree that happens to decode, as a field can keep its name and change its meaning.
6. **UPD-FLOW-6, the lab for T-HA-3 and T-HA-8.** The HA lab tests run in namespaces with no ZFS or boot environments, so they can't reboot into another version. **Recommendation:** two of the OS-test VMs paired, with a sync bridge and a host and server on both families added to the OS-test network, booked for step 8; the schema half of T-HA-8 also runs in namespaces with two daemons built with `schematest`.
7. **UPD-FLOW-7, a backup before an update.** Mature platforms take a config backup before upgrading. The old BE keeps its config, so the box can go back, but a box whose pool dies mid-update has only remote backups. **Recommendation:** add `backup-before` (list of `/system/backup/target` names, default every enabled target), pushed before arming; a failed push stops the update unless `ack=no-backup`.
8. **UPD-FLOW-8, the small catalogue additions.** **Recommendation:** add, all MVP: status `progress`, `next-check`, `scheduled`, `reboot-at`, `download-via`, `notes` in `available`; actions `check file=`, `remove-staged`, `scan-usb`; BE `zfs`, `boot-menu`, `note`; history `id`, `source`, `preflight`; the settings status `module-lock-active`, `module-lock-next-boot`, `preload-next-boot`. And Later: the settings diff between versions, which needs the new version's schema read from its BE. And to the Omitted table: metrics and SNMP for updates, firmware updates, a LAN cache.

## Also found

- [13-roadmap.md](../spec/13-roadmap.md)'s Progress table has two M10 rows (lines 23 and 24), the second an updated copy of the first. One should go, at the next roadmap edit.
- The catalogue's `health-include-addons` is still `MVP (M9)`, and M9 is built: it's plain MVP now (step 1 changes the tier).
