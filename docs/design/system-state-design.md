# System state: audit and build design (batch M, item 2)

The audit and the build design for `/system/disk`, `/system/snapshot`, `/system/health` and `/system/clock` (A-1362), the second area of the every-object-before-the-web-UI batch. Written before any of this code. The shape follows [update-flow-design.md](update-flow-design.md), the first area's.

Decisions made here are A-1415 to A-1423. Open questions are at the end, as SYSSTATE-1 to SYSSTATE-9.

## What was read

- The spec: `/system/disk`, `/system/disk/health`, `/system/disk/smart`, `/system/disk/device`, `/system/snapshot`, `/system/health`, `/system/resource` and `/system/update` in [settings/platform.md](../spec/settings/platform.md); `/system/clock` in [settings/system.md](../spec/settings/system.md); `/system/ntp/client`, `/system/ntp/client/server`, `/system/ntp/server` and `/system/snmp` in [settings/services.md](../spec/settings/services.md); [08-os-platform.md](../spec/08-os-platform.md) (datasets, mirrors, snapshots, boot); [10-observability.md](../spec/10-observability.md) (health and alarms); T-SMART-1, T-SMART-2 and T-NTP-1 in [12-testing.md](../spec/12-testing.md); A-117, A-100, A-232, A-233, A-325, A-343, A-347, A-794, A-810, A-1351, A-1362, A-1397, A-1404 and A-1406.
- The code: `internal/recon/disk` (SMART readings, `zpool status -j`, `zpool events -f`, the disk alarms), `internal/schema/platform/disk.go`, `internal/recon/platform` (`/system/resource`, hwmon temperatures), `internal/recon/chrony` and `internal/schema/services/ntp.go`, `internal/recon/fw/zone.go` (the firewall's time zone reader), `internal/commit/boot.go` and `reconcile.go` (the core's `Alarm`, `raiseAlarm`, `updateAlerts`), `internal/recon/recon.go` (`Alert`), `internal/update/bootenv` (the `@update-<be>` snapshots, clones and promotion on remove), `internal/addon/host` (`pre-<version>` snapshots and rollback), `internal/schema/ha/scope.go`, `internal/schema/catalog/gaps.go`, the image's `fw-mounts`, `build-rootfs.sh`'s services, `fwplatform/install.go` (pool and dataset properties), `fwplatform/main.go` (`disk-attach`), `modules.allow`, `packages.lock`.
- Backends, from their own documentation as known to this audit, with anything that decides a design marked (unverified) to be read on the box in the step that builds it: OpenZFS 2.4.4 (`zpoolprops(7)`, `zfsprops(7)`, `zpool-status(8)` with `-j`, `-t`, `-s`, `-v`, `zpool-scrub(8)` with `-p`, `-s`, `-e`, `zpool-trim(8)`, `zpool-clear(8)`, `zpool-online(8)`, `zpool-offline(8)`, `zpool-events(8)`, `zpool-history(8)`, `zfs-snapshot(8)`, `zfs-rollback(8)`, `zfs-hold(8)`, `zfs-promote(8)`, `zed(8)`); smartctl 7.5 (`smartctl(8)`: the exit status bits, `-n standby`, `-l scterc`, `-l devstat`, `-l scttemphist`, `-s wcache|apm|standby`, `-t conveyance`); the kernel's hwmon sysfs ABI (`Documentation/hwmon/sysfs-interface.rst`), thermal sysfs (`thermal_zone*/trip_point_*`), EDAC (`/sys/devices/system/edac/mc`), x86 `thermal_throttle` counts, `/proc/vmstat` `oom_kill`, PSI (`/proc/pressure`); the RTC class (`/sys/class/rtc/rtc0`, `/proc/driver/rtc`, `CONFIG_RTC_HCTOSYS`, the 11-minute mode); `adjtimex(2)` (`STA_UNSYNC`, `maxerror`, `esterror`, `tai`); chrony 4.8 (`chrony.conf(5)`, `chronyc(1)`: `tracking`, `manual`, `settime`, `makestep`, `rtcsync`, `-s`); musl 1.2's time zone handling; tzdata 2026f's `leap-seconds.list`.
- What an appliance is commonly expected to offer here: a disk page with the pool, each disk's state and errors, scrub and trim schedules, replace and offline, clearing errors after a transient fault; scheduled snapshots with hourly, daily, weekly and monthly retention, a lock on a snapshot so retention keeps it, and a rollback; a dashboard of alarms with severity, acknowledgement with a note, a history, and notifications by mail, syslog and SNMP trap; hardware sensors (temperatures, fans, voltages) with thresholds and a way to ignore a bogus one; ECC memory error counts; a support file for bug reports; time zone, manual time setting, NTP, and the RTC.

## 1. The audit

Each row is a setting, status field or action. **State** is one of: **in** (in the catalogue and right), **in, wrong** (in the catalogue, but the text or the code disagrees with what's built or what the backend does), **missing** (needed, not in the catalogue), **omit** (should be left out, with the reason). **Built** says what exists behind it today.

### /system/disk settings

| Row | State | Built | Notes |
|---|---|---|---|
| scrub-interval | in, wrong | nothing; Alpine ships no scrub job | A duration doesn't say when, so a scrub can start at a busy hour, and it can't be placed against the SMART tests (`smart-avoid-scrub`). A-1423: `scrub-schedule`, in SMART's schedule forms, default `first-sat 03:00` |
| space-warn | in | nothing | `disk-space` alarm, below. A fixed error level at 95%, where ZFS's allocator slows badly (unverified figure, the usual guidance) |
| log-quota | in | the installer sets 5% of the pool | The core applies a change. W-DISK-2 when set below what the dataset uses |
| metrics-quota | in | the installer sets `MetricsMiB` | As log-quota |
| arc-max | in | the installer's command line, from `platform.conf` | Live by a write to `/sys/module/zfs/parameters/zfs_arc_max`, and for the next boot by `fw-platform`, as `smt` is. Status shows the value in force |
| autotrim | in, wrong | the installer sets `on` for every pool | The catalogue's `auto` (on only for a pool of SSDs) and the installer disagree. The core applies the setting, so `auto` wins once built, and status shows the pool's property |
| failmode | **missing** | the pool's default, `wait` | With `wait`, a pool that loses its only disk blocks every process that touches it, the core included, while forwarding goes on. SYSSTATE-1 |
| autoexpand | **missing** | off | After both halves of a mirror are replaced by larger disks, the pool doesn't grow without it or `zpool online -e`. SYSSTATE-8 |
| trim-schedule | **missing** (Later) | | `zpoolprops(7)` notes autotrim may skip small ranges and suggests an occasional full `zpool trim` (unverified wording). Later: autotrim covers the box's write load |
| autoreplace, hot spares | omit | | Both need `zed`'s agents (SYSSTATE-2), and a boot pool is one disk or a mirror |
| compression, recordsize, atime, sync per dataset | omit | the installer's | Fixed by the image for its workload (A-432 for the log); nothing an operator gains by changing them |
| scrub and resilver tuning (`zfs_scan_*`) | omit | | Specialist; the defaults suit a small pool |

### /system/disk status

| Field | State | Built | Notes |
|---|---|---|---|
| pool state, errors | in | `zpool status -j` in the disk subsystem | |
| status, action | **missing** | | zpool's own explanation and suggested action, as it prints them: the kernel's words, shown as they are |
| data-errors | **missing** | | Permanent errors and, with `-v`, the files hit. A pool can be ONLINE with them |
| layout | in | | Each device with its state, read, write and checksum errors, and its serial, linking to `/system/disk/device` |
| trim state per device | **missing** | | `zpool status -t`: untrimmed, trimming with progress, or when completed |
| slow I/Os per device | **missing** | | `zpool status -s`: a failing disk often shows here first |
| size, allocated, free, fragmentation | in | | |
| last scrub, result, progress | in | `Scrubbing` only | Add `repaired` bytes, `errors`, `next-scrub` |
| resilver progress | in | | |
| compatibility set | in | the installer sets `openzfs-2.3-linux` | |
| per-dataset used, available, quota, compression ratio | in | | Add `used-by-snapshots` and the snapshot count, which `/system/snapshot`'s space shows |
| ARC size, hit rate | in | | And the target and maximum in force |
| per-disk ESP in sync, boot entry present | in | | |
| pool guid, ashift | **missing** | | For support; the boot pool is found by guid (08-os-platform) |

### /system/disk actions

| Action | State | Built | Notes |
|---|---|---|---|
| attach new= | in | `fw-platform disk-attach` | The core runs it; progress is the resilver |
| replace old= new= | in | nothing | A new `fw-platform disk-replace`: partition, ESP, `zpool replace`, boot entry |
| detach disk= | in | nothing | E-DISK-3 for the last disk |
| scrub | in, wrong | nothing | "Start or stop": add `pause` (`zpool scrub -p`), and a resume is a start (A-1423) |
| trim | in | nothing | Add `stop` |
| sync-esp | in | the update path writes every ESP | |
| identify | in (Later) | | Needs an enclosure LED tool the image doesn't have |
| clear | **missing** | | `zpool clear`: after a cable or power fault, the counts stay until cleared, and so does `disk-pool`. SYSSTATE-8 |
| offline, online | **missing** | | Take a mirror half out before pulling it, and bring it back; `online expand=yes` grows a device. SYSSTATE-8 |
| history | **missing** | | `zpool history`: every pool and dataset command, for support. SYSSTATE-8 |
| initialize, checkpoint, split, reguid, upgrade | omit | | `initialize` is for thin storage; a checkpoint blocks device changes and boot environments already give a way back; `split` and `reguid` break the boot-by-guid rule; `upgrade` is omitted already |

### /system/disk/health, /system/disk/smart, /system/disk/device (built, A-233)

| Row | State | Built | Notes |
|---|---|---|---|
| every setting, status field and action listed | in | yes | |
| the alarms' identity | in, wrong | | `disk-temperature` carries the reading in its detail ("63 C, at or above 60 C"), and `updateAlerts` clears and raises an alarm whose detail changed. Each new reading is a clear, a raise, two audit entries and a lost `since`, and would lose an acknowledgement. A-1415 |
| `zpool status` failing | in, wrong | `pools()` returns nothing on an error | Every `disk-pool:` alarm then clears: a pool that stops answering looks healthy. A-1417 |
| `smartctl --scan-open` failing, or one disk's reading failing | in, wrong | the error goes in status `errors` only | No alarm, so nothing says SMART stopped. A-1417 |
| a disk whose reading disappears | in, wrong | its alarms clear with it | A failing disk that drops off the bus loses its `disk-smart-failed`. A-1417 keeps them, marked "not read since" |
| schedules "in the box's time zone" | in, wrong | `time.Local`, which Go reads once at start | A zone change wouldn't reach them until a restart. A-1421 |
| `zpool status` and `smartctl` with no time limit | **missing** | the reconcile pass's context | A suspended pool can block `zpool` for good. Each call gets a limit (10 s for status, 60 s for a SMART reading) and an alarm when it's hit |
| conveyance test, `-l devstat`, `-l scttemphist` | **missing** (Later) | | More wear and temperature history on ATA; the MVP rows already cover the alarms |
| `device-type`, `ignore-attributes` | in (Later) | | |
| write cache, APM, standby timer (`smartctl -s`) | omit | | A pool disk must not spin down, and the drive's own defaults are right for the rest. A drive that misbehaves is replaced, not tuned |
| `smartd`, drive database updates | omit | | A-233: the core reads; the database moves with the image |

### /system/snapshot

| Row | State | Built | Notes |
|---|---|---|---|
| name, dataset, comment as settings | in, wrong | nothing | Snapshots aren't config: a config rollback, a backup restore or HA replication would add or remove rows for snapshots that do or don't exist. A-1419: the snapshots are a view with actions, and the schedule is `/system/snapshot/settings` |
| dataset values | in, wrong | | `config, state, log, addon, all`. Missing `metrics` and `container:<name>`; `addon` needs a name; `all` must say which. A-1419 |
| hourly-keep, daily-keep | in | | |
| weekly-keep | in (Later), wrong tier | | As cheap as daily. A-1423: MVP, default 0 |
| monthly-keep | **missing** | | A-1423: MVP, default 0 |
| include-state | in | | |
| created, used, referenced | in | | |
| written | **missing** | | What changed since the previous snapshot: the cost of keeping it |
| origin | in, wrong | | `manual, schedule, update`, missing `addon` (the addon host's `pre-<version>`) and `container` |
| commit revision at the time | in | | |
| boot-environment | **missing** | | Config is per boot environment (`config-<be>`), and promotion on a BE's removal moves snapshots between them (`bootenv.Remove`). Each row says whose config it is |
| holds, clones | **missing** | | Why it can't be removed |
| comment | in, wrong | | A setting with `Live? yes`; it's a ZFS user property set by an action |
| add | in | | One `zfs snapshot` with every name, atomic across the datasets |
| remove | in | | Refused for a held snapshot or one with clones (E-SNAP-2) |
| restore | in, wrong | | "Other datasets need the owning service stopped, and that's handled": rolling back the state dataset would lower the security floor (A-810), the index anti-rollback (A-1351), the TOTP last-step counters, the lockout counters and the operator keys; rolling back the log destroys evidence. A-1420 |
| browse | in (Later) | | |
| clone-to-boot-environment | in, wrong | | It's the boot menu's own tool on a boot environment's snapshots, not an API action, and the BE it makes has no `config-<be>`: `fw-mounts` then raises "/config is not mounted". A-1419: removed from the object; the menu keeps it, and the docs say what it gives |
| hold, release | **missing** | | Keep a snapshot past retention, as mature platforms' snapshot lock. `zfs hold` with the tag `flintwall-keep` |
| comment text= | **missing** | | The action for `comment` |
| replication by send and receive, BE snapshots on a schedule | omit (in) | | |
| bookmarks, `snapshot_limit` | omit | | No incremental send; the retention counts bound the number |

### /system/health

| Row | State | Built | Notes |
|---|---|---|---|
| severity, cause, since, object, link | in, wrong | `Alarm{Kind, Time, Detail, Subsystem}` | No severity (A-1397 adds the field for updates), no object, and `Time` is reset whenever a detail changes. A-1415, A-1416 |
| id, source, acknowledged, last-changed | **missing** | | |
| counts by severity, highest | **missing** | the CLI's login line counts alarms | The top bar's number (10-observability) and the login summary |
| acknowledge | in | | "Mute until the state changes", undefined. A-1418 |
| unacknowledge | **missing** | | |
| support-bundle | in, wrong | | 10-observability calls it `/system/support-bundle`; its contents, permission and delivery are undefined. Not a decision here: SYSSTATE-6 |
| history | **missing** | the audit log has `alarm.raised` and `alarm.cleared` | Mature platforms show what happened while nobody watched. A view over the audit entries, with severity and who acknowledged |
| settings | **missing** | | `sensor-interval`, `memory-warn` and the sensor thresholds have nowhere to live. SYSSTATE-8 |
| board and CPU temperature | **missing** | `/system/resource temperatures` lists hwmon's `temp*_input` | 10-observability names temperature as a health source; only disks alarm. Thresholds: SYSSTATE-5 |
| fans, voltages, intrusion | **missing** | | hwmon's `fan*_alarm`, `in*_alarm`, `intrusion*_alarm`, where a driver gives them |
| thermal zones and throttling | **missing** | | Trip points, and the CPU's `thermal_throttle` counts rising |
| ECC memory errors | **missing** | | EDAC `ce_count` rising (warning), `ue_count` (error). No EDAC driver is in `modules.allow` (SYSSTATE-3) |
| memory pressure, OOM kills | **missing** | | `MemAvailable` below `memory-warn`, `/proc/vmstat oom_kill` rising, with the process from the kernel's log |
| standing drift | **missing** | `/system/drift` lists it; `reconcile` alarms a failed pass only | A difference the reconciler can't restore for 10 minutes is an alarm |
| a source that can't be read | **missing** | | A-1417 |
| alarms reaching the log | **missing** | `raiseAlarm` writes the audit log; some paths log, some don't | A-1415: one log line per raise, clear and severity change, topic `alarm`, so log actions and remote syslog carry them |
| notification by mail | **missing** from the catalogue | A-325 decided `/system/notification`; neither the catalogue nor `gaps.go` has it | SYSSTATE-7 |
| SNMP trap on an alarm | **missing** | `/system/snmp traps` has link-up-down and auth-failure | SYSSTATE-7 |
| peer's alarms on an HA pair | **missing** | each box shows its own | SYSSTATE-9 |
| severity remapping per kind | omit (Later) | | Acknowledgement and notification routing cover most of it |

### /system/clock

| Row | State | Built | Notes |
|---|---|---|---|
| time-zone-name | in, wrong | nothing; the image has no `/etc/localtime`, and `/` is read-only | The backend can't be "an `/etc/localtime` link" on a read-only root without a link to somewhere writable, and "running daemons may keep the old offset" is musl's caching (it re-reads only when `TZ` changes, from its source, unverified on 1.2.5). A-1421 |
| time, date, gmt-offset, dst-active | in | | |
| synced | in, wrong | | "From `/system/ntp/client`": chrony's view. The kernel's own is `adjtimex`'s `STA_UNSYNC`, which is what every other process sees. Both, A-1421's status |
| rtc-present | in (Later), wrong tier | | Cheap, and it decides whether a box starts with a sane clock: MVP |
| rtc-time, rtc-offset, rtc-battery | **missing** | | The RTC's own time, how far from the system clock, and `batt_status` where the driver reports it (`rtc_cmos` does, unverified) |
| kernel-sync, max-error, est-error, tai-offset | **missing** | | `adjtimex`: the kernel's truth about the clock |
| clock-source | **missing** | | `/sys/devices/system/clocksource/clocksource0/current_clocksource`: a TSC marked unstable falls back to HPET or worse, and drifts |
| time-source-at-boot | **missing** | | RTC, the clock floor (A-1422), or none: why the clock was what it was before NTP |
| tzdata, leap-list-expires | **missing** | | The zone database's version, and when `leap-seconds.list` expires: an old image's list goes stale |
| next-transition | **missing** | | The zone's next offset change, which A-117's time rules and the schedules move at |
| set | in, wrong | | `clock_settime` while chronyd runs is undone or fought by chronyd, and nothing says which. SYSSTATE-4 |
| sync-rtc | **missing** | | Write the system time to the RTC now, for a box with no NTP (with NTP, `rtcsync` does it) |
| time-zone autodetect, manual offsets | omit (in) | | |
| RTC in local time | omit | | The kernel's `hctosys` reads the RTC as UTC, and `rtcsync` writes UTC. A box whose RTC was in local time shows it in `rtc-offset` and is corrected by the first sync |

### NTP, where the clock leans on it (built, A-232)

| Row | State | Notes |
|---|---|---|
| everything in `/system/ntp/*` | in | Audited at M7. `source-address`, `acquisition-device`, `dscp`, `hwtimestamp`, `client-log-limit` are Later there |
| an alarm while sources exist but the clock isn't synchronised | **missing** | `ntp-no-source`, `ntp-not-running` and `ntp-nts-waiting` exist; a box whose sources are all unreachable for a day says nothing. `clock-unsynced`, below |
| an alarm on a step | **missing** | `clock-steps` is status only. A step of more than `makestep-threshold` after the first sync is a `clock-stepped` warning |
| a clock floor at boot | **missing** | A box with no RTC, or a dead battery, starts in 1970 or 2000, before every certificate's `notBefore`, so NTS, DNSSEC, the update index and ACME all fail until a plain source answers. A-1422 |
| the `manual` directive | **missing** | Needed for `chronyc settime`. SYSSTATE-4 |

### Counts

The tables have 109 rows, several naming a group. **31 are in the catalogue and right, 21 are in it but wrong (text, tier, or the code behind it), 46 are missing, and 11 are omitted with a reason.** By object: `/system/disk` 37 rows (19 in, 3 wrong, 11 missing, 4 omit), its built health objects 11 (2 in, 5 wrong, 2 missing, 2 omit), `/system/snapshot` 22 (7 in, 7 wrong, 6 missing, 2 omit), `/system/health` 20 (1 in, 2 wrong, 16 missing, 1 omit), `/system/clock` 14 (1 in, 4 wrong, 7 missing, 2 omit) and NTP 5 (1 in, 4 missing). The wrong ones that matter most are the fail-open alarms in the built disk code (a pool that stops answering, a disk that disappears) and the snapshot `restore` that would undo the security floor.

## 2. The build design

### The shape

| Piece | What | Where |
|---|---|---|
| Alarm registry | Every alarm kind (or kind prefix) with its severity rule, object path, help text and source | `internal/alarm` |
| Health subsystem | Sensors, EDAC, throttling, memory and OOM, standing drift; `/system/health*` status and actions | `internal/recon/health` |
| Clock subsystem | `/system/clock`; the zone link; RTC and `adjtimex` status; the clock alarms | `internal/recon/clock` |
| Disk subsystem | Grows `/system/disk`: the pool's settings, actions, scrub scheduler, space alarms | `internal/recon/disk` (exists) |
| Snapshot subsystem | `/system/snapshot`, `/system/snapshot/settings`, the scheduler, retention, restore | `internal/recon/snapshot` |
| `fw-platform disk-replace`, `disk-detach` | Root's disk work, as `disk-attach` is | `image/fwplatform` |
| `fw-clock` | The clock floor, early in boot | `image/overlay/usr/libexec/flintwall/fw-clock`, run by `fw-early` |
| One zone reader | The firewall's `localZone()` moved out for every user | `internal/tz` |

### Alarms (A-1415 to A-1418)

The core's `Alarm` becomes:

```text
Alarm { Kind, Detail, Severity, Object, Source, Since, Changed, Ack{User, Time, Comment, Severity}, Subsystem }
```

- **Identity is the kind** (with its suffix, as `disk-temperature:<serial>`). A new detail for a raised kind is written in place: `Detail` and `Changed` move, `Since` stays, no audit entry and no log line. A clear and a raise happen only when the kind starts or stops (A-1415). `maxAlarmsPerKind` goes: a kind is one alarm.
- **Severity** is `info`, `warning`, `error` or `critical`. A raise names it; the registry gives the default for a kind that doesn't. A severity change is audited and logged, as a raise is.
- **Registry** (A-1416): `internal/alarm` lists every kind or prefix with `Severity`, `Object` (the config or status path, with the suffix's row where there is one, for the UI's link), `Help`, and its source subsystem. A raise of a kind not in it is `error` and logs that it's unregistered. A test scans the Go source for the kinds raised (the literals and the `Kind: "x:" +` prefixes the survey in this audit used) and fails on any missing from the registry; a break check removes an entry.
- **Logging** (A-1415): each raise, clear and severity change is one log line, topic `alarm`, level from the severity (`info` notice, `warning` warning, `error` error, `critical` crit), with the kind, object and detail. So log actions and remote syslog carry alarms with no new path, and `/system/notification` (SYSSTATE-7) reads the same events.
- **Unreadable is an alarm** (A-1417): a subsystem whose backend didn't answer raises `<source>-unreadable` (`disk-zpool-unreadable`, `disk-smart-unreadable`, `health-sensor-unreadable:<sensor>`), and the engine keeps the alarms that source raised before, marked `(not read since <time>)` in the detail, rather than clearing them. An `Alerter` gains an optional `Unreadable() (bool, string)`, or returns an `Alert` with `Hold: true`; the coder picks one, and the test is the same: a `zpool` that exits 1 after a degraded reading leaves `disk-pool:zroot` raised and adds `disk-zpool-unreadable`.
- **A slow source**: the engine times each `Alerts` call; over 10 s raises `health-slow:<subsystem>`, warning.
- **Acknowledge** (A-1418): `acknowledge id=<kind> comment=<text>` mutes one alarm until it clears or its severity rises above the one acknowledged. Muted alarms stay listed with who, when and the comment, are left out of the counts, the top bar and the login summary, and are still seen by triggers and notifications' digests. `unacknowledge` undoes it. Needs `write` on `/system/health`; audited (`alarm.acknowledged`). E-HEALTH-1 for a kind that isn't raised.
- **Kept across restarts** in the alarm file, as today; the acknowledgement with it.
- **Coordination with `upd-object`.** A-1397 adds `Alarm.Severity` in that work. Whichever change merges first adds the field; the other rebases onto it. The registry's entries for `update-*` come from A-1397's table.

The registry's first contents, beyond the kinds raised today (each `error` unless listed): `failsafe`, `integrity`, `commit-log`, `secrets`, `master-key-locked` critical; `disk-smart-failed`, `disk-pool` error, critical when the pool is `FAULTED` or `SUSPENDED`; `disk-temperature`, `disk-wear`, `disk-cable`, `disk-errors-rising` warning; `ntp-no-source` warning; `certificate-expiring` warning, `certificate-expired` error; `update-*` from A-1397; `ha-split-brain` critical; `bgp-session-down` warning. The step that builds the registry lists every kind with a reason in its test file.

### /system/health

| Path | Kind | What |
|---|---|---|
| `/system/health` | view | One row per alarm: `id` (the kind), `severity`, `cause` (the detail), `since`, `changed`, `object`, `link`, `source`, `acknowledged`, `acknowledged-by`, `acknowledged-at`, `comment`. Actions `acknowledge`, `unacknowledge` |
| `/system/health/settings` | singleton | Settings below; status `count-critical`, `count-error`, `count-warning`, `count-info`, `acknowledged`, `highest`, `last-change` |
| `/system/health/history` | view | From the audit log's `alarm.*` entries: time, kind, event (raised, cleared, severity, acknowledged), severity, detail, who. `?since=`, `?kind=` |
| `/system/health/sensor` | collection, key `sensor` | One sensor's own `warn`, `crit` and `ignore`, overriding the driver's limits |
| `/system/health/sensor-reading` | view | Every sensor as read: `sensor`, `type` (temp, fan, in, power, curr, intrusion, thermal-zone), `label`, `value`, `unit`, `warn`, `crit` (and where each came from: driver, trip point, override, none), `alarm` (the driver's flag), `judged` (yes, or no when there's no limit), `reading-time` |

Settings of `/system/health/settings` (all MVP if SYSSTATE-8 agrees):

| Setting | Type | Default | Notes |
|---|---|---|---|
| sensor-interval | duration, 10s-10m | 30s | hwmon, thermal zones, EDAC, throttle counts, memory |
| memory-warn | percent, 1-50, or off | 10 | `MemAvailable` below this share of `MemTotal` for three readings in a row |
| ecc | yes, no | yes | EDAC's counts, where a driver is loaded |
| throttle | yes, no | yes | A rise in `core_throttle_count` or `package_throttle_count` between readings |
| drift-alarm-after | duration, 1m-1d, or never | 10m | A `/system/drift` entry of the core's own older than this |

**Sensor ids.** hwmon's `hwmonN` numbering changes between boots, so a sensor is `<name>/<device>/<input>`, from `hwmonN/name`, the last part of `hwmonN/device`'s link, and `temp1` or its `_label`, such as `coretemp/coretemp.0/Package id 0`. A thermal zone is `thermal/<type>`, with a numeric suffix when two share a type.

**Sensor alarms**, each by sensor id:

| Alarm | Severity | When |
|---|---|---|
| `temperature:<sensor>` | warning at `warn`, error at `crit` | `warn` is the override, else the driver's `temp*_max`, else the first `passive` or `hot` trip point; `crit` the override, else `temp*_crit`, else the `critical` trip point less 5 C, as the kernel powers off at it. No limit at all: shown, `judged=no`, no alarm (SYSSTATE-5) |
| `sensor-alarm:<sensor>` | warning | The driver's own `*_alarm` or `*_fault` is 1 (fans, voltages, intrusion) |
| `fan-stopped:<sensor>` | error | `fan*_input` is 0 with `fan*_min` above 0 |
| `cpu-throttled` | warning | A throttle count rose since the last reading; cleared after an hour with no rise |
| `ecc-corrected:<mc>` | warning | `ce_count` rose; cleared by acknowledgement and a quiet day |
| `ecc-uncorrected:<mc>` | critical | `ue_count` above 0 since boot |
| `memory-low` | warning | Below `memory-warn` |
| `oom-kill` | error | `oom_kill` rose; the detail names the process from the kernel's log line; cleared after an hour |
| `drift-standing` | warning | A drift entry older than `drift-alarm-after` |
| `health-sensor-unreadable:<sensor>` | warning | A sensor that read before returns an error (A-1417) |

### /system/clock (A-1421, A-1422)

- **The zone.** `/etc/localtime` in the image is a link to `/var/lib/flintwall/localtime` (the state dataset, as `/etc/hostname` is, A-33), which the core makes a link to `/usr/share/zoneinfo/<zone>` whenever `time-zone-name` differs, atomically (a new link renamed over the old). With no state dataset the link dangles and everything is UTC, said by the console's boot steps.
- **Daemons run in UTC.** Every daemon the core starts gets `TZ=UTC` in its environment, so their logs and files don't depend on the zone and a zone change disturbs nothing that didn't change. The zone is for people and for schedules: the CLI's and API's displayed times, SMART tests, scrubs, snapshots, A-117's time rules, `install at=`.
- **One reader.** `internal/recon/fw/zone.go`'s `localZone()` moves to `internal/tz` and every schedule uses it (disk's `time.Local` goes). The CLI's displayed times use the zone the API reports.
- **Status**: `time`, `date`, `gmt-offset`, `dst-active`, `next-transition`; `synced` (chronyd's leap status not `Not synchronised`) and `kernel-sync` (`adjtimex` without `STA_UNSYNC`), `max-error`, `est-error`, `tai-offset`; `rtc-present`, `rtc-time` (`/sys/class/rtc/rtc0/since_epoch`), `rtc-offset`, `rtc-battery` (`/proc/driver/rtc` `batt_status` where present, else empty, said as "not reported"); `clock-source`; `time-source-at-boot` (from `fw-clock`'s record); `tzdata` (the package version from the image's manifest), `leap-list-expires` (the `#@` line of `leap-seconds.list`).
- **The clock floor** (A-1422). `fw-clock`, run by `fw-early` before anything checks a certificate, reads the floor: the later of the image's build time (`SOURCE_DATE_EPOCH` in the manifest, A-1142) and `/var/lib/flintwall/clock-stamp`'s time, which the core rewrites hourly and `fw-clock stop` at shutdown. If the clock is earlier, it steps it to the floor and records `floor`, else `rtc` (or `none` with no RTC). The core raises `clock-was-behind`, warning, until the first sync. The clock is never moved backwards by it. A box with no state dataset uses the build time alone.
- **`set`** (SYSSTATE-4, recommendation): with chronyd running, `set` is refused while chrony says synchronised, E-CLOCK-2, unless `force=yes`; otherwise it's `chronyc settime`, which needs `manual` in chrony's config, so chronyd takes the time as a reference instead of fighting it. With chronyd stopped, `clock_settime`. A step backwards warns, W-CLOCK-2, that WireGuard peers refuse a handshake whose timestamp is older than the last they saw from this box until the clock passes it (the protocol's TAI64N rule, unverified in a test here), and that leases and logs see the jump. Audited with the old and new times.
- **`sync-rtc`**: writes the system time to the RTC by `ioctl(RTC_SET_TIME)` (no `hwclock` dependency), refused with no RTC, warns when the clock isn't synchronised.
- **Alarms**:

| Alarm | Severity | Raised | Cleared |
|---|---|---|---|
| `clock-unsynced` | warning, error after 24 h | Sources exist and NTP is on, and chrony isn't synchronised 15 min after chronyd started, or for 15 min after being synchronised | Synchronised |
| `clock-stepped` | warning | chrony's log has a step larger than `makestep-threshold` after the first sync | Acknowledged, or 24 h |
| `clock-was-behind` | warning | `fw-clock` stepped to the floor at boot | The first sync |
| `clock-no-rtc` | info; warning with no NTP source | No `/dev/rtc0` | An RTC or a source |
| `clock-rtc-battery` | warning | `batt_status` isn't `okay` | It is |
| `clock-rtc-drift` | warning | `rtc-offset` over 60 s while synchronised and `rtcsync` off | Within 60 s |
| `clock-leap-list-expired` | info | `leap-list-expires` passed | An image with a newer list |

- **Validation**: E-CLOCK-1, `time-zone-name` isn't in the installed `tzdata` (today's catalogue error, with a code). E-CLOCK-2, W-CLOCK-1 (`set` with NTP enabled: it will be overwritten), W-CLOCK-2.

### /system/disk

- **Object**: `/system/disk`, a singleton with the settings and status of the audit, and the actions. Pool reads use `zpool status -j --json-int` (with `-t`, `-s`, `-v` as needed), `zpool list -Hp`, `zpool get -Hp`, `zfs list -Hp -o name,used,avail,quota,compressratio,usedbysnapshots`, each with a time limit; ARC from `arcstats`.
- **Settings applied**: `zpool set autotrim=`, `autoexpand=`, `failmode=` (if SYSSTATE-1 agrees), `zfs set quota=` on the log and metrics datasets, the ARC by sysfs now and `fw-platform arc-max` for the next boot. Read back and shown; a difference is drift.
- **Scrub scheduler** (A-1423): `scrub-schedule` in SMART's forms; at the slot, `zpool scrub` unless one runs, a resilver runs, or `smart-avoid-scrub`'s long test is running (the scrub waits up to a day, then runs and logs why). The slot uses the monotonic clock between checks and the wall clock for the time, as the update scheduler does, so a clock step never runs two scrubs in a row.
- **Actions**: `attach`, `replace`, `detach` run `fw-platform` as root and return its log; `scrub action=start|pause|stop`; `trim action=start|stop`; `sync-esp`; `clear [disk=]`; `offline disk= [temporary=yes]`; `online disk= [expand=yes]`; `history` (text). Every `<disk>` is resolved by A-100's rule. One pool-changing action at a time, E-DISK-7, with the one running named.
- **Alarms**:

| Alarm | Severity | Raised | Cleared |
|---|---|---|---|
| `disk-space:<pool>` | warning at `space-warn`, error at 95% | Capacity | Below |
| `disk-quota:<dataset>` | warning at 90% of its quota, error at 98% | Log, metrics, an addon's | Below |
| `disk-scrub-overdue:<pool>` | warning | No scrub completed within twice the schedule's period (or 62 days for a monthly one) | A scrub completes |
| `disk-scrub-repaired:<pool>` | warning | The last scrub repaired bytes or found errors | Acknowledged, or a clean scrub |
| `disk-data-errors:<pool>` | error | Permanent errors | `zpool clear` and a clean scrub |
| `disk-esp:<serial>` | warning | A disk's ESP differs from the running one's, or its boot entry is missing | `sync-esp` |
| `disk-zpool-unreadable`, `disk-smart-unreadable` | error, warning | A-1417 | It answers |
| `disk-busy` | warning | A `zpool` or `smartctl` call hit its time limit | The next call returns |

- **Validation**: E-DISK-3 detach of the last disk; E-DISK-4 a new disk smaller than the pool's device; E-DISK-5 attach over a filesystem without `force=yes`, listing it; E-DISK-6 a disk name that isn't one disk (A-100); E-DISK-7 another pool action running; W-DISK-2 a quota below what the dataset uses.

### /system/snapshot (A-1419, A-1420)

- **Paths**: `/system/snapshot` is a view, one row per snapshot of `zroot/data` datasets (`config-*`, `state`, `log`, `metrics`, `addon/*`, `container/*`; never `ip-database`, which has none by design, nor `update`), with actions; `/system/snapshot/settings` is the singleton with `hourly-keep`, `daily-keep`, `weekly-keep`, `monthly-keep`, `include-state`.
- **Row fields**: `name` (`<dataset label>@<snap>`), `dataset` (`config`, `state`, `log`, `metrics`, `addon:<name>`, `container:<name>`), `boot-environment` (for `config`), `created`, `used`, `referenced`, `written`, `origin` (`manual`, `schedule`, `update`, `addon`, `container`, `other`), `revision`, `comment`, `holds`, `clones`, `by`.
- **Names**: scheduled ones are `fw-<hourly|daily|weekly|monthly>-<UTC YYYYMMDDTHHMMZ>`, manual ones the operator's (E-SNAP-1 for `@`, `/`, a leading `fw-`, `update-` or `pre-`, or over 64 characters). User properties `org.flintwall:origin`, `:by`, `:revision`, `:comment`. A snapshot with none of them is `other`, shown, never removed by retention.
- **Taking**: `add dataset=<list or all> [name=] [comment=]` is one `zfs snapshot` with every name, which ZFS takes atomically (`zfs-snapshot(8)`). `all` is config, state, log, metrics and every addon and container dataset. The config snapshot is the running boot environment's `config-<be>`.
- **Schedule**: hourly at :00 UTC, daily at 00:00 in the box's zone, weekly on Sunday's, monthly on the 1st's, each one snapshot taken under the longest period it serves (one per slot; the daily is also the hourly of that hour). Config, and state with `include-state`. Retention destroys the oldest of each period past its keep, only `fw-` snapshots of this box's schedule, never one with a hold or clones. A failure raises `snapshot-failed`, warning, cleared by the next success.
- **Holds**: the update path's `@update-<be>` snapshots get the hold `flintwall-update` when made (a small change to `bootenv.CloneConfig`, coordinated with `upd-be`), so neither retention nor `remove` nor a stray `zfs destroy` takes them; `bootenv.Remove` releases it before destroying, as it already decides when they go. `hold name=` adds `flintwall-keep`, `release name=` removes it.
- **Remove**: refused for a held snapshot or one with clones, E-SNAP-2, naming the boot environment that depends on it.
- **Restore** (A-1420):
  - `config`: never a `zfs rollback`. The snapshot's config tree at its last applied revision is read from `/config/.zfs/snapshot/<snap>/` (or the other BE's dataset's), migrated forward if its schema is older, refused if newer (E-SNAP-4, as A-1404), and becomes a candidate with the normal preview and diff. Committing it needs `commit` and `rollback`. Secrets: a reference whose value is gone from today's store is taken from the snapshot's store, decrypted with the master key; a reference that can't be read is listed and the commit refused (E-SNAP-5) rather than committed half. A change to users, passwords, keys or tokens needs `ack=auth`, as A-347's activation does (W-SNAP-1). On an HA pair it is a commit like any other: on the config primary only.
  - `addon:<name>`, `container:<name>`: the addon or container is stopped, `zfs rollback` run, and started. Refused (E-SNAP-3) when newer snapshots exist, unless `ack=destroy-newer`, listing them, as a rollback destroys them; and refused when the snapshot's recorded version differs from the installed one (the addon host's own `pre-<version>` rollback is the way across a version).
  - `state`, `log`, `metrics`: refused, E-SNAP-3, with the reason: the state dataset holds the security floor (A-810), the index's anti-rollback record (A-1351), TOTP's last steps, lockout counters and operator keys, all of which must never go back; logs are evidence; metrics gain nothing. Their snapshots are still taken and kept, for support and for `browse` (Later).
- **The boot menu's clone.** Not an action here. The docs say the menu can clone a boot environment's snapshot, and that the result has no config dataset and boots with `/config` unmounted and its alarm; `/system/update/boot-environment` is the way to another version.

### HA

| Path | Scope | Why |
|---|---|---|
| `/system/disk`, `/system/snapshot/settings`, `/system/health/settings`, `/system/health/sensor` | Node | Each box's own hardware and pool |
| `/system/snapshot`, `/system/health`, `/system/health/history`, `/system/health/sensor-reading` | Never | Views |
| `/system/clock` | Shared | A pair agrees on its zone, as schedules and time rules run on both; `set` and `sync-rtc` are actions, each box's own |

- A config restore on the standby (config-role secondary) is refused like any commit there; the primary's restore replicates.
- Each box's alarms are its own. The peer's summary (SYSSTATE-9) would come in the heartbeat: its highest severity and counts, shown in `/system/health/settings` status as `peer`, and a `ha-peer-health` alarm when the peer has an `error` or `critical` this box can't see otherwise.
- W-HA-5 (no NTP on a pair) stays; `clock-unsynced` on either box adds to it.

### Update boot environments

- A snapshot is a point in one dataset; a boot environment is a whole OS version with its own config clone. The update path makes `@update-<be>` on the running config and state before cloning; those are held (above) and listed with `origin=update` and the boot environment they belong to.
- After an update the running config is the new BE's `config-<be>`; snapshots of the old one stay with it and are listed with its name. Removing a BE (`bootenv.Remove`) promotes clones and moves older snapshots to the promoted dataset; the snapshot view reads `zfs list -t snapshot` fresh, so rows follow them.
- A config restore from another BE's snapshot is the migration rule of A-1404: older migrates forward, newer is refused.
- The update's `backup-before` (A-1406) is a remote backup, not a snapshot, as a snapshot dies with the pool.

### Error and warning codes

New, each with a test that triggers it and a near-miss that doesn't: E-CLOCK-1, E-CLOCK-2, W-CLOCK-1, W-CLOCK-2; E-DISK-3 to E-DISK-7, W-DISK-2; E-SNAP-1 to E-SNAP-5, W-SNAP-1; E-HEALTH-1 (acknowledge of an alarm not raised), E-HEALTH-2 (a sensor override whose `warn` isn't below its `crit`), E-HEALTH-3 (`support-bundle` without read on every path, if SYSSTATE-6 agrees).

### Failure modes

| Failure | What happens | Seen as |
|---|---|---|
| `zpool` hangs on a suspended pool | The call is cut at 10 s; earlier pool alarms kept | `disk-busy`, `disk-zpool-unreadable` |
| `smartctl` missing or failing | Readings kept, marked old | `disk-smart-unreadable` |
| A disk drops off the bus | Its alarms kept, "not read since"; the pool shows the device `REMOVED` | `disk-pool`, the kept alarms |
| A sensor driver unloads or a read fails | The sensor's alarms kept | `health-sensor-unreadable` |
| The RTC battery is dead | `fw-clock` steps to the floor | `clock-was-behind`, `clock-rtc-battery` where reported |
| No source reachable for a day | Clock free-runs | `clock-unsynced` warning, then error |
| A zone change | Link replaced; schedules and time rules move at once; daemons untouched | `/system/clock` status, the commit |
| The pool above 95% | Scheduled snapshots still taken (they cost only what changes) | `disk-space` error |
| A scheduled snapshot fails | Retried at the next slot | `snapshot-failed` |
| A config restore whose secret is gone everywhere | Refused before the candidate | E-SNAP-5 |
| The core restarts with alarms raised and acknowledged | Both kept in the alarm file | `/system/health` |
| An alarm kind nobody registered | Raised as `error`, logged | The registry test fails in CI first |

### The test plan

**Unit, on any OS** (each fails with its part removed; break checks in `test/lab/mutations/sysstate.pl`):

- Alarms: a detail change keeps `since` and writes no audit entry (control: a clear and a raise do write two); a severity rise is audited; an acknowledgement survives a detail change and ends at a severity rise and at a clear (control: an unacknowledged alarm counts); the registry scan; the log line per event at its level.
- Unreadable: the disk subsystem with a fake `zpool` that answers degraded, then exits 1: `disk-pool:zroot` stays and `disk-zpool-unreadable` appears (control: a healthy answer clears both); a fake `smartctl` whose scan fails; a disk that vanishes after a `disk-smart-failed`.
- Sensors from a fake `/sys` tree: ids stable across a renumbered `hwmonN`; limits from the driver, the trip points, the override, and none (`judged=no`, no alarm); `fan-stopped`; throttle and EDAC counts rising (control: steady counts raise nothing); OOM from a fake `/proc/vmstat` and kernel line.
- Clock: the floor's decision table (clock before the build time, before the stamp, after both: unchanged; never backwards); the zone reader after the link changes, within ten seconds, with no restart; `adjtimex` and RTC status from fakes; `set` against a fake chronyc (refused when synchronised, `settime` otherwise, `clock_settime` with chronyd stopped).
- Disk: scrub slots from the schedule in a zone with a DST change; the scrub waiting on a long test; one pool action at a time; each validation code.
- Snapshot: names and the reserved prefixes; retention over a year of fake slots keeps exactly the counts and never a held, cloned, `other` or manual one; restore's dataset rules; a config restore's candidate equals the snapshot's tree (control: the running tree differs); E-SNAP-4 with a newer schema (`schematest`, as A-1398's tests).

**OS tests, on the OS-test VMs** (real ZFS, real image):

- **T-DISK-1** (new): two virtual disks, a mirror. `offline` one: pool `DEGRADED`, `disk-pool` raised with the device named; `online`: resilver, cleared. Overwrite part of one half outside ZFS, scrub: `disk-scrub-repaired` raised, read from `zpool status -j` beside it; `clear`, a clean scrub: cleared. `detach` of the last disk refused (E-DISK-3). Control: a scrub of an untouched mirror raises nothing.
- **T-DISK-2** (new): `replace` with a third virtual disk; the new disk's ESP and boot entry read back with `efibootmgr`; `sync-esp` after changing one ESP; `disk-esp` raised and cleared. The VM booted from the new disk alone.
- **T-DISK-3** (new): fill a test dataset past `space-warn` and 95%: the alarms at each level, read against `zpool list -Hp`'s capacity computed by the test; below: cleared. The log quota near full raises `disk-quota`.
- **T-DISK-4** (new, SYSSTATE-1): pull the only disk of a single-disk VM (detach it in the hypervisor): with the chosen `failmode`, forwarding through the VM goes on, on IPv4 and IPv6 (a host and server each side), the core raises or is seen hung, and the console says what it can. Recorded as found.
- **T-SNAP-1** (new): the schedule with a test clock speed-up flag: hourly and daily slots over 50 simulated hours keep exactly `hourly-keep`; a held one survives retention; an update's `@update-<be>` (from a `fw-update install` on the VM) is held, listed with `origin=update`, and `remove` is refused (E-SNAP-2). Control: a manual snapshot removes.
- **T-SNAP-2** (new): a config restore: commit A, snapshot, commit B, restore: the candidate's diff is exactly B undone, read with `/diff`; a user removed in B needs `ack=auth`. `restore` of `state` refused, and `security-floor` and `index-state.json` unchanged, read from the files. Control: `config` restore commits.
- **T-SNAP-3** (new): an addon's dataset restore with the addon stopped and started, and refused with newer snapshots until `ack=destroy-newer`.
- **T-CLOCK-1** (new): the VM with its RTC set to 2001 (Proxmox `-rtc base=`) and no NTP reachable: `time-source-at-boot=floor`, the clock at or after the build time, `clock-was-behind` raised. Then a source reachable: synchronised, the alarm cleared, `rtc-offset` small after `sync-rtc`. Control: an RTC at the right time gives `time-source-at-boot=rtc` and no alarm.
- **T-CLOCK-2** (new): `time-zone-name=Europe/London` then `America/New_York`: `/etc/localtime` resolves to each, a SMART schedule's `next-short-test` moves, A-117's time rules reload (T-MATCH-1's time case re-run), and chronyd, unbound and Kea keep their pids (don't disturb), with their log times in UTC.

**Lab, on a net VM** (namespaces, the real core; IPv4 and IPv6 in every case):

- **T-CLOCK-3** (new, network-facing): chrony upstreams as in T-NTP-1, one on IPv4 only and one on IPv6 only. Each alone: `synced` and `kernel-sync` read `yes`, with `synced-server` the one up. Both cut (routes removed on each family): `clock-unsynced` after the shortened threshold (a test flag), with the sources' state in the detail. An NTS source on IPv6 with a certificate from the box CA: synchronised and authenticated, read from `nts-state`. Control: with the routes back, cleared. The box keeps serving its LAN (a client in a namespace on each family reads the box's time with an NTP query written by hand, and the box's chrony `serverstats` counts it), unchanged by a zone change in between.
- **T-HEALTH-1** (new, network-facing): a log rule forwarding topic `alarm` to a syslog receiver at a `2001:db8::` address and another at a `192.0.2.0/24` one; raising and clearing a test alarm (a fake sensor tree through the daemon's `--sys` flag) sends one line each to both, with the severity's level. Control: a rule without topic `alarm` receives nothing; an acknowledgement sends one `alarm.acknowledged` line.
- **T-HEALTH-2** (new): `/rest/system/health` over the API on the management address of each family, as a `read` user (listed) and acknowledging as `read` (refused) and `full` (done, audited). The support bundle, if SYSSTATE-6 agrees, fetched over each family; control: a user without read on every path refused (E-HEALTH-3); the bundle searched for every secret value, the connection log and the IP database's content: zero hits (T-ALIAS-5's search).

**Real hardware** (the reference box, added to the roadmap's "needs real hardware" list): hwmon sensors and their limits as the board's drivers give them, the CPU's throttle counts, EDAC on ECC memory if the board has it, the RTC's `batt_status`, SMART on its real disks (T-SMART-1's remainder).

## 3. Build steps

Each is one change, with its own feature tests. Each removes its rows from `gaps.go` (row-level keys `"/system/disk <row>"` let an object enter the schema with its unbuilt rows listed).

| Step | Name | Builds | Tests | Depends on |
|---|---|---|---|---|
| 1 | `sys-alarm` | `internal/alarm` registry; `Alarm` with severity (coordinated with `upd-object`), object, source, since, changed, ack; identity by kind, detail in place (A-1415); unreadable holds (A-1417) and the disk subsystem's three fail-open fixes; `health-slow`; the `alarm` log topic; `/system/health` view, `acknowledge`, `unacknowledge` (A-1418), `/system/health/history`, the counts; the CLI's login line from the counts | Unit; T-HEALTH-1, T-HEALTH-2 (without the bundle); break checks | none |
| 2 | `sys-clock` | `/system/clock` with A-1421's zone link (image change), `TZ=UTC` for daemons, `internal/tz`; status; `set` as SYSSTATE-4 answers, `sync-rtc`; `fw-clock` and the stamp (A-1422); the clock alarms | Unit; T-CLOCK-1, -2 (OS), T-CLOCK-3 (net) | 1 |
| 3 | `sys-disk` | `/system/disk`: settings applied, status, scrub scheduler (A-1423), actions with `fw-platform disk-replace` and `disk-detach`, the pool and space alarms, time limits | Unit; T-DISK-1 to -4 | 1 |
| 4 | `sys-snapshot` | `/system/snapshot` and its settings (A-1419), the scheduler and retention (A-1423), holds (with the `bootenv` hold, coordinated with `upd-be`), restore (A-1420) | Unit; T-SNAP-1 to -3 | 1; `upd-be` for the hold, or a follow-up |
| 5 | `sys-sensors` | `internal/recon/health`: sensors, thermal zones, throttle, EDAC, memory, OOM, standing drift; `/system/health/settings`, `/system/health/sensor`, `/system/health/sensor-reading`; `modules.allow` as SYSSTATE-3 answers | Unit with fake trees; OS: the VM's own (few) sensors read as listed; real hardware later | 1 |
| 6 | `sys-bundle` | The support bundle as SYSSTATE-6 answers | Unit (contents list, exclusions); T-HEALTH-2's bundle half | 1, then whatever of 2 to 5 is merged |
| 7 | `sys-ha` | Scope entries land with each step; this step only if SYSSTATE-9 says yes: the peer's summary in the heartbeat, `ha-peer-health` | Unit with a fake peer; the HA lab's pair | 1 |

Steps 2 to 5 can run in parallel after 1 (one net VM each; 3 and 4 share the OS-test VMs, so they run one after the other there). When 5 is merged, `gaps.go` has no entries for these four objects.

## 4. Open questions

The ids are SYSSTATE-1 to SYSSTATE-9.

1. **SYSSTATE-1, the pool's `failmode`.** `wait` (ZFS's default) blocks every process that touches a pool that lost its only disk; forwarding goes on, but the core, logins and the CLI hang until the disk comes back. `continue` returns errors to new writes, so the core can still raise alarms and answer from memory. **Recommendation:** expose `failmode` (`wait`, `continue`), default `continue`, measured first by T-DISK-4 on both settings.
2. **SYSSTATE-2, ZFS's fault agents.** Without `zed` running, nothing faults a disk that keeps returning I/O or checksum errors (the diagnosis and retire agents live in `zed`), so a flaky mirror half stays in use; `disk-pool` still alarms. **Recommendation:** run `zed` with no zedlets (agents only, the core keeps following `zpool events -f`), and measure on the OS-test mirror that a half with injected errors goes `FAULTED`; the alternative is the core faulting it itself with `zpool offline -f`, on a threshold of its own.
3. **SYSSTATE-3, sensor and EDAC drivers.** `modules.allow` has `coretemp` only: no `k10temp` for AMD CPUs (the image ships `amd-ucode`), no Super I/O drivers (`nct6775`, `it87`) for fans and voltages, no EDAC drivers. Module sealing makes each one a choice. **Recommendation:** add `k10temp`, `nct6775`, `it87` and the EDAC drivers for the CPU families the hardware guide lists (`ie31200_edac`, `igen6_edac`, `amd64_edac`, `skx_edac`), loaded before the lock only when the hardware matches, through A-1402's map.
4. **SYSSTATE-4, `set` with NTP running.** `clock_settime` while chronyd runs is fought or undone. **Recommendation:** refuse while chrony is synchronised unless `force=yes` (E-CLOCK-2); otherwise `chronyc settime` with `manual` in chrony's config, so chrony takes it as a reference; `clock_settime` only with chronyd stopped.
5. **SYSSTATE-5, sensors with no limit.** Many board sensors have no `_max` or `_crit`, and some read nonsense. **Recommendation:** alarm only on a limit from the driver, a trip point or an override; a sensor with none is shown with `judged=no`; per-sensor `ignore` for a bogus one. Rejected: a fixed default such as 90 C, which is wrong for half the sensors on a board.
6. **SYSSTATE-6, the support bundle.** 10-observability names `/system/support-bundle`, the catalogue an action on `/system/health`; contents, permission and delivery aren't defined. **Recommendation:** an action `support-bundle` on `/system/health`, streamed to the caller as a `tar.zst` (CLI over SSH to stdout like `/export`, API as a download), needing read on every path (E-HEALTH-3); with the config (secrets as references only), every object's status, alarms and history, the last 7 days of logs except the connection log, the audit log, `dmesg`, `zpool status -v` and `history`, `smartctl -x` per disk, chrony's tracking and sources, `nft list ruleset`, `ip addr`, `ip route` and `ip rule` on both families, the versions; never secrets, password hashes, TOTP or keys, the connection log, or the IP database. Address redaction Later. 10-observability's line changes to the action.
7. **SYSSTATE-7, notifications.** A-325 made `/system/notification` (mail by severity and source, with a digest) MVP, and it's in neither the catalogue nor `gaps.go`, so A-1362's list misses it. SNMP has no trap for an alarm. **Recommendation:** add `/system/notification` to the catalogue and to batch M, built after step 1 of this design (it reads the registry's severity and source); and add `alarm` to `/system/snmp traps`, sending a trap per raise and clear with the kind, severity and detail, MVP.
8. **SYSSTATE-8, the catalogue additions.** **Recommendation**, all MVP: `/system/disk` settings `failmode` (SYSSTATE-1), `autoexpand` (default `yes`); status `status`, `action`, `data-errors`, per-device trim and slow I/Os, scrub `repaired`, `errors` and `next-scrub`, `used-by-snapshots`, pool guid and ashift; actions `clear`, `offline`, `online`, `history`, trim `stop`. `/system/snapshot`: `written`, `boot-environment`, `holds`, `clones`, origins `addon` and `container`; actions `hold`, `release`, `comment`. `/system/health`: the settings singleton, the history view, the sensor objects, acknowledge's fields, `unacknowledge`, and the alarm kinds listed in this design. `/system/clock`: `rtc-present` (now MVP), `rtc-time`, `rtc-offset`, `rtc-battery`, `kernel-sync`, `max-error`, `est-error`, `tai-offset`, `clock-source`, `time-source-at-boot`, `tzdata`, `leap-list-expires`, `next-transition`; action `sync-rtc`. Later: `trim-schedule`, the conveyance test, `-l devstat`, `-l scttemphist`. Omitted, with this audit's reasons: `autoreplace`, hot spares, `initialize`, `checkpoint`, `split`, `reguid`, per-dataset tuning, scan tuning, drive power and cache settings, bookmarks, `snapshot_limit`, restoring the state, log or metrics datasets, an RTC in local time, a per-kind severity remap.
9. **SYSSTATE-9, the peer's health on a pair.** Each box shows its own alarms; an operator on the active may not see that the standby's disk is failing. **Recommendation:** yes, as step 7: the heartbeat carries the highest severity and counts, `/system/health/settings` shows `peer`, and `ha-peer-health` raises on the other box when the peer has an `error` or `critical`.

## Also found

- `/system/notification` (A-325, MVP) is missing from the catalogue and `gaps.go` (SYSSTATE-7).
- The DHCP server's time zone options (v4 100 and 101, v6 41 and 42) could default from `time-zone-name`, as mature platforms offer; a small addition for the DHCP area, not for this one.
- Standing drift has no alarm today; `drift-standing` here closes it.
- 10-observability's list of health sources names "degraded addons" and "WAN down"; this audit's grep of alarm kinds found none for an addon's health or a WAN lease or session going down (route checks have `all-checks-down`). Left for the areas that own them; the registry's test will list them as kinds nobody raises.
