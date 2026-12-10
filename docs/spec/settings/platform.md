# Platform settings

Disks, snapshots, updates, addons and box-wide settings. These objects are Flintwall's own, so most have no usual name on other platforms. Format and column meanings are in [README.md](README.md). Design is in [08-os-platform.md](../08-os-platform.md), [09-updates.md](../09-updates.md) and [07-addons.md](../07-addons.md).

## /system/disk

The ZFS pool and its disks. Disk health, from SMART and the pool's own event stream, is `/system/disk/health`, `/system/disk/smart` and `/system/disk/device` below (A-233).

**Backend:** `zpool`, `zfs`, `efibootmgr`, `sgdisk`, and BusyBox's `mkfs.vfat`.

### Settings

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| scrub-schedule | schedule | first-sat 03:00 | - | Internal schedule, `zpool scrub` | MVP | yes | Alpine ships no scrub job. As `/system/disk/health` `smart-short-test`, in the box's time zone; waits for a SMART long test while `smart-avoid-scrub` says so, for at most a day. Was `scrub-interval`, a duration that couldn't keep a scrub off busy hours (A-1423) |
| trim-schedule | schedule | none | - | Internal schedule, `zpool trim` | MVP | yes | Trims the pool's disks at the slot, in the box's time zone, on the schedule type of `scrub-schedule`. Off by default, as `autotrim` already trims as blocks are freed; a periodic trim catches what that missed and suits drives that handle continuous trim badly. A slot while a trim already runs is skipped and logged. A pool with no disk that can trim, or a `zpool trim` that fails, raises `disk-trim-failed` and is tried again at the next slot. Switching it on does not catch up on slots that passed while it was off (A-3662). A suspended trim (the `trim` action's stop) is resumed by the next slot, and a trim that has not run for two periods of the schedule raises `disk-trim-failed`, as an overdue scrub is said (A-4053) |
| space-warn | int, 1-94 | 80 | - | Internal | MVP | yes | Percent of the pool in use. ZFS slows when nearly full: an error at 95 |
| log-quota | size, or auto | auto | - | `zfs set quota` on log dataset | MVP | yes | auto is 5% of the pool |
| metrics-quota | size | 512 MiB | - | `zfs set quota` on metrics dataset | MVP | yes | |
| arc-max | size, or auto | auto | - | `zfs.zfs_arc_max` | MVP | yes | Auto: RAM / 8, between 256 MiB and 1 GiB. A sysfs write at runtime, and a file the next boot reads (the image's own value for auto) |
| autotrim | yes, no, auto | auto | - | the pool's `autotrim` property | MVP | yes | `auto` is on for a pool of SSDs alone |
| failmode | wait, continue | continue | - | the pool's `failmode` property | MVP | yes | What a pool does when it loses every disk. `wait` blocks every process that touches it, the core included, until a disk returns. `continue` returns errors to new writes, so the core can still raise alarms (A-1498) |
| autoexpand | yes, no | yes | - | the pool's `autoexpand` property | MVP | yes | After both halves of a mirror are replaced by larger disks the pool grows by itself (A-1505) |

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | `zpool status` | - | MVP | Online, degraded, faulted or suspended |
| status | `zpool status` | - | MVP | zpool's own explanation, in its words |
| action | `zpool status` | - | MVP | zpool's suggested action, in its words |
| data-errors | `zpool status -v` | - | MVP | Permanent errors and the files hit. A pool can be online with them |
| layout | `zpool status -t -s` | - | MVP | The pool's tree as records: the pool, any mirror and each disk, with its depth, type, state, read, write and checksum errors, serial, trim state, bytes trimmed and slow I/Os (A-4660) |
| size | `zpool list` | - | MVP | Bytes |
| allocated | `zpool list` | - | MVP | Bytes |
| free | `zpool list` | - | MVP | Bytes |
| fragmentation | `zpool list` | - | MVP | Percent; left out when zpool does not know it |
| guid | `zpool get` | - | MVP | For support. The boot pool is found by its guid |
| ashift | `zpool get` | - | MVP | |
| compatibility | `zpool get compatibility` | - | MVP | |
| last-scrub | `zpool status` | - | MVP | When it finished, how it ended, the bytes it repaired and the errors it found |
| scrub-progress | `zpool status` | - | MVP | While one runs |
| next-scrub | Internal | - | MVP | When the schedule runs next, as a time |
| last-trim | `zpool status -t`, Internal | - | MVP | The newest disk's trim state and time with the bytes trimmed and errors, or the scheduled trim's failure and why when it is newer |
| next-trim | Internal | - | MVP | When the schedule runs next, as a time; left out for none |
| resilver-progress | `zpool status` | - | MVP | While one runs |
| scan | `zpool status` | - | MVP | The last or running scrub or resilver as a record: what, its state, started, ended, bytes examined of the total, percent, bytes repaired and errors (A-4660) |
| datasets | `zfs list` | - | MVP | Each dataset as a record: used, available and quota in bytes (no quota left out), compression ratio, and the space its snapshots hold (A-4660). The snapshot count is not read: it needs a listing of every snapshot, and the snapshots' own window has it |
| arc | `/proc/spl/kstat/zfs/arcstats` | - | MVP | A record: size, target and the maximum in force in bytes, the hits and misses, and the hit ratio in percent (A-4660) |
| esp | Internal, `efibootmgr` | - | MVP | Per disk, as a record: present, in step with the running boot partition, and the boot entry present. A disk the machine no longer lists says so and raises no `disk-esp` alarm: the pool's own alarm covers it. It is the last reading (at most ten minutes old), not a new one per status read: a read mounts every boot partition and hashes what is on it, under the lock updates take (A-2343) |
| esp-error | Internal | - | MVP | Why the boot partitions could not be read, when they could not |
| esp-checked | Internal | - | MVP | When the boot partitions were last read, as a time |
| busy | Internal | - | MVP | The pool action running now, if any |

### Actions

| Action | What it does | Tier |
|---|---|---|
| attach | `new`, and `existing` when the pool has more than one disk, and `force`. Partition identically, `zpool attach`, copy ESP, add boot entry. Warns before wiping | MVP |
| replace | `old`, `new`, `force`. Same, with `zpool replace`. `old` may be a disk that has died or been pulled, named as the pool shows it (A-2340), or by the serial the core read it under (`disk-missing:<serial>`), which is mapped to the pool member on that drive and refused when that member is not missing, a different drive is on its name now, or the mapping is not one member (A-2748). The new disk's boot partition is copied from the reference one, never from the disk being replaced; the old disk's boot entry and our boot menu files on its boot partition are removed once the replace has started, and said when the disk is not there to be cleaned (A-2341) | MVP |
| wipe | `partition` (`serial:<serial>:<n>`, or a kernel name when only one fixed disk is there) and `force`. Zeroes the partition's first and last megabyte and nothing else, so that an install beside another system (`beside-pool`) can use a partition that held something its probe can't name. Refused without `force` (E-DISK-8), for a partition of the pool, the boot partition or the pool's partition on any disk the pool uses, and any partition mounted or in use as swap; a removable or read-only disk is refused as for `beside-pool`. It is in the audit log, with the partition, before anything is written, and is not done if it can't be recorded. Runs `fw-platform partition-wipe` (A-2373, A-2381) | MVP |
| detach | `disk`: remove a disk from a mirror, including one that has gone from the machine, named as the pool shows it or by the serial the core read it under (A-2748). Our boot menu files and its boot entry are removed from a disk that is there (A-2340, A-2341) | MVP |
| scrub | `action` start, pause or stop. A start resumes a paused one (A-1423) | MVP |
| trim | `action` start or stop | MVP |
| check-esp | Read every disk's boot partition now and compare it with the running one, changing nothing. Reads that arrive together share one (A-2343) | MVP |
| sync-esp | Copy the running boot partition to every other disk now, and check each, and make a boot entry again for any disk that has none. Status `esp` and the `disk-esp` alarm say when one is out of step or has no boot entry | MVP |
| clear | `disk`, or the whole pool: `zpool clear`, after a cable or power fault | MVP |
| offline | `disk`, `temporary`: takes a mirror half out before it is pulled | MVP |
| online | `disk`, `expand`: brings it back, and with `expand` grows the device | MVP |
| history | Every pool and dataset command, as text, for support | MVP |
| identify | `disk`: show serial, and blink if the hardware supports it | Later |

### Validation

- Every `<disk>` here is `serial:<serial>`, as the kernel reads it, or a kernel name only when exactly one disk could be meant: for one in the pool, a pool on one disk, and for a new one, one disk outside the pool that could hold it. Otherwise it's refused, listing each disk's serial, model and size (A-100). `fw-platform disk-attach` takes the same.
- `attach` and `replace` are refused for a disk that holds anything unless `force=yes` is set, showing what is on it (A-2342): a filesystem or signature the probe in the image names, on the disk or on any partition; any partition in its partition table; a ZFS pool on any partition; and a disk the probe names nothing on whose first or last megabyte is not zeroes, as the probe knows a short list of formats and none of the volume managers or encrypted volumes, so "nothing named" is not taken for "empty". An install beside another system (`beside-pool`) is held to the same: a partition with no type the probe names is replaced only when its first and last megabyte are zeroes. The refusal says the partition can be cleared with the `wipe` action (A-2373).
- **A disk that has gone.** `replace old=` and `detach disk=` take, for a pool member the machine no longer lists, its kernel name as the pool shows it (`/dev/sdb`), or the number `zpool status` lists for a member it has no path for. Not a serial: a disk that is not there has none the kernel can read. Either is taken only when the pool lists exactly that member, and a kernel name is taken for a missing disk because nothing on the machine can be mistaken for it. `attach` is to a disk that is there. The pool's one-disk check counts a member that has gone (A-2340).
- `detach` is refused for the last disk.
- A new disk smaller than the pool's device size is refused.
- **E-DISK-3:** `detach` of the last disk.
- **E-DISK-4:** A new disk smaller than the pool's device. `E-DISK-4: {new} is smaller than {existing}: {n} against {m} bytes`
- **E-DISK-5:** `attach` or `replace` over a filesystem without `force`, listing what is on it. `E-DISK-5: {disk} holds something: {what}. force=yes overwrites it`
- **E-DISK-6:** a disk name that isn't one disk.
- **E-DISK-7:** another pool action is running, named.
- **E-DISK-8:** `wipe` without `force`.
- **W-DISK-2:** a quota set below what the dataset uses. Refused before anything is applied, as ZFS would refuse the property part way.

### Omitted

| Setting | Where it comes from | Why it is left out |
|---|---|---|
| RAIDZ layouts | ZFS | The appliance boots from a mirror or a single disk. Data is small |
| Separate log and cache devices | ZFS | No benefit for this workload |
| Dedup | ZFS | Memory cost with no benefit here |
| Native dataset encryption | ZFS | Only as an install-time option, since it needs a passphrase at boot. See [11-security.md](../11-security.md) |
| zpool upgrade | ZFS | Deliberately not exposed. It can strand older boot environments |
| autoreplace, hot spares | ZFS | Both need the fault agents' replacement logic, and a boot pool is one disk or a mirror (A-1505) |
| initialize, checkpoint, split, reguid | ZFS | `initialize` is for thin storage; a checkpoint blocks device changes and boot environments already give a way back; `split` and `reguid` break the rule that the boot pool is found by its guid |
| compression, recordsize, atime, sync per dataset | ZFS | Fixed by the image for its workload |
| Scrub and resilver tuning | ZFS module parameters | Specialist; the defaults suit a small pool |
| Drive write cache, power management, standby timer | `smartctl -s` | A pool disk must not spin down, and a drive that misbehaves is replaced, not tuned |
| Later: conveyance test, `-l devstat`, `-l scttemphist` | ZFS, smartctl | The alarms already read the wear and temperature the MVP needs |

## /system/disk/health

Disk health for the whole box: how often SMART is read and the drives tested, the thresholds, and the pools' health as the pool reports it.

**Backend:** `smartctl --json` 7.5, never `smartd`, read in standby-safe mode (`-n standby`) so a sleeping disk isn't woken for a reading. Each disk's reading is kept, so status and alarms between readings say what the last one did. The pools' health is `zpool status -j`, read at each pass, and `zpool events -f` is followed as the kernel reports them, each one logged under topic `disk` with its class, pool and device, and a pass run at once, so an alarm follows an event within a second rather than at the next pass.

**Alarms,** each naming the disk by serial, raised while it holds and cleared when it doesn't:

| Alarm | When |
|---|---|
| `disk-smart-failed:<serial>` | The drive's own health check says failed |
| `disk-nvme-warning:<serial>` | Any bit of an NVMe drive's Critical Warning, each named: spare below threshold, temperature, reliability degraded, read-only, volatile memory backup failed, persistent memory read-only |
| `disk-spare-low:<serial>` | An NVMe drive's available spare is below its own threshold |
| `disk-temperature:<serial>` | At or above `temperature-warn` |
| `disk-wear:<serial>` | Rated life used at or above `wear-warn`, from NVMe's Percentage Used or an SSD's wear attribute |
| `disk-sectors:<serial>` | Reallocated, pending or uncorrectable sectors, or NVMe media errors, above none |
| `disk-errors-rising:<serial>` | The drive's error log has grown since it was last acknowledged |
| `disk-cable:<serial>` | ATA attribute 199, UDMA CRC errors, has grown since it was last acknowledged: check the cable |
| `disk-test-failed:<serial>` | The last self-test failed |
| `disk-pool:<pool>` | A pool isn't ONLINE, or a device in it has read, write or checksum errors |
| `disk-fault-agents` | The ZFS event daemon is not running. It is started once at boot and nothing starts it again (restarting it after a flood would only refill the queue), so a disk that keeps returning errors is not faulted and a spare does not take over until a reboot starts it (A-2344) |
| `disk-esp:<disk>` | A disk's boot partition is not in step, or the firmware has no boot entry for it. A disk the machine no longer lists raises none of it |

### Settings

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| smart | yes, no | yes | - | `smartctl` readings | MVP | yes | no turns off the SMART alarms and the scheduled self-tests only. The drives are read either way, so the pool layout, the disk listing and `serial:` names (`offline`, `online`, `clear`, `replace`) always have each drive's serial, model and links, and `autotrim=auto` is decided (A-3720) |
| smart-interval | duration, 1m-24h | 1h | - | `smartctl -j -a -n standby` | MVP | yes | Reads health and attributes |
| smart-short-test | schedule: none, daily HH:MM, a weekday and HH:MM, or first- and a weekday and HH:MM | sun 03:00 | - | `smartctl -t short` | MVP | yes | Scheduled self-test, a few minutes, doesn't take the disk offline. In the box's time zone |
| smart-long-test | schedule, as `smart-short-test` | first-sun 04:00 | - | `smartctl -t long` | MVP | yes | Full surface scan, can take hours on a large disk. It runs in the background, and disk I/O is slower meanwhile |
| smart-avoid-scrub | yes, no | yes | - | Internal schedule | MVP | yes | A long test waits while a scrub runs |
| wear-warn | int, 1-100 | 80 | - | SSD wear attribute, or NVMe `Percentage Used` | MVP | yes | Percent of rated life used |
| temperature-warn | int, 30-100, or auto | auto | - | Internal | MVP | yes | `auto` is the drive's own warning threshold where it has one, else 60 for a disk that spins and 70 for one that doesn't |

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| disks | `smartctl --scan-open` | - | MVP | How many, and how many have SMART |
| last-reading | Internal | - | MVP | When the disks were last read |
| pools | `zpool status -j` | - | MVP | Each pool's state, and each device's read, write and checksum errors |
| zfs-events | `zpool events -f` | - | MVP | How many since the core started, and the last: class, pool, device, time. When the follower is not running (a start that failed, a tool that is not there), since when and why, and the `disk-events-down` alarm after a minute; it is started again every few seconds (A-4056) |
| next-short-test, next-long-test | Internal schedule | - | MVP | |

### Actions

| Action | What it does | Tier |
|---|---|---|
| read-now | Reads every disk now, as at the next interval | MVP |

### Validation

- Error E-DISK-1 (not shown: the field's type refuses first, with its own code): a schedule not in one of its forms.

## /system/disk/smart

One disk's own settings, where it differs from `/system/disk/health`, keyed by its serial so they follow the disk to another port (A-100).

**Backend:** as `/system/disk/health`. `error-recovery-time` is `smartctl -l scterc,<read>,<write>`, written when the disk is first seen, after it reappears, and when the row changes, and read back with `smartctl -l scterc`. Only ATA drives have it.

### Settings

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| disk | string, serial: and the drive's serial | required | - | `smartctl -i` serial | MVP | yes | |
| temperature-warn | int, 30-100, or auto | from `/system/disk/health` | - | Internal | MVP | yes | |
| wear-warn | int, 1-100 | from `/system/disk/health` | - | Internal | MVP | yes | |
| smart-short-test | schedule | from `/system/disk/health` | - | `smartctl -t short` | MVP | yes | |
| smart-long-test | schedule | from `/system/disk/health` | - | `smartctl -t long` | MVP | yes | |
| error-recovery-time | leave, or read and write in tenths of a second, such as 70,70 | leave | - | `smartctl -l scterc,R,W` | MVP | yes | For mirror members, so a failing sector doesn't stall the pool for minutes. ATA only |
| ignore-attributes | list of ATA attribute ids | empty | - | Internal, as smartd's `-i` and `-I` | Later | yes | For drives that misreport one |
| device-type | auto, sat, nvme, scsi, and the USB bridge types | auto | - | `smartctl -d` | Later | yes | |

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| present | `smartctl --scan-open` | - | MVP | Whether a disk of this serial is there now |
| error-recovery-time-actual | `smartctl -l scterc` | - | MVP | What the drive has |

### Validation

- Error E-DISK-2: `error-recovery-time` not `leave` or two numbers 0 to 32767.
- Error E-DISK-1 (not shown: the field's type refuses first, with its own code): a schedule not in one of its forms.
- Warning W-DISK-1: `error-recovery-time` set on a disk that isn't there, or that is an NVMe or SCSI drive. Said at commit from the last reading (nothing is said before the first one), and shown in the row's `error-recovery-time-actual` as `disk not there` or `not supported: {type} drive`. `leave` is never warned about.

## /system/disk/device

Each disk as smartctl reads it, read-only. One row per disk, by its serial.

**Backend:** the last `smartctl -j -a` of each disk, read at `smart-interval`.

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| disk | `serial_number` | - | MVP | `serial:` and the serial |
| device | `device.name` | - | MVP | Such as `/dev/nvme0` |
| type | `device.type` | - | MVP | nvme, sat, scsi |
| model, serial, firmware, size | `model_name`, `serial_number`, `firmware_version`, `user_capacity.bytes` | - | MVP | |
| rotation | `rotation_rate` | - | MVP | 0 for an SSD |
| smart-support | `smart_support` | - | MVP | Virtual disks usually have none. This shows as `not supported`, with no alarm |
| health | `smart_status.passed` | - | MVP | passed, failed, or unknown |
| temperature, temperature-warn | `temperature`, and the drive's limits | - | MVP | The threshold in use, from the drive or the setting |
| lifetime-temperature | SCT status, `ata_sct_status` | - | MVP | Lifetime minimum and maximum, where the drive keeps them |
| wear | NVMe `percentage_used`, or an SSD's wear attribute | - | MVP | Percent of rated life used |
| power-on-hours, power-cycles, unsafe-shutdowns | `power_on_time`, `power_cycle_count`, NVMe `unsafe_shutdowns` | - | MVP | |
| written | NVMe `data_units_written`, or ATA attribute 241 | - | MVP | Bytes |
| critical-warning | NVMe `critical_warning`, each bit named | - | MVP | |
| available-spare, available-spare-threshold | NVMe | - | MVP | |
| reallocated, pending, uncorrectable, media-errors, udma-crc-errors | ATA attributes 5, 197, 198, 199, NVMe `media_errors` | - | MVP | |
| error-log-count | ATA `ata_smart_error_log`, NVMe `num_err_log_entries` | - | MVP | |
| self-test, test-in-progress | the self-test log's last entry, and the drive's own status | - | MVP | |
| attributes | ATA `ata_smart_attributes.table` | - | MVP | Each: id, name, value, worst, threshold, raw, failed |
| reading-time | Internal | - | MVP | When this was read |

### Actions

| Action | What it does | Tier |
|---|---|---|
| smart-test | Start or stop a self-test now: `disk`, and `type` short, long or abort. A drive that refuses it, or a smartctl that fails (exit status bit 0, 1 or 2), is an error with smartctl's last line, not a result (A-4058) | MVP |
| smart-report | The full `smartctl -a` report of `disk`, as text | MVP |
| acknowledge-errors | For `disk`, takes the error log and UDMA CRC counts as they are now, so only a rise from here raises an alarm | MVP |
| forget | For `disk`, a drive that is not there: drops its held last reading, which lets its serial name it in a replace or detach, and any alarms raised from it, which stand while it is missing. Every drive that left the bus is kept across a restart of the core, the 64 most recent, in `lost.json` on the state dataset, whether or not an alarm stood (SYSALARM-1). Refused for a drive that is there and for one nothing is held for. Audited (SYSALARM-2, A-1815) | MVP |

## /system/console

The local consoles: serial and display, both at the same time. If the network is gone, either gets you a login and kernel messages, and the primary one the boot menu. A VM's virtual serial port works the same way.

**Backend:** the kernel command line, stored as a ZFS property that every boot environment inherits, so no rebuild is needed. ZFSBootMenu's settings, in its EFI file's own command line, which is rewritten in place on every ESP. A `getty` per console on the command line, started by a service rather than `/etc/inittab`, which is read-only. From M6 `getty -n -l` runs Flintwall's login program, which checks a name and password against the login cache, as SSH's helper does, and starts the CLI as that user. Lockouts never apply here. BusyBox `getty`'s `-L` ignores carrier, `-h` is hardware flow control, and `-i` leaves out the issue file: the login program writes the login screen itself each time it asks for a name, with the image's version, the box's name, whether the core is running, `/system/note` `login-banner`, and the prompt `<box name> login:` (A-845). The management addresses and SSH host key fingerprints are left to the CLI.

**Built at M6** (A-184): `idle-timeout`, read by the CLI; `sysrq` and `kernel-messages`, written live to `kernel.sysrq` and the first number of `kernel.printk`; and `ctrl-alt-del`, `serial-terminal` and `serial-color`, which the core writes to `/run/flintwall/console.env` (`--console-file`) for the image's wrappers: the kernel hands Ctrl-Alt-Del to init, with `kernel.ctrl-alt-del` at 0, and init's `ctrlaltdel` entry runs `flint-auth ctrl-alt-del`, which reboots or does nothing as the file says, and the getty wrapper takes `TERM` from it. The login program shows `/system/note` `login-banner` before it asks for a name. **Built on 2026-11-14** (A-845): `serial-color`, read by the boot steps and the login screen; and `kernel-messages` defaults to `err`, as the command line's `loglevel=4` does, with Flintwall's own boot steps on the consoles in place of the kernel's warnings.

**Built on 2026-11-20** (A-2430): the settings the kernel's command line and the boot menu hold, `serial`, `serial-port`, `serial-speed`, `serial-data-bits`, `serial-parity`, `serial-stop-bits`, `serial-flow-control`, `display`, `primary`, `boot-menu` and `boot-menu-timeout`. The core runs `fw-platform console-set`, which changes the OS's command line (the ZFS property) and the boot menu's line in each boot menu file on each disk, writing each file whole and renaming it into place, the fallback path's file first, and `fw-platform console-show`, which reads back what the property and every file hold. A commit writes only when what is read differs from the config. Every one of them takes effect at the next reboot and says so: the status's `reboot-pending` is yes until the box has started with the command line it holds. `TRIAL.EFI` and `PREVIOUS.EFI`, which are copies of the normal menu between trials, are written too, and a trial that is armed is left (A-2434). A box installed with other consoles keeps them: its first config has a `/system/console` row with what differs from the defaults (A-2431).

### Settings

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| serial | yes, no | yes | - | `console=ttyS0,...`, `getty` | MVP | restart | The login, and the kernel and boot messages, at the next reboot |
| serial-port | Device, such as `ttyS0`, `ttyS1`, `ttyUSB0`, `ttyACM0`: a serial device, never `tty1` and the like, which are the display | Empty keeps the serial console the kernel's command line has (what the install chose: the first built-in port found, else the first USB one, `ttyS0` if none); a port found later never moves it (A-3434, A-4052) | port | `console=`, `getty` | MVP | restart | `ports-found` lists what the hardware has. A port that is not there is taken with a warning (W-CONSOLE-6), and has no login: the boot log says the device is missing, and it is never on the boot menu's line (A-3870). `ttyUSB0` and the like are a USB serial adapter, `ttyACM0` and the like a CDC ACM device (many console cables and boards): the image always loads the USB serial core and the FTDI, PL2303, CP210x, CH341 and CDC ACM drivers before module loading is sealed, so an adapter plugged in later works too, and the login waits up to 10 s for the port. Only the login is on a USB port: the kernel has no console there (its messages, early or late, are on the display only), and the boot menu has no USB serial driver, so a USB port is left out of the boot menu's line and the menu is on the display (A-3870) |
| serial-speed | 9600, 19200, 38400, 57600, 115200 | 115200 | baud-rate | `console=ttyS0,115200n8`, `getty` | MVP | restart | |
| serial-data-bits | 7, 8 | 8 | data-bits | `n8` part of `console=`, `stty` | MVP | restart | |
| serial-parity | none, even, odd | none | parity | `n8` part of `console=`, `stty` | MVP | restart | |
| serial-stop-bits | 1, 2 | 1 | stop-bits | `flintwall.stopbits` on the command line, `stty cstopb` in the login | MVP | restart | The kernel's `console=` has no stop bits, so this is the login's: the kernel's messages and the boot menu use one (A-2432) |
| serial-flow-control | none, hardware | none | flow-control | `r` in `console=`, `getty -h` | MVP | restart | Proved on the reference box with an RTS/CTS cable (A-2581): with it on, the box sends nothing while the far end's RTS is low and finishes when it is raised; with it off the box ignores the line |
| serial-terminal | vt100, vt102, xterm | vt100 | - | `TERM` for `getty` | MVP | yes | |
| serial-color | yes, no | no | - | `SERIAL_COLOR` in the console file, read by the core's boot steps and the login program | MVP | yes | Colour on serial's boot steps and login screen, as the display has. Off is plain text, for a terminal or program that would show the codes (A-845) |
| display | yes, no | yes | - | `console=tty1`, `getty` | MVP | restart | HDMI or VGA, with a USB keyboard |
| primary | serial, display | serial, if one's enabled | - | Which `console=` comes last | MVP | restart | The boot menu appears only here, and the kernel sends some messages only here. Login and normal kernel logs appear on both |
| boot-menu | yes, no | yes | - | ZFSBootMenu `zbm.skip` | MVP | restart | The boot menu appears on the primary console. no boots the default at once, which W-CONSOLE-2 warns about (A-2433). No key brings the menu back, on the display or on serial: checked on the reference box with Escape, Enter, space and letters sent through the whole boot, and ZFSBootMenu's own code reads no key when its wait is 0 (A-2580) |
| boot-menu-timeout | int, seconds, -1-600 | 5 | - | `zbm.timeout` | MVP | restart | Boots the default if nothing is pressed. 0 boots at once. -1 waits for a key for ever, so the box does not boot until someone is at the console; the installer's answer file (`boot-menu-timeout`) and wizard take it too, and it is kept while the menu is hidden (A-3052) |
| kernel-messages | emerg, alert, crit, err, warn, notice, info | err | - | `loglevel`, `kernel.printk` | MVP | yes | What reaches the console, so it stays usable. Everything reaches the kernel's log and logd whatever it is. `err` is console level 4, the command line's `loglevel=4` (A-845) |
| idle-timeout | duration, or unlimited | 15m | - | CLI idle timer | MVP | yes | Logs out an idle console session. The CLI uses the shorter of this and the user's `inactivity-timeout`, counting input only (A-137) |
| ctrl-alt-del | reboot, ignore | reboot | - | BusyBox `init`'s `ctrlaltdel` entry | MVP | yes | The display keyboard's Ctrl-Alt-Del |
| sysrq | no, safe, all | safe | - | `kernel.sysrq` | MVP | yes | `safe` is sync, remount read-only and reboot, 176. A serial BREAK or Alt-SysRq reaches these, which matters on a console server. Alpine's default is (unverified) |

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| ports-found | `/sys/class/tty` | - | MVP | With driver and type |
| active-kernel-consoles | `/proc/consoles` | - | MVP | What's in use, which may differ from config until a reboot |
| sessions | Control plane | - | MVP | Who's logged in where |
| next-boot-consoles | `fw-platform console-show`: the OS's command line | - | MVP | The `console=` words the next boot reads, in order, the last primary, read back from the property and not from this config (A-2435) |
| next-boot-stop-bits | `console-show`: `flintwall.stopbits` | - | MVP | The login's stop bits at the next boot |
| next-boot-menu | `console-show`: each boot menu file | - | MVP | One line per file on each disk: shown or not, its wait, its consoles. An armed trial is marked |
| reboot-pending | `/proc/cmdline` against the above | - | MVP | yes when the next boot's console words or stop bits differ from this boot's, so a change is waiting for a reboot |
| boot-state | `console-show` | - | MVP | What could not be read: a disk the machine does not have, a boot partition that would not mount, no boot menu file, menus that disagree, or `console-show` failing. Empty when all was read |

### Validation

- Warning: serial and display both off. The box has no local console, so a network mistake has no way back but a boot USB. It needs acknowledging.
- The preview's detail for the console's command line and boot menu says it is from the next reboot, and the fields' impact is restart. After the commit, `reboot-pending` says a reboot is waiting.
- Error E-CONSOLE-3: a setting the kernel's command line or the boot menu holds is changed from its default on a daemon with no `fw-platform` (`--fw-platform`), which could never take effect, so it is refused and not accepted and ignored (A-31). It names the setting. (E-CONSOLE-2, which refused these settings until the image wrote them, is retired with A-2430.)
- Warning W-CONSOLE-1 is the warning above, serial and display both off.
- Warning W-CONSOLE-2: `boot-menu` is no, so the default boot environment boots at once and no other can be picked from the console.
- Warning W-CONSOLE-3: `primary` is display with the display off, so the boot menu and the kernel's own messages go to serial. The default primary, serial, with serial off is the display, and says nothing.
- Warning W-CONSOLE-4: `serial-port` is a USB port (`ttyUSB`, `ttyACM`), serial is on and the display is not the primary console. Only the login is on the port: the boot menu is on the display and takes a key from a keyboard there, whether or not `display` is on (A-3870, A-3956), and the kernel's messages are on the display if that is on and nowhere if it is off.
- Warning W-CONSOLE-5: the same with the display off, `boot-menu-timeout` -1 and the boot menu on: the menu is on the display (a monitor and a keyboard on it, though `display` is off), waits for a key for ever, and the box never boots unattended (A-3956). Only a port named in `serial-port` is told: an empty one is a USB port only when the box has no built-in port.
- Warning W-CONSOLE-6: `serial-port` names a port this box does not have (not in `ports-found`), with serial on. Raised by the running box at commit, not by the schema alone. A warning and not a refusal, because a USB adapter may be plugged in later. The OS's line keeps the name; the boot menu's line leaves it out (A-3870).
- A `serial-port` that is not a serial device is refused at the field.

### Omitted

| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Console over network | Other platforms | Management services cover this. The point here is a way in when the network is gone |

## /system/note

Text shown around login.

**Backend:** sshd's `Banner` file and the console's issue file for `login-banner`, and the CLI's login summary for `note`.

### Settings

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| login-banner | text, up to 4 KiB | none | - | sshd `Banner`, the console's issue file | MVP | yes | Shown before login, such as a legal notice. The console shows a control character in it as a visible escape (A-1273) |
| note | text, up to 4 KiB | none | note | CLI login summary | MVP | yes | An operator note shown after login |
| show-at-login | yes, no | yes | show-at-login | CLI login summary | MVP | yes | |

### Status (read-only)
Nothing to show: the note is its own text.


## /system/resource

What the box is and how it's doing, in one place. Status only. The login summary and the CLI's rescue set read it.

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| uptime | `/proc/uptime` | uptime | MVP | |
| version | the image | version | MVP | |
| kernel | `uname` | - | MVP | |
| cpu-count, cpu-load | `/proc/stat`, `/proc/loadavg` | cpu-count, cpu-load | MVP | |
| cpu-usage, cpu-core-usage | `/proc/stat` | cpu-usage | MVP | Busy share (everything but idle and iowait) of the ticks since the last read, in total and per processor, to one decimal. Worked out on the read, no timer; reads less than a second apart get the same answer; the first read covers the time since boot; a counter that goes backwards starts again from zero |
| memory-total, memory-free | `/proc/meminfo` | total-memory, free-memory | MVP | `MemAvailable` as free |
| storage | `/system/disk` | - | MVP | Pool size, free and health |
| temperatures | hwmon | - | MVP | What sensors there are |
| core-state | `core-state` | - | MVP | What it reads from the kernel, if anything's wrong (A-99) |

## /system/cpu

The processor's speed policy on real hardware: which governor runs, how low and how high the clock may go, and, where the driver has one, the energy preference. A router wakes in short bursts, so a clock parked at its lowest and a deep idle state add delay at low load. One setting applies to every core, as one box has one policy (A-2732).

**Backend:** the kernel's cpufreq files under `/sys/devices/system/cpu/cpu*/cpufreq/`, written for every core and read back. Runtime only: the core writes them again at start and at each commit, so a reboot never leaves the box on the kernel's default while the config says otherwise. A box with no cpufreq, such as a VM, has none of these files and says so.

**Measured on the reference box (2026-11-21, A-2732):** `intel_pstate` in active mode offers only `performance` and `powersave`, and its range is 400 to 2400 MHz. A write the kernel can't honour still succeeds and is changed silently: a minimum above the hardware's maximum is cut to the maximum, and a maximum written below the minimum drags the minimum down with it. Only a value that is not a number is refused. The kernel also takes up to about 3 ms to show a write on every core, and a governor change puts the energy preference back to the driver's default. So the core checks the range before it writes, writes the two limits in the order that never crosses them, writes the energy preference after the governor, waits for the kernel to show the writes, and reads everything back.

### Settings

An unset setting is not written: the kernel's value stays and is shown. That keeps a box's own tuning when nothing was asked for.

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| governor | One of `available-governors`, such as `performance`, `powersave` | unset | cpu-governor | `scaling_governor` | MVP | yes | `performance` holds the clock at the highest the limits allow. `powersave` on `intel_pstate` still follows load, with the energy preference setting how fast it climbs. Other drivers offer more, `ondemand` and `schedutil` among them, and whatever the kernel lists is accepted |
| min-frequency | frequency, `800MHz`, `1.2GHz`, within the hardware range | unset | min-cpu-frequency | `scaling_min_freq` | MVP | yes | A floor. Equal to the maximum, it pins the clock. Under `powersave` it is the lowest the clock drops to; under `performance` it changes nothing a reader can see, as the clock is already at the top |
| max-frequency | frequency, within the hardware range | unset | max-cpu-frequency | `scaling_max_freq` | MVP | yes | A cap, for a quiet or cool box. Not below the minimum, E-CPU-2 |
| energy-preference | One of `energy-preferences-available`, such as `performance`, `balance_performance`, `balance_power`, `power`, `default` | unset | energy-performance-preference | `energy_performance_preference` | MVP | yes | Only where the driver has it (`intel_pstate` and `amd-pstate` with hardware control). It biases how fast the clock climbs and often matters more than the governor. A governor change resets it to the driver's default, so it is written after the governor, and a config that changes the governor without setting it gets the default (shown in the status). Another driver refuses it, E-CPU-4 |

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| supported | `/sys/devices/system/cpu/cpu0/cpufreq` | - | MVP | yes or no. No says why: no cpufreq on this machine, as on a virtual machine, or a driver that offers no control |
| driver | `scaling_driver` | - | MVP | `intel_pstate`, `amd-pstate`, `acpi-cpufreq` and so on |
| available-governors | `scaling_available_governors` | - | MVP | What `governor` accepts here |
| energy-preferences-available | `energy_performance_available_preferences` | - | MVP | Empty where the driver has none |
| hardware-min-frequency, hardware-max-frequency | `cpuinfo_min_freq`, `cpuinfo_max_freq` | - | MVP | The widest range over the cores, which the two limits must stay in. On a processor with two kinds of core each core is written the limit held to its own range, and read back against that |
| governor, min-frequency, max-frequency, energy-preference | The same files | - | MVP | What the kernel holds now, from the first core, with the settings above only where they differ |
| cpu | `scaling_cur_freq` per core | - | MVP | One record per core: its number, governor, limits, current clock, highest clock and energy preference, the clocks in hertz (A-4663). The clock is the kernel's average over the time the core runs, so an idle core reads low whatever the limits are |
| turbo | `intel_pstate/no_turbo`, `cpufreq/boost`, `base_frequency` | - | MVP | supported with it enabled or disabled, not available where the processor's highest speed is its base speed (`no_turbo` reads 0 on such a processor), or not reported by this driver. Read-only (A-2732) |
| idle-driver, idle-governor | `cpuidle/current_driver`, `cpuidle/current_governor` | - | MVP | Which deep idle states the box uses. Read-only |
| mismatch | A read-back after each write | - | MVP | Any core whose value differs from the config, with the value the kernel holds. An alarm stands while there is one |

### Validation

- **E-CPU-1:** `governor` is not one of the governors this machine lists. `governor {name} is not offered by the {driver} driver; it offers {list}`
- **E-CPU-2:** `min-frequency` is above `max-frequency`. `min-frequency {min} is above max-frequency {max}; lower the minimum or raise the maximum`
- **E-CPU-3:** a frequency is outside the hardware's range. `{setting} {value} is outside this processor's {low} to {high}; pick a value inside it`
- **E-CPU-4:** `energy-preference` is not one this machine lists, or the driver has none. `energy-preference {name} is not offered; this driver offers {list, or none}`
- **W-CPU-1:** a setting is set on a machine with no cpufreq. A VM, or hardware with the driver off. `no cpufreq on this machine, so {setting} is not applied`. It is a warning and not an error, so a config backed up from real hardware can still be restored on a virtual machine (A-2732). It needs acknowledging, and the status says `supported` is no
- **W-CPU-2:** `governor` is `performance` and `min-frequency` is set. The minimum has no effect there. `min-frequency is ignored under the performance governor`
- The checks that need the machine's own lists (E-CPU-1, 3, 4) run in the core where the kernel's files can be read, not in the schema, and are skipped with W-CPU-1 where there are none.
- A write the kernel changed is not an error at commit. It raises the alarm in `mismatch`, as the kernel's value is what is true.

### Omitted

| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Turbo switch | `intel_pstate/no_turbo`, `cpufreq/boost` | Owner, 2026-11-21: report whether turbo is there and on, but don't set it. Shown in `turbo` (A-2732) |
| Per-core settings | `cpufreq/*` of each core | One policy for the box. A router's cores are not tuned one by one |
| `min_perf_pct`, `max_perf_pct` | `intel_pstate` | The same limits as a percentage, and only on one driver. The frequency limits do this on every driver |
| `hwp_dynamic_boost` | `intel_pstate` | A tuning of one driver's boost behaviour with no stated need. `energy-preference` is the supported lever |
| `userspace` governor and `scaling_setspeed` | cpufreq | Nothing in the box would set the speed. `min-frequency` equal to `max-frequency` pins it |
| Idle state limits | `cpuidle`, `max_cstate` | Later: whether a cap on deep idle states helps a router is not yet measured on the reference box |

## /system/reboot

Reboots or shuts down the box. Needs the `reboot` permission.

| Action | What it does | Tier |
|---|---|---|
| reboot | Reboots. Interactively it asks first. During a pending confirm it's refused unless `force`, E-REBOOT-1, as a reboot then reverts that commit (A-18), which is right but should be said first. Each is in the audit log. The command is the daemon's `--reboot-command`, `/sbin/reboot` by default | MVP |
| shutdown | Powers off, with the same checks | MVP |

### Status (read-only)
Nothing to show: it holds the reboot action and no state of its own.


## /system/reset-config

| Action | What it does | Tier |
|---|---|---|
| reset | `keep=users,management`: a new commit with an empty config apart from what's kept, with the A-128 confirm | Later |

## /system/snapshot

ZFS snapshots of the config and data datasets, a view with actions: snapshots are not configuration, so a config rollback or a backup restore neither adds nor removes one (A-1419). This is a backstop for the commit log, not a replacement for it. The schedule is `/system/snapshot/settings` below.

**Backend:** `zfs snapshot`, `zfs list -t snapshot`, `zfs hold`, `zfs destroy`, and `zfs rollback` for an addon's or container's dataset.

### Status (read-only), one row per snapshot

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| name | `zfs list -t snapshot` | - | MVP | `<dataset>@<snapshot>` |
| dataset | Internal | - | MVP | config, state, log, metrics, `addon:<name>` or `container:<name>`, which is the container's root and every volume, taken together, restored together with the container stopped (A-1775) |
| boot-environment | Internal | - | MVP | For config: whose config it is. Config is per boot environment |
| created, used, referenced | `zfs list -t snapshot` | - | MVP | |
| written | `zfs list -t snapshot` | - | MVP | What changed since the previous snapshot: the cost of keeping it |
| origin | ZFS user property | - | MVP | manual, schedule, update, addon, container or other |
| revision | ZFS user property | - | MVP | The commit revision at the time, for config snapshots |
| comment | ZFS user property | - | MVP | |
| holds, clones | `zfs holds`, `zfs list` | - | MVP | Why it can't be removed |
| by | ZFS user property | - | MVP | Who took it |

### Actions

| Action | What it does | Tier |
|---|---|---|
| add | Take a snapshot now, from `dataset`, `name` and `comment`. One `zfs snapshot` with every name, so the datasets are taken together. `all` is config, state, log, metrics and every addon and container dataset | MVP |
| remove | Delete `name`. Refused for a held snapshot or one with clones, naming the boot environment that depends on it | MVP |
| hold | Keep `name` past retention (the hold tag `flintwall-keep`) | MVP |
| release | Remove that hold | MVP |
| comment | Set the comment of `name` to `text` | MVP |
| restore | `name`, and `ack`. For config, the snapshot's tree goes through the commit pipeline as a new commit, rather than rolling the dataset back underneath a running system. An addon's or container's dataset is rolled back with it stopped. The state, log and metrics datasets are refused: state holds the security floor and other records that must never go back (A-1420) | MVP |
| browse | Read-only view of files in a snapshot, for support | Later |

### Validation

- **E-SNAP-1:** a name with `@` or `/`, one that starts with `fw-`, `update-` or `pre-`, or one over 64 characters.
- **E-SNAP-2:** `remove` of a held snapshot or one with clones.
- **E-SNAP-3:** `restore` of state, log or metrics; of an addon or container dataset when newer snapshots exist, unless `ack=destroy-newer`; or when the recorded version differs from the installed one.
- **E-SNAP-4:** a config restore of a snapshot written by a newer schema.
- **E-SNAP-5:** a config restore that needs a secret whose value is gone from the store and from the snapshot's store.
- **E-SNAP-9:** an `add` of a dataset that is not `config`, `state`, `log`, `metrics`, `addon:<name>` or `container:<name>`, or a container with no datasets. **E-SNAP-10:** a `remove` of a name that is not a snapshot as listed (`dataset@snapshot`).
- **W-SNAP-1:** a config restore changes users, passwords, keys or tokens; it needs `ack=auth`.
- A config restore shows a normal commit preview.

### Omitted

| Setting | Where it comes from | Why it is left out |
|---|---|---|
| clone-to-boot-environment | ZFS | The boot menu's own tool on a boot environment's snapshots, and the result has no config dataset (A-1419) |
| Send and receive, replication | ZFS | The backup and HA features cover copying a box's state |
| Bookmarks, `snapshot_limit` | ZFS | There is no incremental send; the retention counts bound the number |

## /system/snapshot/settings

The schedule. Hourly snapshots are at the top of the hour in UTC; daily, weekly (Sunday) and monthly (the 1st) are at midnight in the box's zone. One snapshot serves every period it falls in.

### Settings

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| hourly-keep | int, 0-168 | 48 | - | Internal schedule | MVP | yes | Applies to config |
| daily-keep | int, 0-365 | 30 | - | Internal schedule | MVP | yes | Applies to config |
| weekly-keep | int, 0-104 | 0 | - | Internal schedule | MVP | yes | A-1423 |
| monthly-keep | int, 0-120 | 0 | - | Internal schedule | MVP | yes | A-1423 |
| include-state | yes, no | no | - | Internal schedule | MVP | yes | Scheduled snapshots of state too |

Retention destroys only the snapshots this schedule took, oldest first, and never one with a hold or clones. Snapshots stamped later than the clock (taken while it was ahead) keep a place only while there is room: a snapshot taken at the right time is never destroyed for them, and each new one takes one of their places. While any is ahead of the clock the alarm `snapshot-ahead` (info) says how many (A-3180).

### Status (read-only)
Nothing to show: the snapshots themselves are listed by [/system/snapshot](#systemsnapshot).


## /system/update

Updates notify only in 1.0: nothing installs without an operator (D-17). The box's work is `fw-update` in the image, which the core runs for these actions, and whose `fw-trial` service runs the health check on a trial (A-601). Built: the release file, signatures and the key chain, the index format, preflight, boot environments, the trial and its report, and `fw-update`'s commands, which the OS tests drive as root (A-349); the index fetch, which `fw-update check` does from the settings below as flags (A-1350 to A-1352); and, in the core (step 1 of the update flow, A-1393 to A-1398 and A-1400 to A-1407), this object with its two views, the check on a schedule (every `check-interval`, at a random point in it that the box keeps, the first check 1 to 10 minutes after a start when the last good one is old, a failed one retried after 15 minutes and doubling), the alarms below with their severities, the `update` permission, `check`, `verify` of a staged file, `trust-key` and `distrust-key`, and `fw-update`'s `-health-check` and `-include-addons`. Steps 2 to 8 are built (A-1450 to A-1459, A-1518 to A-1527): the install flow, the download with `download-rate` and `download-via`, the offline routes, the boot environments' actions, the five `/system/settings` rows, the board self-test and update-pair's Driver. Not built: the stored-format versions of the managed store, the secrets file and the commit log; the gap list in `internal/schema/catalog/gaps.go` names the rows.

**Backend:** `fw-update`, `zfs`, `zpool`, `efibootmgr`, the hardware watchdog.

### Settings

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| channel | stable, testing, none | testing | - | `fw-update check -channel` | MVP | yes | `testing` until public releases, when `stable` and its key arrive through the key chain (A-341). Moving from `testing` to `stable` never offers a downgrade. `off` shows as a standing `info` |
| source | list of URL, 1-8 | The image's list | - | `fw-update check -source` | MVP | yes | The default is `/usr/share/flintwall/update/sources`, empty until public releases; with none, no check runs and `update-no-source` is raised at once (A-1393). A base URL: the index is `<source>/index.json` with `index.json.minisig`. Tried in order, and the newest index from any wins, so a mirror serving an old one hides nothing. `http://` with a warning: signatures carry integrity, TLS only privacy |
| source-ca | certificate, or none | none | - | `fw-update check -source-ca` | MVP | yes | A CA a private mirror's certificate must chain to, beside the image's bundle Only an enabled row marked `trusted` counts: a disabled one, or one that isn't trusted, gives no CA, and a connection that depended on it fails. |
| proxy | URL, or none | none | - | HTTP CONNECT (`fw-update check -proxy`) | MVP | yes | An organisation's proxy, with its password in `proxy-password` |
| proxy-password | secret | none | - | Internal | MVP | yes | Passed to `fw-update check` in a file (`-proxy-password-file`), never an argument |
| check-interval | duration, 1h-30d | 1d | - | Internal | MVP | yes | With a random offset per box, kept, so boxes don't fetch on the hour together. The fetch carries one fixed User-Agent and fetches the whole index |
| download-rate | rate, or unlimited | - | - | Internal | MVP | yes | For a slow or metered WAN. The download's traffic is marked CS1. A rate at which the release could not arrive within 14 days is refused when the download begins (A-2033) |
| download-via | list of interface or table | any | - | `ip rule uidrange` for tables, a counted `meta skuid` and `oifname` drop for interfaces, both for the updater's uid `flintwall-update` | MVP | yes | A backup WAN left out isn't used: the download waits, in `waiting-route`, while `ip route get` for the updater's uid goes through it, and a route that moves mid-download ends the connection. Covers the index check too (A-1394) |
| health-strictness | core, full | full | - | `fw-update -strictness` | MVP | yes | `core` is the first five checks. Operator `health-checks` count under both (A-606) |
| health-grace | duration, 30s-30m | 180s | - | `fw-update -grace` | MVP | yes | How long WAN sessions, leases, prefixes and tunnels that were up before have to come back |
| health-timeout | duration, 60s-60m | 300s | - | `fw-update -timeout` | MVP | yes | Counted from the start of the health check after the reboot. A core check or an operator `health-checks` row still not passing then fails the trial, which reboots to the old version; one that can't come right by waiting (a new exposed listener) fails it at once. The `full` checks have `health-grace`, or this if shorter. At least `health-grace`. Code-traced; lab pending (A-2644) |
| health-checks | list of /routing/check | none | - | `fw-update -health-check <name>`, repeated | MVP | yes | Route checks that must read `up`, beside the automatic ones, under either `health-strictness`. One that isn't up, or doesn't exist, within `health-timeout` fails the trial and reverts. Taken when the update is armed. Code-traced; lab pending (A-2644) |
| health-include-addons | yes, no | no | - | `fw-update -include-addons` | MVP | yes | An addon's own health counts. Otherwise addons are listed, never a reason to revert |
| trial-watchdog | duration, 60s-600s | 120s | - | `TRIAL.EFI`'s driver arguments | MVP | yes | The trial's timer. The driver's real value is read back and shown |
| confirm | auto, manual | auto | - | `fw-update -confirm` | MVP | yes | `auto` commits once every counted check has passed in five rounds in a row, about ten seconds (A-3329); a check that stops passing starts the count again. `manual` stays on trial until `keep`, still feeding, so a hang still reverts. An encrypted root forces `manual` when the update is armed (A-2660): the arm output, the trial record's `armed` stage and its history `preflight` list say so, and the preflight row still needs `ack=encrypted-root`. Unit-tested; an OS test would need an encrypted root |
| manual-confirm-timeout | duration, 1m-24h | 15m | - | `fw-update -confirm-timeout` | MVP | yes | Reverts once every check that counts under `health-strictness` has passed this long with no `keep`; a counted check failing again starts it over, and an uncounted check is shown and never holds the clock (A-2661). Unit-tested |
| keep-versions | int, 1-10 | 3 | - | `fw-update -keep` | MVP | yes | Previous versions kept after a commit: every boot environment but the running one, the default, pinned ones, and ones prepared or on trial, the newest by install time kept. Two of one version count as two. Versions that failed their trial do not count: they go once a newer version has committed, and one newer than every good version stays to be looked at (A-2030). Was `keep`, which is also the action (M10's audit, item 2) |
| reboot-delay | duration, 0-10m | 30s | - | Internal | MVP | yes | After the message to every session, when `install` is started by hand. `cancel` stops it |
| backup-before | list of /system/backup/target, or none | every enabled target | - | Internal | MVP | yes | Each named target gets a backup pushed before the update is armed. A failed push stops the update unless `install ack=no-backup`; a disabled target is skipped and said so (A-1406) |
| security-overdue | duration, 1d-90d | 14d | - | Internal | MVP | yes | A security release raises `warning` at once, `error` after this, `critical` after 30 days |
| check-stale | duration, 1d-90d | 7d | - | Internal | MVP | yes | An alarm after this long without a successful check, unless `channel=none` |
| skip | version, or none | none | - | `fw-update check -skip` | MVP | yes | A release not to offer, until a newer one. A security release still alarms |
| hold-below | version, or none | none | - | `fw-update check -hold-below` | MVP | yes | Nothing at or above this is offered. A security release still alarms |
| staged-rollout | percent | 100 | - | Internal | Later | yes | Needs automatic installs, which 1.0 doesn't have |

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| running-version, alpine-branch, kernel, zfs | `/usr/share/flintwall/manifest` | - | MVP | |
| state | `fw-update status` | - | MVP | `idle`, `checking`, `waiting-route`, `downloading`, `verifying`, `preflight`, `preparing`, `prepared`, `scheduled`, `armed`, `rebooting`, `on-trial`, `unconfirmed` (a pending version that is the default with no trial behind it: keep or revert it), `committed`, `reverted` or `failed`, with `reason` and `since` |
| available | The index | - | MVP | Each release newer than this one: version, severity, advisories, Alpine branch, size, and `available`, `skipped`, `held` or `step-first` with the stepping-stone, and its `notes`, fetched within the index's `notes-size` (at most 64 KiB) and checked against its `notes-sha256` (A-1407, A-2376). A release whose index entry has no `notes-size`, or an index of format 1, has no notes, and the line says why when notes were offered but could not be shown |
| progress | `progress.json` of the download | - | MVP | While `downloading`: bytes done and total, rate, source and time left; for an upload, the bytes held (A-1407) |
| next-check | The scheduler | - | MVP | When the next scheduled check runs, from the box's kept offset in `check-interval` (A-1407) |
| scheduled | `flow.json` | - | MVP | An `install at=`: the time, the version or file, and who set it (A-1407) |
| reboot-at | `flow.json` | - | MVP | During `reboot-delay`'s countdown, when the box reboots (A-1407) |
| download-via | `ip route get ... uid` for the updater's uid | - | MVP | Which route a download would take now, on each family, and whether `download-via` allows it, so `waiting-route` explains itself (A-1407) |
| index | `fw-update check` | - | MVP | Its version, when it expires, and whether it's expired by this clock, with chrony's state beside it. An expired index offers nothing and fails the check, `E-UPDATE-INDEX-EXPIRED` (A-1352). The kept version and bytes are `/var/lib/flintwall/update/index-state.json` (A-1351) |
| last-check, result | `/var/lib/flintwall/update/index-check.json` | - | MVP | Time, ok or the code and message (A-1351) |
| preflight | `fw-update` | - | MVP | Each check's row: pass, warn or fail, the value read and the threshold. The daemons' own checks are one row each, `daemon <name>`, from the new image's `flintwalld preflight` run on the migrated config (A-2069, A-2140): unbound, chronyd, sshd, nft, kea, bird, keepalived and radvd, a pass saying `accepts the migrated config` or `not in use`, a fail the program's own words with E-UPDATE-PREFLIGHT; `daemon checks` at warning when they did not run, and no row from an image older than the command (A-2142) |
| trial | The record on the state dataset | - | MVP | The stages reached, each check's result, and the time left |
| security-floor | `/var/lib/flintwall/update/security-floor` | - | MVP | The oldest version this box installs or activates: the highest `security-floor` any release it committed, or image it booted, carried. Empty on a box whose images never had one. Never lowered: it's on the state dataset, which no revert, activation, config rollback or backup restore writes. A file there that isn't a version refuses every install and activation, with an `update-floor` alarm, rather than counting as none (A-810) |
| below-floor | `/var/lib/flintwall/update/below-floor.log` | - | MVP | Each install, check or activation that went below the floor: when, what, the version, the floor, the console it was confirmed at and who. Kept, never removed, and each raises the `update-below-floor` alarm (A-810) |
| trusted-keys | The image's list, the key chain, operator keys | - | MVP | Each key's id, source, roles and channels, and the chain's warning if it stopped |
| board-self-test | `/var/lib/flintwall/update/selftest.json` | - | MVP | Whether BootNext is honoured, and each timer's result, how many self-tests in a row saw an unflagged timer restart the box, and an accepted timer with who accepted it (A-2375) |
| watchdog | `flintwall.watchdog=` on the command line, `/sys/class/watchdog` | - | MVP | Which timer passed the self-test, which are loaded. None passed raises an alarm: a hang needs a power cycle |
| alpine-eol | The release's `alpine-eol` | - | MVP | `warning` at 90 days, `error` at 30 |
| staged-files | `zroot/data/update` | - | MVP | Files uploaded or copied, as offline candidates |
| downtime | The trial record | - | MVP | From the reboot to forwarding again, on the last update |

### Actions

| Action | What it does | Tier |
|---|---|---|
| check | Fetch the index now: `fw-update check`. With `file=<name>`, read a staged `index.json` and its signature through the same verification as a fetch, so an offline box still hears of a security release (A-1407) | MVP |
| install | Download, verify, preflight, prepare, arm, and reboot into the trial after `reboot-delay`. Arguments: `version=<v>` from the index; `file=<name>` from a staged file, an upload (over the API, or over SSH with stdin, A-1401) or `usb:<dev>/<name>` (SFTP's `update/` is Later, with the SFTP tree); `check=yes` does everything up to the reboot, including the migrations and the daemons' checks on a copy, then keeps nothing; `ack=<what>` acknowledges a preflight warning: `no-watchdog` (asked once, A-344), `degraded-pool`, `addons-disabled`, `encrypted-root`, `pair` (one box of an HA pair, A-1403; built with the HA step), `no-backup` (a `backup-before` push failed, A-1406); a boot menu set to wait for a key for ever (`boot-menu-timeout` -1) is a `boot-menu-wait` warning that blocks nothing, since a version that fails its trial returns to a menu that waits (the trial's own menu counts down, A-3254); `at=<time>` once, at a time, shown in status and cancellable. Built (step 2 of the update flow, A-1450 to A-1459): the work runs in the background and the action answers with the state it began in, which `/system/update` status then follows; `file=` only, `version=` is refused (`E-UPDATE-UNBUILT`) until the download is built; `prepare=yes` stops once the boot environment is prepared (everything before arming; at the reboot, a config committed since is cloned and migrated again), and `install` with no `file=` then arms it; `at=` is an RFC 3339 UTC time or a duration from now, at most 30 days away, and the file is prepared at once; `check=yes` keeps its report in status `preflight` | MVP |
| (below the floor) | Not an action. Only `fw-update install <file> -below-floor` at the local console installs a release older than `security-floor`, and the core never passes it (A-810) | MVP |
| cancel | Stops the work in progress, the `reboot-delay` countdown, a schedule, or what's prepared or armed, before the reboot, and discards the boot environment (a cancel in the countdown goes to `idle`, not back to `prepared`: A-1451). A download kept for resume is the download's | MVP |
| keep | Commits a trial waiting for `confirm=manual`. For an `unconfirmed` version it commits it at once, with a warning that no health check ran | MVP |
| revert | Ends a trial now, back to the old version. Arguments: `preview=yes` lists what going back would restore and lose and does nothing; `ack=auth` goes ahead although users, passwords or keys would be restored as they were (A-3326). For an `unconfirmed` version it puts the default back to the version it replaced, marks it failed, closes the record and reboots; the version stays installed | MVP |
| retry | Arms a failed version again, after saying why it failed, with its config cloned again | MVP |
| upload | A file in chunks over the API, refused at its first block if no slot is signed by a trusted key. Also the release notes for a staged index, `<name>.notes` as the index names them (at most 64 KiB), read by `check file=` through the index's size and hash (A-2473, A-2501). With no `data`, the CLI reads stdin and sends the chunks itself: `ssh <box> /system/update upload name=<f> < <f>` (A-1401) | MVP |
| remove-staged | Deletes the staged file `name=<file>`, as the staging quota is 1 GiB (A-1407) | MVP |
| scan-usb | Mounts each USB volume read-only, lists its `*.fwi` and `index.json` files, and unmounts (A-1407). A FAT stick is always read; a disc (ISO 9660) only when `preload-modules=all` loaded `isofs` at boot, and the refusal says so (A-1746) | MVP |
| verify | With `file=<name>`, a staged release file checked as an install would (signature, manifest, preflight), changing nothing. With none, the running root against its release's file list, and `zfs diff` against `@image`, and with `deep=yes` every file's hash. `deep=yes` needs the `update` permission (hashing every file takes up to half an hour as root); the rest needs read (A-3152). The running-root form waits for step 5 of the update flow, and is refused, E-UPDATE-UNBUILT, until then | MVP |
| trust-key | An operator key `key=<public key>` for `channels=<list>`, and `index=yes` to sign the index too, for private builds, on the state dataset, so a revert can't drop it | MVP |
| distrust-key | Removes the operator key `id=<key id>`. A project key goes only through the key chain | MVP |
| self-test | Proves BootNext and finds the timer that really resets this box, over reboots, and records it. With `accept=<driver>` (no reboot) it accepts a timer that resets the board but reports no reset flag: allowed only after two self-tests in a row saw the box restart in time with that timer armed, on an unclean boot; audited first, recorded for the board as a proved timer is, and shown in `board-self-test` as accepted, by whom and when (A-2375). `fw-update self-test accept <driver>` is the same on the console | MVP |

### Validation

- **The index fetch fails closed.** `E-UPDATE-INDEX-SIG` (not signed by a trusted index key, or not the index the signature describes), `-OLD` (a version below the last accepted, or the same version with other bytes), `-EXPIRED` (past its expiry by this box's clock: nothing is offered from it), `-FETCH` (no source readable, over the size cap, or a certificate that does not chain), `-STATE` (the kept record is damaged or cannot be written) and `-CONFIG` (not 1 to 8 sources, a source that is not an `https://` or `http://` URL, a CA with no certificate, a proxy that is not an HTTP URL). A source that fails is reported and the others are still tried (A-1350 to A-1352).
- **The alarms** (A-1397), each kind once with a severity, raised and cleared after every check, every state change and at start: `update-available` (info), `update-security` (warning at once, error after `security-overdue`, critical after 30 days, from the release's age, also for a skipped or held release), `update-check-stale` (warning; an expired index is not a success), `update-off` (info), `update-no-source` (warning, A-1393), `update-index-expired` (warning, with the clock's state), `update-alpine-eol` (warning at 90 days, error at 30), and `fw-update`'s own (`update-trial`, `update-floor`, `update-below-floor`, `update-key-chain`, `update-unconfirmed` (warning: a version is the default without having passed a trial, until it is kept or reverted)) with the severity it wrote. `update-key-chain` (error, or warning when the walk stops part-way) is raised from the status read and cleared by a whole walk; `update-trial` is also raised at warning when a commit could not do everything that follows the default moving (the floor, the new menu, retention). A reverted trial is `update-trial` at error, and a box with no proved timer shows it in the `watchdog` status field and in preflight's acknowledgement, so `update-reverted` and `update-no-watchdog` are not alarms. `update-schedule-missed` and `update-download` come with steps 2 and 3. `update-run-group` (error): an updater run refused because it could not be given a control group of its own, or runs a stopped core left that could not be ended; cleared by the next run that has its group (A-2068, A-2143).
- **E-UPDATE-HEALTH:** `health-grace` is longer than `health-timeout`. `health-timeout ({value}) must be at least health-grace`. **E-UPDATE-UNBUILT:** a setting or an argument whose backend a later step builds (`download-via`, `check file=`, `verify` of the running root). **W-UPDATE-HTTP:** a plain `http://` source. **N-UPDATE-OFF:** a source set while the channel is off. **E-UPDATE-KEY:** a key that isn't a public key, or a channel that isn't `testing` or `stable`. **E-UPDATE-VERIFY:** `fw-update verify` refused the staged file, with its reason. **E-UPDATE-KEEPAUTH:** `activate keep-auth=yes` of a version whose config schema is older than this one's, or on a core that keeps no keep-auth file, or the users and keys can't be written: `{be} reads config schema version {n}, and this version keeps users and keys in version {m}, which it can't read: activate it without keep-auth, and ack=auth to have its own users and keys as they were` (A-1882).
- **E-UPDATE-BUSY:** an `install` while one is in progress, naming the state; and a commit from the moment the last config clone is made until the reboot or a cancel, with the reason (a dry run is not held: A-1452); and an `activate` (not its preview) while a commit waits for `/confirm`, refused before anything is armed or written: `a commit is waiting for /confirm: confirm it, or let it revert, then activate {be}` (A-3287). **E-UPDATE-STATE:** `cancel`, `keep`, `revert`, `retry` or an `install` with no file when the update is not where it needs to be, naming the state. **E-REBOOT-3:** `/system/reboot` on a box with no way to reboot configured (was E-REBOOT-2: A-1454).
- A message goes to every open CLI and API session when the countdown starts (`/rest/status` `notices`, printed at the CLI's prompt and in its login summary), and is taken down when the countdown ends (A-1455).
- `install` is refused during safe mode, a pending confirm, another update, a disk replace or a commit in flight, E-UPDATE-BUSY.
- A release, or a retained version to activate, older than `security-floor` is refused, E-UPDATE-FLOOR, whatever is acknowledged. An older version at or above the floor is an ordinary downgrade: the `version` row warns and it goes ahead (A-810).
- **Below the floor only at the local console.** No API, web or CLI action goes below the floor, and the core never asks it of `fw-update`. A person at the box runs `fw-update install <file> -below-floor` or `fw-update be activate <name> -below-floor` from a root shell: `fw-update` writes a one-time code to the kernel's local consoles alone (the serial port and the display, from `/proc/consoles`, never netconsole) and reads it back from its own terminal, within two minutes. Over SSH, `/system/shell command=` or a script, there's no terminal, or one that never shows the code, so it's refused. Each is recorded in `below-floor` and raised as an alarm. `/system/shell` is root (A-126), and root can always change the box by hand, so this keeps the floor from the update API and from mistakes, not from root (A-810).
- **The release file is read once.** `fw-update` opens the path without following a link, refuses anything that isn't a regular file (a FIFO would hang it), and copies it into a file of its own with no name, `O_TMPFILE` on the staging dataset, mode 0600. The signature, the payload's hash, the extraction and the boot menu are all read from that copy, so a file changed after it's checked can't get in (A-809).
- A refusal's code says which check: E-UPDATE-FORMAT, -SIG, -KEY, -ARCH, -PAYLOAD, -MANIFEST, -FLOOR, -STEP, -MIGRATION, -SPACE, -POOL, -POOL-COMPAT, -ESP, -MEMORY, -BUSY, -NO-TRIAL, -PREFLIGHT, each with the value read.
- `/system/reboot` is refused during a trial unless `force`, as it reverts (E-REBOOT-2). A commit during a trial warns, W-UPDATE-TRIAL: a revert loses it. `install` on a box of an HA pair that can reach its peer needs `ack=pair`, W-UPDATE-PAIR (A-1403).

### Omitted

| Setting | Where it comes from | Why it is left out |
|---|---|---|
| mode | 09-updates.md | `install-security` and `install-all` are dropped from 1.0, so nothing installs without an operator (D-17) |
| window | 09-updates.md | Only automatic modes used it (D-17). `install at=` covers a planned reboot |
| allow-untrusted-key | The first catalogue | A key is trusted or it isn't: operator keys are `trust-key` (M10's audit, item 3) |
| Delta updates | Other updaters | A second path to test, for a file of about 130 MB. After 1.0 if links need it |
| kexec in place of firmware | 09-updates.md | A trial needs BootNext, so firmware runs anyway |
| Metrics and SNMP for updates | M10's audit | Too rare for a time series; the version is in the SNMP system group (A-1407) |
| Board and NIC firmware updates | Mature platforms | The firmware's own tool; omitted for 1.0 (A-1407) |
| A LAN cache of releases between boxes | Fleet tools | Only a pair needs it, and `update-pair` sends the file; a mirror is a static directory (A-1407) |
| SFTP's `update/` directory | A-129 | Later, with the SFTP tree, as backups have it (A-1401). `upload` over SSH with stdin covers it |
| A diff of settings between versions before install | M10's audit | Later: needs the new version's schema read from its boot environment. The migrations that will run are shown by preflight (A-1407) |

## /system/update/boot-environment

Each version on the box, from `zfs` properties alone (A-607).

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| name, version, alpine-branch, kernel | `org.flintwall:*` properties | - | MVP | |
| state, reason | `org.flintwall:trial`, `:trial-reason` | - | MVP | `prepared`, `pending`, `committed` or `failed`, and why it failed |
| active, default, pinned | `/`, `bootfs`, `org.flintwall:pinned` | - | MVP | |
| installed, by | `org.flintwall:installed`, `:installed-by` | - | MVP | |
| counter, schema | `org.flintwall:counter`, `:schema` | - | MVP | The counter is the build's sequence number, shown only: the security floor decides (A-810) |
| size, config-size, frees | `zfs` | - | MVP | Clones make these differ |
| zfs, boot-menu | The BE's manifest | - | MVP | The ZFS and boot menu versions it carries, which decide what a pool upgrade may enable (A-342, A-1407) |
| note | `org.flintwall:note` | - | MVP | The operator's label for a version (A-1407) |
| config-revision, commits-since | The clone's `org.flintwall:config-revision` | - | MVP | Commits since are listed, with their CLI diffs, before activating (A-343) |

### Actions

| Action | What it does | Tier |
|---|---|---|
| activate | Boots this version next, through a trial by default (`trial=no` for none). Its preview lists the commits it lacks and flags every removed user, changed password, removed key and token, which need acknowledging (A-343, A-347). `keep-auth=yes` carries this box's users, groups, user settings, SSH keys, root's keys and API tokens over instead, as they are when it boots, and then no `ack=auth` is needed: the preview lists each, as `kept:` lines, in place of what would come back. The core writes them to `/var/lib/flintwall/update/keep-auth.json` on the state dataset (format 1), with the secrets they refer to still sealed under the master key, and writes it again after each commit until the version boots; the version activated applies them at its start with a commit as the system, before its API socket opens, and removes the file. Until then every login, by SSH key or password, root's included, and at the console, is held: refused, and recorded as held, from before sshd starts until the carry is applied or refused, 120 s by the boot clock at most, after which logins go on and the `keep-auth` alarm says so (A-1940). That version alone applies it (the file names it). A file that can't be read, of a newer format, of a newer config schema, with a row or an object that version doesn't know, a secret that isn't there or doesn't open with the box's key, or whose commit is refused, is set aside as `keep-auth.refused-<time>.json` with the `keep-auth` alarm, and that version's own users stand, as without keep-auth. An activation without keep-auth, a cancel, or fw-update refusing the activation removes the file. Refused, E-UPDATE-KEEPAUTH, for a version whose config schema is older than this one's, or is not known (A-347, A-1882, A-3963): the installer records the schema of the version it installs, and for an older install it is read once from the manifest in the boot environment's dataset and kept as `org.flintwall:schema`. An activation through a trial reads the pool as an install does: a degraded pool needs `ack=degraded-pool`, and `ack=no-backup` goes ahead when the backup-before push fails (A-3965). A failed one needs `force`. An activation while a commit waits for `/confirm` is refused up front, E-UPDATE-BUSY, with no trial begun and nothing armed (A-3287). One older than `security-floor` is refused, E-UPDATE-FLOOR, and goes only through `fw-update be activate <name> -below-floor` at the local console (A-810) | MVP |
| remove | Deletes a version, its config, and the update snapshots only it needed, promoting configs cloned from it. Refused for the running one, the default, and one armed | MVP |
| pin, unpin | Keeps one whatever `keep-versions` says | MVP |
| note | Sets the label above, `text=<text>` (A-1407) | MVP |

## /system/update/history

Every update attempt, 50 kept, from the trial records on the state dataset.

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| id, source | The record | - | MVP | The trial's id (logs carry it), and where the file came from: the URL, or the upload's name (A-1407) |
| time, from, to, by, how | The record | - | MVP | `how` is index, file, upload, sftp, usb, activate, retry or pair |
| preflight | The record | - | MVP | Each preflight row, with what was acknowledged (A-1407) |
| result, reason | The record | - | MVP | `committed`, `failed`, `reverted` or `cancelled` |
| stage-reached | The record | - | MVP | The last of armed, rebooting, os-reached, watchdog-open, modules-sealed, checking, core-checks-passed, all-checks-passed, awaiting-keep, committing |
| checks | The record | - | MVP | Each health check's last result |
| downtime | The record | - | MVP | |

## /system/addon

An installed addon's settings. The package is installed by the `install` action, and the row is the operator's: a row naming an addon that isn't installed is refused at commit (A-665). Design is [07-addons.md](../07-addons.md).

**Backend:** the supervisor in the control plane, which starts `fw-addon-run` in the addon's namespaces and cgroup (`/sys/fs/cgroup/flintwall.addon/<name>`), as its own uid from 3000, with a seccomp filter whose socket options that pick an interface are the manifest's to grant: `bind-to-device` for `SO_BINDTODEVICE` and the rest, a multicast `listen` for the multicast output interface alone ([07](../07-addons.md#sandbox), A-780). It has no `/proc`; the manifest's `host-metrics` binds six files of it read-only: `/proc/stat`, `meminfo`, `loadavg`, `uptime`, `diskstats` and `/proc/net/dev` ([07](../07-addons.md#host-metrics), A-815). Packages are in `zroot/data/addon-pkg/<name>/<version>`, data in `zroot/data/addon/<name>` with `exec=off`, `setuid=off`, `devices=off` and a quota.

### Settings

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, 2-32 lower-case letters, digits and dashes | required | - | Package | MVP | yes | The installed addon's name |
| disabled | yes, no | yes | - | Supervisor | MVP | yes | Off until turned on |
| on-release | enum: keep, clear | clear | - | Managed store | MVP | yes | Claimed fields only, while disabled. Published rows always go on disable (R-55), and uninstall clears both (audit, wrong item 6) |
| outbound-zones | list of zone names | empty | - | Visible `self -> <zone>` rows matching its uid | MVP | yes | Addon uids are dropped by default (A-336). The manifest says what it needs, and this grants where (A-662). The box's resolver is always reachable |
| outbound-interfaces | list of interface names, each 1-15 characters | empty | - | A counted `oifname != { ... } drop` in its own chain, `addon_<name>.iface`, before every accept but replies to what it serves and its announcements (A-781) | MVP | yes | Empty is any interface of its `outbound-zones`. With a list, everything it sends off the box leaves by a listed interface in a granted zone, whatever picked the interface: a route, a bound socket, a send's `IP_PKTINFO` or `IPV6_PKTINFO`, an IPv6 scope id, and a connection already established whose route has moved (a kill switch for it). A name need not exist yet, as in a zone: nothing leaves by it until it does, and a renamed or removed interface stops matching. Name the interface the packet leaves by: a VLAN's own, a tunnel's own (`wg0`), a bridge, not its ports. A GRE tunnel's encapsulated packets keep the addon's uid and meet its chain by the underlay, where they're dropped (T-ADDONIF-2). The box itself (its resolver and local grants) isn't affected, nor what `listen-zones` grants: replies to what it serves, and announcements from its listen ports |
| listen-zones | list of zone names | empty | - | Visible rows of the zone's `<zone> -> self` pair for its manifest's `listen` ports: `ct state new <proto> dport <port> accept`, after the pair's invalid drop, per-source limits and zone record and after the operator's own rows, so a deny of one host still drops it, and before the pair's default (A-2615). Not a line in `input` | MVP | yes | Never a zone with `role=wan` (E-ADDON-1, A-720) |
| memory-max | size | From manifest | - | cgroup `memory.max` | MVP | restart | Else 64M. An OOM kill shows as the last exit, from `memory.events` |
| memory-high | size | From manifest | - | cgroup `memory.high` | MVP | restart | Throttles before the OOM killer. Swap is always 0 (`memory.swap.max`), and an OOM kills the whole group (`memory.oom.group`) |
| pids-max | int, 1-4096 | From manifest | - | cgroup `pids.max` | MVP | restart | Else 64 |
| cpu-weight | int, 1-10000 | From manifest | - | cgroup `cpu.weight` | MVP | restart | Else 100 |
| cpu-max | string, `<quota> <period>` | none | - | cgroup `cpu.max` | MVP | restart | A hard cap, where weight only shares |
| io-weight | int, 1-10000 | From manifest | - | cgroup `io.weight`; on a kernel without the io cost controller (Alpine's linux-lts 6.18 has none), `io.bfq.weight`, capped at 1000, which only disks on the bfq scheduler honour; with neither, not applied. Either way the start goes on and `limit-warnings` says so | MVP | restart | Else 100 |
| nofile | int, 16-65536 | From manifest | - | `RLIMIT_NOFILE` | MVP | restart | Else 1024. `RLIMIT_CORE` is always 0, so no secret reaches a core dump |
| tmp-size | size | 16 MiB | - | tmpfs `size=` on its `/tmp` | MVP | restart | |
| data-quota | size | From manifest | - | ZFS `quota` on its data dataset | MVP | yes | Else 256M |
| start-timeout | duration, 1s-10m | 30s | - | Supervisor | MVP | yes | It must call `ready` within this |
| settle-time | duration, 0s-1h | 60s | - | Supervisor | MVP | yes | Healthy is ready, then this long with no exit or failure. An upgrade that isn't healthy reverts |
| stop-timeout | duration, 1s-5m | 10s | - | SIGTERM, then `cgroup.kill` | MVP | yes | |
| backoff-max | duration, 1s-1h | 5m | - | Supervisor | MVP | yes | Restarts wait from 1 s, doubling to this, reset after 10 minutes up |
| crash-loop-exits | int, 2-100 | 5 | - | Supervisor | MVP | yes | |
| crash-loop-window | duration, 1m-24h | 10m | - | Supervisor | MVP | yes | That many exits in this is `crash-looping`, with the alarm `addon-crash-looping:<name>`, which clears when the addon runs again. A start that fails for a cause that can pass (a ZFS command, a cgroup file, the last run still exiting) counts as an exit and is tried again with the same backoff; one that cannot mend (the package changed on disk, Landlock below ABI 6) leaves the addon `failed` with the alarm `addon-failed:<name>` until `restart` (A-2605) |
| write-rate | int, 1-10000 | 20 | - | Token bucket on managed writes, secret reads and `set-ports` (A-800) | MVP | yes | Over it, 429, counted in `writes-refused`. Log lines have a bucket of their own, 20 a second with a burst of 200, not a setting |
| write-burst | int, 1-100000 | 100 | - | Token bucket | MVP | yes | |
| max-published | int, 0-100000 | 1000 | - | Managed store | MVP | yes | |
| validate-timeout | duration, 1s-1m | 5s | - | Addon API | MVP | yes | Only commits touching its own paths ask it. No answer refuses the commit, never a silent pass |
| comment | string | none | - | - | MVP | yes | |

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| version, previous-version, publisher | Package | - | MVP | |
| signer, signer-state | Package, trust store | - | MVP | `trusted`, `key-removed` or `unsigned` (A-335) |
| state | Supervisor | - | MVP | stopped, starting, running, degraded, crash-looping, stopping, failed, not-installed. Watchable, so a trigger can act on a degraded or crash-looping addon |
| uptime, restarts, last-exit | Supervisor | - | MVP | |
| uid | Addon store | - | MVP | |
| memory, cpu-usage, pids | cgroup | - | MVP | `memory.current`, `cpu.stat`, `pids.current` |
| capabilities | Approval record | - | MVP | |
| outbound | Config and the kernel's interfaces | - | MVP | What its chain lets it send to, a line a granted zone: any of its interfaces, or the listed ones in it, each not on the box now marked; a listed interface in no granted zone; and the drop's counter (A-781) |
| claims | Managed store | - | MVP | |
| published | Managed store | - | MVP | |
| last-write | Audit log | - | MVP | |
| writes-refused | Addon API | - | MVP | |
| reported-status | Addon | - | MVP | |
| limit-warnings | cgroup files at start | - | MVP | A limit or sandbox rule the last start couldn't apply as set, such as io-weight with no `io.weight`. A kernel whose Landlock is below ABI 6 is not a warning: the addon is not started and its `not started` alarm names the ABI found and the one needed (A-1331, which replaced the warning of A-1255). Also logged on the addon topic |
| data-used, quota | `zfs` | - | MVP | |

### Actions

| Action | What it does | Tier |
|---|---|---|
| upload | `file=<name>.fwa`, `offset`, `data` (base64, at most 8 MiB a chunk), `done=yes` on the last, and optionally `sha256` with it. Written by the core into the addon upload directory, which only root can write: on the image `/var/lib/flintwall/upload/addon` on the state dataset, root's and 0700 (`--addon-upload-dir`, A-1810). Offset 0 starts a file; each later chunk must start where the partial file ends, and a wrong one is refused naming where it ends, so a client carries on from there. A partial file has a hidden name, so `install` can't take it. Refused, and the partial file deleted: a file whose first member is not a package index of this format, on its first bytes; once the index and its signature are in, one not signed by a trusted key that may sign for its publisher (unless `allow-unsigned`), the same checks `install` makes; over 64 MiB, the most a package may be; over 256 MiB in the directory; and a `sha256` that doesn't match the whole file. Over SSH, `upload file=<name>` with no `data` reads standard input and sends the chunks itself. Needs the addon permission, as `install` does (A-1881) | MVP |
| remove-upload | `file=<name>`: deletes an uploaded package and any partial upload of the name | MVP |
| install | `file=<name>`, optionally `approve=<hash>`, `replace-data=yes` and `accept-key-change=yes`. Verify, then show the capabilities and their hash. Called again with that hash, install: user, data dataset, schema. Doesn't start it. If data is kept under that name from a different publisher or signer (or from one the box has no record of), the preview warns "replaces another addon" and the install is refused without `replace-data=yes`, which destroys that data (A-1120). If the same publisher's kept data was installed under a different signing key, the preview warns and returns `key-change` with both key fingerprints, the data is kept, and the approved install is refused with both fingerprints named unless `accept-key-change=yes` is given (A-1330) | MVP |
| upgrade | `file=<name>`, optionally `approve=<hash>` and `allow-downgrade=yes`. Same as install, keeping data, with a snapshot of it first. Approval only when it asks for more, showing only what's added. Reverts if it isn't healthy | MVP |
| revert | Back to the previous version, with its data snapshot and its signer. Held to what an upgrade is held to when it brings back more: capabilities the running version lacks, or another signer, are shown first and need `approve=` (the hash shown); code that reaches the accounts needs root or a user in the full group (E-ADDON-5) | MVP |
| uninstall | `name=<addon>`, optionally `purge=yes`, on `/system/addon` once its row is gone. Refused while its config exists. Clears every managed value and published row, whatever `on-release` says, and empties the ports of every service it owns. Keeps data without `purge`. Also removes an addon set aside for an unreadable record: its data is kept for the publisher and key the damaged record still names, and an install of the same publisher and key keeps it, where one of another (or where the record names none) needs `replace-data` | MVP |
| restart | Restart its processes: every one in the manifest's `processes`, together, in the one cgroup (A-719) | MVP |
| clear-managed | Clear every value it set and row it published, now, and empty the ports of every service it owns (A-710) | MVP |
| logs | Its log: stdout, stderr and what it sends through the API, as object `addon:<name>` in the addon topic, the newest `lines` (100, at most 1000), or those `after` an id, which is how it's followed. Needs read on `/log`, not the addon permission | MVP |

### Validation

- **Error:** a row naming an addon that isn't installed (A-665), or named `settings`.
- **E-ADDON-1:** `listen-zones` naming a zone tagged `role=wan` on [`/firewall/zone`](firewall.md#firewallzone), for any addon (audit: "Listen only inside", A-720, replacing A-720's guess from config). Any number of zones may be WANs. A zone that looks like a WAN with its role left at the default is warned of by W-FW-62, so a static WAN or one behind a policy table is caught by its tag, not missed. Only `wan` counts: an addon may serve a zone with `role=vpn` or `role=management`, as either is the operator's own (A-720).
- **E-ADDON-2:** a running addon's config row grants it `set-ports` on a `/firewall/service-list` row whose `owner` isn't `addon:<name>` (A-710). The operator hands a service to an addon by setting its owner; until then the addon couldn't set its ports, so the commit says so rather than leaving the forwarded port silently closed.
- **E-ADDON-4:** a running addon with `listen-zones` whose manifest names a port the box's own services use: the SSH, web, API, resolver, NTP or SNMP ports, or an enabled WireGuard tunnel's `listen-port`, on the same protocol. The grant opens that port in the zone's pair to self for whatever listens on it, so a clash would open the box's own service to a zone it was never given to. `addon {name} listens on {proto} {port}, which {service} uses, so granting it listen-zones would open that service to those zones. Move that service to another port, or clear listen-zones` (A-2615)
- **W-ADDON-1:** a running addon's `listen-zones` holds a zone whose `rpf` is no. An addon that trusts a request's source, as `port-mapping` does (RFC 6887 18), can be fooled by a host using another's address, unless a rule checks sources there (audit: "Spoofed sources").
- **W-ADDON-2:** an enabled addon's `outbound-interfaces` lists an interface in none of its `outbound-zones`, so nothing it sends leaves by it (A-781).
- **E-ADDON-13:** a `trusted-keys` entry on `/system/addon/settings` that can't be used: not a minisign public key, or naming `flintwall`, which only the image's own key signs for (A-5121). `trusted-keys entry {n} can't be used: {reason}. Correct it or remove it`. A stored entry met at load is the alarm `addon-trusted-key-unreadable`.
- **E-ADDON-3:** an `upload` refused: a wrong offset, a file that is not a package or not signed by a trusted key on its first bytes, over 64 MiB or the directory's 256 MiB, or a `sha256` that doesn't match (A-1881). `E-ADDON-3: {file}: {why}. The upload is refused and the partial file deleted`
- Upgrades asking for more capabilities need approval again, of what's added.
- An unsigned addon, or one with an unknown signer, needs `/system/addon/settings allow-unsigned=yes`.

### Omitted

| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Dependencies between addons | Plugin systems | Each addon stands alone and talks only to the API, so there's nothing to resolve |
| Which interfaces an addon may bind to | `SO_BINDTODEVICE` takes any interface's name | Not held at the bind (A-780): seccomp can't read the name or index it passes, nft can't see the interface a socket is bound to, and a send's `IP_PKTINFO` or `IPV6_PKTINFO` control message picks one with no option at all. `bind-to-device` grants binding to any interface, and `outbound-interfaces` (A-781) holds where its packets leave by, bound or not |
| Addon JavaScript in the UI | Plugin systems | A third party's code in the admin's session. The UI is generated from the schema (07) |
| Swap for an addon | cgroup `memory.swap.max` | Always 0: swap would write its secrets to disk |
| Core dumps | `RLIMIT_CORE` | Always 0, for the same reason (T-SECRET-1) |
| A network namespace per addon | Namespaces | The addon shares the box's network, so it can bind to a tunnel and be matched by uid in `self -> <zone>` rows |
| `/proc` in the sandbox | procfs | The addon shares the box's network namespace, so procfs would show it the box's sockets, neighbours and routes, which no mount can hide (A-815). `host-metrics` gives the six aggregate files a monitoring addon needs |
| Connection tables, routes, the neighbour table, interface addresses or other processes under `host-metrics` | `/proc/net/tcp` and the rest, `/proc/<pid>` | Never (owner, 2026-11-13): they say who the box talks to and what runs on it. Neighbours and addresses are the `neighbor` and `interface.address` events', which the operator approves. Per-process data would be a separate opt-in, not built |

**An addon the core cannot read is set aside (A-3503).** A record in the addon store that is not valid JSON, whose manifest does not parse, whose objects cannot be built or are refused by the registry, or that names another addon, does not stop the core's start. The addon is not installed as far as the core goes and does not run, and the alarm `addon-unreadable:<name>` says why. Its config rows, under `/addon/<name>` and below, are kept as they were written in every revision made from the config, not read, not checked and not changed, and are in the JSON export and so in a backup; the text export leaves them out, as it cannot say what it cannot type. Installing a working version of the addon puts them back to use. The record file is left as it is.

## /system/addon/settings

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| allow-unsigned | yes, no | no | - | Internal | MVP | yes | Permanent UI warning when on Changing it needs the `addon` permission (schema guard `addon`, A-3990). |
| trusted-keys | list of `<publisher>[,<publisher>]:<key>` | empty | - | Internal | MVP | yes | The operator's keys, each with the publishers it may sign for. The image's project key is always trusted and alone signs for `flintwall`. No expiry or revocation: a key is trusted until removed (A-335) Changing it needs the `addon` permission (schema guard `addon`, A-3990). |

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| uploaded | The upload directory | - | MVP | Each uploaded package with its size and time, and each upload in progress with the bytes so far (A-1881) |

## /system/settings

Box-wide settings that have no better home.

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| module-lock | yes, no | yes | - | `kernel.modules_disabled` | MVP | restart | Needs a reboot to turn off. Set after the watchdog driver has loaded. The core writes `MODULE_LOCK` to `/config/bootstrap/boot.conf`, and only when it differs, which the image's `fw-seal` reads at the next boot (A-1523). See [08-os-platform.md](../08-os-platform.md) |
| preload-modules | in-use, all | in-use | - | Modules loaded before the lock | MVP | restart | `in-use` is the core set and the modules the running config needs, from a map of interface kinds, and of the fields that ask for a driver (a loopback row, an HA instance with `use-vmac`, a container with a network, a `congctl` that is a module, A-4050), to modules written to `/config/bootstrap/modules.in-use` at each commit and read by `fw-modules` (A-1402). `all` means a first GRE or VXLAN tunnel needs no reboot, in exchange for code loaded whether it's used or not. `PRELOAD_MODULES` in the boot file is the choice (A-1523) |
| safe-mode-grace | duration, 10s-10m | 30s | - | Internal | MVP | yes | Read at each safe mode; the daemon's `--safe-mode-grace` is the value for a row that is unset. `E-SETTINGS-2` out of range (A-1523) |
| candidate-retention | duration, 1h-365d | 7d | - | Internal | MVP | yes | How long an untouched candidate is kept. `E-SETTINGS-2` out of range (A-1523) |
| history-retention | int commits (100-1000000), or duration (1d-3650d) | 2000 commits | - | Internal | MVP | yes | A number keeps that many commits, a duration keeps the commits of that age. A safe-mode checkpoint, a confirmation and a candidate keep older ones. `E-SETTINGS-3` for neither form or out of range (A-1523) |
| smt | yes, no | yes | - | `nosmt` on the kernel command line, in `org.zfsbootmenu:commandline` on `zroot/ROOT`, by `fw-platform smt on` or `off` | MVP | restart | Simultaneous multithreading. `on` runs both threads of each core, and as sibling threads share a core's buffers, code on one can read what the other leaves there: the kernel's warnings at each boot about MDS, MMIO Stale Data and VMSCAPE are this. `off` is one thread per core from the next boot, which closes that, at the cost of the second threads. The boot menu's own kernel keeps SMT, as it runs nothing untrusted, and changing consoles keeps `nosmt` (A-452) |
| lockdown | none, integrity | none, until it's run under the whole product | - | Kernel command line | Later | restart | `integrity` boots, and the watchdog and `efibootmgr` work under it (boot spike). `module.sig_enforce=1` is always on, with no setting, as nothing can usefully turn it off |

**Built** (A-452): `smt`. The core runs `fw-platform smt` to read the next boot's answer, and `fw-platform smt on` or `off` when config differs, which writes the property only when that answer changes. Verify reads it back. The daemon is told where fw-platform is with `--fw-platform`. Without it, as on a test daemon, `smt=no` is refused, E-SETTINGS-1, and the default needs nothing. The other MVP rows wait for M10 (A-469).

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| smt-active | `/sys/devices/system/cpu/smt/active` | - | MVP | a bool: whether sibling threads run now. Left out when the kernel has no SMT control |
| smt-control | `/sys/devices/system/cpu/smt/control` | - | MVP | The kernel's word as it is: `on`, `off`, `forceoff` (`nosmt=force`), `notsupported` (a CPU without SMT) or `notimplemented` |
| smt-next-boot | `fw-platform smt` | - | MVP | `on` or `off`: what the command line holds for the next boot, so a change waiting for a reboot shows beside `smt-active`. Empty when the daemon has no fw-platform |
| module-lock-active | `/proc/sys/kernel/modules_disabled` | - | MVP | a bool: whether the kernel is sealed now (A-1407) |
| module-lock-next-boot | `/config/bootstrap/boot.conf` | - | MVP | A bool: whether the next boot will seal the kernel, so a change waiting for a reboot shows beside `module-lock-active`. Left out when the daemon keeps no boot file (A-1407) |
| preload-next-boot | `/config/bootstrap/boot.conf` | - | MVP | The same for `preload-modules`. `in-use` is the modules the running config needs, from a map written to `modules.in-use` (A-1402, A-1407) |

### Validation

| Code | Level | Check | Tier |
|---|---|---|---|
| E-SETTINGS-1 | error | The setting smt=no was set on a daemon with no fw-platform, which cannot put nosmt on the kernel command line, so it would never take effect. |
| W-SETTINGS-1 | warning | A configured interface kind needs a kernel module that is not loaded while the kernel is sealed, so making it would fail; set preload-modules=all or module-lock=no and restart once. |
| N-SETTINGS-1 | notice | `smt=yes` while containers or third-party addons are installed: suggests `smt=no`, as code Flintwall didn't ship then shares cores with its own (A-452). Not built: no check raises it, though the addons and containers it waits for are there now | MVP (M9) |

## /system/health

Every alarm the box has now, one row per alarm, read from the core and never stored. An alarm is one per kind: a new reading for a raised kind moves its cause and keeps its `since`.

**Backend:** the core's alarm list and the alarm kinds in `internal/alarm`, which give each kind its default severity, object, help and source.

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| id | The alarm's kind | - | MVP | With the name of the thing after a colon where there is one, such as `disk-pool:zroot` |
| severity | The raise, else the kind's default | - | MVP | info, warning, error or critical. An alarm of a kind that declares none reads as warning |
| cause | The raise | - | MVP | Moves as the reading moves, without ending the alarm |
| since, changed | Internal | - | MVP | `since` is when it was raised and stays while it is; `changed` is when its cause or severity last moved |
| object, link | The kind's entry | - | MVP | The path it is about, and the row in it where the kind names one |
| source | The kind's entry | - | MVP | The part of the box that raises it |
| help | The kind's entry | - | MVP | What it means and what to do |
| acknowledged, acknowledged-by, acknowledged-at, comment | Internal | - | MVP | An acknowledged alarm stays listed |
| not-read-since | Internal | - | MVP | Set when the part of the box that raises the alarm could not be read: the alarm is kept as it was, not cleared |

### Actions

| Action | What it does | Tier |
|---|---|---|
| acknowledge | `id`, and a `comment`: mutes one alarm until it clears or becomes more serious than it was. Needs `write` on `/system/health`. Audited | MVP |
| unacknowledge | `id`: the alarm counts again. Audited | MVP |
| support-bundle | Streams a `tar.gz` of the config (secrets as references only), every object's status, the alarms and their history, seven days of logs except the connection log, the audit log, `dmesg`, the pool's status and history, `smartctl -x` per disk, chrony's tracking and sources, the firewall ruleset, and addresses, routes and rules on both families, and the versions. Never secrets, password hashes, TOTP seeds, keys, the connection log or the IP database. Over SSH it goes to stdout, over the API it is a download. Needs read on every path (A-1503). Redacting addresses is Later | MVP |

### Validation

- **E-HEALTH-1:** `acknowledge` or `unacknowledge` of an alarm that isn't raised. `no alarm {id} is raised`
- **E-HEALTH-2:** a sensor override whose `warn` is not below its `crit`.
- **E-HEALTH-3:** `support-bundle` by a user without read on every path.
- **E-HEALTH-4:** (retired, and not shown: the bundle is always a file to fetch, and `deliver=inline` is accepted and means the same, so there is no size to refuse at.) `support-bundle deliver=inline` over 32 MiB.

## /system/health/history

Read-only: alarms raised, cleared, changed in severity and acknowledged, newest first, read from the audit log. `since` and `kind` filter it.

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| time, kind, event, severity, detail, user | The audit log | - | MVP | `event` is raised, cleared, severity, acknowledged or unacknowledged. `user` is the operator for an acknowledgement and the box otherwise |

## /system/health/settings

The health settings, and the counts of alarms by severity.

**Backend:** hwmon (`/sys/class/hwmon`), thermal zones (`/sys/class/thermal`), EDAC (`/sys/devices/system/edac/mc`), the CPU's throttle counts, `/proc/meminfo` and `/proc/vmstat`.

### Settings

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| sensor-interval | duration, 10s-10m | 30s | - | Internal | MVP | yes | How often sensors, EDAC, throttle counts and memory are read |
| memory-warn | percent, 1-50, or none | 10 | - | Internal | MVP | yes | `MemAvailable` below this share of `MemTotal` for three readings in a row |
| ecc | yes, no | yes | - | EDAC `ce_count`, `ue_count` | MVP | yes | Where a driver is loaded |
| throttle | yes, no | yes | - | `core_throttle_count`, `package_throttle_count` | MVP | yes | A rise between readings |
| drift-alarm-after | duration, 1m-1d, or none | 10m | - | Internal | MVP | yes | A difference the reconciler cannot restore for this long is an alarm |

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| count-critical, count-error, count-warning, count-info | Internal | - | MVP | Unacknowledged alarms by severity |
| acknowledged | Internal | - | MVP | Acknowledged alarms, not in the counts |
| highest | Internal | - | MVP | The highest severity among unacknowledged alarms, or none |
| last-change | Internal | - | MVP | When an alarm last started, ended or changed severity |
| peer | The peer's heartbeat | - | MVP | On a pair: the peer's highest severity and counts (A-1506) |

## /system/health/sensor

A sensor's own limits, which override the driver's. A sensor is `<name>/<device>/<input>`, such as `coretemp/coretemp.0/Package id 0`, because hwmon's numbering changes between boots. A thermal zone is `thermal/<type>`.

### Settings

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| sensor | string | required | - | Key | MVP | yes | |
| warn | number, in the sensor's unit | none | - | Internal | MVP | yes | Replaces the driver's `max` or the first passive trip point |
| crit | number, in the sensor's unit | none | - | Internal | MVP | yes | Replaces the driver's `crit`. Above `warn` (E-HEALTH-2) |
| ignore | yes, no | no | - | Internal | MVP | yes | For a sensor that reads nonsense or is not fitted (a fan header with no fan, a chassis switch the case has none for). It is shown, as ignored, and never alarms, whatever it reads and even if it cannot be read or is gone; an alarm it had clears at the next reading. The row's own `comment` says why, and is shown beside the sensor (A-1502, A-4682) |

### Status (read-only)
Shown by [/system/health/sensor-reading](#systemhealthsensor-reading).


## /system/health/sensor-reading

Read-only: every sensor as it was last read. An input that is there and can't be read (a drive asleep, a chip that has gone) is unreadable, with the `health-sensor-unreadable` alarm and its other alarms held, never shown as 0 (A-2626). A sensor's id is `name/device/input`; where two sensors share one, or a thermal zone's type is shared, the id carries an ordinal that follows the kernel's probe order, and an override on such an id raises `health-sensor-ambiguous` (A-2626).

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| sensor, type, label | hwmon, thermal | - | MVP | `type` is temp, fan, in, power, curr, intrusion or thermal-zone |
| value, unit | hwmon, thermal | - | MVP | |
| warn, crit | The override, the driver, a trip point | - | MVP | With where each came from: override, driver, trip point or none |
| alarm | `*_alarm`, `*_fault` | - | MVP | The driver's own flag |
| judged | Internal | - | MVP | `no` when the sensor has no limit, is ignored or has no probe, and is shown only (A-1502) |
| ignored, ignore-comment | `/system/health/sensor` | - | MVP | Whether the sensor is set to be ignored, and why (A-4682) |
| no-probe | Internal | - | MVP | The reading is what an input with nothing wired to it gives: at or below -55 C, or 127 C and over with no limit to say it is hot. The value is left empty, the sensor never alarms, and `/system/resource` leaves it out of `temperatures` (A-4682) |
| reading-time | Internal | - | MVP | |

## /system/drift

Read-only: what's different between the kernel and the config, read fresh when asked for, as a commit or the state watcher last saw it. That's both what the reconciler is restoring or can't restore yet, and what nobody here made, which it leaves alone.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| object, expected, actual, owner, since | Reconciler | - | MVP | `owner` is the subsystem, or `external` for something Flintwall doesn't own |

### Actions
| Action | What it does | Tier |
|---|---|---|
| repair | Reapply desired state. A subsystem that fails doesn't stop the pass: only what follows it in the graph is skipped, and the rest is put right. The answer lists each failure (`failed`) and each part skipped (`skipped`: the subsystem, forward or reverse, how many changes, and which failure it waits for), as the `reconcile` alarm does (A-1358, A-1472) | MVP |

## /system/allocation

Read-only: every identity number the allocator has given out (marks, routing tables, zones, conntrack zones and the other pools), read from the allocator, never stored. A number belongs to its owner, a row's permanent id or a name, for good; when the owner leaves the running config it is retired, not freed, so a rollback gets the same number back and no new owner takes a mark old connections may carry (R-12). A pool whose numbers are all in use or retired refuses the next commit that needs one, and says to purge here (A-1135).

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| pool, owner, number, state | Allocator | - | MVP | `state` is `in-use` or `retired` |

### Actions
| Action | What it does | Tier |
|---|---|---|
| purge | Frees retired numbers in `pool`, one `owner`'s or all of them. A number a retained revision uses is kept, and named, unless `force=yes`; one in use is refused. Audited as `identity.purge` before anything is freed | MVP |

## /system/addresses/stale-literals

Read-only: the literal addresses and prefixes in the running configuration that W-ADDR-1 is about, so an operator can find those already there (the commit warning says only what a commit adds). A literal is listed when it is inside a prefix delegated now, or equals an address a DHCP client or a PPP session holds now, in either family: each changes when the delegation or the lease does. Each row says what to use instead, an interface's name or a dynamic alias. Read from the running configuration and what the box holds at this moment, never stored, by the same check as the warning (A-3645). A row of an object the reader may not read is left out. It is the box's own (HA scope `Never`).

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| object, row, field, value, advice | Running config and held addresses | - | MVP | `object` and `row` say where the literal is, `field` the setting, `value` the literal as written, and `advice` what it is inside or equal to and what to use instead |

## Codes with no section of their own

Codes the checks raise that no object section above describes, in order. Each says what it is about; the object or setting is in the message the operator sees.

| Code | Kind | What it says |
|---|---|---|
| E-ADDON | error | An addon's request was refused because the addon is not configured, is not enabled, or is not allowed to do what it asked. |
| E-MAXPUB | error | An addon has already published as many rows as it is allowed, so it cannot publish another. |
| E-OWNER | error | Only the addon or subsystem that owns managed state can write it, so this write by someone else was refused. |
| E-UPDATE-ARCH | error | The release is for another machine architecture than this box, so it cannot be installed. |
| E-UPDATE-AUTH | error | Activating that version would bring back the access settings of an older revision, and needs an acknowledgement with ack=auth. |
| E-UPDATE-DOWNLOAD | error | An update download was refused because this daemon cannot run the updater as its own user or manages no rules for download-via; stage a file and use file=. |
| E-UPDATE-ESP | error | The update preflight found no usable boot partition (ESP) on every disk, or one that is missing, not FAT or without the menu. |
| E-UPDATE-INDEX-CONFIG | error | The update settings are not usable for a check or download, for example source-ca names a disabled or untrusted certificate. |
| E-UPDATE-INDEX-FETCH | error | The release index could not be fetched from any source, or is not staged. |
| E-UPDATE-INDEX-MATCH | error | The release file is not the one the update index offered for that version, so it is refused before it is installed. |
| E-UPDATE-INDEX-OLD | error | The update index is older than the newest one this box has already accepted, so it is refused to stop a rollback to stale offers. |
| E-UPDATE-INDEX-STATE | error | The box's record of the last update index it accepted cannot be read or written, so the index's freshness cannot be checked. |
| E-UPDATE-MANIFEST | error | The manifest inside the release file is missing or not valid, so the release is refused. |
| E-UPDATE-MEMORY | error | The box has too little free memory to unpack and install the release. |
| E-UPDATE-MIGRATION | error | The running config cannot be migrated to the config schema of the release, so the update could not load it. |
| E-UPDATE-NO-TRIAL | error | The release cannot be tried before it is kept, because this firmware ignored the one-time boot request that a trial depends on. |
| E-UPDATE-PAYLOAD | error | The release file's payload is damaged or does not match its checksums, so it is refused. |
| E-UPDATE-POOL | error | The storage pool is not healthy enough to take an update, so the preflight check fails until the pool is repaired. |
| E-UPDATE-POOL-COMPAT | error | The release needs storage pool features that this pool does not have enabled, so the new version could not boot from it. |
| E-UPDATE-SELFTEST-ACCEPT | error | Accepting the result of a new version's self-test was refused, so the version is not recorded as having passed it. |
| E-UPDATE-SIG | error | The release file is not signed by a key this box trusts, so it is refused. |
| E-UPDATE-SPACE | error | There is not enough free disk space to install the release. |
| E-UPDATE-STEP | error | This box runs a version older than the release's minimum previous version, so the release cannot be installed directly; install the named stepping-stone version first. |
| E-UPDATE-UPLOAD | error | The uploaded file is not a release file that this box can stage. |
| E-UPDATE-USB | error | The file argument is not of the form usb:device/release-file, such as usb:sdb1/flintwall-1.1.0-x86_64.fwi; the scan-usb action lists the choices. |
| E-UPDATE-VIA | error | The setting download-via names a routing table that is no /routing/table row, so the updater would have no route at all. |
| E-ADDON-10 | error | The addon named in the request is not installed, or a logs request did not say which addon to read. |
| E-ADDON-11 | error | An addon still has config, so remove its /system/addon row and its own rows, commit, and then remove the addon. |
| E-ADDON-12 | error | The addon's log cannot be read on this box, so nothing can be shown. |
| E-ADDON-5 | error | A package asks for access that reaches the box's accounts, which only root or a user in the full group may install, update or revert to. |
| E-ADDON-6 | error | An addon file named in a request is not in the addon upload directory, so upload it first and then name it. |
| E-ADDON-7 | error | The addon host refused the request because the permissions the package asks for have not been approved by the caller. |
| E-ADDON-8 | error | The addon host refused the request because it would replace data the addon has kept, and replace-data was not given. |
| E-ADDON-9 | error | The addon host refused the request because the package is signed with a different key from the installed one, and accept-key-change was not given. |
| E-CT-79 | error | A container action that writes rows needs the name of a candidate configuration to write them into, and none was given. |
| E-CT-80 | error | Publishing a container port needs a protocol, a port and a from-zone, and at least one of them is missing. |
| E-CT-81 | error | The container has no network attached, so there is no address to publish a port on. |
| E-CT-82 | error | The from-zone, or the zone of the container's network, is not a zone in /firewall/zone, so the published port cannot be allowed. |
| E-CT-83 | error | The container's IPv6 address follows a delegated prefix and cannot be published automatically, so publish it by hand using a dynamic-ipv6-host alias. |
| E-CT-84 | error | Publishing was asked for an address family that the container does not have an address in. |
| E-CT-85 | error | The container's image is not a plain image reference, so there is no tag to check for an update. |
| E-CT-86 | error | The image tag already names the version being asked for, so there is nothing to update. |
| E-CT-87 | error | A registry's ca-certificate is disabled, is not a trusted certificate row, or has no certificate to trust yet, so the registry cannot be verified. |
| E-CT-88 | error | The container manager is not running, so this action cannot work: enable the container component and at least one container first. |
| E-CT-89 | error | The item cannot be removed because a container still uses it, so remove or change that container first. |
| E-CT-90 | error | The upload file name given does not match a file in the container upload directory. |
| E-CT-91 | error | Destroying an orphan dataset needs the dataset name exactly as the orphan-datasets status shows it. |
| E-CT-92 | error | A container component is already installed, so use update to change its version instead of install. |
| E-CT-93 | error | This action is refused while the container system is enabled, so set disabled=yes in /container/settings first. |
| E-CT-94 | error | No available container component fits this control plane to update to, and none is installed, so use install instead. |
| E-CT-95 | error | The chosen component version is not older than the installed one, so rollback does not apply: rollback returns to a kept older version. |
| E-CT-96 | error | No available container component fits this control plane, so nothing can be installed. |
| E-CT-97 | error | No kept container component version older than the current one fits this control plane, so there is nothing to roll back to. |
| E-DISK-10 | error | The disk action needs the disk or partition to act on named, and none was given. |
| E-DISK-11 | error | The disk action needs the platform helper fw-platform to read or change the disks and boot partitions, and this daemon has none. |
| E-DISK-12 | error | The drive is present now, so forget does not apply: forget is only for a drive that has been taken out. |
| E-DISK-9 | error | A disk action was given a value it does not accept: a self-test type must be short, long or abort, and scrub and trim take start, pause or stop. |
| E-SNAP-6 | error | A snapshot request was refused because the named snapshot does not exist; the message says which argument. |
| E-SNAP-7 | error | Restoring an addon or container dataset needs its host to stop and start it, and this daemon has none. |
| E-SNAP-8 | error | The snapshot's boot environment is not mounted, so its snapshots cannot be read; only the running boot environment's configuration can be restored. |
