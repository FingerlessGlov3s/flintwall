# Boot and update spike (M0): results

Run in disposable VMs on Proxmox: Alpine 3.24, `linux-lts` 6.18.60, OpenZFS 2.4.4, ZFSBootMenu 3.1.0, OVMF. This proves the design in a VM. Nothing here has touched real hardware.

## Recommendation

**Keep ZFSBootMenu, and build our own.** Trial boots work, and automatic revert is real. Every failure injected after the watchdog was armed came back on the old version with no human action. The one failure that doesn't recover by itself is the one the spec already expects: a hang before anything has armed the watchdog. A power cycle then returns to the old version.

The design in [09-updates.md](../../../docs/spec/09-updates.md) needs these changes. Each was found by running it, and the sections below have the evidence.

| # | Change | Why |
|---|---|---|
| 1 | `watchdog.stop_on_reboot=0` goes **only in the trial's EFI**, not on ZFSBootMenu's kernel generally | With it on every boot, the first build reset itself about 2 minutes into every normal boot. ZFSBootMenu had started the chipset's timer, kexec no longer stopped it, and the OS doesn't touch that timer |
| 2 | The trial is a **second EFI file**, `TRIAL.EFI`, with `zbm.prefer=` in its own embedded command line. No arguments in the boot entry | Arguments do reach the EFI on this firmware, but they replace the whole embedded command line, and the spec already expects some firmware to drop them. A copy works either way, for 69 MB on the ESP, rewritten once per update |
| 3 | **Don't re-arm in the initramfs.** No driver and no feeding until the health check starts, and the health check itself does the feeding | One timer then covers kexec, initramfs and every service. A separate feeder would keep a stuck boot alive for ever |
| 4 | Add `watchdog.handle_boot_enabled=0` to the OS's kernel arguments, and open the device right after loading a driver | The two drivers do opposite things on load. `i6300esb` stops a running timer. `iTCO_wdt` keeps it, and the kernel then feeds it unasked until someone opens the device. Either way a hang there is never reset |
| 5 | `/etc/fstab` needs a `/` line with `ro` | Without one, OpenRC runs `mount -o remount,rw /`, which **overrides `readonly=on`**: `zfs get` says `off temporary`, and `/` is writable |
| 6 | Set `org.zfsbootmenu:rootprefix=root=ZFS=` on `zroot/ROOT` | ZFSBootMenu guesses from `os-release`, and the image has no `alpine-release`. The guess, `root=zfs:`, makes Alpine's init panic |
| 7 | A trial is marked by a dataset property, not by "root differs from `bootfs`" | Otherwise an operator picking an old version from the menu has that committed without being asked |
| 8 | The module allowlist is wrong in both directions | See [Module sealing](#8-module-sealing). `act_ctinfo` doesn't exist in Alpine's kernel. `efivarfs`, `nft_chain_nat`, `nf_log_syslog`, `nf_flow_table_inet`, `vfat` and `nls_utf8` are missing, and without `efivarfs` no trial can be armed |
| 9 | Sealing moves to after the watchdog driver loads | The trial loads the driver at the health check, so sealing earlier would stop it |
| 10 | The boot menu appears on **one** console, not both | ZFSBootMenu uses the last `console=`. The spec says the menu appears on serial and display at once, which it doesn't |
| 11 | Installer: take network boot out of `BootOrder` | With our entries gone and network boot listed first, firmware spent 4 minutes on PXE and HTTP before trying the disk |
| 12 | The image needs something that writes GPT and makes FAT, or the core does it | `/system/disk attach` can't partition with what's in the spec's list. BusyBox has `mkfs.vfat` but nothing for GPT |
| 13 | M1 builds delete `apk-tools` and `mkinitfs` by file list | `apk del` refuses: `linux-lts`, `zfs` and `zfs-lts` depend on them |
| 14 | Microcode has to be prepended to the initramfs | ZFSBootMenu passes one initrd, so `intel-ucode.img` in `/boot` is never loaded. Prepending boots fine, and adds 15 MB |

**Why our own build:** upstream's release EFI boots everything and runs our hook from the ESP, and on a VM with an `i6300esb` that's enough: a hang reverted, and a healthy trial committed ([03f](evidence/tests/evidence-03f-upstream.log)). It can't drive the reference box's watchdog, though. It has `iTCO_wdt`, but neither `lpc_ich` nor `i2c_i801`, which create the device `iTCO_wdt` binds to, and modules have to match its kernel exactly. Our build takes 22 seconds with upstream's container and adds 2.5 MB. It also gives us `panic=10` and the hook inside the image.

## What was built

| | |
|---|---|
| Box | A VM (`VMID`, 902 by default): q35, OVMF with no Secure Boot keys, 4 GB, 4 cores, `i6300esb` set to reset, serial console, no display except where noted. `boot: c`, so no bootindex reaches OVMF, which would otherwise rewrite `BootOrder` on each boot |
| Build machine | A second VM: Alpine's cloud image |
| Disk | GPT: 512 MiB ESP, the rest `zroot`. `ashift=12`, `autotrim=on`, `compatibility=openzfs-2.3-linux`, `compression=lz4`, `atime=off`, `xattr=sa`, hostid `0f1157a1` |
| Datasets | `zroot/ROOT/fw-<version>` (`canmount=noauto`, `readonly=on`), `zroot/data/config-<be>`, `log`, `metrics`, `state`, `ip-database`, and `zroot/reserved`, as in the spec |
| Image | `apk --root` from the spec's package table, plus `busybox-openrc` and `busybox-mdev-openrc`, without which nothing fills `/dev` |

Test versions are identical except for a version file. Failures are injected with `fw.fault=` on the trial's kernel command line, or by damaging its dataset.

## 1. Does ZFSBootMenu boot Alpine?

**Yes.** Both upstream's release EFI and our build boot `linux-lts` from a boot environment with Alpine's initramfs. `features` is `base ata scsi nvme usb virtio zfs zfshost`, where `zfshost` adds `/etc/hostid`.

Embedding what we need:

| | Upstream's release EFI | Our build |
|---|---|---|
| Kernel arguments | Rewrite the `.cmdline` section, as upstream's `zbm-kcl` does | Set at build time, then padded the same way |
| Hooks | `zbm.hookroot=` to a directory on the ESP | Inside the image, through `zfsbootmenu_early_setup` in a dracut config |
| Extra drivers | Not possible without its kernel's exact modules | `add_drivers` in the dracut config |
| Size | 66.6 MB | 69.2 MB |
| Reproducible | Upstream signs a hash list, which we check | **No.** Two builds differ in 54 million bytes. M1's "two builds match" doesn't hold here without work |

The `.cmdline` section is padded to 1,024 bytes, so that a small Go tool can rewrite it in place on the box, with no `objcopy` in the image.

ZFSBootMenu runs Void's kernel 6.18.2 and OpenZFS 2.4.0, and the OS runs Alpine's 6.18.60 and 2.4.4. `compatibility=openzfs-2.3-linux` keeps the pool readable by both.

**Traps:** the root prefix (change 6), and a boot loop with no way out once a bad version is the default: first boot panicked every 34 seconds until stopped, by design of `panic=10`.

## 2. One-shot trial boot

Evidence: [02-trial-boot](evidence/tests/evidence-02-trial-boot.log).

| Entry | Does firmware pass it? | Result |
|---|---|---|
| `\EFI\ZBM\ZFSBOOTMENU.EFI`, arguments = whole command line plus `zbm.prefer=` | Yes | Works. The stub uses the arguments when Secure Boot is off |
| Same, arguments = only `zbm.prefer=` | Yes | Boots the right version, and **loses everything else**: the serial console, the menu timeout, and `stop_on_reboot=0`, so the watchdog stops at kexec. On upstream's EFI the hook goes too. The arguments replace the embedded line, they don't add to it |
| `\EFI\ZBM\TRIAL.EFI`, no arguments, `zbm.prefer=` in its `.cmdline` | Nothing to pass | Works. **Recommended** |
| Plain reboot from a trial, before any commit | | Back on the old version |
| Trial file truncated | Firmware fails to load it, then follows `BootOrder` | Back on the old version, 20 s |

`efibootmgr -C` makes the entry without adding it to `BootOrder`. `-c` would put it first. The firmware cleared `BootNext` as the spec says, and `BootCurrent` showed the trial entry.

`fw-update trial` takes 0.4 s, which includes writing `TRIAL.EFI` to the ESP, though not necessarily to the disk. `zbm.prefer=<be>!` makes the pool mandatory.

## 3. Watchdog from ZFSBootMenu to the new OS

**It survives kexec with `watchdog.stop_on_reboot=0`, and doesn't without it.** The research's warning was right. Evidence: [03-watchdog](evidence/tests/evidence-03-watchdog.log), [03e-itco](evidence/tests/evidence-03e-itco.log).

Times come from the serial log's timestamps.

| Case | `i6300esb`, 60 s | `iTCO_wdt` on q35, 60 s |
|---|---|---|
| Control: hang, `stop_on_reboot` at its default | Still hung after 120 s | Still hung after 200 s |
| Hang in sysinit, `stop_on_reboot=0` | **Reverts.** Reset 60 s after arming | **Reverts.** Reset 120 s after arming |
| Hang in the initramfs | Reverts | Not run |
| Stuck health check | Reverts, 60 s after it stuck | Not run |
| Panic, `panic=10` | Reverts | Not run |
| Panic, no `panic=` | Reverts, by watchdog alone | Not run |
| After a commit, feeder stopped | Resets at 64 s, stays on the new version | Not run |
| Driver loaded, device not opened, then a hang | **Stuck.** The driver stops the timer: lock register goes from `02` to `00` | **Stuck.** The driver keeps the timer, and the kernel feeds it |
| As above, `watchdog.handle_boot_enabled=0` | Not applicable | Reverts |
| Healthy trial | Commits | Commits, and stays up through 200 s idle |

`iTCO_wdt` resets on the second expiry, so `heartbeat=60` means 120 s. Set it with that in mind.

**How the first design failed:** a q35 VM has both watchdogs, and on this model the TCO timer runs from reset. Our build's `lpc_ich` let `iTCO_wdt` bind inside ZFSBootMenu, which cleared the chipset's no-reboot bit and left it running. With `stop_on_reboot=0` on every boot, kexec no longer stopped it, and a healthy, idle box reset after 126 s. The fix is change 1, tested in `03e` case 2: on a normal boot the counter stays frozen at `0x64` and nothing resets. Whether real firmware leaves this timer running isn't known, so the fix matters there too. The tests with `i6300esb` keep the TCO timer out of the way with `module_blacklist=iTCO_wdt`.

**During a trial the menu is on a timer.** An operator who pressed Escape during a trial was reset 64 s later, and the box came up on the old version with an alarm. The hook arms only when `zbm.prefer=` is on the command line, so a normal boot's menu held for 150 s with no reset, and Enter then booted it ([10b](evidence/tests/evidence-10b-menu.log)).

## 4. Commit

**Works.** On a passing health check: `zpool set bootfs=`, the trial property set to `committed`, `zpool sync`, then the feeder starts. A plain reboot then stays on the new version, through the normal entry. Pool properties can be set with `readonly=on` on the dataset. After a commit, nothing reverts by itself: a later panic loops on the new version.

## 5. Read-only root under OpenRC

**It boots and runs.** `touch` fails on `/`, `/etc`, `/usr` and `/var`, `zfs get` reports `readonly on local`, and no service crashes. Evidence: [05-readonly](evidence/tests/evidence-05-readonly.log).

| Path | What happens read-only | Fix |
|---|---|---|
| `/` | OpenRC's `root` service remounts it writable | `/` with `ro` in fstab. **Change 5** |
| `/run`, `/run/lock`, `/var/run`, `/var/lock` | Fine | OpenRC's tmpfs, and baselayout's symlinks |
| `/tmp`, `/var/tmp` | Fine | tmpfs in fstab, with `noexec,nosuid,nodev` |
| `/etc/resolv.conf` | Fine | Symlink to `/run` |
| `/etc/ssh` host keys | `sshd` would generate into `/etc` and fail | `sshd_disable_keygen=yes`, and `HostKey` on `zroot/data/state` |
| `/var/log` | Fine | `zroot/data/log` |
| `/var/lib/misc/dnsmasq.leases` | **`dnsmasq` won't start** | Move to `zroot/data/state` |
| `/var/lib/dhcpcd` | Starts, logs `cannot write duid`. A new DUID each boot would change the IPv6 lease (inferred) | Move to `zroot/data/state` |
| `/var/lib/net-snmp` | Starts, logs errors | Move to `zroot/data/state` |
| `/var/lib/chrony` | Starts, no complaint yet. Drift and NTS cookies couldn't be saved (inferred) | Move to `zroot/data/state` |
| `/root/.ash_history` | Shell history is lost silently | Point `HISTFILE` at tmpfs, or live with it |
| Mountpoints | ZFS can't create them under a read-only root | Must exist in the image |

Other things found:

- `unbound`, `crond`, `sshd`, `syslog` and `nft`, `tcpdump`, `ss`, `wg`, `conntrack`, `smartctl`, `ethtool`, `zpool`, `zfs` and `efibootmgr` all run. `radvd` needs a config, which has nothing to do with the root.
- OpenRC mounts `/run` without `noexec`, though the spec's table has it. Remounting with `noexec` worked, and restarting `sshd` afterwards was fine. It needs an explicit step.
- `bootmisc` prints `/ is not writable; unable to clean up underlying /run`, which is harmless.
- A clean reboot works, with every dataset unmounted.
- `/etc/motd` tells the operator to run `setup-alpine`, and M1 should replace it.

## 6. Delivering an update

Works, and refuses what it should. The file is a 64-byte signature, a 4,096-byte manifest, then the tar. Fixed sizes mean nothing is parsed before the signature is checked. The manifest holds the tar's hash, which is checked before the tar is opened.

| Tamper | Result |
|---|---|
| Signature changed | Refused: `signature does not match` |
| Manifest changed | Refused: `signature does not match` |
| One byte of the tar changed | Refused: `payload hash does not match` |
| Truncated | Refused: `too short` |
| After all four | No dataset left behind |

| | Full `/lib/modules` | Pruned |
|---|---|---|
| Update file | 330.7 MB | 179.6 MB |
| With `zstd -19` (not implemented) | 264 MB | 128 MB |
| Verify and extract on the box | 2.9 s | About 1 s |
| Boot environment on disk, lz4 | 291 MB | 145 MB |

Those times are on fast virtual disks on the host, and the extract isn't followed by a sync, so they'll be slower on the reference SSD. The verifier is a 2.1 MB static Go binary.

**Not covered:** preflight checks, the anti-rollback counter, key rotation, and `zbm.efi` inside the update. Extraction uses BusyBox `tar`, which doesn't restore xattrs or file capabilities. Nothing in this image needs them, but M1 should check.

Config cloned per version as the spec describes: `zroot/data/config-fw-1.1.0` is a clone of a snapshot of the old one, with `canmount=noauto`.

## 7. Failure list

Every "Yes" is measured on the serial log, with nothing done to the box after the reboot. The time runs from `reboot` to the old version answering SSH, with a 60 s watchdog. Evidence: [07-failures](evidence/tests/evidence-07-failures.log) and [03-watchdog](evidence/tests/evidence-03-watchdog.log).

| Failure | What happens | Recovers by itself? | Time |
|---|---|---|---|
| Kernel panic, `panic=10` | Reboots, firmware follows `BootOrder` | **Yes** | 48 s |
| Kernel panic, no `panic=` | Watchdog | **Yes** | 87 s |
| Hang in sysinit | Watchdog, armed in ZFSBootMenu | **Yes** | 89 s |
| Hang in the initramfs | Same | **Yes** | 88 s |
| Stuck health check | Watchdog, re-armed when the check started | **Yes** | 107 s |
| Bad root: `/sbin/init` missing | `switch_root` fails. Alpine's init exits rather than opening a shell because `panic=` is set, so the kernel panics | **Yes** | 47 s |
| Bad root: truncated initramfs | Alpine's init fails, panic | **Yes** | 46 s |
| Bad root: truncated kernel | kexec into it resets the machine | **Yes** | 31 s |
| Bad root: no kernel in the dataset | ZFSBootMenu falls through to its menu and waits. Watchdog | **Yes** | 87 s |
| Missing dataset: trial's boot environment gone | `zbm.prefer` finds nothing, so there's no default, and the full menu waits. Watchdog | **Yes** | 87 s |
| Missing dataset: `config-<new>` | Health check fails, reboots | **Yes** | 79 s |
| Missing dataset: shared, such as `metrics` | Health check fails, reboots. **The old version is missing it too** | **Yes, to a box still damaged** | 70 s |
| Config fails health check | Health check fails, reboots. The old config is untouched | **Yes** | 79 s |
| Trial EFI unreadable | Firmware moves on | **Yes** | 20 s |
| ZFSBootMenu's kernel panics before its hook | `panic=10` in our build. Upstream's has no `panic=` and would sit there (from its command line, not run) | **Yes**, our build only | Under 90 s |
| ZFSBootMenu hangs before its hook | Nothing armed | **No.** Still stuck after 150 s. A power cycle returns to the old version, and marks the trial failed | Manual |
| Firmware hangs, or ignores `BootNext` | Not testable on this firmware | Must be tested per board, as the spec says | |

Every automatic case also ended with `bootfs` unchanged and an alarm on the old version, with one exception: when the trial's boot environment is gone, nothing is left carrying the `pending` mark, so the box goes back **without an alarm**. The real one should keep the trial's state somewhere that survives this.

Health check failures take longer here only because the spike's check retries for 30 s. Hang times follow the 60 s test timer, and with the spec's 2 minutes they'd be a minute longer. On `iTCO_wdt` a hang took 149 s with `heartbeat=60`.

### The gaps

- **Hang before the hook.** Firmware, the EFI stub and ZFSBootMenu's kernel up to its first hook, about 2.5 s here. Tried closing it: the old OS arms the watchdog and reboots without stopping it. On this VM the reset stops the timer, so that doesn't work here. Real chipsets may differ, so it's worth a try on the reference box.
- **Boots that fail before the OS can run `fw-trial-check` raise the alarm on the next good boot,** which works. But the logs from the failed attempt are only there if it got as far as mounting `/var/log`.
- **A bad version after commit** has no automatic way back, by design. It needs the menu or `/system/update/boot-environment`.
- **Damage to the old version** can't be helped. A shared dataset gone means the health check fails, the box goes back, and the old version still has the same problem, with no way to tell it apart from a bad update.
- **A healthy trial that never starts its check** isn't possible in this design, because no one feeds the timer until the check runs. That's why change 3 matters.
- **A normal boot that hangs after the feeder starts** stays hung. The feeder is a separate process there. The real core should feed from its main loop.
- **`panic=10` on a version that's the default** boot-loops for ever.
- **Watchdog resets on real hardware** aren't tested at all.

## 8. Module sealing

**Sealing works.** Evidence: [08-modules](evidence/tests/evidence-08-modules.log). After `kernel.modules_disabled=1`:

- `modprobe dummy` fails with `Operation not permitted`, and `sysctl -w kernel.modules_disabled=0` fails.
- With only a small list loaded, `nft` can't even open its netlink socket, and nothing about that is obvious until a rule fails. So the firewall modules can't be left to autoload.
- With the whole allowlist preloaded (146 modules, 16 MB of kernel memory), every nft expression, NAT type, flowtable, tunnel, qdisc and interface kind tested works.
- A sealed box can arm a trial, as long as `vfat` and the `nls` modules were loaded first.

**Pruning saves 131 MB:** `/lib/modules` goes from 172.8 MB and 3,779 files to 41.5 MB and 148 files. The spec's "4 MB" leaves out ZFS: `zfs.ko.gz` is 33.6 MB and `spl.ko.gz` 1.5 MB, so everything else is about 6 MB.

**Allowlist corrections:**

| Module | Finding |
|---|---|
| `act_ctinfo` | **In the spec, doesn't exist.** `CONFIG_NET_ACT_CTINFO` isn't set in Alpine's kernel. `act_connmark` is there |
| `efivarfs` | **Missing.** Without it `efibootmgr` says `EFI variables are not supported`, so no trial can be armed |
| `nft_chain_nat` | **Missing.** Without it, any `type nat` chain fails |
| `nf_flow_table_inet` | **Missing.** Without it, an `inet` flowtable fails |
| `nf_log_syslog` | **Missing.** A soft dependency of `log` rules, so nothing pulls it in |
| `vfat`, `nls_cp437`, `nls_utf8` | **Missing.** The ESP won't mount. `CONFIG_FAT_DEFAULT_IOCHARSET` is `utf8`, so without `nls_utf8` the mount fails with `Invalid argument` |
| `lpc_ich` | **Missing.** The route to `iTCO_wdt` on older chipsets, and on q35 |
| `usbhid`, `hid_generic` | **Missing.** Needed for a USB keyboard on the console (from the kernel config, not tested) |

A module missing from the list fails quietly, and the first version of the pruned image passed its trial with no watchdog at all. So the health check now requires one, and T-OS-1 should check these.

**Stray devices are prevented.** Each with its control:

| Setting | With it | Without it |
|---|---|---|
| `numdummies=0` | Nothing | `dummy0` |
| `numifbs=0` | Nothing | `ifb0`, `ifb1` |
| `max_bonds=0` | Nothing | `bond0` |
| `net.core.fb_tunnels_only_for_init_net=2` | Nothing, with all tunnel and interface modules loaded | `gre0`, `gretap0`, `erspan0`, `tunl0`, `sit0` |

The sysctl has to be set before the module loads, so it's in early boot, not the `sysctl` service.

**`module.sig_enforce=1` and `lockdown=integrity`** both boot, alone and together. ZFS loads, because Alpine signs it (`Alpine Linux kernel key`), and the watchdog and `efibootmgr` still work. These are safe to add. They apply to the OS, and they don't affect ZFSBootMenu's kernel or its kexec.

## 9. Mirror

**Works.** Evidence: [09-mirror](evidence/tests/evidence-09-mirror.log).

| Step | Result |
|---|---|
| `zpool attach zroot sda2 sdb2` | Single to mirror, with 600 MB resilvered in 1 s |
| ESP on both | `mkfs.vfat` and a copy, verified with `diff -r` |
| Second boot entry | `efibootmgr -c -d /dev/sdb` |
| Trial with a mirror | `TRIAL.EFI` written to both ESPs |
| Disk 1 removed | Boots, `DEGRADED`, health check passes, 20 s |
| Disk 1 back | Rejoins, resilvers 504 KB |
| Disk 2 removed | Boots through disk 1's entry, `DEGRADED`, 24 s |
| Blank NVRAM, disk 1 only | Boots through `\EFI\BOOT\BOOTX64.EFI`, 24 s |
| Blank NVRAM, disk 2 only | Same, 20 s |
| Our entries deleted, old NVRAM | **Boots after 271 s.** Network boot comes first in `BootOrder`. Change 11 |

ZFSBootMenu refuses read-write operations on a degraded pool, but it boots from it, and the OS imports it normally.

The second disk's partition table was copied on the host with `sgdisk`, because the image has no partitioning tool. Change 12.

## 10. Sizes and boot time

All from the final build. Power on to SSH, five runs: **18.9 to 20.0 s**, including the 3 s menu timeout. See [00-baseline](evidence/tests/evidence-00-baseline.log).

| Phase | Seconds |
|---|---|
| `qm start` to firmware handing over to ZFSBootMenu | 6.7 |
| ZFSBootMenu's kernel, import, to the countdown | 3.4 |
| Countdown (`zbm.timeout=3`) | 3.0 |
| kexec to OpenRC starting | 5.2 |
| OpenRC to login prompt | 1.6 |

So the spec's 90 s downtime target looks comfortable, though a real board's firmware is the unknown. A trial boot adds no time on the good path.

| Size | Full `/lib/modules` | Pruned |
|---|---|---|
| Boot environment, files (`logicalreferenced`) | 320 MB (326 M) | 177 MB (177 M) |
| Boot environment, on disk with lz4 | 291 MB | 145 MB |
| `initramfs-lts` | 54.1 MB | 42.1 MB |
| `vmlinuz-lts` | 14.6 MB | 14.6 MB |
| Packages installed | 126 | 126 |

| ESP | |
|---|---|
| ZFSBootMenu EFI, our build | 69.2 MB |
| ZFSBootMenu EFI, upstream's release | 66.6 MB |
| Used, with main and fallback | 135 MB of 512 MiB |
| Used, with `TRIAL.EFI` as well | About 204 MB of 512 MiB |

**The spec's 100 to 150 MB estimate holds only on disk.** Uncompressed it's 177 MB. Of that, `/boot` is 80 MB, more than the rest of the system. `zfs.ko.gz` is stored twice, in `/lib/modules` and in the initramfs, and `System.map` (7 MB) and `intel-ucode.img` (15 MB) aren't used by anything. Removing `System.map` and the second `zfs.ko.gz` should reach about 136 MB (inferred, not built).

With everything preloaded and sealed, the box uses 173 MB of 3.8 GB. `zfs_arc_max` on the command line is honoured.

## Serial console

- `qm terminal` works as a real operator would use it: logged in as root over `/dev/ttyS0` and ran commands. Firmware, the menu, kernel messages and login are all on serial.
- ZFSBootMenu's menu takes keystrokes over serial: Escape reaches the menu, Ctrl-R a recovery shell.
- **With a display as well,** kernel messages and login appear on both, but [the menu only on serial](evidence/display-during-menu.png), when serial is the last `console=`. Swapping the order would swap that. Choosing one at install, in `/system/console`, is simple. Showing the menu on both isn't something ZFSBootMenu does (read from its source, `control_term`).

## Measured and inferred

| Measured, in this VM | Inferred or read, not run |
|---|---|
| All of the sections above, except as marked here | Real firmware honours `BootNext`, and passes arguments |
| kexec keeps the `i6300esb` and q35 TCO timers running with `stop_on_reboot=0`, and stops them without | The same on the reference box's chipset, with `i2c_i801` rather than `lpc_ich` |
| Driver probe stopping `i6300esb`, and keeping TCO running | `iTCO_wdt`'s behaviour matches on real hardware. It's from the driver's source, as well as the emulated device |
| Module list loads and works, on virtio hardware | `igb`, `ahci`, `nvme`, `tpm_*` load on real hardware |
| | Early microcode actually applying. A VM can't show it, only that the prepended initramfs boots |
| | Write wear, or how times scale on a real SSD |

The emulated TCO timer is a model. It starts running at reset, which real firmware may not do, and QEMU's reset stops `i6300esb`, which a real chipset's reset may not.

## What this didn't get to

- Anything on real hardware. This all still has to be done on the reference box: `BootNext`, a real watchdog reset, `iTCO_wdt` through `i2c_i801`.
- `zbm.efi` inside an update, and updating ZFSBootMenu itself.
- Preflight checks, anti-rollback, key rotation.
- Reproducible builds of the image. `fw-*` and the tar aren't checked for this, and ZFSBootMenu doesn't reproduce.
- A real update across Alpine releases (T-UPD-2). All versions here share one kernel.
- Encrypted datasets, TPM, and Secure Boot, which is not in 1.0.
- The display's menu with a real keyboard.
- The hang tests for `iTCO_wdt` in the initramfs, stuck check and panic cases. The `i6300esb` runs cover them, and only the driver differs.

## Reproducing

`PVE_HOST=<proxmox address> sh run-all.sh`, from any machine that can reach the host as root. It takes about two hours, nearly all of it waiting on watchdogs. On Windows, also set `SSH_BIN` to the system's `ssh.exe`.

| Path | What it is |
|---|---|
| [run-all.sh](run-all.sh) | The whole sequence, by stage |
| [host/create-vms.sh](host/create-vms.sh) | The two VMs |
| [builder/build-rootfs.sh](builder/build-rootfs.sh) | One boot environment, as a tar. **Starting point for M1's image build** |
| [builder/prune-modules.sh](builder/prune-modules.sh), [module-allowlist.txt](builder/module-allowlist.txt) | Pruning, and the corrected list |
| [builder/make-zbm-own.sh](builder/make-zbm-own.sh) | Our ZFSBootMenu |
| [builder/make-zbm-upstream.sh](builder/make-zbm-upstream.sh) | Upstream's, with a new command line |
| [builder/make-disk.sh](builder/make-disk.sh), [install-be.sh](builder/install-be.sh) | Whole disk |
| [overlay/](overlay/) | What goes on top of the packages: services, `fw-update`, `fw-trial-check`, `fw-health` |
| [zbm/hooks/](zbm/hooks/) | The hook that arms the watchdog |
| [update/fwimage/](update/fwimage/) | Signing, verifying, rewriting an EFI's command line |
| [tests/](tests/) | One script per question, run on the Proxmox host. Each uses `pass` and `fail`, with controls |
| [evidence/](evidence/) | `tests/`: each test's output, all ending in `RESULT: all passed`. `serial/`: the serial log for each case, without kernel probing. `first-attempts/`: the failures that led to changes 1, 5 and 6, from earlier builds |

The fault injection in `fw-fault`, `fw-trial` and `fw-trial-check` is spike-only, as is passwordless root on the console. Neither belongs in the real image.
