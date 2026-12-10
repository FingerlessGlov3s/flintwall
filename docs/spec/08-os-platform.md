# OS platform

Flintwall is an appliance built from Alpine Linux packages, on ZFS. The base OS is as small as it can be, so there's less to attack and less to patch. Facts and sources are in [platform-facts.md](../design/platform-facts.md).

Sizes here are measured from the image M1 builds, unless they say otherwise.

## Target hardware

| | Minimum | Recommended | Reference box |
|---|---|---|---|
| CPU | x86_64, 2 cores | 4 threads | i3-7100U, 4 threads |
| RAM | 4 GB | 8 GB for HA, containers or a full BGP table | 3.9 GB |
| Disk | 32 GB SSD | Two SSDs, mirrored | One 119 GB SSD |
| NICs | 2 | Depends on use | 6x Intel I211, `igb` |
| Firmware | UEFI | UEFI | UEFI |
| TPM | Optional | TPM 2.0 for sealing secrets | None |
| Watchdog | Strongly recommended | Hardware watchdog | `iTCO_wdt` present |

4 GB holds the full feature set at once, with a 512 MiB ARC and about 1.6 GiB to spare, on IPv4 and IPv6, as the [memory spike](../../test/spikes/memory/README.md) measured with two generated full tables. 8 GB is for more than that: more than two full tables, or more container memory than the spare. Kernel routes cost about 118 B each on IPv4 and 734 B on IPv6.

arm64 is not built for 1.0, though nothing in the design should assume x86 (D-08).

## Package policy

**Rule: the image contains Alpine `main` packages, plus the few we have good reason to build: BIRD (D-78) and keepalived (D-78), from Alpine's community recipes, and `libnetfilter_conntrack`, rebuilt from Alpine's recipe with our patch (D-80). All three are in the image since A-1699; the build stops if the core names a program the image lacks (A-1700).**

Alpine's `main` repo gets about 2 years of security support, but `community` gets only about 6 months, ending at the next stable release. In practice, the two versions of `bird` checked had no commits at all after that point. Flintwall moves to each stable release within about 8 weeks (D-18), so a `community` package is out of support for up to 8 weeks each time, and an urgent fix in that gap is a reason to compile it. Anything else needed from `community` is replaced.

| Package from `community` | What we do |
|---|---|
| `bird` | Compiled by us at the latest release (D-78), from Alpine's newest recipe with `--disable-libssh`, which only loses RPKI over SSH. It carries [our patches](../../image/patches/README.md) until upstream fixes those bugs (D-80), and T-BGP-4 runs on every build |
| `libssh` | Not needed, as above |
| `keepalived` | Compiled by us, as BIRD is (D-78), with no firewall backends, IPVS or SNMP. Only used on an HA pair, in its VRRP-only mode. It links only `libcrypto`, already in the image (A-1699) |
| `lldpd` | Small Go implementation. The package would pull 17 packages and 14 MiB |
| `tpm2-tools` | `go-tpm` in the core. The package would pull 26 packages and 15 MiB |
| `kexec-tools` | Not needed. ZFSBootMenu carries its own |
| `traceroute` | Go implementation in `/tool/traceroute` |
| `usbmuxd`, `libimobiledevice-progs`, with `libimobiledevice`, `libimobiledevice-glue`, `libplist`, `libusbmuxd` and `libtatsu` | Taken from `community` as it is, by tag (`name@community`), an exception made for iPhone pairing: a box whose only uplink is a tethered iPhone needs it to get online (A-3302). They run unprivileged, only while a phone needs them (A-3303, A-3304). Not on the v3.23 test branch |

### What's in the image

| Group | Packages |
|---|---|
| Base | `alpine-baselayout`, `busybox`, `busybox-openrc`, `busybox-mdev-openrc`, `musl`, `openrc`, `ca-certificates-bundle`, `kmod`. The two `busybox-*` packages fill `/dev` and provide `sysctl`, and the box doesn't come up without them. Their `syslog` service isn't used: `flintwall-logd` owns `/dev/log` (A-435) |
| Kernel | `linux-lts` (pruned), `linux-firmware-none`, `linux-firmware-rtl_nic`, `intel-ucode`, `amd-ucode` |
| ZFS | `zfs`, `zfs-libs`, `zfs-lts` |
| Firewall | `nftables` |
| PPP | `ppp-daemon`, `ppp-pppoe`, `ppp-l2tp`, `ppp-passwordfd`, whose plugin takes the password from a pipe |
| Routing | `bird` (ours) |
| Containers | None. `crun` and a Go manager are delivered as a separate, optional signed component. Alpine's `crun-static` package holds only `libcrun.a`, so where the binary comes from is settled at M13 |
| Services | `unbound`, `kea-dhcp4` and `kea-dhcp6` with their hooks, `radvd`, `chrony-nts`, `openssh-server-pam`, `dhcpcd` |
| Optional daemons, off until used | `net-snmp` agent, `conntrack-tools`, `keepalived` |
| Tools | `efibootmgr`, `smartmontools`, `tcpdump`, `bash`, `sgdisk`. BusyBox makes FAT, and nothing else in the list can write a partition table, which the installer and `/system/disk attach` both need |
| Debugging tools, for the shell | `iproute2-minimal` (`ip`), `iproute2-ss` (`ss`), `iproute2-tc` (`tc`), `ethtool`, `wireguard-tools-wg` (`wg`), `conntrack-tools` (`conntrack`). 14 packages and 3.5 MiB with dependencies, all from `main` |

**Left out on purpose:**

| Package | Why it's out |
|---|---|
| `apk-tools` | Software comes from signed images. A package manager on the box is a way to change it outside the update path |
| `mkinitfs` | The image build runs it, not the box |
| Their dependencies, `libapk`, `lddtree`, `scanelf` | Nothing else uses them |
| The package database | It would describe packages that aren't there. `/usr/share/flintwall/packages` is the list |

`apk del` refuses `apk-tools` and `mkinitfs`, as `linux-lts`, `zfs` and `zfs-lts` depend on them. So the build deletes their files by list, then checks that every program can still find its libraries.
| `irqbalance` | It pulls in `glib`. Interrupt and queue affinity are set by the core, using a simple policy |
| Python, Perl, Node, compilers | Never. `bash` is there for an operator's debugging shell, and nothing Flintwall ships runs on it |

**Size:** see [what M1 measured](../../test/os/README.md#sizes-and-boot-times). The build fails over the budget in `image/budget.conf`, or on any difference from the exact list in `image/packages.manifest` (T-OS-2).

**The debugging tools are only for operators.** The control plane talks to the kernel by netlink and never calls them, so a tool changing its output can't break Flintwall. Nothing runs unless someone runs it.

**Daemons only run when configured.** With no DHCP server configured, there's no `kea-dhcp4` or `kea-dhcp6` process. The image has the binary, and the running system doesn't use it.

## Kernel

**Stock Alpine `linux-lts` with `zfs-lts`.** Current series 6.18, with projected support until December 2028.

A custom kernel isn't justified. ZFS modules are built to match Alpine's exact kernel, and Alpine keeps them in step, usually within minutes. A custom kernel would mean rebuilding ZFS each week and owning all the security tracking that goes with it. `linux-virt` won't do: it lacks `igb`, PPPoE and TPM. And once `linux-lts` is pruned, the size difference goes away.

### Module allowlist

The image keeps only the modules in [`image/modules.allow`](../../image/modules.allow) and their dependencies. All are confirmed as modules or built-ins in Alpine's 6.18.60 `lts` config: a name that doesn't exist fails the build.

| Feature | Modules |
|---|---|
| Firewall core | `nf_tables` and `nft_*`: ct, nat, masq, redir, log, limit, quota, reject, fib, numgen, synproxy, flow_offload, connlimit, tproxy, `nft_chain_nat`, `nf_log_syslog` |
| Conntrack and NAT | `nf_conntrack`, `nf_conntrack_netlink`, `nf_nat`, `nf_flow_table`, `nf_flow_table_inet`, `nfnetlink_log` |
| Connection tracking helpers, `core` | `nf_conntrack_{ftp,tftp,sip,h323,irc,pptp,sane,snmp,amanda,netbios_ns}` and `nf_nat_{ftp,tftp,sip,h323,irc,pptp,snmp_basic,amanda}`, with `nf_conntrack_broadcast` as a dependency. Every one loaded at every boot, used or not, so a commit adding a helper of a new type never waits for a reboot: a loaded helper does nothing until a rule attaches it (A-251). `fw-modules` gives each the load-time parameters the core wrote to `/config/bootstrap/module-options`, a line a module. nft loads only the conntrack half itself, and nothing loads after the seal (A-112, A-251) |
| Sockets | `af_packet`, for `dhcpcd`, Kea, the DHCP relays and the server's snooper, `tcpdump` and PPPoE discovery. `inet_diag`, `tcp_diag`, `udp_diag`, for `ss` |
| Tunnels | `wireguard`, `l2tp_core`, `l2tp_netlink`, `l2tp_ppp`, `l2tp_ip`, `l2tp_ip6`, `l2tp_eth`, `gre`, `ip_gre`, `ip6_gre`, `ip6_tunnel`, `ipip`, `sit`, `vxlan`, `tun` |
| PPP | `ppp_generic`, `pppoe`, `pppox`, `ppp_async`, `ppp_deflate`, `bsd_comp`, for `use-compression`, and `sch_ingress`, `act_skbedit` and `cls_matchall` for `vlan-priority`. `ppp_mppe` isn't loaded, as MPPE is omitted |
| Interfaces | `8021q`, `bridge`, `bonding`, `dummy`, `veth`, `macvlan`, `vrf`, `ifb` |
| Shaping | `sch_cake`, `sch_fq_codel`, `sch_htb`, `sch_fq`, `sch_ingress`, `act_mirred`, `act_connmark`, `cls_matchall`, `cls_fw`, `cls_u32`, `sch_fq_pie`, `sch_pie`, `sch_codel`, `sch_sfq` |
| TCP | `tcp_bbr` |
| NICs | `igb`, `igc`, `e1000e`, `ixgbe`, `i40e`, `r8169`, `mlx4_core`, `mlx4_en`, `mlx5_core`, `virtio_net`. Only `r8169` loads firmware from the OS (`rtl_nic`, in the image). The others run what is in the card's own flash, so an old card may need its maker's tool and a newer NVM, which Flintwall reports and does not write (A-1407). Untested on hardware: the Realtek 2.5G parts, `mlx4` and `mlx5` (A-2740) |
| Storage | `zfs`, `spl`, `nvme`, `ahci`, `sd_mod`, `usb_storage`, `xhci_pci`, `virtio_blk`, `virtio_scsi`, `virtio_pci`, `sr_mod`, `isofs` |
| Hardware | `i2c_i801`, `lpc_ich`, `tpm_tis`, `tpm_crb`, `coretemp`, `usbhid`, `hid_generic` |
| USB serial adapters | `usbserial`, `ftdi_sio`, `pl2303`, `cp210x`, `ch341`, `cdc_acm`, all `core`: loaded before the seal on every boot, so an adapter plugged in at any time gets its port, and a `ttyUSB` or `ttyACM` console works (A-3053, A-3068, A-3290) |
| Watchdogs | Matched by hardware ID: `iTCO_wdt`, `sp5100_tco`, `i6300esb`, `wdat_wdt`. Found by probing: `it87_wdt`, `w83627hf_wdt`, `f71808e_wdt`. Only with an IPMI device in SMBIOS: `ipmi_watchdog`, `ipmi_si`. See [Watchdogs](#watchdogs) |
| ESP and trials | `efivarfs`, `vfat`, `nls_cp437`, `nls_ascii`, `nls_iso8859_1`, `nls_utf8` |

**`act_ctinfo` isn't there:** `CONFIG_NET_ACT_CTINFO` isn't set in Alpine's kernel. **A module missing from the list fails quietly:** without `efivarfs`, `efibootmgr` says EFI variables aren't supported, so no trial can be armed. Without `af_packet`, a DHCP client starts, and sends nothing. Without `nft_chain_nat`, any `type nat` chain fails. Without `nf_flow_table_inet`, an `inet` flowtable fails. Without `nf_log_syslog`, log rules are silent, as it's a soft dependency nothing pulls in. Without `nls_utf8`, the ESP won't mount, with `Invalid argument`. Without `lpc_ich` or `i2c_i801`, `iTCO_wdt` has nothing to bind to. So the health check requires a watchdog, and T-OS-1 reads each of these from the kernel.

CI checks that each feature in the settings catalogue has its modules in the list (T-OS-1). A module missing from the image is a bug.

**Devices created on load:** some modules create devices such as `dummy0` or `gre0` when loaded. `numdummies=0`, `numifbs=0` and `max_bonds=0` in `modprobe.d`, and `net.core.fb_tunnels_only_for_init_net=2` set in early boot, before any such module, prevent them. Each is tested with a control (T-OS-1). The core's interface reconciler relies on it.

### Sealing

After boot, `kernel.modules_disabled=1` stops any further module loading, until the next reboot. It's a strong protection, and it has a cost.

1. At boot, the core works out the modules needed from the config, plus a core set that's always loaded, marked `core` in the allowlist. Autoloading can't happen after sealing, so all nft expression modules are in the core set. With only a small list loaded, `nft` can't even open its netlink socket, and nothing about that is obvious until a rule fails. So are `efivarfs`, `vfat` and the `nls` modules, so a sealed box can still arm a trial.
2. It loads them, applies the firewall, loads the watchdog driver, then seals. The watchdog driver has to come first: on a trial it loads when the health check starts, so a seal any earlier would stop it.
3. **A commit needing a module that isn't loaded,** such as a first GRE tunnel, can't take effect until the next reboot. The commit preview says so, and the commit is refused until acknowledged. `preload-modules=all` in `/system/settings` avoids this, by keeping every module on the list loaded.

Setting: `/system/settings module-lock=yes`, default yes (D-19).

`zfs.ko` is 113 MB uncompressed, of which 102 MB is debug data. Stripping it would save about 30 MB, but also remove Alpine's module signature, so it stays as shipped. `module.sig_enforce=1` works, because Alpine signs ZFS as well, and it's on by default. `zfs.ko.gz` is 33.6 MB and `spl.ko.gz` 1.5 MB. Both are in the initramfs, which is the only place the root can load them from, so the second copy in `/lib/modules` is left out of the image.

### Boot parameters

```text
root=ZFS=zroot/ROOT/<be>  console=...  loglevel=4  panic=10  zfs.zfs_arc_max=<calculated>
init_on_free=1  module.sig_enforce=1  watchdog.handle_boot_enabled=0  memhp_default_state=online
```

`memhp_default_state=online` is for VMs: with memory hotplug on, a hypervisor can give most of a VM's memory as hotplugged devices, even at boot, and the kernel leaves those offline. Without it, a VM given 2 GiB [ran on 832 MiB](../design/platform-facts.md#what-a-vm-test-showed), saying nothing. It changes nothing on real hardware. Memory added while running comes online too, but limits sized at boot stay as they were until a reboot. A CPU added while running stays offline, as no kernel option changes that, and every CPU present at boot comes up (A-103).

`loglevel=4` puts errors and worse on the consoles, and leaves the rest to the kernel's log and logd, where all of it still goes (A-845): the kernel prints levels below the number, so 4 is `err`, as `/system/console kernel-messages` sets once the core is up. Flintwall's own alarms go to the kernel at error level, so they still reach every console; its other boot lines, such as the management port's addresses, at warning level, which the consoles leave out.

These live in `org.zfsbootmenu:commandline` on `zroot/ROOT`, so every boot environment inherits them. `org.zfsbootmenu:rootprefix=root=ZFS=` sits beside it: ZFSBootMenu otherwise guesses from `os-release`, and the image has no `alpine-release`. Its guess, `root=zfs:`, makes Alpine's init panic. `lockdown=integrity` boots, alone and with `module.sig_enforce=1`, and the watchdog and `efibootmgr` still work under it. It stays off by default, as the catalogue says, until it has run under the rest of the product.

**Microcode** is prepended to the initramfs, uncompressed, as ZFSBootMenu passes the kernel one initrd. An `intel-ucode.img` left in `/boot` would never load. The separate files then go, as nothing else reads them.

## Watchdogs

Hardware differs, so nothing assumes one driver (D-79). The list above is what's in the image, at 7 to 18 kB each, and a box loads only what it needs.

**Which load:**

| Kind | How it's found |
|---|---|
| Chipset timers | By hardware ID, through each device's `modalias`. `iTCO_wdt` follows `lpc_ich` or `i2c_i801`, which make the device it matches |
| Super I/O timers | These have no IDs to match, so they're probed, by loading each in turn. Each driver writes its chip's unlock key and reads an ID at 0x2e, and for `w83627hf_wdt` and `f71808e_wdt` at 0x4e too, then writes the lock key. It changes nothing unless the ID matches. It's the same probe the kernel's sensor drivers use |
| `ipmi_watchdog` | Only if SMBIOS lists an IPMI device, as `ipmi_si` otherwise tries fixed I/O ports |

**Super I/O sensors** are found the same way (A-2721). Fans, voltages and board temperatures are on the board's Super I/O chip, whose hwmon drivers (`it87`, `nct6775`, on the allowlist since A-1500) have no ID to match either. `fw-modules` tries each in turn before `fw-seal`: a driver that finds no chip doesn't load, and one that loads with no chip bound to it is taken out again, so only the one that binds stays. The boot log says which bound and lists every hwmon device by name, or which were tried and why each wasn't kept. They share the chip's configuration ports with `it87_wdt`; on the reference box `it87` loaded beside a running, fed `it87_wdt` (2026-11-21).

**Left out on purpose**, all of which Alpine's kernel builds: `acquirewdt`, `advantechwdt`, `ib700wdt`, `machzwd`, `sbc60xxwdt`, `sc1200wdt`, `wafer5823wdt`, `w83877f_wdt`, `w83977f_wdt` and `eurotechwdt` write to fixed ports with little or no check of what's there. `it8712f_wdt` is an older driver for chips `it87_wdt` covers. `pc87413_wdt`, `smsc37b787_wdt`, `sch311x_wdt`, `sbc_epx_c3`, `ebc-c384_wdt`, `ibmasr`, `alim*_wdt`, `nv_tco` and `via_wdt` are for hardware no box this runs on is likely to have. `mei_wdt` isn't a reset timer an OS can rely on here, `xen_wdt` is for Xen, and `softdog` can't reset a hung kernel.

**The record.** Once a real reset has been seen, the box records that driver, as `flintwall.watchdog=<driver>@<board>` on both command lines: ZFSBootMenu's, embedded in its EFI file on every ESP, and the OS's, in the ZFS property. It's on the command line because every stage has that before anything else, and ZFSBootMenu needs it before a slow pool import. `<board>` is a hash of SMBIOS's board vendor, board name, serial and product UUID, so a disk moved to another board doesn't trust it. A cheap board may have nothing unique in those, so a record can carry to another of the same model, which has the same chip anyway. A record that's missing, is for another board, or names a driver that finds no chip, falls back to probing, and says so. With a record, a box loads only that driver.

**At each stage:**

| Stage | What it does with a timer |
|---|---|
| Boot menu, rescue shell | Loads the driver or probes, before the pool import, and our hook feeds every timer it found, so an operator can sit there for an hour. The kernel can't be relied on here: on the reference box, the kernel in our ZFSBootMenu has an older `it87_wdt` that doesn't notice a timer the firmware left running, and a 300 s wait there was reset at about 60 s. An opened timer stops at a normal boot's `kexec` |
| Installer | Loads drivers the same way. The kernel feeds a timer the firmware left running (`handle_boot_enabled=1`), as its own driver notices it, so a wizard can wait, and a slow install can finish |
| OS, normal boot | Loads the driver or probes, and a feeder opens each timer straight away. Any other watchdog driver is unloaded. On a normal boot nothing is armed between `kexec` and here, about 6.5 s on the reference box, so a slow import in the initramfs can't reset it, and a hang there isn't caught |
| Trial | Stays as in [09-updates.md](09-updates.md): one timer, unfed, set to the trial's length by the driver in ZFSBootMenu |

**A timer only counts once a real reset has been seen.** Binding isn't enough: `iTCO_wdt` binds on the reference box, and never counts. M10's self-test records the one that passed, and the health check's "requires a watchdog" means that one. A box with none says so plainly, in status and in an alarm, and a hang there needs a power cycle.

**If a box resets at a steady interval,** always about the same time after power-on, whatever it's doing, its firmware has armed a timer that no driver here knows about, or that can't be reached in time. It looks like a boot that reaches a login, then loses power a minute or so later, over and over. On the next boot to reach the state dataset, an alarm says how many boots in a row ended with no shutdown. To stop it, turn the watchdog off in the firmware's setup. It's usually under the Super I/O or chipset settings, named `WatchDog` or `WDT`.

## Disk layout

Every disk gets the same partitions, even when only one is in use, so adding a mirror later is one command.

| Partition | Size | Contents |
|---|---|---|
| 1 | 512 MiB | EFI system partition: ZFSBootMenu |
| 2 | Rest of disk | ZFS pool `zroot` |

**One pool, by its GUID.** A second disk holding another pool called `zroot`, or an old copy of this one, must not stop the box booting. The installer records the pool's GUID as `flintwall.pool=<guid>` on both command lines, and both ZFSBootMenu's hook and the initramfs import by that, so the name stays `zroot`, and the other disk stays unimported.

**Pool settings:** `ashift=12`, `autotrim=on`, `compression=lz4`, `atime=off`, `xattr=sa`, and `compatibility=openzfs-2.3-linux`, with a fixed appliance-wide `/etc/hostid`. No automatic `zpool upgrade`, ever: older boot environments and ZFSBootMenu itself must still be able to read the pool.

**ARC cap:** the root is small and read-mostly, and RAM is better spent on conntrack and routes. `zfs_arc_max` = RAM / 8, between 256 MiB and 1 GiB, so about 490 MiB on the reference box. It's set on the kernel command line, since the module loads in the initramfs, and written to sysfs at each boot from the running image's constants. They're in [`image/platform.conf`](../../image/platform.conf), the one place to change them.

### Datasets

```text
zroot/ROOT                        mountpoint=none
zroot/ROOT/<be>                   /, canmount=noauto, readonly=on      one per OS version
zroot/data/config-<be>            /config     commits, managed state, secrets, per boot environment
zroot/data/log                    /var/log    compression=zstd, quota, sync=standard (A-432)
zroot/data/state                  /var/lib/flintwall           the box's name, master key, SSH host keys, leases, seeds
zroot/data/metrics                /var/lib/flintwall/metrics   quota
zroot/data/ip-database            /var/lib/flintwall/ip-database   no snapshots, no backups, see 04-firewall
zroot/data/capture                /var/lib/flintwall/capture       quota 1 GiB, no snapshots, never in a backup, export or sync; flintcap's, mode 0700 (A-1571)
zroot/data/addon/<name>           per addon, with quota
zroot/data/container/component/<version>   only if the container component is installed, read-only
zroot/data/container/{image,ct}/...         images and containers, unless /container/settings pool-dataset moves them
zroot/reserved                    refreservation, so the pool can never completely fill
```

A boot environment holds nothing that must survive a rollback. Everything else is on `zroot/data`.

| Mount | Type | Notes |
|---|---|---|
| `/` | ZFS, read-only | From the image. Needs a `/` line with `ro` in `/etc/fstab`: without one, OpenRC runs `mount -o remount,rw /`, which overrides `readonly=on`. `zfs get` then says `off temporary`, and `/` is writable |
| `/run`, `/tmp`, `/var/tmp` | tmpfs | `noexec,nosuid,nodev`. OpenRC mounts `/run` without `noexec`, so early boot remounts it |
| `/config`, `/var/log`, `/var/lib/flintwall` | ZFS | `exec=off`, `setuid=off`, `devices=off`, set by the installer, and by `fw-mounts` on a dataset made since, such as a trial's config (A-453) |
| `/etc/resolv.conf` | Symlink into `/run` | Generated |
| `/etc/hostname` | Symlink to `/var/lib/flintwall/hostname` | So the name is right from early boot (A-33) |
| `/etc/passwd`, `/etc/group`, `/etc/shadow` | Symlinks to `/var/lib/flintwall/accounts/` | The core writes them, the image's base accounts and then its users, each with the CLI as its shell (A-125). Under the state dataset's mountpoint the image has links to its base in `/usr/share/flintwall/accounts/`, so they're the base whenever the state dataset isn't mounted, and fw-mounts copies the base there until the core has written them (A-467). Root's password is `*`: root has no password anywhere |
| `/var/lib/flintwall/login`, `home`, `ssh/sshd_config` | On the state dataset | The login cache, users' homes, and sshd's config as the core writes it, which sshd always runs from, so a stopped core leaves login as it was (A-300, A-467) |
| `kea`, `dhcpcd`, `net-snmp`, `chrony`, `seedrng` | Symlinks into `/var/lib/flintwall` | Daemons' own state. Without this Kea loses its leases and its DHCPv6 DUID on each boot, and `dhcpcd` gets a new DUID each boot, which changes its IPv6 lease |
| `/etc/iproute2` | Symlink to `/var/lib/flintwall/iproute2` | The core writes table and protocol names here, so `ip route` prints them (A-77) |

The mountpoints exist in the image, as ZFS can't create them under a read-only root. Shell history goes to `/tmp`, so it isn't lost without a word.

A failed service mustn't stop the way in. Nothing depends on a service that can fail, only `after` it. The management port and `sshd` are in the `boot` runlevel, and everything else comes later. A missing state dataset gives SSH a throwaway host key with an alarm, rather than no SSH, but nothing can log in then, as the login cache is on it: the boot menu's recovery shell is the way in (A-454, A-467). The `/etc/motd` and `/etc/issue` are ours.

**Logging in, from M6.** Root has no login over SSH or on a console, unless `/system/service/ssh root-login=key` gives it one by key (A-300). Users log in, landing in the CLI: over SSH by key or password, through PAM and `flint-auth`, and on a console by password, through getty running `flint-auth login` (A-125). The first config's first user, `admin`, has the installer's password and keys (A-460). An install with no management port, or no address on it, still has `admin`, allowed from loopback alone, so the console logs in and nothing does over the network (A-2620). sshd's config, its keys command and PAM's checks all read the login cache, so they keep working with the core stopped. The console's way to a root shell is `/system/shell` from the CLI, or with the core down the CLI's rescue set, whose shell is `flint-auth rescue-shell`, setuid root (A-462).

### SSD wear

Logs and metrics are written in batches, on datasets with their own settings. Volatile counters stay in tmpfs and get flushed periodically. Soak tests measure actual writes with `smartctl`.

## Mirrors

- **At install:** the wizard offers single-disk or mirror.
- **Later:** `/system/disk attach new=sdb` partitions the new disk with `sgdisk`, makes its ESP with BusyBox's `mkfs.vfat`, copies the old ESP, runs `zpool attach`, and adds a boot entry. Resilver status shows in the UI.
- **EFI partition:** one per disk, since ZFS can't mirror it. Each is kept in sync by the update path and has its own firmware boot entry, plus the standard fallback path `\EFI\BOOT\BOOTX64.EFI`.
- **Disk failure:** the box keeps running, with a health alarm. It can boot from either disk (T-UPD-5). `/system/disk replace` handles the swap.
- **Scrub:** monthly by default. Alpine ships no job for this, so the core schedules it.
- **SMART:** health is read hourly, a short self-test runs weekly, and a long one monthly, all adjustable. A failing test, rising bad sectors, or high wear raises an alarm, and goes in `/log`, so you hear about a dying disk before ZFS does. It works on SATA and NVMe. [Settings](settings/platform.md).

## Snapshots

Settings are in [settings/platform.md](settings/platform.md).

| Snapshot | When | Kept |
|---|---|---|
| Update | Before every OS update | With the boot environment |
| Config dataset | Hourly and daily, as a backstop | 48 hourly, 30 daily, adjustable |
| Manual | `/system/snapshot add` | Until removed |

`/system/snapshot` lists them, with size, and can roll back or clone. Snapshots are a backstop for the commit log, not its mechanism: normal rollback is `/rollback` ([03-config-and-commit.md](03-config-and-commit.md)).

## Boot

The boot path is **ZFSBootMenu**, from a single EFI binary on the ESP, chosen for its recovery tools (D-16).

```mermaid
flowchart LR
  fw[UEFI firmware] --> zbm[ZFSBootMenu]
  zbm -->|kexec| kernel[Kernel + initramfs from the boot environment]
  kernel --> openrc[OpenRC]
  openrc --> core[flintwalld]
```

With a keyboard or serial console, the menu lets an operator pick a boot environment, or snapshot and clone one, before the OS loads. Without any input, it boots the pool's `bootfs` after a short timeout.

**Packaging:** ZFSBootMenu isn't in Alpine's stable repos (only edge/testing, and behind upstream). So we build it ourselves in CI from a pinned upstream version, which also lets us embed our hooks and watchdog settings. Its OpenZFS version must be able to read the pool, and CI checks this for each release.

**Its name (A-840).** The menu says Flintwall, and credits ZFSBootMenu. Our build patches upstream's menu text with [patch-zbm.sh](../../image/build/patch-zbm.sh), on upstream's source tarball for the tag, pinned by its hash (`ZBM_SRC_SHA256` in `platform.conf`). Each change names one line of upstream's text, which must be there exactly once, or the build stops with the file and the line, as the initramfs patch does (A-82). Text only and plain ASCII, as the menu also runs on a serial console:

| Screen | What it shows |
|---|---|
| Countdown | `Flintwall 1.0.0` over upstream's `Booting zroot/ROOT/fw-1.0.0 in 5 seconds`, and the credit on the last line |
| Boot environment, kernel and snapshot lists | The tab line `Flintwall - [ Boot Environments ] - Snapshots - Kernels - Pool Status`, the line over each list `Flintwall 1.0.0 - zroot/ROOT/fw-1.0.0 (default, r/o) - vmlinuz-lts`, and the credit under the key help |
| Help and logs | `Flintwall - Help`, `Flintwall - Logs`, and a help topic, About this boot menu, with ZFSBootMenu's MIT licence whole |
| Recovery shell | The prompt `flintwall-recovery`, and `exit` "returns to the Flintwall boot menu" |
| System report | Upstream's `ZFSBootMenu 3.1.0 with Dracut ...` line, then which Flintwall build made the menu |

The credit is `ZFSBootMenu 3.1.0 - built by Flintwall 1.0.0, commit <12 hex>`: upstream's version, and the build that made this menu, from `VERSION` and the commit, or `Flintwall commit <commit>, no version` from a build with none. The version in the title is the boot environment's own, `org.flintwall:version`, or else its name `fw-<version>`, as the OS reads it, and nothing for a dataset that isn't Flintwall's. It isn't built in, because the menu outlives an update: a release pins the menu's hash, and a box keeps its menu unless a release carries one. Left as upstream's, as they're about ZFSBootMenu itself: its help topics, its log messages, `ZFSBootMenu must be initialized to continue`, `Waiting for other ZFSBootMenu instance to terminate`, `Booting <kernel> for <dataset>`, and the `org.zfsbootmenu:*` properties.

**Consoles:** serial and display work at the same time, so you can use whichever is to hand: a serial cable, HDMI or VGA and a keyboard, or a VM's virtual serial port. Login and kernel messages appear on both. **The boot menu appears on one,** the `primary` console: ZFSBootMenu draws on the last `console=` it's given, and showing it on both isn't something it can do. Settings are in `/system/console`, and they're stored outside the image, so changing a port or speed needs no rebuild. [Settings](settings/platform.md).

**Trial boots** are in [09-updates.md](09-updates.md).

### Secure Boot

Not in 1.0, and the reference box's firmware doesn't offer it. The intended route, when wanted, is our own signing, with a key enrolled as a MOK (D-16). Installs that want it take on enrolling the key.

**Known problem to solve first:** ZFSBootMenu loads the real kernel by `kexec`, which breaks the verified chain. Under kernel lockdown, unsigned `kexec_load` is disabled, and Alpine's kernel has `KEXEC_FILE` off. ZFSBootMenu's maintainers don't use Secure Boot, and it isn't clear it works. So this needs our own ZFSBootMenu kernel build with `KEXEC_FILE`, and signed kernels in each boot environment, plus a check of the root dataset, because Secure Boot alone verifies only the boot files. It's a real project, tracked for after 1.0.

## Init

OpenRC with BusyBox init. It's Alpine's default and it's small. Replacing it would mean writing every service definition, with little saved. OpenRC handles early boot and starts `flintwalld`, which supervises the network daemons ([02-architecture.md](02-architecture.md)).

**Logging comes first (A-435).** `flintwall-logd` is in the boot runlevel, under `supervise-daemon`, after `fw-mounts` and `fw-modules`, which load `nfnetlink_log`, and before everything else that logs. It provides `logger`, in place of BusyBox's `syslog`, which isn't in any runlevel. `flintwalld` comes after it and doesn't need it, so a logd that fails stops nothing, and its supervisor starts it again. It starts as root, binds `/dev/log` and its control socket, root's alone, which the CLI's rescue set reads through `flint-auth rescue-log` for a group that may read `/log` (A-522), and opens `/dev/kmsg`, then runs as the `flintlog` user with `CAP_NET_ADMIN` alone, and its worker with none (A-434). Its kept config is in `/var/lib/flintwall/logd` on the state dataset, owned by `flintlog` with mode 0700, and its files and spools are in `/var/log/flintwall` on the log dataset. `net.unix.max_dgram_qlen` is 512, so a burst on `/dev/log` waits in the kernel rather than at the writer (A-433). It also listens on `/run/flintwall/logd-connlog.sock`, root's and the `flintconn` group's (mode 0660), where uid 992, the connection log's helper, may only submit connection records (A-765). Neither logd nor the core needs the log dataset to start: each picks its own log file in `start_pre`, `/var/log/<name>` when that can be written and `/run/flintwall/<name>` when it can't, since supervise-daemon opens the file before the service runs and ends the start when it can't (A-2622). The core's designed restarts for an addon's objects are run again inside `run-core`, said as information and not counted against the supervisor's respawn limit (A-2623). Module loading is left open only for `MODULE_LOCK=no` and sealed for any other value (A-2624).

**The connection log's helper (A-765).** `/usr/libexec/flintwall/flintwall-connlog` is a static Rust binary, built for x86_64 musl beside the Go binaries (by `test/os/run-all.sh` on the build PC, with exactly the rustc `rust/connlog/Cargo.toml` names, linked by rustup's own `rust-lld`; the image builder compiles no Rust and gains no package). The core starts it as `flintconn` (uid and gid 992, in the base accounts, no login) with no capabilities, `no_new_privs` and an empty environment, hands it the netlink sockets it opened, raises its `RLIMIT_MEMLOCK` so it can lock the IP database the core sends it, and starts it again if it stops.

A boot shows no warnings, on the console or in the boot's log, unless something is wrong (A-122). A warning on every boot that means nothing teaches people to ignore warnings. So OpenRC's `bootmisc` isn't used: on a writable root it cleans what's under `/run` on the root itself, and on this one it warned on every boot that it couldn't. `fw-misc` does the part of it that applies here, the login records and the boot's kernel log, and the build checks that the image has nothing under `/run` but empty directories and that `/var/run` and `/var/lock` are links into `/run`. What the kernel says at warning level on every boot, such as ZFS tainting it, stays, as it's the kernel's own and hiding it would hide the rest: test 04 lists each one it allows, with the reason.

## Installer

A bootable ISO or USB image with a text wizard (D-12). It's one EFI file, holding a kernel and everything else in its initramfs, so it runs from RAM. The same file boots from a CD, a USB stick, or copied to an existing ESP, and the disk it came from can be the one it wipes.

1. Choose disks: single or mirror. Each is shown with its serial, model and size. Warns before wiping.
2. Choose the serial port and speed, if the box has one. The installer itself runs on both serial and display.
3. Choose the management port, with link status and a blink test to identify ports. It's recorded by its hardware address, as kernel names can change.
4. Management address, or DHCP, on IPv4 and IPv6.
5. Admin password, always, and an SSH key as well if wanted. There's no default credential, and a console takes only a password, so a box with only a key would have no console login (A-131). The password and the key become the first user's, `admin`'s (A-460). The installer has only the password's argon2id hash, from the wizard or the answer file's `admin-password-hash`, which it writes to `/config/auth/admin-password`, root's alone, for `core-prepare` to put in the first config (A-521). Root has no password. The password is kept as typed: only the line's end is cut, as the login cuts it, so spaces at either end are part of it (A-2621). Each answer is checked where it is asked (a port with no 6-byte hardware address, both address families none), two ports with one hardware address are said, and the console that finds the install running is offered the wizard again when that one ends (A-2621).
6. Partition, create the pool, install the image, set boot entries, and take network boot out of `BootOrder`. With a network entry first, firmware spent 4 minutes on PXE and HTTP before trying the disk.
7. Show the SSH host key's fingerprint and the management address. Reboot. The TLS fingerprint joins them when there's TLS to show, in M8.

An **answer file** makes this unattended, for tests and repeat installs. It's `flintwall/answer.conf`, on the media or on any FAT or ISO volume the machine can see. Its keys are in [`image/README.md`](../../image/README.md). An unknown key, a repeated key or a bad value stops the install before any disk is touched, and an install needs `wipe=yes` and `disks=` in writing. Nothing is ever chosen by guessing.

**Naming disks.** `disks=` names each disk as `serial:<serial>`, which the installer reads from the kernel: NVMe's and virtio's own files, and VPD page 0x80 for SCSI and ATA. A kernel name such as `/dev/sda` is only taken when exactly one disk on the machine could be installed on, as those names can change with probe order. Otherwise it's refused, and so is everything else that would be a guess. Every refusal lists each disk's serial, model and size, and changes nothing (A-100). `beside-pool=` and `beside-esp=` follow the same rule, as `serial:<serial>:<partition number>` or a kernel name on a machine with one fixed disk, and so does `disk-attach` (A-100).

| Case | What happens |
|---|---|
| A serial no disk has | Refused |
| A serial two disks report, which some clones and USB bridges do | Refused, and neither is chosen. It can't be told from a mistake |
| A disk reporting no serial, or one with spaces or control characters in it | It can't be named. Alone, its kernel name is fine. Beside another eligible disk, an answer file can't install on it |
| A removable or read-only disk, or one under the minimum, by any name | Refused, and it doesn't count towards "exactly one" |
| Someone at the wizard | Chooses from the list on the screen, by serial or kernel name. It's this boot's list, so a name can't have moved since, and that's the way to install on a disk nothing else can name |

## The core at boot

The core is in the default runlevel, with its firewall on. The boot's own services bring up the management port and SSH first, as a failed service mustn't stop the way in, so what filters when depends on how far the boot has got:

| Moment | What's filtering |
|---|---|
| Kernel up, no port up | Nothing needs to. Every port is down and `ip_forward` is off |
| The management port coming up | `flintwall_bootstrap`, a small fixed table, loaded before the port comes up, on every boot. It allows SSH, ping, neighbour discovery and DHCP replies on that port, and drops the rest, with forwarding dropped |
| The core starting | Both tables, so a packet has to pass both. Then the core's table has loaded, and that same step removes the fixed one. The core brings up other ports only after that |
| The core running | The core's table alone |

**A fresh install's config: everything denied, except management from the chosen port.** The core commits it once, before its first apply, to the same log as every other commit, and with every check a commit has (A-99). It's a zone called `management` holding the port with its `ssh` grant, the three rules that let through what the fixed table did (ping, and DHCP replies on each family), the box's name, the port's IPv6 settings, forwarding off, and the first user, `admin`, with the installer's password hash and keys and the management port's prefixes (A-460). The hash goes to the secret store as it is. The first boot then applies it the way every later boot applies the running revision. Once a revision has been applied the file is never read again, so a later config can't be overwritten by it.

The boot writes that file, `/config/bootstrap/first-config.json`, not the installer. A zone holds a kernel name, and the installer recorded the port by its hardware address, so only a boot of the installed system knows what it's called.

**The first config doesn't touch the port's address or routes.** `fw-net` keeps them, as A-73 has it, and the core shows them as things it didn't make, and leaves them alone (A-99). With a static address the first config carries the address rows (A-5131) and, with them, an `/interface/ethernet` row with only the port's `default-name` (A-5190), so the rows' interface is defined and a first ordinary commit needs no acknowledge; a port from DHCP or SLAAC has no such row, and shows in `/interface` as what the kernel has. It does have a row in `/ip/settings/interface` if its IPv6 is off or SLAAC, as the core writes those settings on every port, row or no row, and its defaults would undo them.

**It fails closed, and it stays reachable.** The fixed table goes only when the core's own has loaded, by the core's own step. So:

| What goes wrong | Management | Everything else | Where it's said |
|---|---|---|---|
| The first config is broken, or refused | Works, by the fixed table | Denied. The core stops rather than apply an empty config, which would deny SSH too | The console and log, and each login |
| The core won't start, on any boot | Works, by the fixed table | Denied | The console and log, and each login |
| The kernel refuses the core's firewall | Works, by the fixed table | Denied. The core stays up in its failsafe state, with an alarm | The console, each login, and `/rest/alarm` |
| The core dies while running | Works, by the kernel's rules, which don't go with it | Denied by those rules | The console and log. Its supervisor restarts it, which changes nothing in the kernel. Each login, if it stays down |
| The management port has a new kernel name | Works, by the fixed table on the port really in use | Denied. The core isn't started, as its firewall wouldn't cover that port (A-102) | The console and log, and each login |
| The bootstrap table won't load (A-73) | None: no interface is started, the management port included, and the core isn't started. The console is the way in | None | The console and log, and each login |

The boot waits at most 15 s for the core to take over, and watches the rest of a minute in the background. So a core that fails holds up neither the console logins nor a reboot, both of which wait for the runlevel to finish.

**The boot's steps on the consoles (A-845).** The core shows its boot on every console the command line names, a line a step: `Firewall loaded`, `Interfaces up`, `Forwarding on` (or what the kernel has: `Forwarding off`, or one family only), `Services started` and `Addons started`, each `[  ok   ]`, `[ failed]` or `[waiting]`. Each comes from the boot's apply itself: a step is shown once every subsystem in it is past in the apply's forward pass (the firewall and conntrack; links, addresses, routes, rules, the WAN clients; forwarding; everything else; addons), ok if each applied and failed if one failed, alone or for the whole box. A restore that fails tries once more, applying everything, under a note saying so; one that fails again loads the failsafe state, every step not shown is failed, and a note says the box is in its failsafe state, or that the failsafe didn't load either and why, then why the apply failed. A screen gets colour, green, red and yellow; a serial console gets plain text unless `/system/console serial-color` is on. A line that a console can't take at once is dropped, never waited for, as a serial port with hardware flow control and nothing on the end would hold up the boot. The core records what it showed in `/run/flintwall/boot-steps`, and once the file says the boot's are shown (`end`), a restarted core shows nothing, as a console may then be in use. As the logins start, `fw-consoles` shows the steps the core hasn't (`flint-auth boot-steps`): failed if the core isn't running, waiting if it's still on its way, with what `core-state` says is in force under them, so a core that never starts, or is held back, is on the console too.

**The login screen (A-845)** is only `Flintwall <version>  ·  <box name>`, the core's state (`running` in green, `starting` in yellow while its socket doesn't answer yet, `not running` in red), `/system/note login-banner`, and the prompt `<box name> login:`. getty shows no issue file (`-i`): the login program writes the screen each time it asks for a name, so Enter on its own shows it again, as things are now. The management addresses and SSH host key fingerprints aren't on it; the CLI's login summary and `/system` show them.

**Nothing else runs until it's configured.** M1 boots to a login, with SSH on the management port, logging, a watchdog feeder and the core with its supervisor. Logging is `flintwall-logd` from M7, in place of BusyBox's `syslog`. `fw-modules`, `fw-net` and `fw-seal` still read `/config/bootstrap/`. Sealing waits for the core, as its firewall needs its modules in.

## Reference box notes

Read from the current test box, on 2026-11-04.

| Item | Finding | Consequence |
|---|---|---|
| NICs | Intel I211, 6 ports, `igb` | Two RSS queues per port, limiting multi-core scaling. Baby jumbo to be tested in M0 |
| RAM | 3.9 GB | Right at the minimum, so it's useful as the worst case |
| Disk | One SATA SSD on `ahci` | Mirror tests run in VMs until there's a second disk |
| TPM | None | Secrets use a key file here, which doesn't protect a stolen disk. TPM sealing is tested in a VM with a virtual TPM (D-31) |
| Firmware | Aptio 2.18.1263, project `Q5XXG6-P 0.26`, 01/12/2021. SMBIOS says BIOS 5.12 | Offers no Secure Boot options, only passwords. It lists every boot entry among its own priorities, so one outside `BootOrder` may still be reached |
| Watchdog | `iTCO_wdt` through `i2c_i801`, and a Super I/O with `it87_wdt`, which reads `IT8786` where the firmware says `IT8784` | **Needs the firmware's `SuperIo WatchDog` on (D-79).** It's off as shipped, and then neither timer resets the board, as the TCO counter never counts. On, the firmware arms the IT87 timer at each power-on, and the board resets about every 64 s until a driver takes it over. [What the real box showed](../../test/os/README.md#what-the-real-box-showed) |
| Throughput | Forwarding at about 900 Mbit/s with CAKE on PPPoE, on a dual-core CPU, is unproven. Flows through a shaped PPPoE WAN are offloaded on the PPP device, and the shaper holds (A-04) | M0 benchmark. The result sets what the recommended hardware should be |
