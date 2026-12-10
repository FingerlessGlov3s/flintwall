# The image

What Flintwall's bootable image is made from. The design is in [docs/spec/08-os-platform.md](../docs/spec/08-os-platform.md) and [09-updates.md](../docs/spec/09-updates.md). Tests and results are in [test/os](../test/os/README.md).

| Path | What it is |
|---|---|
| [platform.conf](platform.conf) | The platform's constants, including the ARC cap. The one place to change them |
| [packages.txt](packages.txt) | What the image asks for |
| [packages.manifest](packages.manifest), [packages.lock](packages.lock) | What that resolves to, exactly. The build fails on any difference |
| [modules.allow](modules.allow) | The module allowlist, with the set loaded on every boot marked `core` |
| [budget.conf](budget.conf) | The size budget. The build fails over it |
| [overlay/](overlay/) | What goes on top of the packages: services, sshd and sysctl settings, the bootstrap firewall |
| [zbm/](zbm/) | The hook inside our ZFSBootMenu |
| [installer/](installer/) | What's added to make the installer |
| [fwplatform/](fwplatform/) | `fw-platform`: the installer, the answer file, boot entries, the first config, the console and disk tools. Static Go, standard library only |
| [build/](build/) | The build, as scripts that run on any Linux with the tools in [setup-builder.sh](build/setup-builder.sh) |
| [release.conf](release.conf) | What a release says about itself: counter, channel, severity, minimum previous version. [make-release.sh](build/make-release.sh) adds what the build measured and signs it |
| [update/](update/) | The keys every box trusts from its first boot, and the key chain as it was at this build (A-340). Empty until the owner makes the `testing` key (A-341) |
| [branches/](branches/README.md) | Another Alpine branch's lockfile, manifest and budget, built from the same commit (A-603) |

## Releases and updates

A release is the boot environment's tar, signed, as one `.fwi` file ([09-updates.md](../docs/spec/09-updates.md), A-602). On the build machine, after `build-rootfs.sh` and `make-zbm.sh`:

```sh
VERSION=1.1.0 OUT=out RELEASE_KEY=<secret key file> FW_RELEASE=<fw-release> sh image/build/make-release.sh

# Refused while update/keys lists no key (nothing could install the release); lab and private builds: ALLOW_EMPTY_TRUST=1
```

`fw-release`, from `cmd/fw-release`, makes keys, packs, signs, writes the index and key-chain statements, and checks a file as a box would or by hand with minisign. It never runs on a box. On the box, `fw-update` does the rest (A-601):

| Command | What it does |
|---|---|
| `fw-update verify <file>` | Checks a file as an install would, and runs preflight, changing nothing |
| `fw-update install <file> [-ack <what>] [-force] [-check] [-prepare] [-no-reboot]` | Verify, preflight, a new boot environment and its config clone, the new version's `flintwalld migrate`, then arms the trial and reboots |
| `fw-update keep`, `revert`, `cancel` | Ends a trial, or discards what's prepared or armed |
| `fw-update be list`, `activate <name>`, `remove <name>`, `pin`, `unpin`, `retain <n>` | Boot environments |
| `fw-update trust-key <key> -channels testing`, `distrust-key <id>` | Operator keys, on the state dataset. The key is the `.pub` file as minisign or `fw-release keygen` writes it, comment line and all, or its key line alone |
| `fw-update status` | Everything, as JSON |

The `fw-report` service runs `fw-update boot-report` at every boot: a version whose trial didn't commit is reported, marked failed, and its boot entry put back. On a trial, `fw-trial` runs the health check, `fw-update trial`. Staged files go in `zroot/data/update`, at `/var/lib/flintwall/staging`, which runs nothing.

## Building

From a dev machine, with a Proxmox host for the VMs, `sh test/os/run-all.sh binaries sync setup build`. On a build machine by hand:

```sh
sh image/build/setup-builder.sh
VERSION=1.0.0 OUT=out SOURCE_DATE_EPOCH=<epoch> sh image/build/build-docs.sh        # the docs site (A-4373), from ../site
DOCS=out/docs-1.0.0 VERSION=1.0.0 BIN=<dir with fw-platform, flintwalld, flint, flintwall-logd, flint-auth, flintwall-hook, flintwall-kea-hook, flintwall-web, fw-notify, flintwall-connlog> OUT=out sh image/build/build-rootfs.sh
OUT=out sh image/build/make-zbm.sh
VERSION=1.0.0 OUT=out sh image/build/make-installer.sh
```

The docs site is built first (`build-docs.sh`, with the Hugo and Pagefind versions in `site/tools.pins`, fetched against a pinned SHA-256 when the builder has none) and `build-rootfs.sh` puts it under `/usr/share/flintwall/docs/<version>/`; `NO_DOCS=1` builds an image without it, for checks only, and the box then draws its own reference page (A-4590).

**Go.** The Go binaries are built where `run-all.sh` runs, not on the build machine, which compiles no Go: it only packs what it's given. The toolchain is pinned in `go.mod` (`toolchain go1.27.4`), and `run-all.sh` sets `GOTOOLCHAIN` to exactly that, so Go fetches and checks that version if the machine has another, and the build stops if it isn't what runs. The version goes in the image's `/usr/share/flintwall/manifest` as `go=`. A Go the build machine has from its own packages, such as Alpine's, plays no part. To move to a newer Go, change that line, and the next image says so.

**Rust.** `flintwall-connlog`, the connection log (A-765), and `flintwall-logd`, logging (A-801), are one cargo workspace, `rust/`, built the same way, where `run-all.sh` runs: static for `x86_64-unknown-linux-musl`, linked by rustup's own `rust-lld` (no C toolchain), `cargo build --locked --release`. The connection log has no crates; logd's only outside code is TLS to a collector, rustls with the RustCrypto provider, pure Rust, each crate pinned by its checksum in `rust/Cargo.lock` (A-801). `cargo fetch --locked` once, and the build runs `--offline` after; `cargo vendor` gives a tree for a machine with no network. The rustc they're built with is pinned as `rust-version` in `rust/Cargo.toml`, and `run-all.sh` stops if the one that runs isn't exactly that (`rustup toolchain install <version> --target x86_64-unknown-linux-musl`). The version goes in the manifest as `rust=`. The build machine compiles no Rust and has no Rust package, so `packages.lock` doesn't change (A-755). The image is x86_64 only, so there's no aarch64 build.

| Output | What it is |
|---|---|
| `rootfs-<version>.tar` | One boot environment's contents. It's what an update will carry |
| `zfsbootmenu.efi` | Our ZFSBootMenu, with its command line padded so it can be rewritten on the box |
| `flintwall-<version>-installer.efi` | The installer: one EFI file, with everything in its initramfs |
| `flintwall-<version>.iso` | That file, on a CD |
| `flintwall-<version>-usb.img` | That file, on a USB stick. Write it to the stick, and add an answer file if you like |

A new kernel gets in on purpose, with `UPDATE_MANIFEST=1`, which rewrites the manifest and the lockfile.

The build only knows Alpine's `main` repo: `build-rootfs.sh` writes that one line in the image's `repositories`, so a package from anywhere else fails to resolve. BIRD and keepalived, which Alpine has only in `community`, are ours to build (D-78), and come from `OURS` like the library below (A-1699).

**Our own builds of Alpine's packages** come from further repositories, given as `OURS` (a list, separated by spaces): `libnetfilter_conntrack` with our patch (A-84), from `build-libnfct.sh`, BIRD with our patches, from `build-bird.sh`, and keepalived, from `build-keepalived.sh`. Each writes `OUT/repo` with abuild's signed index and the key that signed it, and, run as root, builds as the unprivileged `fwbuild`. `build-ours.sh` makes the ones the lockfile names and keeps each until its script, pins or patches change; `run-all.sh`'s build stage runs it (A-1699). Each is released as r100 or above, so apk prefers it to Alpine's, and `packages.lock` names that release: a build without `OURS` stops before installing anything, and one whose `OURS` lacks the package stops at the lockfile, so no image is made with the library that aborts conntrackd (A-774). `image/branches/v3.23` has Alpine's 1.1.0, which the patch isn't written for, so that branch still carries the unpatched library: HA there says so, as conntrackd's status names the abort. That is accepted: the v3.23 image exists only so OS test 16 can prove an upgrade across Alpine releases (the path a v3.24 box will take to v3.25); it is a test image, never deployed, and HA is unsupported on it (owner, 2026-11-12). Flintwall launches on v3.24.

## Installing

Boot the ISO or the USB image. With no answer file, it runs a text wizard on the serial port and the display, and the first to press Enter owns the install.

It's also just an EFI file. On a box already running something, it can be copied to the ESP and booted once with `efibootmgr --bootnext`. It runs from RAM, so it can wipe the disk it was copied to.

## The answer file

`flintwall/answer.conf`, on any FAT or ISO volume the machine can see, including the media itself or the ESP. It's strict. An unknown key, a repeated key or a bad value stops the install before any disk is touched, and says why.

```text
answer-version=1
action=install
wipe=yes
disks=serial:S3Z9NB0K123456X
hostname=flintwall
serial=ttyS0,115200n8
display=yes
primary=serial
mgmt-port=mac:02:00:00:00:00:01
mgmt-ipv4=192.0.2.10/24
mgmt-gateway4=192.0.2.1
mgmt-ipv6=2001:db8::10/64
mgmt-gateway6=fe80::1
dns=192.0.2.53 2001:db8::53
admin-password-hash=$argon2id$v=19$m=65536,t=3,p=4$...
admin-ssh-key=ssh-ed25519 AAAA... operator@example
```

| Key | Values | Default | Meaning |
|---|---|---|---|
| `answer-version` | 1 | Required | |
| `action` | `install`, `dry-run`, `beside` | `install` | `dry-run` changes no disk, and always reboots at the end. `beside` is below |
| `wipe` | `yes`, `no` | `no` | An install needs `yes`, in writing |
| `disks` | `serial:<serial>`, or two for a mirror. A kernel name such as `/dev/sda` only when exactly one disk could be installed on | Required | Nothing is chosen by guessing. See below |
| `hostname` | DNS label | `flintwall` | |
| `serial` | `ttyS0,115200n8`, or `none` | `ttyS0,115200n8` | Port, speed, parity and bits |
| `display` | `yes`, `no` | `yes` | |
| `primary` | `serial`, `display` | `serial` | Which console gets the boot menu, as it can only be on one |
| `boot-menu-timeout` | Seconds, 0 to 600, or -1 to wait for a key for ever (as the core takes it) | 5 | A key that is cut short, or a wait outside the range, is refused here, because the core would refuse the first config at the first boot |
| `mgmt-port` | `mac:<address>`, `name:<interface>`, `none` | `none` | A hardware address is better: kernel names can change |
| `mgmt-ipv4` | An address with a prefix length, `dhcp`, `none` | `none` | |
| `mgmt-gateway4` | An address in that subnet | None | Only with a static address |
| `mgmt-ipv6` | An address with a prefix length, `auto`, `dhcp`, `none` | `none` | `auto` is SLAAC |
| `mgmt-gateway6` | Link-local, or in that prefix | None | No zone: the management port is the zone |
| `dns` | Addresses, either family | None | |
| `module-lock` | `yes`, `no` | `yes` | Written into the first config's `/system/settings` only when `no`, for a lab box that has to make interfaces. Production answers leave it out (A-2745) |
| `preload-modules` | `in-use`, `all` | `in-use` | As `module-lock`: `all` is written into the first config, `in-use` leaves the setting at its default |
| `admin-password-hash` | An argon2id hash, starting `$argon2id$` | Required | Always required, as a console takes nothing else, and there's no default credential (A-131). It's the first user's, `admin`'s, password, on the consoles and over SSH (A-460). `fw-platform hash-password` makes one from the password on standard input. A crypt hash is refused (A-521). Root has no password |
| `admin-ssh-key` | One public key. Repeat for more | None | The first user's, `admin`, over SSH on the management port (A-460), as well as its password |
| `on-failure` | `stop`, `reboot` | `stop` | Set it early in the file, so a later mistake still obeys it |
| `on-success` | `reboot`, `poweroff` | `reboot` | |
| `installer-ssh` | `yes`, `no` | `no` | SSH into the installer itself, with `admin-ssh-key`, on the management port. For a box with no console |
| `installer-watchdog` | `yes`, `no` | `no` | A hang in the installer resets the machine |
| `hold-seconds` | Seconds | 600 | How long a dry run stays up. `touch /run/flintwall/dry-run-finish` ends it |

Addresses take any valid spelling, and are stored in one form. A zone, an IPv4-mapped address, or anything a neighbour couldn't reach, such as a network or broadcast address, is refused.

**Naming disks.** Kernel names can change with probe order, so an answer file names a disk by the serial the kernel reads from it. `fw-platform disks` on a running box, or the wizard's list, shows them, and any refusal lists each disk's serial, model and size. A serial nothing has, a serial two disks report, a removable or read-only disk, or one under the minimum, is refused, and nothing changes. So is a kernel name when more than one disk could be meant, which means a mirror is always by serial. A disk reporting no serial can only be named by an answer file if it's the only disk an install could use. Beside another, use the wizard, where you choose from what's on the screen.

**Proving a board first.** `action=beside`, with `beside-pool=` a partition that holds nothing that matters and `beside-esp=` an existing ESP, installs beside what's there. Each is `serial:<serial>:<partition number>`, such as `serial:S3Z9NB0K123456X:1`, with the number last so a colon in a serial can't confuse it, or a kernel name such as `/dev/sda2` only when the machine has one fixed disk (A-100). It doesn't partition anything, leaves the fallback path and `BootOrder` alone, and makes two boot entries outside `BootOrder`: a normal one, and a trial, with the watchdog armed. Only `BootNext` reaches them, so any failure goes back to the system that's there. [test/os/realbox/phase.sh](../test/os/realbox/phase.sh) uses this.

## A box that keeps resetting

If a box resets at a steady interval, about the same time after power-on whatever it's doing, its firmware has armed a watchdog that nothing has taken over. Flintwall's stages load the drivers in `modules.allow`, and a board with some other timer needs its driver added, or the timer turned off in the firmware's setup, usually under the Super I/O or chipset settings as `WatchDog` or `WDT`. The next boot to reach the state dataset raises an alarm saying how many boots in a row ended with no shutdown. On the reference box, the firmware's `SuperIo WatchDog` needs to stay on: with it off, nothing can reset the board.

## The core and its first config

The core starts at boot with its firewall on, and takes over from the fixed table the boot loads. On a box that has never committed anything it first commits `/config/bootstrap/first-config.json`, which the boot writes from what the installer recorded: management on the chosen port, everything else denied, forwarding off. After that the file is never read. [What happens if any of this fails](../docs/spec/08-os-platform.md#the-core-at-boot) is in the spec. In short, management stays up on the fixed table, nothing forwards, and the console and each login say so.

```sh
/usr/libexec/flintwall/core-state          # what's wrong with the takeover, from the kernel. Nothing if it's fine
tail /var/log/flintwalld.log /var/log/flintwall-boot.log
```

If the console says the management port has a new name, because hardware was added or a driver loads in another order, the core is held back rather than leaving its firewall on the wrong port. Change the zone's interfaces, by hand in `first-config.json` if nothing has been committed yet, then write the new name to `/config/bootstrap/management-name` and start the core with `rc-service flintwalld start`.

The port's address and routes aren't in the core's config yet. They're in `/config/bootstrap/net.conf`, and `/usr/libexec/flintwall/net-apply` applies them. If you change its IPv6 between none, SLAAC and the rest, change its row in `/ip/settings/interface` too, as the core writes those settings on every port.

## Logging in

As `admin`, the first config's first user, into the CLI: with the install's password on a console or over SSH on the management port, or with its key over SSH (A-460). Root has no login, over SSH or on a console (A-125, A-300). A root shell is `/system/shell` from the CLI, or with the core down, `shell` in the CLI's rescue set, which also has `log`, for a group that may read `/log` (A-522).

To turn SSH passwords off once the key works, which the console's login keeps, on the commit-confirm list (A-128):

```text
/system/service/ssh set password-auth=no
/commit confirm=5m
/confirm
```

For tests and scripts, `/system/service/ssh root-login=key` lets root log in by its own keys in `/system/user/root-key`. It's off as shipped, and [12-testing.md](../docs/spec/12-testing.md#turning-on-root-login-for-a-test-harness) has the procedure.

| Where | What |
|---|---|
| `/var/lib/flintwall/login` | The login cache the core writes, which sshd's keys command, PAM and the console's login read, so login works with the core stopped (A-125) |
| `/var/lib/flintwall/accounts` | `passwd`, `group` and `shadow`, which `/etc` links to: the image's base accounts, then the core's users (A-467) |
| `/var/lib/flintwall/ssh/sshd_config` | sshd's config as the core writes it from `/system/service/ssh`, which sshd always runs from. The image's own is `/etc/ssh/sshd_config`, copied there until the core has written one |
| `/usr/libexec/flintwall/flint-auth` | sshd's keys command, PAM's password and account check, the console's login, Ctrl-Alt-Del, and the rescue shell. Setuid root, and every use but the rescue shell drops it first (A-462) |

## On the box

| Tool | What it does |
|---|---|
| `fw-platform disks` | Each disk's serial, model and size, as the installer reads them |
| `fw-platform first-config <port\|none> <hostname>` | Prints a fresh install's config. The boot's service calls it |
| `fw-platform console <serial> <yes\|no> <primary> <timeout>` | Changes the consoles for the next boot, rebuilding the whole command line. The installer's and the tests' |
| `fw-platform console-set serial=… speed=… data-bits=… parity=… stop-bits=… flow-control=… display=… primary=… boot-menu=… timeout=…` | What `/system/console` runs: the consoles and the boot menu for the next boot, only the console words, `zbm.timeout`, `zbm.skip` and `flintwall.stopbits` changed, each boot menu file written whole and only if its line changes (A-2430) |
| `fw-platform console-show` | What the OS's command line and every boot menu file hold now, as JSON |
| `fw-platform disk-attach <existing> <new> [force]` | Adds a second disk. Each is `serial:<serial>`, or a kernel name when only one disk could be meant (A-100). What `/system/disk attach` will call |
| `fw-platform watchdog-record <driver>\|clear` | Records the timer a real reset has proved, for every later boot to load only that one. What M10's self-test will call |
| `fw-platform board-id` | What a record is tied to |
| `fw-platform efi-cmdline get <efi>`, `set <in> <out> <text>` | Reads or rewrites an EFI file's command line, with no objcopy |
| `fw-platform arc-max` | The ARC cap for this much RAM, in bytes |
