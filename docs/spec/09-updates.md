# Updates

There is **one update mechanism**, whether it's a Flintwall bug fix, a kernel patch or a move to a new Alpine release. Every update is a complete, signed OS image, installed beside the current one and booted on trial. A failed update returns to the old version automatically.

Why it's one image rather than package upgrades on the box:

| | In-place `apk upgrade` | Clone, then upgrade in the clone | Signed image (chosen) |
|---|---|---|---|
| Rollback | Snapshot only. Alpine doesn't support downgrades | Old version stays bootable | Old version stays bootable |
| A failed update | Half-upgraded live system | Discarded clone | Rejected before use |
| Package manager on the box | Yes | Yes | **No** |
| Root filesystem | Writable | Writable | **Read-only** |
| Every box runs the tested bytes | No | No | **Yes** |

## Anatomy of a release

A release is a single signed file, delivered over HTTPS or uploaded by hand.

```text
flintwall-1.4.2-x86_64.fwi                                                  (A-602)
  16 bytes      magic and format version, refused from these alone if unknown
  4 x 512       signature slots: minisign's prehashed Ed25519, with a trusted comment
  64 KiB        key-chain block: signed statements, each checked on its own
  8 KiB         manifest: version, Alpine branch and its end of support, kernel, ZFS,
                the boot menu's version, hash and OpenZFS, pool compatibility, schema,
                addon API, minimum previous version and stepping-stone, counter,
                channel, severity, advisories, sizes, hashes of the payload,
                the key-chain block, SBOM, lockfile and notes
  payload       a gzip of a tar (A-600): the file list first, then the boot
                environment's files, then the release's own (its boot menu, notes)
```

- **Signed tar, not `zfs receive`.** A receive stream is parsed in the kernel and tied to pool features. A tar is extracted in user space, after verification, by Flintwall's own extractor: every member must be the signed file list's next entry exactly, or the update fails.
- **The signature is checked before anything in the file is parsed.** A file can be checked by hand too: `fw-release minisig` writes the manifest and a `.minisig` that `minisign -Vm` checks.
- **Key rotation:** the trust list ships in the image, and never loses a key. A new key, or a revocation, is a numbered statement signed by a key already trusted to sign the chain, and an added key signs its own. Every release carries the whole chain, so a box that skipped releases walks it from the keys it has (A-340). Operator keys, for private builds, are on the state dataset, so a revert can't drop one.
- **Never below the security floor:** each release's signed manifest carries `security-floor`, the oldest version it still counts as safe, and only a security release raises it, to its own version. A box keeps the highest floor it has committed or booted, on the state dataset, where no revert, activation, config rollback or backup restore can lower it, and refuses any release or retained version older than that. An ordinary downgrade, still at or above the floor, goes ahead with a warning. The only way below is deliberate, at the local console: `fw-update ... -below-floor`, confirmed with a code shown only on the box's own consoles, recorded and alarmed, and never reachable from the web or the API (A-810). The counter is now only the build's sequence number.
- **What's checked is what's installed:** `fw-update` reads a release file once, into a private copy with no name, and checks and extracts that copy, so a file changed after its check can't get in (A-809).
- **Offline:** any release file can be uploaded through the UI, or copied by SFTP or USB. No internet connection is required.

## Update flow

```mermaid
flowchart TD
  A[Check or upload] --> B[Verify signature]
  B --> C[Preflight checks]
  C --> D[Create new boot environment]
  D --> E[Copy and migrate config]
  E --> F[Sync EFI partitions]
  F --> G[Arm trial, reboot]
  G --> H[New version boots]
  H --> I{Health check}
  I -->|pass| J[Commit: new version becomes default]
  I -->|fail or hang| K[Watchdog or reboot]
  K --> L[Old version boots, alarm raised]
```

### Preflight

Runs before anything changes. A failure stops the update, and says why.

- Enough free space on the pool, and every disk healthy.
- Config migrates cleanly on a copy (see below).
- Installed addons are compatible with the new API version, or the operator acknowledges they'll be disabled.
- The new kernel can load the modules this config needs.
- The new image's ZFS can read this pool.
- A trial's EFI file fits on every ESP, at about 69 MB, beside the normal copy and the fallback.
- No safe mode or pending confirm in progress.
- With the containers component installed, whether it fits the new release's control plane. Each release publishes its matching component, which the update fetches beside the image and installs as a new version, so the new boot environment starts with a component that fits. One that can't be fetched is said before the reboot: containers would be `incompatible` and stay stopped after it, which never stops the firewall.

### Optional components

The containers component ([settings/containers.md](settings/containers.md)) isn't in the image, so an update doesn't replace it. Its versions are kept side by side on `zroot/data/container/component/<version>`, and the version a boot environment runs is the newest kept one whose control-plane range includes that boot environment's. So a revert to the old boot environment picks the component version that fits it, with no step of its own. A crun fix ships as a component release alone, signed the same way, with no image release (D-80).

### Config in each version

Config is cloned per boot environment, so old and new versions never share it.

1. Snapshot `zroot/data/config-<old>`.
2. Clone it as `zroot/data/config-<new>`.
3. Run schema migrations on the clone. The old copy isn't touched.

| Situation | Result |
|---|---|
| Trial fails | The old version boots on its own unchanged config |
| Later, operator goes back to an older version | Works, with that version's config as it was. Commits made since are not in it. The UI says how many, and lists them, before you confirm. They can be re-applied by hand, or exported first |
| Secrets and managed state | Travel in the same dataset, with the same rules |
| Logs, metrics, DHCP leases, addon data | Shared. Their formats must stay readable across versions, or the addon handles migration itself |

### Trial boot and automatic revert

No boot tool does this for us, so Flintwall builds it from three existing pieces: UEFI's one-shot `BootNext`, ZFSBootMenu's preferred-environment setting, and the hardware watchdog. A spike ran all of this in a VM, and its [results](../../test/spikes/boot/RESULTS.md) have the evidence for each step here.

| Step | Detail |
|---|---|
| 1. Prepare | `bootfs` and `BootOrder` still point to the old version. Mark the new dataset `org.flintwall:trial=pending`. Write `\EFI\ZBM\TRIAL.EFI` to every ESP: a copy of ZFSBootMenu with `zbm.prefer=zroot/ROOT/<new>!` and `watchdog.stop_on_reboot=0` in its own embedded command line. Make a boot entry for that file with no arguments, and leave it out of `BootOrder` (`efibootmgr -C`) |
| 2. Set | `efibootmgr --bootnext` for that entry. Firmware deletes `BootNext` before using it, so it's one-shot |
| 3. Watchdog | Armed in ZFSBootMenu by our hook, and only when `zbm.prefer=` is on its command line. The driver sets the trial's length, whatever the firmware set. It arms the recorded timer, or with no record, every timer it found, as any that works ends the trial. `watchdog.stop_on_reboot=0` keeps it running through `kexec`. Nothing re-arms it: there's no driver and no feeding in the initramfs or in early boot, until the health check starts. One timer covers `kexec`, the initramfs and every service. Timeout: about 2 minutes |
| 4. Boot | The new version comes up, on a read-only root. Its kernel has `watchdog.handle_boot_enabled=0`, and a driver is loaded only by what will open the device straight after |
| 5. Health check | See below. It loads the watchdog driver and feeds the timer itself, and seals module loading after that |
| 6. Commit | On pass: `zpool set bootfs=zroot/ROOT/<new>`, `org.flintwall:trial=committed`, `zpool sync`. The trial's entry comes out of `BootOrder`, where some firmware puts it by itself, and `TRIAL.EFI` becomes a copy of the normal menu. Only then does normal feeding start |
| 7. Failure | Health check failure marks it `failed` and reboots. A kernel panic reboots (`panic=10`). A hang trips the watchdog. In all cases, firmware follows `BootOrder`, and the old version boots. Its `fw-report` service finds the trial record on the state dataset, says how far the trial got and why it ended, marks it failed, puts the boot entry and `TRIAL.EFI` back, and raises the alarm (A-608). The record survives the trial's dataset being gone |

A boot environment is `preparing`, `prepared`, `pending`, `committed` or `failed` (A-607). A trial is a boot whose environment is `pending` and whose `BootCurrent` is the trial's entry: a pending version chosen at a normal boot's menu is fed as normal and never committed.

**Why a second EFI file:** firmware passes arguments on the VM tested, but they replace the whole embedded command line rather than adding to it, and some firmware drops them. A copy works either way, for 69 MB on the ESP, rewritten once per update.

**Why only in the trial's EFI:** with `watchdog.stop_on_reboot=0` on every boot, the first build reset itself about 2 minutes into each normal boot. ZFSBootMenu's kernel had started the chipset's timer, `kexec` no longer stopped it, and the OS doesn't touch that timer. A normal boot's menu has no timer on it, so an operator can sit there for an hour. During a trial the menu is on the trial's timer.

**Why no re-arming or separate feeder:** the two common drivers do opposite things on load. `i6300esb` stops a running timer. `iTCO_wdt` keeps it, and the kernel then feeds it unasked until someone opens the device. So loading a driver without opening it leaves a hang that's never reset, and a separate feeder would keep a stuck boot alive for ever. `modprobe.d` stops anything loading a watchdog driver by accident. `iTCO_wdt` resets on its second expiry, so `heartbeat=60` means 120 s.

**A trial is marked by a dataset property,** never by "root differs from `bootfs`". Otherwise an operator picking an old version from the menu would have that committed without being asked.

| Failure | Recovers automatically? | Time in the spike, with a 60 s timer |
|---|---|---|
| Kernel panic, with `panic=10` or by the watchdog | Yes | 48 s, or 87 s |
| Hang in the initramfs or early boot | Yes | 88 s |
| Stuck health check | Yes | 107 s |
| Bad root: no `/sbin/init`, truncated kernel or initramfs, no kernel at all | Yes | 31 to 87 s |
| The trial's dataset is gone | Yes, **but with no alarm in the spike**, as nothing is left carrying the mark. M10 keeps the trial's state somewhere that survives this | 87 s |
| New version boots but fails health checks | Yes | 79 s |
| A shared dataset is gone | Goes back, to a box still damaged. No way to tell it apart from a bad update | 70 s |
| Trial EFI unreadable | Yes: firmware moves on | 20 s |
| Hang before ZFSBootMenu's hook, in firmware or very early | **No.** Needs a manual power cycle, which then does return to the old version | |
| Board's firmware ignores `BootNext`, or doesn't watchdog-reset | **Must be tested on each board.** The update refuses to arm a trial on a board that failed a self-test, and warns that revert will need a console | |

After a commit, nothing reverts by itself: a later panic loops on the new version, and needs the menu or `/system/update/boot-environment`.

**A timer only counts once a real reset has been seen on that box (D-79).** The self-test sees one, and records which timer passed, and the health check's "requires a watchdog" means that one. The reference box is why: `iTCO_wdt` binds and starts, and its counter never counts. Its Super I/O's timer resets the board, but only with a firmware switch on, and then the firmware arms it at every power-on. How each stage copes with that is in [Watchdogs](08-os-platform.md#watchdogs). See [what the real box showed](../../test/os/README.md#what-the-real-box-showed). A driver that binds isn't enough, so the self-test has to see a reset happen, and the health check's "requires a watchdog" has to mean one that passed it.

### Health check

`fw-update trial`, from its own boot service, `fw-trial`, not the core, so it can see the core hang (A-601). It opens the watchdog, seals module loading, and feeds the timer once per round of checks, so a check that hangs is reset, and one that answers "not yet" is failed by the timeouts with its name (A-608). It compares the new version with what the old one recorded as healthy just before the reboot (A-605), on each family, and runs for up to `health-timeout` (5 minutes) after boot. `health-strictness` decides which checks count:

- The pool is healthy, and the expected datasets mounted.
- `flintwalld` started and the running commit applied and verified.
- Firewall loaded, forwarding enabled.
- The firewall's base chains are back with the hook, priority and policy they had (A-1344), and no new socket is listening that a zone other than a management zone can reach (A-1355). The core lists them at `/firewall/listener` (A-1353), and the trial compares what it says with what the old version recorded. A new listener that only a management zone reaches, or that nothing reaches, passes, and the report shows it.
- All configured physical interfaces exist.
- Management is listening.
- Routes, BGP sessions, tunnels and checks that were up before the update and can be expected to recover are up again. Only those that were healthy beforehand count, so a pre-existing failure doesn't fail the update. WAN sessions that may take time get a grace period. A failure here doesn't always mean revert: the setting below decides.

| Setting | Options | Default |
|---|---|---|
| `health-strictness` | `core` (first five checks) or `full` (all) | `full` |
| `confirm` | `auto`, or `manual`: stays on trial until an operator clicks Keep, reverting after a timeout | `auto` |

### After an update

The UI shows what changed, including release notes and the Alpine, kernel and ZFS versions. Three previous versions are kept by default, `keep-versions`, and a pinned one whatever it says. `/system/update/boot-environment` lists them, with sizes, and can switch or remove them.

## What an update costs in downtime

Every update reboots, and forwarding stops while it does. Target: under 90 seconds on the reference box, most of it firmware (T-UPD to measure). On an HA pair, updates roll: standby first, fail over, then the other box. See [settings/ha.md](settings/ha.md).

Updating only the Go binaries without a reboot is possible later. For 1.0, one path through a reboot is simpler to get right and test.

## How updates reach boxes

| Setting | Options | Default |
|---|---|---|
| `channel` | `stable`, `testing`, `none` | `testing` until public releases (A-341) |
| `source` | URLs, tried in order | The project's release location |

Updates only notify in 1.0: nothing installs without an operator (D-17). The full list of settings is in [settings/platform.md](settings/platform.md#systemupdate).

- The box fetches a small signed index listing releases, signed by an online key that may sign nothing else, which expires after 14 days and whose version never goes down, so a mirror can neither freeze nor roll it back (A-340). No identifying data is sent, and no account is needed.
- Security releases are flagged as such in the UI, and raise an alarm that gets more urgent with age.
- `fw-update check` is that fetch: sources in order, the newest valid index wins, its version and bytes are kept so an older one is refused, and an expired one offers nothing (A-1350 to A-1352).
- The index is format 2 (A-2376). Each release in it names its release notes with `notes`, `notes-sha256` and `notes-size`, and a box downloads the notes within that size, never more than 64 KiB, and checks them against the hash, so `available` shows them under the release. A release with notes but no `notes-size`, and any format 1 index, is read as having no notes; `fw-release index` refuses to write notes without all three, and takes the size from the `.notes` file `fw-release pack` writes beside the release. The unprivileged half of a check fetches the notes for the newest 16 releases and the core checks every byte against the signed index, so a mirror cannot change them.
- Releases are static files, so they can be hosted on any Git host's release pages, any mirror, or a private mirror for an organisation.

## Moving between Alpine releases

**Moving to a new Alpine release is a normal update.** The only difference is what the build pipeline does. Flintwall moves to each Alpine stable release, within about 8 weeks (D-18).

| When | What happens |
|---|---|
| Alpine release candidates | CI builds against them, to find problems early |
| Alpine stable, week 0 | Automated rebase: new lockfile, build, full test suite |
| Weeks 1 to 4 | Fix what broke. Release to the `testing` channel |
| Up to week 8 | Release to `stable` |
| After | The previous Alpine branch keeps getting security patches from `main` until the next stable release is out for a while, so urgent fixes aren't tied to a rebase |

Alpine branches at about 6-month intervals, and each `main` branch gets about 2 years of support. So there's always a large margin, and a difficult release can be skipped without leaving support.

### What can break, and how it's caught

| Change | Example | Caught by |
|---|---|---|
| musl | 1.2.5 to 1.2.6 | Whole image is rebuilt from one branch. Our Go binaries are static, so they aren't affected |
| Kernel | 6.12 to 6.18 | Allowlist re-resolved, and the network lab and hardware tests |
| OpenZFS | 2.3 to 2.4 | Pool compatibility setting: no feature is enabled until every retained version and ZFSBootMenu can read it |
| BIRD | 2 to 3, with changed status output | We build BIRD ourselves, so this moves only when we choose. Parser and config tests against the real binary |
| unbound, chrony, OpenSSH, nftables | Config changes, algorithm removals | Each daemon's own check runs in CI on generated config: `unbound-checkconf`, `chronyd -p`, `sshd -t`, `nft -c` |
| OpenRC, mkinitfs | Hook and feature changes | Boot test |
| `/usr` merge | Becomes compulsory, "possibly 3.26 or 3.27" | Build merged from the start |
| apk format | v3 packages planned | Build pipeline only, not on the box |

T-UPD-2 runs a real update across two Alpine releases, with the policy matrix before and after, then falls back and repeats.

## Build pipeline

Alpine removes superseded packages from its servers within days, and there's no official snapshot service. A week-old kernel package already returned 404 when checked. So reproducible builds need our own copy.

1. **Resolve:** a lockfile records every package's name, version and checksum.
2. **Mirror:** fetch every `.apk`, verify Alpine's signature and our lockfile's checksum, and store it permanently.
3. **Build:** `apk --root` from our mirror only, in a clean environment. Prune modules, build the initramfs, add the Go binaries, set timestamps.
4. **Verify:** two independent builds must match byte for byte, or differences are investigated. M1's result is in [test/os/README.md](../../test/os/README.md). ZFSBootMenu is built in upstream's container pinned by digest (A-2250), with dracut's reproducible mode (A-2251), and the installer's ISO and USB image take their ids from the EFI file's hash (A-2252), so every file a build makes, the boot menu and the media included, is byte for byte the same on two builders (A-2250 to A-2252). The boot menu is rebuilt and compared like the rest, not pinned as a built file.
5. **Test:** the full suite, against this exact image, and the Rust dependency audit (`test/lab/rust-audit.sh`, the `rustaudit` stage of `test/os/run-all.sh`). The audit reports and never fails the OS-test run, so a new advisory cannot stop unrelated work; for a release it is read, and every advisory is fixed, or answered in writing, before the next step (A-1267).
6. **Sign:** using a key not available to CI's general jobs, and an offline or hardware key for `stable`.
7. **Publish:** image, manifest, SBOM, lockfile and test report.

Alpine's GitLab server was targeted in October 2026, and was rebuilt as a precaution. Alpine reports packages were clean. Pinning package hashes means our build doesn't depend on trusting that view alone.

The repo is local for now, and the eventual Git host is undecided (D-29). So every step is a script that runs on any Linux machine, including the local lab. A hosted CI service would only be a thin wrapper around them.

### Source publication

Shipping binaries of GPL software, including the kernel, creates an obligation to provide the corresponding source. Each release publishes the source for what it contains: Alpine's `aports` commit and the upstream source tarballs, kept for as long as the binaries are available.

Shipping a built `zfs.ko` beside a GPL kernel is a known licensing question between CDDL and GPL, which distributions have answered in different ways. Alpine ships it as a binary package, and Flintwall reuses that package unchanged (D-20). A licence review comes before the first public image.

## Security patching

Tracking combines several sources, because no single one is complete. Alpine's `secdb` doesn't cover `linux-lts` or `bird`.

| Source | Covers |
|---|---|
| Alpine `secdb`, nightly | `main` packages in the image |
| Kernel CVE announcements, filtered by which modules are in the allowlist | Kernel |
| BIRD upstream and its list | BIRD |
| crun releases, and Alpine's community `secdb` for its recipe | The containers component's crun |
| `govulncheck`, nightly | Go code and modules |
| ZFSBootMenu releases | Boot path |

Alpine moved the kernel about weekly in October 2026, and shipping every one isn't useful, since each means a reboot.

| Severity | Target |
|---|---|
| Remotely exploitable, in something reachable in a typical deployment | Release within 72 hours of a fix being available |
| Other high severity | Within 2 weeks |
| Everything else | Monthly routine release |

A pruned image helps with triage: a bug in a module that isn't in the image doesn't need a release.

These targets depend on who's doing the work, and need review as the project grows.

## What can go wrong

| Situation | What to do |
|---|---|
| New version fails trial | Automatic. Alarm with logs from the failed attempt, which are saved on the shared log dataset |
| Update fails after commit | `/system/update/boot-environment activate <old>`, or the ZFSBootMenu menu from a console |
| Pool problem | ZFSBootMenu's rescue shell |
| ESP damaged on a mirrored box | Boots from the other disk. `/system/disk` restores it |
| Both disks lost | Install fresh, and restore a backup |
| Lost signing key | The rotation path requires an old key. If all keys are lost, users must install a new trust list by hand, with an announcement through the project's other channels. |
| Stolen signing key | Remove the key from the trust list with a release signed by another key, and announce it. A box that installed a release signed with the stolen key is compromised: wipe it and install fresh from a clean image, then restore a backup. Never repair it in place. A release from that key may also have set `security-floor` to any version it chose, such as 999.0.0, so that the box refuses every later real release. The fresh install clears that too, because it replaces the state dataset that holds the floor (A-1348) |
