# Container settings

Optional containers on the firewall box. They are not part of the base OS. They install as a separate signed component, stay off by default, and run no process at all until a container is enabled.

Format and column meanings are in [README.md](README.md). Rewritten for M13 on 2026-11-07, from the owner's answers to M13's audit (A-11 to A-406) and the audit's MVP rows. How it's built is in [containers-plan.md](../../design/containers-plan.md).

**Evidence.** Checked 2026-11-04 and 2026-11-06. Sources are listed at the end of this file. `(code)` means confirmed by reading source. `(unverified)` means no primary source was found. Design choices that are Flintwall's own are labelled **Proposal**.

## Decisions

### Runtime: crun with a small Go manager

**crun, built by the project, statically, from Alpine's recipe at the version the image pins, driven by a small Go manager, delivered together as the component (A-11).** crun is the only piece that touches namespaces and cgroups. The manager, `flintwall-ctr`, pulls, verifies and unpacks images, creates ZFS datasets and the network attachment, supervises, and relays logs.

Alpine's `crun-static` package holds only `libcrun.a`, not a binary, and Alpine's `crun` is dynamic, needing `libcap`, `libjson-c` and `libseccomp`. So crun is built as BIRD is (D-78): one file with no libraries to carry, and a crun fix can ship as a component release on its own (D-80). crun is in Alpine's community repository, which is supported only to the next stable release. That binds the recipe we build from, not the box: the component is ours.

Sizes are from Alpine v3.24 `APKINDEX`, x86_64. "Beyond base" is the install-size closure minus the `alpine-base` closure. CVE figures are NVD keyword searches from 2026-11-04, filtered by hand to records about that project. They are a rough signal. More scrutiny and more features both raise a count, and NVD search has gaps.

| | crun + Go manager | podman | containerd | LXC |
|---|---|---|---|---|
| Alpine repo | `community` | `community` | `community` | `main` |
| Version on v3.24 (edge) | 1.30.1-r0 (1.30.1-r0) | 5.8.9-r0 (6.1.4-r1) | 2.3.7-r0 (2.4.2-r1) | 7.0.0-r0 (7.0.0-r0) |
| Package installed size | `crun` 0.52 MiB dynamic. Our static build's size is measured at its first build | 50.60 MiB | 50.46 MiB | 1.23 MiB |
| Beyond base | **One static file, ours.** Plus the manager, target under 25 MiB (measured at its first build) | **54 packages, 82.9 MiB.** Pulls in `gpg`, `gnutls`, `glib`, `linux-pam`, `netavark`, `aardvark-dns`, `passt`, `conmon` | 3 packages, 61.5 MiB, with `runc`. CNI plugins are extra | 5 packages, 2.7 MiB |
| Daemon when idle | **None.** Manager runs only while a container is enabled | None. `podman system service` is optional. One `conmon` per container | **Required.** The client talks to it over a socket | No central daemon. Per-container monitor (unverified) |
| OCI images | Yes | Yes | Yes | No |
| Signature verification | Written in the manager, key-based cosign-compatible form | Built in, `policy.json` (unverified on this build) | Plugin (unverified) | No |
| Firewall writes | **None possible.** `(code)` crun 1.30.1 has no firewall code path except a `checkpoint` lock option that hands off to CRIU | Netavark writes rules unless `firewall_driver = "none"` or `--network ns:` | None itself. Depends on the CNI plugins chosen | Man page mentions none |
| CVE records naming it, total | 8 | About 30 | About 25 | 11 |
| Since 2025-01-01 | 6, of which 2 are libkrun-only. Alpine's recipe has no libkrun | 10, including netavark. Plus crun's, since it uses crun | 13. Plus runc's 4 | 1 (`lxc-user-nic`) |

**Why this one.** A small attack surface comes first. What podman adds beyond crun is what a firewall does not want: an owner of network and firewall state, plus GPG and PAM libraries. It would not remove the need for a manager either, because boot order, zone attachment, ZFS datasets and system logging all have to be Flintwall's anyway. LXC is small and in `main`, and loses on OCI: digest pinning and signed images are required here. containerd needs an always-on daemon. runc is bigger and offers nothing more here.

**The honest cost.** The manager handles untrusted registries and tar streams as root-adjacent code, which is where many container engines' CVEs are. The mitigations are required, not optional:

- Verify digest and signature **before** a layer is parsed.
- Unpack through Go's `os.Root` so paths cannot escape, in a child process with no capabilities beyond those needed.
- Refuse what could escape: absolute paths, `..`, hardlinks out of the tree, whiteouts that name no path, and a symlink that a later entry would follow outside it. Drop and count what's merely unwanted: device nodes, FIFOs, setuid and setgid bits, extended attributes other than `user.*`, and ids past 65,535, which become 65,534. Refusing those would refuse most distributions' base images, whose `ping` and `su` are setuid, and the dataset's `setuid=off` and `devices=off` make them inert anyway. `xattrs-dropped` on the image says what went (A-682).
- Fuzz the tar path in CI.

### Delivery: an optional, signed component

| Requirement | How |
|---|---|
| Not in the base image | Base holds only the schema for `/container`, the core's subsystem, and the code that verifies and installs a component. Base carries no container binary |
| Off by default | `/container/settings` `disabled=yes`. All other `/container` rows may exist and do nothing |
| Signed and versioned | A bundle in the same format as addon packages and images (A-340): a tar whose first member is a signed index of every other member's SHA-256, size and mode, with the component's name, version and the control-plane range inside what's signed. Verified by the control plane before anything is unpacked |
| Own ZFS dataset | `zroot/data/container/component/<version>`, with `exec=on`, `setuid=off`, `devices=off`, then `readonly=on` after install. Mounted only while enabled (`canmount=noauto`) |
| Removable | Uninstall destroys the version datasets. `purge-data` also destroys container data, with confirmation. Base files are untouched, so a hash of base before install, after, and after uninstall must match (T-CT-1) |
| No daemon when unused | The core starts `flintwall-ctr` only when at least one container is enabled, and stops it when the last goes. **Zero processes, zero listening sockets, zero nftables rows** when unused |
| Rollback | Old version datasets are kept, `component-keep`, default one. A failed update keeps the old version running |
| Across OS updates | Each release publishes its matching component. The update's precheck says before reboot whether the installed component fits the new release, fetches the matching one beside the image, and installs it as a new version. A boot environment revert picks the component version that fits the release it boots. A container with no fitting component is `incompatible` and stays stopped, and never blocks the firewall's boot |
| A crun fix between releases | A component release on its own, signed the same way, with no image release needed (D-80) |

**Contents:** `flintwall-ctr` (static Go), `crun` (static, ours), the default seccomp profile.

**Kernel.** The Alpine v3.24 `linux-lts` config has `CONFIG_USER_NS=y`, `CONFIG_MEMCG=y`, `CONFIG_CGROUP_PIDS=y`, `CONFIG_CFS_BANDWIDTH=y` and `CONFIG_VETH=m`, so no new kernel is needed. `CONFIG_OVERLAY_FS` is not needed because the root filesystem is a ZFS clone. cgroup v2 is mounted in the base from M9, for the addon sandbox. The component adds only its parent cgroup, `flintwall-containers`.

**User namespaces in the base.** The base sets `user.max_user_namespaces=0`. The kernel's docs don't say what zero does or whether root is bound by it, so M13's lab measures on 6.18 that zero refuses root and others. If it does, the component raises it only to the number of running containers with `userns=auto`, and back to zero when none runs. `user-namespaces-max` in status reads it from the kernel.

**Process model.**

- `flintwall-ctr`: one supervisor. It is restartable. Its restart does not touch containers.
- One small shim per container, the same binary with a different argument. It holds the stdout and stderr pipes, relays them to `/dev/log`, and reaps the exit code. That is why a supervisor restart does not lose logs. Its memory is measured at M13 with 10 containers, and goes into the memory budget beside the spike's 205 MiB container figure.
- The manager and shims are in a cgroup of their own beside the containers, `flintwall-containers/manager`, with a small fixed `memory.max`, so a container's log flood can't grow its shim without bound.
- crun runs and exits. It is not resident.

**Dataset layout.**

```text
zroot/data/container/component/<version>   binaries, read-only
<pool-dataset>/image/<digest>              unpacked image, then @ready snapshot
<pool-dataset>/ct/<row id>/root            clone of the image snapshot
<pool-dataset>/ct/<row id>/vol/<mount id>  one dataset per mount
```

`pool-dataset` defaults to `zroot/data/container` and can be on another pool. Root is a clone, so many containers of one image share blocks, and an image update is a new clone. `pool-dataset` carries `exec=on`, `setuid=off`, `devices=off`, so a setuid binary in an image has no effect at the filesystem level. Names use row ids, so a rename is a store edit.

Images are flattened: one dataset per image digest, with the layers applied in order by the manager, as there's no overlayfs. Two versions of one image share nothing. A dataset per layer, each a clone of its parent's snapshot, is `Later`, if image sizes show it's needed.

### Isolation

| What | How |
|---|---|
| Namespaces | Mount, PID, IPC, UTS, network and cgroup always, and user under `userns=auto`. The time namespace isn't used |
| User namespaces | `userns=auto` is the default (A-401). Each container gets its own range of 65,536 ids from a pool above every host range, `1,000,000 + n × 65,536`, kept for the row's life as an addon's uid is. Image files are mapped by an idmapped mount where ZFS supports it (OpenZFS 2.2 and later, unverified), else re-owned once in the root clone. Root inside a container with its own range doesn't need `allow-root`. Nested user namespaces are refused by seccomp. With `userns=none`, a container's uids are the host's: uid 2000 is the first Flintwall user's (A-144) |
| Masked paths | `/proc/acpi`, `/proc/kcore`, `/proc/keys`, `/proc/latency_stats`, `/proc/timer_list`, `/proc/timer_stats`, `/proc/sched_debug`, `/proc/scsi`, `/sys/firmware`, `/sys/devices/virtual/powercap`, always. Not settings |
| Read-only paths | `/proc/bus`, `/proc/fs`, `/proc/irq`, `/proc/sys`, `/proc/sysrq-trigger`, and `/sys` mounted read-only, always |
| Capabilities | Everything dropped, then `capabilities` added, in all five sets |
| Seccomp | Always sent, so crun's behaviour with no section never matters. `defaultErrnoRet` is `ENOSYS`, so a library probing for a new call falls back. Out: `bpf`, `perf_event_open`, `keyctl`, `add_key`, `request_key`, `kexec_load`, `kexec_file_load`, `init_module`, `finit_module`, `delete_module`, `ptrace`, `process_vm_readv`, `process_vm_writev`, `userfaultfd`, `io_uring_setup`, `io_uring_enter`, `io_uring_register`, `open_by_handle_at`, `mount` and the new mount API outside the container's own namespace, `swapon`, `swapoff`, `reboot`, `acct`, `settimeofday`, `clock_settime`, `adjtimex`, and `unshare`, `clone` and `clone3` with `CLONE_NEWUSER`. The profile's hash shows in status |
| Devices | The OCI default set only. `tun` is the only device a container may be given, `Later` (A-404) |
| Effective privileges | Status reads the container's init from `/proc/<pid>/status`: `CapEff`, `CapBnd`, `NoNewPrivs`, `Seccomp`, and its uid and gid maps. A mismatch from config is flagged in `privilege-mismatch` and raises the alarm `container-privileges:<name>` |

### Networking: zones, and no rules from the runtime

**Each container attaches through a named `/container/network`, which is a bridge in a firewall zone.** Container traffic is forwarded by the host, so it crosses `/firewall/policy` and `/firewall/rule` like any other traffic. A container is reached as any host is, and publishing a port is an ordinary `dest-nat` and rule (A-402).

```text
/interface/bridge    name=ctnet-apps
/ip/address          address=192.0.2.1/24 interface=ctnet-apps
/ipv6/address        address=2001:db8:1::1/64 interface=ctnet-apps
/firewall/zone       name=APPS interfaces=ctnet-apps
/container/network   name=apps interface=ctnet-apps isolate=yes
/container           name=dnsfilter network=apps address=192.0.2.10 address6=2001:db8:1::10 ...
```

At start, the manager does this through rtnetlink, and nothing else:

1. Create a network namespace for the container.
2. Create a veth pair. The host end is `ct<n>`, `n` from the identity allocator, kept for the row's life, never a name the schema allows for a row, with the container's name as its alias.
3. Attach the host end to the network's bridge, with `isolated on` if `isolate=yes`, and the network's `vlan` as its PVID, untagged, on a VLAN-filtering bridge. Its MTU is the bridge's, read at start and followed on change.
4. Move the other end into the namespace as `eth0`. Set `accept_ra=0` always, and `disable_ipv6=1` when there's no `address6`. Set the addresses, and default routes via the bridge's IPv4 address and the bridge's link-local IPv6 address.
5. Pass the namespace path to crun as the OCI `linux.namespaces` entry `{"type": "network", "path": ...}`.

**Host ends.** Container veths are the manager's, never `/interface/veth` rows (A-406). They show in `/interface` as dynamic, read-only rows with `owner=container/<name>`, and the container end's state and counters are read inside its namespace by the manager. The netdev reconciler leaves links that aren't on its record alone, and a bridge it owns keeps a port it didn't add through an unrelated commit, a bridge change and a boot's first apply, with no drift reported (tested at M13).

**IPv6.** A container network is a zone, and every zone carries IPv6. `address6` is a literal, or a host part such as `::10` that follows the bridge's IPv6 prefix, so a delegated prefix moving moves the container with no commit. A rule names a following address through a `dynamic-ipv6-host` alias on the bridge with the same host part. RAs are never accepted inside a container, so a container with IPv4 only gets no SLAAC address no rule names.

**Source address checks (A-404).** A container with `CAP_NET_RAW` or `CAP_NET_ADMIN` could send from another container's address, and rules that name container addresses would match the wrong one. Each host end has an ingress chain in `table inet flintwall` that accepts only that container's own addresses, its link-local, and DAD from `::`, and drops the rest, shown as the visible implicit row `container-source` in [firewall.md](firewall.md). Isolation stops L2 between containers. This stops forged sources to the gateway. An `inet` hook doesn't see ARP, so a netdev table of its own, `flintwall-ct`, has a chain on each host end that drops ARP and neighbour advertisements for addresses the container doesn't own, and any router advertisement (owner, 2026-11-07). Both also hold the frame itself (A-1650): the chain drops any frame whose Ethernet source isn't the container's own MAC (which, sent as another port's, would move that MAC to this port in the bridge's table and take its traffic), any in a VLAN tag, and any that isn't ARP, IPv4 or IPv6, so a container speaks untagged IP and ARP from its own MAC and nothing else. A container with `CAP_NET_ADMIN` that changes its own MAC loses its traffic, which fails closed. A host end comes up only once both are in.

**Isolation.** bridge(8) says an isolated port "will be able to communicate with non-isolated ports only". With `isolate=yes`, the default, containers on one network reach the gateway but not each other at L2, so nothing bypasses the firewall. Put containers that must talk on separate networks and write a rule between the zones. `isolate=no` allows L2 between them with no zone rule applying, and warns.

**Publishing a port (A-402).** An ordinary `/firewall/nat` `dest-nat` to the container's address and a `/firewall/rule`. Nothing opens by starting a container. The `publish` action on a container writes those two rows into the session's candidate, commented with the container's name, and they're the operator's rows from then on. A container with no `network` has loopback only, which is the default.

**How the runtime is kept from touching nftables.**

| Layer | How it is kept out |
|---|---|
| crun | `(code)` It has no firewall feature. In the 1.30.1 source, `nftables` and `iptables` occur only in `src/checkpoint.c`, naming a CRIU network-lock method. `checkpoint` is never called and no CRIU is shipped. Its netlink use is moving devices named by `linux.netDevices`, which the manager never sets |
| Manager | No nftables library in its dependencies, and no `nft` or `iptables` exec. Enforced by a test over `flintwall-ctr`'s dependencies. The only network API is rtnetlink |
| No network plugins | No CNI, no port publishing code in the component |
| Containers | No `CAP_NET_ADMIN` by default. If granted, it reaches only the container's own network namespace, whose rules do not affect the host |
| Verification | Status field `foreign-nft-table`. T-CT-1: the hash of `nft list ruleset` is identical before install, after install, with containers stopped, and after uninstall |

### Interaction with the rest of the system

| Topic | Behaviour |
|---|---|
| Boot order | Firewall ruleset first, then interfaces and zones, then containers. A container never starts before its zone's rules are live |
| Commit | Starting, stopping and limit changes go through the commit preview using the Live column. A commit never pulls: the digest must already be present, or the container reports `image-missing` and the preview says to `pull` |
| Safe mode | A container started by an unconfirmed commit is stopped on auto-revert. Rollback restores the old digest, so old image datasets are kept while any retained commit references them |
| HA | Config is shared, and data datasets are **not** replicated. Each release's component is installed on both boxes by the same update. A missing image never blocks config sync: the container shows `image-missing` with an alarm until the image is in that box's store (a `pull` there), and starts by itself within 10 s of its arrival. Fetching each digest a replicated commit names on the secondary by itself, from the registry or from the primary over the pair's channel, isn't built yet. In `active-only`, a container runs only on the active box: the standby holds its `disabled` through the managed layer, and a failover moves it (T-CT-9, both families, planned and unplanned). A standby does not even run the container manager for it, and a box that turns active starts its active-only containers only once the peer reports it has stopped its own (or is not heard from, or 60 s have passed), so a container is never on both boxes at once; the cost is the old active's stop time as downtime. The image is not on the standby until it has been active once, because `pull` needs the manager (a pull on the new active, then it starts). Without it, a container runs on both, which is correct only for stateless ones. `update-policy=auto` runs on the config primary only, never while a candidate is open or safe mode is held. See [ha.md](ha.md) |
| Backup | `/system/backup` holds config. Images can be pulled again by digest. Data datasets are the operator's job until dataset backups are built (A-1770) |
| Resource starvation | Forwarding is the priority. Every container has default limits, and `/container/settings` caps the total. On 4 GB, the total defaults to what the memory budget leaves free, at most 25% of RAM (A-403). 8 GB stays the recommendation (D-25) |
| Logs | Through `/dev/log` to the logging pipeline, topic `container`, with the shim's tag. A container cannot write `/dev/log` itself or forge another's tag |
| Pulls through the firewall | A pull's network half runs in a child, `flintwall-ctr fetch`, as the fixed system user `flintwall-ctr` (uid 991, in the base image's accounts whether or not the component is installed), matchable by an output rule's `owner-user`. It writes each blob into a dataset of its own under the pool's `fetch` dataset, made for the pull with a `refquota` from `max-image-size` and destroyed after it (A-813); the manager, as root, checks every manifest and blob against its digest itself before anything parses it, and refuses a staging entry that isn't a regular file with one link. The registry `test` action goes through the same child. `load` reads an uploaded file and touches no network, so it stays in the manager (M13-3) |

**Kernel.** What this design works around in the image's 6.18 LTS kernel, and the simpler way on the next LTS, with a test for each, is in [containers-plan.md](../../design/containers-plan.md#revisit-when-the-image-moves-to-a-newer-lts-kernel).

## /container/settings

Component-wide settings. One row.

**Backend:** the control plane, plus the parent cgroup `/sys/fs/cgroup/flintwall-containers`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| disabled | yes, no | yes | enabled | Mounts the component dataset, makes the parent cgroup, and allows `flintwall-ctr` to start | MVP | restart | `no` stops all containers. Rows stay |
| pool-dataset | ZFS dataset | zroot/data/container | root-dir | `zfs create` | MVP | restart | Where images and containers' datasets go, passed to the manager. Can be on a different pool, so container writes need not share the OS pool. The component's own datasets stay where install put them. A pool-dataset left at its default is the core's own dataset (the `container-dataset` flag). Moving it with images or containers in the old one is refused (E-CT-75), as is a dataset whose parent isn't there (E-CT-76); with none, the manager restarts on the new one (A-1774) |
| total-quota | size, or none | none | - | ZFS `quota` on `pool-dataset` | MVP | yes | Includes descendants and snapshots. Strongly advised on a shared pool. Set live with `zfs set quota`, taken off with none, and read back by the drift check (A-1774) |
| total-memory-max | size, or auto | auto | - | Parent cgroup `memory.max` | MVP | yes | `auto` is what the memory budget leaves free, at most 25% of RAM (A-403) |
| total-cpu-max | CPUs, decimal, or auto | auto | - | Parent cgroup `cpu.max` | MVP | yes | `auto` is the CPU count minus one, at least 0.5. Keeps a core for forwarding |
| total-pids-max | int 16-4194304 | 4096 | - | Parent cgroup `pids.max` | MVP | yes | |
| manager-memory-max | size, or auto | auto | - | `memory.max` on `flintwall-containers/manager` | MVP | yes | The manager, every shim and a pull's fetch child together, so a log flood can't grow them without bound. `auto` is 64 MiB and 24 MiB for each enabled container: the first lab round measured a shim (the static `flintwall-ctr`) at 14 to 16 MiB RSS and the manager at about 15 MiB, and the old fixed 64 MiB held three containers, the manager OOM-killing itself at a pull with four |
| image-retain | int, commits | 10 | - | Manager GC | Later | yes | Keeps image datasets referenced by the last N commits, so rollback works |
| component-channel | stable, none | stable | - | Control plane | Later | yes | `none` means upload only |
| component-keep | int 0-5 | 1 | - | Control plane | MVP | yes | Old component versions kept for `rollback` |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| component-installed | Control plane | installed | MVP | |
| component-version | Manifest | version | MVP | |
| crun-version | `crun --version` | - | MVP | Read by the manager, kept a few seconds |
| component-signature | Control plane verify | - | MVP | Which key signed it |
| component-compatible | Manifest range | - | MVP | `incompatible` stops containers, never the firewall |
| component-kept | Control plane | - | MVP | Older versions kept for `rollback` |
| component-update | Control plane | - | Later | The update precheck's view: whether the installed component fits the next release, and whether its match is fetched. It waits for the update flow (M10), which is what knows the next release; nothing here can say it truthfully yet |
| manager-running | Process table | - | MVP | Must be false with no enabled container |
| containers-running | Manager | - | MVP | |
| image-pulls-running | Manager | - | MVP | Pulls and loads in progress. At most two run at once (A-824) |
| image-pulls-queued | Manager | - | MVP | Pulls and loads waiting for a slot. A queued one waits up to its registry's `pull-timeout`, then fails saying it was still queued; its own `pull-timeout` starts when it has a slot |
| pool-used | ZFS `used` | - | MVP | In bytes, from the manager |
| pending-removal-datasets | Manager | - | MVP | The root clone and volumes of a container whose row has gone, kept until the commit that removed it is final. The datasets of disabled mount rows are listed too, as the removal destroys them (A-4154). After an hour with no settle the manager hands them over as `orphan-datasets` (A-3370); the hour counts from the last word that a confirm timer or safe mode is still open, which the core says on each tick, so safe mode, which has no bound, never lets it lapse (A-3968, A-4153). A confirm is at most 30 minutes (E-CONFIRM-2) |
| orphan-datasets | Manager | - | MVP | Datasets under the pool's `ct` that no container or mount row holds: what a removed row left with `keep-on-remove`, or an older removal left. The names `/container/mount` `destroy` takes |
| memory-current | Parent `memory.current` | - | MVP | |
| memory-max-effective | Parent `memory.max` | - | MVP | What `auto` came to |
| cpu-max-effective | Parent `cpu.max` | - | MVP | |
| user-namespaces-max | sysctl `user.max_user_namespaces` | - | MVP | Read from the kernel |
| seccomp-profile-hash | Component | - | MVP | SHA-256 of the default profile as sent. `personality` is allowed only with 0, 0x8, 0x20000, 0x20008 and 0xffffffff, so a container cannot turn on READ_IMPLIES_EXEC or ADDR_NO_RANDOMIZE (A-1253) |
| foreign-nft-table | `nft list tables` | - | MVP | The tables whose names do not begin with `flintwall`, as `family name`. Must be empty |
| uploaded | The upload directory | - | MVP | Each uploaded file with its size and time, and each upload in progress with the bytes so far (A-1881) |

### Actions
| Action | What it does | Tier |
|---|---|---|
| upload | `file=<name>.fwc` (a bundle) or `.tar` (an image layout), `offset`, `data` (base64, at most 8 MiB a chunk), `done=yes` on the last, and optionally `sha256` with it. Written by the core into the upload directory, which only root can write: on the image `/var/lib/flintwall/upload/container` on the state dataset, root's and 0700 (`--container-upload-dir`, in `state-dirs`), not the per-version config, where a file would be cloned with every update. Offset 0 starts a file, each later chunk must start where the partial file ends (a wrong one is refused naming where it ends), a bundle whose first member is not its index of this format, or a layout that is not a tar, is refused on its first bytes, a bundle over 256 MiB or a layout over 4 GiB is refused and deleted, the directory holds at most one of each at once, and a `sha256` that doesn't match deletes the file. Over SSH, `upload file=<name>` with no `data` reads standard input. The same permission as `install` (A-1881) | MVP |
| remove-upload | `file=<name>`: deletes an uploaded file and any partial upload of the name | MVP |
| install | Takes an uploaded bundle, verifies the signature and every file, creates the version dataset. Refused once a version is installed: a second goes through `update` | MVP |
| update | Installs a newer version beside the old (an older or equal one is removed again and refused), stops every container, stops the manager, mounts the new version, starts the manager and the containers on it, then removes versions beyond `component-keep`, oldest first. A version whose manager doesn't come up within 5 minutes is removed after the old one runs again | MVP |
| rollback | Returns to the newest kept version older than the running one that fits the control plane, the same way. The choice is kept on the state dataset, so it holds across restarts until the next `update`; a boot environment whose control plane it doesn't fit takes the newest that fits | MVP |
| uninstall | Refuses if enabled. Destroys the component datasets. `purge-data` destroys container data too, with confirmation: the `ct`, `image` and `fetch` datasets the manager made below the running config's `pool-dataset` (the core's own with the default), which the result says as `destroyed-datasets`. The dataset `pool-dataset` names is never destroyed, nor anything else in it (A-2610, A-3367) | MVP |
| gc | Removes unreferenced image datasets | Later |

### Validation
- E-CT-1: `disabled=no` while the component is not installed. Checked by the subsystem, as installation isn't config.
- E-CT-2: `disabled=no` with an incompatible component version. Checked by the subsystem.
- E-CT-3 (not shown: the field's type refuses first, with its own code): `pool-dataset` isn't a dataset name.
- E-CT-75: `pool-dataset` moved while the old dataset holds images or containers. Checked by the subsystem. `pool-dataset can't move from {old} to {new} while {old} holds images or containers: remove them first`
- E-CT-77: an `upload` refused: a name not ending in `.fwc` or `.tar`, a wrong offset, a file not of its kind on its first bytes, over its size or the directory's, or a `sha256` that doesn't match. Checked by the subsystem. `E-CT-77: {file}: {why}. The upload is refused and the partial file deleted`
- E-CT-76: `pool-dataset` below a dataset that isn't there. Checked by the subsystem. `{dataset} can't be used for pool-dataset: {why}`
- E-CT-78: `pool-dataset` is a place the box itself uses, or a whole pool. On the box's own pool only the default (`zroot/data/container`) and a name of one more part that starts with `zroot/data/container-` are allowed; a dataset on another pool is the operator's. Checked whether or not the component is on, and again by `uninstall`. A value that is being set is the error; one already standing and left alone is W-CT-71. `pool-dataset {name} {why}`
- W-CT-71: `pool-dataset` is a place the box refuses (E-CT-78) and is the value already standing, from before the rule: a warning, and the alarm `container-pool-refused`, until it is moved to an allowed place. Commits and the move work; `uninstall purge-data` stays refused. `pool-dataset {name} {why}: it was accepted before and stands...`
- W-CT-1: `total-quota=none` on the OS pool.
- W-CT-2: 2 or fewer CPUs on the box. Forwarding may suffer. Raised by the subsystem as the alarm `container-few-cpus`, as only the box knows its CPU count.
- Alarms the subsystem raises by name: `container-pool-refused` (a stored `pool-dataset` that E-CT-78 now refuses; W-CT-71; A-3969, A-4155), `container-image-signature:<id>` (an image no longer meets its registry's signature policy; a running container is left running and will not start again), `container-failed:<id>` and `container-image-missing:<id>` (A-3171).
- W-CT-3: the sum of enabled containers' `memory-max` above `total-memory-max`. Above what `auto` comes to, which only the box knows, it's the alarm `container-memory-oversubscribed` (A-403).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Runtime choice | Common engines, `runtime` | One runtime per component. A choice would multiply the attack surface and test matrix |
| Storage driver choice, overlay | Common engines | ZFS only. The target OS has it, and quota per container depends on it |
| Installing the runtime from the Alpine repos into base | apk | Would put binaries and dependencies in the base image, against the brief |
| Listening API or socket | `podman system service`, containerd socket | The manager is reached only by the control plane over a private socket. No extra API surface |
| allow-user-namespaces | sysctl `user.max_user_namespaces` | The component raises the sysctl itself, only to the number of running `userns=auto` containers, and back to zero when none runs. A switch would only add a way to break `userns=auto`, the default |
| seccomp-default-path | The component | The profile is the component's, and its hash is in status as `seccomp-profile-hash` |

## /container

One row per container.

**Backend:** an OCI runtime `config.json` generated into tmpfs, run by `crun --cgroup-manager=cgroupfs` as id `fw-<row id>`, supervised by `flintwall-ctr`. Backend knobs below are OCI runtime-spec fields. Settings marked `yes` in Live are applied by `crun update` or the manager without a restart.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | DNS label | required | name | Shown name, the host end's alias and the log tag | MVP | yes | Kernel and ZFS names use the row id, so a rename restarts nothing |
| image | reference with digest | required | image, remote-image | Selects the root clone. `root.path` | MVP | restart | Always `registry/repo[:tag]@sha256:...`. The digest must be a `/container/image` row's |
| command | list of strings | image `Entrypoint` | entrypoint | `process.args` | MVP | restart | |
| args | list of strings | image `Cmd` | cmd | `process.args` | MVP | restart | |
| workdir | absolute path | image `WorkingDir`, else `/` | workdir | `process.cwd` | MVP | restart | |
| hostname | DNS label | the container's name | hostname | `hostname` | MVP | restart | |
| start-on-boot | yes, no | yes | start-on-boot | Manager start list | MVP | yes | After firewall and interfaces. no leaves the container stopped when the core boots and starts it on the next commit or by hand |
| start-delay | seconds | 0 | start-delay | Manager | Later | yes | |
| depends-on | list of `/container` names | empty | depends-on | Manager start order | Later | yes | |
| restart-policy | no, on-failure, always | on-failure | restart | Shim, then manager | MVP | yes | Manual `stop` always holds until `start` |
| restart-max | int 0-1000 | 5 | max-retries | Manager | MVP | yes | 0 is unlimited. Then state `failed`, with an event |
| restart-backoff | duration 1s-1h | 1s | - | Manager | MVP | yes | The first wait. Doubles after each failed start, to `restart-backoff-max`. A crash loop must not spin on a firewall |
| restart-backoff-max | duration 1s-1h | 60s | - | Manager | MVP | yes | |
| stop-signal | SIGTERM, SIGINT, SIGQUIT, SIGHUP, SIGUSR1, SIGUSR2, SIGWINCH, SIGPWR | SIGTERM | stop-signal | `crun kill fw-<id> <signal>` | MVP | yes | |
| stop-timeout | duration 1s-1h | 10s | stop-timeout | Manager, then SIGKILL | MVP | yes | A first process that ignores `stop-signal` always takes the whole time, which is downtime at a pair's failover |
| user | uid or uid:gid | image `User` | user | `process.user.uid`, `gid` | MVP | restart | Numeric in config. An image's `User` may be a name, which the manager resolves from the image's own `/etc/passwd` and `/etc/group`, read through `os.Root`. Under `userns=none` must resolve to non-root unless `allow-root=yes`, checked at start too. Under `userns=none` a `user` uid or gid below 1000 or from 2000 to 59999 is also refused without `allow-root`: use 60000 up or `userns=auto` (A-2374). An image's own `User` is not refused when `user` is unset |
| allow-root | yes, no | no | - | Validation | MVP | restart | Needed only with `userns=none`, where container uid 0 is host uid 0 |
| additional-groups | list of gid | empty | group-add | `process.user.additionalGids` | MVP | restart | |
| userns | none, auto | auto | userns | `linux.namespaces` `user`, `linux.uidMappings`, `gidMappings` | MVP | restart | `auto` gives a private range of 65,536 ids (A-401). With a network, the manager makes the network namespace inside a user namespace with that mapping, which crun joins, so the container's root owns its network: its sysctls and network capabilities work (A-738) |
| capabilities | list of `CAP_*` | **empty, all dropped** | cap-add | `process.capabilities` all five sets | MVP | restart | What to add, as everything is dropped first. `CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, `CAP_SYS_PTRACE`, `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_BOOT`, `CAP_MAC_ADMIN`, `CAP_MAC_OVERRIDE` are refused unless `force-capability` |
| force-capability | yes, no | no | - | Validation | MVP | restart | Lets a refused capability through, with a warning |
| no-new-privileges | yes, no | yes | no-new-privileges | `process.noNewPrivileges` | MVP | restart | |
| seccomp | default, unconfined | default | seccomp | `linux.seccomp` | MVP | restart | `unconfined` needs `force-unconfined` and warns. A custom profile is `Later` |
| force-unconfined | yes, no | no | - | Validation | MVP | restart | |
| read-only-root | yes, no | yes | read-only | `root.readonly` | MVP | restart | Writes go to `/container/mount` |
| tmpfs-tmp | size | 16 MiB | tmpfs | `mounts` entry `tmpfs` on `/tmp`, `noexec,nosuid,nodev` | MVP | restart | 0 is off. Many images need a writable `/tmp` under a read-only root. Counts against `memory-max` |
| root-quota | size | 1 GiB | - | ZFS `refquota` on the root clone | MVP | yes | |
| cpu-max | CPUs, decimal | 1 | cpus | `linux.resources.cpu.quota`, `period` 100000 | MVP | yes | Bounded by `total-cpu-max` |
| cpu-weight | int 1-10000 | 100 | cpu-shares | `linux.resources.unified` `cpu.weight` | MVP | yes | cgroup v2's own scale, set directly rather than through crun's conversion from shares |
| cpu-set | CPU list | unset | cpuset | `linux.resources.cpu.cpus` | MVP | yes | To keep off the cores taking NIC interrupts |
| cpu-burst | duration | unset | - | `linux.resources.cpu.burst` | Later | yes | |
| cpu-idle | yes, no | no | - | `linux.resources.cpu.idle` | Later | yes | |
| memory-max | size | 256 MiB | memory | `linux.resources.memory.limit` | MVP | yes | |
| memory-high | size | unset | memory-high | `linux.resources.unified` `memory.high` | MVP | yes | Throttles and reclaims above this. Below `memory-max` |
| memory-low | size | unset | memory-reservation | `linux.resources.memory.reservation`, which crun writes to `memory.low` | MVP | yes | Protected from reclaim below this |
| memory-swap-max | size | 0 | memory-swap | `linux.resources.memory.swap` | MVP | yes | 0 is no swap, which the image doesn't configure anyway |
| oom-group | yes, no | yes | - | `linux.resources.unified` `memory.oom.group` | MVP | yes | The OOM killer takes the whole container, never half of it |
| oom-score-adj | int -1000-1000 | 500 | oom-score-adj | `process.oomScoreAdj` | MVP | restart | Positive, so the kernel takes a container before the control plane |
| pids-max | int 1-65536 | 256 | pids-limit | `linux.resources.pids.limit` | MVP | yes | |
| nofile | int 64-1048576 | 1024 | ulimit | `process.rlimits` `RLIMIT_NOFILE` soft | MVP | restart | |
| nofile-hard | int 64-1048576 | 4096 | ulimit | `process.rlimits` `RLIMIT_NOFILE` hard | MVP | restart | |
| io-weight | int 1-10000 | unset | blkio-weight | `linux.resources.unified` `io.weight`, or `io.bfq.weight` (capped at 1000) where the kernel has no io cost controller, as on the image's kernel | MVP | yes | Honoured only by an I/O scheduler with weights. With neither file nothing is written (A-1772) |
| io-max | list of device limits | unset | device-read-bps | `linux.resources.unified` `io.max` | Later | yes | |
| network | `/container/network` name, or none | none | network, interface | `linux.namespaces` `network` `path` | MVP | restart | None gives loopback only. Exactly one |
| address | IPv4 address | unset | ip | Manager, rtnetlink in the namespace | MVP | restart | In the network's subnet. Static, so a rule can name it. One of `address` and `address6` is required with a network |
| address6 | IPv6 address, or a host part | unset | ip6 | Manager, rtnetlink | MVP | restart | `2001:db8:1::10`, or `::10`, which follows the bridge's prefix |
| mac-address | MAC | stable from the row id | mac-address | Manager, `IFLA_ADDRESS` | MVP | restart | Locally administered, unicast |
| dns | list of IP | the bridge's addresses | dns | Generated `/etc/resolv.conf`, read-only bind mount | MVP | restart | Needs `/ip/dns/access` for the subnet |
| dns-search | list of domains | empty | dns-search | Generated `/etc/resolv.conf` | MVP | restart | |
| extra-hosts | list of name=IP | empty | add-host | Generated `/etc/hosts`, read-only bind mount | MVP | restart | |
| dns-name | DNS name | unset | - | Box resolver A and AAAA | Later | restart | |
| sysctl | list of key=value, allow-listed | empty | sysctl | `linux.sysctl` | MVP | restart | Namespaced keys only: `net.ipv4.ip_unprivileged_port_start`, `net.ipv4.ping_group_range`, `net.core.somaxconn`, `net.ipv4.tcp_keepalive_time`, `net.ipv4.tcp_keepalive_intvl`, `net.ipv4.tcp_keepalive_probes`. With `userns=auto`, ids in a value are the container's own, so `ping_group_range` is at most `0 65535`; the kernel refuses an unmapped id and the start fails with what it said |
| log-target | system, none | system | logging | Shim to `/dev/log` | MVP | yes | Live: the shim picks a change up within a second, with no restart |
| log-tag | string | `container/<name>`, set by the shim | log-tag | Shim, syslog tag | MVP | yes | Fixed by the shim, not by the container. Live: the shim dials the system log again within a second |
| syslog-facility | daemon, user, local0, local1, local2, local3, local4, local5, local6, local7 | daemon | - | Shim | MVP | yes | Live, as log-tag |
| log-rate-limit | int 0-100000 | 100 | - | Shim drops and counts | MVP | yes | Live: lines per second, 0 is off. Dropped lines are counted in status and logged once a minute |
| log-max-line | size | 8 KiB | - | Shim splits | MVP | yes | Live. Every line is split at this many bytes, complete or not, never inside a UTF-8 character (A-1254). Control characters are escaped |
| log-buffer | int 0-10000 | 200 | - | Shim ring buffer | MVP | yes | For `recent-logs`. Live: a smaller buffer keeps the newest lines |
| health-probe | exec, tcp | exec | - | Manager | MVP | yes | `tcp` connects from the host, needing no tool in the image, through the visible implicit row `check-probe`. `http` is `Later` |
| health-command | list of strings | unset | health-cmd | `crun exec fw-<id> ...` | MVP | yes | For `exec`. Empty means no check. Run with `crun exec`, so as the container's own user, capabilities and seccomp filter, with no-new-privileges as the container has it (A-2782). A check that does not answer in `health-timeout` is ended in the container with what it started, not only the `crun exec` that began it |
| health-port | int 1-65535 | unset | - | Manager | MVP | yes | For `tcp`. To `address`, or `address6` when there's no `address` |
| health-interval | duration 1s-1h | 30s | health-interval | Manager timer | MVP | yes | |
| health-timeout | duration 1s-1h | 5s | health-timeout | Manager | MVP | yes | |
| health-retries | int 1-100 | 3 | health-retries | Manager | MVP | yes | |
| health-start-period | duration 0s-1h | 30s | health-start-period | Manager | MVP | yes | Failures in this time after a start don't count |
| health-action | none, restart, stop | none | health-on-failure | Manager | MVP | yes | |
| update-policy | manual, notify, auto | manual | auto-update | Manager checks the reference's tag | MVP | yes | **`manual` means the digest changes only by commit.** The tag is resolved through the fetch child, its signature checked as a pull's, every `update-check-interval` and on the first minute after the core starts. `notify` raises the alarm `container-update-available` and shows `update-available` while the tag names another digest. `auto` pulls it and commits the image row and the new pin as the user `system` (via `container-update`), only while no candidate is open, safe mode isn't held and no commit waits for its confirm, looking again each minute until then. The new digest must be `running` and `healthy` within `update-health-wait`, or a `failed`, `unhealthy` or `image-missing` state, or the wait running out, commits the old pin back at once, without waiting for quiet, raises `container-update-reverted`, and that digest isn't taken by `auto` again. A commit's new warnings refuse an `auto` commit, as they would an operator's. `auto`'s health waits, the digests it reverted from and why are kept in `container/updates.json` on the state dataset, written whole and atomically on each change (A-699): a core restart during a wait carries it on with the same deadline, and a reverted digest is never taken again. The wait is written before the update's commit, and one whose digest config doesn't pin (the commit never landed, or an operator pinned another since) is dropped, never reverted. A file that doesn't read holds `auto` for every container, with the alarm `container-update-state-unreadable` and `update-check-error`, and is never written over; `notify` carries on. Removing it lets `auto` update again, forgetting what it reverted |
| update-check-interval | duration 1h-30d | 24h | - | Manager timer | MVP | yes | For `notify` and `auto` |
| update-health-wait | duration 10s-1h | 120s | - | Manager | MVP | yes | `auto` reverts if not healthy within this, and does not take a digest it reverted from again: up to 16 are remembered for each container, so a tag that flaps among bad digests is not followed back to an earlier one (A-2609) |
| update-schedule | cron-style window | unset | - | Manager timer | Later | yes | |
| snapshot-before-update | yes, no | no | - | `zfs snapshot` on the mounts | Later | yes | Rolling back an image without its data may not be enough |
| timezone | string | host | timezone | Generated `/etc/localtime` bind mount | Later | restart | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | Manager, `crun state` | status | MVP | created, starting, running, unhealthy, stopping, stopped, held, failed, image-missing, incompatible, disabled |
| started-at | Manager | - | MVP | |
| exited-at | Manager | - | MVP | |
| uptime | Derived | uptime | MVP | |
| next-restart-at | Manager | - | MVP | While backing off |
| image-reference | Config | image | MVP | |
| image-digest | Running root's image | digest | MVP | What is actually running, not what config says. Differs during update |
| image-signature | `/container/image` | - | MVP | |
| update-available | Manager | - | MVP | The tag now resolves to a different digest |
| update-check-error | Core | - | MVP | Why the last look at the tag failed: the registry, the output chain, or a signature the policy refuses |
| update-health-wait-until | Core | - | MVP | `auto`: when an update that isn't healthy yet is reverted |
| update-reverted | Core | - | MVP | `auto`: why the last update was reverted. Its digest isn't taken by `auto` again; an operator's commit can still pin it |
| pid | `crun state` | pid | MVP | Host PID |
| restarts | Manager | restart count | MVP | Since last `start` |
| last-exit-code | Shim | exit code | MVP | |
| last-exit-reason | Shim, `memory.events` | - | MVP | exit, signal, oom-killed, health |
| health | Manager | health | MVP | none, starting, healthy, unhealthy |
| health-since | Manager | - | MVP | |
| health-last-output | Manager | - | MVP | Truncated |
| cpu-usage | cgroup `cpu.stat` `usage_usec` | cpu | MVP | |
| cpu-throttled | cgroup `cpu.stat` `throttled_usec` | - | MVP | |
| memory-current | cgroup `memory.current` | memory | MVP | |
| memory-max | cgroup `memory.max` | - | MVP | |
| memory-peak | cgroup `memory.peak` | - | MVP | |
| oom-kills | cgroup `memory.events` `oom_kill` | - | MVP | |
| pids-current | cgroup `pids.current` | pids | MVP | |
| io-read-bytes, io-write-bytes | cgroup `io.stat` | - | MVP | |
| root-used | ZFS `used` | disk | MVP | |
| network-name, zone | Config | - | MVP | |
| address, address6 | Netlink in the namespace | ip | MVP | `address` is every IPv4 address in the container's own network, `address6` the IPv6 addresses on `eth0`; not config |
| veth-interface | Netlink | - | MVP | Host end |
| rx-bytes, tx-bytes | Netlink `IFLA_STATS64` | - | MVP | |
| log-dropped | Shim | - | Later | From `log-rate-limit`. The shim writes its count into its record when the container ends, and the manager has no way to read it while it runs; a live count waits for a shim that reports it |
| capabilities-effective, capabilities-bounding | `/proc/<pid>/status` `CapEff`, `CapBnd` | - | MVP | |
| no-new-privileges-effective | `/proc/<pid>/status` `NoNewPrivs` | - | MVP | |
| seccomp-mode | `/proc/<pid>/status` `Seccomp` | - | MVP | |
| uid-map, gid-map | `/proc/<pid>/uid_map`, `gid_map` | - | MVP | |
| privilege-mismatch | Derived | - | MVP | What the kernel shows that config didn't ask for: a capability in `CapEff` or `CapBnd` that `capabilities` didn't add, `no_new_privs` off with `no-new-privileges=yes`, seccomp not filtering, or a `uid_map` or `gid_map` onto the host's root with `userns=auto`. The init is the process in the container's cgroup that's pid 1 in its own pid namespace, by `NSpid`; with none, no process field is shown rather than a guess. The core reads all of these itself, from the cgroup and `/proc`, not from the manager |

### Actions
| Action | What it does | Tier |
|---|---|---|
| start | Clears a manual hold and starts | MVP |
| stop | `stop-signal`, waits `stop-timeout`, kills. Holds until `start` | MVP |
| restart | Stop then start | MVP |
| logs | The last `lines` (default 50) of the ring buffer. It does not follow: run it again for what is new | MVP |
| update | Pulls the tag, verifies, writes the new digest into the candidate. Goes through preview | MVP |
| publish | Writes a `dest-nat` on the box's own addresses and a `/firewall/rule` for one port into the candidate it's given, per family, commented with the container's name (A-402) | MVP |
| shell | `crun exec` with a TTY as `user`. Admin permission, audited. Only with a shell in the image | Later |
| rollback-image | Candidate commit with the previous digest | Later |

### Validation
- E-CT-10: `image` is not digest-pinned, or its digest is not an enabled `/container/image` row's (a disabled row is not one a container may pin, A-2520).
- E-CT-11: the image is unsigned or has a wrong key under its registry's `signature-policy=require`. Checked by the manager at pull and at start.
- E-CT-12: the image's `linux/amd64` manifest is missing. Checked at pull.
- E-CT-13: `user` resolves to uid 0 or gid 0 (a uid with no gid is gid 0), `userns=none` and `allow-root=no`. Additional groups of 0 are refused the same way. Also refused with `userns=none` and `allow-root=no`: a `user` uid or gid below 1000 or from 2000 to 59999, the box's own and the addons' ids; use 60000 up or `userns=auto` (A-2374).
- E-CT-14: `capabilities` contains a refused capability, without `force-capability`.
- E-CT-15: `seccomp=unconfined` without `force-unconfined`.
- E-CT-16: `network` set with neither `address` nor `address6`, or an address set with no `network`.
- E-CT-25: `network` names a disabled `/container/network` row (A-2520).
- E-CT-17: `address` outside the network's IPv4 subnets, or a literal `address6` outside its IPv6 prefixes.
- E-CT-18: an address used by two containers, or equal to an address of the box.
- E-CT-19: `memory-max` or `cpu-max` above the total in `/container/settings`.
- E-CT-20: `update-policy=auto` with no health check.
- E-CT-21: `memory-high` or `memory-low` at or above `memory-max`, or `nofile` above `nofile-hard`.
- E-CT-22: `sysctl` names a key not on the allow-list.
- E-CT-23: `health-probe=tcp` with no `health-port`, or with no network.
- E-CT-24: `extra-hosts` entry isn't name=IP.
- W-CT-10: `allow-root=yes`.
- W-CT-11: `capabilities` contains `CAP_NET_ADMIN` or `CAP_NET_RAW`. The `container-source` row stops forged addresses.
- W-CT-12: `read-only-root=no`.
- W-CT-13: `restart-max=0`.
- W-CT-14: a forced capability, or `seccomp=unconfined`.
- W-CT-15: the container's zone has no `/firewall/policy` row, so the container has no network path. Often correct, and the warning says why it looks broken.
- W-CT-16: on an HA pair, a container has a `/container/mount` of type `dataset` and is not in `active-only`.
- W-CT-17: `userns=none`.
- W-CT-18: `log-buffer` times `log-max-line` above 32 MiB. The manager keeps a container's recent lines as they came, and `auto` counts at most 32 MiB of that for each container, so a flood of long lines could pass the manager's memory limit.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| `recent-logs` as a status field | Common engines | The recent lines are shown by the `logs` action, which asks the running shim for them. As a status field every read of the object would carry up to `log-buffer` lines, and ask the shim to write them |
| `privileged` | Common engines | Disables every control this file exists for. A workload that needs it does not belong on the firewall |
| `network=host` | Common engines | Puts the container in the host network namespace, past the zone model. Also able to see host sockets |
| `macvlan`, `ipvlan` network | Common engines | Traffic leaves past the host forward path, so zone rules do not apply |
| Port publishing, `-p`, as a compiled setting | Common engines | That is `/firewall/nat` and `/firewall/rule`, which `publish` writes for the operator (A-402). A second route to opening ports is what the zone model rules out |
| `pid=host`, `ipc=host`, `uts=host` | Common engines | Breaks isolation for no firewall use case |
| Time namespace | `linux.timeOffsets` | No firewall use for a container with its own clock |
| Host bind mounts | Common engines | Lets a container see the OS, config or secrets. ZFS datasets and tmpfs only. Generated read-only files are the exception |
| Device passthrough, GPU, USB, CDI | `linux.devices` | Not a firewall workload. Default device set only. `tun` is `Later` (A-404) |
| Runtime socket mount | Common practice | Container gets control of all others |
| OCI hooks | `hooks` in runtime-spec | Runs arbitrary host commands as root |
| `linux.netDevices` | runtime-spec | Moves a host device into the container, past the zone model |
| `linux.memoryPolicy` | runtime-spec | NUMA placement, for a single-socket box |
| `memory.disableOOMKiller` | runtime-spec | A container that hangs at its limit instead of dying holds memory the box needs |
| AppArmor, SELinux profile | `process.apparmorProfile`, `selinuxLabel` | Not enabled in the target build as far as was checked (unverified). Revisit if base gets an LSM |
| Building images | `build`, Containerfile | Needs a toolchain on the firewall. Build elsewhere and pull by digest |
| Pods, compose files | Common engines | One object model. Multi-container sets use several rows |
| Container-to-container links, shared namespace `network=container:x` | Common engines | Traffic would escape zone rules |
| Rootless per-user containers | Rootless engines | Containers are system objects with an audit trail. Veth creation needs privilege anyway |
| VM isolation, libkrun, gVisor | crun handlers, others | Bigger attack surface and more kernel features. Two 2025-2026 crun CVEs are in the libkrun path |
| Checkpoint, restore | `crun checkpoint`, CRIU | Not needed, and CRIU is a large privileged tool |
| Multi-architecture | Image index | Target platform is x86_64 only |
| Live cgroup v1 tuning | cgroup v1 | The box runs cgroup v2 only |
| Plaintext env secrets | Common `env` | See `/container/env` |

## /container/image

Images in the local store, each identified by digest. A row is config: the commit that adds it doesn't pull. The `pull` and `load` actions fetch an image into the store and write its row into the candidate. Tags are only a source of digests.

**Backend:** `flintwall-ctr`'s image code, one ZFS dataset per digest with a snapshot.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| digest | `sha256:<hex>` | required | digest | Manifest or index digest, checked against content | MVP | yes | What `/container` pins. An index or a single manifest |
| reference | `registry/repo[:tag]` | required | remote-image | Registry API | MVP | yes | Example: `registry.example.org/apps/dnsfilter:1.2`. Its registry must be a `/container/registry` row |
| source | registry, upload | registry | - | Registry API, or an uploaded OCI layout tar | MVP | yes | `upload` is for boxes with no registry access |
| keep | yes, no | no | - | Manager GC | Later | yes | Exempt from GC |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | Manager | status | MVP | missing, pulling, verifying, unpacking, ready, failed |
| platform-digest | Index | - | MVP | The `linux/amd64` manifest's digest, when `digest` is an index |
| size | Manifest | size | MVP | Compressed |
| unpacked-size | Manager | - | MVP | |
| size-on-disk | ZFS `used` | - | MVP | |
| architecture | Image config | arch | MVP | |
| signature-state | Manager | - | MVP | verified, unsigned, invalid, not-required |
| signed-by | Key fingerprint | - | MVP | Which `trusted-key` matched |
| pulled-at | Manager | - | MVP | |
| used-by | Config | - | MVP | Containers using it |
| xattrs-dropped | Manager | - | MVP | Extended attributes not kept, by kind, so an image that needed a file capability says so |
| image-config | Image JSON | - | MVP | `Entrypoint`, `Cmd`, `User`, `ExposedPorts` shown as information only |
| last-error | Manager | - | MVP | |
| referenced-by-commits | Commit log | - | Later | Why GC is keeping it |

### Actions
| Action | What it does | Tier |
|---|---|---|
| pull | Resolves the tag to a digest, verifies the signature, then the layer digests, then unpacks. Writes the row into the candidate. Does not start anything | MVP |
| load | Same, from an uploaded OCI layout tar, which must carry its signature | MVP |
| verify | Checks the stored image is still in the store and that the registry its `reference` names still serves that digest with a signature one of the registry's trusted keys makes, under its signature-policy; shows the result (A-2520) | MVP |
| remove | Refuses if used by a container. Destroys the dataset of a row that's gone | MVP |

### Validation
- E-CT-30: `reference` names a registry not in `/container/registry`.
- E-CT-31: `reference` isn't a full reference: a registry host, a repository and an optional tag.
- E-CT-32 (retired, and not shown: two rows with one digest are refused by the key's own rule, E-UNIQUE, which names the row that has it): two rows with one digest.
- W-CT-30: a mutable tag such as `latest`, under `update-policy=auto`.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Starting by tag | Common engines | Same tag, different content later. Rollback and HA both depend on digests |
| Docker Schema 1 images | Old registries | Obsolete and insecure |
| Docker archive import, `docker save` format | Common tools | `Later`. An OCI layout is what `load` takes |
| Non-distributable layers with foreign `urls` | OCI image spec, deprecated | The box fetches only from listed registries |
| Encrypted images | OCI extensions | Key management with no use case here |
| Lazy pull, eStargz, overlaybd | Containerd snapshotters | More attack surface |
| `VOLUME`, `EXPOSE` honoured automatically | Image config | A container must not create a mount or open a port because its image says so |
| `comment` | Common | The uniform `comment` field already covers it |

## /container/network

A named attachment point for containers. It is an existing bridge interface that belongs to a firewall zone. The runtime never creates or changes a zone or rule.

**Backend:** rtnetlink through the manager for the veth pair and bridge port (`IFLA_MASTER`, `IFLA_BRPORT_ISOLATED`, the port's VLAN). The bridge and its addresses are ordinary `/interface/bridge` and `/ip/address` rows.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | name | Flintwall store | MVP | yes | |
| interface | `/interface/bridge` name | required | bridge, interface | Bridge master for veth host ends | MVP | restart | Must be in a zone. The bridge's own addresses are the gateway |
| isolate | yes, no | yes | isolated ports | `IFLA_BRPORT_ISOLATED` on each host end | MVP | yes | `no` lets containers talk with no zone rule |
| vlan | int 1-4094 | unset | pvid | The host end's PVID, untagged | MVP | restart | Only on a bridge with VLAN filtering |
| force-physical-port | yes, no | no | - | Validation | MVP | yes | Allows a bridge with a physical port, with a warning |
| mtu | int | the bridge's | mtu | `IFLA_MTU` on veth | Later | flap | The veth follows the bridge's MTU, read at start and followed on change |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| zone | `/firewall/zone` | zone | MVP | Effective zone. Shown so the path is obvious |
| gateway | `/ip/address` on the bridge | gateway | MVP | |
| gateway6 | The bridge's link-local and global IPv6 addresses | - | MVP | |
| mtu-effective | The bridge | - | MVP | |
| attached | Manager | - | MVP | Container name, host end, addresses |

### Actions
None.

### Validation
- E-CT-40: `interface` is not a `/interface/bridge`.
- E-CT-41: the bridge is not a member of a `/firewall/zone`.
- E-CT-42: the bridge has a port, unless `force-physical-port`. A container network must stay separated.
- E-CT-43: the bridge has no `/ip/address`.
- E-CT-44: `vlan` on a bridge without VLAN filtering.
- E-CT-45: two networks on one bridge.
- W-CT-40: `isolate=no`.
- W-CT-41: `force-physical-port=yes`: traffic leaves on that port at L2.
- W-CT-42: the zone has a `/firewall/policy` to a zone with management, with `action=accept`.
- W-CT-43: the zone has a pair to a WAN zone and no source NAT row covers the network's IPv4 subnet.
- W-CT-44: `/ip/dns/access` doesn't cover the network's subnets, while a container on it uses the box's resolver.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Automatic subnet allocation, `ip-range` | Common engines | Addresses are in `/ip/address`, and a firewall rule must be able to name them |
| Built-in NAT, masquerade | Common engines | `/firewall/nat` owns it |
| DNS service between containers, service discovery | `aardvark-dns` | A DNS daemon per network. `dns` points to the box's resolver, and `/ip/dns/static` can add names. `dns-name` on a container is `Later` |
| Automatic firewall rules, `firewall_driver` | netavark | The point of this design is that there are none |
| CNI plugins, network plugins | CNI | Each one is a root binary with its own view of firewall state |
| Multiple networks per container | Common engines | Containers would route between zones, bypassing rules. A dual-homed container is a firewall bypass |
| Creating the bridge here | Common engines | One owner per kernel object. `/interface/bridge` owns it |
| `peer netns` on `/interface/veth` | `ip link add type veth peer netns` | Container veths are the manager's, shown as dynamic rows, and Flintwall makes no other namespaces (A-406) |

## /container/mount

Writable or persistent storage for one container. One row per mount.

**Backend:** one ZFS dataset per `type=dataset` mount under `ct/<row id>/vol/`. OCI `mounts` entries with `type: bind`, or `type: tmpfs`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| container | `/container` name | required | - | Flintwall store | MVP | restart | |
| name | DNS label | required | name | Shown name | MVP | yes | The dataset is named by row id |
| destination | absolute path | required | dst, mountpoint | `mounts[].destination` | MVP | restart | |
| type | dataset, tmpfs | dataset | type | `mounts[].type` | MVP | restart | |
| quota | size | 1 GiB | quota | ZFS `refquota` | MVP | yes | For `dataset`. Excludes snapshots. `total-quota` on the parent caps the total |
| reservation | size | unset | - | ZFS `refreservation` | MVP | yes | For `dataset` |
| read-only | yes, no | no | ro | `mounts[].options` `ro` | MVP | restart | |
| noexec | yes, no | yes | noexec | `mounts[].options` `noexec`, and ZFS `exec=off` | MVP | restart | |
| tmpfs-size | size | 16 MiB | size | `mounts[].options` `size=` | MVP | restart | For `tmpfs`. Counts against container memory |
| owner | uid:gid | the container's `user` | - | `chown` on creation, inside the container's id range | MVP | yes | |
| mode | octal mode | 0755 | - | `chmod` on creation | MVP | yes | |
| compression | inherit, none, lz4, zstd | inherit | compression | ZFS `compression` | MVP | yes | |
| recordsize | size 4K-1M | unset | recordsize | ZFS `recordsize` | MVP | yes | For databases. Unset inherits |
| keep-on-remove | yes, no | yes | - | Whether removing the row destroys the dataset | MVP | yes | Default keeps data. Destroy is a separate action. With `no`, the dataset is destroyed once the commit that removed the row is final (a mount row's removal restarts a running container, but the dataset is kept until the commit is confirmed, as a removed container's is; A-3483). A disabled row is not removed: its dataset stays, whatever this says. A row whose `type` changes from `dataset` to `tmpfs` leaves its dataset as a removal does (A-4151). A user property on the dataset records the choice (A-1771). A container's own row removed is stopped and kept until the commit is final: its root clone and these volumes are destroyed when the commit has no confirm timer, when it is confirmed, or at the next clean pass, and a confirm that lapses brings the container back with its data (A-3166). Stopping the containers because the component is switched off, updated or moved, or held closed after a failed pass, never destroys anything (A-3165) |
| backup-snapshot-count | int | 0 | - | `zfs snapshot` on a schedule | Later | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| dataset | Manager | - | MVP | |
| used | ZFS `used` | - | MVP | |
| quota-used-percent | Derived | - | MVP | `used` as a percent of `quota`. The event above 90% is Later: no alarm is raised yet |

| snapshots | ZFS | - | Later | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| destroy | `dataset=<name>`: destroys one dataset `orphan-datasets` of `/container/settings` lists, by its exact name, and refuses any other, so a dataset a container still holds can never be named. Can't be undone | MVP |
| snapshot | `zfs snapshot` | Later |
| rollback | `zfs rollback`, container stopped | Later |

### Validation
- E-CT-50: `destination` isn't absolute and clean, or is `/`, `/proc`, `/sys`, `/dev`, `/run/secrets`, `/etc/resolv.conf`, `/etc/hosts`, or a parent of one, or `/tmp` while `tmpfs-tmp` is on.
- E-CT-51: duplicate `destination` or `name` in a container.
- E-CT-52: `quota` below `reservation`.
- W-CT-50: the sum of quotas above `total-quota`.
- W-CT-51: `noexec=no`. A writable and executable path undermines `read-only-root`.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Host path bind mount | Common engines | See `/container`. No view of the OS |
| NFS, CIFS, remote volumes | Volume plugins | More kernel surface and client code on the firewall |
| Shared dataset between containers | `volumes-from` | Creates a channel that skips the zone model. Use the network and a rule |
| nosuid, nodev set to `no` | Mount options | Always `nosuid` and `nodev`, and ZFS `setuid=off` and `devices=off`. No workload here needs them |
| `zfs zone`, delegated administration | OpenZFS | Lets a container manage datasets, which is a large kernel surface |
| `backup` on a mount | Mature platforms' volume backups | Volumes are chosen in one place, `/system/backup` `backup-datasets`, a set of mounts (A-1880), so a mount has no field of its own for it (A-1770) |

## /container/env

Environment variables for one container. **Secrets are write-only, never values in config.**

**Backend:** `process.env` in the OCI config, which is generated in tmpfs and never written to a persistent dataset. Secrets are delivered at start as a file on a private tmpfs, or as an env value.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| container | `/container` name | required | - | Flintwall store | MVP | restart | |
| name | env name | required | key | `process.env` | MVP | restart | Letters, digits and underscores, not starting with a digit |
| value | string | unset | value | `process.env` | MVP | restart | Non-secret only. Shown in reads, exports and the commit log. Exclusive with `secret` |
| secret | secret | unset | secret | Manager resolves at start | MVP | restart | Write-only. Config and the commit log hold only its reference. Exclusive with `value` |
| delivery | file, env | file | secret-mount | `file`: tmpfs mount `/run/secrets/<name>` read-only, and env `<name>_FILE=<path>`. `env`: `process.env` | MVP | restart | Only for `secret`. `file` is safer because env leaks through `/proc` and child processes |
| not-secret | yes, no | no | - | Validation | MVP | yes | Overrides the name-based check below for a value such as `KEY_LENGTH=2048` |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| secret-is-set | The secret store | - | MVP | Never the value |
| secret-changed-since-start | Manager | - | Later | The container needs a restart to see it |

### Actions
None.

### Validation
- E-CT-60: `value` and `secret` both set, or neither.
- E-CT-61: `value` set and `name` contains, case-insensitively, `PASS`, `PWD`, `SECRET`, `TOKEN`, `KEY`, `CREDENTIAL` or `AUTH`, unless `not-secret=yes`.
- E-CT-62: `value` looks like a credential: a PEM header, or a known token prefix. `not-secret` does not override this.
- E-CT-63: duplicate `name` in a container.
- E-CT-64: `delivery` set on a `value`.
- W-CT-60: `delivery=env`.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Plaintext secret values | Common `env` settings | Would land in the commit log, backups and exports. Secrets are write-only |
| Env files on the host, `env-file` | Common engines | A second place for secrets, outside the store |
| Inheriting the manager's environment | Common engines | Leaks host state |
| External secret managers | Vault-style clients | A network dependency at boot for a firewall. An addon can write the secret |

## /container/registry

Where images may come from. **No row means no pull.**

**Backend:** `flintwall-ctr`, using the OCI distribution API over HTTPS. Signatures are key-based, ECDSA P-256 or Ed25519, checked offline against `trusted-key` with no transparency log (A-405), in either of cosign's forms: the simple-signing form, found as the signature tag `sha256-<hex>.sig` or as an OCI 1.1 referrer, its payload naming the pinned digest and the repository; or cosign 3's default, a Sigstore bundle in an OCI 1.1 referrer, found by the referrers API or the referrers tag `sha256-<hex>`, its DSSE statement naming the digest (A-742). A bundle's statement names no repository, so the repository is checked only when it does. Which registries support referrers is (unverified), so both are tried. Keyless verification is `Later`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | name | Flintwall store | MVP | yes | |
| host | host name, optional port | required | registry-url | Distribution API base | MVP | yes | Example: `registry.example.org` |
| repository-prefix | string | empty | - | Validation and the manager | MVP | yes | Limits pulls to repositories under it, such as `apps/`. Matched by path segment: `apps` and `apps/` both allow `apps` and `apps/x`, and not `apps-other/x` (A-2609) |
| username | string | unset | username | Bearer token flow, or HTTP basic | MVP | yes | |
| password | secret | unset | password | Bearer token flow, or HTTP basic | MVP | yes | Write-only |
| auth-hosts | list of host names | empty | - | The token flow | MVP | yes | Hosts other than `host` that may be a token realm, so credentials can't be sent to an arbitrary realm the registry names |
| signature-policy | require, warn, none | require | signature policy | Manager | MVP | yes | `require` refuses at `pull`. `none` needs `force-no-signature` and warns on every commit |
| force-no-signature | yes, no | no | - | Validation | MVP | yes | |
| trusted-key | list of public keys | empty | public key | Verifier | MVP | yes | PEM or base64 DER, ECDSA P-256 or Ed25519. Required under `require`. Rotation needs two entries for a while |
| keyless-identity | issuer and subject | unset | - | Sigstore verification, Fulcio and Rekor | Later | yes | Needs network access and a trust root |
| ca-certificate | `/system/certificate` | system bundle | ca | TLS roots | MVP | yes | For a private registry. A node field: `/system/certificate` is each box's own, so a name for one of its rows stays on the box that set it and never blocks replication (HA-CT-3) Only an enabled row marked `trusted` counts: a disabled one, or one that isn't trusted, gives no CA, and a connection that depended on it fails. |
| ca-pem | PEM text, up to 64 KiB | - | ca | TLS roots | MVP | yes | The same CA given by content, for both boxes of a pair: a CA holds no key, so it is shared. Not with `ca-certificate` (E-CT-98) |
| mirror | list of hosts | empty | mirror | Tried first, same digest check | Later | yes | Digest means a mirror cannot alter content |
| proxy | URL | unset | proxy | HTTP proxy | Later | yes | |
| source-address | local IP, or `<interface>` or `<interface>@<pool>` (A-107) | auto | src-address | `bind()` on the pull socket | Later | yes | Pulls are matched by `owner-user` `flintwall-ctr` meanwhile |
| pull-timeout | duration 10s-6h | 600s | - | Manager | MVP | yes | The whole pull: the fetch and the unpack, which stops inside a file's content when it runs out (A-813). The fetch child applies it as the HTTP client's timeout, 600 s if the row sent none. A redirect from a registry must be https and not to a loopback, private, link-local or shared-space address (A-1256) |
| max-image-size | size | 2 GiB | - | Manager, refuses before download | MVP | yes | The manifest's compressed sizes, summed without wrapping; a config size that's absent, negative or over 8 MiB, or a negative layer size, refuses the manifest. Each pull's fetch dataset has a `refquota` of this (at least 8 MiB) plus 1/32 and 16 MiB, so a blob the child writes past its limit fills that, not the pool (A-813) |
| fetch-memory-max | size 8 MiB-16 GiB | 128 MiB | - | `memory.max` on the pull's fetch child's own cgroup `flintwall-containers/fetch-<n>`, with `memory.swap.max` 0 and `memory.oom.group` 1 | MVP | yes | One cgroup for each pull, made before the child starts and entered at exec, removed with it. A child that passes the limit is killed by the kernel and the pull fails saying it was stopped for its memory limit. The child also runs non-dumpable and under the addons' seccomp allowlist, narrowed: no exec, fork, kill or Unix sockets, and a netlink route socket for the redirect check (A-2665) |
| max-unpacked-size | size | 4 GiB | - | Manager, counted during unpack | MVP | yes | Stops and removes the dataset when crossed: a file whose declared size would cross it is refused before a byte is written. The image's dataset carries a `refquota` while unpacking. The layers' decompressed streams, every byte read whether kept or thrown away (a whiteout's body), may be at most twice this plus 4 KiB an entry (A-813) |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| last-contact | Manager | - | MVP | |
| last-error | Manager | - | MVP | A refused pull says when it was a limit |
| password-is-set | The secret store | - | MVP | |
| key-fingerprints | Config | - | MVP | SHA-256 of each key's DER |
| pull-limit | Manager | - | MVP | The last rate limit headers seen |

### Actions
| Action | What it does | Tier |
|---|---|---|
| test | Connects and authenticates, shows the error if any. The manager's pulls go through the output chain like any other local traffic, so a refused connection says the output chain may be dropping `flintwall-ctr`'s traffic, and nothing is opened | MVP |

### Validation
- E-CT-70: `signature-policy=require` with no `trusted-key`.
- E-CT-71: `signature-policy=none` without `force-no-signature`.
- E-CT-72: `trusted-key` is not an ECDSA P-256 or Ed25519 public key. Checked as it's written.
- E-CT-73: two rows with one `host`.
- E-CT-74: `password` with no `username`.
- **E-CT-98:** a registry names its CA by both `ca-certificate` and `ca-pem`. `name the registry's CA by ca-certificate or by ca-pem, not both`
- **E-CT-99:** `ca-pem` holds no certificate. `ca-pem holds no certificate: paste the CA's PEM, from -----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----`
- W-CT-70: `signature-policy=warn` or `none`.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| `tls-verify=no`, plain HTTP, insecure registries | Common engines | Digest pinning protects content but not credentials or metadata. A private CA is what `ca-certificate` is for |
| GPG, `simple signing` with GPG | Older signing | Needs a GPG stack |
| Signatures in Flintwall's own format | A-405 | No registry or CI produces them |
| Search, `pull` from an unlisted registry | Common engines | A firewall should have an allow-list |
| Registry server on the box | Registry software | Not a firewall's job |
| Short names, default registry | Common engines | Ambiguous names let a different registry serve a name. References are always full |

## Sources

- Alpine packages, sizes and dependencies, v3.24 `APKINDEX` and https://pkgs.alpinelinux.org/
- Alpine support policy: https://alpinelinux.org/releases/
- crun man page and README: https://github.com/containers/crun, APKBUILD at `community/crun` in aports `3.24-stable`, source tag 1.30.1.
- OCI runtime spec: https://github.com/opencontainers/runtime-spec (`config.md`, `config-linux.md`)
- OCI image spec: https://github.com/opencontainers/image-spec (`layer.md`, `manifest.md`, `image-index.md`, `image-layout.md`)
- `containers.conf(5)`: https://github.com/containers/common/blob/main/docs/containers.conf.5.md
- bridge(8): https://man7.org/linux/man-pages/man8/bridge.8.html
- user_namespaces(7): https://man7.org/linux/man-pages/man7/user_namespaces.7.html
- zfsprops(7): https://openzfs.github.io/openzfs-docs/man/master/7/zfsprops.7.html
- Cosign verification: https://docs.sigstore.dev/cosign/verifying/verify/
- `os` package, `os.Root`: https://pkg.go.dev/os
- Kernel sysctl docs: https://docs.kernel.org/admin-guide/sysctl/user.html
- Alpine `linux-lts` config, aports `3.24-stable`, `main/linux-lts/lts.x86_64.config`.
- NVD keyword search, filtered by hand: https://nvd.nist.gov/
