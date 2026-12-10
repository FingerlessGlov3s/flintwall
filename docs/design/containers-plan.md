# M13 plan: containers

How M13 is built, in stages that each build and test on their own. The catalogue is [settings/containers.md](../spec/settings/containers.md), and the decisions taken from the audit are A-11 to A-406 in [14-decisions.md](../spec/14-decisions.md). The exit is T-CT-*, which the audit widened to T-CT-1 to T-CT-9, each on both families with a control where a family applies. With the component absent, nothing about the base image changes.

Written 2026-11-07, before any M13 code. Each stage's state is kept in the table at the end, as it happens.

## The shape

The base carries the schema, the core's subsystem and the component's verifier. Everything that runs containers is in the component, which the base never holds:

| Piece | What it does | Where |
|---|---|---|
| The schema | `/container/settings`, `/container`, `/container/image`, `/container/network`, `/container/mount`, `/container/env` and `/container/registry`, with the validation containers.md lists, each rule its own code | `internal/schema/container` |
| The runtime config generator | Pure: one container's effective spec in, the OCI runtime `config.json` out, deterministic. Every namespace but time, the masked and read-only paths, capabilities in all five sets, `noNewPrivileges`, the seccomp profile always sent, cgroup v2 resources with `unified` for what crun has no field for, uid and gid maps under `userns=auto`, mounts with their options, the generated `/etc/resolv.conf` and `/etc/hosts`, secrets as files on a private tmpfs. Never hooks, never `netDevices`, never a device beyond the default set | `internal/container/oci` |
| The seccomp profile | Pure: the default allow-list, `defaultErrnoRet` `ENOSYS`, the audit's refused calls, `CLONE_NEWUSER` refused unless `userns`, and its hash for status | `internal/container/oci` |
| The layer unpacker | Untrusted input: tar, gzip or zstd, applied in order to one directory through `os.Root`, whiteouts and opaque whiteouts, hardlinks inside the tree only, no device nodes, no setuid or setgid bits, only `user.*` xattrs, counted against `max-unpacked-size`, with each refusal named. Fuzzed | `internal/container/layer` |
| Images | Pure: OCI and Docker v2 schema 2 manifests and indexes, the `linux/amd64` pick, digests checked on every blob before it's parsed, the OCI layout for `load`, non-distributable layers with foreign URLs refused | `internal/container/image` |
| Signatures | Pure: key-based signatures in the cosign-compatible simple-signing form (A-405), found by the signature tag or an OCI 1.1 referrer, ECDSA P-256 or Ed25519, checked offline against `trusted-key`, the payload's digest against the pinned digest | `internal/container/sign` |
| The registry client | The distribution API over HTTPS: the bearer token flow with the realm held to the registry's own host or `auth-hosts`, `max-image-size` before download, pull limits from headers, the registry's own CA | `internal/container/registry` |
| The component | Pure: the component bundle's signed index (A-340's format), the version and control-plane range, the files' hashes, refused before anything is unpacked | `internal/container/component` |
| The network attachment | Linux: the namespace, the veth pair `ct<n>`, the bridge port with `isolated` and a PVID, `eth0` with its addresses, `accept_ra=0`, `disable_ipv6` without `address6`, default routes via the bridge, the bridge's MTU followed. Never a firewall call | `internal/container/netattach` |
| The lifecycle | Pure: one container's state machine on a fake clock: start, stop with its timeout, restart policy, backoff (1 s doubling to 60 s), `restart-max`, health by exec or tcp with retries and start period, `health-action`, the manual hold | `internal/container/lifecycle` |
| The log relay | Pure: the shim's lines to syslog with the fixed tag, `log-rate-limit` dropping and counting, `log-max-line` splitting, control characters escaped, the ring buffer for `recent-logs` | `internal/container/logrelay` |
| The manager | `flintwall-ctr`: the supervisor and, with another argument, the per-container shim. Holds no config: the core sends the whole set of desired containers on a private socket, and the manager answers with state. Pulls, unpacks, starts crun, supervises, relays logs | `internal/container/manager`, `cmd/flintwall-ctr` |
| The subsystem | The core's side: component installed, verified and compatible, its dataset mounted while enabled, the parent cgroup and its limits, `flintwall-ctr` started only while a container is enabled and stopped when the last goes, the user namespace sysctl raised only while a `userns` container runs, status from the manager and the kernel, the dynamic `/interface` rows for host ends, alarms and actions | `internal/recon/container` |
| The firewall side | The `container-source` implicit row on each host end in `table inet flintwall`'s own ingress chain, the `check-probe` row for a tcp health probe, and the lint warnings: a container zone with a pair to a WAN zone and no NAT covering it, DNS access not covering a container network | `internal/compile/nft`, `internal/schema/container` |
| The component's build | crun built statically from Alpine's recipe at the pinned version (A-11), `flintwall-ctr` static, the default seccomp profile, the bundle signed with the lab key | `image/build/build-container-component.sh` |

Everything the manager and subsystem do to the kernel or ZFS goes through small interfaces, so each stage's logic runs in unit tests on any OS against fakes, and the lab tests run the same code with crun and real namespaces on a VM.

### Names

| What | Name |
|---|---|
| A container's host-end veth | `ct<n>`, `n` from the identity pool `container-veth`, kept for the row's life, with the container's name as the link's alias |
| A container's cgroup | `/sys/fs/cgroup/flintwall-containers/<row id>` |
| The manager's and shims' cgroup | `/sys/fs/cgroup/flintwall-containers/manager` |
| crun's container id | `fw-<row id>`, so a rename changes nothing crun sees |
| Datasets | `zroot/data/container/component/<version>`, and under `pool-dataset` (default `zroot/data/container`): `image/<digest hex>` with `@ready`, `ct/<row id>/root`, `ct/<row id>/vol/<mount row id>` |
| A container's user namespace range | `1,000,000 + n × 65,536`, `n` from the identity pool `container-userns`, kept for the row's life |

Row ids rather than names in every kernel and ZFS name, as everywhere else in Flintwall, so a rename is a store edit.

### Where state lives

| Where | What |
|---|---|
| `zroot/data/container/component/<version>` | The component's verified files, read-only |
| `/var/lib/flintwall/container/` (state dataset) | The installed component's record (version, index hash, which version is current and which kept), each image's record (digest, platform manifest digest, signature state, signed-by, pulled-at, xattrs dropped, unpacked size), and the manual holds |
| `/run/flintwall/ctr/` | The manager's socket, each container's bundle directory with `config.json`, the secrets' tmpfs |

## Stages

Each stage lists what it builds, how it's tested on its own, and what it serves. Unit tests come with every stage. Network tests and break checks are listed where they apply, and run in the lab by request.

### 1. The catalogue

`settings/containers.md` rewritten for A-11 to A-406 and the audit's MVP rows: crun built by us (A-11), `userns=auto` default (A-401), `publish` as an action that writes ordinary rows (A-402), the 4 GB defaults (A-403), `CAP_NET_ADMIN` with the source check (A-404), the signature form (A-405), container veths owned by the manager (A-406). The audit's MVP rows: `address6` with its pool form, `memory-low`, `memory-high`, `oom-group`, `restart-backoff`, `health-probe` tcp, `max-unpacked-size`, `auth-hosts`, `backup` on mounts, `vlan` on networks, the status fields it lists. The Wrong items fixed in 02, 08, 09, 10, 11, 12, interfaces-l2.md and firewall.md.

Tests: `TestSchemaMatchesCatalogue` once each object exists.

### 2. The schema and validation

The seven objects with every MVP row, and the validation, each error and warning with its own code, on both families. The identity pools `container-veth` and `container-userns`.

Tests: each rule failing alone against a config where everything passes, on IPv4 and IPv6.

### 3. The runtime config generator and seccomp profile

Tests: a golden `config.json` for a full container and a minimal one; one test per setting that its field appears and changes with the value; determinism; and that no output ever has `hooks`, `netDevices`, a device beyond the default set, a host namespace path other than the container's own network namespace, a bind mount from outside the bundle, or no seccomp section.

### 4. The layer unpacker

Tests: every hostile case T-CT-6 names (traversal, absolute paths, symlink and hardlink escapes, a whiteout naming outside, a decompression bomb, device nodes, setuid bits), each refused with its reason, and a fuzz target over the tar path; whiteouts and opaque whiteouts applied across layers; xattrs other than `user.*` dropped and counted.

### 5. Images and signatures

Tests: manifests, indexes and the OCI layout from fixtures, a wrong digest refused before parsing, `linux/amd64` picked, non-distributable layers refused. Signatures made in the test with P-256 and Ed25519 keys: a good one verified, a wrong key, a tampered payload, a payload naming another digest, an unsigned image, each refused (T-CT-5's logic).

### 6. The registry client

Tests against `httptest`: anonymous and bearer token pulls, a realm on another host refused unless in `auth-hosts`, a manifest bigger than `max-image-size` refused before its layers, limit headers kept for status, a 429 named as a limit.

### 7. The component

Tests: a bundle signed in the test, verified; a changed file, an extra member, a wrong key, a version outside the control-plane range, each refused before anything is written.

### 8. The lifecycle and the log relay

Tests on a fake clock: restart policies, backoff, `restart-max` to `failed`, a manual stop holding, health with retries, start period and each `health-action`. The relay: rate limiting with its count, splitting, escaping, the ring buffer.

### 9. The network attachment

Linux only, behind an interface whose plan is pure: the steps for a container on IPv4, IPv6 and both, with a VLAN and isolation. The steps' execution is the lab's.

### 10. The firewall side

`container-source` and `check-probe` compiled on both families, and the two lint warnings.

Tests: compiled text for each on both families, with a container with no `address6` dropping every IPv6 source but its link-local.

### 11. The manager

The supervisor, the shim and the protocol, driving the lifecycle, the attachment and crun through interfaces.

Tests: against fakes for crun, ZFS and the attachment: a start runs its steps in order, a crash restarts, a stop holds, the manager restarting leaves running containers alone and picks them up, a log flood stays bounded. `TestManagerHasNoFirewallCode`: no package in `flintwall-ctr`'s dependencies writes nftables or runs `nft` or `iptables`.

### 12. The subsystem

`internal/recon/container`, wired into `flintwalld`. Desired from config; Plan, Apply and Verify for the component, the parent cgroup, the manager's lifetime and each container's desired state.

Tests: against fakes: nothing runs and nothing is listening with no enabled container, the manager starts with the first and stops with the last, the parent cgroup's limits, the sysctl raised and lowered, status and alarms.

### 13. The component's build

`image/build/build-container-component.sh`: crun from Alpine's recipe, static, at the version the image pins; `flintwall-ctr`; the seccomp profile; the signed bundle. Run in the lab by request.

### 14. Lab tests and break checks

`test/net/container_linux_test.go`: T-CT-1 to T-CT-9 as the audit sets them out, each on both families with its control. `test/lab/mutations/container.pl` breaks the generator, the unpacker, the verifier, the lifecycle and the firewall rows, each against the unit test that should notice, and each checked to be caught on the build machine.

## Decisions made here

| Id | What |
|---|---|
| A-680 | The base image carries only the schema (`internal/schema/container`), the spec builder (`internal/container/spec`), the component verifier (`internal/container/component`) and the core's subsystem. Everything that touches an image or runs a container, `oci`, `layer`, `image`, `sign`, `registry`, `pull` and the manager, is built only into `flintwall-ctr` in the component. The zstd decoder (`github.com/klauspost/compress`, vendored) is imported only there, so the base binary doesn't grow, which a test over `flintwalld`'s dependencies holds |
| A-681 | `address6` is an IPv6 literal, or a host part, an address whose top 64 bits are zero such as `::10`, which follows the bridge's IPv6 prefix. Rules name a following address through a `dynamic-ipv6-host` alias on the bridge with the same host part. The audit's "a host part and a `/ipv6/pool`" is this, as the bridge's address is what follows the pool: no new alias type and no pool reference on the container |
| A-682 | Unpacking refuses what could escape (absolute paths, `..`, hardlinks out of the tree or to nothing, whiteouts naming no path, a symlink a later entry would follow outside, through `os.Root`), and drops and counts what's merely unwanted: device nodes, FIFOs, setuid and setgid bits, extended attributes other than `user.*`, and ids past 65,535, which become 65,534. Refusing setuid bits would refuse most distributions' base images, and the dataset's `setuid=off` and `devices=off` make them inert. `xattrs-dropped` shows the counts by kind. T-CT-6 changed to match |
| A-683 | Host ends are `ct<n>` from the identity pool `container-veth` (1 to 99999), and a container's id range is `1,000,000 + n × 65,536` from `container-userns`, both kept for the row's life. Kernel, ZFS and crun names use the row id (`fw-<id>`), so a rename is a store edit |
| A-684 | What only the box knows is checked by the subsystem, not commit validation: the component's installed and compatible state (E-CT-1, E-CT-2), the CPU count (W-CT-2, alarm `container-few-cpus`), and what `total-memory-max=auto` comes to (W-CT-3's half, alarm `container-memory-oversubscribed`). The registry's `self` output warning became what `test` says, as the output chain's verdict depends on rules no row check can evaluate |
| A-685 | `/container/image` rows are config keyed by digest. `pull` and `load` fetch into the store and write the row into the session's candidate, so a commit never pulls and a rollback names digests the store keeps |
| A-686 | A signature verifies when a trusted key made it, its payload names the pinned digest or the index's `linux/amd64` manifest's, and the payload's repository is the reference's, whatever host it names, so a mirror's name still verifies and a signature copied from another repository doesn't |
| A-687 | The seccomp profile allows `mount`, `umount2`, `pivot_root`, `setns`, `sethostname` and `setdomainname` only with `CAP_SYS_ADMIN`, `chroot` with `CAP_SYS_CHROOT`, and `ptrace` and `process_vm_*` with `CAP_SYS_PTRACE`. The refused list holds whatever capabilities are forced: time, keyrings, BPF, perf, modules, kexec, `io_uring`, `userfaultfd` and the new mount API. `clone3` returns `ENOSYS`, as seccomp can't see its flags, so the C library falls back to `clone`, which with `unshare` is allowed only without `CLONE_NEWUSER` |
| A-688 | An image's `User` may be a name, resolved from the image's own `/etc/passwd` and `/etc/group` through `os.Root`. Config's `user` stays numeric |
| A-689 | Each layer is downloaded whole to a staging file on the image's dataset and checked against its digest before any of it is decompressed. A layout's layer is hashed in place first, then read again to unpack |
| A-691 | A container's host end stays down until the core has seen its `container-source` chain in the kernel. The manager attaches with the host end down and reports the container waiting; the core's firewall compiles the chain for host ends that exist; the containers subsystem, ordered after the firewall, sends `net-ready` once `nft` shows the chain, and only then does the manager bring the link up and start crun. No packet from a container is ever unchecked, whatever the kernel does with ingress hooks on missing devices (M13-2) |
| A-692 | Secrets reach the manager in memory over its private socket (`secrets`, then `apply`), resolved by the core, which holds the store. The manager writes a `delivery=file` secret only to a private tmpfs in the container's bundle, and a `delivery=env` one only into `config.json` on tmpfs. Nothing of a secret is on a persistent dataset |
| A-693 | A root clone is re-owned into the container's id range once, by walking it, and records the base it was moved to in the ZFS property `flintwall:idbase`, so a restart re-owns nothing. Idmapped mounts on ZFS stay (unverified) and aren't used at M13: re-owning is certain, and a clone's blocks are shared until written, though the walk writes each inode's metadata once |
| A-694 | With no container enabled, the subsystem sends the manager an empty set and stops it only once every container has stopped, so no shim is left running with no one to stop it. The component's dataset is unmounted and the parent cgroup removed after that |
| A-695 | The wire between the core and the manager is its own package, `internal/container/ctl`, so the core holds none of the supervisor, the lifecycle or the runtime (A-680), which `TestBaseHasNoContainerRuntime` holds |
| A-696 | Actions that change config, `pull`, `load`, `update` and `publish`, take a `candidate` argument and stage their rows through the engine's `Stage` and `StageSet`, as the certificate actions do. With no candidate they're refused. `publish` writes, per family, a `dest-nat` limited to `dst-address-type local` and a rule from the named zone to the container's, commented `publish <name> <proto>/<port>`, at the end of each list; a following `address6` is refused, to be published by hand with a `dynamic-ipv6-host` alias. `update` stages the new digest's image row and the container's new pin (M13-4) |
| A-697 | Owner, 2026-11-07, M13-1 option 1: a netdev table, `flintwall-ct`, one ingress chain per attached host end, drops ARP whose sender isn't the container's IPv4 address (all ARP with none), neighbour advertisements whose target isn't its own address or EUI-64 link-local, and router advertisements. It's an accepted exception to one table. The containers subsystem loads it whole as one transaction, and a host end's net-ready waits for a pass that saw both its inet chain and its neighbour chain loaded |
| A-698 | M13-3's recommendation, built ahead and kept on 2026-11-08: a pull's network half is a child, `flintwall-ctr fetch`, as the system user `flintwall-ctr` with the fixed uid 991 (in the base image's accounts, so `owner-user flintwall-ctr` loads with or without the component), no capabilities and `no_new_privs`, writing blobs into a directory of its own on `<pool-dataset>/fetch`. The manager, as root, checks every manifest asked for by digest against it, computes a tag's digest itself, and takes a blob only as a regular file with one link, no bigger than asked, whose content is its digest, hashed again as it's copied. The registry `test` goes through the same child; `load` stays in the manager, as it touches no network. The wire is `internal/container/fetch`, component-only (A-680) |
| A-699 | `update-policy` and the component's own update. notify and auto resolve the tag through the fetch child with its signature checked, every `update-check-interval` from the core's start. auto commits through the engine's `SystemCommit` as `system` via `container-update`, only while `Quiet` (no candidate open, no safe mode, no confirm pending), then waits `update-health-wait` for the new digest running and healthy, and otherwise commits the old pin back without waiting for quiet and never takes that digest again. The wait and the refused digests are kept in `container/updates.json` on the state dataset (A-699, the answer to M13-5), so a core restart carries a wait on. "On the config primary" waits for HA. The component's `update` installs beside, moves every container over (stop all, stop the manager, mount the other version, start), prunes past `component-keep`, and removes a version that doesn't come up once the old runs again; `rollback` takes the newest older kept version, kept as a preference across restarts. `install` is the first version only. The bundle's index is checked through `component.Verifier`, so M9's trust store stands in at merge (A-690) |
| A-690 | The component bundle is A-340's format, the same as addon packages: a tar of a signed index and its minisign signature, then the files. M13 has its own verifier, `internal/container/component`, as M9's `internal/update/sign` isn't merged yet. At merge, the component moves onto M9's verifier and trust store |

Smaller choices are recorded with the stage that makes them.

## Revisit when the image moves to a newer LTS kernel

The image runs Alpine's linux-lts 6.18. These are the places the container design works around the kernel, or might be simpler on the next LTS. Most aren't kernel limits at all; the column says which. Each test is run as root on a box with the new kernel; the 6.18 results are from the first lab round (6.18.60).

| What | Current way | Kernel-bound? | The newer way | Test on a new kernel | Decision |
|---|---|---|---|---|---|
| A host end's ingress chain | The firewall compiles `ctsrc_<dev>` only for host ends that exist; the manager holds a host end down until the core has seen its chain (net-ready) | Was: before 6.16 an ingress chain couldn't name a missing device. **6.18 already keeps it**: made with no device, kept through the device's deletion, attached when a device of the name appears (counted 6 packets) | Compile every enabled container's chain ahead and drop the net-ready wait | `nft add table inet t; nft add chain inet t c '{ type filter hook ingress device "ct999" priority -500; }'`, then make `ct999`, send to it, and read a counter in `c` | A-691, A-741 |
| The neighbour checks | ARP and NA are checked in a second table of family `netdev` (`flintwall-ct`), as an `inet` ingress chain sees no ARP (measured on 6.18: 0 of 3 ARP in `inet`, 3 of 3 in `netdev`) | Yes, by design of `inet` ingress; nothing announced changes it | One table, if a future `inet` ingress hook sees ARP | Step 3c of the M13 lab procedure, with IPv6 off on the peer | A-697 |
| A container's network namespace and its user namespace | With `userns=auto`, the manager makes the network namespace inside a user namespace with the container's mapping and crun joins both, so sysctls and network capabilities work | No: namespace ownership works this way on every kernel | None needed. An alternative that isn't kernel-bound: crun makes the namespace and the manager configures it between `crun create` and `start` | A container with `sysctl=net.ipv4.ping_group_range="0 65535"` starts, and `ping` works with `CAP_NET_RAW` | A-738 |
| A root clone's ids | Re-owned into the container's range once, by walking it | Partly: the kernel has idmapped mounts (5.12+); whether OpenZFS on the image supports them on a dataset is unverified | An idmapped bind mount of the clone, no walk, the image's blocks untouched | `mount --bind -o X-mount.idmap=u:0:1065536:65536 <clone> /mnt/x`, then `stat -c %u /mnt/x/etc/passwd` is 1065536 | A-693 |
| User namespaces kept at zero | `user.max_user_namespaces` is set to the number of containers that need one, 0 with none (0 refuses root too, measured) | No | A BPF LSM on the `userns_create` hook (6.1+, in 6.18) could allow only the manager's, whatever the count; not needed while the sysctl does | `sysctl -w user.max_user_namespaces=0; unshare -U true` fails with ENOSPC | A-401 |
| An OOM kill in a container's first second | Read from the parent cgroup's `oom_kill` with a SIGKILL exit, as crun removes the container's cgroup on its way out | No: the cgroup's own `memory.events` is simply gone | None needed | The 64 MiB hog of T-CT-4 says `oom-killed` | M13 lab round |
| `io.weight` | Honoured only under an I/O scheduler with weights (BFQ), said in the catalogue | No | None | `cat /sys/block/<dev>/queue/scheduler` | catalogue |
| The host end | A veth pair | No: netkit (6.7+) is in 6.18 | netkit, faster, but its traffic policy is BPF the firewall doesn't compile today; a design change, not a kernel one | `ip link add type netkit` succeeds | - |
| Mounts held by later namespaces | Shared bind mounts of their own under the component, the runtime and state directories, and datasets mounted by the manager (`canmount=noauto`) | No: a private copy in a namespace made earlier holds a mount on any kernel | None. The new mount API (`open_tree`, `move_mount`) is in 6.18 already, if ever wanted | Uninstall and an image's removal succeed while a process started by `ip netns exec` runs | A-740 |

The handshake is kept on every kernel (A-741), so the first row needs no change on the next LTS; its test is still worth a run, as a kernel that refused the missing device would show there first. The idmapped-mount row depends on OpenZFS, not the kernel. Run each test, record the result here, and the decisions say what to change.

## Progress

| Stage | State |
|---|---|
| 1. The catalogue | Done: `settings/containers.md` rewritten for A-11 to A-406 and the audit's MVP rows, with each rule's code. The Wrong items fixed in 02 (layout), 08 (datasets), 09 (the component across updates, and crun in patching), 11, 12 (T-CT-1 to T-CT-9) and firewall.md (`container-source`, `check-probe` for containers) |
| 2. The schema and validation | Done: `internal/schema/container`, seven objects, every MVP row, each rule fired alone against a container network on both families, with near misses, and the pools `container-veth` and `container-userns`. `TestSchemaMatchesCatalogue` passes. The secrets test plants the two new secrets |
| 3. The runtime config generator and seccomp profile | Done: `internal/container/spec` (config to spec) and `internal/container/oci`: golden full and minimal configs, one test per setting, determinism, and nothing forbidden in any variant. crun's parse of it is the lab's |
| 4. The layer unpacker | Done: `internal/container/layer`, every T-CT-6 case refused with the outside untouched, whiteouts and opaque whiteouts, drops counted, a bomb stopped, zstd, and `FuzzApply`. The symlink cases skip on a Windows machine, which can't make symlinks, and run on Linux |
| 5. Images and signatures | Done: `internal/container/image` (manifests, indexes, configs, layouts) and `internal/container/sign` (A-405, A-686), with P-256 and Ed25519 keys made in the tests |
| 6. The registry client | Done: `internal/container/registry` against `httptest` TLS servers, and `internal/container/pull`, which resolves, verifies and unpacks from a registry or a layout, refusing an unsigned, wrongly signed, oversized or tampered image before any layer is unpacked |
| 7. The component | Done: `internal/container/component`, the signed bundle (A-690), every fault refused before a file is written, and `Choose` for a boot environment's version |
| 8. The lifecycle and the log relay | Done: `internal/container/lifecycle` on a fake clock (policies, backoff doubling to its cap, `restart-max` counting failures in a row with a stable run starting it again, the manual hold, health with retries, start period and both actions), and `internal/container/logrelay` (lines, splitting, escaping, rate limit with its count and notice, the ring) |
| 9. The network attachment | Done: `internal/container/netattach`, the plan pure and tested on IPv4, IPv6 and both, a following address moving with the prefix, VLAN and isolation, the host end up last; carried out by rtnetlink on Linux, with `addr_gen_mode=0` so the link-local is the EUI-64 one `container-source` lets through. The run is the lab's |
| 10. The firewall side | Done in the compiler: `container-source` as an ingress chain per existing host end, on both families, following the kernel's prefix through the firewall's world (A-691), and `check-probe` for a tcp health check in self to the container's zone only. The lint warnings W-CT-43 and W-CT-44 are the schema's. The neighbour half is A-697: the netdev table `flintwall-ct`, loaded by the subsystem |
| 11. The manager | Built: `internal/container/manager` against a fake Host (start order with the net-ready wait, crash and backoff, the hold, adoption after a restart, removal, image-missing, live limits against restarts), the wire in `internal/container/ctl`, the Linux Host in `internal/container/host` (ZFS clones re-owned, mounts, the bundle, secrets on tmpfs, crun kill, exec, update and delete), the shim, image fetch into a dataset snapshotted only once verified, and `cmd/flintwall-ctr`. `TestManagerHasNoFirewallCode` and `TestBaseHasNoContainerRuntime` pass. Pulls run as `flintwall-ctr` in a child (A-698, `internal/container/fetch`). `update-policy` notify and auto (A-699, `resolve` through the fetch child). Still to do: the HA secondary fetching digests, `/container/image` verify and the registry `test` reaching the subsystem |
| 12. The subsystem | Built and wired into `flintwalld`: `internal/recon/container`, the manager's lifetime (none with no container, A-694), the component chosen for the control plane's version, the parent cgroup with `auto` resolved (A-403), the userns sysctl to the count, secrets sent (A-692), net-ready (A-691), alarms (A-684), status for `/container/settings` and `/container`, and the actions start, stop, restart, logs, install and uninstall. `update` and `rollback` of the component (A-699). Host ends in `/interface`: netdev's view already shows them dynamic, and now with `owner=container/<name>` from the set last sent (`HostEnds`, through netdev's `LinkOwners`). The status fields read by the core from the container's cgroup and its init's `/proc` files (`cpu-usage`, `cpu-throttled`, `memory-*`, `oom-kills`, `pids-current`, `io-*-bytes`, `pid`, `capabilities-*`, `no-new-privileges-effective`, `seccomp-mode`, `uid-map`, `gid-map`, `privilege-mismatch`, `uptime`, `image-reference`). Still to do: `root-used` (ZFS), `address`, `address6`, `rx-bytes` and `tx-bytes` read in the container's namespace, `log-dropped` and `recent-logs` in status, `network-name` and `zone`, and `image-signature` |
| 13. The component's build | Written: `image/build/build-container-component.sh`, crun static from Alpine's recipe and checksum at 1.30.1, `flintwall-ctr`, `share/seccomp.json` from `flintwall-ctr seccomp`, the signed index. Its first run is the lab's |
| 14. Lab tests and break checks | Break checks: `test/lab/mutations/container.pl`, 82, all caught (25 added for the fetch child, the component's update and rollback, `update-policy`, host ends in `/interface` and status from the kernel, each seen to fail without its fix: two after their tests were made to see them, one rewritten to compile, and one for a staging file named outside the child's directory left out, as the name check and `os.Root` each refuse it; seven before that for M13-1 and M13-4): 41 at first, then the five that didn't compile rewritten, three equivalent ones replaced or dropped (the unpacker's hardlink checks are three locks deep, so no single break shows), and the tests for the start period, the probe row's pair and a limit's live change made to see theirs. The lab round is a written procedure, not yet `test/net/container_linux_test.go`: the first round measures the kernel facts (M13-2, M13-1, user namespaces at zero) the automated tests would depend on. **First lab round** (M13-5 built as A-699): every part of the procedure ran on a plain Alpine 3.24 VM with linux-lts 6.18.60, peers and a registry in namespaces, IPv4 and IPv6, and passed after fixing what it found: twenty-odd defects, each with a unit test that fails without its fix and a break check (Linux-only ones run on the builder), and three design changes recorded as A-738 to A-740. Results in [test/net/README.md](../../test/net/README.md#m13-containers); new questions M13-6 and M13-7, answered as [A-741 and A-742](../spec/14-decisions.md) **Second lab round**, with the answers to M13-6 to M13-8 built (A-741 to A-743): cosign 3's bundle form verified with the real cosign 3.0.6 (a good one, another key's and one moved onto another image, the last two refused), and T-CT-9 on a pair of test VMs, passing on both families across planned and unplanned failovers after five fixes, each with a unit test and a break check: the subsystem and the firewall's host ends read a container's `disabled` from config alone, so the standby's hold through the managed layer was never seen; the config secondary refused that hold with E-HA-50, as the row is shared; E-HA-6 wanted an active-only row enabled, so it refused the hold too, where the catalogue asks only that the row exists; a container whose image landed with no new set stayed `image-missing`; and one enabled again during its stop stayed stopped. Break checks: 151 of 151 caught on the Linux builder |
