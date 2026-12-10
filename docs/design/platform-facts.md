# Flintwall platform facts

Research for the spec. Target: x86_64, a low-power dual-core CPU, 6x Intel 1GbE, UEFI, Alpine Linux, ZFS root, Go control plane. All data retrieved 2026-11-04.

**How to read this file**

- "Measured" means taken from the package index, the package contents or the git history, not from prose.
- Package data comes from the signed `APKINDEX` of each branch: `https://dl-cdn.alpinelinux.org/alpine/v3.24/{main,community}/x86_64/APKINDEX.tar.gz`. Browse the same data at https://pkgs.alpinelinux.org/packages
- Kernel options come from `boot/config-6.18.60-0-{lts,virt}` inside the published `.apk` files, not only the aports fragments.
- Nothing here has been tested on the target hardware. Anything marked (unverified) has no primary source or depends on a hardware test.
- "Judgement" marks my recommendation, as opposed to a sourced fact.

## Findings that change the plan

| # | Finding | Consequence | Section |
|---|---|---|---|
| 1 | Community support ends at the next stable release. `bird`, `libssh` (a bird dependency), `lldpd`, `kexec-tools` and `tpm2-tools` are all in community. Alpine 3.25 is in development, so 3.24 community support could end within weeks. | Plan a rebase every 6 months, or self-build these packages. | 1, 2 |
| 2 | ZFSBootMenu is not in any stable Alpine repo. It is only in edge/testing at 2.3.0, while upstream is at 3.1.0. | Vendor the upstream binary, or boot without it. | 2, 4 |
| 3 | No boot path offers trial boot with automatic revert. | Flintwall must build this. UEFI `BootNext` plus the iTCO watchdog is the workable base. | 4 |
| 4 | ZFSBootMenu maintainers do not use Secure Boot, and its `kexec` step breaks the verified chain. | If Secure Boot is in scope, use one signed UKI per boot environment. | 4, 6 |
| 5 | Superseded `.apk` files are removed from the origin, and no official snapshot service was found. | Reproducible builds need our own package mirror. | 5 |
| 6 | `linux-virt` lacks IGB, IGC, PPPOE, I2C_I801 and TPM. | Use `linux-lts` with a pruned module tree. | 3 |
| 7 | `zfs.ko` is 113 MB uncompressed, of which 101.8 MB is debug sections. Stripping it removes Alpine's module signature. | Choose between a small image and signed-module enforcement, or rebuild ZFS with our own key. | 3 |
| 8 | `linux-lts` does not appear in `secdb` for v3.24 main, and neither does `bird` in community. | Kernel and bird CVEs need a separate feed. | 6 |
| 9 | PrimeReact 11 is commercial, with a licence key and revenue limits. | Excluded from the UI shortlist. | 8 |

## 1. Alpine release policy

| Fact | Value | Source |
|---|---|---|
| Latest stable | 3.24.3, released 2026-10-21. Branch v3.24 dated 2026-06-09. | https://alpinelinux.org/releases.json |
| Stated cadence | "Each May and November we make a release branch from edge." | https://alpinelinux.org/releases/ |
| Actual recent branch dates | 2025-05-30, 2025-12-03, 2026-06-09. Slipping towards June and December. | https://alpinelinux.org/releases/ |
| Next release | 3.25 is in development, with draft notes published. No date found. Late 2026 is an inference (unverified). | https://wiki.alpinelinux.org/wiki/Release_Notes_for_Alpine_3.25.0 |
| `main` support | "typically supported for 2 years" | https://alpinelinux.org/releases/ |
| `community` support | "supported until next stable release" | https://alpinelinux.org/releases/ |
| `community` support, wiki wording | "support ends six months after their release". Same window, different wording. | https://wiki.alpinelinux.org/wiki/Repositories |
| After the window | "Security fixes beyond that can be made on request when there are patches available." | https://alpinelinux.org/releases/ |
| `testing` | Edge only, no support, not available on stable branches. | https://wiki.alpinelinux.org/wiki/Repositories |

**Does community stop being patched once the next stable is out?** By policy, yes. In practice some packages still get fixes, selectively, with no commitment.

| Branch | Period after next stable | Community commits | Packages with security-labelled commit titles | Any Flintwall package among them? |
|---|---|---|---|---|
| 3.23-stable | since 2026-06-10 | 185 | 30 (php, openjdk, dotnet, tor, proftpd and others) | No |
| 3.22-stable | since 2025-12-04 | 273 | 22 | No |
| 3.21-stable | since 2025-05-31 | 378 | 18 | No |

Measured with the aports commit API: https://gitlab.alpinelinux.org/api/v4/projects/alpine%2Faports/repository/commits. Many of these commits are kernel-module rebuilds. Title matching can miss fixes described as plain upgrades.

| Package | Branch | Last commit | Next stable branched | Commits after that |
|---|---|---|---|---|
| `community/bird` | 3.22-stable | 2025-09-23 | 2025-12-03 | None |
| `community/bird` | 3.23-stable | 2026-04-06 | 2026-06-09 | None |
| `community/lldpd` | 3.23-stable | 2026-05-15 | 2026-06-09 | None |

**Treat the community window as about 6 months from branch date, and close to zero for 3.24 today.**

### Support dates

| Branch | Latest | `main` end of support | `community` end (derived from next branch date) | Status today |
|---|---|---|---|---|
| v3.24 | 3.24.3 | 2028-06-01 | When 3.25 is released | Supported |
| v3.23 | 3.23.7 | 2027-11-01 | 2026-06-09 | `main` only |
| v3.22 | 3.22.7 | 2027-05-01 | 2025-12-03 | `main` only |
| v3.21 | 3.21.9 | 2026-11-01 | 2025-05-30 | Ended 3 days ago |
| v3.20 | 3.20.10 | 2026-04-01 | 2024-12-05 | Ended |
| v3.19 | 3.19.9 | 2025-11-01 | 2024-05-22 | Ended |

Source: https://alpinelinux.org/releases/

### Infrastructure incident

Alpine's GitLab was targeted on 2026-10-20 and 21 through CVE-2026-97229, and rebuilt because compromise could not be ruled out. Alpine reports that aports, packages and the October 21 releases verified clean against outside records, and that signing keys were never on that server. Signed release tags are planned. Build pipelines should pin package hashes rather than trust the GitLab view alone (judgement). Source: https://alpinelinux.org/posts/gitlab-security-incident-cve-2026-97229/

## 2. Packages in v3.24 (x86_64)

Measured from `APKINDEX`. Size is installed size (`I:`). **COMMUNITY** flags the support limit in section 1.

### Kernel and firmware

| Package | Repo | Version | Installed | Notes |
|---|---|---|---|---|
| linux-lts | main | 6.18.60-r0 | 152.5 MiB | Depends on `initramfs-generator` and `linux-firmware-any` |
| linux-virt | main | 6.18.60-r0 | 49.4 MiB | No firmware dependency |
| linux-stable | **COMMUNITY** | 7.1.5-r0 | 153.6 MiB | Same config as lts, per 3.23 notes. Not for this project. |
| linux-firmware | main | 20260519-r0 | 0 | Meta package pulling every split |
| linux-firmware-none | main | 20260519-r0 | 0 | Satisfies `linux-firmware-any` with nothing |
| linux-firmware-i915 | main | 20260519-r0 | 9.3 MiB | Not needed on a headless box without i915 |
| linux-firmware-intel | main | 20260519-r0 | 116.1 MiB | Includes iwlwifi. Not needed. |
| linux-firmware-other | main | 20260519-r0 | 5.4 MiB | |
| intel-ucode | main | 20260812-r0 | 14.6 MiB | Added by me: CPU microcode |

113 `linux-firmware*` packages exist in total.

### ZFS

| Package | Repo | Version | Installed | Notes |
|---|---|---|---|---|
| zfs | main | 2.4.4-r0 | 1.2 MiB | |
| zfs-libs | main | 2.4.4-r0 | 4.0 MiB | |
| zfs-lts | main | 6.18.60-r0 | 33.5 MiB | Depends on exactly `linux-lts=6.18.60-r0` |
| zfs-virt | main | 6.18.60-r0 | 33.0 MiB | |
| zfs-scripts | main | 2.4.4-r0 | 33.8 MiB | Almost all test suite, but also holds `compatibility.d` |
| zfs-openrc | main | 2.4.4-r0 | 23.5 KiB | |
| zfs-udev | main | 2.4.4-r0 | 37.8 KiB | Only needed for `/dev/zvol` links |
| zfs-stable | **COMMUNITY** | 7.1.5-r1 | 33.8 MiB | Paired with linux-stable |
| zfsbootmenu | **NOT IN v3.24** | edge/testing 2.3.0-r1 | 748 KiB | Unsupported repo, behind upstream 3.1.0 |

### Networking and services

| Package | Repo | Version | Installed | Split packages |
|---|---|---|---|---|
| nftables | main | 1.1.6-r1 | 849 KiB | -openrc 5 KiB |
| iproute2 | main | 7.0.0-r0 | 485 KiB | -minimal 602 KiB, -tc 575 KiB, -ss 97 KiB, -rdma 386 KiB, -qos 2 KiB |
| wireguard-tools | main | 1.0.20260223-r0 | 0 (meta) | -wg 55 KiB, -wg-quick 13 KiB, -openrc 1 KiB |
| ppp | main | 2.5.3-r0 | 0 (meta) | -daemon 399 KiB, -pppoe 57 KiB, -l2tp 32 KiB, -radius 111 KiB, -chat 22 KiB, -atm 18 KiB, -minconn 14 KiB, -passwordfd 14 KiB, -winbind 18 KiB, -openrc |
| xl2tpd | main | 1.3.20-r0 | 134 KiB | -openrc |
| bird | **COMMUNITY** | 3.2.4-r0 | 1.4 MiB | This is BIRD 3. -openrc 2 KiB. Conflicts with bird2. Links `libssh` (**COMMUNITY**). |
| bird2 | **COMMUNITY** | 2.19.3-r0 | 1.2 MiB | No package named `bird3` exists |
| dnsmasq | main | 2.92_p2-r0 | 433 KiB | -dnssec 349 KiB, -dnssec-nftset 357 KiB, -dnssec-dbus 365 KiB, -utils 42 KiB, -common 28 KiB, -openrc 5 KiB |
| unbound | main | 1.25.2-r2 | 2.3 MiB | -libs 915 KiB, -openrc 1 KiB, -migrate 3 KiB |
| radvd | main | 2.21-r0 | 121 KiB | -openrc 1 KiB |
| chrony | main | 4.8-r7 | 292 KiB | -nts 325 KiB, -common 2 KiB, -openrc 2 KiB |
| openssh | main | 10.3_p1-r1 | 214 KiB | -server 1.8 MiB, -server-pam 1.8 MiB, -server-krb5 1.9 MiB, -server-common 3 KiB, -keygen 358 KiB, -sftp-server 130 KiB, -client-common 2.2 MiB, -client-default 723 KiB, -keysign 302 KiB, -sk-helper 210 KiB, -nftrules |
| dhcpcd | main | 10.5.2-r1 | 347 KiB | -openrc |
| net-snmp | main | 5.9.5.2-r0 | 92 KiB | -libs 2.3 MiB, -agent-libs 1.6 MiB, -tools 463 KiB, -perl 1.1 MiB, -gui 30 KiB, -openrc |
| tcpdump | main | 4.99.6-r1 | 868 KiB | |
| conntrack-tools | main | 1.4.9-r0 | 435 KiB | -openrc 3 KiB |
| ethtool | main | 7.0-r0 | 756 KiB | |
| lldpd | **COMMUNITY** | 1.0.23-r0 | 394 KiB | -openrc. Pulls net-snmp libs and libxml2: 17 packages, 14.3 MiB in closure. |
| irqbalance | main | 1.9.5-r0 | 88 KiB | -openrc. Pulls glib, 5.1 MiB. |
| smartmontools | main | 7.5-r0 | 1.5 MiB | -openrc |
| efibootmgr | main | 18-r2 | 61 KiB | Pulls efivar-libs |
| tpm2-tools | **COMMUNITY** | 5.7-r1 | 681 KiB | All `tpm2-tss-*` dependencies are also **COMMUNITY**. Closure 26 packages, 15.1 MiB. |
| kexec-tools | **COMMUNITY** | 2.0.32-r2 | 196 KiB | Not needed if only ZFSBootMenu kexecs, as it ships its own (unverified) |

Other routing daemons are also in community: `frr` 10.6.1 (24.2 MiB) and `openbgpd` 9.1. Moving between them does not avoid the limit.

### How `zfs-lts` stays matched to `linux-lts`

`main/zfs-lts/APKBUILD` hard-codes `_kver` and `_krel`, sets `depends="linux-lts=$_kver-r$_krel"`, and installs modules under `/lib/modules/$_kver-$_krel-lts/extra/`. Source: https://gitlab.alpinelinux.org/alpine/aports/-/blob/3.24-stable/main/zfs-lts/APKBUILD

| Kernel | `linux-lts` commit (UTC) | `zfs-lts` rebuild commit (UTC) | Gap |
|---|---|---|---|
| 6.18.60 | 2026-11-01 07:26:31 | 2026-11-01 07:26:31 | 0 |
| 6.18.59 | 2026-10-27 14:58:36 | 2026-10-27 14:58:36 | 0 |
| 6.18.58 | 2026-10-21 10:53:34 | 2026-10-21 10:56:19 | 3 min |
| 6.18.57 | 2026-10-16 17:58:03 | 2026-10-16 17:58:03 | 0 |
| 6.18.56 | 2026-10-12 11:23:44 | 2026-10-12 11:26:28 | 3 min |
| 6.18.55 | 2026-10-05 07:32:06 | 2026-10-05 07:36:26 | 4 min |

Measured from the aports commit API. Both are bumped together, within minutes in git. Build and mirror lag was not measured. Kernel 6.18.60 reached kernel.org on 2026-10-30 and aports on 2026-11-01, about 2 days later (https://kernel.org/releases.json).

Because of the exact dependency, apk should refuse a kernel without a matching module rather than break ZFS (solver behaviour inferred, unverified). The kernel moved about once a week in October, so image builds must expect that rate.

## 3. Kernel

### linux-lts and linux-virt options

`m` module, `y` built in, `off` not set. Series 6.18.60. Sources: `boot/config-*` in the packages, and https://gitlab.alpinelinux.org/alpine/aports/-/blob/3.24-stable/main/linux-lts/lts.x86_64.config and `virt.x86_64.config`. The aports files are fragments, so a missing line there does not mean disabled.

| Option | lts | virt | | Option | lts | virt |
|---|---|---|---|---|---|---|
| WIREGUARD | m | m | | NET_ACT_MIRRED | m | m |
| PPP | m | m | | NET_CLS_MATCHALL | m | m |
| PPPOE | m | **off** | | NET_CLS_FW | m | m |
| PPPOL2TP | m | m | | NET_CLS_U32 | m | m |
| L2TP | m | m | | NET_SCH_INGRESS | m | m |
| L2TP_V3 | y | y | | BONDING | m | m |
| L2TP_ETH | m | m | | BRIDGE | m | m |
| NF_TABLES | m | m | | BRIDGE_VLAN_FILTERING | y | y |
| NF_TABLES_NETDEV | y | y | | VLAN_8021Q | m | m |
| NF_FLOW_TABLE | m | m | | MACVLAN | m | m |
| NFT_FLOW_OFFLOAD | m | m | | VETH | m | m |
| NFT_FIB_INET | m | m | | DUMMY | m | m |
| NFT_FIB_IPV4 | m | m | | VXLAN | m | m |
| NFT_FIB_IPV6 | m | m | | NET_IPGRE (GRE) | m | m |
| NF_CONNTRACK | m | m | | NET_IPGRE_DEMUX | y | y |
| NF_CT_NETLINK | m | m | | NET_IPIP (IPIP) | m | m |
| NFT_CT | m | m | | IPV6_SIT | m | m |
| NFT_NAT | m | m | | TUN | m | m |
| NFT_MASQ | m | m | | NET_VRF | m | m |
| NFT_REDIR | m | m | | IPV6 | y | y |
| NFT_TPROXY | m | m | | MPTCP | y | y |
| NF_NAT | m | m | | TCP_CONG_BBR | m | m |
| NFT_LOG | m | m | | IP_MULTIPLE_TABLES | y | y |
| NFT_LIMIT | m | m | | IP_ROUTE_MULTIPATH | y | y |
| NFT_QUOTA | m | m | | IP_ADVANCED_ROUTER | y | y |
| NFT_REJECT | m | m | | IPV6_MULTIPLE_TABLES | y | y |
| NFT_COMPAT | m | m | | IPV6_ROUTE_MULTIPATH | no such option | no such option |
| NFT_OBJREF | part of nf_tables | part of nf_tables | | XDP_SOCKETS | y | y |
| NFT_NUMGEN | m | m | | BPF_SYSCALL | y | y |
| NFT_SYNPROXY | m | m | | BPF_JIT_ALWAYS_ON | y | y |
| NET_SCH_CAKE (SCH_CAKE) | m | m | | IGB | m | **off** |
| NET_SCH_FQ_CODEL | m | m | | IGC | m | **off** |
| NET_SCH_HTB | m | m | | E1000E | m | m |
| NET_SCH_FQ | m | m | | IXGBE | m | **off** |
| IFB | m | m | | I40E | m | **off** |
| R8169 | m | **off** | | TCG_TPM | m | **off** |
| TCG_TIS | m | **off** | | TCG_CRB | m | **off** |
| IPMI_WATCHDOG | m | **off** | | ITCO_WDT | m | m |
| I2C_I801 | m | **off** | | SECURITY_LOCKDOWN_LSM | y | y |
| MODULE_SIG | y | y | | MODULE_SIG_FORCE | off | off |
| MODULE_SIG_ALL | y | y | | KEXEC | y | y |
| LOCK_DOWN_KERNEL_FORCE_NONE | y | y | | KEXEC_FILE | off | off |
| LOCK_DOWN_KERNEL_FORCE_INTEGRITY | off | off | | WATCHDOG_NOWAYOUT | off | off |
| LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY | off | off | | SOFT_WATCHDOG | m | **off** |

Notes:

- `nft_objref.o` is linked into `nf_tables`: https://github.com/torvalds/linux/blob/v6.18/net/netfilter/Makefile
- `net/ipv6/Kconfig` has no multipath option, so IPv6 ECMP is not separately switched: https://github.com/torvalds/linux/blob/v6.18/net/ipv6/Kconfig
- On this PCH generation `iTCO_wdt` is registered by the i801 SMBus driver (`i801_add_tco_spt`), so the watchdog depends on `i2c_i801`: https://github.com/torvalds/linux/blob/v6.18/drivers/i2c/busses/i2c-i801.c. That the i3-7100U board uses this path and that firmware leaves TCO usable are both (unverified) until tested.

### Is linux-virt enough?

**No.** IGB, IGC, PPPOE, I2C_I801 (so no iTCO on this platform) and all TPM drivers are off. It would suit a test VM only. Its 49.4 MiB size advantage disappears once `linux-lts` is pruned.

### Stock linux-lts with an allowlist and `kernel.modules_disabled=1`

**Practical, with conditions.** Per kernel docs: "Once true, modules can be neither loaded nor unloaded, and the toggle cannot be set back to false." The docs say it is generally used with `kexec_load_disabled`. Source: https://www.kernel.org/doc/html/latest/admin-guide/sysctl/kernel.html

| Topic | Fact | Source or status |
|---|---|---|
| ABI string | `6.18.60-0-lts`. Changes with every version or `-rN`. | Measured, package path |
| Kernel series | 6.18, projected EOL Dec 2028, past 3.24 `main` EOL. | https://www.kernel.org/category/releases.html |
| Previous series | 3.21 and 3.22 use 6.12. 3.23, 3.24 and edge use 6.18. | Measured |
| Module format | `.ko.gz`, `MODULE_DECOMPRESS` off, so userspace decompresses. Keep `kmod`, or test busybox modprobe (unverified). | Measured |
| Autoload after sealing | Any `request_module` fails. nft expressions, qdiscs and conntrack helpers must be loaded first. | Kernel behaviour, test required |
| Change needing a new module | Needs a reboot, because the toggle cannot be undone. | Follows from the docs |
| Loading everything | Costs memory, and some modules create devices on load: `dummy0`, `ifb0/1`, `bond0`, `gre0`, `sit0`, `tunl0`, `ip6tnl0`. | (unverified) from kernel defaults. Set `numdummies=0`, `numifbs=0`, `max_bonds=0`. |

Judgement: have the control plane compute the module list from the active config, load it, apply the ruleset, then seal. Ship all allowlisted modules, but load only those in use. A GRE handler that was never needed then stays unloaded.

### Size if `/lib/modules` is pruned

Measured against `modules.dep` from the package, using an 85-name allowlist that covers section 3 (excluding IGC, I40E, IXGBE, R8169 and IPMI, which this hardware should not need), plus storage and USB.

| Item | Size |
|---|---|
| Full tree | 3777 modules, 132.0 MB |
| Allowlist closure | 128 modules, 4.3 MB |
| `vmlinuz` | 14.6 MB |
| `spl.ko.gz` + `zfs.ko.gz`, as shipped and signed | 35.1 MB |
| `System.map` | 7.4 MB, removable |
| **Kernel, modules and ZFS as shipped** | **about 55 MB** (152.5 MiB + 33.5 MiB unpruned) |
| **Same with debug-stripped `zfs.ko`** | **about 25 MB** (estimate, unverified) |

`zfs.ko` is 113.1 MB uncompressed: 101.8 MB of `.debug*` sections and only 5.6 MB of allocated sections (measured from ELF headers). Debug size therefore affects disk and initramfs, not much kernel memory.

**Trade-off:** `zfs.ko` and in-tree modules such as `wireguard.ko` both carry an appended signature (measured). Stripping removes it, which rules out `module.sig_enforce=1` unless we rebuild ZFS and the kernel with our own key. That Alpine's kernel accepts the ZFS signature under enforcement is (unverified), and needs a boot test.

### Memory and CPU hotplug, and ballooning

Read from `/boot/config-6.18.60-0-lts` of `linux-lts-6.18.60-r0`, the build in `image/packages.lock`, on 2026-11-05. Tested the same day, as [below](#what-a-vm-test-showed).

| Option | lts |
|---|---|
| MEMORY_HOTPLUG | y |
| MEMORY_HOTREMOVE | y |
| ACPI_HOTPLUG_MEMORY | y |
| MHP_DEFAULT_ONLINE_TYPE_OFFLINE | y, so added memory stays offline until something brings it online |
| HOTPLUG_CPU | y |
| ACPI_HOTPLUG_CPU | y |
| NUMA, ACPI_NUMA | y |
| VIRTIO_BALLOON | m |
| VIRTIO_MEM | m |

- **Nothing in the image supports either kind of hotplug today.** The kernel takes memory or a CPU, but nothing brings it online. Added memory needs `online` written to `/sys/devices/system/memory/memoryN/state`, or a default from `auto_online_blocks` or `memhp_default_state=` on the command line. An added CPU needs `1` written to `/sys/devices/system/cpu/cpuN/online`. All measured, below.
- **Ballooning isn't hotplug.** `virtio_balloon` only gives memory back to the host within the VM's size, and reports the guest's use to it. Neither it nor `virtio_mem` is in `modules.allow`, so the image prunes both. Without the balloon driver, a hypervisor shows the VM's own process size, which grows to the whole allocation and never shrinks. On a test VM the hypervisor showed 4 GiB of 4 GiB while the guest used 175 MiB.
- **Some limits are set at boot from the RAM there is then:** `max-entries` (A-87) and the ARC cap (A-76). So memory added while running would also need those set again, or wait for a reboot.
- `virtio_mem` would have to load before the seal, as nothing can load after it.

#### What a VM test showed

Proxmox VE 9.2.2, `q35`, OVMF, `cpu: host`, 4 cores, with `hotplug` including `memory,cpu` and `numa: 1`. The guest was Alpine 3.24 on the same `6.18.60-0-lts`, not the Flintwall image. Each result was read from the guest's sysfs and `/proc/meminfo`, and from QEMU's own list of memory devices.

| Step | Result |
|---|---|
| Boot with memory hotplug on, 2 GiB set | **The guest had 832 MiB.** With memory hotplug on, Proxmox gives 1 GiB fixed and the rest as 512 MiB memory devices. Those are hotplugged even at boot, so they stayed offline: 8 blocks of 128 MiB online, 8 offline |
| Two vCPUs added while running | Seen at once (`ACPI: CPU2 has been hot-added`), but offline. `1` written to each one's `online` brought them up |
| Two vCPUs removed | Taken offline and removed cleanly |
| The boot's offline memory brought online by hand | Online, `MemTotal` 1856 MiB |
| 1 GiB added while running | Offline until brought online by hand, then `MemTotal` 2880 MiB |
| `online_movable` written to `auto_online_blocks`, then 1 GiB added | Online by itself, `MemTotal` 3904 MiB |
| 1 GiB removed, from the movable zone | Removed cleanly |
| Booted with `memhp_default_state=online`, 4 GiB set | All of it online from the start, `MemTotal` 3904 MiB, in the kernel's normal zone |
| 1 GiB removed, from the normal zone, on an idle box | Removed cleanly |
| 1 GiB removed, from the normal zone, with 2.9 GiB of kernel slab in use | **Refused.** The guest logged `memory52: Offline failed` every 3 s and kept 3904 MiB. Proxmox's config then said 3072 MiB, and `qm pending` showed 4096 MiB still current |

What this means for Flintwall:

- **A Flintwall VM with memory hotplug turned on in Proxmox runs on about 1 GiB today, and nothing says so.** It sizes `max-entries` and the ARC cap from that 1 GiB at boot. `memhp_default_state=online` on the command line is enough to fix it, as the last rows show.
- **Removing memory from a firewall can't be relied on.** Memory the kernel itself uses has to be in the normal zone: the ARC, conntrack and socket buffers are kernel memory, which the movable zone can't hold (from the kernel's documentation, not measured here). The kernel can't move what's in use there, so a busy box keeps its memory, and Proxmox's config then says less than the guest has.
- Adding CPUs is simple and safe: bringing them online is one write each.

Decided in A-103: `memhp_default_state=online` is on the command line, as without it the VM silently has less memory than it was given, against "nothing silent". Leave adding memory while running, and removing anything, out: resize with a reboot. A CPU added while running could be brought online by the core, and is cheap, but isn't needed.

## 4. ZFS root on Alpine

### Guidance available

| Source | State | Boot path | Boot environments | Link |
|---|---|---|---|---|
| Alpine wiki, Root on ZFS | Edited 2025-04-02, body text from 2022. BIOS, MBR, syslinux, ext4 `/boot`. **No UEFI.** | syslinux | No | https://wiki.alpinelinux.org/wiki/Root_on_ZFS_with_native_encryption |
| OpenZFS Alpine guide | Updated 2025-07-15. UEFI, mirror pool, legacy mountpoints. | rEFInd, `root=ZFS=rpool/root` | No | https://openzfs.github.io/openzfs-docs/Getting%20Started/Alpine%20Linux/Root%20on%20ZFS.html |
| ZFSBootMenu Alpine guide | Current for ZBM 3.1. | ZFSBootMenu EFI binary | Yes | https://docs.zfsbootmenu.org/en/latest/guides/alpine/uefi.html |

The Alpine wiki also notes that no scrub or trim job is provided: https://wiki.alpinelinux.org/wiki/ZFS

### Boot options

| Option | ZFS root | Boot environments | Secure Boot | Packaging | Assessment |
|---|---|---|---|---|---|
| ZFSBootMenu | Yes. Finds kernels inside each BE. | Native, with rescue menu, snapshot and clone | Chain breaks at `kexec`. Maintainers: "None of the core maintainers use secureboot" (https://github.com/zbm-dev/zfsbootmenu/discussions/825). | Upstream signed binary. v3.1.0 bundles OpenZFS 2.4.0, kernels 6.6, 6.12, 6.18 (https://github.com/zbm-dev/zfsbootmenu/releases). | Best recovery. Adds a second Linux and ZFS stack before boot. |
| `mkinitfs` + EFI stub or UKI | Yes, natively (below) | Manual: one entry per BE | Works with `secureboot-hook` (ZFS not shown in wiki example, unverified) | `main` | Smallest and fully Alpine. No menu, more ESP churn. |
| GRUB 2.14 | Limited to GRUB-readable features (`grub2` compat file) | Manual | Not researched | `main` (`grub-efi`) | Adds a filesystem parser and constrains the pool. Avoid. |
| rEFInd | Via kernel on ESP | Manual | Not researched | ZBM guide says `apk add refind`, but it is not in the v3.24 main or community index (measured). | No benefit here. |

### Does Alpine's initramfs support ZFS root natively?

**Yes**, read from `usr/share/mkinitfs/initramfs-init` in `mkinitfs-3.14.1-r0`:

- `root=ZFS=pool/dataset` sets `rootfstype=zfs`.
- `prepare_zfs_root` runs `zpool import -N -d /dev`, with `-f` only if `zfs_force=1`, and then loads the encryption key.
- It mounts with `-o ro` unless `rootflags` says otherwise.
- The `zfs` feature exists in `features.d` but is **not in the default `features=` line**, so add it.
- The ZBM guide adds `/etc/hostid` through a `zfshost` feature file.
- **The `overlaytmpfs=yes` branch does not call `prepare_zfs_root`**, so that option will not work with ZFS root (from reading the code, unverified by test).

### Dataset layout

| Dataset | Properties | Purpose |
|---|---|---|
| `zroot/ROOT` | `mountpoint=none` | Container, holds `org.zfsbootmenu:commandline` if used |
| `zroot/ROOT/<be>` | `mountpoint=/`, `canmount=noauto`, `readonly=on` (judgement) | One boot environment with `/boot` inside |
| `zroot/data/config` | Persistent mountpoint | Config, keys, host identity |
| `zroot/data/log` | Persistent mountpoint | Logs |

`canmount` is not inherited, so set it on each BE. ZBM expects a BE to be exactly one filesystem for its clone and rollback features, and state that must survive rollback belongs outside. Sources: https://docs.zfsbootmenu.org/en/latest/guides/alpine/uefi.html and https://docs.zfsbootmenu.org/en/latest/general/bootenvs-and-you.html

### Mirrors and ESP redundancy

| Topic | Fact | Source or status |
|---|---|---|
| Single disk now, mirror later | `zpool attach` turns a plain device "automatically" into a two-way mirror, and resilver starts immediately. | https://openzfs.github.io/openzfs-docs/man/master/8/zpool-attach.8.html |
| Install preparation | Partition every disk identically (ESP + pool) even with one disk in use, so attach is trivial. | Judgement |
| ESP mirroring | No built-in mechanism. OpenZFS guide says only to mount the other ESPs and sync them with a service. ZBM docs do not cover it. | Sources above |
| What to build | One ESP per disk, a sync step in the update path, a `BootOrder` entry per disk, and `\EFI\BOOT\BOOTX64.EFI` as a fallback. | Judgement |
| ZBM effect | ESP holds only the ZBM binary, so it rarely changes. | Follows from design |
| UKI effect | ESP changes on every update, about 60 to 70 MB per UKI (estimate, unverified). Size the ESP at 1 GiB. ZBM guide uses 512 MiB. | Judgement |

### One-shot boot with automatic revert

| Item | Status | Detail | Source |
|---|---|---|---|
| `bootfs` pool property | **Exists** | Default BE, from the first imported pool | https://docs.zfsbootmenu.org/en/latest/man/zfsbootmenu.7.html |
| `zbm.prefer=<dataset>` | **Exists** | "will override both the pool import order and the default boot environment" | Same |
| `org.zfsbootmenu:*` | **Exists** | `kernel`, `commandline`, `active`, `rootprefix`, `keysource`, `devicetree`, pool-level `readonly` | Same |
| ZBM hooks | **Exists** | `early-setup.d`, `setup.d`, `load-key.d`, `boot-sel.d`, `teardown.d` | Same |
| ZBM trial boot or auto revert | **Does not exist** | Not in the man page, not found in search | Same |
| UEFI `BootNext` | **Exists** | Used on next boot only, deleted before control transfers, then `BootOrder` applies. `efibootmgr -n` sets it. Firmware compliance on this board (unverified). | https://uefi.org/specs/UEFI/2.11/03_Boot_Manager.html |
| iTCO watchdog driver | **Exists** | Default heartbeat 30 s | https://github.com/torvalds/linux/blob/v6.18/drivers/watchdog/iTCO_wdt.c |
| Trial state machine | **Must build** | Staging, health check, commit | Flintwall |
| Watchdog arming early in boot | **Must build** | In initramfs, needs a custom init or hook | Flintwall |
| ESP and NVRAM management | **Must build** | Entry per BE, cleanup | Flintwall |

**Watchdog trap:** `iTCO_wdt` calls `watchdog_stop_on_reboot`. `kernel_kexec()` runs `kernel_restart_prepare`, which notifies `SYS_RESTART`, and that equals `SYS_DOWN`, the code the watchdog notifier stops on. So a watchdog armed inside ZBM is probably stopped at kexec, unless ZBM's kernel has `watchdog.stop_on_reboot=0` (from reading kernel source, unverified by test). Sources: `drivers/watchdog/watchdog_core.c`, `kernel/kexec_core.c`, `include/linux/reboot.h` at https://github.com/torvalds/linux/tree/v6.18

**Proposed flow (judgement, untested):**

1. Stage the new BE, leaving `bootfs` and `BootOrder` on the old one.
2. Set `BootNext` to an entry for the new BE, then reboot.
3. Arm iTCO in the new BE's initramfs. Pass `panic=10` on the command line.
4. The control plane runs health checks: pool, interfaces, ruleset, management reachability.
5. On success, commit by changing `bootfs` or `BootOrder`, then hand the watchdog to normal petting.
6. On hang or failed check, the watchdog or a reboot returns to `BootOrder`, which is still the old BE.

| Coverage gap | Effect |
|---|---|
| Hang before the watchdog is armed (kernel early boot, firmware) | Not recovered without a firmware-level watchdog (unverified for this board). Needs a manual power cycle, which then does revert. |
| Bundled ZBM EFI | Command line is embedded, so `BootNext` needs a direct-kernel ZBM entry with `zbm.prefer=`, or a hook that reads a property. Some firmware ignores arguments. |

**Decision after this research:** the project chose ZFSBootMenu for its recovery tools, with Secure Boot deferred (D-16 in [14-decisions.md](../spec/14-decisions.md)). The recommendation below is kept as the research record.

**Recommendation (judgement):** one signed UKI per BE, built with `mkinitfs` in CI, plus a permanent recovery UKI. It has no third-party pre-boot stack and supports Secure Boot. Choose ZFSBootMenu instead if a console menu matters more than Secure Boot. The trial flow is the same either way. Bake one fixed appliance-wide `/etc/hostid` into images and create pools with it, since mkinitfs imports without `-f`.

### Pool feature compatibility

| Fact | Detail | Source |
|---|---|---|
| Behaviour | `compatibility=` lists feature files. "Only features present in all files are enabled." It governs `zpool create` and `zpool upgrade`. | https://openzfs.github.io/openzfs-docs/man/master/7/zpool-features.7.html |
| Warning gap | `zpool status` does not warn about features outside the set. | Same |
| Files on Alpine | `openzfs-2.2-linux`, `-2.3-linux`, `-2.4-linux`, and others. They are in `zfs-scripts`, not `zfs` (measured). Copy the one file to `/etc/zfs/compatibility.d/` instead of installing 33.8 MiB. | Package listing |
| ZBM guide default | `compatibility=openzfs-2.3-linux` | https://docs.zfsbootmenu.org/en/latest/guides/alpine/uefi.html |

| Alpine branch | OpenZFS |
|---|---|
| 3.21 | 2.2.11 |
| 3.22 | 2.3.9 |
| 3.23, 3.24, edge | 2.4.4 |

Judgement: use `openzfs-2.3-linux`, never run `zpool upgrade` automatically, and widen the set only after every retained BE and any ZBM binary supports it.

### ARC memory

| Parameter | Default | At 8 GB | At 16 GB |
|---|---|---|---|
| `zfs_arc_max` | Larger of RAM minus 1 GiB, and 5/8 of RAM | 7 GiB | 15 GiB |
| `zfs_arc_min` | Larger of 32 MiB and RAM/32 | 256 MiB | 512 MiB |
| `zfs_arc_sys_free` | Larger of 512 KiB and RAM/64 | 128 MiB | 256 MiB |

Source: https://openzfs.github.io/openzfs-docs/man/master/4/zfs.4.html

**Recommendation (judgement):** the root is small and read-mostly, and conntrack and routing tables need the RAM. Cap at **`zfs_arc_max` 512 MiB on 8 GB and 1 GiB on 16 GB**. Set it with `zfs.zfs_arc_max=<bytes>` on the kernel command line, because the module loads in the initramfs before the root's `/etc/modprobe.d` exists.

### Small SSD settings

| Setting | Value | Reason | Source or status |
|---|---|---|---|
| `ashift` | 12 | Fixed at vdev creation. Flash is 12 or 13. | https://openzfs.github.io/openzfs-docs/Performance%20and%20Tuning/Workload%20Tuning.html |
| `compression` | `lz4` | On by default since 2.2. Little penalty on incompressible data. | Same |
| `atime` | `relatime=on` pool-wide, `atime=off` on BEs and logs | Removes access-time writes | Same |
| `autotrim` | `on` | Used by both Alpine root guides | ZBM and OpenZFS guides |
| `xattr` | `sa` | Avoids separate xattr objects | ZBM guide |
| `recordsize` | Default 128K | No database workload. Applies to new files only. | Workload Tuning |
| Free space | Keep above 10% | Allocation slows near full | Workload Tuning |
| TXG flush | `zfs_txg_timeout` default 5 s | Async writes batch, so avoid `fsync` per log line | zfs(4) |
| Log dataset | Own dataset, `compression=zstd`, quota, `sync=disabled` | Up to about 5 s of logs lost on crash, in exchange for fewer writes. Changed to `sync=standard` by A-432: logd syncs only what it acknowledges, and batches the rest, so the writes stay few | Judgement |
| Volatile data | Counters, leases, RRD-style stats in tmpfs with periodic flush | Biggest wear reduction | Judgement |
| Scrub | Monthly job, must be added | Alpine ships none | https://wiki.alpinelinux.org/wiki/ZFS |

No primary source gave a write-amplification figure for this workload (unverified). Measure with `smartctl` and `zpool iostat` in soak testing.

## 5. Moving between Alpine releases

### Options

| | (a) In-place `apk upgrade --available` | (b) Clone BE, upgrade inside, boot | (c) Signed image built off-box, delivered to a new BE |
|---|---|---|---|
| Documented by Alpine | Yes, the official method: https://wiki.alpinelinux.org/wiki/Upgrading_Alpine | No, assembled from ZFS and apk | No, assembled from `apk --root` |
| Rollback | Pre-upgrade snapshot only. Alpine says downgrading is unsupported. | Previous BE stays bootable | Previous BE stays bootable |
| Partial failure | Live system half upgraded | Clone is discarded | Image rejected before use |
| Box needs | apk, keys, internet or mirror, `.apk-new` merging | Same as (a), plus chroot on the box | Verifier and ZFS only |
| Fleet consistency | Drifts by package timing | Drifts by package timing | Same bytes everywhere |
| Read-only root | No | No | Yes |
| Attack surface | Package manager and maintainer scripts run as root on the box | Same as (a) | Lowest, no apk on box |
| Test before ship | Weak | Weak | Strong, the tested artefact is what ships |
| Main risk | Unrecoverable bad upgrade | Scripts in a chroot touch live kernel state | Pipeline cost, plus all device state must live outside the BE |

### What can break

Versions measured from each branch's `APKINDEX`.

| Component | 3.21 | 3.22 | 3.23 | 3.24 | Risk | How (c) handles it |
|---|---|---|---|---|---|---|
| musl | 1.2.5 | 1.2.5 | 1.2.5 | 1.2.6 | Wiki: `--available` is needed because "changes in musl" sometimes require it | Full rebuild every time |
| OpenSSL | 3.3.7 | 3.5.9 | 3.5.9 | 3.5.9 | Same soname `.so.3`, but behaviour and defaults can change | All consumers rebuilt together. Go binary unaffected if static. |
| apk-tools | 2.14.13 | 2.14.13 | 3.0.9 | 3.0.9 | v3 tools since 3.23. v3 package and index format "planned" after 3.23; 3.24 still publishes v2. | Pipeline only |
| Kernel | 6.12 | 6.12 | 6.18 | 6.18 | nft, tc and driver behaviour, module paths | Allowlist re-resolved. Test on target hardware. |
| OpenZFS | 2.2.11 | 2.3.9 | 2.4.4 | 2.4.4 | Module must match kernel. Pool features can strand older BEs. | Compat property, no auto upgrade |
| BIRD | 2.15.1 | 3.1.4 | 3.1.6 | 3.2.4 | 3.x: "significantly increased memory consumption", config compatible, but `show route all` and log formats changed | Parser and config tests in CI |
| unbound | 1.22.0 | 1.25.2 | 1.25.2 | 1.25.2 | No format break found in release notes (upstream changelog unverified) | `unbound-checkconf` in CI |
| chrony | 4.6.1 | 4.6.1 | 4.8 | 4.8 | Same as unbound | `chronyd -p` in CI |
| OpenSSH | 9.9 | 10.0 | 10.2 | 10.3 | Algorithm removals across 10.x (unverified detail) | `sshd -t` in CI |
| nftables | 1.1.1 | 1.1.3 | 1.1.5 | 1.1.6 | Syntax additions | `nft -c -f` in CI |
| OpenRC | 0.55 | 0.62 | 0.63 | 0.63.2 | Service behaviour, new services such as `machine-id` | Boot test |
| mkinitfs | 3.11 | 3.12 | 3.13 | 3.14 | Hook and feature changes | Boot test |
| `/usr` merge | No | No | Available | Available | **Compulsory in a later release, "possibly 3.26 or 3.27".** Unmerged installs upgrading then will break. Third-party packages must not use `/lib`, `/bin`, `/sbin`. | Build merged from the start |
| EFI stub | gummiboot | systemd-efistub | same | same | `gummiboot-efistub` stopped working at 3.22 | Pipeline only |

Sources: https://wiki.alpinelinux.org/wiki/Release_Notes_for_Alpine_3.22.0 , https://wiki.alpinelinux.org/wiki/Release_Notes_for_Alpine_3.23.0 , https://wiki.alpinelinux.org/wiki/Release_Notes_for_Alpine_3.24.0 , https://alpinelinux.org/posts/2025-10-01-usr-merge/

Discrepancy: the 2025 `/usr` merge post says new 3.23 installs are merged, while the 3.23 and 3.24 notes say opt-in through `BOOTSTRAP_USR_MERGED=1`. Check the result of an `apk --root` build directly.

Draft 3.25 notes: default mirror becomes `https://cdn.alpinelinux.org/v3.25`, and the old URL keeps working: https://wiki.alpinelinux.org/wiki/Release_Notes_for_Alpine_3.25.0

### Can `apk --root` build reproducibly from a pinned repo?

| Capability | Status | Source |
|---|---|---|
| `--root`, `--initdb`, `--repositories-file`, `--keys-dir`, `--arch`, `--cache-dir` | **Yes** | https://gitlab.alpinelinux.org/alpine/apk-tools/-/blob/master/doc/apk.8.scd and `apk-add.8.scd` |
| Non-root install | `--usermode` exists, but does not change file owners. Unsuitable for a real root unless ownership is fixed later. | `apk-add.8.scd` |
| Private index | `apk mkndx` creates a v3 index. `--filter-spec` makes subsets. v2 index tooling in apk 3 (unverified). | https://gitlab.alpinelinux.org/alpine/apk-tools/-/blob/master/doc/apk-mkndx.8.scd |
| Rootfs helper | `alpine-make-rootfs` 0.8.1 in `main`, aimed at containers | https://github.com/alpinelinux/alpine-make-rootfs |
| Byte-identical output | Not established. File times, scripts and triggers need checking (unverified). | Test by diffing two builds |

### Archive and retention

| Question | Answer | Evidence |
|---|---|---|
| Official snapshot service? | **None found.** `archive.alpinelinux.org` does not resolve. A 2019 list thread asked for one. | https://lists.alpinelinux.org/~alpine/users/%3CCAP8ewChA_XxcRX%2BAr4aVa7LzBZRGjEB4Gyu153H6zgHhSvHmmA%40mail.gmail.com%3E |
| Superseded `.apk` on the CDN? | **Removed from the origin.** The `v3.24/main/x86_64/` listing has one `linux-lts` file and matches the index count (5963 links, 5961 packages). `linux-lts-6.18.59-r0.apk`, one week old, returns 404. | Measured: https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/ |
| Exceptions | `zfs-lts-6.18.59-r0.apk` and v3.21 `linux-lts-6.12.114-r0.apk` returned 200, likely CDN cache (unverified). Do not rely on this. | Measured |
| Old branches | Remain listed, back to v3.0. Each holds only its final state. | https://dl-cdn.alpinelinux.org/alpine/ |

**So a pinned build must fetch every `.apk` it uses into our own store on build day.** A week later they may be gone.

### Recommendation: (c)

Judgement, and it matches the priorities directly.

- Each build resolves a lockfile (name, version, checksum), mirrors those `.apk` files, and builds from that mirror only.
- Use the same pipeline for security patches and for release changes, as the kernel alone moves about weekly.
- **Delivery:** prefer signed tar (or similar) extracted into a new dataset over `zfs receive`. A receive stream is parsed in the kernel and is constrained by pool features. If `zfs receive` is used, verify the signature first and build on a pool with the same `compatibility=`.
- Set `readonly=on` on the BE, and add an anti-rollback version check.
- **Cadence for community:** rebase to each new Alpine stable within weeks of release. Between rebases, build `bird` and other community packages ourselves from upstream or aports, and track upstream advisories. The older BE stays available for revert.
- Keep (b) as a developer tool only. Rule out (a) in the field.

## 6. Attack surface

### Alpine hardening baseline

| Item | Status | Source |
|---|---|---|
| Userland | musl and busybox, PIE with stack smashing protection | https://alpinelinux.org/about/ |
| PaX, grsecurity | **Not present.** 0 `PAX` or `GRKERNSEC` lines in the 6.18.60 config. | Measured |
| Enabled in kernel | HARDENED_USERCOPY, INIT_ON_ALLOC_DEFAULT_ON, FORTIFY_SOURCE, RANDOMIZE_BASE, STACKPROTECTOR_STRONG, KFENCE, SECURITY_YAMA, SECURITY_LANDLOCK | Measured |
| Not enabled | INIT_ON_FREE_DEFAULT_ON, STATIC_USERMODEHELPER, MODULE_SIG_FORCE, forced lockdown, IMA, EVM | Measured |
| Boot-time options available | `lockdown=integrity`, `module.sig_enforce=1`, `init_on_free=1` | Standard kernel parameters, test required |
| LSM list | `landlock,lockdown,yama,loadpin,safesetid,integrity` | Measured |
| User namespaces | USER_NS=y. Set `user.max_user_namespaces=0` if unused (judgement). | Measured |
| Privilege tool | doas is the default. 3.15 notes announced sudo's move from main to community in 3.16. | https://wiki.alpinelinux.org/wiki/Release_Notes_for_Alpine_3.15.0 |
| Package signing | Index and packages signed with `alpine-devel` RSA keys | Measured in index |

### `apk audit`

Compares files with the package database: `--backup` for config only, `--system` or `--full` for all files. Sources: https://gitlab.alpinelinux.org/alpine/apk-tools/-/blob/master/doc/apk-audit.8.scd . After `/usr` merge it can report false positives for `/lib`, `/bin`, `/sbin`. With no apk on the box, use a signed manifest of hashes instead (judgement).

### Read-only root with OpenRC

Likely to work; **not tested**. From reading `openrc-0.63.2-r0`:

| Component | Behaviour |
|---|---|
| `init.sh` | Mounts `/run` as tmpfs itself |
| `/etc/init.d/root` | Skips the remount if `/etc/fstab` has `ro` for `/` |
| initramfs | Mounts root `ro` by default |
| `seedrng` | Needs a writable seed directory, set `seed_dir` to persistent storage |
| `machine-id`, `hostname`, `bootmisc`, `savecache` | Check for writes to `/etc` and `/var`. Omit or redirect as needed. |

Paths to place on tmpfs or persistent datasets: `/tmp`, `/var/tmp`, `/var/log`, `/var/lib/{chrony,seedrng}`, `/etc/resolv.conf` (symlink into `/run`), SSH host keys (`HostKey` path), `/root`. mkinitfs's `overlaytmpfs` is not usable with ZFS root (section 4).

### Minimal package set

Computed by walking dependencies and provides in `APKINDEX` with my own script, so treat as close estimates. Actual `apk` selection may differ by a few packages.

| Set | Packages | Installed | Largest items |
|---|---|---|---|
| Base: baselayout, busybox, musl, OpenRC | 11 | 2.9 MiB | openrc 1.3 |
| + ZFS, nftables, iproute2-minimal, no kernel, no apk | 40 | 20.0 MiB | libcrypto 5.0, zfs-libs 4.0, krb5-libs 1.7 (via libtirpc) |
| Same + linux-lts + zfs-lts + apk + mkinitfs, unpruned | 58 | 208.0 MiB | linux-lts 152.5, zfs-lts 33.5 |
| Full daemons, no kernel, no apk: ppp, wg, bird, unbound, dnsmasq, radvd, chrony, sshd, dhcpcd, tc, conntrack, ethtool, tcpdump, irqbalance, smartmontools, efibootmgr | 96 | 44.2 MiB | glib 5.1, libcrypto 5.0, zfs-libs 4.0, libstdc++ 2.7 |
| Full + linux-lts + zfs-lts + apk + mkinitfs, unpruned | 112 | 232.2 MiB | |

**Shipped estimate with approach (c):** about 96 packages, about 44 MiB userland, plus about 55 MB kernel and ZFS (section 3), plus the Go binary. Roughly **100 to 120 MB** per BE, plus initramfs of 40 to 50 MB (estimate, unverified). Debug-stripping `zfs.ko` would remove around 30 MB from each of root and initramfs.

Candidates to trim (judgement): `irqbalance` removes glib; `tcpdump` could be a debug extra; `mkinitfs` and `apk` stay in CI; only one of `dnsmasq` and `unbound` may be needed if the control plane reduces roles.

### Init systems

| Init | Version | Repo | Size | Notes |
|---|---|---|---|---|
| OpenRC + busybox init | 0.63.2 | main | 1.3 MiB | Alpine default. Busybox init runs OpenRC from `/etc/inittab`. `-openrc` subpackages ready for every daemon here. Includes `supervise-daemon`. |
| `openrc-init` | 0.63.2 | main | 44 KiB | Replaces busybox as PID 1 |
| s6 + s6-rc + s6-linux-init | 2.15.0.0, 0.6.1.1, 1.2.0.1 | main | 3.4 MiB closure, 12 packages | Better supervision. No Alpine service definitions for these daemons or ZFS, so all must be written. |
| Busybox init only | 1.37.0 | main | Part of busybox | Smallest. No dependency ordering. Everything falls to the Go control plane. |

Source: https://wiki.alpinelinux.org/wiki/OpenRC . **Keep OpenRC** (judgement), since replacing it adds work without shrinking much.

### Secure Boot and UKI

| Item | Status | Source |
|---|---|---|
| `efi-mkuki` 1.0.0-r0, `secureboot-hook` 1.0-r2, `efi-mkkeys` 0.1.0-r0, `sbsigntool` 0.9.5-r3 | `main` | Measured |
| `systemd-efistub` 260.2-r0, `ukify` | `main`. Stub has no systemd dependency. | https://wiki.alpinelinux.org/wiki/UEFI_Secure_Boot |
| `sbctl` 0.18, `stubbyboot` | **COMMUNITY** | Measured |
| UKI with ZFS root | Should work: `cmdline="root=ZFS=pool/ROOT/be ..."` matches initramfs parsing. Wiki example uses `root=UUID` only (unverified with ZFS). | Wiki and mkinitfs code |
| ZFSBootMenu signing | `contrib/zbm-sign.pl` exists | https://github.com/zbm-dev/zfsbootmenu/releases |
| ZFSBootMenu under Secure Boot | **Unresolved.** No maintainer confirmation that it works. The poster raises kexec under lockdown as a blocker. Lockdown disables unsigned `kexec_load`. | https://github.com/zbm-dev/zfsbootmenu/discussions/825 |
| Kernel side | `KEXEC_FILE` off, lockdown not forced. Secure Boot alone does not lock down this kernel, so add `lockdown=integrity` to the signed command line. | Measured |
| What Secure Boot does not cover | It verifies the UKI, not the root dataset. Verifying the root needs a custom hash check in the initramfs. | Judgement |

Measured-boot use of a TPM would add `tpm2-tools`, which is community (section 2).

### CVE tracking

| Source | Detail |
|---|---|
| https://secdb.alpinelinux.org/ | Per-branch JSON. v3.24: 290 packages in `main.json`, 486 in `community.json`. |
| Tracked in v3.24 | `musl`, `openssl`, `unbound`, `zfs`, `libssh`, `lldpd`, `tpm2-tools` |
| **Not in v3.24 secdb** | `linux-lts`, `bird`, `kexec-tools` (measured). Needs a kernel.org and BIRD upstream feed. |
| https://security.alpinelinux.org | Alpine's security tracker |
| Recent examples | 3.24.3 fixed musl CVE-2026-107891, zlib CVE-2026-85091, and the OpenSSL September advisory. The `unbound` APKBUILD carries CVE-2026-82717 and CVE-2026-81642 patches. Source: https://alpinelinux.org/posts/alpine-3.21.9-3.22.7-3.23.7-3.24.3-released/ |

## 7. Go on musl

`CGO_ENABLED=0` gives a static binary with no libc dependency, so musl and its upgrades do not affect the control plane. Current Go: 1.27.3 and 1.26.10 (https://go.dev/dl/?mode=json). Alpine 3.24 has `go` 1.26.10 in community, which only matters for CI. That each library builds with cgo off should be confirmed with `go list -deps` in CI (unverified).

| Library | Latest tag (date) | Last push | Licence | Status | Covers |
|---|---|---|---|---|---|
| https://github.com/vishvananda/netlink | v1.3.1 (2025-05-09) | 2026-11-02 | Apache-2.0 | Active, tags are old, so pin a commit | Links, addresses, routes, rules, xfrm, qdiscs, classes |
| https://github.com/google/nftables | v0.3.0 (2025-02-03) | 2026-07-03 | Apache-2.0 | Active, tags are old | Tables, chains, sets, flowtables, objects, monitor; exprs include ct, nat, fib, flow_offload, synproxy, tproxy, objref, numgen, limit, log, quota, reject, connlimit, dynset |
| https://github.com/WireGuard/wgctrl-go | None (pseudo-version 2024-12-31) | 2024-12-31 | MIT | **Quiet for nearly 2 years.** The kernel interface is stable. | WireGuard device control |
| https://github.com/mdlayher/netlink | v1.11.2 (2026-05-16) | 2026-11-01 | MIT | Active | Netlink base |
| https://github.com/mdlayher/genetlink | v1.4.0 | 2026-06-03 | MIT | Active | Generic netlink |
| https://github.com/mdlayher/ethtool | v0.7.0 | 2026-11-02 | MIT | Active | Ethtool netlink |
| https://github.com/mdlayher/packet | v1.2.0 | 2026-09-12 | MIT | Active | AF_PACKET |
| https://github.com/florianl/go-tc | v0.4.8 (2026-04-06) | 2026-10-24 | MIT | Active | Wide qdisc set, **includes `q_cake.go`** |
| https://github.com/jsimonetti/rtnetlink | v2.2.0 | 2026-10-12 | MIT | Active | rtnetlink alternative |
| https://github.com/ti-mo/conntrack | v0.6.0 (2025-10-20) | 2025-11-12 | MIT | Slower | Conntrack netlink |
| https://github.com/florianl/go-conntrack | v0.7.0 | 2026-08-22 | MIT | Active | Conntrack netlink |
| https://github.com/cilium/ebpf | v0.22.0 | 2026-11-04 | MIT | Very active | eBPF and XDP |
| https://github.com/katalix/go-l2tp | v0.1.8 | 2024-05-17 | MIT | **Quiet.** 61 stars. | L2TPv2 and v3 data plane, L2TPv2 client control plane, PPPoE |

### Known gaps

| Gap | Finding | Workaround |
|---|---|---|
| CAKE via `vishvananda/netlink` | No Cake type in `qdisc.go` on main (measured). `GenericQdisc` has no options. | Use `florianl/go-tc` for CAKE, or for all tc |
| L2TP via `vishvananda/netlink` | No L2TP source files at repo root (measured). | `xl2tpd` + `ppp-l2tp` (main), or a thin client on `mdlayher/genetlink`, or `katalix/go-l2tp` after review |
| PPPoE | No maintained pure-Go client was shortlisted except inside go-l2tp. | Supervise `pppd` + `ppp-pppoe`, both in main |
| nft text | `google/nftables` builds objects, not ruleset text. | Use the library directly. Check semantics in integration tests against the real kernel. |
| PIE static build | Baseline expectation is PIE. Static-PIE with cgo off needs a CI check (unverified). | `-buildmode=pie` in CI |

## 8. Web UI

### Component frameworks

Versions and dates from https://registry.npmjs.org . Bundle sizes are **whole-package** figures from https://bundlephobia.com , so real tree-shaken builds will be smaller.

| Library | Version (date) | Licence | React | Min / gz | Density | Dark mode | Virtual data table |
|---|---|---|---|---|---|---|---|
| **Ant Design** | 6.7.0 (2026-11-04) | MIT | >=18 | 1446 / 461 KB | **`compactAlgorithm`, global, combinable, runtime** | **`darkAlgorithm`, runtime** | **Built in, free.** `Table` `virtual` needs numeric `scroll.x` and `scroll.y`. |
| Mantine | 9.7.5 (2026-11-04) | MIT | ^19.2 | 594 / 175 KB (9.7.4) | No density mode found (unverified). Per-component `size`, or rem scaling through root font size at runtime. | Built in (not re-checked) | `mantine-datatable` 9.4.0, or TanStack. `mantine-react-table` last released 2023. |
| MUI Material + X Data Grid | 9.5.0 + 9.17.0 | MIT core and Community grid | 17 to 19 | 543 / 157 + 436 / 127 KB | "No single global setting", per-component props and theme defaults | Built in (not re-checked) | **MIT grid limited to pages of 100 rows.** Row virtualization carries a Pro badge. |
| PrimeReact | 11.2.2 (2026-10-22) | **Commercial, licence key.** Free tier only under revenue, staff and funding limits. | >=19 | Not measurable | Not evaluated | Not evaluated | Not evaluated |
| Fluent UI v9 | 9.75.1 (2026-11-02) | MIT | 16.14 to 19 | 1264 / 320 KB | Per-component `size` (official docs unverified) | `webDarkTheme` (via third-party guide, unverified) | Through `@fluentui-contrib` package, not core |
| Radix Themes | 3.3.0 (2026-01-31) | MIT | 16.8 to 19 | 234 / 63 KB | Global `scaling` 90 to 110%, too narrow for this | Theme-level (appearance prop not confirmed) | None documented |
| shadcn + Radix + TanStack | shadcn 4.23.0, Table 9.3.1, Virtual 3.14.26 | MIT | Mixed | Depends on copied code | Your own tokens | Your own tokens | Build it with TanStack |

Sources: https://ant.design/docs/react/customize-theme , https://ant.design/components/table , https://mantine.dev/styles/rem/ , https://mui.com/material-ui/customization/density/ , https://mui.com/x/react-data-grid/pagination/ , https://mui.com/x/react-data-grid/virtualization/ , https://www.radix-ui.com/themes/docs/theme/spacing , https://ui.shadcn.com/docs/components/data-table , PrimeReact 11.2.2 `LICENSE.md` in the npm package, https://www.npmjs.com/package/@fluentui-contrib/react-data-grid-react-window

### Window libraries

| Library | Version (date) | Licence | Min / gz | Model | Notes |
|---|---|---|---|---|---|
| react-rnd | 10.5.3 (2026-03-10) | MIT | 47 / 13 KB | Drag and resize primitive | Stacking, focus, minimise and snap are ours to build |
| Vanilla-JS window library by nextapps-de | 0.2.82, last push 2024-08-15 | Apache-2.0 | About 158 KB unpacked | True floating windows, DOM-based | Quiet for over 2 years, no React layer. https://github.com/nextapps-de |
| FlexLayout (`flexlayout-react`) | 0.11.1 (2026-09-26) | MIT | 209 / 53 KB | Docked tabs and splitters | Not free-floating as its main model |
| Golden Layout | 2.6.0 (2022-09-26), repo pushed 2026-09-12 | MIT | 128 / 30 KB | Docked panes, no React layer | No npm release since 2022 |
| rc-dock | 4.1.0 (2026-09-30) | Apache-2.0 | 189 / 58 KB | Docking with floating panels (not re-checked) | Good if docking is wanted as well |
| dockview | 8.8.3 (2026-10-30) | MIT | 389 / 90 KB | Docking | Added by me as an active alternative |

### Recommendation

**Ant Design 6 with react-rnd and a small window store of our own** (judgement).

- **Why Ant Design:** it is the only option here with a token-level density algorithm. Compact maps to `[compactAlgorithm]`, comfortable to the default, and either combines with `darkAlgorithm`, switching at runtime through `ConfigProvider`. No paid tier is needed for a virtual table. The docs state that algorithms "can be combined".
- **Why react-rnd:** a window-based management UI needs overlapping windows, not docked panes. It is small, MIT and React-native, and it does not impose a layout model.
- **Costs to accept:**
  - Largest bundle except Fluent, though it is a static asset served by the box itself, so link size matters little.
  - `Table` `virtual` needs numeric sizes, so each window must feed sizes through a `ResizeObserver`.
  - Runtime CSS-in-JS conflicts with a strict CSP. Check the 6.0.0 `zeroRuntime` mode early, since that choice affects the management UI's security headers.
- **Fallback:** Mantine, if bundle size becomes the deciding factor. Density would then be our own rem scaling and defaults. Note it requires React 19.2.
