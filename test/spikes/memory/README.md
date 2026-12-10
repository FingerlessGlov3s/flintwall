# Memory spike

Does the full feature set fit on 4 GB with a capped ARC, and is BIRD 3's extra memory acceptable?

**It fits.** The full feature set runs on 4 GB with a 512 MiB ARC, using BIRD 3.4.0 built from Alpine's edge recipe, on IPv4 and IPv6. Nothing but the deliberate memory hog was killed, and about 1.6 GiB was left over. That's one run on the final build, with four more runs of nearby configurations agreeing, on synthetic routes, and with a 100 MiB placeholder for the control plane. See [the worst case](#the-worst-case).

| Question | Answer |
|---|---|
| ARC cap | Keep the spec's RAM / 8, about 490 MiB here. At 512 MiB it holds its cap, and falls to about 120 MiB under pressure |
| RAM | 4 GB holds it all at once. The biggest things still not measured are the real control plane and a real BGP table |
| BIRD 3 | Acceptable. 709 MiB settled and 939 MiB at peak with 2 full tables, against 479 and 479 for BIRD 2, or 725 and 726 for BIRD 2 with the routing settings' defaults |
| What to change | [Below](#what-this-changes) |

Three problems turned up that aren't about memory: conntrackd aborts with timestamps on, BIRD 3.4.0 has a use after free when a peer is removed, and a plain build of BIRD 3 crashes on its first route. [Our patches](#our-patches-for-340) fix all three, and the memory figures don't move.

## Setup

- A Proxmox VM: 4 GiB, ballooning off (`MemTotal` 3852 MiB), 4 vCPUs, no swap. Being a VM, real NICs and their drivers aren't in these figures. The reference box has 3.9 GB.
- Alpine 3.24 with `linux-lts` 6.18.60, ZFS 2.4.4.
- Root is on ext4, with a ZFS pool on a second disk (`ashift=12`, `compression=lz4`, `atime=off`, `xattr=sa`). So the ARC is real, but the daemons' own binaries don't come from ZFS, which a real ZFS root would also cache.
- The ARC is filled by reading 5 GiB of incompressible files and 100,000 small files, after an export and import so they're real misses. That's more metadata than a firewall root has.
- Routes, sets and flows use only `10.0.0.0/8`, `198.51.100.0/24`, `203.0.113.0/24` and `2001:db8::/32`, with private ASNs.

```sh
# On the VM, in /root/mem, with memtool built beside the scripts
sh setup.sh          # once
sh 01-arc.sh         # straight after a reboot
sh 06-bird-suite.sh  # detached: BIRD versions under the same load
sh 05-worst.sh 512 3.4.0-abuild 262144 spec  # after a reboot. /opt/bird-<version>/sbin holds the build
sh bird-import-test.sh /opt/bird-3.4.0-abuild
sh 07-bird-stop.sh /opt/bird-3.4.0-abuild
sh 09-dynamic-bgp.sh valgrind /opt/bird-3.4.0-R0 control  # or parent. Needs valgrind, and a build with symbols
sh 09-dynamic-bgp.sh hammer /opt/bird-3.4.0-R0 300
```

**Limits to these figures:**

- Routes are synthetic. The real table's spread of AS paths and communities decides much of BIRD's memory, and that's assumed here. Prefix shape affects the kernel's figure too.
- The feeder and concentrator stay running as test kit, at about 65 MiB, and count against the machine.
- `MemAvailable` is read every 0.5 s, so peaks between samples are missed. `VmHWM` covers each process.

## Layer 1: base OS and the ARC

Single run. `MemAvailable` is what the kernel reports, and it **doesn't count the ARC as available**, even though the ARC gives memory back under pressure.

| State | MemAvailable, MiB | Slab, MiB | ARC, MiB | ARC cap, MiB |
|---|---:|---:|---:|---:|
| OS only, no ZFS module | 3608 | 36 | 0 | - |
| ZFS module loaded | 3543 | 39 | 0 | 2828 |
| Pool imported, cold | 3527 | 46 | 16 | 2828 |
| Cap 512 MiB, full | 3055 | 267 | 493 | 512 |
| Cap 512 MiB, read again | 3042 | 245 | 515 | 512 |
| Cap 1 GiB, full | 2535 | 454 | 1036 | 1024 |
| Cap 1 GiB, read again | 2549 | 454 | 1024 | 1024 |
| Kernel default cap, full | 707 | 460 | 2844 | 2828 |
| Kernel default cap, read again | 740 | 460 | 2828 | 2828 |

The default cap is 2828 MiB on this machine, which leaves about 700 MiB by the kernel's count with nothing else running. Each cap held to within 26 MiB during reads. The slab here includes reclaimable inode and dentry caches from walking 100,000 files.

## Building BIRD

The decision is to build 3.4.0 from Alpine's edge recipe `community/bird`, on Alpine 3.24 (D-78). Upstream's newest tags at the time were 3.4.0, 3.3.3, 3.2.4, 2.20.0 and 2.19.3. Alpine 3.24 packages 3.2.4.

| Build of 3.4.0, with fortify on unless it says | First route | Tested by |
|---|---|---|
| **The recipe through `abuild`: `-Os -fstack-clash-protection -Wformat -Werror=format-security -fno-plt`, no LTO** | **Fine** | Import test, and the worst case |
| Alpine's edge package, unpacked on 3.24 | Fine | Import test, and 2 full peers |
| `-O2`, no LTO | Fine | Import test |
| Upstream's default, `-O2 -flto` | **Illegal instruction**, 4 of 4, and 2 of 2 on 3.2.4 | Small table |
| `-Os -flto` | **Dead before any route showed** | Import test |
| `-O2 -flto`, fortify off | Fine | The rows marked 3.4.0 and 3.2.4 below |

**So it's LTO, not fortify alone or the optimisation level.** BIRD's `configure` only adds `-O2 -flto` when `CFLAGS` is unset, and `abuild` sets it. With LTO the compiler inlines `rt_exporter_push()` into `rte_announce_to()`, which lets `fortify-headers` see the size of the source object.

**What it catches is real.** From the source: `lfjour_init()` rounds `item_size` up, from 40 to 48 bytes here. `rt_exporter_push()` then copies `item_size - 8`, so 40 bytes, from a local variable with 32 bytes left. The disassembly has that check, `cmp $0x20` going to `ud2`. So every route import reads 8 bytes past a stack object, and copies them into padding that nothing was seen to read. Without LTO the check can't see this, so **the recipe's build doesn't crash, and still does it quietly.** Upstream's current branch has the same line. No way to get those bytes back out was found, but that wasn't audited.

**The recipe's build keeps fortify.** Its binary has 295 `ud2` traps against 29 with fortify off, and Alpine's edge package has the same 295. Its `make test` passes, in the recipe's `check()`.

**Its memory matches.** On the deciding row, 2 peers in the kernel with channel tables off, in MiB:

| Build | Settled RSS | Peak RSS | BIRD's total |
|---|---:|---:|---:|
| Recipe's 3.4.0, 2 runs | 709 | 939 | 645 MB |
| Alpine's edge 3.4.0 package, single run | 710 | 939 | 645 MB |
| `-O2 -flto`, fortify off, 3.4.0, 3 runs | 709 | 939 | 645 MB |
| Alpine's 3.24 package, 3.2.4, single run | 723 | 952 | 658 MB |

### Alpine's patches

The edge recipe carries two, and neither changes the daemon. So Alpine carries no security fix for it.

| Patch | What it does | Can a peer reach it? |
|---|---|---|
| `fix-stack-overflow-in-bt_fmt_bytestr.patch` | Fixes a buffer too small by half in a test's formatter, in `lib/strtoul_test.c` | **No.** It's only in the unit tests. `lib/Makefile` has that file only under `tests_src`, and `nm` on the debug symbols finds no `bt_fmt_bytestr` in `bird`, `birdc` or `birdcl`, in Alpine's edge package, and none in the recipe's `bird` |
| `disable-test.patch` | Takes `hash_test.c` out of `make test` | No. Why they turned it off wasn't looked into |

**On `bt_fmt_bytestr`:** it came in with `3567ebc0` (2026-10-07), which added that test file, so 3.4.0 is the first tag with it. `v3.3.3` and `v3.2.4` don't have the file. Upstream's fix is `b818218f` (2026-10-13) on `thread-next`, the day after the 3.4.0 tag, so the 3.4.0 tarball doesn't have it, and no newer tag exists yet. It matters only to `make test`.

### Without libssh

`--disable-libssh` works, in the same recipe with `libssh-dev` removed. The daemon then links only musl, rather than `libssh`, `libcrypto` and `libz`. What's lost is RPKI over SSH, which the design doesn't use.

| | Saved |
|---|---|
| `bird` binary | 4 KiB, from 1,422,808 to 1,418,552 bytes |
| Package out of the image | `libssh`, 447 KiB, a dependency that's only there for this |
| Kept anyway | `libcrypto3` 5.1 MiB and `zlib` 105 KiB, as OpenSSH and others use them. `readline` and `libncursesw`, for `birdc`, and `nftables` also uses `readline` |

### BIRD 3.4.0 can crash as it stops

`bird[...]: segfault ... in bird[82766...]`. The debug symbols put that at `bgp_listen_free`, `proto/bgp/bgp.c:416`, reading `req->p->p.loop`, and a comment there says it can be called on final protocol shutdown.

| Case | 3.4.0 | 3.2.4, Alpine's package | 2.20.0 |
|---|---|---:|---:|
| Import test, which ends in a stop | **Crashed every time: the recipe's, Alpine's edge package, `-O2` without LTO, and without libssh** | No crash | Not run |
| Full tables, peer flapped, then stopped | **Recipe's: 2 of 2. Alpine's edge package: 1 of 1. `-O2 -flto` with fortify off: about 1 in 10** | No crash, single run | No crash |
| Plain stop, by command or signal | 0 of 18 | 0 of 18 | 0 of 10 |
| Stop after one flap or one reconfigure | 0 of 16 | 0 of 16 | Not run |
| Stop after adding and removing a peer | **At least 1 of 3** | 0 of 1 counted | Not counted |
| Adding and removing a peer while it keeps running | No crash, 13 rounds | No crash, 13 rounds | No crash, 5 rounds |

It was only ever seen as the process stopped, and always at that one address on the recipe's build. The cause turned out to be [a use after free](#segfault-in-bgp_listen_free-a-real-fix), which is also there on a running daemon. [A reconfigure has since crashed one](#can-a-peer-trigger-it-through-dynamic-bgp). No crash was seen from anything a peer did. The crash comes after BIRD has taken its routes out of the kernel: the import test reads that, and it passed in the runs that crashed.

### What M11's image build needs

- **Source:** `https://bird.nic.cz/download/bird-3.4.0.tar.gz`, sha512 beginning `38e0e452ebf725e1`, in the recipe's `sha512sums` and matching the file fetched here.
- **Recipe:** Alpine's edge `community/bird` `APKBUILD`, with its two patches, through `abuild`, on the image's Alpine release. It built on 3.24 with `abuild -F -r`, and `abuild`'s default flags as in the table above.
- **Change to the recipe:** `--disable-libssh` for `--enable-libssh`, and no `libssh-dev`. The rest stays, including `check()`.
- **Patches:** ours in [image/patches/bird/](../../../image/patches/README.md), after the recipe's two.
- Without our over-read patch, **never** build with `CFLAGS` unset: that turns on LTO, and the result crashes on its first route. With it, that build works too.
- **Test:** [bird-import-test.sh](bird-import-test.sh) on what was built. It runs in namespaces, and needs `memtool`. It checks each family's routes in BIRD, in the kernel and on a far peer, named prefixes from the feeder's own list, one that was never sent, every route printed, a reconfigure, a flap, a stop, and that the kernel logged no crash.

The test can fail: a plain build fails at its first check, and it fails on every 3.4.0 build so far at the last one, for the crash above. On the recipe's build with [our patches](#our-patches-for-340), it passes outright.

## Layer 4: BIRD, alone with a full 512 MiB ARC

The versions here are `-O2 -flto` builds with fortify off, from before the recipe was chosen. The recipe's build gave the same figures on the deciding row, [above](#building-bird). Each row is one version under the same load, IPv4 and IPv6 together: 1,000,000 IPv4 and 230,000 IPv6 routes per peer. Each count is read back from BIRD and, with export on, from the kernel, and spot-checked against the feeder's list. No row failed its checks.

**The feeder isn't the BIRD the plan asked for, and here's why.** A second BIRD holding the table in the same VM costs 321 MiB (measured, `bgpfeed` below costs a few MiB), and every route it sends shares one attribute set. So the main figures use `memtool bgpfeed`, which generates the table as it sends it, with about 400,000 distinct attribute sets per peer. It's the larger result, and a real second BIRD is the cross-check below.

"Settled" is 30 s after convergence. "Peak" is `VmHWM`, the highest it reached during loading and one full peer flap. The FIB rows have routes in kernel table 100.

| BIRD | Peers | In the FIB | Settled RSS, MiB | Peak RSS, MiB | BIRD's own total | Kernel slab added, MiB | Lowest MemAvailable, MiB | Converged, s |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| 2.20.0 | 1, default route only | yes | 1 | 1 | 129 kB | 0 | 2997 | 5 |
| 3.4.0 | 1, default route only | yes | 4 | 4 | 382 kB | 0 | 2994 | 5 |
| 2.20.0 | 1 | no | 263 | 263 | 217 MB | 0 | 2693 | 7 |
| 3.4.0 | 1 | no | 441 | 558 | 383 MB | 0 | 2464 | 9 |
| 3.2.4 | 1 | no | 442 | 559 | 384 MB | 0 | 2427 | 7 |
| 2.20.0 | 1 | yes | 263 | 264 | 217 MB | 275 | 2385 | 18 |
| 3.4.0 | 1 | yes | 439 | 556 | 383 MB | 275 | 2099 | 18 |
| 3.2.4 | 1 | yes | 439 | 557 | 385 MB | 274 | 2057 | 16 |
| 2.20.0 | 2 | no | 478 | 478 | 389 MB | 0 | 2434 | 9 |
| 3.4.0 | 2 | no | 741 | 942 | 642 MB | 0 | 2020 | 11 |
| 3.2.4 | 2 | no | 753 | 954 | 656 MB | 0 | 1994 | 11 |
| 2.20.0 | 2 | yes, 3 runs | 479 | 479 | 390 MB | 272 to 275 | 2099 to 2112 | 24 to 26 |
| 3.4.0 | 2 | yes, 3 runs | 709 | 939 | 645 MB | 275 to 276 | 1697 to 1718 | 22 to 24 |
| 3.2.4 | 2 | yes | 751 | 1009 | 657 MB | 276 | 1578 | 19 |

Single runs, except the two rows marked. The three runs agreed on RSS to within 1 MiB.

With the routing settings' channel defaults (`import-table`, `keep-filtered` and `export-table` all on):

| BIRD | Peers | Settled RSS, off | Settled RSS, on | Peak RSS, on |
|---|---:|---:|---:|---:|
| 2.20.0 | 1 | 263 | 387 | 387 |
| 3.4.0 | 1 | 439 | 439 | 638 |
| 2.20.0 | 2 | 479 | 725 | 726 |
| 3.4.0 | 2 | 709 | 709 | 939 |

More worker threads cost nothing visible: 3.4.0 with 4 workers on 2 peers settled at 711 MiB, peak 941 MiB, against 709 and 939 with 1. Convergence didn't improve either here, at 23 s against 22 to 24 s, with the feeder likely the limit.

BIRD's own figures for the row that decides it, 2 peers in the FIB with channel tables off, from `show memory`:

| | 2.20.0 | 3.4.0 |
|---|---:|---:|
| Routing tables | 177 MB | 252 MB |
| Route attributes | 212 MB | 389 MB |
| Total | 390 MB | 645 MB |

The channel tables were checked by reading them back at 10,000 routes: with `spec` the import table holds 10,000 routes on both versions, and with `off` both say there's no import table. So on BIRD 3 the import table really is there, and at full scale costs no more settled memory than having none. The flap peak is where it shows, in one row above. Why it costs nothing settled wasn't looked into.

**IPv4 and IPv6 apart**, each with one route of the other family, on one peer, in the FIB, single runs:

| | Settled RSS, MiB | Peak RSS, MiB | Kernel slab added, MiB | Slab per route |
|---|---:|---:|---:|---:|
| 2.20.0, 1,000,000 IPv4 | 211 | 212 | 113 | 118 B |
| 3.4.0, 1,000,000 IPv4 | 356 | 478 | 113 | 118 B |
| 2.20.0, 230,000 IPv6 | 54 | 54 | 161 | 734 B |
| 3.4.0, 230,000 IPv6 | 118 | 132 | 161 | 734 B |

**A kernel IPv6 route costs about 6 times what an IPv4 route does,** so the IPv6 table is 59% of the FIB's slab with 19% of its routes.

**Cross-check with a real second BIRD** as the feeder, one peer, in the FIB, single runs. Every route shares one attribute set here, so this is the low end for attributes. The kernel's figure doesn't depend on attributes, and it agrees:

| BIRD under test | Settled RSS, MiB | Peak RSS, MiB | Kernel slab added, MiB | The feeder's own RSS, MiB |
|---|---:|---:|---:|---:|
| 2.20.0 | 125 | 125 | 274 | 321 |
| 3.4.0 | 235 | 418 | 275 | not read |

So attribute diversity is about half of BIRD's memory, and real tables' diversity isn't known here. About 400,000 sets per 1,000,000 routes is an assumption.

## Layer 2: rules and aliases

5,000 rules with counters in 20 chains, then 400,000 interval elements in an IPv4 set, then 400,000 in an IPv6 set. Read back from the kernel by counting. A set member is dropped by its set on both families, and a non-member reaches conntrack on both. These are five runs that agree to within 1 MiB, as part of the worst case.

| Step | Kernel slab added, MiB | vmalloc added, MiB | Time, s | Peak RSS of `nft`, MiB |
|---|---:|---:|---:|---:|
| 5,000 rules | 34 | 1 | under 1 | 28 |
| 400,000 IPv4 elements | 49 | 8 | 3 | 264 |
| 400,000 IPv6 elements | 48 | 8 | 9 | 661 |
| Replace both sets whole, in one transaction | 0 after | 0 after | 7 | 559 |
| `nft list ruleset` | | | | 674 |

**The kernel's cost is small, and matches spike 06:** 57 MiB for 400,000 entries is 150 B each, and IPv6 costs the same. **The `nft` program's cost is not small: over 550 MiB, for a few seconds, to replace these sets or to read them back.** It's about the same size as the whole ARC. Not measured: whether a Go client talking netlink directly would cost less, which the [alias speed](../alias-speed/) work should answer.

## Layer 3: conntrack

Entries come from real packets through the firewall in layer 2: half TCP and half UDP, 70% IPv4 with source NAT and 30% IPv6, with accounting on. Counted back by family with `conntrack -L`, and the NAT is seen on the IPv4 entries. None has a reply, which doesn't change an entry's size.

The kernel's default on this RAM is 65,536 for both `nf_conntrack_max` and buckets.

| Entries, with `nf_conntrack_max` and buckets set to match | Kernel slab added, MiB | Per entry | Peak RSS of `conntrack -L` |
|---:|---:|---:|---:|
| 65,536, the kernel's default | 26 | 416 B | under 1 MiB |
| 100,000 | 40 | 419 B | under 1 MiB |
| 262,144 | 105 | 420 B | under 1 MiB |
| 524,288 | 212 | 424 B | under 1 MiB |
| 1,048,576 | 416 | 416 B | under 1 MiB |

Timestamps are on in that table, in a single run. With them off, 262,144 entries cost 103 MiB in slab rather than 104 to 105. The figure is slab only: `MemAvailable` fell by 450 to 580 B per entry, which includes other small movements.

At the limit, 50,000 more flows made 50,002 early drops and the count stayed at the limit. **A full table of unreplied entries logs nothing:** it replaces entries rather than refusing, so "table full" isn't a reliable sign of a full table. The kernel's `early_drop` counter is.

## Layer 5: other daemons

All were running together on the worst case machine, with their real work done where there was any. RSS, IPv4 and IPv6 where a daemon has both. One reading per run, from five runs that agree.

| Daemon | State | RSS, MiB | Checked by |
|---|---|---:|---|
| pppd | PPPoE up to a concentrator, IPv4 and IPv6 | 1.7 | `ppp0` holds both address types |
| unbound | Caches full at the spec's 4/8/4/1 MiB | 23 | `mem.cache.rrset` read at 9.4 MB, from 8 MiB configured |
| dnsmasq | DHCP only, both families, 100 leases | 1.0 | Started, not exercised by a client |
| radvd | One prefix | under 1 | Started, not exercised by a client |
| chronyd | NTS with one real server | 3.4 (peak 6.3) | |
| dhcpcd | Both families, no server answering | 1.0 | Waiting, not bound |
| WireGuard | 1 device, 5 peers, 1 live, IPv6 outside, both inside | kernel, under 1 slab | A handshake, and pings on both families |
| keepalived | VRRP only, an IPv4 and an IPv6 instance, parent and child | 1.6 + 1.4 | Started, not exercised by a peer |
| conntrackd, active | FTFW, 262,144 entries | **165** | Internal cache read at 262,139 |
| conntrackd, standby | The same, as seen on the other box | **148** | External cache read at 258,230 to 262,139 |
| crun | One container with a 256 MiB limit, a program holding 200 MiB | none resident, 205 in the cgroup | `crun list`, `memory.current`, `memory.max` |
| CAKE | 2 qdiscs, 100M and 890M | kernel, 2.4 slab idle | Limits read at 5 MB and 15 MB. 1.1 MB in use at about 850 Mb/s |
| snmpd | Agent with no config | 5.5 | Started only |
| sshd | Listener and one session | 3.8 + 10 | |
| Control plane | **A placeholder of 100 MiB, which is an assumption** | 106 | Not the real program |
| Connection log, API, UI | **Not measured** | | Part of the control plane, so inside that assumption |
| Container manager and shim | **Not measured** | | Not built yet |

**Found by running it:**

- **conntrackd aborts on entries with timestamps.** `Assertion failed: copy_attr_array[i] (api.c: nfct_copy: 1321)`, in `libnetfilter_conntrack`, called from `cache_update`, with `nf_conntrack_timestamp=1`, which the spec has as the default. It died within seconds on both runs with timestamps, with accounting on or off, and lived 70 s with them off, keeping 40,006 entries. In daemon mode it **dies silently**: its log says nothing, and it isn't an OOM kill. So the HA figures here are with timestamps off.
- **Alpine's `crun-static` package holds only `libcrun.a`,** not a `crun` binary. The `crun` package has it, and that's what ran here.
- **A runtime `zfs_arc_max` lower than the ARC's size doesn't shrink it** until something else does. It sat at 2756 MiB under a 512 MiB cap for hours on an idle machine. It doesn't matter on the appliance, since the cap is set at boot, but a live-settable cap needs an eviction after it.

## The worst case

All of it on one machine, then pressure until something dies: 5,000 rules, 400,000 IPv4 and 400,000 IPv6 alias entries, 262,144 conntrack entries, 2 full BGP peers with every route in the kernel and the channel defaults on, every daemon above including HA and a container holding 200 MiB, and a 100 MiB placeholder for the control plane. Counted again before the pressure: 2,000,000 and 460,000 routes in BIRD, 1,000,000 and 230,000 in the kernel, 400,000 in each set, and 262,143 conntrack entries.

**Timestamps are off in these runs,** because conntrackd aborted with them on, before [our patch](#conntrackds-abort-a-real-fix-in-libnetfilter_conntrack). They add 16 B or less per entry, at most 4 MiB here.

Building it up, on the recipe's build, with a 512 MiB ARC, single run:

| Layer added | MemAvailable, MiB | Anon, MiB | Slab, MiB | ARC, MiB |
|---|---:|---:|---:|---:|
| Start, pool imported | 3504 | 1 | 45 | 4 |
| Rules and aliases | 3381 | 4 | 185 | 4 |
| Conntrack, 262,144 | 3299 | 3 | 283 | 4 |
| 2 full BGP peers, in the kernel | 2157 | 771 | 564 | 4 |
| All other daemons, HA, container, placeholder | 1653 | 1267 | 572 | 4 |
| ARC filled | **1095** | 1267 | 793 | 493 |
| A 400,000-entry replacement in both sets, during a peer flap | lowest **371** | | | 493 |
| Traffic: IPv4 and IPv6, 425 and 420 Mb/s, through it all | 1190 (lowest 1023) | 1259 | 578 | 515 |

The traffic row came after the pressure below, on the same machine, when half the conntrack entries had timed out. A first attempt, during the run, was held at 95 Mb/s by the 100 Mb/s CAKE and got nothing on IPv6, as the far end had no route back. Neither says anything about memory, and the scripts are fixed.

**What's left, and how each cap behaves under pressure.** The pressure is a program growing at 64 MiB/s until the kernel kills it, while the ARC is read in a loop, so the ARC is being pushed both ways. Each is a single run:

| ARC cap | BIRD | MemAvailable, full | Lowest during the replacement and flap | ARC during that | Program reached, MiB | ARC at its lowest | Killed |
|---:|---|---:|---:|---:|---:|---:|---|
| **512 MiB** | **3.4.0, recipe** | **1095** | **371** | **493** | **1680** | **113** | **Only the program** |
| 512 MiB | 3.4.0, fortify off | 1091 | 338 | 494 | 1648 | 124 | Only the program |
| 512 MiB | 2.20.0, fortify off | 1108 | 429 | 491 | 1616 | 120 | Only the program |
| 1 GiB | 3.4.0, fortify off | 498 | 312 | 540 | 1696 | 120 | Only the program |
| Kernel default, 2828 MiB | 3.4.0, fortify off | 338 | 341 | 560 | 1696 | 121 | Only the program |

Every daemon was alive afterwards, in every run, read by name.

**So the ARC gives way as it should, and at this pace the cap isn't what keeps the box alive.** Even uncapped, nothing else died: the ARC only reached 1328 of 2828 MiB, and it let go of memory as the replacement and the program needed it. What the cap buys is a higher floor when something's sudden: 1095 MiB against 338 MiB by the kernel's count. A faster burst than these wasn't tried, and neither was a real ZFS root. Note that `MemAvailable` leaves out the ARC, so a status page showing it would look worse than the machine is.

**About 1.6 GiB is left over.** The program reached 1680 MiB. Two things move that, which roughly cancel: test kit in the machine costs about 65 MiB that an appliance won't spend, and about 131,000 TCP entries with no reply timed out at about 5 minutes, before the pressure, giving back about 54 MiB that a really full table wouldn't. Not checked at the moment of each run: those timed out in the run where it was read, and the timing was the same in the others.

### Per process, on that run

From the settled state with the ARC full, in MiB: `bird` 710 (peak 940), `conntrackd` 165, placeholder 106, container 205 by its cgroup, `unbound` 23, `snmpd` 5.4, `chronyd` 3.4, `keepalived` 3.0, `pppd` 1.7, `dnsmasq` 1, `dhcpcd` 1. Test kit: 4 feeders about 50, concentrator 13.

Kernel: 793 MiB of slab, of which 275 is the FIB and 104 conntrack, with the rest mostly set elements, rules, and ARC-related caches. That's 645 MiB `SUnreclaim`.

### A home user

With only a default route on each family, BIRD adds 4 MiB RSS and nothing visible in slab. So the same machine without full tables has about 1 GiB more: about 705 MiB of BIRD's settled RSS, and about 300 MiB in the kernel's FIB, and more at peak. That's from subtracting these figures, not from a separate run.

## What this changes

| File | Setting | Change |
|---|---|---|
| `docs/spec/08-os-platform.md`, target hardware | RAM | 4 GB holds the full feature set at once, with about 1.6 GiB spare. Say so, in place of the sentence that it's an M0 test. 8 GB stays recommended for more than this: more than 2 full tables, more container memory than the spare, or a real control plane that's much over 100 MiB |
| `docs/spec/08-os-platform.md`, ARC cap | `zfs_arc_max` | No change: RAM / 8, between 256 MiB and 1 GiB. Measured to work |
| `docs/spec/settings/firewall.md`, `/firewall/conntrack` | `max-entries` | State the rule: 262,144 at 4 GB, which is about 104 MiB of kernel memory, 416 B per entry. The kernel's own default here is only 65,536 |
| `docs/spec/settings/firewall.md`, `/firewall/conntrack` | `buckets` range | 1,048,576 was accepted and worked, so the 262,144 upper limit isn't the kernel's |
| `docs/spec/settings/firewall.md`, `/firewall/conntrack` | `timestamp`, with `docs/spec/settings/ha.md` | **`timestamp=yes` and HA only work together with [our library patch](#conntrackds-abort-a-real-fix-in-libnetfilter_conntrack).** So the image needs it. Without it conntrackd aborts silently, so the supervisor should report conntrackd exiting either way. After a failover, `age`, bytes and packets start again from the commit, as none of them travel. That also needs W-FW-22 |
| `docs/spec/settings/firewall.md`, `/firewall/conntrack` | The near-limit warning | Base it on `early_drop`. A table full of unreplied entries logs nothing |
| `docs/spec/settings/ha.md` | A budget | conntrackd costs 165 MiB on the active box and 148 MiB on the standby, at 262,144 entries. About 660 B per entry |
| `docs/spec/settings/containers.md` | `total-memory-max`, default 50% of RAM | That's about 1.9 GiB on this box, which is more than the 1.6 GiB spare with a full table. Warn when it's more than the memory left by what's configured |
| `docs/spec/settings/containers.md`, `docs/spec/08-os-platform.md` | `crun-static` | The package is only `libcrun.a`. A binary comes from `crun`, which needs its own dependency check, or from building it. The size and dependency claims need redoing |
| `docs/spec/settings/routing.md`, BGP instance backend | Version | 3.4.0, as D-78 says |
| `docs/spec/settings/routing.md` | `threads` | 3.4.0's documents call the global `threads` deprecated, in favour of `thread group` |
| `docs/spec/settings/routing.md` | The `import-table` memory warning | On BIRD 3 it costs nothing settled, and about 80 MiB at peak on one full peer, so the estimate should say so. BIRD 2's figure, about 124 MiB per full peer, doesn't apply |
| `docs/spec/08-os-platform.md`, `docs/spec/settings/routing.md` | Kernel IPv6 routes | Budget 734 B per IPv6 route and 118 B per IPv4 route |
| The control plane's design | `nft` | Don't run the `nft` program over large sets. 559 MiB to replace them, and 674 MiB to read them back, is a third of what's left. Use netlink directly, and check its cost in the alias speed work |

## BIRD's repository on 2026-11-05

Read from upstream's git, at `thread-next` (the BIRD 3 line) and `master`. Nothing here was built or run.

**Neither bug from this spike has a fix on any branch.** No commit since 3.4.0 touches `bgp_listen_free()`, `bgp_listen_unregister()` or the `item_size` copy in `rt_exporter_push()`, and `nest/rt-export.c` is unchanged on `thread-next`. Whether the crash still happens on `thread-next` hasn't been tried. conntrackd isn't in this repository.

**Fixes that 3.4.0 doesn't have,** so the image build should take them, from a patch release if there is one by M11:

| Commit | Where | What | Reachable by |
|---|---|---:|---|
| `40e011d04` | `master` only, 2026-11-04 | A NOTIFICATION's data could point at the stack, when an OPEN has a bad version or ASN. 3.4.0, 3.2.4 and `thread-next` all have the old code | A BGP peer, or whatever the listener accepts a connection from. How much it could disclose wasn't looked into |
| `c5f368437` | `master` only, 2026-11-04 | The hostname capability is never freed, including when an OPEN repeats it | A BGP peer, by reconnecting, going by the commit message |
| `7cf75587b` | `thread-next` and `master`, 2026-10-13 | Flowspec validation on IPv6 ignored a required check | Routes from a peer, with flowspec on |
| `c341848eb`, `ca89e524d` | `thread-next` and `master`, 2026-10-14 | RPKI: ASPA messages with an odd length, and a log buffer used uninitialised | An RPKI server |

The first two are tagged for a patch release, and several say they came from an outside report, so more may follow. `thread-next` had no merge of them when this was read.

**Worth telling upstream, if the owner wants to:** the 8-byte over-read in `rt_exporter_push()`, the crash in `bgp_listen_free()`, and conntrackd's abort. None has been reported.

## Not measured

- The real control plane, connection log, web UI and container manager. Only a 100 MiB placeholder stands for them.
- A real BGP table, and any filters on one. About 400,000 attribute sets per 1,000,000 routes is an assumption, and diversity is about half of BIRD's memory.
- A real ZFS root. Root here is ext4.
- `nft` on large sets at any burst faster than these runs, and any netlink client's cost.
- Faster memory bursts than 64 MiB/s, and repeated peer flaps.
- Several containers, or a container with real work.
- Clients for dnsmasq, radvd or DHCPv6, a real keepalived failover, and BFD, OSPF or BMP.
- Why an import table costs BIRD 3 nothing settled.
- The real hardware: 3.9 GB, `igb` buffers and queues. Each NIC queue's ring buffers are outside these figures.

## BIRD 3.3.3, against the two 3.4.0 bugs

**Both bugs are in 3.3.3.** Built from upstream's `bird-3.3.3.tar.gz`, sha512 beginning `6e66f3bd095adb31`, on Alpine 3.24 with GCC 15.2 and fortify on in both builds.

| Build | Flags, as `configure` reported them | Other options |
|---|---|---|
| A | `CFLAGS` unset: `-g -O2 -pthread -fno-strict-aliasing -fno-strict-overflow -flto ...`, `LDFLAGS` `-pthread -flto=jobserver -g` | `--disable-libssh`, like the 3.4.0 builds that crashed on the first route |
| B | `-Os -fstack-clash-protection -Wformat -Werror=format-security -fno-plt -g -pthread -fno-strict-aliasing -fno-strict-overflow`, `LDFLAGS` `-Wl,--as-needed,-O1,--sort-common -pthread`, no LTO | `--enable-libssh`, like the 3.4.0 recipe build the stop figures came from. No patches: neither of Alpine's touches the daemon, and 3.3.3 has no `lib/strtoul_test.c` |

The `-g` in B is what `abuild` adds for the 3.4.0 recipe, and its `LDFLAGS` are `abuild`'s default.

### First route crash

**Yes, on 3.3.3, by the same path. Build A crashed on 4 of 4 tries,** the same as 3.4.0: 3 by the import load on the small table (10,000 IPv4 and 2,000 IPv6 routes), and 1 under gdb. Each was `trap invalid opcode`, at offset `158c6`.

- gdb stops in `rte_announce_to` at `nest/rt-table.c:2054`, on the `rt_exporter_push(e, &rpe.it)` call, at `ud2` in `rte_announce_to.lto_priv.0.cold`.
- Read at that moment: `e->journal.item_size` is 48, `sizeof(struct rt_pending_export)` is 40.
- The source has the same lines: `lfjour_init()` rounds up in `lib/lockfree.c:621`, and `nest/rt-export.c:487` copies `item_size - OFFSETOF(struct rt_export_item, data)`.
- The disassembly has the same check, `cmp $0x20,%rdx` then `ja` to the `ud2`.

**Build B reads past the stack variable too.** At a breakpoint on `rt_exporter_push`, read at runtime: `item_size` 48, `sizeof` 40, and `uit` is on the stack, 8 bytes above the stack pointer. Its code loads `item_size`, subtracts 8, checks only for overlap, then does `rep movsb` from `uit + 8`. So it copies 40 bytes with 32 left, with no size check, and without LTO fortify can't add one.

### Segfault on stop

**Yes, on 3.3.3, at the same line.** Every crash on build B is at offset `942da`, which `addr2line` puts at `bgp_listen_free`, `proto/bgp/bgp.c:416`. It's the same source line as 3.4.0, reading `req->p->p.loop`, in a function with the same text.

| Case, on IPv4 and IPv6 | 3.4.0, recipe | 3.3.3, build B |
|---|---:|---:|
| Import test, which ends in a stop | **3 of 3** | **3 of 3** |
| Full tables, 2 peers, flap, stop | **2 of 2** | **2 of 2** |
| Plain stop, by command and by signal | 0 of 18 | 0 of 18 |
| Stop after one flap or one reconfigure | 0 of 16 | 0 of 16 |
| Stop after adding and removing a peer | **1 of 1 counted, and 2 more not counted** | **3 of 3** |
| Adding and removing a peer while it keeps running | No crash, 13 rounds | No crash, 13 rounds |

The 3.3.3 runs flap both families in the stop test. On 3.4.0, 8 of those stops flapped only IPv4, as the script was changed part way. In the import test on both versions, BIRD was the same process until the stop, and took its routes out of the kernel.

Build A wasn't stop-tested, because it dies on the first route, so it can't reach a stop with routes.

### When each first appeared

Read from upstream's tags:

| | Over-read | Segfault on stop |
|---|---|---|
| `v3.0.0`, `v3.1.0`, `v3.2.0`, `v3.2.4` | The `memcpy` and the rounding are there | No `bgp_listen_free` |
| `v3.3.0` to `v3.3.3` | There | **There** |
| `v3.4.0` | There | There |
| `thread-next`, `1dcf07ff` (2026-11-04) | **Still there** | **Still there** |

So the over-read is as old as 3.0, by the source. It was only run on 3.2.4, 3.3.3 and 3.4.0, and it crashed all three in a default build. The segfault arrived in 3.3.0, by the source. It was only run on 3.3.3 and 3.4.0, and 3.2.4 didn't crash.

## Our patches for 3.4.0

They're in [image/patches/](../../../image/patches/README.md). In each test the unpatched build ran first, in the same session, as the control. All the tests carry both IPv4 and IPv6 routes.

### Over-read in `rt_exporter_push()`: a real fix

`lfjour_init()` now keeps the item's size from before rounding, and `rt_exporter_push()` copies that. Fortify and LTO stay on.

| Build, all with fortify on | Import test |
|---|---|
| `CFLAGS` unset, so `-O2 -flto`, unpatched | **Dies on the first route, 2 of 2** |
| The same, with this patch | Routes arrive on both families, 1 of 1 |
| The same, with both patches | Passes outright, 1 of 1 |

**The disassembly shows why.** The size check is still there, unchanged: `cmp $0x20,%rdx`, going to `ud2`. Unpatched, the size comes from `0x10(%r13)`, which is `item_size`, so it's 48 - 8 = 40, and it traps. Patched, it comes from `0x18(%r13)`, the new field, so it's 40 - 8 = 32, and it passes. So fortify is still checking this copy, and the copy now fits.

**`make test`:**

| Build | Result |
|---|---|
| `-O2 -flto`, both patches, with the recipe's two patches too | **Passes, 31 tests** |
| `-O2 -flto`, both patches, without the recipe's two | Fails in `hash_test`, `t_spinhash_basic`. That's the test the recipe's `disable-test.patch` removes |
| `-O2 -flto`, unpatched | **Not shown to compare:** it didn't finish in 170 s, with 2 tests done |
| The recipe through `abuild`, both patches | Passes in `check()`, 31 tests |

So whether `hash_test` fails without our patches isn't known, and neither is why the unpatched build was so slow.

### conntrackd's abort: a real fix, in `libnetfilter_conntrack`

The assertion is in `libnetfilter_conntrack`, `src/conntrack/api.c`, and not conntrackd. Its `nfct_copy()` asserts that each attribute set on an object has a handler in `copy_attr_array`. `7e416f3` (2025-01-09) added `ATTR_TIMESTAMP_EVENT` to the parser and getters, but not to that array, and 1.1.1 is the first release with it. Upstream's git still has the gap, at `a88a640` (2026-06-10), and Alpine's 3.24 and edge recipes carry 1.1.1 with no patches. So the patch is ours: a handler and an array entry.

Two conntrackd in namespaces, with `nf_conntrack_timestamp=1` on both sides, the sync link on IPv4, reading the far kernel's table after a commit. 3524 IPv4 and 1482 IPv6 entries on the near side, 2,000 of the flows made before conntrackd started and sent by a bulk send, plus an open TCP connection of each family:

| Library | conntrackd A | IPv4 in the far kernel | IPv6 in the far kernel | The open connections, by their ports |
|---|---|---:|---:|---|
| System's 1.1.1, unpatched, 3 runs | **Died in about 1 s** | 2 at most | 0 | Not there |
| System's 1.1.1, timestamps **off**, 1 run | Up | 3524 | 1482 | Both there |
| Patched, timestamps on, 2 runs | **Up** | **3524** | **1482** | **Both there** |

**Timestamps don't travel, and neither do counters.** On the same connection the near side reads `delta-time=26` and `packets=375`, and the far side `delta-time=2` and `packets=0`. So after a failover, `age` starts again from the commit, and bytes and packets from zero. conntrack-tools' `build.c` and `parse.c` have no mention of timestamps. That's how conntrackd works, not this bug.

The library was built with its recipe through `abuild`, and `options="!check"`. `test_api` and `test_connlabel` pass, and `test_filter` waited forever for conntrack events here, as root, so it wasn't run to the end. That's not been compared with an unpatched build.

### Segfault in `bgp_listen_free()`: a real fix

**The cause, from the object lifetimes.** `bgp_init()` allocates `struct proto` first, and then the default listen request, both from the protocol's persistent pool. The request has to last while the protocol is disabled, to catch incoming connections, so nothing frees it until the pool goes. `proto_cleanup()` frees the pool with `birdloop_free()`, and `pool_free()` walks resources in allocation order, so the protocol structure goes first. Then `bgp_listen_free()` reads `req->p->p.loop`, and `bgp_listen_unregister()` reads `p->p.debug` and unlinks `req->pn` from `p->listen`, which is a write.

**So it's a use after free, with a write, on every BGP protocol's removal.** It only segfaults if the allocator has given the page back, which is why it's intermittent, and why the build's flags change how often it's seen.

**Valgrind shows it, and that it isn't only at a stop.** With recipe flags and 300 IPv4 and 100 IPv6 routes, on a running daemon, removing one peer by reconfigure, then a disabled peer, then stopping:

| | Unpatched | Patched |
|---|---:|---:|
| Invalid accesses in `bgp_listen_free`, at line 416 | 4 places | 0 |
| In `bgp_listen_unregister`, at line 398 | 1 place | 0 |
| **Writes,** in `rem_node`, called from there | **2 places** | 0 |
| All of them inside a freed block of 1,656 bytes, freed by `pool_free` from `proto_cleanup` | Yes | - |
| Seen by the time the first running peer was removed, with the daemon alive | **Yes, all of them** | None |

**So on a running daemon, a commit that removes or replaces a BGP peer writes to freed memory.** This corrects what's above, which only saw the crash at a stop. A connection to a dynamic parent doesn't take this path, as [tested below](#can-a-peer-trigger-it-through-dynamic-bgp): a child stays after its peer closes.

**The fix.** BGP frees its requests in a new hook, `last_cleanup`, that `proto_cleanup()` calls while the protocol structure is still valid. No other protocol sets it. It's not a skipped free or a removed assert: the same `bgp_listen_free()` runs, earlier.

| Case, on IPv4 and IPv6, recipe build | Unpatched control | Patched |
|---|---:|---:|
| Import test, which ends in a stop | **1 of 1 crashed** | **0 of 4** |
| Recipe flags, this patch alone, import test | - | 0 of 1 |
| Full tables, 2 peers, flap, stop | **3 of 3 crashed** | **0 of 20** |
| Stop after adding and removing a peer | **5 of 5 crashed** | **0 of 20**, and 0 of 3 more |
| Plain stop, by command and by signal | Not repeated: 0 of 18 earlier | 0 of 18 |
| Stop after a flap or a reconfigure | Not repeated: 0 of 16 earlier | 0 of 16 |
| Adding and removing a peer while it keeps running | Not repeated: no crash in 13 rounds earlier | No crash, 13 rounds |

**`bird-import-test.sh` passes outright** on the patched recipe build, on both families.

**Memory didn't move.** On the two-peer row in the kernel, single run: 709 MiB settled and 939 MiB peak, against 709 and 939 unpatched. BIRD's own total is 644.6 MB on both.

### One-byte overflow in `socket_changed()`: a real fix

`socket_changed()` builds a text description of a loop's sockets, for debug dumps, in a buffer sized for them, and ends it with `buf.pos[0] = '\0'`. `buffer_print()` moves `pos` to `end` when text doesn't fit, so that write lands one byte past the block. When the loop's last socket goes, the size is 17, and `"%p "` needs 17 plus its terminator, so it doesn't fit. Valgrind's "block of size 65" is that 17 plus `struct mblock`, which gdb reads as 48.

The fix is the one line suggested, `.end = new_info + size - 1`. Read against both: `bvsnprintf` then stops within that, and `buffer_print` and `sk_dump_to_buffer` only use `pos` and `end`, so the terminator always has a place. A debug dump can lose one character. `thread-next` still has the old line, at `1dcf07ff`.

Valgrind, the same session on each, one after the other:

| Build, recipe flags | Invalid write at `io-loop.c:424` | All errors | Contexts |
|---|---:|---:|---:|
| Unpatched | **Yes** | 221 | 12 |
| This patch alone | **None** | 98 | 11 |

It's reached by `bgp_close_conn`, so a session closing reaches it, which a peer can do. Nothing was seen to go wrong from it: it's one zero byte, and what's next to the block wasn't looked into.

### A socket read after its rx hook closed it: a real fix (2026-11-25, A-3580)

`sockets_fire()` reads a socket while `sk_read()` returns 1, and tests `s->fast_rx` after each read. `sk_read()` returns 1 after the rx hook whatever the hook did, so a hook that closes its own socket leaves the loop reading `fast_rx` of freed memory. RPKI's hook does so on every session a cache refuses for its version (with `min version` above the cache's). It was found as a segfault in the network lab on `-r104`. The fix tests `s == loop->sock_active` after the read, as the loop does before it (`fix-socket-rx-closed-use-after-free.patch`).

[10-rpki-refused.sh](10-rpki-refused.sh): one BIRD under valgrind, two RPKI protocols with `min version 1` (one to an IPv4, one to an IPv6 address) against a cache that answers every query with an Error Report of version 0, for 15 s:

| Build | Queries refused, IPv4 / IPv6 | valgrind errors | Contexts |
|---|---:|---:|---:|
| `-r104` | 13,869 / 13,865 | **27,734**: `Invalid read of size 4` at `sockets_fire` (`io-loop.c:585`), "152 bytes inside a block of size 352 free'd" | 1 |
| `-r105` (the package) | 14,180 / 14,176 | **0** | 0 |

The refusal counts are the positive control: the path ran as often with the fix. Without valgrind the read crashes only when the allocator has given the page back, which is rare (the lab's `TestRPKICacheRefusesTheVersionOften` made about 12,000 refusals on `-r104` with no crash), so this is the check that fails on the unpatched build.

## Can a peer trigger it through dynamic BGP?

**Not by connecting and closing, in anything tried here. But a commit that removes a dynamic parent crashed a running BIRD.** Each dynamic parent is `neighbor range` with `dynamic name`, one on IPv4 and one on IPv6, with a real peer established as well.

**A child doesn't go when its peer does.** Read from `show protocols`, each step on both families:

| A host in the range does this | Child |
|---|---|
| A full session, 4 s, then closes | Appears, `Established`. **Stays**, in `start`, with its last error |
| The same again, same source | The same child, reused |
| Connects and closes at once, no BGP | **A new child appears**, and stays |
| Connects, says nothing for 1 s, closes | A new child, and stays |
| Sends bytes that aren't BGP | A new child, and stays |
| Sends an OPEN with a bad version | A new child, and stays |
| **A source outside the range** (the control) | **No child** |
| 30 s later | All still there |

So **no peer action seen here removes a child, so none reaches the free.** That agrees with the code as far as it was read: a child goes in a commit or a stop, and no path was found that removes it when its session ends.

**Valgrind, with the positive control in the same session.** Recipe flags, with 5 children on each family, then a reconfigure:

| | Unpatched | Our patch |
|---|---:|---:|
| `bgp_listen` errors after all the connections | **0** | 0 |
| Positive control: a reconfigure removes the ordinary peers | **10 lines in `bgp_listen`, in `proto_cleanup`** | 0 |
| In a second session: a reconfigure removes the parents, and so their children | **14 lines in `bgp_listen`, in `proto_cleanup`** | 0 |

So valgrind could see it in those sessions, and it didn't see it from the connections.

**Repeated, without valgrind,** on recipe flags: each of `open`, `tcp`, `silent`, `garbage` and `badopen` 300 times from one source, then 300 sessions across every source available, on each family. That's 3,600 connections per run.

| | Unpatched, 2 runs | Our patch, 1 run |
|---|---:|---:|
| Crashes during the connections | **0** | 0 |
| Children afterwards | 362 | 362 |
| RSS, start to end | 4.3 to 7.5 MiB | 4.4 to 7.6 MiB |
| **A reconfigure then removes the parents and children** | **BIRD crashed, 2 of 2, while running** | No crash, same process |
| Then stopped | Already gone | No crash |

**What that shows, and doesn't:**

- A remote host wasn't seen to reach the use after free. That's a negative result from these cases, with the source read to agree, and not a proof.
- **The crash on a running daemon is real, from a commit.** It's an operator's action, and it needs the children to be there, which a host in the range can create. Whether a peer can make it more likely, or do more than crash it, wasn't looked into.
- **Any host in the range gets a child from a plain TCP connect,** before any BGP. There's no limit seen: 300 sources gave 300 children, at about 9 KiB each here, and an IPv6 range has far more addresses than that. Each lasts until a reconfigure or a stop.

**Not tried:** a TCP MD5 or AO password on the parent, which might stop a plain connect spawning, a range of link-local addresses, multihop, hold timer expiry, a child disabled by CLI then cleared by a reconfigure, and more than 362 children.

**A bad OPEN also reads the stack.** On both builds, an OPEN with a bad version gets `Invalid read of size 1` in `bgp_create_notification`, on data 184 bytes below the stack pointer. That's the bug upstream's `40e011d04` fixes, which [isn't in our patches](#birds-repository-on-2026-11-05) and still has to be taken at M11. With a dynamic parent, any host in the range can reach it. What ends up in the NOTIFICATION it sends wasn't read.

## The build we'll ship

The recipe through `abuild`, on Alpine 3.24, with `--disable-libssh`, all three BIRD patches after the recipe's two. `check()` passes, 31 tests. Its `CFLAGS` are `-Os -fstack-clash-protection -Wformat -Werror=format-security -fno-plt -g -pthread -fno-strict-aliasing -fno-strict-overflow`, with no LTO. The daemon links only musl, is 1,418,552 bytes, and has 295 `ud2` traps, so fortify is on.

| Test, on IPv4 and IPv6 | Result |
|---|---|
| `bird-import-test.sh` | **All passed** |
| Plain stop, by command and signal | 0 of 18 crashed |
| Stop after a flap or a reconfigure | 0 of 16 crashed |
| Stop after adding and removing a peer | 0 of 3 crashed |
| Adding and removing a peer while running, 13 rounds | No crash |
| 2 peers in the kernel, settled RSS | **709 MiB**, against 709 before |
| The same, peak RSS | **938 MiB**, against 939 before |

Those memory figures are a single run. BIRD's own total is 644.6 MB, the same as before.

It also ran the [dynamic BGP](#can-a-peer-trigger-it-through-dynamic-bgp) tests. Repeated connections, 2 runs of 3,600 each: 0 crashes, and the reconfigure that removes 362 children and their parents didn't crash it, in either run. Valgrind, single session with a reconfigure removing ordinary peers: one error context, a read of 1 byte, on a stripped binary. That fits the bad OPEN stack read from upstream's `40e011d04`, which isn't in these patches, and it wasn't identified further on this binary.
