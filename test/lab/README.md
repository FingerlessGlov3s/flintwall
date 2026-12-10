# Lab machines

## The OS tests on a second node, through its API

The OS tests' box, builder and runner can live on a second Proxmox node that the tests reach only through its API, with `LAB_BACKEND=pve-api`. How they're made, what each operation becomes, and what stays on the old host is in [the OS tests' README](../os/README.md). In short: the box and the builder (default ids 902 and 912), both on test VLANs of their own, and a runner VM in the host's place, with a bridge per test VLAN named as the host's bridges are. The runner reaches the API directly, so the lab firewall must allow it to the API's port; `API_TUNNEL=1` is a fallback that carries the API from the machine running `run-all.sh`. The old host keeps the real box's serial port, the passed-through NIC and the NVMe disk below, which need `args:` or the host's hardware.

Test VMs on the lab's Proxmox host. Each sits on the lab's own NAT bridge for SSH, reached through the host, and on a private bridge of its own, with no uplink, for the test NICs. None is on a bridge that reaches another network, and none hands out DHCP or router advertisements. Addresses are the lab's `203.0.113.0/24`, which exists only behind the host.

## Lab layout (defaults, override with env vars)

The VM ids below are the maintainers' lab's, kept as defaults in the scripts. Another lab sets its own through the variables in the last column; the prose after the table says "the net VM", "the services box" and so on.

| VM | Default id | Set with |
|---|---|---|
| Net VMs (the suites' hosts) | 9101, 9102, 9103 | `VM=root@<address>` per run |
| Services box (a clone of the net VM, with extra disks) | 906 | the commands in its section |
| Net shards | 9111 to 9114 | `VMS="root@<a> root@<b> ..."` |
| Alpine template | 9100 | `TEMPLATE` |
| Test ISP (PPPoE and L2TP load) | 9121 | `VMID` (`make-isp-vm.sh`) |
| Routing-scale box and its route feed | 9122, 9123 | the harness's own variables |
| OS tests, set 1 (box, builder, runner) | 9130, 9131, 9132 | `VMID`, `BUILDER_VMID`, `RUNNER_VMID` |
| OS tests, set 2 | 9140, 9141, 9142 | `OS_SET=2`, or the same three |
| OS tests, second box of a pair | 9133 | `VMID_B` |


## The services box: M7's services

Made for the mDNS relay, SNMP, NTP and disk health, as a full clone of the lab's net VM (`qm clone <net-vm> <services-vm> --full`; the ids are the lab layout's defaults, 905 and 906), so it has the net VM's Alpine 3.24 with `linux-lts` 6.18.60 and the packages `test/net/README.md` lists.

| What | Value |
|---|---|
| Memory, cores | 4 GB, 4, as the net VM |
| net0 | virtio, `00:00:5e:00:53:0e`, on the lab NAT bridge, `203.0.113.66/24` by cloud-init. Started with the link down until cloud-init had set the new address, then checked free and up |
| net1 to net3 | virtio, e1000 and e1000e, `00:00:5e:00:53:0f` to `:03`, on `vmbr<services-vm>`, a bridge made for it at runtime, with no uplink and nothing else on it |
| Disks | The net VM's 16 GB disk, cloned, on virtio-scsi. A 2 GB SATA disk with serial `FW906SATA0`. A 2 GB emulated NVMe drive with serial `FW906NVME0`, given by `args: -drive file=/var/lib/vz/images/<services-vm>/nvme0.qcow2,if=none,id=nvm0,format=qcow2 -device nvme,drive=nvm0,serial=FW906NVME0,id=nvme0`, as Proxmox has no NVMe disk of its own |
| Added packages | `net-snmp`, `net-snmp-tools`, `chrony-nts`, `smartmontools`, `avahi`, `avahi-tools` (with `dbus`), `openssl`, `zfs`, `zfs-lts`, and for master's DNS and helper tests `unbound`, `ldns-tools`, `drill`, `vsftpd`, `tftp-hpa`, `curl`, `bind-tools`, `inetutils-ftp`, and for the certificate tests `pebble` (community, with `pebble-challtestsrv`) and `bind`, and for master's WAN tests `radvd` and `accel-ppp`, all added 2026-11-06. None of their services is started at boot |

The disk tests read these disks: the SATA one reads as `sat`, the NVMe one as `nvme` with QEMU's own health log, and the virtual SCSI one has no SMART and no serial. The readings in `internal/recon/disk/testdata` were recorded from them. QEMU's NVMe device takes `smart_critical_warning` from the host's monitor (`qm monitor <services-vm>`, then `qom-set nvme0 smart_critical_warning 2`), which no test inside the VM can do, so the critical warning tests serve a recorded reading changed instead.

Remove it all with: `qm destroy <services-vm>; rm -rf /var/lib/vz/images/<services-vm>; ip link del vmbr<services-vm>`. The bridge is runtime only, so a host reboot removes it, and the VM needs it made again before it starts.

Run the suite on it with:

```sh
VM=root@203.0.113.66 JUMP=root@<proxmox-host> sh test/lab/run-net-tests.sh -test.v
```

## The test ISP VM for PPPoE and L2TP load

Made for scaling round 2's PPPoE and L2TP paths ([section 13 on](../../docs/design/scaling.md)), on the second Proxmox node, by [make-isp-vm.sh](make-isp-vm.sh) through the node's API. The independent peer used for the PPP clients' interop checks is 1 vCPU and speed-capped, so it would measure itself: this VM is a Linux PPPoE and L2TP server with enough cores that it isn't what a run measures.

| What | Value |
|---|---|
| Made as | A linked clone of the lab's Alpine template (`TEMPLATE`), pool `flintwall` |
| Memory, cores | 8 GB, 6 vCPUs, `cpu=host` as the template |
| net0 | virtio on the management VLAN, a static address by cloud-init, the other lab VMs' SSH keys |
| net1 | virtio with 4 queues on a test VLAN of its own (2121), shared with the router VM's WAN NIC (its `net2`) for the runs, and nothing else |
| Packages | `accel-ppp` (1.14, an open source PPPoE and L2TP server), `iperf3`, `wireguard-tools`, `tcpdump`, `gcc`, `python3`, `conntrack-tools`. They brought `linux-lts` 6.18.63, which it boots; the router stays on the lab's 6.18.60 |
| What runs | Nothing at boot. [ispd.sh](throughput/ispd.sh) writes accel-ppp's config and starts it for a run (PPPoE on `eth1`, or L2TP on an underlay address there), with the server's addresses on a dummy behind it and a lab-only throwaway account; `ispd.sh down` stops it |
| State | Kept, **stopped**, between runs. Start it through the API and run the harness's `setup` again |

Rebuild it with `make-isp-vm.sh create`, then `setup` (twice if the packages bring a newer kernel: the first reboots into it), with the management address, gateway, resolver (`NAMESERVER`) and VLANs in the environment, as the script's header says. Remove it with the API's `DELETE /nodes/<node>/qemu/<vmid>`.

## The routing-scale box and its route feed

Made for the routing-scale measurements (A-1360, A-1215, A-1657), on the second Proxmox node through its API, as linked clones of the Alpine template, pool `flintwall`, with the other lab VMs' SSH keys and a static management address by cloud-init. They share a test VLAN of their own (2122) and nothing else.

| What | The box under test | The route feed |
|---|---|---|
| Memory, cores | 16 GB, 4 vCPUs | 4 GB, 2 vCPUs |
| net1 | virtio, 4 queues, VLAN <vlan>: `TestRoutingScale` moves it into the box's namespace as `wan0` and back | virtio, 2 queues, VLAN <vlan> |
| Kernel | linux-lts 6.18.63 (the template's installed modules: reboot once after cloning) | the same |
| What runs | Nothing at boot. The network suite's binaries and the test binaries are copied in for a run | Nothing at boot. [routing-scale/feed.sh](routing-scale/feed.sh) `start` runs BIRD with the synthetic table and [flapper.py](routing-scale/flapper.py); `stop` stops both |
| State | Kept, **stopped**, between runs | Kept, **stopped** |

## The shard VMs

`run-net-shards.sh` splits the net suite over four linked clones of the net VM. For a gate run to need no rerun on another VM, each shard needs what `setup-shard-box.sh` makes: the ZFS pool `zroot` (file-backed, from `setup-addon-box.sh`, which `TestAddonDDNS`, `TestAddonLiveReinstall`, `TestAddonUPnP` and `TestDiskAlarms` need), `frr` with `root` in group `frrvty` (the BGP, OSPF, MRT and filter tests, and `TestMultiWANBGPBackupOverL2TP`), cgroup2 and the notify user (the addon tests), and the tools the other tests look for (`socat`, `nping`, `jq`, `oathtool`, `strace`, `minio`, the TPM simulator). Run `VM=root@<shard> SSH=... bash test/lab/setup-shard-box.sh` once per shard, and again after a reboot, which loses the pool's import and the cgroup mount. The `frr` package makes `/etc/iproute2/rt_protos.d/frr.conf`, and `TestIPPrintsNames` accepts that: it reads the directory first and wants the same contents afterwards. The shards do not run the tests `run-net-shards.sh` leaves out by default with `EXCLUDE` (`TestHA*`, `TestEveryHA*`, `TestContainer*`, `TestEveryContainer*`, `TestPeer*`, `TestMultiWANPeerL2TP`, `TestRealL2TP`, `TestRoutingScale`; set `EXCLUDE` to replace the list, empty to leave nothing out), so they have no patched conntrack library, container registry or peer NIC: run those on 9101 (`TestEveryHA*` need its patched conntrack library, as `TestHA*` do, and `TestEveryContainer*` its docker-registry).

**The image's BIRD.** The VMs came with Alpine's BIRD, older than the 3.4.0 the image builds with its own patches (`image/build/build-bird.sh`), and BIRD's behaviour differs between them (A-3087). `BUILDER=root@<builder> VMS="root@<vm> ..." SSH=... SCP=... bash test/lab/install-image-bird.sh` installs the image's package on each VM: the builder's build when its inputs match this tree's, else one built there in `/root/lab-bird`. It checks the checksum, `bird --version` and a parse. The first two shards have it (`bird-3.4.0-r102`, with the patches of A-3130); the other VMs still run their own unless it has been run on them (`bird --version`).

**Five test NICs.** `TestRenamedPortsInOneCommit` and `TestBondRemovedLeavesItsMembersAsTheirRowsSay` move `eth1` to `eth5` into their box, so the VM needs five test NICs (`net1` virtio, `net2` e1000, `net3` e1000e, `net4` rtl8139, `net5` virtio) on its test VLAN. The lab's third net VM and the shards have them (A-5670); the first net VM has `net4` for the peer and the second has three. After adding a NIC in Proxmox, run `VM=root@<vm> SSH=... bash test/lab/setup-nic-names.sh <mac of net1> <mac of net2> ...` once: it names the NICs by MAC at every boot, as the drivers probe out of the order Proxmox numbers them.

**The update tests and `zroot`.** The update tests (`TestUpdate*`) need a pool named `zroot` of their own, and the shards now have the addon tests' `zroot`. They do not collide: when a file-backed `zroot` exists the update test exports it, makes its own on `/var/tmp/fw-upd-zroot.img`, and at the end destroys its own and imports the lab's from the directory its file is in, so one shard passes the addon tests and the update tests in one run. A `zroot` on a device (a real box), or one that cannot be exported because something holds its datasets, stops the test as before. Their fixed paths (`/usr/share/flintwall/manifest`, `/var/lib/flintwall/update`, `/var/lib/flintwall/staging`) are cleaned up even when the test stops. If a run is killed in the middle, the lab's pool stays exported: `zpool import -d /var/lib zroot` (or run `setup-shard-box.sh` again) brings it back.

## Disks the VMs lack

`TestDiskReadsTheRealDisks` wants an NVMe, a SATA and a SCSI disk. The net and shard VMs have the SATA (serial `FW91nnSATA0`) and SCSI ones only. Proxmox's API has no NVMe disk bus and takes the `args:` that adds one (and the monitor's `drive_add`) only as root, so a VM kept to the API cannot be given one; the test fails there with "the lab VM should have an NVMe, a SATA and a SCSI disk". It runs on a VM whose config carries `args: ... -device nvme,drive=...,serial=...` as the services box's does (the first section above), which only the host's root can set.

## Skips

A skipped test tested nothing. Under `FLINTWALL_NETTEST=1` (the wrappers set it) a missing tool or setup fails the test instead of skipping it, through `prereq` in `test/net` and `test/e2e`. `ALLOW_SKIPS=1` on a wrapper (`run-net-tests.sh`, `run-net-shards.sh`, `run-m6-tests.sh`) accepts the gaps as skips. Each wrapper then runs `skipcheck.sh` on the output, which lists and counts the skips and fails the run on any that is not a helper, a measurement or the outer half of a delegated test, unless `ALLOW_SKIPS=1`. `sh test/lab/test-skipcheck.sh` tests it.

## Break checks run the committed tree

`mutate.pl` builds the tree it breaks from `git archive HEAD`, so uncommitted edits to code or tests are neither mutated nor run. A break-check result describes the committed tree only: commit first, then run it. An entry with `cargo =>` is built for the musl target here and run on `VM` (toolchain `MUTATE_CARGO`, kept target directory `MUTATE_CARGO_TARGET`); an entry with `upload => [files]` has those repo files staged on the VM beside the package, for a Go test that reads them by a relative path.
