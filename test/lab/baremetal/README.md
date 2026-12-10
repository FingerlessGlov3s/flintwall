# Bare-metal network tests

Checks that need real hardware: a physical box with real NICs and a real cable, and a far end that is not a
VM on the same host. The VM lab (`test/lab/README.md`) emulates its NICs and carries its test traffic on
virtual cables, so it cannot show what a real driver does, what a pulled cable does, or what one gigabit
of line rate does to the box. These tests do (A-2540).

## What is where

| Part | Where |
|---|---|
| The tests | [test/net/baremetal_linux_test.go](../../net/baremetal_linux_test.go), `TestBM*`, skipped without `FW_BM_NIC` |
| Driver settings on real NICs | `TestEthernetDriverSettings` with `FW_ETH_NICS=eth1:igb,eth2:igb,...` (A-2540) |
| The far end | [peer.sh](peer.sh), on a lab host whose VLAN-aware bridge has the cable's far port on it |
| Preparing and undoing | [setup.sh](setup.sh), [cleanup.sh](cleanup.sh) |
| Pointing the suite runner at the box | [../baremetal-env.sh](../baremetal-env.sh), [scp-tar.sh](scp-tar.sh) |

## The far end

`peer.sh` runs as root on the lab host and makes one network namespace (`bm-NAME`) per far-end host, each
with one veth into the bridge. A host is an access port on a VLAN (`pvid:VID`), a trunk with the tags left on
(`trunk:VID,VID`, the host makes its own sub-interfaces) or untagged on the native VLAN (`native`). Verbs: `add`, `exec`,
`bg` and `stop` (a background process with its output), `link down|up|flap` (the far port's carrier, as the
box sees it), `frr NAME start|stop|vty` (FRR with one configuration per daemon), `dhcp` and `dhcpout` (ISC's
client, with a script of its own that never touches the host's resolver, run unconfined of AppArmor), `host`
(a command on the host itself, to read the port), `del`, `clear`, `status`. The bridge's multicast snooping
is turned off while namespaces exist and put back by `clear`. Nothing but the bridge's own port and what the
script made is touched. All addresses in the tests are documentation ranges; the lab's real addresses are
only in the environment.

The box reaches `peer.sh` over ssh with a throwaway key that `setup.sh` makes on the box and authorizes on
the lab host for `peer.sh` only (a forced command, no shell). The tests carry their own ssh client
(`golang.org/x/crypto/ssh`), because a minimal box image has no `ssh`.

## Running it

```sh
# once per run, from the repository root, with the lab's own addresses in the environment
export BM_BOX=root@<box> BM_KEY=<key file> BM_KNOWN=<known_hosts file for the box>
export BM_PEER=root@<lab host> BM_PEER_KEY=<key file> BM_PEER_KNOWN=<known_hosts file for the lab host>
sh test/lab/baremetal/setup.sh
export FW_BM_NIC=eth5 FW_BM_PEER_HOST=<lab host> FW_BM_PEER_KEY=/mnt/bmkey FW_ETH_NICS=eth1:igb,eth2:igb,eth3:igb,eth4:igb,eth5:igb
. test/lab/baremetal-env.sh
sh test/lab/run-net-tests.sh -test.run 'TestBM|TestEthernetDriverSettings$'
FW_BM_PERF=1 sh test/lab/run-net-tests.sh -test.run TestBMThroughput     # the measurement
sh test/lab/baremetal/cleanup.sh
```

`FW_BM_TRACE=1` logs every far-end call and, where a test has them, its diagnostics.
`FW_BM_PEER_PORT` names the far end's port if it is not `pci`.

## What the box has to allow

A box image that locks its kernel modules (the product's `module-lock`) cannot make VLANs, bridges or veth
pairs, so the box has to be started once with `module-lock=no` (in `/system/settings`, or
`MODULE_LOCK=no` in `boot.conf`, which the core rewrites from its settings at boot). The root file system is
read-only and `/tmp` is `noexec`: `baremetal-env.sh` runs the tests from a tmpfs on `/mnt` and sets
`TMPDIR` there. There is no `scp` and no `bridge(8)`: files go over ssh with tar, and the bridge tables are
read over netlink by the test.

## What each test shows

| Test | Shows |
|---|---|
| `TestEthernetDriverSettings` | every driver setting, ethtool the oracle, on each real port; a port with no cable says its carrier checks are vacuous |
| `TestBMVLAN` | VLAN tags on a real port, both families, the tag on the NIC's wire; wrong-VLAN control |
| `TestBMBridge` | a VLAN-filtering bridge with the real port, tables read over netlink; wrong-VLAN control |
| `TestBMCarrier` | far port down and up: kernel, ethtool, the product's status and the linkdown route all follow |
| `TestBMDHCPAndRA` | DHCPv4, DHCPv6 and RA served to a far-end client; servers off, nothing is given |
| `TestBMStaticRoutes` | connected and static routes, both families; route disabled, unreachable |
| `TestBMNAT` | NAT between two VLANs; NAT off with and without a route back |
| `TestBMBGP` | BGP over both families against FRR, BFD, the special-purpose guard, check-link, BFD against a black hole |
| `TestBMOSPF` | OSPFv2 and OSPFv3, passive interface sends nothing |
| `TestBMPeerChannel` | the harness itself: a hundred quick far-end commands each bring back their output |
| `TestBMThroughput` | iperf3 through the box, both families, routed, NAT, many streams, a shaped class, the box's CPU |
