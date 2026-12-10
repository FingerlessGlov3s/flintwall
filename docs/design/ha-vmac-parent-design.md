# The virtual MAC counts as its parent: design

Written before any code. Decisions A-3173 to A-3178.

## The cause

With `use-vmac=yes` keepalived makes a macvlan `fwv<vrid>-<family>` on the instance's interface (the parent) and puts the virtual addresses on it. Hosts resolve the gateway to the virtual MAC, so every frame they send to the gateway is taken by the macvlan, and the kernel hands it to netfilter and to routing with the macvlan as the incoming device. A-3023 said the macvlan counts as its parent. Only the zone sets (A-3060) and the sysctls (A-3061) do it. Everything else that names the parent by name sees nothing of that traffic:

| Where a name is rendered | File | What breaks |
|---|---|---|
| `in-interface` / `out-interface` of a rule (filter and raw stage) | `internal/compile/nft/match.go` | A drop by interface stops dropping (fail open); an accept stops accepting |
| `in-interface` of a NAT or mangle row, the companion's fold | `nat_mangle.go`, `natmap.go` | A port forward or a mark by interface stops applying |
| NPTv6's interface | `nat_mangle.go` | The inbound translation stops |
| The MSS clamp's `clamp-interface` | `nat_mangle.go` (`clampBoth`) | What arrives on the macvlan is not clamped |
| The return-path mark of a WAN, and the WAN guard's list | `nat_mangle.go` (`compileReturn`), `compile.go` (`compileWANGuard`) | New connections to the virtual address get no return mark; replies leave by the default WAN |
| A zone's `rpf=strict` | `compile.go` (`compileRPF`) | `fib saddr . iif` looks for the route back on the macvlan; with a host-length virtual address there is none, and the zone's traffic is dropped |
| The flowtable's devices | `internal/recon/fw/world.go` (`offloadDevices`) | The hosts' direction of every flow stays on the slow path |
| A `/routing/rule`'s `interface` (iif) and `oif`, and the return path's oif rule | `internal/recon/netdev/rules.go` | The rule's table is not used for the hosts' traffic |
| radvd's interface, with `ra-src-address` the link-local VIP (E-HA-7) | `internal/recon/ra` | The source address is on the macvlan, not on the interface radvd runs on |
| An interface row named `fwv<n>-4` or `-6` | `internal/schema/iface` | It is taken for the macvlan |

The shared cause is that each subsystem decides alone which names stand for an interface. The fix is one answer, asked by every one of them.

## The mechanism (A-3173)

`schemaha.VMACs(e *schema.Effective) map[string][]string` is the one answer: for each parent interface, the macvlans that stand for it, sorted. An instance counts while HA is on and the instance is enabled, with `use-vmac=yes`; a name an interface row of the config has is not a macvlan. It is the same set of instances the zone sets used, so nothing that already worked changes.

The firewall compiler builds from it, once per compile, the interface group of each name: the name and its macvlans. Every place that renders an interface name as a match asks for the group:

- `iifname "eth1"` becomes `iifname { "eth1", "fwv1-4", "fwv1-6" }`, and `iifname != "eth1"` becomes `iifname != { ... }`. Both directions: what the box forwards to the hosts can leave by the macvlan too (its connected route), so `oifname` is the group as well. A name with no macvlan renders as before, byte for byte, so a box without `use-vmac` sees no change in its ruleset.
- The rows: filter rules (both stages), NAT and mangle rows, the companion's fold, NPTv6, the MSS clamp and the interfaces' own clamps, the return-path mark, the WAN guard.
- A fold into a verdict map keyed on one interface (the NAT map of A-819) is left out for a row whose interface has a macvlan: the row is written as a line, which is what any row the fold can't take gets.

Fail closed: a drop by interface drops the group, and its negation (`!eth1`) excludes the group, so nothing that arrives by the virtual MAC is let past a drop written for the parent.

Rows that do not change, and why:

- The zone sets already have the macvlans.
- The vrrp rows name the interface the adverts use (A-3060).
- The DHCP server's and client's rows, and OSPF's interface rows, name the parent: their sockets are on the parent, and the broadcast and multicast frames they carry reach the parent as well as the macvlan. A copy that arrives on the macvlan meets the zone's input policy, as before. 
- A BGP or BFD peer named with its interface (`peer%lan0`, a neighbour's interface, a BFD-checked gateway's) is unicast, and a peer that speaks to the virtual address arrives on the macvlan, so those rows take the group too (added while building, A-3173).
- The quiet row (A-3096) names the macvlans themselves.

## rpf (A-3174)

`rpf=loose` asks for any route back, which does not depend on the incoming device: unchanged. `rpf=strict` asks for a route back by the incoming device (`fib saddr . iif oif missing`). For a macvlan the route back is by the parent (or by the macvlan, when the virtual address carries the subnet's length). nft cannot do the lookup "by the parent" for a packet that came in on the macvlan. So:

- the zone's two rows skip the macvlans (`iifname @z_<zone> iifname != { <macvlans> }`);
- each macvlan of the zone gets two rows of its own: drop unless the best route back leaves by the parent or by the macvlan, `iifname "fwv1-4" ... fib saddr oifname != { "eth1", "fwv1-4" } drop`, counted by the zone's counter. A source with no route gives an empty name and is dropped.

This is stricter than the kernel's strict mode in one way: the kernel's passes when any route by the device exists, this passes only when the best route does. It fails closed.

## Routing rules (A-3175)

The kernel matches a rule's `iif` and `oif` by exact name, one name a rule. A rule whose `interface` or `oif` is a parent is written once more for each macvlan, at the same preference, with the other selectors the same; a lookup-only rule's blackhole comes with each. The return path's oif rule likewise. An `invert=yes` rule cannot be written this way (two inverted rules are an "or"), so it is written as before and W-HA-44 says, at commit, that traffic arriving by the virtual MAC matches it as not the parent.

## The flowtable (A-3176)

With `flow-offload-devices=auto`, each macvlan that exists is a device when its parent is. With a list, each macvlan of a listed device is. The compile already leaves out a device that does not exist; the macvlan comes and goes with keepalived, and the firewall recompiles when the world changes.

## Router advertisements (A-3177)

Lab first: what radvd does with an `AdvRASrcAddress` that is on the macvlan and not on the interface it runs on, read from a host. The design, if radvd sends nothing or sends from the parent's own address: for an `/ipv6/nd` row whose interface is the parent of an IPv6 `use-vmac` instance and whose `ra-src-address` is that instance's link-local VIP, radvd's `interface` block is written for the macvlan. The advertisements then leave from the virtual MAC and the VIP, only on the master (the quiet row stops a standby's macvlan, and the address is on the master's alone), and they follow a failover as the router's link-layer address does not change.

## Reserved names (A-3178)

An interface row named `fwv<n>-4` or `fwv<n>-6` gets W-IF-VMAC: the name is the one keepalived gives a virtual MAC. It is a warning, not an error, so a stored config that has one still commits. `VMACs` leaves such a name out, so the firewall never gives an interface row the parent's zones, the macvlan's sysctls or the quiet rows.

## Tests

Each part starts with a test that fails on master:

- Compile: a `use-vmac` instance on `eth1`, and in turn a drop rule with `in-interface=eth1` and with `!eth1`, a NAT row and a mangle row by interface, a clamp, a WAN's return mark, a strict zone; the lines must name the macvlans. Control: the same config without `use-vmac` gives the lines of before, exactly.
- Routing rules: the rule list has the macvlan rule; control without `use-vmac`.
- Lab (`TestHAVMACParentRows`, a pair as `TestHAVMAC`'s, both families): a drop by `in-interface=lan0` for one destination, with the next destination reached (positive control), and the control mode without `use-vmac` dropping the same; a `/routing/rule` on `lan0` to a table with an unreachable route for the server; `rpf=strict` on the LAN with host-length virtual addresses, the host's pings reaching the server, and a spoofed source dropped and counted; the MSS clamp read from a SYN at the server; the macvlans in the flowtable.
