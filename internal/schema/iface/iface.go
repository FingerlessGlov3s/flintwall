// Package iface declares the interface config area: /interface and everything under it
// that M3 builds. Fields and defaults come from the settings catalogue, which T-SCHEMA-3
// compares with these declarations.
package iface

import (
	"time"

	"flintwall.org/flintwall/internal/schema"
)

const (
	live     = schema.Live
	flap     = schema.Flap
	restart  = schema.Recreate
	general  = "General"
	mtuGroup = "MTU"
)

// f declares a field with a default.
func f(name string, t schema.Type, def any, imp schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Default: def, Impact: imp, Group: group, Help: help}
}

// req declares a required field.
func req(name string, t schema.Type, imp schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Required: true, Impact: imp, Group: group, Help: help}
}

// st declares a status field.
// watchable are the status fields a trigger's condition can watch (settings/triggers.md).
var watchable = map[string]bool{"running": true, "status": true, "state": true}

func st(name string, t schema.Type, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: t, Help: help, Watchable: watchable[name]}
}

func act(name, help string) schema.Action { return schema.Action{Name: name, Help: help} }

var (
	yesNo    = schema.Bool
	onOffDrv = schema.Enum("yes", "no", "driver")
	anyStr   = schema.String(128)
	counter  = schema.Int(0, 1<<62)
	// mtuStatus is an MTU as status reports it.
	mtuStatus = schema.Gauge("bytes-whole")
	mtuRange  = schema.Int(68, 65535).In("bytes")
	ms        = func(max time.Duration) schema.DurationType { return schema.Duration(0, max) }
	ringSize  = schema.Int(1, 65536)
	usecs     = schema.Int(0, 1<<32-1).In("us")
	cpuMask   = schema.Matching(64, `^[0-9a-fA-F]+(,[0-9a-fA-F]{1,8})*$`, "must be a CPU mask in hex, such as 3 or ff,ffffffff, with at most 8 digits in each group after a comma").WithSample("3")
	privFlag  = schema.Matching(40, `^[A-Za-z0-9_.:+-]{1,31}=(on|off)$`, "must be a private flag's name and on or off, such as disable-fw-lldp=on").WithSample("disable-fw-lldp=on")
	flowHash  = schema.Matching(32, `^(tcp4|udp4|sctp4|ah4|esp4|tcp6|udp6|sctp6|ah6|esp6)=[mvtsdfnel]+$`, "must be a flow type and its fields, such as tcp4=sdfn").WithSample("tcp4=sdfn")
	rssTable  = schema.Matching(512, `^(default|equal [1-9][0-9]{0,3}|[0-9]{1,4}( [0-9]{1,4})*)$`, "must be default, equal N, or a weight for each queue, such as 2 1 1").WithSample("2 1 1")
	rssKey    = schema.Matching(255*3, `^[0-9a-f]{2}(:[0-9a-f]{2})*$`, "must be hex bytes separated by colons, such as 6d:5a:56").WithSample("6d:5a:56")
)

func nameField(imp schema.Impact) schema.Field {
	return req("name", schema.IfName, imp, general, "The kernel's name for this interface.")
}

func arpField(help string) schema.Field {
	return f("arp", schema.Enum("no", "yes", "proxy-arp", "local-proxy-arp"), "yes", live, general, help+" proxy-arp answers for addresses routed elsewhere, and local-proxy-arp also for hosts on the same port, as private VLANs need.")
}

func arpTimeoutField() schema.Field {
	return f("arp-timeout", schema.Or(schema.Duration(time.Second, time.Hour), "auto"), "auto", live, general, "How long a neighbour stays reachable, or auto for the kernel's default. Set here, it's ahead of /ip/settings/interface.")
}

// rateStatus is what every interface reports from rtnl_link_stats64 and the sampler.
func rateStatus() []schema.StatusField {
	bps, pps := schema.Gauge("bit/s"), schema.Gauge("packet/s")
	pkts := schema.Counter("packets")
	return []schema.StatusField{
		st("rx-rate", bps, "Bits per second received, sampled each second."),
		st("tx-rate", bps, "Bits per second sent."),
		st("rx-packet-rate", pps, "Packets per second received."),
		st("tx-packet-rate", pps, "Packets per second sent."),
		st("rx-error-rate", pps, "Receive errors per second."),
		st("tx-error-rate", pps, "Transmit errors per second."),
		st("rx-drop-rate", pps, "Receive drops per second."),
		st("tx-drop-rate", pps, "Transmit drops per second."),
		st("utilisation", schema.String(64), "Percent of the negotiated speed, each way. Empty with no real speed."),
		st("peak-rx-rate", bps, "Highest receive rate in the last 5 minutes."),
		st("peak-tx-rate", bps, "Highest transmit rate in the last 5 minutes."),
		st("rate-history", schema.JSON(1<<20), "The last 5 minutes at one sample per second, for the small graph: a list of rx and tx bits per second."),
		st("rx-byte", schema.Counter("bytes"), "Bytes received, from a 64-bit counter, relative to the last reset-counters."),
		st("tx-byte", schema.Counter("bytes"), "Bytes sent."),
		st("rx-packet", pkts, "Packets received."),
		st("tx-packet", pkts, "Packets sent."),
		st("rx-error", pkts, "Receive errors."),
		st("tx-error", pkts, "Transmit errors."),
		st("rx-drop", pkts, "Receive drops."),
		st("tx-drop", pkts, "Transmit drops."),
		st("link-downs", schema.Counter("count"), "Times the carrier has gone down."),
		st("last-link-up-time", schema.Time, "When the carrier last came up, as seen by the watcher. Left out until it has."),
		st("last-link-down-time", schema.Time, "When the carrier last went down. Left out until it has."),
	}
}

func withRates(s ...schema.StatusField) []schema.StatusField { return append(s, rateStatus()...) }

// Interface is the read-only view of every interface.
var Interface = schema.Object{
	Path: "/interface", Title: "Interfaces", Kind: schema.Collection, View: true,
	Help: "Every interface the kernel has, whatever its type. Writes go to the type's own path.",
	// A view has no stored row, so its columns are all status, and the rates alone left 27 rows with no name: it opens
	// with the name first, then what a row is (A-4881). The flags are their own column, drawn from the row.
	ListColumns: []string{"status:name", "status:default-name", "status:type", "status:mtu", "status:mac-address", "status:rx-rate", "status:tx-rate", "status:rate-history"},
	Status: withRates(
		st("name", schema.IfName, "The kernel's name."),
		st("default-name", schema.IfName, "A physical port's name when first seen."),
		st("type", anyStr, "ethernet, vlan, bridge, bond, loopback, wireguard, gre, ipip, sit, vxlan and so on."),
		st("flags", anyStr, "X disabled, R running, S slave, D dynamic."),
		st("disabled", yesNo, "The config asks for this interface down."),
		st("running", yesNo, "Up, with a carrier."),
		st("slave", yesNo, "A bond member or bridge port."),
		st("dynamic", yesNo, "Not in the config: seen in the kernel only."),
		st("owner", anyStr, "What made it: static for a config row's, container/<name> for a container's host end, kernel for a port or loopback no row names, external for anything else."),
		st("mtu", mtuStatus, "The MTU the kernel is using."),
		st("l2mtu", mtuStatus, "Linux has one device MTU, so this equals mtu."),
		st("max-l2mtu", mtuStatus, "The largest MTU the driver allows."),
		st("mac-address", schema.MAC, "The address the kernel is using."),
	),
	Actions: []schema.Action{
		schema.Action{Name: "reset-counters", Impact: schema.ImpactDestroys, Help: "Stores a baseline, and shows counters relative to it. Raw values stay available to SNMP.", Scope: schema.ScopeEither},
		schema.Action{Name: "monitor-traffic", Help: "Returns the current rates.", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither},
	},
}

// Ethernet is a physical port.
var Ethernet = schema.Object{
	Path: "/interface/ethernet", Title: "Ethernet", Kind: schema.Collection, Key: "default-name",
	Help: "A physical port. A row configures the port the kernel first called default-name, and config for a missing port is kept until it returns.",
	Fields: []schema.Field{
		{Name: "default-name", Type: schema.IfName, Required: true, Immutable: true, Impact: restart, Group: general, Help: "The port's name when first seen, which this row configures."},
		f("name", schema.IfName, nil, live, general, "The name to use. Without one, the port keeps default-name."),
		f("mtu", mtuRange, 1500, flap, mtuGroup, "Excludes the Ethernet header. Resets the NIC on igb and e1000e, and kills PPPoE sessions on the port."),
		f("l2mtu", schema.Or(mtuRange, "auto"), "auto", flap, mtuGroup, "Room children need. Linux has one device MTU, which becomes the larger of mtu and l2mtu."),
		f("mac-address", schema.MAC, nil, live, general, "Without one, the permanent address. A change kills PPPoE sessions on the port."),
		f("auto-negotiation", yesNo, true, flap, "Link", "Negotiate speed and duplex."),
		f("advertise", schema.Set(schema.Enum(LinkModeNames(len(KernelLinkModes))...), len(KernelLinkModes)), nil, flap, "Link", "Link modes to advertise, in the form 1G-baseT-full or 100G-baseSR4-full: every speed mode the kernel knows. Only with auto-negotiation on. Pause, connector and error-correction advertising are left as they are."),
		f("speed", schema.Enum("driver", "10M", "100M", "1G", "2.5G", "5G", "10G", "20G", "25G", "40G", "50G", "56G", "100G", "200G", "400G", "800G"), "driver", flap, "Link", "Forced speed. Only with auto-negotiation off."),
		f("duplex", schema.Enum("half", "full"), "full", flap, "Link", "Forced duplex. Only with auto-negotiation off."),
		f("rx-flow-control", schema.Enum("yes", "no", "auto", "driver"), "driver", flap, "Link", "Pause frames received. auto needs auto-negotiation on."),
		f("tx-flow-control", schema.Enum("yes", "no", "auto", "driver"), "driver", flap, "Link", "Pause frames sent. auto needs auto-negotiation on."),
		f("gro", onOffDrv, "driver", live, "Offload", "Generic receive offload: merge received packets into larger ones before the stack. driver leaves the driver's choice."),
		f("gso", onOffDrv, "driver", live, "Offload", "Generic segmentation offload: the stack builds large packets and splits them late. driver leaves the driver's choice."),
		f("tso", onOffDrv, "driver", live, "Offload", "TCP segmentation offload. Status shows what's active."),
		f("lro", onOffDrv, "driver", live, "Offload", "Large receive offload. The kernel turns it off on a forwarding box."),
		f("rx-checksum", onOffDrv, "driver", flap, "Offload", "Let the NIC verify received checksums. driver leaves the driver's choice."),
		f("tx-checksum", onOffDrv, "driver", live, "Offload", "Let the NIC compute transmitted checksums. driver leaves the driver's choice."),
		f("rx-vlan", onOffDrv, "driver", flap, "Offload", "VLAN tag stripping in hardware. VLANs still work with it off."),
		f("tx-vlan", onOffDrv, "driver", flap, "Offload", "VLAN tag insertion in hardware. Resets e1000e. igb and e1000e tie it to rx-vlan, so it goes off only with rx-vlan off."),
		f("sg", onOffDrv, "driver", live, "Offload", "Scatter-gather. Segmentation offloads need it."),
		f("rx-hash", onOffDrv, "driver", flap, "Offload", "Receive hashing, which spreads flows over queues. Resets e1000e."),
		f("ntuple", onOffDrv, "driver", flap, "Offload", "Hardware flow filters. Resets igb, and off erases every filter."),
		f("rx-ring", ringSize, nil, flap, "Queues", "Receive descriptors. Unset leaves the driver's. The driver resets the NIC to change it."),
		f("tx-ring", ringSize, nil, flap, "Queues", "Transmit descriptors. Unset leaves the driver's."),
		f("channels", schema.Int(1, 1024), nil, flap, "Queues", "Combined queues. Unset leaves the driver's. A driver with no channels refuses it at commit."),
		f("rx-usecs", usecs, nil, live, "Coalescing", "Microseconds to wait before a receive interrupt. Unset leaves the driver's."),
		f("tx-usecs", usecs, nil, live, "Coalescing", "Microseconds to wait before a transmit interrupt. Unset leaves the driver's."),
		f("rx-flow-hash", schema.Set(flowHash, 12), nil, live, "Queues", "What each flow type hashes on, as tcp4=sdfn: m destination MAC, v VLAN, t L3 protocol, s and d the addresses, f and n the L4 ports, e the GTP tunnel id, l the IPv6 flow label."),
		f("priv-flags", schema.Set(privFlag, 32), nil, flap, "Driver", "The driver's own switches, as name=on or name=off, such as disable-fw-lldp=on on an i40e card, which stops the card's firmware answering LLDP frames before the kernel sees them. The names are the driver's: status priv-flags lists the ones this port has, and a name it lacks is refused at commit. A flag the row doesn't name keeps its state. A change can reset the NIC."),
		f("rss-table", rssTable, nil, live, "Queues", "How hashes map to receive queues: equal N spreads over the first N, or one weight per queue, such as 2 1 1. A table written here is kept by the kernel, which then refuses fewer channels than it uses; default hands the table back to the driver, which spreads it over whatever channels there are. Unset leaves the table as it is. Existing flows may move."),
		f("rss-key", rssKey, nil, live, "Queues", "The hash key, in hex bytes such as 6d:5a:... Its length has to be the driver's."),
		f("eee", onOffDrv, "driver", flap, "Energy", "Energy-efficient Ethernet: the link idles at low power between bursts. driver leaves the driver's choice. Renegotiates the link."),
		f("eee-advertise", schema.Set(schema.Enum(LinkModeNames(32)...), 32), nil, flap, "Energy", "Link modes to advertise EEE on, in the form 1G-baseT-full. The kernel takes only its first 32 modes for this. Unset leaves the driver's."),
		f("eee-tx-lpi", onOffDrv, "driver", flap, "Energy", "Whether this end enters low-power idle on transmit, when eee is yes. driver leaves the driver's choice."),
		f("eee-tx-timer", schema.Int(0, 1<<32-1).In("us"), nil, flap, "Energy", "Idle time before transmit enters low-power idle. Unset leaves the driver's."),
		f("wol", schema.Set(schema.Enum("p", "u", "m", "b", "a", "g", "s", "f", "d"), 9), nil, live, "Wake", "Wake-on-LAN: p link, u unicast, m multicast, b broadcast, a ARP, g magic packet, s magic with a password, f filters, or d for none. Unset leaves the driver's."),
		f("mdix", schema.Enum("auto", "yes", "no"), nil, flap, "Link", "Crossover. Copper only. Unset leaves the driver's."),
		f("fec-mode", schema.Enum("auto", "none", "rs", "baser", "llrs"), nil, flap, "Link", "Forward error correction. Not used at 1G. Unset leaves the driver's."),
		f("tx-queue-len", schema.Int(0, 1<<32-1).In("packets"), nil, live, "Queues", "Packets the device queue holds. Unset leaves the driver's."),
		f("gso-max-size", schema.Size(1, 512*1024), nil, live, "Offload", "Largest packet the stack builds for segmentation offload. The kernel refuses one above what the driver can take."),
		f("gro-max-size", schema.Size(1, 512*1024), nil, live, "Offload", "Largest packet receive offload builds."),
		f("rps-cpus", cpuMask, "0", live, "CPU", "CPUs that receive packet steering may hand packets to, as a hex mask, written to every receive queue. 0 is off."),
		f("rps-flow-count", schema.Int(0, 1<<31-1), 0, live, "CPU", "Flow table entries for each receive queue. Needs net.core.rps_sock_flow_entries as well."),
		f("xps-cpus", cpuMask, nil, live, "CPU", "CPUs that send on each transmit queue, as a hex mask, written to every transmit queue. Unset leaves the driver's."),
		f("irq-affinity", schema.Or(cpuMask, "kernel"), "kernel", live, "CPU", "CPUs the port's interrupts go to, as a hex mask. Don't run irqbalance as well, as it moves them back."),
		arpField("ARP on the port."),
		arpTimeoutField(),
	},
	Status: withRates(
		st("default-name", schema.IfName, "The port's name when first seen, bound to its permanent address."),
		st("orig-mac-address", schema.MAC, "The permanent address."),
		st("status", schema.Enum("link-ok", "no-link", "unknown"), "Whether the port has a link."),
		st("running", yesNo, "Up, with a carrier: what a list marks R."),
		st("rate", anyStr, "Negotiated speed."),
		st("full-duplex", yesNo, "Negotiated duplex."),
		st("auto-negotiation", yesNo, "Whether negotiation is on."),
		st("supported", schema.List(anyStr, 256), "Modes the port supports."),
		st("advertising", schema.List(anyStr, 256), "Modes advertised."),
		st("link-partner-advertising", schema.List(anyStr, 256), "Modes the far end advertises."),
		st("rx-flow-control", anyStr, "Pause frames received."),
		st("tx-flow-control", anyStr, "Pause frames sent."),
		st("driver", anyStr, "The driver, which selects driver-specific rules."),
		st("driver-version", anyStr, "The driver's version."),
		st("firmware-version", anyStr, "The firmware's version."),
		st("bus-id", anyStr, "PCI address."),
		st("active-offloads", schema.List(anyStr, 256), "Offloads the kernel has on, which may differ from what was asked."),
		st("priv-flags", schema.List(anyStr, 32), "The driver's private flags and their state, as name=on or name=off. Empty when the driver has none."),
		st("rx-queue-stats", schema.List(anyStr, 1024), "Per-queue receive counters, by the driver's names."),
		st("tx-queue-stats", schema.List(anyStr, 1024), "Per-queue transmit counters, by the driver's names."),
		st("rx-fcs-error", schema.Counter("packets"), "Frames with a bad checksum."),
		st("rx-length-error", schema.Counter("packets"), "Frames of a bad length."),
		st("rx-overflow", schema.Counter("packets"), "Frames lost to overflow."),
		st("rx-missed", schema.Counter("packets"), "Frames the rings had no room for."),
		st("eee-active", yesNo, "Whether both ends negotiated energy-efficient Ethernet."),
		st("fec-active", anyStr, "The forward error correction in use, where the driver says."),
		st("ring-current", anyStr, "Receive and transmit descriptors in use."),
		st("ring-max", anyStr, "The most the driver takes."),
		st("channels-current", schema.Gauge("count"), "Combined queues in use."),
		st("channels-max", schema.Gauge("count"), "The most the driver takes."),
		st("rss-table-source", schema.Enum("driver", "written"), "Whose receive indirection table the port has: the driver's own, which follows the channel count, or one this box wrote, which the kernel keeps until rss-table=default. A table written by hand with ethtool isn't seen here."),
		st("mdix", anyStr, "Crossover in use, where the driver says."),
		st("driver-unreported", schema.List(anyStr, 64), "Status fields above that this driver can't report, so they are left out, each with the kernel's error or the reason: ring sizes, channel counts and the receive indirection table."),
		st("driver-refuses", schema.List(anyStr, 64), "Settings this row asks for that the driver can't do, each with the kernel's error."),
	),
	Actions: []schema.Action{
		schema.Action{Name: "monitor", Help: "Returns the current status.", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither},
		schema.Action{Name: "reset-counters", Impact: schema.ImpactDestroys, Help: "Stores a baseline, see /interface.", Scope: schema.ScopeEither},
		schema.Action{Name: "reset-mac-address", Help: "Goes back to the permanent address. Kills PPPoE sessions on the port.", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow},
		schema.Action{Name: "blink", Help: "Blinks the port's LED for a few seconds, to identify it.", Scope: schema.ScopeRow},
	},
}

// VLAN is a tagged sub-interface.
var VLAN = schema.Object{
	Path: "/interface/vlan", Title: "VLAN", Kind: schema.Collection, Key: "name",
	Help: "An 802.1Q or 802.1ad sub-interface on an Ethernet, bond or bridge parent.",
	Fields: []schema.Field{
		nameField(live),
		req("vlan-id", schema.Int(1, 4094), restart, general, "The tag. Can't change in place, so a change recreates the interface."),
		f("protocol", schema.Enum("802.1Q", "802.1ad"), "802.1Q", restart, general, "The tag type. Fixed at creation."),
		req("parent", schema.IfName, restart, general, "The interface carrying the tag. Fixed at creation. It needs a row of its own that brings it up: a port has to have an /interface/ethernet row, or the VLAN is refused."),
		f("mtu", mtuRange, 1500, live, mtuGroup, "Always written, as the kernel would otherwise take the parent's. Doesn't touch the parent."),
		f("loose-binding", yesNo, false, live, "Binding", "Don't follow the parent's link state."),
		f("reorder-hdr", yesNo, true, live, "Binding", "Insert the tag only just before the physical device."),
		f("mac-address", schema.MAC, nil, live, general, "Without one, the parent's. Adds a unicast filter on the parent while up."),
		f("mvrp", yesNo, false, live, "Registration", "Register the VLAN with MVRP."),
		f("bridge-binding", yesNo, false, live, "Binding", "On a bridge, follow the link state of the bridge's ports in this VLAN, not the bridge's."),
		f("ingress-qos-map", schema.Set(schema.Matching(14, `^[0-7]:[0-9]{1,10}$`, "must be a PCP and a priority, such as 5:2").WithSample("5:2"), 8), nil, live, "QoS", "PCP of received frames to internal priority, as 5:2."),
		f("egress-qos-map", schema.Set(schema.Matching(14, `^[0-9]{1,10}:[0-7]$`, "must be a priority and a PCP, such as 2:5").WithSample("2:5"), 64), nil, live, "QoS", "Internal priority of sent frames to PCP, as 2:5."),
		arpField("ARP on the VLAN."),
		arpTimeoutField(),
	},
	Status: withRates(
		st("running", yesNo, "Up, with a carrier."),
		st("actual-mtu", mtuStatus, "The kernel lowers it if the parent shrinks below it."),
		st("l2mtu", mtuStatus, "Same as the MTU on Linux."),
		st("mac-address", schema.MAC, "The address in use."),
		st("held-down", anyStr, "Why this VLAN is down though its row is enabled: the interface it is stacked on is disabled, and the kernel does not raise a VLAN over a down link. Empty when it is not held."),
		st("counters", anyStr, "See the rate fields."),
	),
	Actions: []schema.Action{schema.Action{Name: "reset-counters", Impact: schema.ImpactDestroys, Help: "Stores a baseline, see /interface.", Scope: schema.ScopeEither}},
}

// Bridge is a software bridge.
var Bridge = schema.Object{
	Path: "/interface/bridge", Title: "Bridge", Kind: schema.Collection, Key: "name",
	Help: "A software bridge: layer 2 forwarding, with VLAN filtering available.",
	Fields: []schema.Field{
		nameField(live),
		f("mtu", schema.Or(mtuRange, "auto"), "auto", live, mtuGroup, "auto tracks the smallest port. A value stops the tracking, and ports aren't changed."),
		f("auto-mac", yesNo, true, live, general, "Keep a stable address, generated once from this row's permanent id."),
		{Name: "admin-mac", Type: schema.MAC, Impact: live, Group: general, Help: "The address to use, with auto-mac off.", When: &schema.When{Field: "auto-mac", Is: []any{false}}},
		f("protocol-mode", schema.Enum("none", "stp", "rstp", "mstp"), "none", restart, "Spanning tree", "none or stp. rstp and mstp are refused until a daemon is packaged."),
		f("forward-delay", schema.Duration(2*time.Second, 30*time.Second), "15s", live, "Spanning tree", "Time spent listening and learning."),
		f("hello-time", schema.Duration(time.Second, 10*time.Second), "2s", live, "Spanning tree", "Time between hello packets."),
		f("max-message-age", schema.Duration(6*time.Second, 40*time.Second), "20s", live, "Spanning tree", "How long a message stays valid."),
		f("priority", schema.Int(0, 65535), 32768, flap, "Spanning tree", "Bridge priority for the spanning tree election: lower wins root. Roles are re-evaluated at once with STP on."),
		f("ageing-time", schema.Duration(0, 24*time.Hour), "5m", live, general, "How long a learned address stays. 0 means forever."),
		f("vlan-filtering", yesNo, false, flap, "VLAN", "Forward on VLAN membership as well. Takes effect at once, so set the VLAN table first."),
		f("pvid", schema.Int(1, 4094), 1, live, "VLAN", "VLAN of the bridge's own port, with vlan-filtering on."),
		f("igmp-snooping", yesNo, false, live, general, "Off by default: snooping without a querier stops multicast after the membership timeout."),
		f("frame-types", schema.Enum("admit-all", "admit-only-vlan-tagged"), "admit-all", live, "VLAN", "admit-only-vlan-tagged gives the bridge's own port no pvid, so it only takes tagged frames."),
		f("ether-type", schema.Enum("0x8100", "0x88a8"), "0x8100", flap, "VLAN", "The VLAN tag type, with vlan-filtering on. Frames of the old type stop matching at once."),
		f("group-fwd-mask", schema.Int(0, 65535), 0, live, general, "Link-local groups 01:80:c2:00:00:0X to forward, one bit for each X. The kernel refuses bits 0 to 2: STP, pause and LACP."),
		f("no-linklocal-learn", yesNo, false, live, general, "Don't learn addresses from link-local frames."),
		f("max-learned-entries", schema.Or(schema.Int(1, 1<<32-1), "unlimited"), "unlimited", live, general, "Most addresses to learn. Static ones don't count."),
		f("multicast-querier", yesNo, false, live, "Multicast", "Send IGMP and MLD queries when no other querier is heard, so snooping keeps working."),
		f("querier-uses-bridge-address", yesNo, false, live, "Multicast", "Source the queries from the bridge's own address rather than 0.0.0.0."),
		f("multicast-router", schema.Enum("no", "temporary-query", "permanent"), "temporary-query", live, "Multicast", "Whether the bridge's own port counts as a multicast router: learned from queries, always, or never."),
		f("igmp-version", schema.Enum("2", "3"), "2", live, "Multicast", "The IGMP version of the bridge's queries."),
		f("mld-version", schema.Enum("1", "2"), "1", live, "Multicast", "The MLD version of the bridge's queries."),
		f("last-member-query-count", schema.Int(1, 1<<31-1), 2, live, "Multicast", "Queries sent after a leave before a group goes."),
		f("last-member-interval", schema.Duration(10*time.Millisecond, time.Hour), "1s", live, "Multicast", "Between those queries."),
		f("membership-interval", schema.Duration(10*time.Millisecond, 24*time.Hour), "4m20s", live, "Multicast", "How long a group stays with no report."),
		f("querier-interval", schema.Duration(10*time.Millisecond, 24*time.Hour), "4m15s", live, "Multicast", "How long another querier is believed to be there after its last query."),
		f("query-interval", schema.Duration(time.Second, 24*time.Hour), "2m5s", live, "Multicast", "Between general queries."),
		f("query-response-interval", schema.Duration(10*time.Millisecond, time.Hour), "10s", live, "Multicast", "How long hosts have to answer a query. Shorter than query-interval."),
		f("startup-query-count", schema.Int(1, 1<<31-1), 2, live, "Multicast", "Queries sent at start."),
		f("startup-query-interval", schema.Duration(time.Second, 24*time.Hour), "31s250ms", live, "Multicast", "Between those."),
		f("mcast-hash-max", schema.Int(1, 1<<31-1), 4096, live, "Multicast", "Most groups the bridge tracks."),
		f("mcast-vlan-snooping", yesNo, false, live, "Multicast", "Snoop per VLAN, as /interface/bridge/vlan sets. Needs vlan-filtering."),
		f("vlan-stats", yesNo, false, live, "VLAN", "Count traffic per VLAN."),
		f("vlan-stats-per-port", yesNo, false, live, "VLAN", "Count it per port as well. The kernel takes this only while no port has a VLAN."),
		f("mcast-stats", yesNo, false, live, "Multicast", "Count IGMP and MLD messages."),
		arpField("ARP on the bridge's own interface."),
		arpTimeoutField(),
	},
	Status: withRates(
		st("running", yesNo, "Up, with a carrier."),
		st("actual-mtu", mtuStatus, "The MTU in use."),
		st("l2mtu", mtuStatus, "Same as the MTU on Linux."),
		st("mac-address", schema.MAC, "The address in use."),
		st("bridge-id", anyStr, "This bridge's id."),
		st("root-bridge-id", anyStr, "The root bridge's id."),
		st("root-bridge", yesNo, "Whether this bridge is the root."),
		st("root-port", schema.Gauge("count"), "The port towards the root."),
		st("root-path-cost", schema.Gauge("count"), "The cost to the root."),
		st("topology-change", yesNo, "Whether a topology change is in progress."),
		st("port-count", schema.Gauge("count"), "Ports in this bridge, from the kernel."),
	),
	Actions: []schema.Action{schema.Action{Name: "monitor", Help: "Returns the current status.", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither}},
}

// BridgePort is one interface's membership of a bridge.
var BridgePort = schema.Object{
	Path: "/interface/bridge/port", Title: "Bridge ports", Kind: schema.Collection, Key: "interface",
	Help: "Membership of one interface in a bridge.",
	Fields: []schema.Field{
		req("interface", schema.IfName, flap, general, "The interface joining. An address on it stops working, so move it to the bridge."),
		req("bridge", schema.IfName, flap, general, "The bridge it joins."),
		f("pvid", schema.Int(1, 4094), 1, live, "VLAN", "VLAN for untagged frames, with vlan-filtering on."),
		f("frame-types", schema.Enum("admit-all", "admit-only-vlan-tagged"), "admit-all", live, "VLAN", "Whether untagged frames get a VLAN at all."),
		f("path-cost", schema.Or(schema.Int(1, 65535), "auto"), "auto", flap, "Spanning tree", "auto uses the kernel's table by speed."),
		f("priority", schema.Int(0, 240), 128, flap, "Spanning tree", "A multiple of 16."),
		f("learn", yesNo, true, live, general, "Learn source addresses here."),
		f("unknown-unicast-flood", yesNo, true, live, general, "Flood unknown unicast out of this port."),
		f("unknown-multicast-flood", yesNo, true, live, general, "Flood unknown multicast out of this port."),
		f("broadcast-flood", yesNo, true, live, general, "Flood broadcast out of this port."),
		f("hairpin", yesNo, false, live, general, "Send frames back out of the port they came in on."),
		f("bpdu-guard", yesNo, false, live, "Spanning tree", "Disable the port if it receives a BPDU."),
		f("fast-leave", yesNo, false, live, "Multicast", "Drop a group from this port at its leave, without the last-member queries. For a port with one host."),
		f("multicast-router", schema.Enum("no", "temporary-query", "permanent"), "temporary-query", live, "Multicast", "Whether a multicast router is behind this port: learned from queries, always, or never."),
		f("mcast-to-unicast", yesNo, false, live, "Multicast", "Send multicast out of this port as unicast to each member, as wireless needs."),
		f("mcast-max-groups", schema.Int(0, 1<<32-1), 0, live, "Multicast", "Most groups this port joins. 0 is no limit."),
		f("isolated", yesNo, false, live, general, "An isolated port can only reach ports that aren't isolated."),
		f("proxy-arp", yesNo, false, live, general, "Answer ARP for hosts the bridge knows, on this port."),
		f("neigh-suppress", yesNo, false, live, general, "Answer ARP and neighbour discovery for this port's hosts, rather than flooding it."),
		f("locked", yesNo, false, live, general, "Only forward from hosts with a static entry, as 802.1X uses."),
		f("mab", yesNo, false, live, general, "Learn locked hosts' addresses as blocked entries, for authentication by address. Needs locked and learn."),
		f("backup-port", schema.IfName, nil, live, general, "Another port of the bridge that takes this one's traffic while it has no carrier."),
		f("group-fwd-mask", schema.Int(0, 65535), 0, live, general, "Link-local groups to forward from this port, as on the bridge. The kernel refuses bit 1, pause."),
	},
	Status: []schema.StatusField{
		st("status", schema.Enum("inactive", "in-bridge"), "Whether the kernel has this interface in the bridge."),
		st("state", schema.StateWords("disabled=off,listening=info,learning=info,forwarding=ok,blocking=info"), "disabled, listening, learning, forwarding or blocking."),
		st("port-id", schema.ID, "The port's id."),
		st("actual-path-cost", schema.Gauge("count"), "The cost in use."),
	},
	Actions: []schema.Action{schema.Action{Name: "monitor", Help: "Returns the current status.", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither}},
}

// BridgeVLAN is one row of a VLAN-filtering bridge's table.
var BridgeVLAN = schema.Object{
	Path: "/interface/bridge/vlan", Title: "Bridge VLANs", Kind: schema.Collection,
	Help: "Which ports of a VLAN-filtering bridge carry which VLANs, tagged or untagged.",
	Fields: []schema.Field{
		req("bridge", schema.IfName, live, general, "The bridge."),
		{Name: "vlan-ids", Type: schema.ListType{Elem: schema.VLANRange, MinLen: 1, MaxLen: 4094, Unique: true}, Required: true, Impact: live, Group: general, Help: "VLANs or ranges, such as 10 or 20-29. Removing one ends that VLAN's traffic on its ports."},
		f("tagged", schema.Set(schema.IfName, 256), nil, live, general, "Ports carrying these VLANs tagged, which may include the bridge."),
		f("untagged", schema.Set(schema.IfName, 256), nil, live, general, "Ports carrying these VLANs untagged, which may include the bridge."),
		f("disabled", yesNo, false, live, general, "Removes the entries, which ends that VLAN's traffic on its ports."),
		f("mcast-snooping", yesNo, false, live, "Multicast", "IGMP and MLD snooping in these VLANs. Needs the bridge's mcast-vlan-snooping. Off, as on the bridge, as snooping with no querier stops multicast."),
		f("mcast-querier", yesNo, false, live, "Multicast", "Send queries in these VLANs when no other querier is heard."),
		f("mcast-igmp-version", schema.Enum("2", "3"), "2", live, "Multicast", "The IGMP version of the queries."),
		f("mcast-mld-version", schema.Enum("1", "2"), "1", live, "Multicast", "The MLD version of the queries."),
	},
	Status: []schema.StatusField{
		st("current-tagged", schema.List(schema.IfName, 256), "Tagged membership as the kernel holds it."),
		st("current-untagged", schema.List(schema.IfName, 256), "Untagged membership as the kernel holds it."),
		st("pvid-ports", schema.List(schema.IfName, 256), "Ports with one of these VLANs as their PVID."),
	},
}

// Bond is a bond of Ethernet-type ports.
var Bond = schema.Object{
	Path: "/interface/bond", Title: "Bond", Kind: schema.Collection, Key: "name",
	Help: "A bond of Ethernet-type ports, in any of the kernel's modes.",
	Fields: []schema.Field{
		nameField(live),
		req("mode", schema.Enum("balance-rr", "active-backup", "balance-xor", "broadcast", "802.3ad", "balance-tlb", "balance-alb"), restart, general, "The kernel needs the bond down and with no members to change it, so all members are released and re-added. The routes, nexthops and static neighbours the kernel deletes with the bond going down, on it and on its VLANs, are put back in the same commit."),
		{Name: "slaves", Type: schema.ListType{Elem: schema.IfName, MinLen: 1, MaxLen: 64, Unique: true}, Required: true, Impact: flap, Group: general, Help: "Members. Each added port flaps, as it must be down to join. Other members keep running."},
		f("mtu", mtuRange, 1500, flap, mtuGroup, "Written to every member in turn, and each resets on igb and e1000e."),
		f("mac-address", schema.MAC, nil, flap, general, "Without one, the first member's address."),
		f("miimon", ms(time.Hour), "100ms", live, "Monitoring", "MII polling interval. 0 is off. Excludes arp-interval."),
		f("link-monitoring", schema.Enum("mii", "arp", "none"), "mii", live, "Monitoring", "Which of miimon and arp-interval is in use."),
		f("up-delay", ms(time.Hour), "0s", live, "Monitoring", "A multiple of miimon. The kernel rounds down."),
		f("down-delay", ms(time.Hour), "0s", live, "Monitoring", "A multiple of miimon. The kernel rounds down."),
		f("lacp-rate", schema.Enum("slow", "fast"), "slow", flap, "LACP", "Needs the bond down, so the whole trunk stops. slow is 30s, fast is 1s."),
		f("lacp-mode", schema.Enum("active", "passive"), "active", flap, "LACP", "Needs the bond down."),
		f("xmit-hash-policy", schema.Enum("layer2", "layer2+3", "layer3+4", "encap2+3", "encap3+4", "vlan+srcmac"), "layer2", live, "Balancing", "How flows are spread over links. On a routed trunk, use layer2+3 or layer3+4."),
		f("min-links", schema.Int(0, 64), 0, live, general, "Carrier stays off below this many working links."),
		f("primary", schema.IfName, nil, live, "Failover", "Preferred member, in active-backup, balance-tlb and balance-alb."),
		f("primary-reselect", schema.Enum("always", "better", "failure"), "always", live, "Failover", "When the primary takes back over."),
		f("arp-interval", ms(time.Hour), "0s", live, "Monitoring", "ARP probing interval. 0 is off. Not in 802.3ad, balance-tlb or balance-alb."),
		f("arp-ip-targets", schema.Set(schema.IPType{Family: "ipv4"}, 16), nil, live, "Monitoring", "IPv4 addresses to probe."),
		f("ns-ip6-targets", schema.Set(schema.IPType{Family: "ipv6"}, 16), nil, live, "Monitoring", "IPv6 addresses to probe with neighbour solicitations."),
		f("arp-validate", schema.Enum("none", "active", "backup", "all", "filter", "filter_active", "filter_backup"), "none", live, "Monitoring", "Which replies count as proof of life."),
		f("arp-all-targets", schema.Enum("any", "all"), "any", live, "Monitoring", "Whether any or all targets must answer."),
		f("arp-missed-max", schema.Int(1, 255), 2, live, "Monitoring", "Missed probes before a link counts as down."),
		f("ad-select", schema.Enum("stable", "bandwidth", "count", "actor_port_prio"), "stable", flap, "LACP", "How the active aggregator is chosen. Needs the bond down."),
		f("lacp-system-id", schema.MAC, nil, flap, "LACP", "Without one, the bond's address."),
		f("lacp-system-priority", schema.Int(1, 65535), 65535, flap, "LACP", "The system priority sent to the partner."),
		f("fail-over-mac", schema.Enum("none", "active", "follow"), "none", restart, "Failover", "Needs the bond empty, so all members are released and re-added."),
		f("all-slaves-active", yesNo, false, live, general, "Deliver frames received on inactive members."),
		f("peer-notifications", schema.Int(0, 255), 1, live, "Failover", "Gratuitous ARPs and unsolicited neighbour adverts after a failover."),
		f("peer-notif-delay", ms(5*time.Minute), "0s", live, "Failover", "Delay between those."),
		f("lp-interval", schema.Int(1, 65535).In("s"), 1, live, "Balancing", "Seconds between learning packets, in balance-tlb and balance-alb."),
		f("packets-per-slave", schema.Int(0, 65535).In("packets"), 1, live, "Balancing", "In balance-rr. 0 picks randomly."),
		f("tlb-dynamic-lb", yesNo, true, flap, "Balancing", "Balance by load, in balance-tlb and balance-alb. Needs the bond down."),
		f("lacp-strict", yesNo, false, live, "LACP", "Keep the bond down without a partner. Refused at commit if this kernel lacks it."),
		f("member-prio", schema.Set(schema.MemberValue, 64), nil, live, "Failover", "Member priorities, as member=number, in active-backup, balance-tlb and balance-alb."),
		f("member-actor-port-prio", schema.Set(schema.MemberValue, 64), nil, live, "LACP", "LACP port priorities, as member=number. Refused at commit if this kernel lacks it."),
		f("lacp-user-key", schema.Int(0, 1023), 0, flap, "LACP", "The user part of the LACP key. Needs the bond down, so the whole trunk stops."),
		f("resend-igmp", schema.Int(0, 255), 1, live, "Failover", "IGMP reports sent after a failover."),
		f("coupled-control", yesNo, true, flap, "LACP", "Collecting and distributing are switched together. In 802.3ad. Needs the bond down."),
		f("broadcast-neighbor", yesNo, false, live, "LACP", "Send ARP and neighbour discovery out of every member. In 802.3ad."),
		f("member-queue-id", schema.Set(schema.MemberValue, 64), nil, live, "Balancing", "Transmit queue ids, as member=number. Unlisted members get 0."),
		arpField("ARP on the bond."),
		arpTimeoutField(),
	},
	Status: withRates(
		st("running", yesNo, "Up, with a carrier."),
		st("mode", anyStr, "The mode the kernel has."),
		st("active-ports", schema.List(schema.IfName, 64), "Members in active state."),
		st("inactive-ports", schema.List(schema.IfName, 64), "Members in backup state."),
		st("active-slave", anyStr, "The active member."),
		st("member-link", schema.List(anyStr, 64), "Each member's MII status."),
		st("member-link-failures", schema.List(anyStr, 64), "Each member's link failure count."),
		st("member-perm-mac", schema.List(anyStr, 64), "Each member's permanent address."),
		st("lacp-aggregator", anyStr, "The active aggregator and its port count."),
		st("lacp-actor-key", schema.Gauge("count"), "Our LACP key."),
		st("lacp-partner-key", schema.Gauge("count"), "The partner's LACP key."),
		st("lacp-partner-system-id", anyStr, "All zeroes means no partner, the most common LACP fault."),
		st("member-aggregator", schema.List(anyStr, 64), "A member on a different aggregator isn't carrying traffic with the rest."),
		st("member-actor-state", schema.List(anyStr, 64), "Each member's LACP state."),
		st("member-partner-state", schema.List(anyStr, 64), "The partner's LACP state, for each member."),
		st("member-churn-state", schema.List(anyStr, 64), "Each member's churn state, where the kernel gives it."),
		st("partner-sys-priority", schema.Gauge("count"), "The partner's system priority."),
	),
	Actions: []schema.Action{
		schema.Action{Name: "monitor", Help: "Returns the current status.", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither},
		schema.Action{Name: "monitor-slaves", Help: "Returns each member's LACP state.", Needs: "read", ReadOnly: true, Scope: schema.ScopeRow},
		{Name: "set-active-slave", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Fails over to the named member at once. In active-backup, balance-tlb and balance-alb.",
			Args: []schema.Field{req("member", schema.IfName, live, general, "The member to make active.")}},
		schema.Action{Name: "reset-counters", Impact: schema.ImpactDestroys, Help: "Stores a baseline, see /interface.", Scope: schema.ScopeEither},
	},
}

// Loopback is a dummy interface for addresses that must stay up.
var Loopback = schema.Object{
	Path: "/interface/loopback", Title: "Loopback", Kind: schema.Collection, Key: "name",
	Help: "A dummy interface for addresses that must stay up whatever the physical links do. Not the kernel's lo.",
	Fields: []schema.Field{
		nameField(live),
		f("mtu", mtuRange, 1500, live, mtuGroup, "The driver sets no limits of its own, so Flintwall enforces this range."),
		f("mac-address", schema.MAC, nil, live, general, "Without one, an address made once from this row's permanent id, so it's the same on every boot."),
	},
	Status: withRates(
		st("running", yesNo, "Up."),
		st("actual-mtu", mtuStatus, "The MTU in use."),
		st("mac-address", schema.MAC, "The address in use."),
	),
	Actions: []schema.Action{schema.Action{Name: "reset-counters", Impact: schema.ImpactDestroys, Help: "Stores a baseline, see /interface.", Scope: schema.ScopeEither}},
	Validate: func(c *schema.RowCheck) {
		if c.Get("name").Str() == "lo" {
			c.Error("E-IF-LO", "name", "not-lo", "lo is the kernel's own, and isn't managed here")
		}
	},
}

// Veth is a virtual Ethernet pair.
var Veth = schema.Object{
	Path: "/interface/veth", Title: "Veth", Kind: schema.Collection, Key: "name",
	Help: "A virtual Ethernet pair: whatever enters one end leaves the other. Both ends are made together, each is an interface of its own, and what's set here is set on both, apart from the names and addresses.",
	Fields: []schema.Field{
		nameField(live),
		req("peer-name", schema.IfName, live, general, "The other end's name. Set when the pair is made, and a change renames it."),
		f("mtu", mtuRange, 1500, live, mtuGroup, "Written to both ends, as a frame larger than the far end's MTU is dropped there."),
		f("mac-address", schema.MAC, nil, live, general, "Without one, an address made once from this row's id, the same on every boot."),
		f("peer-mac-address", schema.MAC, nil, live, general, "The other end's. Without one, made from this row's id too."),
		f("gro", onOffDrv, "driver", live, "Offload", "Generic receive offload, which a veth does in NAPI. The kernel's is off."),
		f("gro-list", onOffDrv, "driver", live, "Offload", "Receive offload of UDP into fraglist packets, which forwarding can split again cheaply."),
		f("udp-gro-forwarding", onOffDrv, "driver", live, "Offload", "Receive offload of UDP that's forwarded, not only what's for this box."),
		f("gso", onOffDrv, "driver", live, "Offload", "Generic segmentation offload: the stack builds large packets and splits them late. driver leaves the driver's choice."),
		f("tso", onOffDrv, "driver", live, "Offload", "TCP segmentation offload."),
		f("sg", onOffDrv, "driver", live, "Offload", "Scatter-gather. Segmentation offloads need it."),
		f("rx-checksum", onOffDrv, "driver", live, "Offload", "Let the NIC verify received checksums. driver leaves the driver's choice."),
		f("tx-checksum", onOffDrv, "driver", live, "Offload", "Let the NIC compute transmitted checksums. driver leaves the driver's choice."),
		f("rx-vlan", onOffDrv, "driver", live, "Offload", "VLAN tag stripping."),
		f("tx-vlan", onOffDrv, "driver", live, "Offload", "VLAN tag insertion."),
		f("rx-channels", schema.Int(1, 4096), nil, live, "Queues", "Receive queues in use, up to the number made with the pair, one per CPU. Unset leaves the kernel's, 1."),
		f("tx-channels", schema.Int(1, 4096), nil, live, "Queues", "Transmit queues in use, likewise. Unset leaves the kernel's, 1."),
		f("tx-queue-len", schema.Int(0, 1<<32-1).In("packets"), nil, live, "Queues", "Packets each end's device queue holds. Unset leaves the kernel's, 1000."),
		f("gso-max-size", schema.Size(1, 512*1024), nil, live, "Offload", "Largest packet the stack builds for segmentation offload. Unset leaves the kernel's."),
		f("gro-max-size", schema.Size(1, 512*1024), nil, live, "Offload", "Largest packet receive offload builds. Unset leaves the kernel's."),
		arpField("ARP on both ends."),
		arpTimeoutField(),
	},
	Status: withRates(
		st("running", yesNo, "Up, with a carrier, which needs both ends up."),
		st("actual-mtu", mtuStatus, "The MTU in use."),
		st("mac-address", schema.MAC, "The address in use."),
		st("peer", schema.IfName, "The other end, by the kernel's link."),
		st("peer-mac-address", schema.MAC, "The other end's address in use."),
		st("peer-running", yesNo, "The other end is up, with a carrier."),
		st("counters", anyStr, "See the rate fields."),
	),
	Actions: []schema.Action{schema.Action{Name: "reset-counters", Impact: schema.ImpactDestroys, Help: "Stores a baseline, see /interface.", Scope: schema.ScopeEither}},
}

// TetherProtocols are the USB network functions a tether can match, and TetherDrivers the kernel driver
// that binds each (A-3081). any is every one of them.
var (
	TetherProtocols = []string{"any", "rndis", "ncm", "ecm", "iphone"}
	TetherDrivers   = map[string]string{"rndis": "rndis_host", "ncm": "cdc_ncm", "ecm": "cdc_ether", "iphone": "ipheth"}
)

// sampled gives a pattern-checked string type the example the reference shows.
func sampled(t schema.StringType, s string) schema.StringType {
	t.Sample = s
	return t
}

// TetherProtocol is a tether row's protocol, any when unset.
func TetherProtocol(v schema.Value) string {
	if v.IsZero() {
		return "any"
	}
	return v.Str()
}

// USBTether is a phone's USB tethering, matched by its USB identity and given the row's name (A-3081).
var USBTether = schema.Object{
	Path: "/interface/usb-tether", Title: "USB tether", Kind: schema.Collection, Key: "name",
	Help: "A phone's USB tethering, as a WAN or any other interface. The row matches a USB network device by what is set under Match, unset meaning any, and gives it this name, however often it is unplugged and plugged back in and whatever name and address the kernel gives it. A row can wait for a phone that isn't there, as a standby backup: plug one in and it comes up configured. A phone no row matches stays down, with no address and in no zone.",
	Fields: []schema.Field{
		nameField(live),
		f("protocol", schema.Enum(TetherProtocols...), "any", flap, "Match", "The phone's USB network function: rndis (most Android phones), ncm (newer Android), ecm, iphone, or any of them."),
		f("vendor-id", sampled(schema.Matching(4, `^[0-9a-fA-F]{4}$`, "must be four hex digits, such as 18d1"), "18d1"), nil, flap, "Match", "The USB vendor id, as four hex digits. Unset matches any."),
		f("product-id", sampled(schema.Matching(4, `^[0-9a-fA-F]{4}$`, "must be four hex digits, such as 4ee3"), "4ee3"), nil, flap, "Match", "The USB product id, as four hex digits. Unset matches any."),
		f("serial", schema.String(126), nil, flap, "Match", "The device's USB serial number, as status usb-serial shows it. Unset matches any."),
		f("usb-port", sampled(schema.Matching(32, `^[0-9]+-[0-9]+(\.[0-9]+)*$`, "must be a USB port path, such as 1-2 or 3-1.4"), "1-2"), nil, flap, "Match", "The USB port it is plugged into, as status usb-port shows it. Unset matches any port."),
		f("expect-present", yesNo, false, live, general, "yes if the phone should always be plugged in: its absence is then an alarm. no for a standby, ready for a phone to be plugged in when needed, whose absence only shows in status."),
		f("usb-configuration", schema.Or(schema.Int(1, 255), "auto"), "auto", flap, "Match", "auto selects a configuration with a network function when the device's current one has none, as an iPhone needs; a number selects that configuration. A device with no row is never changed."),
		f("mac-address", schema.MAC, nil, flap, general, "A fixed address on the box's side. Without one, the device's own, which an Android phone may change on every connection."),
		f("mtu", schema.Or(mtuRange, "auto"), "auto", live, mtuGroup, "auto keeps the driver's, which for RNDIS comes from the phone."),
		f("tx-queue-len", schema.Int(0, 1<<32-1).In("packets"), nil, live, "Queues", "Packets the device queue holds. Unset leaves the kernel's."),
		f("ncm-rx-max", schema.Int(2048, 65536).In("bytes"), nil, flap, "NCM", "The largest transfer block the device may send, up to what it offers. Unset leaves the driver's. NCM only."),
		f("ncm-tx-max", schema.Int(2048, 65536).In("bytes"), nil, flap, "NCM", "The largest transfer block sent to the device, up to what it offers. Unset leaves the driver's. NCM only."),
		f("ncm-tx-timer", schema.Int(0, 4294967).In("us"), nil, live, "NCM", "How long the driver waits to fill a transfer block before sending it: 0, or 5 and up. Unset leaves the driver's. NCM only."),
		f("ncm-min-tx-packets", schema.Int(0, 65535).In("packets"), nil, live, "NCM", "Below this many frames a transfer block isn't padded to its full size. Unset leaves the driver's. NCM only."),
		f("ncm-ndp-to-end", yesNo, nil, live, "NCM", "Put the block's datagram table at its end, which some devices need. Unset leaves the driver's. NCM only."),
		arpField("ARP on the tether."),
		arpTimeoutField(),
	},
	Status: withRates(
		st("state", schema.Enum("running", "no-carrier", "disabled", "no-device"), "running; no-carrier; disabled; no-device when nothing plugged in matches."),
		st("present", yesNo, "A device matches and has this name."),
		st("running", yesNo, "Up, with a carrier."),
		st("actual-mtu", mtuStatus, "The MTU in use."),
		st("mac-address", schema.MAC, "The address in use."),
		st("orig-mac-address", schema.MAC, "The address the device gave."),
		st("driver", anyStr, "The kernel driver bound to it: rndis_host, cdc_ncm, cdc_ether or ipheth."),
		st("usb-vendor-id", anyStr, "The device's USB vendor id."),
		st("usb-product-id", anyStr, "The device's USB product id."),
		st("usb-serial", anyStr, "The device's USB serial number."),
		st("usb-manufacturer", anyStr, "The device's manufacturer string."),
		st("usb-product", anyStr, "The device's product string."),
		st("usb-port", anyStr, "The USB port it is plugged into."),
		st("usb-speed", anyStr, "The USB speed, in Mb/s."),
		st("usb-configuration", schema.Gauge("count"), "The configuration the device is in."),
		st("also-matching", schema.List(anyStr, 64), "Other devices this row matches but doesn't use, by USB port: they stay unconfigured. The device the row has keeps it; narrow the match to choose."),
		st("ncm", schema.List(anyStr, 32), "The NCM driver's values, as name=value, when the driver is cdc_ncm."),
		st("missing-reason", anyStr, "Why it isn't present."),
		st("iphone-pairing", schema.Enum("paired", "not-paired", "locked", "trust-waiting", "denied", "no-device", "error", "unknown", "unavailable"), "For an iPhone: whether it trusts this box. An iPhone carries no traffic until it does: paired; not-paired means run the pair action; locked and trust-waiting mean unlock the phone and tap Trust; unavailable means the image has no pairing tools."),
		st("iphone-message", anyStr, "For an iPhone: what to do about its pairing, in words."),
	),
	Actions: []schema.Action{schema.Action{Name: "reset-counters", Impact: schema.ImpactDestroys, Help: "Stores a baseline, see /interface.", Scope: schema.ScopeEither}, schema.Action{Name: "pair", Run: schema.RunJob, Help: "Pairs the iPhone this row has with this box, once: unlock the phone and tap Trust on it when it asks. The pairing is kept across reboots and updates and checked again each time the phone is plugged in. Answers with an error naming what to do when the phone is locked, nobody taps Trust in time, or Trust is refused.", Scope: schema.ScopeRow}},
}

func tunnelCommon(impName schema.Impact) []schema.Field {
	return []schema.Field{
		nameField(impName),
		f("allow-from", schema.Set(schema.String(64), 64), nil, live, "Firewall", "Zones allowed to reach this tunnel's outer traffic: a visible row in each zone -> self."),
		f("mss-clamp", schema.Or(schema.Int(536, 65495).In("bytes"), "none", "pmtu"), "none", live, "Firewall", "Shorthand for a clamp in both directions, shown as a mangle row in compile."),
	}
}

var (
	dscpOrInherit = schema.Or(schema.Int(0, 63), "inherit")
	fwmarkOrNone  = schema.Or(schema.Int(1, 1<<32-1), "none")
)

func tunnelStatus(s ...schema.StatusField) []schema.StatusField {
	return withRates(append(s,
		st("running", yesNo, "Up. A tunnel has no signal from the far end, so use /routing/check for that."),
		st("actual-mtu", mtuStatus, "The MTU in use."),
		st("rx-bytes", schema.Counter("bytes"), "Bytes received."),
		st("tx-bytes", schema.Counter("bytes"), "Bytes sent."),
		st("rx-errors", schema.Counter("count"), "Receive errors."),
		st("tx-errors", schema.Counter("count"), "Transmit errors."),
	)...)
}

// GRE is a point-to-point GRE tunnel.
var GRE = schema.Object{
	Path: "/interface/gre", Title: "GRE", Kind: schema.Collection, Key: "name",
	Help: "A point-to-point GRE tunnel carrying IP, on IPv4 or IPv6.",
	Fields: append(tunnelCommon(flap),
		f("mtu", schema.Or(schema.Int(1280, 65535).In("bytes"), "auto"), "auto", live, mtuGroup, "auto lets the kernel work it out from the underlying route."),
		f("local-address", schema.IP, nil, flap, "Tunnel", "Outer source address."),
		req("remote-address", schema.HostOrIP, flap, "Tunnel", "Outer destination: an address or a hostname."),
		f("interface", schema.IfName, nil, flap, "Tunnel", "Binds the outer packets to one device."),
		f("ttl", schema.Int(0, 255), 0, live, "Tunnel", "Outer TTL. 0 inherits."),
		f("dscp", dscpOrInherit, "inherit", live, "Tunnel", "DSCP on the outer packets, 0 to 63, or inherit to copy the inner packet's."),
		f("dont-fragment", yesNo, true, live, "Tunnel", "Set DF on the outer packet. Off can't go with a fixed TTL."),
		f("ignore-df", yesNo, false, live, "Tunnel", "Fragment the outer packet even when the inner one has DF."),
		f("key", schema.Or(schema.Int(0, 1<<32-1), "none"), "none", flap, "Tunnel", "The same key both ways."),
		f("checksum", yesNo, false, flap, "Tunnel", "GRE checksums both ways."),
		f("sequence", yesNo, false, flap, "Tunnel", "GRE sequence numbers both ways."),
		f("fwmark", fwmarkOrNone, "none", live, "Tunnel", "Marks the outer packets, so a routing rule can keep them out of the tunnel."),
	),
	Status:  tunnelStatus(st("current-remote-address", schema.LinkIP, "The address in use, which a hostname resolves to.")),
	Actions: []schema.Action{schema.Action{Name: "monitor", Help: "Returns the current status.", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither}},
}

// IPIP is a point-to-point IPv4-in-IPv4 tunnel.
var IPIP = schema.Object{
	Path: "/interface/ipip", Title: "IPIP", Kind: schema.Collection, Key: "name",
	Help: "A point-to-point IPv4-in-IPv4 tunnel.",
	Fields: append(tunnelCommon(flap),
		f("mtu", schema.Or(schema.Int(576, 65535).In("bytes"), "auto"), "auto", live, mtuGroup, "auto lets the kernel work it out."),
		f("local-address", schema.IPType{Family: "ipv4"}, nil, flap, "Tunnel", "Outer source address."),
		req("remote-address", schema.HostOrIPv4, flap, "Tunnel", "Outer destination: an IPv4 address or a hostname."),
		f("interface", schema.IfName, nil, flap, "Tunnel", "Binds the outer packets to one device."),
		f("ttl", schema.Int(0, 255), 0, live, "Tunnel", "Outer TTL. 0 inherits."),
		f("dscp", dscpOrInherit, "inherit", live, "Tunnel", "DSCP on the outer packets, 0 to 63, or inherit to copy the inner packet's."),
		f("dont-fragment", yesNo, true, live, "Tunnel", "Set DF on the outer packet."),
		f("fwmark", fwmarkOrNone, "none", live, "Tunnel", "Firewall mark put on the outer packets, so a routing rule can keep them out of the tunnel. none sets none."),
	),
	Status:  tunnelStatus(st("current-remote-address", schema.LinkIP, "The address in use.")),
	Actions: []schema.Action{schema.Action{Name: "monitor", Help: "Returns the current status.", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither}},
}

// SIT is an IPv6-in-IPv4 tunnel.
var SIT = schema.Object{
	Path: "/interface/sit", Title: "SIT", Kind: schema.Collection, Key: "name",
	Help: "An IPv6-in-IPv4 tunnel, for 6in4 and 6to4.",
	Fields: append(tunnelCommon(flap),
		f("mtu", schema.Or(schema.Int(1280, 65535).In("bytes"), "auto"), "auto", live, mtuGroup, "auto lets the kernel work it out."),
		f("local-address", schema.IPType{Family: "ipv4"}, nil, flap, "Tunnel", "Outer source address."),
		f("remote-address", schema.Or(schema.HostOrIPv4, "any"), "any", flap, "Tunnel", "Outer destination. any gives an automatic 6to4 tunnel."),
		f("interface", schema.IfName, nil, flap, "Tunnel", "Binds the outer packets to one device."),
		f("ttl", schema.Int(0, 255), 64, live, "Tunnel", "Outer TTL. 0 inherits."),
		f("dscp", dscpOrInherit, "inherit", live, "Tunnel", "DSCP on the outer packets, 0 to 63, or inherit to copy the inner packet's."),
		f("dont-fragment", schema.Enum("no", "inherit"), "inherit", live, "Tunnel", "inherit is path MTU discovery on, no is off."),
		f("mode", schema.Enum("ip6ip", "any"), "ip6ip", restart, "Tunnel", "What it carries inside. The kernel can't change it in place, so a change recreates the tunnel."),
		f("prefix-6rd", schema.PrefixType{Family: "ipv6"}, nil, flap, "6rd", "The provider's 6rd prefix, for remote-address any. Unset is 6to4's 2002::/16."),
		f("relay-prefix-6rd", schema.PrefixType{Family: "ipv4"}, nil, flap, "6rd", "The IPv4 prefix the provider's 6rd addresses come from, whose bits the IPv6 prefix leaves out."),
		f("fwmark", fwmarkOrNone, "none", live, "Tunnel", "Firewall mark put on the outer packets, so a routing rule can keep them out of the tunnel. none sets none."),
	),
	Status:  tunnelStatus(st("current-remote-address", schema.LinkIP, "The address in use.")),
	Actions: []schema.Action{schema.Action{Name: "monitor", Help: "Returns the current status.", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither}},
}

// VXLAN is a layer 2 segment over UDP.
var VXLAN = schema.Object{
	Path: "/interface/vxlan", Title: "VXLAN", Kind: schema.Collection, Key: "name",
	Help: "A VXLAN segment: a layer 2 interface over UDP. It usually joins a bridge.",
	Fields: append(tunnelCommon(flap),
		f("mtu", schema.Or(schema.Int(576, 65535).In("bytes"), "auto"), "auto", live, mtuGroup, "auto is the kernel's: 1500, or with an interface, what fits in it, its MTU less 50 bytes, or 70 on IPv6. A number must fit the same way."),
		f("mac-address", schema.Or(schema.MAC, "random"), "random", flap, general, "random is generated once from this row's permanent id, so it stays stable."),
		req("vni", schema.Int(1, 16777215), restart, "Segment", "The VXLAN network identifier, 1 to 16777215: both ends must use the same one. A change recreates the interface."),
		f("group", schema.IP, nil, restart, "Segment", "A multicast group to flood to. Needs interface."),
		f("interface", schema.IfName, nil, restart, "Segment", "The underlay device."),
		f("vtep", schema.Set(schema.IP, 256), nil, live, "Segment", "Remote tunnel endpoints that unknown and broadcast frames are copied to, one by one, when there is no multicast group. IPv6 vteps need local-address (or a group), as the kernel takes the outer family from it. Applies live."),
		f("port", schema.Int(1, 65535), 4789, restart, "Segment", "UDP destination port."),
		f("src-port-range", schema.ListType{Elem: schema.Int(1, 65535), MinLen: 2, MaxLen: 2}, nil, restart, "Segment", "Two ints, the lowest and highest UDP source port."),
		f("local-address", schema.IP, nil, restart, "Segment", "Outer source address."),
		f("ttl", schema.Or(schema.Int(0, 255), "auto"), "auto", restart, "Outer header", "TTL on the outer packets, 0 to 255, or auto for the kernel's choice."),
		f("dscp", dscpOrInherit, 0, restart, "Outer header", "DSCP on the outer packets, 0 to 63, or inherit to copy the inner packet's."),
		f("dont-fragment", schema.Enum("unset", "set", "inherit"), "unset", restart, "Outer header", "The DF bit on an IPv4 outer header: set always, unset never, or inherit from the inner packet. Ignored over IPv6."),
		f("checksum", yesNo, false, restart, "Outer header", "UDP checksums, on an IPv4 outer header."),
		f("learning", yesNo, true, restart, "Forwarding", "Learn remote addresses from traffic."),
		f("ageing", schema.Int(0, 1<<31).In("s"), 300, restart, "Forwarding", "Seconds a learned remote address stays in the forwarding table without traffic. 0 keeps it forever."),
		f("max-fdb-size", schema.Int(0, 1<<31).In("count"), 4096, restart, "Forwarding", "Largest forwarding table. 0 is unlimited."),
		f("proxy", yesNo, false, restart, "Forwarding", "Answer ARP in the driver."),
		f("flowlabel", schema.Int(0, 0xfffff), 0, restart, "Outer header", "Flow label of an IPv6 outer header."),
		f("udp6-zero-checksum-tx", yesNo, false, restart, "Outer header", "Send UDP with no checksum, on an IPv6 outer header."),
		f("udp6-zero-checksum-rx", yesNo, false, restart, "Outer header", "Take UDP with no checksum, on an IPv6 outer header."),
		f("rem-csum", schema.Enum("none", "rx", "tx", "both"), "none", restart, "Outer header", "Remote checksum offload, each way."),
		f("rsc", yesNo, false, restart, "Forwarding", "Route short circuit: send straight to the far end of a learned route."),
	),
	Status: tunnelStatus(
		st("mac-address", schema.MAC, "The address in use."),
		st("fdb", schema.List(anyStr, 4096), "Static and learned forwarding entries, and their remote endpoints."),
	),
	Actions: []schema.Action{
		schema.Action{Name: "monitor", Help: "Returns the current status.", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither},
		schema.Action{Name: "flush-fdb", Help: "Removes learned forwarding entries.", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow},
	},
}

// WireGuard is a WireGuard tunnel.
var WireGuard = schema.Object{
	Path: "/interface/wireguard", Title: "WireGuard", Kind: schema.Collection, Key: "name",
	Help:     "A WireGuard tunnel: one kernel interface with a key, a listen port and any number of peers, including none.",
	Allocate: []schema.PoolName{schema.PoolWGPort},
	Fields: append(tunnelCommon(flap),
		f("mtu", schema.Int(1280, 65456).In("bytes"), 1420, live, mtuGroup, "Changing it doesn't recreate the interface or reset any peer."),
		f("listen-port", schema.Or(schema.Int(1, 65535), "auto"), "auto", live, "Tunnel", "auto takes a number once, at creation, and keeps it for life. Peers sending to an old port stop reaching us until they update."),
		schema.Field{Name: "private-key", Type: schema.SecretType{Fingerprint: WGPublic, Check: wgKeyCheck, Generate: wgGenerate, AutoOnAdd: true}, Impact: flap, Group: "Tunnel",
			Help: "Base64, or auto to generate one. Never shown: a read gives the public key. A new key expires every peer's session."},
		f("fwmark", fwmarkOrNone, "none", live, "Tunnel", "Marks the encrypted packets, so a routing rule can keep them out of the tunnel."),
	),
	Status: withRates(
		st("public-key", schema.String(64), "Derived from the private key."),
		st("listen-port", schema.Gauge("count"), "The port in use."),
		st("running", yesNo, "Up. Says nothing about peers: their health is last-handshake."),
		st("mtu", mtuStatus, "The MTU in use."),
		st("fwmark", schema.Gauge("count"), "The mark in use."),
		st("peer-count", schema.Gauge("count"), "Peers in the kernel, so disabled ones aren't counted."),
		st("rx-bytes", schema.Counter("bytes"), "Bytes received, tunnel total."),
		st("tx-bytes", schema.Counter("bytes"), "Bytes sent, tunnel total."),
		st("managed-by", anyStr, "Who holds a managed value on this tunnel, such as addon:vpn-manager. The grant is the addon's own config row."),
	),
	Actions: []schema.Action{schema.Action{Name: "monitor", Help: "Returns tunnel and peer status.", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither}},
}

// WireGuardPeer is one remote peer on a tunnel.
var WireGuardPeer = schema.Object{
	Path: "/interface/wireguard/peer", Title: "WireGuard peers", Kind: schema.Collection,
	Help: "One remote peer on a tunnel. Allowed addresses never affect routing: routes go in /ip/route and /ipv6/route.",
	Fields: []schema.Field{
		req("interface", schema.Ref("/interface/wireguard"), flap, general, "The tunnel. Moving a peer is remove and add, and other peers aren't touched."),
		req("public-key", WGKey, flap, general, "Identifies the peer. Changing it is remove and add for this peer only."),
		f("name", schema.String(64), nil, live, general, "Used in logs and status."),
		f("endpoint-address", schema.HostOrIP, nil, live, "Endpoint", "An address or hostname. Empty means the peer is learned from its first valid packet."),
		f("endpoint-port", schema.Int(1, 65535), nil, live, "Endpoint", "Required with endpoint-address."),
		f("endpoint-refresh", schema.Enum("stale", "always", "no"), "stale", live, "Endpoint", "When a hostname is looked up again. stale only while the handshake is old, so a working tunnel is left alone."),
		f("endpoint-refresh-interval", schema.Duration(10*time.Second, time.Hour), "1m", live, "Endpoint", "How often to resolve while a refresh is due."),
		f("endpoint-stale-after", schema.Duration(30*time.Second, time.Hour), "3m", live, "Endpoint", "A handshake older than this counts as stale."),
		f("allowed-address", schema.Set(schema.Prefix, 1024), nil, live, "Peer", "Which addresses this peer may send from, and which peer gets a packet already in the tunnel. Installs no routes, on any setting."),
		{Name: "preshared-key", Type: schema.SecretType{Check: wgKeyCheck, Generate: wgGenerate, AllowNone: true}, Impact: live, Group: "Peer", Help: "Base64, none or auto. Never shown."},
		f("persistent-keepalive", schema.Int(0, 65535).In("s"), 0, live, "Peer", "Seconds between keepalives. 0 is off."),
		f("responder", yesNo, false, live, "Peer", "Answer handshakes without starting them, by programming no endpoint."),
		f("client-address", schema.Set(schema.InterfaceAddress, 16), nil, live, "Client config", "The far end's own addresses, for show-client-config. Changes nothing here."),
		f("client-dns", schema.Set(schema.IP, 8), nil, live, "Client config", "DNS servers for the far end, for show-client-config."),
		f("client-endpoint", schema.Matching(262, `^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):[0-9]{1,5}$`, "must be an address or a hostname with a port, such as 192.0.2.1:51820 or [2001:db8::1]:51820").WithSample("192.0.2.1:51820"), nil, live, "Client config", "This box as the far end should dial it, for show-client-config."),
		f("client-keepalive", schema.Int(0, 65535).In("s"), 0, live, "Client config", "The far end's keepalive, for show-client-config. 0 leaves it out."),
		f("client-listen-port", schema.Int(1, 65535), nil, live, "Client config", "The far end's own port, for show-client-config."),
		f("client-allowed-address", schema.Set(schema.Prefix, 64), []any{"0.0.0.0/0", "::/0"}, live, "Client config", "What the far end sends into the tunnel, for show-client-config."),
	},
	Status: []schema.StatusField{
		st("last-handshake", schema.Time, "When the peer last completed a handshake. Left out until it has."),
		{Name: "last-handshake-age", Type: schema.Timespan("s"), Watchable: true, Help: "Seconds since the last handshake, for a trigger's above=3m. With none yet, seconds since this peer was first seen in the kernel."},
		st("rx-rate", schema.Gauge("bit/s"), "Bits per second received from this peer."),
		st("tx-rate", schema.Gauge("bit/s"), "Bits per second sent to this peer."),
		st("rate-history", schema.JSON(1<<20), "The last 5 minutes at one sample per second."),
		st("rx", schema.Counter("bytes"), "Bytes. Kernel counters reset if the peer is removed and re-added."),
		st("tx", schema.Counter("bytes"), "Bytes."),
		st("current-endpoint-address", schema.LinkIP, "The source of the latest authenticated packet, so it shows roaming."),
		st("current-endpoint-port", schema.Gauge("count"), "As above."),
		st("endpoint-roamed", yesNo, "The current endpoint differs from the configured one."),
		st("endpoint-resolved", anyStr, "The address a hostname gave, and the last DNS error."),
		st("endpoint-last-resolve", schema.Time, "When DNS was last asked. Left out until it has been."),
		st("endpoint-last-change", schema.Time, "When an answer last moved the endpoint. Left out until it has."),
		st("allowed-address", schema.List(schema.InterfaceAddress, 1024), "As the kernel has it, so drift is visible."),
		st("persistent-keepalive", schema.Gauge("count"), "As the kernel has it."),
		st("has-preshared-key", yesNo, "Whether the kernel holds one. The key itself is dropped right after this comparison."),
		st("dynamic", yesNo, "Owned by the tunnel's managed-by."),
	},
	Actions: []schema.Action{
		schema.Action{Name: "resolve-endpoint", Help: "Looks a hostname endpoint up again now.", Scope: schema.ScopeRow},
		schema.Action{Name: "show-client-config", Shows: schema.ShowsLines, ShowsKey: "config", Help: "A config for the far end, from the client settings, with its private key left for the far end to put in and no preshared key.", Needs: "read", Also: []schema.Need{{Perm: "backup-secrets"}}, ReadOnly: true, Audited: true, Scope: schema.ScopeRow},
	},
}

// Objects returns every interface object type.
func Objects() []*schema.Object {
	return []*schema.Object{&Interface, &Ethernet, &VLAN, &Bridge, &BridgePort, &BridgeVLAN, &Bond, &Loopback, &Veth, &USBTether,
		&GRE, &IPIP, &SIT, &VXLAN, &WireGuard, &WireGuardPeer}
}

// The rules look at other objects, so they're attached here rather than in the
// declarations, which would be an initialisation cycle.
func init() {
	Ethernet.Validate = validateEthernet
	VLAN.Validate = validateVLAN
	Bridge.Validate = validateBridge
	BridgePort.Validate = validateBridgePort
	BridgeVLAN.Validate = validateBridgeVLAN
	Bond.Validate = validateBond
	Veth.Validate = validateVeth
	USBTether.Validate = validateTether
	GRE.Validate = validateGRE
	IPIP.Validate = validateIPTunnel
	SIT.Validate = validateIPTunnel
	VXLAN.Validate = validateVXLAN
	WireGuard.Validate = validateWireGuard
	WireGuardPeer.Validate = validatePeer
}
