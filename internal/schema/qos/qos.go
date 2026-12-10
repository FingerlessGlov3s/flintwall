// Package qos declares shaping and queueing: /queue/shaper (CAKE per interface and direction, with
// ingress through an IFB the core manages), /queue/htb (a hierarchy of rate-limited classes),
// /queue/interface (the queue on an interface with no shaper) and /queue/settings (the default
// qdisc). The catalogue is docs/spec/settings/qos.md.
package qos

import (
	"fmt"
	"hash/fnv"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// The paths.
const (
	ShaperPath    = "/queue/shaper"
	HTBPath       = "/queue/htb"
	InterfacePath = "/queue/interface"
	SettingsPath  = "/queue/settings"
)

const (
	live    = schema.Live
	flap    = schema.Flap
	restart = schema.Restart
	general = "General"
)

var anyStr = schema.String(1 << 16)
var anyList = schema.List(schema.String(1<<16), 0)
var counter = schema.Int(0, 1<<62)

func f(name string, t schema.Type, def any, impact schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Default: def, Impact: impact, Group: group, Help: help}
}

func req(name string, t schema.Type, impact schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Required: true, Impact: impact, Group: group, Help: help}
}

func st(name string, t schema.Type, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: t, Help: help}
}

// Mask is a 32-bit mark mask, written in hex as 0x00f00000.
var Mask = schema.Matching(10, `^0x[0-9a-fA-F]{1,8}$`, "must be a 32-bit mask in hex, such as 0x00f00000").WithSample("0x00f00000")

// CheckRate is a rate-by-check entry: a /routing/check name and the bandwidth while it's up.
var CheckRate = schema.Matching(96, `^[A-Za-z0-9][A-Za-z0-9._-]*=[0-9]+[kKmMgGtT]?$`, "must be check=bandwidth, such as wan-a=50M").WithSample("wan-a=50M")

// CEThreshold is fq_codel's ce_threshold_selector, value/mask over the DS field's byte.
var CESelector = schema.Matching(9, `^0x[0-9a-fA-F]{1,2}/0x[0-9a-fA-F]{1,2}$`, "must be value/mask, such as 0x01/0x03").WithSample("0x01/0x03")

// Presets are CAKE's rtt keywords, from tc-cake(8).
var Presets = map[string]time.Duration{
	"datacentre": 100 * time.Microsecond, "lan": time.Millisecond, "metro": 10 * time.Millisecond, "regional": 30 * time.Millisecond,
	"internet": 100 * time.Millisecond, "oceanic": 300 * time.Millisecond, "satellite": time.Second, "interplanetary": 3600 * time.Second,
}

var presetNames = []string{"datacentre", "lan", "metro", "regional", "internet", "oceanic", "satellite", "interplanetary"}

// Schemes are tc-cake(8)'s overhead keywords: overhead, ATM or PTM, and MPU.
var Schemes = map[string]struct {
	Overhead int
	ATM      string
	MPU      int
}{
	"conservative":    {48, "atm", 0},
	"pppoa-vcmux":     {10, "atm", 0},
	"pppoa-llc":       {14, "atm", 0},
	"pppoe-vcmux":     {32, "atm", 0},
	"pppoe-llcsnap":   {40, "atm", 0},
	"bridged-vcmux":   {24, "atm", 0},
	"bridged-llcsnap": {32, "atm", 0},
	"ipoa-vcmux":      {8, "atm", 0},
	"ipoa-llcsnap":    {16, "atm", 0},
	"pppoe-ptm":       {30, "ptm", 0},
	"bridged-ptm":     {22, "ptm", 0},
	"docsis":          {18, "none", 64},
	"ethernet":        {38, "none", 84},
}

var schemeNames = []string{"none", "raw", "conservative", "ethernet", "docsis", "pppoe-ptm", "bridged-ptm", "pppoa-vcmux", "pppoa-llc",
	"pppoe-vcmux", "pppoe-llcsnap", "bridged-vcmux", "bridged-llcsnap", "ipoa-vcmux", "ipoa-llcsnap"}

// The most a rate can be: CAKE and HTB take 64 bits of bytes a second, and nothing real is near 1 Tbit/s.
const maxRate = 1_000_000_000_000

// fq's rates are 32 bits of bytes a second, and all ones is "no limit" (code) sch_fq.c, so the
// most that can be asked for is one byte a second less, in bits.
const fqMaxRate = 8 * (1<<32 - 2)

// TinMarkMask is the mark's tin field (settings/firewall.md's layout): bits 20 to 23.
const TinMarkMask = 0x00f00000

// tinStatus is a CAKE qdisc's per-tin stats, on a shaper and on an HTB class with a CAKE leaf.
var tinStatus = []schema.StatusField{
	st("tin", anyList, "Each tin's name, in tin order. The other tin- fields are lists in the same order."),
	st("tin-threshold", anyList, "The rate each tin is entitled to before it must yield to others, in bits a second."),
	st("tin-target", anyList, "Each tin's delay target, in microseconds."), st("tin-interval", anyList, "Each tin's control interval, in microseconds."),
	st("tin-peak-delay", anyList, "The longest recent queue delay in each tin, in microseconds."), st("tin-average-delay", anyList, "The average recent queue delay in each tin, in microseconds."), st("tin-sparse-delay", anyList, "The recent delay of each tin's sparse flows, in microseconds: the base delay."),
	st("tin-backlog-bytes", anyList, "Bytes waiting in each tin now."), st("tin-backlog-packets", anyList, "Packets waiting in each tin now. The kernel doesn't report this per tin on 6.18, so it is always empty."),
	st("tin-packets", anyList, "Packets sent from each tin since the qdisc was made."), st("tin-bytes", anyList, "Bytes sent from each tin since the qdisc was made."),
	st("tin-drops", anyList, "Packets each tin dropped to keep its delay down, since the qdisc was made."), st("tin-marks", anyList, "Packets each tin marked with ECN instead of dropping."), st("tin-ack-drops", anyList, "TCP ACKs each tin dropped as redundant, by ack-filter."),
	st("tin-sparse-flows", anyList, "Flows in each tin that send little and get served first."), st("tin-bulk-flows", anyList, "Flows in each tin that send a lot and take their turn."), st("tin-unresponsive-flows", anyList, "Flows in each tin that keep sending despite drops."),
	st("tin-way-indirect", anyList, "Times a flow found its slot taken and used another one in CAKE's flow hash table."), st("tin-way-miss", anyList, "Times a new flow had to be given a fresh slot in CAKE's flow hash table."), st("tin-way-collision", anyList, "Times two flows had to share a slot because the hash table was full of busy ones. A high count means flows aren't fully isolated."),
	st("tin-max-length", anyList, "The largest packet each tin has handled, in bytes."), st("tin-quantum", anyList, "Bytes each tin's flows may send per round, as CAKE worked it out for the rate."),
}

var shaperStatus = append([]schema.StatusField{
	st("state", schema.StateWords("active=ok,waiting=warning,disabled=off,error=error").Detailed(), "active, waiting (the interface isn't there), disabled or error, with the error."),
	st("attached-to", anyStr, "The device the CAKE qdisc is on: the interface, its lower device with attach-to-lower, or for ingress the IFB."),
	st("ifb", anyStr, "The IFB an ingress row's traffic is redirected to. Empty on egress."),
	st("reattach-count", schema.Counter("count"), "How often the qdisc was put back on an interface that went and came back, since the core started."),
	st("last-reattach", schema.Time, "When that last happened."),
	st("offload-state", schema.StateWords("not-offloaded=off,offload-bypass=warning"), "not-offloaded, or offload-bypass when the firewall's flowtable holds a device beneath a PPPoE or VLAN interface this shapes."),
	st("sent-bytes", schema.Counter("bytes"), "Bytes the qdisc has sent, from its own counters. Left out when it could not be read."),
	st("sent-packets", schema.Counter("packets"), "Packets the qdisc has sent. Left out when it could not be read."),
	st("dropped", schema.Counter("packets"), "Packets the qdisc has dropped, to keep delay down or because it was full. Left out when it could not be read."),
	st("overlimits", schema.Counter("count"), "Times the qdisc held a packet back because of its rate. Left out when it could not be read."),
	st("requeues", schema.Counter("count"), "Times a packet was handed back to the qdisc because the device wasn't ready. Left out when it could not be read."),
	st("backlog-bytes", schema.Gauge("bytes"), "Bytes waiting in the qdisc now. Left out when it could not be read."),
	st("backlog-packets", schema.Gauge("packets"), "Packets waiting in the qdisc now. Left out when it could not be read."),
	st("memory-used", schema.Gauge("bytes"), "Bytes of memory CAKE's queues hold now. Left out when it could not be read."),
	st("memory-limit", schema.Gauge("bytes"), "Bytes of memory CAKE's queues may use, from memlimit. Left out when it could not be read."),
	st("capacity-estimate", schema.Gauge("bit/s"), "Bits a second. With autorate-ingress, the estimate; otherwise the bandwidth. Left out when it could not be read."),
	st("min-network-size", schema.Gauge("bytes-whole"), "The smallest packet seen, in bytes, before overhead is added. Left out when it could not be read."), st("max-network-size", schema.Gauge("bytes-whole"), "The largest packet seen, in bytes, before overhead is added. Left out when it could not be read."),
	st("min-adjusted-size", schema.Gauge("bytes-whole"), "The smallest packet seen, in bytes, with overhead and mpu applied. Left out when it could not be read."), st("max-adjusted-size", schema.Gauge("bytes-whole"), "The largest packet seen, in bytes, with overhead and mpu applied. Left out when it could not be read."),
	st("average-network-offset", schema.Gauge("bytes"), "The average offset, in bytes, that CAKE's overhead and framing compensation added to a packet. Left out when it could not be read."),
	st("drop-rate", anyStr, "Drops over packets sent, since the last read of this status."),
}, tinStatus...)

// Shaper is CAKE on one interface, one direction.
var Shaper = schema.Object{
	Path: ShaperPath, Title: "Shapers", Kind: schema.Collection,
	Help: "CAKE per interface and direction. egress is the interface's root qdisc. ingress is CAKE on an IFB the core makes, with the interface's arriving traffic redirected to it. An interface that goes and comes back, as a PPP session does, gets its shaping again with no commit.",
	Fields: []schema.Field{
		req("interface", schema.IfName, restart, general, "The interface. It needn't exist yet."),
		req("direction", schema.Enum("egress", "ingress"), restart, general, "egress shapes what leaves, ingress what arrives."),
		f("bandwidth", schema.Or(schema.Rate(1000, maxRate), "unlimited"), "unlimited", live, general, "The rate, in bits a second. unlimited doesn't shape, and keeps CAKE's flow isolation."),
		f("autorate-ingress", schema.Bool, false, live, general, "Estimate the capacity from arriving traffic, with bandwidth as the first estimate."),
		f("rtt", schema.Or(schema.Duration(time.Millisecond, 3600*time.Second), presetNames...), "internet", live, general, "The round trip CAKE tunes for: a duration, or one of tc-cake(8)'s presets."),
		f("target", schema.Or(schema.Duration(time.Millisecond, time.Second), "auto"), "auto", live, general, "CAKE's delay target, which tc doesn't set apart from rtt. auto is rtt / 20, as tc sets it."),
		f("flow-mode", schema.Enum("flowblind", "srchost", "dsthost", "hosts", "flows", "dual-srchost", "dual-dsthost", "triple-isolate"), "triple-isolate", live, general, "How flows and hosts are kept apart. With NAT, usually dual-srchost on egress and dual-dsthost on ingress."),
		f("nat", schema.Bool, false, live, general, "Look up NAT before isolating flows, so hosts behind it are told apart."),
		f("wash", schema.Bool, false, live, general, "Clear DSCP after queuing, not ECN."),
		f("split-gso", schema.Bool, true, live, general, "Split GSO super-packets. Off can raise throughput above 10 Gbit/s."),
		f("ack-filter", schema.Enum("none", "filter", "aggressive"), "none", live, general, "Drop TCP ACKs a later one makes redundant, for a slow upstream."),
		f("ingress-mode", schema.Bool, nil, live, general, "Count dropped packets as sent, and keep two packets a flow. Unset is yes on ingress and no on egress."),
		f("diffserv", schema.Enum("besteffort", "diffserv3", "diffserv4", "diffserv8", "precedence"), "diffserv3", live, general, "How DSCP picks a tin."),
		f("overhead-scheme", schema.Enum(schemeNames...), "none", live, "Overhead", "One of tc-cake(8)'s keywords. none uses overhead and mpu alone, raw compensates nothing."),
		f("ether-vlan", schema.Int(0, 8), 0, live, "Overhead", "VLAN tags on the link: 4 bytes each, added to the overhead."),
		f("overhead", schema.Int(-64, 256).In("bytes"), nil, live, "Overhead", "Bytes added to each packet's network-layer size, in place of the scheme's."),
		f("mpu", schema.Int(0, 256).In("bytes"), 0, live, "Overhead", "Each packet counts as at least this many bytes. 0 leaves the scheme's."),
		f("atm", schema.Enum("none", "atm", "ptm"), "none", live, "Overhead", "Cell framing compensation. none leaves the scheme's."),
		f("fwmark", schema.Or(Mask, "tin-mark"), nil, live, "Classify", "A packet mark mask whose value, shifted down, picks the tin: 1 is the first. tin-mark is the mark's tin field, which a mangle row's mark-tin sets."),
		f("memlimit", schema.Or(schema.Size(65536, 1<<32-1), "auto"), "auto", live, general, "The most memory CAKE's queue may use. auto is worked out from bandwidth and rtt."),
		f("ifb-name", schema.Or(schema.IfName, "auto"), "auto", restart, "Ingress", "The IFB's name. auto is ifb- and the interface, or ifb and a hash when that's too long. The same across reconnects."),
		f("rate-by-check", schema.List(CheckRate, 16), nil, live, general, "check=bandwidth entries: while a /routing/check is up, the first such entry's bandwidth is used in place of bandwidth, for two paths that share an interface."),
		f("attach-to-lower", schema.Bool, false, restart, general, "Put the qdisc on the real device beneath a PPPoE or VLAN interface, which flow offload doesn't bypass. It then carries everything on that device."),
	},
	Status: shaperStatus,
	Actions: []schema.Action{
		{Name: "reattach", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Put the qdisc, clsact and redirect back now."},
		{Name: "reset-stats", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Replace the qdisc, which zeroes its counters and briefly flushes its queue."},
		{Name: "compile", Shows: schema.ShowsLines, ShowsKey: "commands", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither, Help: "The tc commands the running config makes for this row, without applying them."},
	},
}

// QueueTypes are what /queue/interface puts on an interface.
var QueueTypes = []string{"fq_codel", "fq", "cake", "fq_pie", "pie", "codel", "sfq", "pfifo", "bfifo", "pfifo_fast", "noqueue"}

// ParamTypes says which type each type-specific setting belongs to (E-QOS-07).
var ParamTypes = map[string][]string{}

func typed(name string, t schema.Type, impact schema.Impact, help string, types ...string) schema.Field {
	ParamTypes[name] = types
	return f(name, t, nil, impact, strings.Join(types, ", "), help)
}

var usecs = schema.Int(0, 1<<31-1).In("us")

// Interface is the queue on one interface with no shaper.
var Interface = schema.Object{
	Path: InterfacePath, Title: "Interface queues", Kind: schema.Collection, Key: "interface",
	Help: "The qdisc on an interface no /queue/shaper egress row shapes: its type, one per hardware queue or one for the device, and the driver's byte queue limits. With no row, an interface has /queue/settings default-qdisc.",
	Fields: []schema.Field{
		req("interface", schema.IfName, restart, general, "The interface. Reapplied when it comes back, as a shaper is."),
		f("type", schema.Enum(QueueTypes...), "fq_codel", flap, general, "The qdisc. cake here is CAKE with no rate, for its flow isolation. Changing it replaces the qdisc, which drops what's queued."),
		f("multiqueue", schema.Bool, true, restart, general, "With more than one transmit queue: an mq root with this qdisc on each queue. no puts one qdisc over the whole device."),
		f("limit", schema.Int(1, 1<<32-1), nil, live, general, "The queue's limit: packets, or bytes for bfifo. Unset leaves the qdisc's."),
		typed("fq-codel-flows", schema.Int(1, 65536), flap, "Flow queues. Set when the qdisc is made, so a change replaces it.", "fq_codel"),
		typed("fq-codel-target", schema.Duration(time.Millisecond, 10*time.Second), live, "Delay target.", "fq_codel"),
		typed("fq-codel-interval", schema.Duration(time.Millisecond, 100*time.Second), live, "Window for the target.", "fq_codel"),
		typed("fq-codel-quantum", schema.Size(64, 1<<20), live, "Bytes a flow sends each round.", "fq_codel"),
		typed("fq-codel-ecn", schema.Bool, live, "Mark ECN rather than drop.", "fq_codel"),
		typed("fq-codel-ce-threshold", schema.Duration(time.Millisecond, 10*time.Second), live, "Mark CE above this delay, for DCTCP-style senders.", "fq_codel"),
		typed("fq-codel-ce-threshold-selector", CESelector, live, "Limits ce-threshold to packets whose DS byte matches value/mask.", "fq_codel"),
		typed("fq-codel-memory-limit", schema.Size(1<<16, 1<<32-1), live, "Bytes the queue may use.", "fq_codel"),
		typed("fq-codel-drop-batch", schema.Int(1, 1<<16).In("packets"), live, "Packets dropped at once when over the limit.", "fq_codel"),
		typed("fq-maxrate", schema.Rate(1000, fqMaxRate), live, "The most a flow may send, in bits a second, up to about 34 Gbit/s.", "fq"),
		typed("fq-flow-limit", schema.Int(1, 1<<20).In("packets"), live, "Packets a flow may queue.", "fq"),
		typed("fq-quantum", schema.Size(64, 1<<20), live, "Bytes a flow may send each round, before the next flow's turn.", "fq"),
		typed("fq-initial-quantum", schema.Size(64, 1<<24), live, "Bytes a new flow may send on its first turn.", "fq"),
		typed("fq-pacing", schema.Bool, live, "Pace flows at their socket's rate.", "fq"),
		typed("fq-horizon", schema.Duration(time.Millisecond, 3600*time.Second), live, "How far ahead a timestamp may be.", "fq"),
		typed("fq-horizon-drop", schema.Bool, live, "Drop a packet beyond the horizon, rather than cap its time.", "fq"),
		typed("fq-buckets", schema.Int(16, 1<<18), flap, "Hash buckets, a power of 2. Set when the qdisc is made.", "fq"),
		typed("fq-ce-threshold", schema.Duration(time.Millisecond, 10*time.Second), live, "Mark CE above this delay.", "fq"),
		typed("fq-low-rate-threshold", schema.Rate(1000, fqMaxRate), live, "Flows slower than this are paced per packet, up to about 34 Gbit/s.", "fq"),
		typed("fq-orphan-mask", schema.Int(0, 1<<32-1), live, "Mask applied to the hash of a packet with no local socket, such as forwarded traffic, to pick its flow. A lower mask puts more such flows in the same queue.", "fq"),
		typed("fq-timer-slack", usecs, live, "Timer slack for pacing, in microseconds.", "fq"),
		typed("fq-refill-delay", schema.Duration(time.Millisecond, 10*time.Second), live, "How long a flow's credit waits before it refills.", "fq"),
		typed("fq-priomap", schema.List(schema.Int(0, 2), 16), live, "Sixteen bands, 0 to 2, one for each packet priority.", "fq"),
		typed("fq-weights", schema.List(schema.Int(1, 1<<30), 3), live, "Three weights, one for each band.", "fq"),
		typed("pie-target", schema.Duration(time.Millisecond, 10*time.Second), live, "Delay target.", "pie", "fq_pie"),
		typed("pie-tupdate", schema.Duration(time.Millisecond, 10*time.Second), live, "How often the drop probability is updated.", "pie", "fq_pie"),
		typed("pie-alpha", schema.Int(0, 32), live, "How strongly the drop probability reacts to the delay being away from target. Higher reacts faster.", "pie", "fq_pie"),
		typed("pie-beta", schema.Int(0, 32), live, "How strongly the drop probability reacts to the delay rising or falling. Higher reacts faster.", "pie", "fq_pie"),
		typed("pie-ecn", schema.Bool, live, "Mark ECN rather than drop.", "pie", "fq_pie"),
		typed("pie-bytemode", schema.Bool, live, "Scale the drop probability by packet size.", "pie", "fq_pie"),
		typed("pie-dq-rate-estimator", schema.Bool, live, "Estimate delay from the departure rate rather than timestamps.", "pie", "fq_pie"),
		typed("pie-flows", schema.Int(1, 65536), flap, "Flow queues. Set when the qdisc is made.", "fq_pie"),
		typed("pie-quantum", schema.Size(64, 1<<20), live, "Bytes a flow sends each round.", "fq_pie"),
		typed("pie-memory-limit", schema.Size(1<<16, 1<<32-1), live, "Bytes the queue may use.", "fq_pie"),
		typed("pie-ecn-prob", schema.Int(0, 100).In("percent"), live, "Above this drop probability, in percent, ECN packets are dropped too.", "fq_pie"),
		typed("codel-target", schema.Duration(time.Millisecond, 10*time.Second), live, "Delay target.", "codel"),
		typed("codel-interval", schema.Duration(time.Millisecond, 100*time.Second), live, "Window for the target.", "codel"),
		typed("codel-ecn", schema.Bool, live, "Mark ECN rather than drop.", "codel"),
		typed("codel-ce-threshold", schema.Duration(time.Millisecond, 10*time.Second), live, "Mark CE above this delay.", "codel"),
		typed("sfq-perturb", schema.Duration(time.Second, 3600*time.Second), live, "How often the hash changes. Unset never changes it.", "sfq"),
		typed("sfq-quantum", schema.Size(64, 1<<20), live, "Bytes a flow sends each round.", "sfq"),
		typed("sfq-divisor", schema.Int(16, 65536), flap, "Hash table size, a power of 2. Set when the qdisc is made.", "sfq"),
		typed("sfq-headdrop", schema.Bool, live, "Drop from the head of a full flow, not the tail.", "sfq"),
		typed("sfq-depth", schema.Int(1, 127).In("packets"), live, "Packets a flow may queue.", "sfq"),
		f("bql-limit-max", schema.Or(schema.Size(0, 1<<30), "auto"), "auto", live, "Byte queue limits", "The most bytes the driver may hold, on each transmit queue. auto is the kernel's own default, which a limit set before goes back to."),
		f("bql-limit-min", schema.Or(schema.Size(0, 1<<30), "auto"), "auto", live, "Byte queue limits", "The least. auto is the kernel's own default, 0."),
		f("bql-hold-time", schema.Duration(time.Millisecond, 100*time.Second), nil, live, "Byte queue limits", "How long the limit holds before it can shrink. Unset is the kernel's own default, a second."),
		f("tx-queue-len", schema.Int(0, 1<<32-1).In("packets"), nil, live, general, "Packets the device queue holds, IFLA_TXQLEN: the same as the interface's own setting. Unset leaves it."),
	},
	Status: []schema.StatusField{
		st("applied", anyList, "The qdisc tree as the kernel has it, root and children, as kind, handle and parent."),
		st("hardware-queues", anyStr, "How many transmit and receive queues the device has, from the kernel."),
		st("sent-bytes", schema.Counter("bytes"), "Bytes the device's root qdisc has sent. Left out when it could not be read."), st("sent-packets", schema.Counter("packets"), "Packets the device's root qdisc has sent. Left out when it could not be read."), st("dropped", schema.Counter("packets"), "Packets it has dropped. Left out when it could not be read."),
		st("overlimits", schema.Counter("count"), "Times it held a packet back because of its rate. Left out when it could not be read."), st("requeues", schema.Counter("count"), "Times a packet was handed back because the device wasn't ready. Left out when it could not be read."), st("backlog", schema.Gauge("bytes"), "Bytes waiting in the qdisc now. Left out when it could not be read."),
		st("ecn-marks", schema.Counter("count"), "Packets marked with ECN instead of dropped. Empty for a qdisc type that doesn't report it. Left out when it could not be read."), st("new-flows", schema.Counter("count"), "Flows served first as new ones. Empty for a qdisc type that doesn't report it. Left out when it could not be read."), st("drop-overlimit", schema.Counter("packets"), "Packets dropped because the queue was over its limit. Empty for a qdisc type that doesn't report it. Left out when it could not be read."),
		st("queues", anyList, "Each hardware queue's qdisc and its counters, with multiqueue=yes."),
		st("bql-limit", anyList, "Each transmit queue's current byte limit: how many bytes the driver will hold before it stops taking more."), st("bql-inflight", anyList, "Each transmit queue's bytes handed to the driver and not yet sent."),
	},
}

// Settings is the default qdisc.
var Settings = schema.Object{
	Path: SettingsPath, Title: "Queue settings", Kind: schema.Singleton,
	Help: "The qdisc an interface with no /queue row gets.",
	Fields: []schema.Field{
		f("default-qdisc", schema.Enum("fq_codel", "fq", "cake", "pfifo_fast", "sfq", "fq_pie", "pie", "codel"), "fq_codel", live, general, "net.core.default_qdisc. The kernel gives it to interfaces made after it changes, so the core puts it on the config's interfaces that already exist and have no /queue row."),
	},
	Status: []schema.StatusField{
		st("kernel-default-qdisc", anyStr, "What net.core.default_qdisc holds, or that this network namespace has none, as only the first one does."),
	},
}

var htbFQ = []schema.Field{
	f("fq-codel-limit", schema.Int(1, 1<<20).In("packets"), 10240, live, "Leaf qdisc", "Packets the leaf's fq_codel may hold."),
	f("fq-codel-flows", schema.Int(1, 65536), 1024, flap, "Leaf qdisc", "Flow queues. Set when the qdisc is made, so a change replaces it."),
	f("fq-codel-target", schema.Duration(time.Millisecond, 10*time.Second), "5ms", live, "Leaf qdisc", "Delay target."),
	f("fq-codel-interval", schema.Duration(time.Millisecond, 100*time.Second), "100ms", live, "Leaf qdisc", "Window for the target."),
	f("fq-codel-quantum", schema.Size(64, 1<<20), 1514, live, "Leaf qdisc", "Bytes a flow sends each round."),
	f("fq-codel-ecn", schema.Bool, true, live, "Leaf qdisc", "Mark ECN rather than drop."),
	f("fq-codel-ce-threshold", schema.Duration(time.Millisecond, 10*time.Second), nil, live, "Leaf qdisc", "Mark CE above this delay."),
	f("fq-codel-ce-threshold-selector", CESelector, nil, live, "Leaf qdisc", "Limits ce-threshold to packets whose DS byte matches value/mask."),
	f("fq-codel-memory-limit", schema.Size(1<<16, 1<<32-1), 32<<20, live, "Leaf qdisc", "Bytes the queue may use."),
	f("fq-codel-drop-batch", schema.Int(1, 1<<16).In("packets"), 64, live, "Leaf qdisc", "Packets dropped at once when over the limit."),
}

// htbCake is a CAKE leaf's settings: a shaper's, less the ones that move a rate or place the qdisc
// (bandwidth, autorate-ingress, rate-by-check, attach-to-lower, ifb-name), with cake- names because a
// class row has its own overhead and mpu for HTB's rate (A-831).
var htbCake = []schema.Field{
	f("cake-flow-mode", schema.Enum("flowblind", "srchost", "dsthost", "hosts", "flows", "dual-srchost", "dual-dsthost", "triple-isolate"), "triple-isolate", live, "Leaf CAKE", "Leaf with leaf-qdisc=cake: how flows and hosts are kept apart, as a shaper's flow-mode. With NAT, usually dual-srchost on egress and dual-dsthost on ingress."),
	f("cake-nat", schema.Bool, false, live, "Leaf CAKE", "Look up NAT before isolating flows, so hosts behind it are told apart."),
	f("cake-wash", schema.Bool, false, live, "Leaf CAKE", "Clear DSCP after queuing, not ECN."),
	f("cake-split-gso", schema.Bool, true, live, "Leaf CAKE", "Split GSO super-packets."),
	f("cake-ack-filter", schema.Enum("none", "filter", "aggressive"), "none", live, "Leaf CAKE", "Drop TCP ACKs a later one makes redundant."),
	f("cake-ingress-mode", schema.Bool, nil, live, "Leaf CAKE", "Count dropped packets as sent, and keep two packets a flow. Unset is yes under an ingress root and no under an egress one."),
	f("cake-diffserv", schema.Enum("besteffort", "diffserv3", "diffserv4", "diffserv8", "precedence"), "diffserv3", live, "Leaf CAKE", "How DSCP picks a tin."),
	f("cake-rtt", schema.Or(schema.Duration(time.Millisecond, 3600*time.Second), presetNames...), "internet", live, "Leaf CAKE", "The round trip CAKE tunes for: a duration, or one of tc-cake(8)'s presets."),
	f("cake-target", schema.Or(schema.Duration(time.Millisecond, time.Second), "auto"), "auto", live, "Leaf CAKE", "CAKE's delay target. auto is cake-rtt / 20."),
	f("cake-overhead-scheme", schema.Enum(schemeNames...), "none", live, "Leaf CAKE", "One of tc-cake(8)'s overhead keywords. none uses cake-overhead and cake-mpu alone, raw compensates nothing."),
	f("cake-ether-vlan", schema.Int(0, 8), 0, live, "Leaf CAKE", "VLAN tags on the link: 4 bytes each, added to the overhead."),
	f("cake-overhead", schema.Int(-64, 256).In("bytes"), nil, live, "Leaf CAKE", "Bytes CAKE adds to each packet's network-layer size, in place of the scheme's. Not the class's overhead, which is for HTB's rate."),
	f("cake-mpu", schema.Int(0, 256).In("bytes"), 0, live, "Leaf CAKE", "CAKE counts each packet as at least this many bytes. 0 leaves the scheme's."),
	f("cake-atm", schema.Enum("none", "atm", "ptm"), "none", live, "Leaf CAKE", "Cell framing compensation. none leaves the scheme's."),
	f("cake-fwmark", schema.Or(Mask, "tin-mark"), nil, live, "Leaf CAKE", "A packet mark mask whose value, shifted down, picks the tin: 1 is the first. tin-mark is the mark's tin field."),
	f("cake-memlimit", schema.Or(schema.Size(65536, 1<<32-1), "auto"), "auto", live, "Leaf CAKE", "The most memory the leaf's CAKE may use. auto is CAKE's own default."),
}

// HTB is a qdisc row or a class row of a hierarchy.
var HTB = schema.Object{
	Path: HTBPath, Title: "HTB", Kind: schema.Collection, Key: "name",
	Help:     "A hierarchy of rate-limited classes, for guarantees CAKE doesn't give. One root row per interface and direction, with class rows under it. Traffic picks a class by its packet mark, or by a mangle row's set-priority naming the class's handle.",
	Allocate: []schema.PoolName{schema.PoolHTBClass},
	Fields: append([]schema.Field{
		req("kind", schema.Enum("root", "class"), restart, general, "root is the qdisc, class a class under it."),
		req("name", schema.Matching(64, `^[A-Za-z0-9][A-Za-z0-9._-]*$`, "must be a name: letters, digits, dots, dashes and underscores"), live, general, "The row's name, which parent and default-class refer to."),
		f("interface", schema.IfName, nil, restart, general, "Root: the interface. Reattached the same way as a shaper."),
		f("direction", schema.Enum("egress", "ingress"), "egress", restart, general, "Root: ingress goes through an IFB, as a shaper's does."),
		f("default-class", schema.String(64), nil, flap, general, "Root: the class unclassified traffic goes to. Unset sends it to HTB's direct queue, unshaped."),
		f("r2q", schema.Int(1, 1<<16), 10, flap, general, "Root: divides a class's rate into its quantum."),
		f("direct-qlen", schema.Int(1, 1<<32-1).In("packets"), nil, flap, general, "Root: packets the direct queue holds. Unset is the device's queue length."),
		f("hw-offload", schema.Bool, false, restart, general, "Root: offload to the NIC, where the driver can. A driver that can't fails the commit with its error."),
		f("parent", schema.Or(schema.String(64), "root"), nil, flap, general, "Class: the class above it, or root."),
		f("classid", schema.Enum("auto"), "auto", live, general, "Allocated stably per row, never by position. Status shows it."),
		f("rate", schema.Rate(1000, maxRate), nil, live, general, "Class: the guaranteed rate, in bits a second."),
		f("ceil", schema.Rate(1000, maxRate), nil, live, general, "Class: the most it may borrow up to. Unset is rate."),
		f("burst", schema.Or(schema.Size(1, 1<<30), "auto"), "auto", live, general, "Class: bytes it may send at once above rate. auto is tc's: rate over HZ plus an MTU."),
		f("cburst", schema.Or(schema.Size(1, 1<<30), "auto"), "auto", live, general, "Class: the same above ceil."),
		f("prio", schema.Int(0, 7), 0, live, general, "Leaf class: lower borrows spare rate first. Not on a class with classes under it, as the kernel keeps only a leaf's."),
		f("quantum", schema.Size(1, 1<<30), nil, live, general, "Leaf class: bytes it sends each round. Unset is rate / r2q. Not on a class with classes under it."),
		f("overhead", schema.Int(0, 1024).In("bytes"), 0, live, general, "Class: bytes added to each packet for the rate."),
		f("mpu", schema.Size(0, 1024), 0, live, general, "Class: each packet counts as at least this many bytes."),
		f("linklayer", schema.Enum("ethernet", "atm", "adsl"), "ethernet", live, general, "Class: atm and adsl count 53-byte cells."),
		f("packet-mark", schema.List(schema.String(64), 64), nil, flap, general, "Class: packets with these marks, from /firewall/mangle's mark-packet, go here, by a fw filter."),
		f("leaf-qdisc", schema.Enum("fq_codel", "cake", "sfq", "pfifo", "bfifo"), "fq_codel", flap, "Leaf qdisc", "Class with no children: the qdisc under it. cake has no rate here, as HTB shapes; its cake- settings are below."),
	}, append(htbFQ, htbCake...)...),
	Status: append([]schema.StatusField{
		st("handle", anyStr, "Root: the qdisc's handle. Class: its classid, which a mangle set-priority can name."),
		st("state", schema.StateWords("active=ok,waiting=warning,disabled=off,error=error").Detailed(), "active, waiting (the interface isn't there), disabled or error."),
		st("sent-bytes", schema.Counter("bytes"), "Bytes this qdisc or class has sent. Left out when it could not be read."), st("sent-packets", schema.Counter("packets"), "Packets this qdisc or class has sent. Left out when it could not be read."), st("dropped", schema.Counter("packets"), "Packets it has dropped. Left out when it could not be read."), st("overlimits", schema.Counter("count"), "Times it held a packet back because of its rate. Left out when it could not be read."), st("requeues", schema.Counter("count"), "Times a packet was handed back because the device wasn't ready. Left out when it could not be read."),
		st("rate-now", schema.Gauge("bit/s"), "Bits a second, from the kernel's rate estimator. Left out when it could not be read."), st("packet-rate-now", schema.Gauge("packet/s"), "Packets a second. Left out when it could not be read."),
		st("backlog-bytes", schema.Gauge("bytes"), "Bytes waiting in it now. Left out when it could not be read."), st("backlog-packets", schema.Gauge("packets"), "Packets waiting in it now. Left out when it could not be read."),
		st("lended", schema.Counter("count"), "Class: packets sent within its own rate. Left out when it could not be read."), st("borrowed", schema.Counter("count"), "Class: packets sent on its parent's spare rate. Left out when it could not be read."), st("giants", schema.Counter("count"), "Class: packets larger than the biggest size its rate table covers, which the kernel still sent but counted at the table's largest size, so its rate is slightly off. Left out when it could not be read."),
		st("tokens", schema.Gauge("count"), "Class: the rate bucket's tokens now, in the kernel's time units. Negative means it is over its rate. Left out when it could not be read."), st("ctokens", schema.Gauge("count"), "Class: the ceil bucket's tokens now, in the kernel's time units. Negative means it is over its ceil. Left out when it could not be read."),
		st("fq-codel-new-flows", schema.Counter("count"), "Leaf fq_codel: flows that started and were served first. Left out when it could not be read."), st("fq-codel-old-flows", schema.Counter("count"), "Leaf fq_codel: flows that had used up their first turn and wait in line. Left out when it could not be read."), st("fq-codel-drop-overlimit", schema.Counter("count"), "Leaf fq_codel: packets dropped because the queue was over limit or memory-limit. Left out when it could not be read."), st("fq-codel-ecn-mark", schema.Counter("count"), "Leaf fq_codel: packets marked with ECN instead of dropped. Left out when it could not be read."),
	}, tinStatus...),
	Actions: []schema.Action{
		{Name: "compile", Shows: schema.ShowsLines, ShowsKey: "commands", Needs: "read", ReadOnly: true, Scope: schema.ScopeEither, Help: "The tc commands the running config makes for this row's hierarchy, without applying them."},
	},
}

// Objects returns the queue objects.
func Objects() []*schema.Object { return []*schema.Object{&Shaper, &HTB, &Interface, &Settings} }

func init() {
	Shaper.Validate = validateShaper
	Interface.Validate = validateInterface
	HTB.Validate = validateHTB
}

// AutoIFB is the IFB's name when ifb-name is auto: ifb- and the interface, or ifb and a hash of it
// when that's over 15 characters. Stable, so a reconnect finds the same one.
func AutoIFB(iface string) string {
	if n := "ifb-" + iface; len(n) <= 15 {
		return n
	}
	h := fnv.New32a()
	h.Write([]byte(iface))
	return fmt.Sprintf("ifb%08x", h.Sum32())
}

// IFBName is a row's IFB.
func IFBName(r schema.Row) string {
	if v := get(&Shaper, r, "ifb-name"); !v.IsWord("auto") && !v.IsZero() {
		return v.Str()
	}
	return AutoIFB(r.Get("interface").Str())
}

// get reads a field with its default.
func get(o *schema.Object, r schema.Row, name string) schema.Value {
	if v := r.Get(name); !v.IsZero() {
		return v
	}
	if f := o.Field(name); f != nil && f.Default != nil {
		v, err := f.Type.Normalize(f.Default)
		if err == nil {
			return v
		}
	}
	return schema.Value{}
}

// Get reads a field of one of these objects with its default.
func Get(o *schema.Object, r schema.Row, name string) schema.Value { return get(o, r, name) }

// ParseCheckRate splits check=bandwidth.
func ParseCheckRate(s string) (check string, bps int64, ok bool) {
	name, rate, found := strings.Cut(s, "=")
	if !found {
		return "", 0, false
	}
	v, err := schema.Rate(1000, maxRate).Normalize(rate)
	if err != nil {
		return "", 0, false
	}
	return name, v.Int(), true
}

// ParseMask reads a mask in hex.
func ParseMask(s string) uint32 {
	n, _ := strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 32)
	return uint32(n)
}
