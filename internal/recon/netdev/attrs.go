// Package netdev is the reconciler for network interfaces and what sits on them: links,
// tunnels, WireGuard, addresses, neighbours and IP settings. What's pure here runs on any
// OS, and what touches the kernel is in the _linux files.
package netdev

import (
	"encoding/binary"
	"hash/fnv"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// Kernel attribute numbers, from if_link.h on linux-lts 6.18. They're numbers here rather
// than the x/sys names, so planning and its tests run on any OS. A Linux test checks them
// against x/sys.
const (
	iflaVlanID       = 1
	iflaVlanFlags    = 2
	iflaVlanProtocol = 5

	iflaBrForwardDelay            = 1
	iflaBrHelloTime               = 2
	iflaBrMaxAge                  = 3
	iflaBrAgeingTime              = 4
	iflaBrStpState                = 5
	iflaBrPriority                = 6
	iflaBrVlanFiltering           = 7
	iflaBrRootID                  = 10
	iflaBrBridgeID                = 11
	iflaBrRootPort                = 12
	iflaBrRootPathCost            = 13
	iflaBrTopologyChange          = 14
	iflaBrTopologyChangeD         = 15
	iflaBrVlanProtocol            = 8
	iflaBrGroupFwdMask            = 9
	iflaBrMcastRouter             = 22
	iflaBrMcastSnooping           = 23
	iflaBrMcastQueryIfaddr        = 24
	iflaBrMcastQuerier            = 25
	iflaBrMcastHashMax            = 27
	iflaBrMcastLastMemberCnt      = 28
	iflaBrMcastStartupQueryCnt    = 29
	iflaBrMcastLastMemberIntvl    = 30
	iflaBrMcastMembershipIntvl    = 31
	iflaBrMcastQuerierIntvl       = 32
	iflaBrMcastQueryIntvl         = 33
	iflaBrMcastQueryResponseIntvl = 34
	iflaBrMcastStartupQueryIntvl  = 35
	iflaBrVlanDefaultPvid         = 39
	iflaBrVlanStatsEnabled        = 41
	iflaBrMcastStatsEnabled       = 42
	iflaBrMcastIgmpVersion        = 43
	iflaBrMcastMldVersion         = 44
	iflaBrVlanStatsPerPort        = 45
	iflaBrMultiBoolopt            = 46
	iflaBrFdbMaxLearned           = 49

	brBooloptNoLLLearn         = 1 << 0
	brBooloptMcastVlanSnooping = 1 << 1

	iflaBrportState          = 1
	iflaBrportPriority       = 2
	iflaBrportCost           = 3
	iflaBrportMode           = 4
	iflaBrportGuard          = 5
	iflaBrportLearning       = 8
	iflaBrportUnicast        = 9
	iflaBrportFastLeave      = 7
	iflaBrportProxyARP       = 10
	iflaBrportPortID         = 17
	iflaBrportMcastRouter    = 25
	iflaBrportMcast          = 27
	iflaBrportMcastToUcast   = 28
	iflaBrportBroadcast      = 30
	iflaBrportGroupFwdMask   = 31
	iflaBrportNeighSuppress  = 32
	iflaBrportIsolated       = 33
	iflaBrportBackupPort     = 34
	iflaBrportLocked         = 39
	iflaBrportMab            = 40
	iflaBrportMcastMaxGroups = 42

	iflaBondMode            = 1
	iflaBondActiveSlave     = 2
	iflaBondMiimon          = 3
	iflaBondUpdelay         = 4
	iflaBondDowndelay       = 5
	iflaBondArpInterval     = 7
	iflaBondArpIPTarget     = 8
	iflaBondArpValidate     = 9
	iflaBondArpAllTargets   = 10
	iflaBondPrimary         = 11
	iflaBondPrimaryReselect = 12
	iflaBondFailOverMac     = 13
	iflaBondXmitHashPolicy  = 14
	iflaBondNumPeerNotif    = 16
	iflaBondAllSlavesActive = 17
	iflaBondMinLinks        = 18
	iflaBondLpInterval      = 19
	iflaBondPacketsPerSlave = 20
	iflaBondAdLacpRate      = 21
	iflaBondAdSelect        = 22
	iflaBondAdInfo          = 23
	iflaBondAdActorSysPrio  = 24
	iflaBondAdActorSystem   = 26
	iflaBondTlbDynamicLb    = 27
	iflaBondPeerNotifDelay  = 28
	iflaBondAdLacpActive    = 29
	iflaBondMissedMax       = 30
	iflaBondNsIP6Target     = 31
	iflaBondResendIgmp      = 15
	iflaBondAdUserPortKey   = 25
	iflaBondCoupledControl  = 32
	iflaBondBroadcastNeigh  = 33
	iflaBondSlaveQueueID    = 5

	iflaBondAdInfoAggregator = 1
	iflaBondAdInfoNumPorts   = 2
	iflaBondAdInfoActorKey   = 3
	iflaBondAdInfoPartnerKey = 4
	iflaBondAdInfoPartnerMac = 5

	iflaBondSlaveState          = 1
	iflaBondSlaveMiiStatus      = 2
	iflaBondSlaveLinkFailures   = 3
	iflaBondSlavePermHwaddr     = 4
	iflaBondSlaveAdAggregatorID = 6
	iflaBondSlaveAdActorState   = 7
	iflaBondSlaveAdPartnerState = 8
	iflaBondSlavePrio           = 9
	iflaBondSlaveActorPortPrio  = 10

	iflaGreLink     = 1
	iflaGreIflags   = 2
	iflaGreOflags   = 3
	iflaGreIkey     = 4
	iflaGreOkey     = 5
	iflaGreLocal    = 6
	iflaGreRemote   = 7
	iflaGreTTL      = 8
	iflaGreTos      = 9
	iflaGrePmtudisc = 10
	iflaGreFlowinfo = 12
	iflaGreFlags    = 13
	iflaGreIgnoreDf = 19
	iflaGreFwmark   = 20

	iflaIptunLink     = 1
	iflaIptunLocal    = 2
	iflaIptunRemote   = 3
	iflaIptunTTL      = 4
	iflaIptunTos      = 5
	iflaIptunProto    = 9
	iflaIptunPmtudisc = 10
	iflaIptunFwmark   = 20

	iflaVxlanID        = 1
	iflaVxlanGroup     = 2
	iflaVxlanLink      = 3
	iflaVxlanLocal     = 4
	iflaVxlanTTL       = 5
	iflaVxlanTos       = 6
	iflaVxlanLearning  = 7
	iflaVxlanAgeing    = 8
	iflaVxlanLimit     = 9
	iflaVxlanPortRange = 10
	iflaVxlanProxy     = 11
	iflaVxlanPort      = 15
	iflaVxlanGroup6    = 16
	iflaVxlanLocal6    = 17
	iflaVxlanUDPCsum   = 18
	iflaVxlanDf        = 29
	iflaVxlanRSC       = 12
	iflaVxlanZeroTx6   = 19
	iflaVxlanZeroRx6   = 20
	iflaVxlanRemTx     = 21
	iflaVxlanRemRx     = 22
	iflaVxlanLabel     = 26

	iflaIptun6rdPrefix         = 11
	iflaIptun6rdRelayPrefix    = 12
	iflaIptun6rdPrefixLen      = 13
	iflaIptun6rdRelayPrefixLen = 14

	greCsum = 0x8000
	greKey  = 0x2000
	greSeq  = 0x1000

	ip6TnlFUseOrigTclass = 0x2

	vlanFlagReorderHdr    = 0x1
	vlanFlagGVRP          = 0x2
	vlanFlagLooseBinding  = 0x4
	vlanFlagMVRP          = 0x8
	vlanFlagBridgeBinding = 0x10
	iflaVlanEgressQos     = 3
	iflaVlanIngressQos    = 4
	iflaVlanQosMapping    = 1

	ipprotoIPIP = 4
	ipprotoIPv6 = 41

	iflaGSOMaxSize = 41
	iflaGROMaxSize = 58
)

// attrClass says how the kernel lets an attribute change, which is what a change costs.
type attrClass int

const (
	attrLive     attrClass = iota // changes in place
	attrDown                      // refused while the link is up
	attrEmpty                     // refused unless the link is down and has no members
	attrRecreate                  // fixed at creation
)

// Attr is one netlink attribute Flintwall wants on a link, in the kernel's own encoding, so
// comparing it with what the kernel reports is byte for byte.
type Attr struct {
	Field string // the schema field this comes from, for the preview
	ID    uint16
	Val   []byte
	// Reads is what the kernel reports back, when that isn't what it was given.
	Reads []byte
	// Mask, on a u32, compares only these bits, where the kernel keeps its own in the rest.
	Mask uint32
	// Ref names an interface, whose index is the value. It's resolved at apply time.
	Ref   string
	Class attrClass
	// Nested holds items of a nested attribute, numbered from 0 as the kernel numbers them.
	Nested [][]byte
	// Item, if set, is the type of every nested item instead, and their order doesn't count.
	Item uint16
	// Unset marks the zero that stands for a setting a row leaves out: it is compared, so a value
	// the kernel still holds from an earlier row is found and taken off, and a change writes it, but
	// a new link is made without it.
	Unset bool
}

// unsetAttr is the attribute of an optional setting a row does not set: zero, of the kernel's width.
func unsetAttr(field string, id uint16, class attrClass, width int) Attr {
	return Attr{Field: field, ID: id, Val: make([]byte, width), Class: class, Unset: true}
}

func u8(v int64) []byte { return []byte{byte(v)} }
func u16(v int64) []byte {
	b := make([]byte, 2)
	binary.NativeEndian.PutUint16(b, uint16(v))
	return b
}
func u32(v int64) []byte {
	b := make([]byte, 4)
	binary.NativeEndian.PutUint32(b, uint32(v))
	return b
}
func be16(v int64) []byte {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, uint16(v))
	return b
}
func be32(v int64) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(v))
	return b
}

func boolByte(b bool) []byte {
	if b {
		return []byte{1}
	}
	return []byte{0}
}

func nativeU16(b []byte) uint16 {
	if len(b) < 2 {
		return 0
	}
	return binary.NativeEndian.Uint16(b)
}

func nativeU32(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return binary.NativeEndian.Uint32(b)
}

func beU16(b []byte) uint16 {
	if len(b) < 2 {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func ipBytes(s string) []byte {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return nil
	}
	return a.AsSlice()
}

func millis(v schema.Value) int64 {
	d, _ := schema.ParseDuration(v.Str())
	return d.Milliseconds()
}

func centis(v schema.Value) int64 { return millis(v) / 10 }

func strList(v schema.Value) []string {
	items := v.Items()
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.Str()
	}
	return out
}

// stableMAC gives a row a locally administered address derived from its permanent id: the
// same on every boot, so anything keyed on it stays put, with nothing extra to store.
func stableMAC(id string) string {
	h := fnv.New64a()
	h.Write([]byte(id))
	s := h.Sum64()
	b := make([]byte, 6)
	binary.BigEndian.PutUint32(b, uint32(s>>16))
	binary.BigEndian.PutUint16(b[4:], uint16(s))
	b[0] = b[0]&0xfe | 0x02
	const hex = "0123456789abcdef"
	var sb strings.Builder
	for i, c := range b {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteByte(hex[c>>4])
		sb.WriteByte(hex[c&15])
	}
	return sb.String()
}

func enumIndex(s string, words ...string) int64 {
	for i, w := range words {
		if s == w {
			return int64(i)
		}
	}
	return 0
}

func dscpToTOS(v schema.Value) int64 {
	if v.IsWord("inherit") {
		return 1 // TOS inherit bit, as ip-tunnel writes "tos inherit"
	}
	return v.Int() << 2
}

func vlanAttrs(r schema.EffRow) (attrs []Attr, parent string) {
	proto := int64(0x8100)
	if r.Get("protocol").Str() == "802.1ad" {
		proto = 0x88a8
	}
	var flags uint32
	if r.Get("reorder-hdr").Bool() {
		flags |= vlanFlagReorderHdr
	}
	if r.Get("loose-binding").Bool() {
		flags |= vlanFlagLooseBinding
	}
	if r.Get("mvrp").Bool() {
		flags |= vlanFlagMVRP
	}
	if r.Get("bridge-binding").Bool() {
		flags |= vlanFlagBridgeBinding
	}
	all := uint32(vlanFlagReorderHdr | vlanFlagLooseBinding | vlanFlagGVRP | vlanFlagMVRP | vlanFlagBridgeBinding)
	fb := make([]byte, 8)
	binary.NativeEndian.PutUint32(fb, flags)
	binary.NativeEndian.PutUint32(fb[4:], all)
	// The kernel takes only the flags it knows in the mask, and reports the mask as all ones.
	rb := make([]byte, 8)
	binary.NativeEndian.PutUint32(rb, flags)
	binary.NativeEndian.PutUint32(rb[4:], 0xffffffff)
	return []Attr{
		{Field: "vlan-id", ID: iflaVlanID, Val: u16(r.Get("vlan-id").Int()), Class: attrRecreate},
		{Field: "protocol", ID: iflaVlanProtocol, Val: be16(proto), Class: attrRecreate},
		{Field: "reorder-hdr", ID: iflaVlanFlags, Val: fb, Reads: rb, Class: attrLive},
		qosAttr("ingress-qos-map", iflaVlanIngressQos, strList(r.Get("ingress-qos-map"))),
		qosAttr("egress-qos-map", iflaVlanEgressQos, strList(r.Get("egress-qos-map"))),
	}, r.Get("parent").Str()
}

// qosAttr is a VLAN's priority map, FROM:TO pairs, in the order the kernel reports them: by
// FROM. The kernel reports only mappings to something other than 0, and keeps any it isn't
// told to change, so writing one goes with a 0 for each it has that isn't wanted, which the
// apply adds from what the kernel holds.
func qosAttr(field string, id uint16, pairs []string) Attr {
	type pm struct{ from, to uint32 }
	var list []pm
	for _, p := range pairs {
		a, b, _ := strings.Cut(p, ":")
		f, _ := strconv.ParseUint(a, 10, 32)
		t, _ := strconv.ParseUint(b, 10, 32)
		if t != 0 {
			list = append(list, pm{uint32(f), uint32(t)})
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].from < list[j].from })
	nested := [][]byte{}
	for _, m := range list {
		b := make([]byte, 8)
		binary.NativeEndian.PutUint32(b, m.from)
		binary.NativeEndian.PutUint32(b[4:], m.to)
		nested = append(nested, b)
	}
	return Attr{Field: field, ID: id, Nested: nested, Item: iflaVlanQosMapping}
}

func bridgeAttrs(r schema.EffRow) []Attr {
	stp := int64(0)
	if r.Get("protocol-mode").Str() == "stp" {
		stp = 1
	}
	return []Attr{
		// Timers go first: with STP on, the kernel range-checks them against what's set.
		{Field: "forward-delay", ID: iflaBrForwardDelay, Val: u32(centis(r.Get("forward-delay")))},
		{Field: "hello-time", ID: iflaBrHelloTime, Val: u32(centis(r.Get("hello-time")))},
		{Field: "max-message-age", ID: iflaBrMaxAge, Val: u32(centis(r.Get("max-message-age")))},
		{Field: "ageing-time", ID: iflaBrAgeingTime, Val: u32(centis(r.Get("ageing-time")))},
		{Field: "priority", ID: iflaBrPriority, Val: u16(r.Get("priority").Int())},
		{Field: "igmp-snooping", ID: iflaBrMcastSnooping, Val: boolByte(r.Get("igmp-snooping").Bool())},
		// Nothing joins a VLAN implicitly: every port is programmed explicitly.
		{Field: "vlan-filtering", ID: iflaBrVlanDefaultPvid, Val: u16(0)},
		{Field: "protocol-mode", ID: iflaBrStpState, Val: u32(stp)},
		{Field: "vlan-filtering", ID: iflaBrVlanFiltering, Val: boolByte(r.Get("vlan-filtering").Bool())},
		{Field: "ether-type", ID: iflaBrVlanProtocol, Val: be16(map[string]int64{"0x8100": 0x8100, "0x88a8": 0x88a8}[r.Get("ether-type").Str()])},
		{Field: "group-fwd-mask", ID: iflaBrGroupFwdMask, Val: u16(r.Get("group-fwd-mask").Int())},
		{Field: "max-learned-entries", ID: iflaBrFdbMaxLearned, Val: u32(orZero(r.Get("max-learned-entries"), "unlimited"))},
		{Field: "multicast-querier", ID: iflaBrMcastQuerier, Val: boolByte(r.Get("multicast-querier").Bool())},
		{Field: "querier-uses-bridge-address", ID: iflaBrMcastQueryIfaddr, Val: boolByte(r.Get("querier-uses-bridge-address").Bool())},
		{Field: "multicast-router", ID: iflaBrMcastRouter, Val: u8(enumIndex(r.Get("multicast-router").Str(), mcastRouter...))},
		{Field: "igmp-version", ID: iflaBrMcastIgmpVersion, Val: u8(enumNum(r.Get("igmp-version")))},
		{Field: "mld-version", ID: iflaBrMcastMldVersion, Val: u8(enumNum(r.Get("mld-version")))},
		{Field: "last-member-query-count", ID: iflaBrMcastLastMemberCnt, Val: u32(r.Get("last-member-query-count").Int())},
		{Field: "last-member-interval", ID: iflaBrMcastLastMemberIntvl, Val: u64(centis(r.Get("last-member-interval")))},
		{Field: "membership-interval", ID: iflaBrMcastMembershipIntvl, Val: u64(centis(r.Get("membership-interval")))},
		{Field: "querier-interval", ID: iflaBrMcastQuerierIntvl, Val: u64(centis(r.Get("querier-interval")))},
		{Field: "query-interval", ID: iflaBrMcastQueryIntvl, Val: u64(centis(r.Get("query-interval")))},
		{Field: "query-response-interval", ID: iflaBrMcastQueryResponseIntvl, Val: u64(centis(r.Get("query-response-interval")))},
		{Field: "startup-query-count", ID: iflaBrMcastStartupQueryCnt, Val: u32(r.Get("startup-query-count").Int())},
		{Field: "startup-query-interval", ID: iflaBrMcastStartupQueryIntvl, Val: u64(centis(r.Get("startup-query-interval")))},
		{Field: "mcast-hash-max", ID: iflaBrMcastHashMax, Val: u32(r.Get("mcast-hash-max").Int())},
		{Field: "vlan-stats", ID: iflaBrVlanStatsEnabled, Val: boolByte(r.Get("vlan-stats").Bool())},
		{Field: "vlan-stats-per-port", ID: iflaBrVlanStatsPerPort, Val: boolByte(r.Get("vlan-stats-per-port").Bool())},
		{Field: "mcast-stats", ID: iflaBrMcastStatsEnabled, Val: boolByte(r.Get("mcast-stats").Bool())},
		boolopts(r),
	}
}

var mcastRouter = []string{"no", "temporary-query", "permanent"}

// boolopts is the bridge's multi-option word: the two options it has settings for, in the
// value, and only those two in the mask, so anything else the kernel keeps is left alone.
func boolopts(r schema.EffRow) Attr {
	var v uint32
	if r.Get("no-linklocal-learn").Bool() {
		v |= brBooloptNoLLLearn
	}
	if r.Get("mcast-vlan-snooping").Bool() {
		v |= brBooloptMcastVlanSnooping
	}
	b := make([]byte, 8)
	binary.NativeEndian.PutUint32(b, v)
	binary.NativeEndian.PutUint32(b[4:], brBooloptNoLLLearn|brBooloptMcastVlanSnooping)
	return Attr{Field: "no-linklocal-learn", ID: iflaBrMultiBoolopt, Val: b, Mask: brBooloptNoLLLearn | brBooloptMcastVlanSnooping}
}

// enumNum reads an enum whose words are numbers, as a version is.
func enumNum(v schema.Value) int64 {
	n, _ := strconv.ParseInt(v.Str(), 10, 64)
	return n
}

// orZero reads a number that may be a word meaning zero, as unlimited does.
func orZero(v schema.Value, word string) int64 {
	if v.IsWord(word) || v.IsZero() {
		return 0
	}
	return v.Int()
}

func u64(v int64) []byte {
	b := make([]byte, 8)
	binary.NativeEndian.PutUint64(b, uint64(v))
	return b
}

var (
	bondModes     = []string{"balance-rr", "active-backup", "balance-xor", "broadcast", "802.3ad", "balance-tlb", "balance-alb"}
	bondHash      = []string{"layer2", "layer3+4", "layer2+3", "encap2+3", "encap3+4", "vlan+srcmac"}
	bondValidate  = []string{"none", "active", "backup", "all", "filter", "filter_active", "filter_backup"}
	bondADSelect  = []string{"stable", "bandwidth", "count", "actor_port_prio"}
	bondReselect  = []string{"always", "better", "failure"}
	bondFailover  = []string{"none", "active", "follow"}
	bondAllTarget = []string{"any", "all"}
)

func bondAttrs(r schema.EffRow) []Attr {
	mode := r.Get("mode").Str()
	lacp := mode == "802.3ad"
	tlb := mode == "balance-tlb" || mode == "balance-alb"
	active := mode == "active-backup" || tlb
	arpMode := !lacp && !tlb
	mon := r.Get("link-monitoring").Str()
	attrs := []Attr{
		{Field: "mode", ID: iflaBondMode, Val: u8(enumIndex(mode, bondModes...)), Class: attrEmpty},
		{Field: "fail-over-mac", ID: iflaBondFailOverMac, Val: u8(enumIndex(r.Get("fail-over-mac").Str(), bondFailover...)), Class: attrEmpty},
	}
	// Exactly one way of watching links is on. Turn off the other first, as the kernel
	// quietly disables one when both are set.
	switch mon {
	case "arp":
		attrs = append(attrs,
			Attr{Field: "miimon", ID: iflaBondMiimon, Val: u32(0)},
			Attr{Field: "arp-interval", ID: iflaBondArpInterval, Val: u32(millis(r.Get("arp-interval")))})
	case "none":
		attrs = append(attrs, Attr{Field: "miimon", ID: iflaBondMiimon, Val: u32(0)})
		if arpMode {
			attrs = append(attrs, Attr{Field: "arp-interval", ID: iflaBondArpInterval, Val: u32(0)})
		}
	default:
		if arpMode {
			attrs = append(attrs, Attr{Field: "arp-interval", ID: iflaBondArpInterval, Val: u32(0)})
		}
		attrs = append(attrs,
			Attr{Field: "miimon", ID: iflaBondMiimon, Val: u32(millis(r.Get("miimon")))},
			Attr{Field: "up-delay", ID: iflaBondUpdelay, Val: u32(millis(r.Get("up-delay")))},
			Attr{Field: "down-delay", ID: iflaBondDowndelay, Val: u32(millis(r.Get("down-delay")))},
			Attr{Field: "peer-notif-delay", ID: iflaBondPeerNotifDelay, Val: u32(millis(r.Get("peer-notif-delay")))})
	}
	attrs = append(attrs,
		Attr{Field: "min-links", ID: iflaBondMinLinks, Val: u32(r.Get("min-links").Int())},
		Attr{Field: "all-slaves-active", ID: iflaBondAllSlavesActive, Val: boolByte(r.Get("all-slaves-active").Bool())},
		Attr{Field: "peer-notifications", ID: iflaBondNumPeerNotif, Val: u8(r.Get("peer-notifications").Int())},
		Attr{Field: "resend-igmp", ID: iflaBondResendIgmp, Val: u32(r.Get("resend-igmp").Int())},
	)
	switch mode {
	case "balance-xor", "802.3ad", "balance-tlb", "balance-alb":
		attrs = append(attrs, Attr{Field: "xmit-hash-policy", ID: iflaBondXmitHashPolicy, Val: u8(enumIndex(r.Get("xmit-hash-policy").Str(), bondHash...))})
	}
	if active {
		attrs = append(attrs, Attr{Field: "primary-reselect", ID: iflaBondPrimaryReselect, Val: u8(enumIndex(r.Get("primary-reselect").Str(), bondReselect...))})
		if p := r.Get("primary").Str(); p != "" {
			attrs = append(attrs, Attr{Field: "primary", ID: iflaBondPrimary, Ref: p})
		}
	}
	if arpMode {
		var v4, v6 [][]byte
		for _, s := range strList(r.Get("arp-ip-targets")) {
			v4 = append(v4, ipBytes(s))
		}
		for _, s := range strList(r.Get("ns-ip6-targets")) {
			v6 = append(v6, ipBytes(s))
		}
		attrs = append(attrs,
			Attr{Field: "arp-ip-targets", ID: iflaBondArpIPTarget, Nested: v4},
			Attr{Field: "ns-ip6-targets", ID: iflaBondNsIP6Target, Nested: v6},
			Attr{Field: "arp-validate", ID: iflaBondArpValidate, Val: u32(enumIndex(r.Get("arp-validate").Str(), bondValidate...))},
			Attr{Field: "arp-all-targets", ID: iflaBondArpAllTargets, Val: u32(enumIndex(r.Get("arp-all-targets").Str(), bondAllTarget...))},
			Attr{Field: "arp-missed-max", ID: iflaBondMissedMax, Val: u8(r.Get("arp-missed-max").Int())},
		)
	}
	if mode == "balance-rr" {
		attrs = append(attrs, Attr{Field: "packets-per-slave", ID: iflaBondPacketsPerSlave, Val: u32(r.Get("packets-per-slave").Int())})
	}
	if tlb {
		attrs = append(attrs,
			Attr{Field: "tlb-dynamic-lb", ID: iflaBondTlbDynamicLb, Val: boolByte(r.Get("tlb-dynamic-lb").Bool()), Class: attrDown},
			Attr{Field: "lp-interval", ID: iflaBondLpInterval, Val: u32(r.Get("lp-interval").Int())})
	}
	if lacp {
		rate := int64(0)
		if r.Get("lacp-rate").Str() == "fast" {
			rate = 1
		}
		act := int64(1)
		if r.Get("lacp-mode").Str() == "passive" {
			act = 0
		}
		attrs = append(attrs,
			Attr{Field: "lacp-rate", ID: iflaBondAdLacpRate, Val: u8(rate), Class: attrDown},
			Attr{Field: "lacp-mode", ID: iflaBondAdLacpActive, Val: u8(act), Class: attrDown},
			Attr{Field: "ad-select", ID: iflaBondAdSelect, Val: u8(enumIndex(r.Get("ad-select").Str(), bondADSelect...)), Class: attrDown},
			Attr{Field: "lacp-system-priority", ID: iflaBondAdActorSysPrio, Val: u16(r.Get("lacp-system-priority").Int())},
			Attr{Field: "lacp-user-key", ID: iflaBondAdUserPortKey, Val: u16(r.Get("lacp-user-key").Int()), Class: attrDown},
			Attr{Field: "coupled-control", ID: iflaBondCoupledControl, Val: boolByte(r.Get("coupled-control").Bool()), Class: attrDown},
			Attr{Field: "broadcast-neighbor", ID: iflaBondBroadcastNeigh, Val: boolByte(r.Get("broadcast-neighbor").Bool())})
		if id := r.Get("lacp-system-id").Str(); id != "" {
			attrs = append(attrs, Attr{Field: "lacp-system-id", ID: iflaBondAdActorSystem, Val: macBytes(id)})
		}
	}
	return attrs
}

func macBytes(s string) []byte {
	out := make([]byte, 0, 6)
	for _, p := range strings.Split(s, ":") {
		n, err := strconv.ParseUint(p, 16, 8)
		if err != nil {
			return nil
		}
		out = append(out, byte(n))
	}
	return out
}

// isV6Tunnel decides the outer family. A hostname's isn't known until it's resolved, so
// the outer address passed in is already the resolved one.
func isV6(addr string) bool {
	a, err := netip.ParseAddr(addr)
	return err == nil && a.Is6() && !a.Is4In6()
}

func tunnelKey(v schema.Value) (flags int64, key int64, set bool) {
	if v.IsWord("none") || v.IsZero() {
		return 0, 0, false
	}
	return greKey, v.Int(), true
}

// greAttrs builds a GRE tunnel's attributes. Changing a tunnel resends every one of these,
// because the kernel's changelink starts from zero, and so a partial update would clear
// what it leaves out. Found by test.
func greAttrs(r schema.EffRow, remote string) (kind string, attrs []Attr) {
	local := r.Get("local-address").Str()
	v6 := isV6(remote) || isV6(local)
	flags, key, hasKey := tunnelKey(r.Get("key"))
	if r.Get("checksum").Bool() {
		flags |= greCsum
	}
	if r.Get("sequence").Bool() {
		flags |= greSeq
	}
	kind = "gre"
	if v6 {
		kind = "ip6gre"
	}
	fw := r.Get("fwmark")
	attrs = []Attr{
		{Field: "key", ID: iflaGreIflags, Val: be16(flags)},
		{Field: "key", ID: iflaGreOflags, Val: be16(flags)},
		{Field: "ttl", ID: iflaGreTTL, Val: u8(r.Get("ttl").Int())},
	}
	if hasKey {
		attrs = append(attrs,
			Attr{Field: "key", ID: iflaGreIkey, Val: be32(key)},
			Attr{Field: "key", ID: iflaGreOkey, Val: be32(key)})
	}
	ipw := 4
	if v6 {
		ipw = 16
	}
	if local != "" {
		attrs = append(attrs, Attr{Field: "local-address", ID: iflaGreLocal, Val: ipBytes(local)})
	} else {
		attrs = append(attrs, unsetAttr("local-address", iflaGreLocal, 0, ipw))
	}
	if remote != "" {
		attrs = append(attrs, Attr{Field: "remote-address", ID: iflaGreRemote, Val: ipBytes(remote)})
	}
	if i := r.Get("interface").Str(); i != "" {
		attrs = append(attrs, Attr{Field: "interface", ID: iflaGreLink, Ref: i})
	} else {
		attrs = append(attrs, unsetAttr("interface", iflaGreLink, 0, 4))
	}
	if fw.IsWord("none") {
		attrs = append(attrs, Attr{Field: "fwmark", ID: iflaGreFwmark, Val: u32(0)})
	} else {
		attrs = append(attrs, Attr{Field: "fwmark", ID: iflaGreFwmark, Val: u32(fw.Int())})
	}
	if v6 {
		// On an IPv6 outer header the class lives in the flow info, with a flag for inherit.
		d := r.Get("dscp")
		var info uint32
		var fl uint32
		if d.IsWord("inherit") {
			fl = ip6TnlFUseOrigTclass
		} else {
			info = uint32(d.Int()<<2) << 20
		}
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, info)
		attrs = append(attrs,
			Attr{Field: "dscp", ID: iflaGreFlowinfo, Val: b},
			Attr{Field: "dscp", ID: iflaGreFlags, Val: u32(int64(fl)), Mask: ip6TnlFUseOrigTclass})
		return kind, attrs
	}
	attrs = append(attrs,
		Attr{Field: "dscp", ID: iflaGreTos, Val: u8(dscpToTOS(r.Get("dscp")))},
		Attr{Field: "dont-fragment", ID: iflaGrePmtudisc, Val: boolByte(r.Get("dont-fragment").Bool())},
		Attr{Field: "ignore-df", ID: iflaGreIgnoreDf, Val: boolByte(r.Get("ignore-df").Bool())})
	return kind, attrs
}

// ipTunnelAttrs covers IPIP and SIT, which share their attributes.
func ipTunnelAttrs(r schema.EffRow, remote string, proto int64, df bool) []Attr {
	attrs := []Attr{
		{Field: "ttl", ID: iflaIptunTTL, Val: u8(r.Get("ttl").Int())},
		{Field: "dscp", ID: iflaIptunTos, Val: u8(dscpToTOS(r.Get("dscp")))},
		{Field: "dont-fragment", ID: iflaIptunPmtudisc, Val: boolByte(df)},
		{Field: "mode", ID: iflaIptunProto, Val: u8(proto), Class: attrRecreate},
	}
	if l := r.Get("local-address").Str(); l != "" {
		attrs = append(attrs, Attr{Field: "local-address", ID: iflaIptunLocal, Val: ipBytes(l)})
	} else {
		attrs = append(attrs, Attr{Field: "local-address", ID: iflaIptunLocal, Val: make([]byte, 4)})
	}
	if remote != "" {
		attrs = append(attrs, Attr{Field: "remote-address", ID: iflaIptunRemote, Val: ipBytes(remote)})
	} else {
		attrs = append(attrs, Attr{Field: "remote-address", ID: iflaIptunRemote, Val: make([]byte, 4)})
	}
	if i := r.Get("interface").Str(); i != "" {
		attrs = append(attrs, Attr{Field: "interface", ID: iflaIptunLink, Ref: i})
	} else {
		attrs = append(attrs, unsetAttr("interface", iflaIptunLink, 0, 4))
	}
	fw := r.Get("fwmark")
	if fw.IsWord("none") {
		attrs = append(attrs, Attr{Field: "fwmark", ID: iflaIptunFwmark, Val: u32(0)})
	} else {
		attrs = append(attrs, Attr{Field: "fwmark", ID: iflaIptunFwmark, Val: u32(fw.Int())})
	}
	return attrs
}

func vxlanAttrs(r schema.EffRow) (attrs []Attr, fdb []string) {
	rc := attrRecreate
	add := func(field string, id uint16, val []byte) {
		attrs = append(attrs, Attr{Field: field, ID: id, Val: val, Class: rc})
	}
	add("vni", iflaVxlanID, u32(r.Get("vni").Int()))
	add("port", iflaVxlanPort, be16(r.Get("port").Int()))
	add("learning", iflaVxlanLearning, boolByte(r.Get("learning").Bool()))
	add("ageing", iflaVxlanAgeing, u32(r.Get("ageing").Int()))
	add("max-fdb-size", iflaVxlanLimit, u32(r.Get("max-fdb-size").Int()))
	add("proxy", iflaVxlanProxy, boolByte(r.Get("proxy").Bool()))
	local := r.Get("local-address").Str()
	group := r.Get("group").Str()
	v6 := isV6(local) || isV6(group)
	for _, v := range strList(r.Get("vtep")) {
		v6 = v6 || isV6(v)
	}
	if local != "" {
		if v6 {
			add("local-address", iflaVxlanLocal6, ipBytes(local))
		} else {
			add("local-address", iflaVxlanLocal, ipBytes(local))
		}
	} else {
		// A local address of either family from an earlier row is taken off by a new segment.
		attrs = append(attrs, unsetAttr("local-address", iflaVxlanLocal, rc, 4), unsetAttr("local-address", iflaVxlanLocal6, rc, 16))
	}
	if group != "" {
		if v6 {
			add("group", iflaVxlanGroup6, ipBytes(group))
		} else {
			add("group", iflaVxlanGroup, ipBytes(group))
		}
	} else {
		attrs = append(attrs, unsetAttr("group", iflaVxlanGroup, rc, 4), unsetAttr("group", iflaVxlanGroup6, rc, 16))
	}
	if i := r.Get("interface").Str(); i != "" {
		attrs = append(attrs, Attr{Field: "interface", ID: iflaVxlanLink, Ref: i, Class: rc})
	} else {
		attrs = append(attrs, unsetAttr("interface", iflaVxlanLink, rc, 4))
	}
	if rng := r.Get("src-port-range").Items(); len(rng) == 2 {
		add("src-port-range", iflaVxlanPortRange, append(be16(rng[0].Int()), be16(rng[1].Int())...))
	} else {
		// Unset is the kernel's own range, which it reports as 0 to 0.
		attrs = append(attrs, unsetAttr("src-port-range", iflaVxlanPortRange, rc, 4))
	}
	// auto is 0 to the kernel, which then takes the route's hop limit, and reports 0 back. It's
	// written, so a TTL set back to auto doesn't stay (A-200).
	add("ttl", iflaVxlanTTL, u8(r.Get("ttl").Int()))
	add("dscp", iflaVxlanTos, u8(dscpToTOS(r.Get("dscp"))))
	if !v6 {
		add("dont-fragment", iflaVxlanDf, u8(enumIndex(r.Get("dont-fragment").Str(), "unset", "set", "inherit")))
		add("checksum", iflaVxlanUDPCsum, boolByte(r.Get("checksum").Bool()))
	} else {
		add("flowlabel", iflaVxlanLabel, be32(r.Get("flowlabel").Int()))
		add("udp6-zero-checksum-tx", iflaVxlanZeroTx6, boolByte(r.Get("udp6-zero-checksum-tx").Bool()))
		add("udp6-zero-checksum-rx", iflaVxlanZeroRx6, boolByte(r.Get("udp6-zero-checksum-rx").Bool()))
	}
	rem := r.Get("rem-csum").Str()
	add("rem-csum", iflaVxlanRemTx, boolByte(rem == "tx" || rem == "both"))
	add("rem-csum", iflaVxlanRemRx, boolByte(rem == "rx" || rem == "both"))
	add("rsc", iflaVxlanRSC, boolByte(r.Get("rsc").Bool()))
	return attrs, strList(r.Get("vtep"))
}

// sixrdAttrs are a SIT tunnel's 6rd prefixes. Unset is the kernel's own default, 6to4's 2002::/16
// with no relay prefix, which it reports whether it was told or not.
func sixrdAttrs(r schema.EffRow) []Attr {
	pfx := netip.MustParsePrefix("2002::/16")
	if p, err := netip.ParsePrefix(r.Get("prefix-6rd").Str()); err == nil {
		pfx = p
	}
	relay := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	if p, err := netip.ParsePrefix(r.Get("relay-prefix-6rd").Str()); err == nil {
		relay = p
	}
	return []Attr{
		{Field: "prefix-6rd", ID: iflaIptun6rdPrefix, Val: pfx.Masked().Addr().AsSlice()},
		{Field: "prefix-6rd", ID: iflaIptun6rdPrefixLen, Val: u16(int64(pfx.Bits()))},
		{Field: "relay-prefix-6rd", ID: iflaIptun6rdRelayPrefix, Val: relay.Masked().Addr().AsSlice()},
		{Field: "relay-prefix-6rd", ID: iflaIptun6rdRelayPrefixLen, Val: u16(int64(relay.Bits()))},
	}
}

// portAttrs are a bridge port's attributes.
func portAttrs(r schema.EffRow) []Attr {
	attrs := []Attr{
		{Field: "priority", ID: iflaBrportPriority, Val: u16(r.Get("priority").Int() / 4)},
		{Field: "learn", ID: iflaBrportLearning, Val: boolByte(r.Get("learn").Bool())},
		{Field: "unknown-unicast-flood", ID: iflaBrportUnicast, Val: boolByte(r.Get("unknown-unicast-flood").Bool())},
		{Field: "unknown-multicast-flood", ID: iflaBrportMcast, Val: boolByte(r.Get("unknown-multicast-flood").Bool())},
		{Field: "broadcast-flood", ID: iflaBrportBroadcast, Val: boolByte(r.Get("broadcast-flood").Bool())},
		{Field: "hairpin", ID: iflaBrportMode, Val: boolByte(r.Get("hairpin").Bool())},
		{Field: "bpdu-guard", ID: iflaBrportGuard, Val: boolByte(r.Get("bpdu-guard").Bool())},
		{Field: "fast-leave", ID: iflaBrportFastLeave, Val: boolByte(r.Get("fast-leave").Bool())},
		{Field: "multicast-router", ID: iflaBrportMcastRouter, Val: u8(enumIndex(r.Get("multicast-router").Str(), mcastRouter...))},
		{Field: "mcast-to-unicast", ID: iflaBrportMcastToUcast, Val: boolByte(r.Get("mcast-to-unicast").Bool())},
		{Field: "mcast-max-groups", ID: iflaBrportMcastMaxGroups, Val: u32(r.Get("mcast-max-groups").Int())},
		{Field: "isolated", ID: iflaBrportIsolated, Val: boolByte(r.Get("isolated").Bool())},
		{Field: "proxy-arp", ID: iflaBrportProxyARP, Val: boolByte(r.Get("proxy-arp").Bool())},
		{Field: "neigh-suppress", ID: iflaBrportNeighSuppress, Val: boolByte(r.Get("neigh-suppress").Bool())},
		{Field: "group-fwd-mask", ID: iflaBrportGroupFwdMask, Val: u16(r.Get("group-fwd-mask").Int())},
	}
	// The kernel checks mab against locked and learn once the whole message is in, so they
	// can change together.
	attrs = append(attrs,
		Attr{Field: "locked", ID: iflaBrportLocked, Val: boolByte(r.Get("locked").Bool())},
		Attr{Field: "mab", ID: iflaBrportMab, Val: boolByte(r.Get("mab").Bool())})
	if b := r.Get("backup-port").Str(); b != "" {
		attrs = append(attrs, Attr{Field: "backup-port", ID: iflaBrportBackupPort, Ref: b})
	} else {
		attrs = append(attrs, Attr{Field: "backup-port", ID: iflaBrportBackupPort, Val: u32(0)})
	}
	if c := r.Get("path-cost"); !c.IsWord("auto") {
		attrs = append(attrs, Attr{Field: "path-cost", ID: iflaBrportCost, Val: u32(c.Int())})
	}
	return attrs
}
