package nftwalk

import (
	"strconv"
	"strings"
)

// These are nft's own names, as nft prints and parses them. They're written out here, and not taken
// from the schema, so the walker reads the compiled text the way nft does, whatever the schema says.

var protoNumbers = map[string]int{
	"icmp": 1, "igmp": 2, "ipip": 4, "tcp": 6, "egp": 8, "pup": 12, "udp": 17, "idp": 22, "tp": 29, "dccp": 33, "ipv6": 41, "rsvp": 46, "gre": 47,
	"esp": 50, "ah": 51, "ipv6-icmp": 58, "icmpv6": 58, "mtp": 92, "beetph": 94, "encap": 98, "pim": 103, "comp": 108, "vrrp": 112, "l2tp": 115,
	"sctp": 132, "udplite": 136, "mpls-in-ip": 137, "ethernet": 143, "ospf": 89,
}

// ProtoNumber is a protocol's number from its name or number. ok is false for neither.
func ProtoNumber(s string) (int, bool) {
	if n, ok := protoNumbers[strings.ToLower(s)]; ok {
		return n, true
	}
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= 0 && n < 256
}

// hasPorts is the protocols whose first four bytes are the ports.
func hasPorts(proto int) bool {
	return proto == 6 || proto == 17 || proto == 136 || proto == 132 || proto == 33
}

var icmp4Types = map[string]int{
	"echo-reply": 0, "destination-unreachable": 3, "source-quench": 4, "redirect": 5, "echo-request": 8, "router-advertisement": 9,
	"router-solicitation": 10, "time-exceeded": 11, "parameter-problem": 12, "timestamp-request": 13, "timestamp-reply": 14,
	"info-request": 15, "info-reply": 16, "address-mask-request": 17, "address-mask-reply": 18,
}

var icmp6Types = map[string]int{
	"destination-unreachable": 1, "packet-too-big": 2, "time-exceeded": 3, "parameter-problem": 4, "echo-request": 128, "echo-reply": 129,
	"mld-listener-query": 130, "mld-listener-report": 131, "mld-listener-done": 132, "mld-listener-reduction": 132, "nd-router-solicit": 133,
	"nd-router-advert": 134, "nd-neighbor-solicit": 135, "nd-neighbor-advert": 136, "nd-redirect": 137, "router-renumbering": 138,
	"ind-neighbor-solicit": 141, "ind-neighbor-advert": 142, "mld2-listener-report": 143,
}

// ICMPType is an ICMP type's number on a family, from its name or number.
func ICMPType(s string, v6 bool) (int, bool) {
	t := icmp4Types
	if v6 {
		t = icmp6Types
	}
	if n, ok := t[s]; ok {
		return n, true
	}
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= 0 && n < 256
}

const (
	ctInvalid     = 1
	ctEstablished = 2
	ctRelated     = 4
	ctNew         = 8
	ctUntracked   = 64
)

var ctStates = map[string]uint64{"invalid": ctInvalid, "established": ctEstablished, "related": ctRelated, "new": ctNew, "untracked": ctUntracked}

const (
	stExpected  = 1
	stSeenReply = 2
	stAssured   = 4
	stConfirmed = 8
	stSnat      = 16
	stDnat      = 32
	stDying     = 512
)

var ctStatuses = map[string]uint64{"expected": stExpected, "seen-reply": stSeenReply, "assured": stAssured, "confirmed": stConfirmed, "snat": stSnat, "dnat": stDnat, "dying": stDying}

var tcpFlags = map[string]uint64{"fin": 1, "syn": 2, "rst": 4, "psh": 8, "ack": 16, "urg": 32, "ecn": 64, "cwr": 128}

var dscpNames = map[string]uint64{
	"cs0": 0, "cs1": 8, "cs2": 16, "cs3": 24, "cs4": 32, "cs5": 40, "cs6": 48, "cs7": 56, "be": 0, "lephb": 1, "ef": 46, "va": 44,
	"af11": 10, "af12": 12, "af13": 14, "af21": 18, "af22": 20, "af23": 22, "af31": 26, "af32": 28, "af33": 30, "af41": 34, "af42": 36, "af43": 38,
}

var nfprotos = map[string]uint64{"ipv4": 2, "ipv6": 10}

var ctDirs = map[string]uint64{"original": 0, "reply": 1}

// number reads a decimal or hex constant.
func number(s string) (uint64, bool) {
	if h, ok := strings.CutPrefix(s, "0x"); ok {
		n, err := strconv.ParseUint(h, 16, 64)
		return n, err == nil
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil
}

// flagList reads a comma list or a group of names from a table, OR'd, or a number.
func flagList(words []string, table map[string]uint64) (uint64, bool) {
	var v uint64
	for _, w := range words {
		for _, part := range strings.Split(w, ",") {
			if part == "" {
				continue
			}
			if n, ok := table[part]; ok {
				v |= n
				continue
			}
			n, ok := number(part)
			if !ok {
				return 0, false
			}
			v |= n
		}
	}
	return v, true
}
