package nft

import "strings"

// ProbeMatches are the match field values the where-a-match-can-be-true lab test installs, by the text the
// compiler writes for each (A-4760): the test puts that text where a row would sit and counts what the
// kernel lets reach it, so the audit is the compiler's own match, not a copy. TestProbeTextIsTheCompilers
// (probe_test.go) holds each to what a row with that value compiles to.
var ProbeMatches = []string{
	"connection-state=new", "connection-state=established", "connection-state=related", "connection-state=invalid", "connection-state=untracked",
	"connection-direction=original", "connection-direction=reply",
	"connection-nat-state=srcnat", "connection-nat-state=dstnat",
	"connection-bytes=1-1000000000",
	"owner-user=0",
	"packet-type=host", "packet-type=broadcast", "packet-type=multicast",
	"in-interface=lan0",
	"src-mac-address=02:00:5e:00:53:01", "src-mac-address=!02:00:5e:00:53:01",
	"icmp-type=echo-request", "icmp-type=echo-reply", "icmp-type=destination-unreachable",
}

// MatchProbe is the nft text a row with field=value compiles to, on family fam (4 or 6), as it appears
// in the row's line.
func MatchProbe(key string, fam int) string {
	field, value, _ := strings.Cut(key, "=")
	switch field {
	case "connection-state":
		return "ct state " + value
	case "connection-direction":
		return "ct direction " + value
	case "connection-nat-state":
		return "ct status " + map[string]string{"srcnat": "snat", "dstnat": "dnat"}[value]
	case "connection-bytes":
		return "ct bytes " + value
	case "owner-user":
		return "meta skuid " + value
	case "packet-type":
		return "meta pkttype " + value
	case "in-interface":
		return "iifname " + `"` + value + `"`
	case "src-mac-address":
		if v, neg := strings.CutPrefix(value, "!"); neg {
			return "ether saddr != " + v
		}
		return "ether saddr " + value
	case "icmp-type":
		if fam == 6 {
			return "icmpv6 type " + value
		}
		return "icmp type " + value
	}
	return ""
}
