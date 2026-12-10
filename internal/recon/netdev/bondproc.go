package netdev

import (
	"strconv"
	"strings"
)

// bondProc is what a bond's /proc/net/bonding file says that netlink does not carry: the partner's LACP
// system priority and each member's churn state.
type bondProc struct {
	// PartnerPriority is the partner's system priority, read from the block of a member of the active
	// aggregator, and HasPartner says one was found.
	PartnerPriority int
	HasPartner      bool
	// Churn is each member's actor and partner churn state, by member name.
	Churn map[string][2]string
}

// parseBondProc reads the text of /proc/net/bonding/<bond>. The bond's own "System priority" line, with a
// capital, is this box's and is not the partner's: only the line inside a member's "details partner lacp
// pdu" block is read.
func parseBondProc(text string) bondProc {
	out := bondProc{Churn: map[string][2]string{}}
	activeAgg := ""
	var member, memberAgg, section string
	type partner struct {
		agg  string
		prio int
	}
	var partners []partner
	inActiveInfo := false
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "Active Aggregator Info:"):
			inActiveInfo = true
			continue
		case strings.HasPrefix(line, "Slave Interface:"):
			member = strings.TrimSpace(strings.TrimPrefix(line, "Slave Interface:"))
			memberAgg, section, inActiveInfo = "", "", false
			continue
		case strings.HasPrefix(line, "details actor lacp pdu:"):
			section = "actor"
			continue
		case strings.HasPrefix(line, "details partner lacp pdu:"):
			section = "partner"
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch {
		case member == "" && inActiveInfo && k == "Aggregator ID":
			activeAgg = v
		case member != "" && k == "Aggregator ID":
			memberAgg = v
		case member != "" && k == "Actor Churn State":
			c := out.Churn[member]
			c[0] = v
			out.Churn[member] = c
		case member != "" && k == "Partner Churn State":
			c := out.Churn[member]
			c[1] = v
			out.Churn[member] = c
		case member != "" && section == "partner" && k == "system priority":
			if n, err := strconv.Atoi(v); err == nil {
				partners = append(partners, partner{memberAgg, n})
				section = ""
			}
		}
	}
	for _, p := range partners {
		if activeAgg == "" || p.agg == activeAgg {
			out.PartnerPriority, out.HasPartner = p.prio, true
			break
		}
	}
	return out
}
