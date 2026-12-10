package netdev

import "testing"

const bondProcSample = `Ethernet Channel Bonding Driver: v6.18

Bonding Mode: IEEE 802.3ad Dynamic link aggregation
MII Status: up
802.3ad info
LACP active: on
LACP rate: slow
Min links: 0
Aggregator selection policy (ad_select): stable
System priority: 100
System MAC address: 02:00:00:00:00:01
Active Aggregator Info:
	Aggregator ID: 2
	Number of ports: 1
	Actor Key: 9
	Partner Key: 1
	Partner Mac Address: 02:00:00:00:00:02

Slave Interface: eth1
MII Status: up
Aggregator ID: 1
Actor Churn State: churned
Partner Churn State: churned
details actor lacp pdu:
    system priority: 100
    port key: 9
details partner lacp pdu:
    system priority: 111
    oper key: 1

Slave Interface: eth2
MII Status: up
Aggregator ID: 2
Actor Churn State: none
Partner Churn State: monitoring
details actor lacp pdu:
    system priority: 100
    port key: 9
details partner lacp pdu:
    system priority: 200
    oper key: 1
`

// The partner's priority is the one in a member of the active aggregator, not
// this box's own (100) and not another aggregator's (111); churn states are per member.
func TestBondProcPartnerPriorityAndChurn(t *testing.T) {
	p := parseBondProc(bondProcSample)
	if !p.HasPartner || p.PartnerPriority != 200 {
		t.Errorf("partner priority %d (found %v), want 200", p.PartnerPriority, p.HasPartner)
	}
	if p.Churn["eth1"] != [2]string{"churned", "churned"} || p.Churn["eth2"] != [2]string{"none", "monitoring"} {
		t.Errorf("churn %v", p.Churn)
	}
	// Control: a bond that isn't LACP has no partner block, so nothing is invented.
	q := parseBondProc("Bonding Mode: fault-tolerance (active-backup)\nSlave Interface: eth1\nMII Status: up\n")
	if q.HasPartner || len(q.Churn) != 0 {
		t.Errorf("a non-LACP bond reads %+v", q)
	}
}
