//go:build linux

package nettest

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The interface cases of TestEveryOSPFAreas (A-2470): the point-to-point and point-to-multipoint settings, which FRR
// is made to agree with by its own network type, and the ones read from the packets the box puts on the cable.

// nbNetwork gives the interface of the router in area 0 (and the box's lan0) a network type on FRR's side.
func (l *oaLab) nbNetwork(ty string) func(*oaLab) {
	return func(l *oaLab) {
		l.fr.vtyshAll("configure terminal", "interface n0", "ip ospf network "+ty, "ipv6 ospf6 network "+ty)
	}
}

// boxExtra adds a second address to lan0, which the box's router LSA then lists as a stub network of its own.
func (l *oaLab) boxExtraAddr(on bool) func(*oaLab) {
	return func(l *oaLab) {
		x := l.b.Begin()
		if on {
			l.extraID = x.Add("/ip/address", obj{"address": "192.0.2.97/28", "interface": "lan0"})
		} else {
			x.Del("/ip/address", l.extraID)
		}
		x.Commit()
		time.Sleep(3 * time.Second)
	}
}

var (
	pktLenV4 = regexp.MustCompile(`proto OSPF \(89\), length (\d+)`)
	pktLenV6 = regexp.MustCompile(`payload length: (\d+)`)
)

// nbForget has the router in area 0 drop its adjacency and its database, so the box and it exchange them again.
func (l *oaLab) nbForget(v string) {
	if v == "2" {
		l.fr.vtyshAll("clear ip ospf process")
	} else {
		l.fr.vtyshAll("clear ipv6 ospf6 process")
	}
}

// flapAndCapture makes the router forget its adjacency while tcpdump watches the packets the box sends on it,
// which makes the box and the router exchange their databases again, and returns what was captured.
func (l *oaLab) flapAndCapture(v string, secs int) string {
	// What arrives on the router's end, which is what the box sent.
	filter := "ip proto 89"
	if v == "3" {
		filter = "ip6 proto 89"
	}
	done := make(chan string, 1)
	go func() {
		out, _ := l.nbA.Try("timeout", strconv.Itoa(secs), "tcpdump", "-nn", "-l", "-v", "-Q", "in", "-i", "n0", filter)
		done <- out
	}()
	time.Sleep(2 * time.Second)
	l.nbForget(v)
	return <-done
}

// ospfVlinkNeighbor is the state BIRD shows for the virtual link's neighbour on version 2, with the interface it is
// on ("none" when it has none). A virtual link's neighbour is on an interface BIRD names vlink.
func ospfVlinkNeighbor(e *ospfEnv) string {
	for _, ln := range strings.Split(e.section("show ospf neighbors", "2"), "\n") {
		f := strings.Fields(ln)
		if len(f) >= 5 && strings.HasPrefix(f[4], "vlink") {
			s, _, _ := strings.Cut(f[2], "/")
			return f[0] + " " + s
		}
	}
	return "none"
}

// ospfTransit is what BIRD shows for the area 1 block's Transit line on version 2.
func ospfTransit(e *ospfEnv) string {
	in := false
	for _, ln := range strings.Split(e.section("show ospf", "2"), "\n") {
		f := strings.Fields(ln)
		switch {
		case len(f) >= 2 && f[0] == "Area:":
			in = f[1] == "0.0.0.1"
		case in && len(f) == 2 && f[0] == "Transit:":
			return f[1]
		}
	}
	return "unread"
}

// vlinkLab makes the router in area 1 a border router too, with an area 0 address of its own, and has it expect
// the virtual link, which FRR's ospfd does and its ospf6d does not (so this is version 2 only).
func (l *oaLab) vlinkPeer(on bool) {
	pre := ""
	if !on {
		pre = "no "
	}
	if on {
		l.nbB.IP("addr", "add", "192.0.2.201/32", "dev", "lo")
	}
	l.fb.vtyshAll("configure terminal", "router ospf", pre+"network 192.0.2.201/32 area 0", pre+"area 1 virtual-link 192.0.2.66")
	if !on {
		l.nbB.Try("ip", "addr", "del", "192.0.2.201/32", "dev", "lo")
	}
}

// testVlink reads the two virtual link fields: a row with the wrong neighbour id leaves BIRD with no neighbour on a
// virtual link (the control), the right one has it Full, and the area it crosses is the one BIRD calls a transit area.
func (l *oaLab) testVlink(t *testing.T) {
	const ifp = "/routing/ospf/interface"
	if ospfVlinkNeighbor(l.ospfEnv) != "none" || ospfTransit(l.ospfEnv) != "No" {
		t.Errorf("vlink: before the row, BIRD shows a virtual link neighbour %q and transit %q", ospfVlinkNeighbor(l.ospfEnv), ospfTransit(l.ospfEnv))
	}
	l.vlinkPeer(true)
	defer l.vlinkPeer(false)
	x := l.b.Begin()
	id := x.Add(ifp, obj{"area": l.area["2"], "vlink-neighbor-id": "192.0.2.99", "vlink-transit-area": l.area1["2"]})
	if r := x.Commit(); r.Status != "applied" {
		t.Fatalf("vlink: the row with a wrong neighbour id was not applied: %s", r)
	}
	time.Sleep(40 * time.Second)
	if got := ospfVlinkNeighbor(l.ospfEnv); strings.HasSuffix(got, "Full") {
		t.Errorf("vlink-neighbor-id: with the wrong id BIRD shows %q", got)
	}
	x = l.b.Begin()
	x.Set(ifp, id, obj{"vlink-neighbor-id": "192.0.2.81"})
	x.Commit()
	if !poll(150*time.Second, func() bool { return ospfVlinkNeighbor(l.ospfEnv) == "192.0.2.81 Full" }) {
		t.Errorf("vlink-neighbor-id: BIRD shows %q for the virtual link, not 192.0.2.81 Full\n%s", ospfVlinkNeighbor(l.ospfEnv), l.diag())
	} else {
		seenOA[ifp+" vlink-neighbor-id"] = true
		if poll(60*time.Second, func() bool { return ospfTransit(l.ospfEnv) == "Yes" }) {
			seenOA[ifp+" vlink-transit-area"] = true
		} else {
			t.Errorf("vlink-transit-area: with the virtual link up BIRD shows the area it crosses with transit %q", ospfTransit(l.ospfEnv))
		}
	}
	x = l.b.Begin()
	x.Del(ifp, id)
	x.Commit()
	poll(90*time.Second, func() bool { return ospfVlinkNeighbor(l.ospfEnv) == "none" && ospfTransit(l.ospfEnv) == "No" })
}

var (
	ptpLinkData = regexp.MustCompile(`point-to-point\)\s+\(Link ID\) Neighboring Router ID: \S+\s+\(Link Data\) Router Interface address: (\S+)`)
	ageV2       = regexp.MustCompile(`LS age: ([0-9]+)`)
	ageV3       = regexp.MustCompile(`Age: +([0-9]+) Type: Router`)
)

// ptpLink is what the box's router LSA, as the router in area 0 holds it, says in the link data of its point-to-point
// link: its interface address, or (unnumbered) the interface's index.
func (l *oaLab) ptpLink(e *ospfEnv, v string) string {
	m := ptpLinkData.FindStringSubmatch(l.fr.vtysh("show ip ospf database router 192.0.2.66"))
	switch {
	case m == nil:
		return "none"
	case m[1] == "192.0.2.66":
		return "address"
	}
	return "ifindex"
}

// linkLSAs says the router in area 0 holds a link LSA the box originated (one on its way out, at the age 3600, is not one).
func (l *oaLab) linkLSAs(e *ospfEnv, v string) string {
	for _, blk := range strings.Split(l.fr.vtysh("show ipv6 ospf6 database link adv-router 192.0.2.66 detail"), "Age:") {
		f := strings.Fields(blk)
		if len(f) > 2 && f[1] == "Type:" && f[2] == "Link" && f[0] != "3600" {
			return "present"
		}
	}
	return "absent"
}

// lsaAgeAfter makes the router in area 0 forget its database and learn the box's again, and reads the age its copy of
// the box's router LSA has: old (an hour or so, whatever the transmit delay added) or new.
func (l *oaLab) lsaAgeAfter(e *ospfEnv, v string) string {
	if v == "2" {
		l.fr.vtyshAll("clear ip ospf process")
	} else {
		l.fr.vtyshAll("clear ipv6 ospf6 process")
	}
	var age string
	poll(90*time.Second, func() bool {
		if nbrState("lan0")(e, v) != "Full" {
			return false
		}
		re, cmd := ageV2, "show ip ospf database router 192.0.2.66"
		if v == "3" {
			re, cmd = ageV3, "show ipv6 ospf6 database router adv-router 192.0.2.66 detail"
		}
		m := re.FindStringSubmatch(l.fr.vtysh(cmd))
		if m == nil {
			return false
		}
		age = m[1]
		return true
	})
	if n, _ := strconv.Atoi(age); n >= 1500 {
		return "old"
	}
	return "new"
}

func oaCases2() []oaCase {
	const ifp = "/routing/ospf/interface"
	many, nomany := func(l *oaLab) { l.manyExternals(true)(l) }, func(l *oaLab) { l.manyExternals(false)(l) }
	ptp := func(l *oaLab) { l.nbNetwork("point-to-point")(l) }
	bcast := func(l *oaLab) { l.nbNetwork("broadcast")(l) }
	return []oaCase{
		{field: "networks", path: ifp, row: "ifc0", value: []string{"192.0.2.64/28"}, v2only: true, prep: func(l *oaLab) { l.boxExtraAddr(true)(l) }, unprep: func(l *oaLab) { l.boxExtraAddr(false)(l) },
			read: func(l *oaLab) func(*ospfEnv, string) string { return l.at("A", "192.0.2.96/28", "", false) }, want: "absent"},
		{field: "link-lsa-suppression", path: ifp, row: "ifc0", value: true, v3only: true, base: obj{"type": "ptp"}, prep: ptp, unprep: bcast,
			read: func(l *oaLab) func(*ospfEnv, string) string { return l.linkLSAs }, want: "absent"},
		{field: "ptp-address", path: ifp, row: "ifc0", value: "no", v2only: true, base: obj{"type": "ptp"}, prep: ptp, unprep: bcast,
			read: func(l *oaLab) func(*ospfEnv, string) string { return l.ptpLink }, want: "ifindex"},
		{field: "tx-length", path: ifp, row: "ifc0", value: 576, prep: many, unprep: nomany,
			read: func(l *oaLab) func(*ospfEnv, string) string { return l.maxPacket }, want: "small"},
		{field: "transmit-delay", path: ifp, row: "ifc0", value: 2000, read: func(l *oaLab) func(*ospfEnv, string) string { return l.lsaAgeAfter }, want: "old"},
	}
}

var maxLen = regexp.MustCompile(`proto OSPF \(89\), length ([0-9]+)|payload length:? ([0-9]+)`)

// maxPacket is the longest OSPF packet the box sent while the router's end of lan0 went down and up, as a size class.
func (l *oaLab) maxPacket(e *ospfEnv, v string) string {
	out := l.flapAndCapture(v, 40)
	top := 0
	for _, m := range maxLen.FindAllStringSubmatch(out, -1) {
		for _, g := range m[1:] {
			if n, _ := strconv.Atoi(g); n > top {
				top = n
			}
		}
	}
	switch {
	case top == 0:
		return "none"
	case top > 700:
		return "big"
	}
	return "small"
}

// manyExternals gives the router in area 0 sixty external routes, so the databases are bigger than a small packet.
func (l *oaLab) manyExternals(on bool) func(*oaLab) {
	return func(l *oaLab) {
		pre := "add"
		if !on {
			pre = "del"
		}
		for i := 1; i <= 60; i++ {
			l.nbA.Try("ip", "route", pre, fmt.Sprintf("203.0.113.%d/32", i), "dev", "dm1")
			l.nbA.Try("ip", "-6", "route", pre, fmt.Sprintf("2001:db8:70::%x/128", i), "dev", "dm1")
		}
		w := ""
		if !on {
			w = "no "
		}
		l.frrBoth(l.fr, []string{w + "redistribute kernel"}, []string{w + "redistribute kernel"})
		time.Sleep(10 * time.Second)
	}
}
