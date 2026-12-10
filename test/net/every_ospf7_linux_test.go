//go:build linux

package nettest

import "regexp"

// The interface cases of TestEveryOSPFAreas that were left as OSPF-READ-1 (A-2754), read again from what BIRD's own
// source says each field acts on.
//
//   - real-broadcast acts on broadcast and point-to-point interfaces only (BIRD's iface.c): the first try set it on a
//     point-to-multipoint network, where it does nothing. It shows as "(real)" in the interface's Type line. The address
//     the hellos go to was tried from the router's end and showed no hello, so it is not read.
//   - ptp-netmask decides whether the hello on a point-to-point interface carries the netmask (hello.c): "no" sends 0.0.0.0.
//   - strict-nonbroadcast (a router polling the box on a non-broadcast network, listed or not) and rx-buffer (256 with
//     tx-length 256, sixty external routes behind the router) were tried and show nothing: both are marked not readable
//     in the lab in the catalogue.

var (
	helloMask = regexp.MustCompile(`(?i)mask ([0-9.]+)`)
)

// boxHellos captures the OSPF packets the box sends on lan0 for the length of a few hello intervals, as the router in
// area 0 receives them.
func (l *oaLab) boxHellos() string {
	out, _ := l.nbA.Try("timeout", "16", "tcpdump", "-nn", "-l", "-v", "-Q", "in", "-i", "n0", "ip proto 89 and src 192.0.2.66")
	return out
}

// helloNetmask is the netmask in the box's hello on lan0, version 2.
func (l *oaLab) helloNetmask(e *ospfEnv, v string) string {
	m := helloMask.FindStringSubmatch(l.boxHellos())
	if m == nil {
		return "no hello"
	}
	return m[1]
}

func oaCases3() []oaCase {
	const ifp = "/routing/ospf/interface"
	ptp := func(l *oaLab) { l.nbNetwork("point-to-point")(l) }
	bcast := func(l *oaLab) { l.nbNetwork("broadcast")(l) }
	typeLine := func(l *oaLab) func(*ospfEnv, string) string { return ospfIf("lan0", "Type") }
	return []oaCase{
		{field: "real-broadcast", path: ifp, row: "ifc0", value: true, v2only: true, read: typeLine, want: "broadcast (real)"},
		{field: "real-broadcast", path: ifp, row: "ifc0", value: true, v2only: true, base: obj{"type": "ptp"}, prep: ptp, unprep: bcast, read: typeLine, want: "ptp (real)"},
		{field: "ptp-netmask", path: ifp, row: "ifc0", value: "no", v2only: true, base: obj{"type": "ptp"}, prep: ptp, unprep: bcast,
			read: func(l *oaLab) func(*ospfEnv, string) string { return l.helloNetmask }, want: "0.0.0.0"},
	}
}
