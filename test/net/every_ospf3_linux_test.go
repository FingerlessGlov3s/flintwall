//go:build linux

package nettest

import (
	"encoding/json"
	"strings"
	"time"
)

// A third set of TestEveryOSPFSetting's cases (every-setting-4): the extra keys of an interface's authentication,
// /routing/ospf/auth-key. The neighbour accepts MD5 key id 6 only; the interface's own key is id 5 with another
// secret, which the neighbour does not know, so the adjacency is full only while the box sends and accepts the
// extra key row. Each field is read against a base where the others are right and it is not. OSPFv2 only, as the
// v3 instance has no key to roll over in the neighbour's version of the lab.

const ospfKeyPath = "/routing/ospf/auth-key"

func frrOSPFKey6(on bool) func(*ospfEnv) {
	return func(e *ospfEnv) {
		if on {
			e.fr.vtyshAll("configure terminal", "interface n0", "ip ospf authentication message-digest", "ip ospf message-digest-key 6 md5 k6secret")
			poll(120*time.Second, func() bool { return ospfNeighbourState(e, "2") == "none" })
			return
		}
		e.fr.vtyshAll("configure terminal", "interface n0", "no ip ospf authentication", "no ip ospf message-digest-key 6")
	}
}

// ospfKeyRow makes the neighbour require key 6 and the interface's own key a different one, and adds an extra key
// row with these fields (the interface is the lan0 row unless the row says).
func ospfKeyRow(row obj, full bool) (func(*ospfEnv), func(*ospfEnv)) {
	return func(e *ospfEnv) {
			frrOSPFKey6(true)(e)
			x := e.b.Begin()
			x.Set("/routing/ospf/interface", e.ifc["2"], obj{"auth": "keyed-md5", "auth-key": "own5secret", "auth-id": 5})
			x.Set("/routing/ospf/interface", e.passive["2"], obj{"auth": "keyed-md5", "auth-key": "own5secret", "auth-id": 5})
			f := obj{"interface": e.ifc["2"]}
			for k, v := range row {
				if v == "@passive" {
					v = e.passive["2"]
				}
				f[k] = v
			}
			e.key["2"] = x.Add(ospfKeyPath, f)
			x.Commit()
			if full {
				// The base is right, so the adjacency has to be back before the default is read.
				poll(150*time.Second, func() bool { return ospfNeighbourState(e, "2") == "Full" })
			}
		}, func(e *ospfEnv) {
			x := e.b.Begin()
			x.Del(ospfKeyPath, e.key["2"])
			x.Set("/routing/ospf/interface", e.ifc["2"], obj{"auth": nil, "auth-key": nil, "auth-id": nil})
			x.Set("/routing/ospf/interface", e.passive["2"], obj{"auth": nil, "auth-key": nil, "auth-id": nil})
			x.Commit()
			frrOSPFKey6(false)(e)
		}
}

// frrOSPFBFD makes the neighbour ask BFD of the box on the OSPF adjacency, and the box run a BFD protocol on lan0.
func ospfBFD(on bool) func(*ospfEnv) {
	return func(e *ospfEnv) {
		if on {
			x := e.b.Begin()
			e.key["bfd"] = x.Add("/routing/bfd", obj{"name": "o", "scope": "interface", "interfaces": []string{"lan0"}})
			x.Commit()
			e.fr.vtyshAll("configure terminal", "interface n0", "ip ospf bfd")
			return
		}
		e.fr.vtyshAll("configure terminal", "interface n0", "no ip ospf bfd")
		x := e.b.Begin()
		x.Del("/routing/bfd", e.key["bfd"])
		x.Commit()
	}
}

// frrBFDOfBox is the neighbour's BFD session with the box's lan0 address, up or down.
func frrBFDOfBox(e *ospfEnv, v string) string {
	var peers []map[string]any
	if json.Unmarshal([]byte(e.fr.vtysh("show bfd peers json")), &peers) != nil {
		return "none"
	}
	for _, p := range peers {
		if jpath(p, "peer") == "192.0.2.66" {
			return jpath(p, "status")
		}
	}
	return "no session"
}

// ospfLinkDown cuts the cable from the neighbour's side for three seconds and says what the box's interface was in
// the third, which is under the dead interval.
func ospfLinkDown(e *ospfEnv, v string) string {
	e.fr.ns.IP("link", "set", "n0", "down")
	time.Sleep(3 * time.Second)
	st := ospfIf("lan0", "State")(e, v)
	e.fr.ns.IP("link", "set", "n0", "up")
	if st == "" {
		return "none"
	}
	return st
}

// unicastHellos counts the hellos the box sends to the neighbour's own address in ten seconds.
func unicastHellos(e *ospfEnv, v string) string {
	out, _ := e.fr.ns.Try("timeout", "10", "tcpdump", "-nn", "-l", "-i", "n0", "ip proto 89 and src host 192.0.2.66 and dst host 192.0.2.65")
	n := strings.Count(out, "OSPFv2")
	switch {
	case n == 0:
		return "none"
	case n < 3:
		return "rare"
	}
	return "frequent"
}

func ospfCases3() []ospfCase {
	const k = ospfKeyPath
	good := obj{"key-id": 6, "key": "k6secret"}
	with := func(over obj) obj {
		o := obj{}
		for a, b := range good {
			o[a] = b
		}
		for a, b := range over {
			o[a] = b
		}
		return o
	}
	past := obj{"generate-from": "2026-01-01"}
	pk := func(over obj, full bool) (func(*ospfEnv), func(*ospfEnv)) { return ospfKeyRow(with(over), full) }
	p1, u1 := pk(obj{"key-id": 7}, false)
	p2, u2 := pk(obj{"key": "wrong"}, false)
	p3, u3 := pk(obj{"interface": "@passive"}, false)
	p4, u4 := pk(nil, false)
	p5, u5 := pk(past, true)
	const ifp = "/routing/ospf/interface"
	nbma := obj{"type": "nbma", "neighbors": []string{"192.0.2.65"}}
	return []ospfCase{
		{field: "check-link", path: ifp, value: false, restore: nil, read: ospfLinkDown, want: "DR"},
		{field: "poll-interval", path: ifp, value: 3, v2only: true, base: nbma, read: unicastHellos, want: "frequent"},
		{field: "neighbors", path: ifp, value: []string{"192.0.2.65"}, v2only: true, base: obj{"type": "nbma", "neighbors": []string{"192.0.2.99"}, "poll-interval": 3}, read: unicastHellos, want: "frequent"},
		{field: "key-id", path: k, value: 6, restore: 7, v2only: true, prep: p1, unprep: u1, base: past, read: ospfNeighbourState, want: "Full"},
		{field: "key", path: k, value: "k6secret", restore: "wrong", v2only: true, prep: p2, unprep: u2, base: past, read: ospfNeighbourState, want: "Full"},
		{field: "interface", path: k, value: "@ifc", restore: "@passive", v2only: true, prep: p3, unprep: u3, base: past, read: ospfNeighbourState, want: "Full"},
		{field: "generate-from", path: k, value: "2026-01-01", v2only: true, prep: p4, unprep: u4, read: ospfNeighbourState, want: "Full"},
		{field: "generate-to", path: k, value: "2026-02-01", v2only: true, prep: p5, unprep: u5, read: ospfNeighbourState, want: "none"},
		{field: "accept-from", path: k, value: "2027-01-01", v2only: true, prep: p5, unprep: u5, read: ospfNeighbourState, want: "none"},
		{field: "accept-to", path: k, value: "2026-02-01", v2only: true, prep: p5, unprep: u5, read: ospfNeighbourState, want: "none"},
		{field: "disabled", path: k, value: true, v2only: true, prep: p5, unprep: u5, read: ospfNeighbourState, want: "none"},
		{field: "algorithm", path: k, value: "hmac-sha1", v2only: true, prep: p5, unprep: u5, read: ospfNeighbourState, want: "none"},
	}
}

var _ = strings.Contains
