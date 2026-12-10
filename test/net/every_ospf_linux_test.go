//go:build linux

package nettest

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/all"
)

// TestEveryOSPFSetting sets OSPF settings one at a time, on the instance, the area and the interface rows
// of an OSPFv2 and an OSPFv3 instance, and reads each from BIRD's own account (show ospf, show ospf
// interface), from FRR's view of the neighbour, and from the kernel's routes. Each case first reads the
// value with the setting at its default and fails if it already matches.

type ospfEnv struct {
	t       *testing.T
	b       *Box
	fr      *frr
	inst    map[string]string // by version, "2" and "3"
	area    map[string]string
	ifc     map[string]string // the lan0 row
	passive map[string]string // the lan1 row
	key     map[string]string // the extra key row of the auth-key cases
}

type ospfCase struct {
	field string
	path  string
	value any
	also  obj
	// alsoBack is what the also fields go back to, when it is not unset.
	alsoBack obj
	// read gives the value for a version, "2" or "3".
	read func(e *ospfEnv, v string) string
	want string
	// v3only says OSPFv3 shows it alone.
	v3only bool
	// restore is what the field goes back to (unset when nil), after a case that takes the adjacency down.
	restore any
	// down says the case is put back after it is read.
	down bool
	// value3 is OSPFv3's value when it differs, and restore3 what it goes back to.
	value3, restore3 any
	// base is set before the default is read, and unset after.
	base obj
	// prep and unprep change the neighbour around the case.
	prep, unprep func(e *ospfEnv)
	// v2only says only OSPFv2's row is changed.
	v2only bool
}

func (e *ospfEnv) birdSections(cmd string) []string {
	var out []string
	var cur []string
	for _, ln := range strings.Split(e.birdc(cmd), "\n") {
		l := strings.TrimSpace(birdCode.ReplaceAllString(ln, ""))
		if strings.HasPrefix(l, "ospf_") && strings.HasSuffix(l, ":") {
			if cur != nil {
				out = append(out, strings.Join(cur, "\n"))
			}
			cur = []string{}
			continue
		}
		if cur != nil && l != "" && !strings.HasPrefix(l, "0000") {
			cur = append(cur, l)
		}
	}
	if cur != nil {
		out = append(out, strings.Join(cur, "\n"))
	}
	return out
}

func (e *ospfEnv) birdc(cmd string) string { return (&bgpEnv{b: e.b}).birdc(cmd) }

// section is one version's part of BIRD's answer: OSPFv2's is first, as BIRD lists its protocols.
func (e *ospfEnv) section(cmd, v string) string {
	s := e.birdSections(cmd)
	i := 0
	if v == "3" {
		i = 1
	}
	if i >= len(s) {
		return ""
	}
	return s[i]
}

// ospfIf reads a line of one interface's block of show ospf interface.
func ospfIf(iface, key string) func(*ospfEnv, string) string {
	return func(e *ospfEnv, v string) string {
		in := false
		for _, l := range strings.Split(e.section("show ospf interface", v), "\n") {
			if strings.HasPrefix(l, "Interface ") {
				in = strings.HasPrefix(l, "Interface "+iface+" ")
				if in && key == "header" {
					_, h, _ := strings.Cut(l, "(")
					return strings.TrimSuffix(h, ")")
				}
				continue
			}
			if in {
				if val, ok := strings.CutPrefix(l, key+":"); ok {
					return strings.TrimSpace(val)
				}
			}
		}
		return ""
	}
}

// ospfInst reads a line of show ospf, before its areas.
func ospfInst(key string) func(*ospfEnv, string) string {
	return func(e *ospfEnv, v string) string {
		for _, l := range strings.Split(e.section("show ospf", v), "\n") {
			if val, ok := strings.CutPrefix(l, key+":"); ok {
				return strings.TrimSpace(val)
			}
		}
		return ""
	}
}

// kernelOSPFMetric is the metric of the kernel's OSPF route to the neighbour's prefix.
func kernelOSPFMetric(e *ospfEnv, v string) string {
	if v == "2" {
		out := e.b.NS.IP("-4", "route", "show", "proto", "bird", "198.51.100.128/25")
		if m := metricRE.FindStringSubmatch(out); m != nil {
			return m[1]
		}
		return "absent"
	}
	out := e.b.NS.IP("-6", "route", "show", "proto", "bird", "2001:db8:41::/64")
	if m := metricRE.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return "absent"
}

// frrNeighbourID is the router id FRR knows the box by.
func frrNeighbourID(e *ospfEnv, v string) string {
	if v == "2" {
		var m struct {
			Neighbors map[string]any `json:"neighbors"`
		}
		if json.Unmarshal([]byte(e.fr.vtysh("show ip ospf neighbor json")), &m) != nil {
			return ""
		}
		for k := range m.Neighbors {
			return k
		}
		return ""
	}
	out := e.fr.vtysh("show ipv6 ospf6 neighbor")
	for _, f := range strings.Fields(out) {
		if strings.HasPrefix(f, "192.0.2.") && f != "192.0.2.65" {
			return f
		}
	}
	return ""
}

func ospfCases() []ospfCase {
	const ifp, ar, in = "/routing/ospf/interface", "/routing/ospf/area", "/routing/ospf/instance"
	return append([]ospfCase{
		// These four are put back like the rest (down): a cost of 20 left on lan0 made its path dearer than lan1's for every
		// later case, and the ecmp cases' two equal paths never came (A-3146).
		{field: "cost", path: ifp, value: 20, down: true, read: ospfIf("lan0", "Cost"), want: "20"},
		{field: "priority", path: ifp, value: 5, down: true, read: ospfIf("lan0", "Priority"), want: "5"},
		{field: "ecmp-weight", path: ifp, value: 3, down: true, read: ospfIf("lan0", "ECMP weight"), want: "3"},
		{field: "retransmit-interval", path: ifp, value: 7, down: true, read: ospfIf("lan0", "Retransmit timer"), want: "7"},
		{field: "hello-interval", path: ifp, value: 5, also: obj{"dead-interval": 20}, down: true, read: ospfIf("lan0", "Hello timer"), want: "5"},
		{field: "dead-interval", path: ifp, value: 30, down: true, read: ospfIf("lan0", "Dead timer"), want: "30"},
		{field: "wait-interval", path: ifp, value: 25, down: true, read: ospfIf("lan0", "Wait timer"), want: "25"},
		{field: "type", path: ifp, value: "ptp", down: true, read: ospfIf("lan0", "Type"), want: "ptp"},
		{field: "passive", path: ifp, value: "yes", down: true, read: ospfIf("lan0", "State"), want: "Waiting (stub)"},
		{field: "instance-id", path: ifp, value: 5, v3only: true, down: true, read: ospfIf("lan0", "header"), want: "IID 5"},
		{field: "passive-default", path: in, value: true, down: true, read: ospfIf("lan0", "State"), want: "Waiting (stub)"},
		{field: "rfc1583-compat", path: in, value: true, down: true, read: ospfInst("RFC1583 compatibility"), want: "enabled"},
		{field: "stub-router", path: in, value: true, down: true, read: ospfInst("Stub router"), want: "Yes"},
		{field: "tick", path: in, value: 3, down: true, read: ospfInst("RT scheduler tick"), want: "3"},
		{field: "distance", path: in, value: 120, down: true, read: kernelOSPFMetric, want: "120005"},
		{field: "router-id", path: in, value: "192.0.2.77", down: true, restore: "192.0.2.66", read: frrNeighbourID, want: "192.0.2.77"},
		{field: "area-id", path: ar, value: "0.0.0.7", down: true, restore: "0", read: ospfIf("lan0", "Area"), want: "0.0.0.7 (7)"},
	}, append(ospfCases2(), append(ospfCases3(), ospfCases4()...)...)...)
}

func newOSPFLab(t *testing.T) *ospfEnv { return newOSPFLabWith(t, nil) }

// newOSPFLabWith is the lab with more FRR daemons or config on the neighbour: extra names a daemon and its config, and
// what it has under "ospfd+" and "ospf6d+" is appended to those daemons' own config.
func newOSPFLabWith(t *testing.T, extra map[string]string) *ospfEnv {
	requireBIRD(t)
	if frrBin("ospfd") == "" || frrBin("ospf6d") == "" {
		prereq(t, "GAP: FRR has no ospfd or ospf6d")
	}
	b := newBox(t, "fw")
	if ospfFirewallOn {
		b = newFWBox(t, "fw")
	}
	nb := newNS(t, "nb")
	veth(t, b.NS, "lan0", nb, "n0")
	veth(t, b.NS, "lan1", nb, "n1")
	nb.IP("addr", "add", "192.0.2.65/28", "dev", "n0")
	nb.IP("addr", "add", "2001:db8:41::2/64", "dev", "n0")
	nb.IP("addr", "add", "198.51.100.129/25", "dev", "n0")
	confs := map[string]string{
		"ospfd":  "router ospf\n ospf router-id 192.0.2.65\n network 192.0.2.64/28 area 0\n network 198.51.100.128/25 area 0\n" + extra["ospfd+"],
		"ospf6d": "interface n0\n ipv6 ospf6 area 0\nrouter ospf6\n ospf6 router-id 192.0.2.65\n" + extra["ospf6d+"],
	}
	for d, c := range extra {
		if !strings.HasSuffix(d, "+") {
			confs[d] = c
		}
	}
	fr := startFRR(t, nb, confs)
	b.Start()
	e := &ospfEnv{t: t, b: b, fr: fr, inst: map[string]string{}, area: map[string]string{}, ifc: map[string]string{}, passive: map[string]string{}, key: map[string]string{}}
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.66/28", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:41::1/64", "interface": "lan0"})
	x.Add("/ip/address", obj{"address": "192.0.2.81/28", "interface": "lan1"})
	x.Add("/interface/loopback", obj{"name": "lo9"})
	x.Add("/ip/address", obj{"address": "198.18.9.1/32", "interface": "lo9"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:99::1/128", "interface": "lo9"})
	x.Add("/routing/filter", obj{"chain": "none", "action": "reject"})
	if ospfFirewallOn {
		// An interface in no zone has everything dropped: the OSPF rows live in the zone's chain to the box.
		x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0", "lan1"}})
	}
	x.Add("/routing/table", obj{"name": "alt"})
	for _, v := range []string{"2", "3"} {
		e.inst[v] = x.Add("/routing/ospf/instance", obj{"name": "site" + v, "version": v, "router-id": "192.0.2.66"})
		e.area[v] = x.Add("/routing/ospf/area", obj{"name": "bb" + v, "instance": e.inst[v], "area-id": "0"})
		e.ifc[v] = x.Add("/routing/ospf/interface", obj{"area": e.area[v], "interfaces": []string{"lan0"}})
		e.passive[v] = x.Add("/routing/ospf/interface", obj{"area": e.area[v], "interfaces": []string{"lan1"}, "passive": "yes"})
	}
	x.Commit()
	e.up(t, 120*time.Second)
	return e
}

// up waits for a full adjacency on both versions, and checks what BIRD shows of the rows that made them.
func (e *ospfEnv) up(t *testing.T, d time.Duration) bool {
	t.Helper()
	return poll(d, func() bool {
		for _, v := range []string{"2", "3"} {
			if !strings.Contains(e.section("show ospf neighbors", v), "Full") || ospfIf("lan0", "Area")(e, v) != "0.0.0.0 (0)" {
				return false
			}
		}
		return true
	})
}

var seenOSPF = map[string]bool{}

func (e *ospfEnv) ids(path, v string) string {
	switch path {
	case "/routing/ospf/instance":
		return e.inst[v]
	case "/routing/ospf/area":
		return e.area[v]
	case ospfKeyPath:
		return e.key[v]
	}
	return e.ifc[v]
}

func TestEveryOSPFSetting(t *testing.T) {
	e := newOSPFLab(t)
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	// What the lab itself shows, which the rows say: the version, the interfaces, the area, the passive one.
	for _, v := range []string{"2", "3"} {
		if h := ospfIf("lan0", "header")(e, v); (v == "3") != strings.HasPrefix(h, "IID") {
			t.Errorf("version %s: lan0's header is %q", v, h)
		}
		if got := ospfIf("lan1", "State")(e, v); got != "Waiting (stub)" {
			t.Errorf("version %s: the passive interface is %q, not a stub", v, got)
		}
		if got := ospfIf("lan0", "State")(e, v); got != "DR" && got != "BDR" {
			t.Errorf("version %s: the active interface is %q", v, got)
		}
	}
	seenOSPF["/routing/ospf/instance version"] = true
	seenOSPF["/routing/ospf/interface interfaces"] = true
	seenOSPF["/routing/ospf/interface area"] = true
	seenOSPF["/routing/ospf/area instance"] = true
	for _, c := range ospfCases() {
		if reg.Object(c.path).Field(c.field) == nil {
			t.Fatalf("%s has no %s", c.path, c.field)
		}
		vs := []string{"2", "3"}
		if c.v3only {
			vs = []string{"3"}
		}
		if c.v2only {
			vs = []string{"2"}
		}
		if !e.up(t, 150*time.Second) {
			t.Fatalf("%s: no full adjacency on both versions before the case", c.field)
		}
		if !ospfDev(c) {
			continue
		}
		if c.prep != nil {
			c.prep(e)
		}
		if len(c.base) > 0 {
			x := e.b.Begin()
			for _, v := range vs {
				x.Set(c.path, e.ids(c.path, v), c.base)
			}
			x.Commit()
		}
		if len(c.base) > 0 {
			// The base needs time to show at the neighbour (an external route is flooded and installed) before
			// the default is read: wait while it still reads as the wanted value.
			poll(60*time.Second, func() bool {
				for _, v := range vs {
					if c.read(e, v) == c.want {
						return false
					}
				}
				return true
			})
		}
		for _, v := range vs {
			if got := c.read(e, v); got == c.want {
				t.Errorf("%s %s: reads %q with the setting at its default, so this case can't fail", c.field, v, got)
			}
		}
		set := func(value any) {
			x := e.b.Begin()
			for _, v := range vs {
				val := value
				if val == "@ifc" {
					val = e.ifc[v]
				}
				if val == "@passive" {
					val = e.passive[v]
				}
				if v == "3" && c.value3 != nil && value == c.value {
					val = c.value3
				}
				if v == "3" && c.restore3 != nil && value == c.restore {
					val = c.restore3
				}
				if val == "@passive" {
					val = e.passive[v]
				}
				x.Set(c.path, e.ids(c.path, v), obj{c.field: val})
				if c.also != nil && value != nil {
					x.Set(c.path, e.ids(c.path, v), c.also)
				}
			}
			x.Commit()
		}
		set(c.value)
		got := map[string]string{}
		if !poll(90*time.Second, func() bool {
			ok := true
			for _, v := range vs {
				got[v] = c.read(e, v)
				ok = ok && got[v] == c.want
			}
			return ok
		}) {
			t.Errorf("%s=%v on %s: BIRD or the kernel show %v, not %q", c.field, c.value, c.path, got, c.want)
		} else {
			seenOSPF[c.path+" "+c.field] = true
		}
		if !c.down && (c.restore != nil || len(c.base) > 0 || c.prep != nil) {
			c.down = true
		}
		if len(c.base) > 0 {
			x := e.b.Begin()
			for _, v := range vs {
				back := obj{}
				for k := range c.base {
					back[k] = nil
				}
				x.Set(c.path, e.ids(c.path, v), back)
			}
			x.Commit()
		}
		if c.unprep != nil {
			c.unprep(e)
		}
		if c.down && c.path != ospfKeyPath {
			// The field and what went with it go back in one commit: auth can't be none with a key.
			x := e.b.Begin()
			for _, v := range vs {
				back := obj{c.field: c.restore}
				if v == "3" && c.restore3 != nil {
					back[c.field] = c.restore3
				}
				for k := range c.also {
					back[k] = nil
				}
				for k, val := range c.alsoBack {
					back[k] = val
				}
				x.Set(c.path, e.ids(c.path, v), back)
			}
			x.Commit()
		}
	}
	for _, c := range ospfCases() {
		if os.Getenv("FW_ES_ONLY") == "" && !seenOSPF[c.path+" "+c.field] {
			t.Errorf("%s %s was not read back", c.path, c.field)
		}
	}
}

// The fields TestEverySetting counts as read back, each from the cases above and the lab's own checks.
func init() {
	for _, c := range ospfCases() {
		coveredBy(map[string]string{c.path + " " + c.field: "set and read back from BIRD's show ospf, FRR's neighbour or the kernel's route in TestEveryOSPFSetting, on OSPFv2 (IPv4) and OSPFv3 (IPv6) unless it is OSPFv3's alone"})
	}
	coveredBy(map[string]string{
		"/routing/ospf/instance version":     "TestEveryOSPFSetting: a version 2 and a version 3 instance, the first showing lan0 by its prefix and the second by its instance id, each in its own FRR adjacency",
		"/routing/ospf/interface interfaces": "TestEveryOSPFSetting: BIRD lists lan0 and lan1 of each instance with the states the rows give them",
		"/routing/ospf/interface area":       "TestEveryOSPFSetting: lan0 is in area 0.0.0.0 in BIRD's interface block, which the adjacency with FRR's area 0 needs",
		"/routing/ospf/area instance":        "TestEveryOSPFSetting: each area's interfaces appear under its own instance's protocol in BIRD",
	})
}

// ospfDev limits a run to the fields in FW_ES_ONLY, while a case is being worked out.
func ospfDev(c ospfCase) bool { return devOnly(c.field) }

// ospfFirewallOn makes the next newOSPFLabWith box run the firewall, as the shipped daemon does (the other OSPF tests
// run it with --no-firewall). A test sets it and clears it again.
var ospfFirewallOn bool
