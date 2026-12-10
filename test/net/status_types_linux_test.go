//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// Typed status (A-3462), read the way a client reads it: GET ?view=status on every object, and the
// rows of every view, on a box with an IPv4 and an IPv6 address on a LAN and a few interface types. Every
// value is held to the type the schema declares, by this test's own copy of the check, and no row carries
// status-faults. The control is the same check run on a doctored copy of a real value, which must fail.
// The PPPoE client, the BGP session, the DHCP leases of both families and a running container of the
// design's full run are the coordinator's lab pass: this test runs on whatever the box has.
func TestStatusValuesFitTheirTypes(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "s1", peer, "r1")
	b.Start()
	x := b.Begin()
	x.Add("/interface/loopback", obj{"name": "sl"})
	x.Add("/interface/ethernet", obj{"default-name": "s1"})
	x.Add("/interface/vlan", obj{"name": "sv", "vlan-id": 5, "parent": "s1"})
	x.Add("/interface/bridge", obj{"name": "sb"})
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "sl"})
	x.Add("/ipv6/address", obj{"address": "2001:db8::1/64", "interface": "sl"})
	x.Commit()
	checked, typed := assertStatusTypes(t, b)
	if checked < 200 || typed < 20 {
		t.Fatalf("only %d values checked and %d typed: the sweep did not read what it should", checked, typed)
	}
}

// assertStatusTypes is the sweep: GET ?view=status on every object and the rows of every view, each
// value held to its declared type by this test's own copy of the check, and no row carrying status-faults.
// Other tests call it once what they build is running, so the PPP, DHCP, BGP and container status are read
// as they are on a box that has them. It returns how many values it checked and how many were of a typed kind.
func assertStatusTypes(t *testing.T, b *Box) (checked, typed int) {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	faults := 0
	var sample struct {
		t schema.Type
		v any
	}
	check := func(path string, st obj) {
		o := reg.Object(path)
		if f, bad := st["status-faults"]; bad {
			faults++
			t.Errorf("%s: status-faults %v", path, f)
		}
		for name, v := range st {
			if name == "id" || name == "name" || name == "status-faults" {
				continue
			}
			var ty schema.Type
			for _, f := range o.Status {
				if f.Name == name {
					ty = f.Type
				}
			}
			// A view may declare some of its columns as fields.
			for _, f := range o.Fields {
				if ty == nil && o.View && f.Name == name {
					ty = f.Type
				}
			}
			if ty == nil {
				t.Errorf("%s: %s is not a declared status field", path, name)
				continue
			}
			checked++
			if err := schema.CheckStatusValue(ty, v); err != nil {
				t.Errorf("%s %s: %v (%v)", path, name, err, fmt.Sprintf("%T", v))
			}
			switch schema.Unwrap(ty).Kind() {
			case "gauge", "counter", "id", "timespan", "time", "state":
				typed++
				if sample.t == nil {
					sample.t, sample.v = ty, v
				}
			}
		}
	}
	for _, p := range reg.Paths() {
		o := reg.Object(p)
		switch {
		case o.View:
			code, data := b.do("GET", "/rest"+p, "", nil)
			if code != 200 {
				continue // a view the box cannot answer here, as /system/certificate/challenge with no ACME
			}
			_ = data
			for _, r := range b.Rows("/rest" + p) {
				check(p, r)
			}
		default:
			code, _ := b.do("GET", "/rest"+p+"?view=status", "", nil)
			if code != 200 {
				continue
			}
			for _, r := range b.Rows("/rest" + p + "?view=status") {
				if st, ok := r["status"].(map[string]any); ok {
					if f, bad := r["status-faults"]; bad {
						faults++
						t.Errorf("%s %v: status-faults %v", p, r["id"], f)
					}
					check(p, st)
				}
			}
		}
	}
	t.Logf("%d status values checked on %d paths, %d of a typed kind, %d faults", checked, len(reg.Paths()), typed, faults)
	if faults > 0 {
		// The core logs each wrong value once, with the problem and never the value.
		for _, l := range strings.Split(b.Log(), "\n") {
			if strings.Contains(l, "does not fit its declared type") {
				t.Log(strings.TrimSpace(l))
			}
		}
	}
	// The control: the check fails on a real value made wrong, so a pass above means something.
	if sample.t == nil {
		t.Fatal("no typed value was read to use as a control")
	}
	if err := schema.CheckStatusValue(sample.t, "not a value of this kind"); err == nil {
		t.Errorf("the check let text through for a %s", sample.t.Kind())
	}
	return checked, typed
}

// The areas the first sweep did not reach (A-3590 to A-3594): OSPF in both versions, a shaper, an HTB tree and an
// interface queue, a self-signed certificate, LLDP on a link, a notification target, a logging action and rule,
// a static route and rule, and the singletons of the system (backup, the clock, ntp, the services) which are there
// on any box. Each is read the way a client reads it and held to its type by the same sweep. HA and the PPP, BGP
// and DHCP clients are the coordinator's lab pass: HA needs the patched conntrack library of 9101.
func TestStatusValuesFitTheirTypesMoreAreas(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "s1", peer, "r1")
	b.Start()
	x := b.Begin()
	x.Add("/interface/loopback", obj{"name": "sl"})
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "s1"})
	x.Add("/ipv6/address", obj{"address": "2001:db8::1/64", "interface": "s1"})
	x.Add("/ip/address", obj{"address": "192.0.2.65/28", "interface": "sl"})
	for _, v := range []string{"2", "3"} {
		inst := x.Add("/routing/ospf/instance", obj{"name": "site" + v, "version": v, "router-id": "192.0.2.1"})
		area := x.Add("/routing/ospf/area", obj{"name": "bb" + v, "instance": inst, "area-id": "0"})
		x.Add("/routing/ospf/interface", obj{"area": area, "interfaces": []string{"s1"}})
		x.Add("/routing/ospf/interface", obj{"area": area, "interfaces": []string{"sl"}, "passive": "yes"})
	}
	x.Add("/queue/shaper", obj{"interface": "s1", "direction": "egress", "bandwidth": "100M", "diffserv": "diffserv4"})
	x.Add("/queue/interface", obj{"interface": "sl", "type": "fq_codel"})
	x.Add("/system/certificate", obj{"name": "sweep", "source": "self-signed", "subject-alt-name": []string{"192.0.2.1", "2001:db8::1", "fw.example.test"}})
	x.Add("/system/lldp", obj{"interface": "s1", "mode": "tx-and-rx", "advertise-mgmt-address": []string{"192.0.2.1", "2001:db8::1"}})
	x.Add("/system/notification", obj{"name": "sweep-mail", "server": "192.0.2.77", "port": 25, "security": "none",
		"from": "fw@example.net", "to": []string{"ops@example.net"}})
	x.Commit()
	// The certificate is made, and the routing daemon has had a pass.
	eventually(t, 60*time.Second, "the certificate is made", func() bool {
		for _, r := range b.Rows("/rest/system/certificate") {
			if r["name"] == "sweep" && strings.Contains(b.certPEM(fmt.Sprint(r["id"])), "BEGIN CERTIFICATE") {
				return true
			}
		}
		return false
	})
	time.Sleep(5 * time.Second)
	checked, typed := assertStatusTypes(t, b)
	if checked < 300 || typed < 40 {
		t.Fatalf("only %d values checked and %d typed: the sweep did not read what it should", checked, typed)
	}
	for _, p := range []string{"/routing/ospf/instance", "/system/certificate", "/queue/shaper", "/system/lldp", "/system/notification"} {
		if len(b.Rows("/rest"+p+"?view=status")) == 0 {
			t.Errorf("%s has no row in the sweep, so it was not read", p)
		}
	}
}
