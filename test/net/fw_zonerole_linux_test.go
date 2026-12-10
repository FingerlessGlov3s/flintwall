//go:build linux

package nettest

import (
	"strings"
	"testing"
)

// T-ZONE-8 (A-839, A-1530): a zone with role=management lets the box's admin services in with no
// management field, on both families, each on its real port and only while it is on: ssh on 22, the web
// service on its port, 443 by default (it is on by default), its redirect's 80 only while http-redirect
// is on, and the API on its own port only while enabled. While its service is off a row is absent: web
// off closes 443, and the API, off by default, has no row (its enabled row is the unit tests', as it
// needs a token and starts a listener of its own). Its pairs have no per-source default and a WAN pair
// beside them does. The controls, each on both families: the same zone with the role left at the
// default, or set to internal, lets nothing in; an empty management list on the management zone lets
// nothing in; ssh alone lets in 22 and not 443; and DMZ, beside it with no role, never gets in. A rule
// from the WAN zone into it is W-FW-68, which a WAN to DMZ rule isn't.
func TestManagementRole(t *testing.T) {
	// 80 is the web redirect's port, 8443 a moved web port and 8444 the API's, which stays off for the
	// whole test: each is served by a listener of the test's own, so only the firewall decides whether
	// it is reached.
	mgmtPorts := []string{"22", "80", "443", "8443", "8444"}
	z := newThreeZones(t)
	for _, f := range fams {
		for _, p := range mgmtPorts {
			serve(t, z.b.NS, "tcp", joinPortS(z.lan.gw(f), p), "box-"+p)
			serve(t, z.b.NS, "tcp", joinPortS(z.dmz.gw(f), p), "box-"+p)
		}
	}
	reach := func(want map[string]bool, what string) {
		t.Helper()
		for _, f := range fams {
			for _, p := range mgmtPorts {
				if want[p] {
					wantAnswer(t, z.lan.ns, "tcp", joinPortS(z.lan.gw(f), p), "box-"+p, what+", "+f.name)
				} else {
					wantNoAnswer(t, z.lan.ns, "tcp", joinPortS(z.lan.gw(f), p), what+", "+f.name)
				}
				wantNoAnswer(t, z.dmz.ns, "tcp", joinPortS(z.dmz.gw(f), p), "DMZ, no role, beside "+what+", "+f.name)
			}
		}
	}
	// The default web service: on, on 443, with no redirect and no API.
	all := map[string]bool{"22": true, "443": true}

	x := z.b.Begin()
	x.Set("/firewall/zone", "WAN", obj{"role": "wan"})
	x.apply()
	reach(nil, "LAN at the default role")

	x = z.b.Begin()
	x.Set("/firewall/zone", "LAN", obj{"role": "management"})
	x.apply()
	reach(all, "LAN with role=management")

	// Each service's state and port decide its row. The redirect's 80 and the API's 8444 are closed
	// above (the controls); each opens only when its service is turned on, a moved web port moves the
	// row (443 closes, 8443 opens), and web off closes the lot. The API stays off, so 8444 is shut
	// throughout: the row of a service that isn't enabled is absent.
	x = z.b.Begin()
	x.Set("/system/service/web", "", obj{"http-redirect": true})
	x.apply()
	reach(map[string]bool{"22": true, "80": true, "443": true}, "LAN with role=management and the web redirect on")
	x = z.b.Begin()
	x.Set("/system/service/web", "", obj{"port": 8443})
	x.apply()
	reach(map[string]bool{"22": true, "80": true, "8443": true}, "LAN with role=management and the web service on 8443")
	x = z.b.Begin()
	x.Set("/system/service/web", "", obj{"disabled": true})
	x.apply()
	reach(map[string]bool{"22": true}, "LAN with role=management and the web service off")
	x = z.b.Begin()
	x.Set("/system/service/web", "", obj{"disabled": nil, "http-redirect": nil, "port": nil})
	x.apply()
	reach(all, "LAN with role=management, the services back at their defaults")

	// The kernel's truth: no per-source default on the management zone's pair to the box, and both on a
	// WAN pair. A WAN rule into the management zone is W-FW-68; one into DMZ isn't (the near miss).
	x = z.b.Begin()
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "DMZ", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "wan-dmz"})
	r := x.CommitRaw()
	if r.hasProblem("W-FW-68", "warning") {
		t.Errorf("a WAN rule into DMZ, no role, warned W-FW-68:\n%s", r)
	}
	if r.Status == "needs-ack" {
		var ack []string
		for _, p := range r.Problems {
			ack = append(ack, p.Code)
		}
		r = x.CommitRaw(ack...)
	}
	if r.Status != "applied" {
		t.Fatalf("the WAN to DMZ rule: %s\n%s", r.Status, r)
	}
	if text := chainText(t, z.b.NS, "pair_WAN.DMZ"); !strings.Contains(text, "ct count over 1024") || !strings.Contains(text, "limit rate over") {
		t.Errorf("the WAN pair has no per-source default, so the check below says nothing:\n%s", text)
	}
	if text := chainText(t, z.b.NS, "pair_LAN.self"); strings.Contains(text, "ct count") || strings.Contains(text, "limit rate over") || !strings.Contains(text, "dport 22") {
		t.Errorf("the management zone's pair to the box:\n%s", text)
	}
	x = z.b.Begin()
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "wan-mgmt"})
	if r := x.CommitRaw(); r.Status != "needs-ack" || !r.hasProblem("W-FW-68", "warning") {
		t.Errorf("a WAN rule into the management zone: %s, wanted W-FW-68 held for an acknowledgement:\n%s", r.Status, r)
	}
	x.Discard()

	x = z.b.Begin()
	x.Set("/firewall/zone", "LAN", obj{"management": []string{}})
	x.apply()
	reach(nil, "LAN with role=management and an empty management list")

	x = z.b.Begin()
	x.Set("/firewall/zone", "LAN", obj{"management": []string{"ssh"}})
	x.apply()
	reach(map[string]bool{"22": true}, "LAN with role=management and management=ssh")

	x = z.b.Begin()
	x.Set("/firewall/zone", "LAN", obj{"management": nil, "role": "internal"})
	x.apply()
	reach(nil, "LAN with role=internal")

	x = z.b.Begin()
	x.Set("/firewall/zone", "LAN", obj{"role": "management"})
	x.apply()
	reach(all, "LAN with role=management again")
}
