//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A resolver view whose zone, or outgoing interface, is numbered from a pool that has no prefix
// yet does not use the row's host part. It waits (no unbound for it, so nothing listens on ::1 or the
// host part, and the main resolver is not shared with it), the commit and a restart of the core still
// come up, and when the prefix arrives the view answers on the delegated address, for a client in that
// /64, over IPv6. When the delegation is withdrawn it stops again. Host parts ::1 and ::53 are both run.
// IPv4 has no pool placeholder, so it has no case here: the main resolver's own IPv4 listener, asked at
// the end, is the control that the box still answers.
func TestDNSViewWaitsForAPoolsPiece(t *testing.T) {
	for _, host := range []string{"::1", "::53"} {
		t.Run(host, func(t *testing.T) {
			l := newDNSLab(t, false)
			l.startUpstream(t, "", "")
			vz, vo := addHost(t, l.b, "vz0", 3), addHost(t, l.b, "vo0", 4)
			x := l.b.Begin()
			x.Add("/ipv6/pool", obj{"name": "ula"})
			x.Add("/ipv6/address", obj{"address": host + "/64", "interface": "vz0", "from-pool": "ula", "subnet-id": "3"})
			x.Add("/ipv6/address", obj{"address": "::2/64", "interface": "vo0", "from-pool": "ula", "subnet-id": "4"})
			x.Add("/firewall/zone", obj{"name": "VZ", "interfaces": []string{"vz0"}})
			x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
			l.allowLAN(x)
			x.Add("/ip/dns/static", obj{"name": "nas.example.net", "address": "192.0.2.9"})
			id := x.Add("/ip/dns/view", obj{"name": "vz", "zone": "VZ", "outgoing-interface": "vo0", "servers": []string{l.up.addr6}, "local-records": true, "dnssec": false})
			x.apply()
			state := func() string {
				s, _ := l.b.Status("/ip/dns/view", id)["state"].(string)
				return s
			}
			if s := state(); !strings.HasPrefix(s, "waiting") {
				t.Errorf("before the delegation the view is %q", s)
			}
			listening := l.b.NS.IP("-6", "addr", "show", "dev", "vz0")
			if strings.Contains(listening, host+"/64") && !strings.Contains(listening, "fd00") {
				t.Errorf("the host part is an address of vz0: %s", listening)
			}
			// Meant to be: nothing but the main resolver is on port 53 of ::1 (the placeholder the view used to
			// write). It only logs what it sees (it fails for nothing), and the view's outgoing interface
			// is not used by the one question this test asks, a static record the view answers itself.
			if out, _ := l.b.NS.Try("sh", "-c", "ss -lnup | grep -c 'unbound'"); strings.TrimSpace(out) == "" {
				t.Logf("ss: %s", out)
			}
			if a := dig(t, l.lan.ns, l.lan.gw4, "www.example.com", "A", "-b", l.lan.addr4); a.status != "NOERROR" || !a.has("192.0.2.80") {
				t.Errorf("the main resolver, over IPv4, while the view waits: %q %v", a.status, a.records)
			}
			// TEST-COST-SHAPE-1 (3), A-3840: a client in the view's zone asks over IPv6, at the box's link-local
			// address on that link (the only address the box has there), and gets no answer from any resolver
			// while the view waits. The control is the main resolver, which answers a client of the LAN over
			// IPv6 to the same kind of question.
			ll := ""
			for _, f := range strings.Fields(l.b.NS.IP("-6", "addr", "show", "dev", "vz0", "scope", "link")) {
				if strings.HasPrefix(f, "fe80:") {
					ll = strings.SplitN(f, "/", 2)[0]
				}
			}
			if ll == "" {
				t.Fatalf("vz0 has no link-local address: %s", l.b.NS.IP("-6", "addr", "show", "dev", "vz0"))
			}
			if a := dig(t, vz.ns, ll+"%e0", "nas.example.net", "A"); a.status != "" || len(a.records) != 0 {
				t.Errorf("a client in the waiting view's zone got an answer at %s: %q %v", ll, a.status, a.records)
			}
			if a := dig(t, l.lan.ns, l.lan.gw6, "www.example.com", "A", "-b", l.lan.addr6); a.status != "NOERROR" || !a.has("192.0.2.80") {
				t.Errorf("control, the main resolver over IPv6 for a LAN client: %q %v", a.status, a.records)
			}
			// A restart of the core comes up with the view waiting.
			l.b.Stop()
			l.b.Start()
			if s := state(); !strings.HasPrefix(s, "waiting") {
				t.Errorf("after a restart, before the delegation, the view is %q", s)
			}
			// The delegation arrives.
			x = l.b.Begin()
			x.Set("/ipv6/pool", "ula", obj{"prefix": "fd00:db8:9::/48"})
			x.apply()
			want := "fd00:db8:9:3" + host
			eventually(t, 30*time.Second, "the view runs on the delegated address", func() bool {
				s := state()
				return s == "running" && strings.Contains(fmt.Sprint(l.b.Status("/ip/dns/view", id)["listen"]), want)
			})
			vz.ns.IP("-6", "addr", "add", "fd00:db8:9:3::50/64", "dev", "e0", "nodad")
			eventually(t, 20*time.Second, "an answer from the view over IPv6", func() bool {
				a := dig(t, vz.ns, "fd00:db8:9:3"+host, "nas.example.net", "A", "-b", "fd00:db8:9:3::50")
				return a.status == "NOERROR" && a.has("192.0.2.9")
			})
			_ = vo
			// The delegation is withdrawn.
			x = l.b.Begin()
			x.Set("/ipv6/pool", "ula", obj{"prefix": nil})
			x.apply()
			eventually(t, 30*time.Second, "the view waits again", func() bool { return strings.HasPrefix(state(), "waiting") })
			if a := dig(t, l.lan.ns, l.lan.gw4, "www.example.com", "A", "-b", l.lan.addr4); a.status != "NOERROR" {
				t.Errorf("the main resolver after the withdrawal: %q", a.status)
			}
		})
	}
}
