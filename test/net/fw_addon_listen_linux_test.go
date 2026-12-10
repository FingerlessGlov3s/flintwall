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

// counterPackets is the packets of a named counter in the firewall table, or -1 if there is none.
func counterPackets(t testing.TB, ns *NS, name string) int {
	t.Helper()
	out, err := ns.Try("nft", "list", "counter", "inet", "flintwall", name)
	if err != nil {
		return -1
	}
	m := regexp.MustCompile(`packets (\d+)`).FindStringSubmatch(out)
	if m == nil {
		return -1
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// An addon's listen grant is a row of the zone's pair to self, so a deny of one host in the
// zone drops that host on the addon's port and another host still reaches it. The shipped port-mapping
// addon listens on udp 5351; LAN is granted it. A drop row for one host of each family sits in
// LAN -> self. Read from the kernel: the grant's own counter in pair LAN.self counts the allowed
// host's datagrams (the positive control, both families) and not the quarantined host's, the drop row's
// counter counts those, and input holds no line for the port. And the clash refusal: the web service on the
// addon's tcp port 5000 is refused (E-ADDON-4), on another port it commits.
func TestAddonListenGrantIsAZoneRow(t *testing.T) {
	l := newADLab(t, true)
	k := newADKey(t)
	l.trust("lab:" + k.Public().String())
	wan, lan := newNS(t, "wan"), newNS(t, "lan")
	veth(t, l.b.NS, "wan0", wan, "e0")
	veth(t, l.b.NS, "lan0", lan, "e0")
	wan.IP("addr", "add", ctWAN4+"/24", "dev", "e0")
	wan.IP("route", "add", "default", "via", ctWANGW4)
	const gw6, ok6, bad6, ok4, bad4 = "2001:db8:6::1", "2001:db8:6::10", "2001:db8:6::66", "203.0.113.10", "203.0.113.66"
	for _, a := range []string{ok4 + "/25", bad4 + "/25", ok6 + "/64", bad6 + "/64"} {
		lan.IP("addr", "add", a, "dev", "e0", "nodad")
	}
	lan.IP("route", "add", "default", "via", ctLANGW4)

	code, out := l.install(l.packAddon("pm.fwa", "port-mapping", "lab", "0.1.0", k), nil)
	if code != 200 || out["installed"] != true {
		t.Fatalf("install: %d %v\n%s", code, out, l.b.Log())
	}
	l.restart()
	x := l.b.Begin()
	x.Set("/ip/settings", "", obj{"forward": true})
	x.Set("/ipv6/settings", "", obj{"forward": true})
	x.Add("/ip/address", obj{"address": ctWANGW4 + "/24", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": ctLANGW4 + "/25", "interface": "lan0"})
	x.Add("/ip/address", obj{"address": gw6 + "/64", "interface": "lan0"})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}, "role": "wan"})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}, "rpf": "strict"})
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "default-action": "accept"})
	x.Add("/firewall/policy", obj{"from": "WAN", "to": "self", "default-action": "drop"})
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "self", "default-action": "drop"})
	rid := x.Add("/firewall/rule", obj{"name": "quarantine", "from": "LAN", "to": "self", "action": "drop", "src-address": []string{bad4, bad6}, "counters": true})
	x.Add("/system/addon", obj{"name": "port-mapping", "disabled": false, "listen-zones": []string{"LAN"}, "outbound-zones": []string{"LAN"}})
	x.Commit()
	eventually(t, 60*time.Second, "the addon runs", func() bool { return fmt.Sprint(l.b.Status("/system/addon", "port-mapping")["state"]) == "running" })

	table := l.b.NS.Run("nft", "list", "table", "inet", "flintwall")
	for _, line := range strings.Split(table, "\n") {
		if strings.Contains(line, "5351") && strings.Contains(line, "iifname @z_LAN") {
			t.Errorf("the grant is a line of its own with the zone as its match, not a row of the pair:\n%s", line)
		}
	}
	if !strings.Contains(table, "ct state new udp dport 5351 counter name \"p_LAN.self.addon-port-mapping\" accept") {
		t.Fatalf("no grant row in pair LAN.self:\n%s", table)
	}
	send := func(src, dst string, n int) {
		for i := 0; i < n; i++ {
			if o, err := lan.Try("sh", "-c", fmt.Sprintf("printf '\\000\\000' | nc -u -w1 -s %s %s 5351", src, dst)); err != nil && i == 0 {
				t.Logf("nc from %s to %s: %v %s", src, dst, err, o)
			}
		}
	}
	t.Logf("lan namespace: %s%s box: %s", lan.IP("addr"), lan.IP("route"), l.b.NS.IP("addr"))
	grant := func() int { return counterPackets(t, l.b.NS, "p_LAN.self.addon-port-mapping") }
	deny := func() int { return counterPackets(t, l.b.NS, "c_"+rid) }
	for _, f := range []struct{ name, ok, bad, dst string }{{"IPv4", ok4, bad4, ctLANGW4}, {"IPv6", ok6, bad6, gw6}} {
		g0, d0 := grant(), deny()
		send(f.bad, f.dst, 3)
		if g, d := grant(), deny(); g != g0 || d <= d0 {
			t.Errorf("%s: the quarantined host's datagrams: the grant counted %d to %d (want no change), the drop row %d to %d (want more)", f.name, g0, g, d0, d)
		}
		g0 = grant()
		send(f.ok, f.dst, 3)
		if g := grant(); g <= g0 {
			t.Errorf("%s: the control: another host's datagram was not counted by the grant (%d, then %d)", f.name, g0, g)
		}
	}

	// The addon's tcp port 5000 is not another service's: web there is refused, on another port it commits.
	x = l.b.Begin()
	x.Set("/system/service/web", "", obj{"disabled": false, "port": 5000})
	if r := x.CommitRaw(); !hasProblem(r, "E-ADDON-4") {
		t.Errorf("web on the addon's own port: %s", r)
	}
	x = l.b.Begin()
	x.Set("/system/service/web", "", obj{"disabled": false, "port": 5001})
	if r := x.CommitRaw(); hasProblem(r, "E-ADDON-4") {
		t.Errorf("the control, web on another port, was refused: %s", r)
	}
}
