//go:build linux

package nettest

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// refHost is one simulated host of the reference topology, in a zone of its own.
type refHost struct {
	name, zone string
	ns         *NS
	addr4      string
	addr6      string
}

func (h *refHost) addr(f family) string { return f.pick(h.addr4, h.addr6) }

// A matrix row. Written by hand, from what the policy is meant to do, not from the rules below. The
// expected result is a word here and nothing computes it, so a mistake in the compiler can't agree
// with itself (R-82). Every deny needs an allow from the same source, which checks the probe (R-80).
type matrixRow struct {
	src, dst string
	proto    string
	port     int
	allow    bool
}

const (
	al = true
	de = false
)

// The policy the matrix states, in words:
//
//   - trust reaches the internet, and servers on 22 and 443, and printers on 9100, and nothing else.
//   - mgmt reaches every internal zone on 22.
//   - iot reaches the internet on 443, and nothing internal.
//   - guest and kids reach the internet on 80 and 443. Kids has no DNS but its own.
//   - servers reach the internet on 443. backup reaches servers on 22, and they don't reach it.
//   - voip reaches the internet by UDP 5060. cameras reach nvr on 554, and nothing else.
//   - dmz takes 443 from the internet, by a rule, and reaches nothing.
//   - public hosts are stateless to and from the internet, on 443 only inbound.
//   - vpnclient reaches only the VPN. Never the internet.
//   - lab is default-accept to the internet and rejects to trust.
//   - site reaches trust on 443. road reaches servers on 22.
var matrix = []matrixRow{
	{"trust", "internet", "tcp", 443, al}, {"trust", "internet", "tcp", 8080, al}, {"trust", "internet", "udp", 53, al},
	{"trust", "servers", "tcp", 22, al}, {"trust", "servers", "tcp", 443, al}, {"trust", "servers", "tcp", 80, de}, {"trust", "servers", "udp", 53, de},
	{"trust", "printers", "tcp", 9100, al}, {"trust", "printers", "tcp", 22, de},
	{"trust", "iot", "tcp", 443, de}, {"trust", "guest", "tcp", 443, de}, {"trust", "dmz", "tcp", 443, de}, {"trust", "vpn", "tcp", 443, de},
	{"mgmt", "trust", "tcp", 22, al}, {"mgmt", "servers", "tcp", 22, al}, {"mgmt", "iot", "tcp", 22, al}, {"mgmt", "dmz", "tcp", 22, al}, {"mgmt", "guest", "tcp", 22, al},
	{"mgmt", "trust", "tcp", 443, de}, {"mgmt", "internet", "tcp", 443, de}, {"mgmt", "internet", "tcp", 22, de},
	{"iot", "internet", "tcp", 443, al}, {"iot", "internet", "tcp", 80, de}, {"iot", "internet", "udp", 53, de}, {"iot", "trust", "tcp", 443, de}, {"iot", "servers", "tcp", 443, de}, {"iot", "guest", "tcp", 443, de},
	{"guest", "internet", "tcp", 80, al}, {"guest", "internet", "tcp", 443, al}, {"guest", "internet", "tcp", 22, de}, {"guest", "trust", "tcp", 443, de}, {"guest", "kids", "tcp", 443, de}, {"guest", "iot", "tcp", 443, de},
	{"kids", "internet", "tcp", 80, al}, {"kids", "internet", "tcp", 443, al}, {"kids", "internet", "udp", 53, de}, {"kids", "trust", "tcp", 443, de},
	{"servers", "internet", "tcp", 443, al}, {"servers", "internet", "tcp", 80, de}, {"servers", "trust", "tcp", 443, de}, {"servers", "backup", "tcp", 22, de},
	{"backup", "servers", "tcp", 22, al}, {"backup", "servers", "tcp", 443, de}, {"backup", "internet", "tcp", 443, de},
	{"voip", "internet", "udp", 5060, al}, {"voip", "internet", "tcp", 443, de}, {"voip", "trust", "udp", 5060, de},
	{"cameras", "nvr", "tcp", 554, al}, {"cameras", "nvr", "tcp", 22, de}, {"cameras", "internet", "tcp", 443, de}, {"cameras", "trust", "tcp", 554, de},
	{"nvr", "cameras", "tcp", 554, de}, {"nvr", "internet", "tcp", 443, al},
	{"internet", "dmz", "tcp", 443, al}, {"internet", "dmz", "tcp", 22, de}, {"dmz", "internet", "udp", 53, al}, {"dmz", "internet", "tcp", 443, de}, {"dmz", "trust", "tcp", 443, de},
	{"internet", "trust", "tcp", 443, de}, {"internet", "servers", "tcp", 22, de}, {"internet", "iot", "tcp", 443, de}, {"internet", "mgmt", "tcp", 22, de},
	{"internet", "public", "tcp", 443, al}, {"internet", "public", "tcp", 22, de}, {"public", "internet", "tcp", 443, al}, {"public", "internet", "udp", 53, al}, {"public", "trust", "tcp", 443, de},
	{"internet", "public2", "tcp", 443, al}, {"internet", "public2", "tcp", 80, de},
	{"vpnclient", "vpn", "tcp", 443, al}, {"vpnclient", "vpn", "udp", 53, al}, {"vpnclient", "internet", "tcp", 443, de}, {"vpnclient", "trust", "tcp", 443, de},
	{"lab", "internet", "tcp", 443, al}, {"lab", "internet", "tcp", 22, al}, {"lab", "trust", "tcp", 443, de}, {"lab", "servers", "tcp", 443, de},
	{"site", "trust", "tcp", 443, al}, {"site", "trust", "tcp", 22, de}, {"site", "servers", "tcp", 443, de}, {"trust", "site", "tcp", 443, de},
	{"road", "servers", "tcp", 22, al}, {"road", "servers", "tcp", 443, de}, {"road", "trust", "tcp", 443, de},
}

// refLab is the reference topology: 19 zones, with three on VLANs of one trunk, two on real WireGuard
// tunnels, a stateless pair, and a kill-switched client. It has no PPPoE, L2TP or BGP yet: those are M7
// and M11, and the simulated LTE and VPN API come with them.
type refLab struct {
	b     *Box
	hosts map[string]*refHost
	reg   map[string]string
}

var plainZones = []struct{ name, zone string }{
	{"trust", "TRUST"}, {"mgmt", "MGMT"}, {"servers", "SERVERS"}, {"printers", "PRINTERS"}, {"dmz", "DMZ"}, {"public", "PUBLIC"}, {"public2", "PUBLIC2"},
	{"backup", "BACKUP"}, {"voip", "VOIP"}, {"cameras", "CAMERAS"}, {"nvr", "NVR"}, {"vpnclient", "VPNCLIENT"}, {"lab", "LAB"}, {"internet", "INTERNET"}, {"vpn", "VPN"},
}

func newRefLab(t *testing.T) *refLab {
	t.Helper()
	b := newFWBox(t, "fw")
	l := &refLab{b: b, hosts: map[string]*refHost{}}
	far := map[int]string{}
	// Plain cables, each its own zone.
	for i, z := range plainZones {
		n := i + 10
		ns := newNS(t, z.name)
		dev := "z" + z.name
		veth(t, b.NS, dev, ns, "e0")
		h := &refHost{name: z.name, zone: z.zone, ns: ns, addr4: fmt.Sprintf("10.%d.0.2", n), addr6: fmt.Sprintf("2001:db8:%x::2", 0x1000+n)}
		l.hosts[z.name] = h
		ns.IP("addr", "add", h.addr4+"/24", "dev", "e0")
		ns.IP("-6", "addr", "add", h.addr6+"/64", "dev", "e0", "nodad")
		ns.IP("route", "add", "default", "via", fmt.Sprintf("10.%d.0.1", n))
		ns.IP("-6", "route", "add", "default", "via", fmt.Sprintf("2001:db8:%x::1", 0x1000+n))
		_ = far
	}
	// Three zones on VLANs of one trunk, through a switch in a namespace.
	sw := newNS(t, "sw")
	veth(t, b.NS, "trunk0", sw, "uplink")
	sw.IP("link", "add", "br0", "type", "bridge", "vlan_filtering", "1")
	sw.IP("link", "set", "uplink", "master", "br0")
	sw.IP("link", "set", "br0", "up")
	for i, v := range []struct {
		name string
		vid  int
	}{{"iot", 30}, {"guest", 40}, {"kids", 50}} {
		n := 40 + i
		ns := newNS(t, v.name)
		port := "p" + v.name
		veth(t, sw, port, ns, "e0")
		sw.IP("link", "set", port, "master", "br0")
		sw.Run("bridge", "vlan", "add", "dev", port, "vid", fmt.Sprint(v.vid), "pvid", "untagged")
		sw.Run("bridge", "vlan", "add", "dev", "uplink", "vid", fmt.Sprint(v.vid))
		h := &refHost{name: v.name, zone: strings.ToUpper(v.name), ns: ns, addr4: fmt.Sprintf("10.%d.0.2", n), addr6: fmt.Sprintf("2001:db8:%x::2", 0x1000+n)}
		l.hosts[v.name] = h
		ns.IP("addr", "add", h.addr4+"/24", "dev", "e0")
		ns.IP("-6", "addr", "add", h.addr6+"/64", "dev", "e0", "nodad")
		ns.IP("route", "add", "default", "via", fmt.Sprintf("10.%d.0.1", n))
		ns.IP("-6", "route", "add", "default", "via", fmt.Sprintf("2001:db8:%x::1", 0x1000+n))
	}
	// Two zones on real WireGuard tunnels: a site, and a road warrior. Each reaches the box over a
	// cable in the internet zone, so the tunnel's own outer traffic needs allow-from.
	type tun struct {
		name, dev, under string
		n, port          int
	}
	tuns := []tun{{"site", "wg0", "ul0", 60, 51820}, {"road", "wg1", "ul1", 61, 51821}}
	keys := map[string][2]string{}
	for _, tn := range tuns {
		ns := newNS(t, tn.name)
		veth(t, b.NS, tn.under, ns, "e0")
		ns.IP("addr", "add", fmt.Sprintf("10.%d.1.2/24", tn.n), "dev", "e0")
		hubPriv, peerPriv := wgKeys(t), wgKeys(t)
		keys[tn.name] = [2]string{hubPriv, peerPriv}
		ns.IP("link", "add", "wgp", "type", "wireguard")
		h := &refHost{name: tn.name, zone: strings.ToUpper(tn.name), ns: ns, addr4: fmt.Sprintf("10.%d.0.2", tn.n), addr6: fmt.Sprintf("2001:db8:%x::2", 0x1000+tn.n)}
		l.hosts[tn.name] = h
		ns.Run("sh", "-c", fmt.Sprintf("echo %s > /tmp/k.%s; wg set wgp private-key /tmp/k.%s peer %s allowed-ips 0.0.0.0/0,::/0 endpoint 10.%d.1.1:%d persistent-keepalive 1; rm -f /tmp/k.%s", peerPriv, ns.Name, ns.Name, wgPub(t, hubPriv), tn.n, tn.port, ns.Name))
		ns.IP("addr", "add", h.addr4+"/24", "dev", "wgp")
		ns.IP("-6", "addr", "add", h.addr6+"/64", "dev", "wgp", "nodad")
		ns.IP("link", "set", "wgp", "up")
		ns.IP("route", "add", "default", "dev", "wgp")
		ns.IP("-6", "route", "add", "default", "dev", "wgp")
	}
	for _, h := range l.hosts {
		serveMany(t, h.ns, h.name, []string{h.addr4, h.addr6}, []int{22, 80, 443, 554, 8080, 9100}, []int{53, 5060})
	}
	b.Start()
	x := b.Begin()
	for i, z := range plainZones {
		dev := "z" + z.name
		n := i + 10
		x.Add("/ip/address", obj{"address": fmt.Sprintf("10.%d.0.1/24", n), "interface": dev})
		x.Add("/ipv6/address", obj{"address": fmt.Sprintf("2001:db8:%x::1/64", 0x1000+n), "interface": dev, "no-dad": true})
		mgmt := obj{"name": z.zone, "interfaces": []string{dev}}
		if z.name == "internet" {
			mgmt["interfaces"] = []string{dev, "ul0", "ul1"}
		}
		x.Add("/firewall/zone", mgmt)
	}
	x.Add("/interface/ethernet", obj{"default-name": "trunk0"})
	for i, v := range []struct {
		name string
		vid  int
	}{{"iot", 30}, {"guest", 40}, {"kids", 50}} {
		n := 40 + i
		dev := fmt.Sprintf("vlan%d", v.vid)
		x.Add("/interface/vlan", obj{"name": dev, "vlan-id": v.vid, "parent": "trunk0"})
		x.Add("/ip/address", obj{"address": fmt.Sprintf("10.%d.0.1/24", n), "interface": dev})
		x.Add("/ipv6/address", obj{"address": fmt.Sprintf("2001:db8:%x::1/64", 0x1000+n), "interface": dev, "no-dad": true})
		x.Add("/firewall/zone", obj{"name": strings.ToUpper(v.name), "interfaces": []string{dev}})
	}
	for _, tn := range tuns {
		x.Add("/ip/address", obj{"address": fmt.Sprintf("10.%d.1.1/24", tn.n), "interface": tn.under})
		id := x.Add("/interface/wireguard", obj{"name": tn.dev, "private-key": keys[tn.name][0], "listen-port": tn.port, "allow-from": []string{"INTERNET"}})
		x.Add("/interface/wireguard/peer", obj{"interface": id, "public-key": wgPub(t, keys[tn.name][1]), "name": tn.name,
			"allowed-address": []string{fmt.Sprintf("10.%d.0.0/24", tn.n), fmt.Sprintf("2001:db8:%x::/64", 0x1000+tn.n)}})
		x.Add("/ip/address", obj{"address": fmt.Sprintf("10.%d.0.1/24", tn.n), "interface": tn.dev})
		x.Add("/ipv6/address", obj{"address": fmt.Sprintf("2001:db8:%x::1/64", 0x1000+tn.n), "interface": tn.dev, "no-dad": true})
		x.Add("/firewall/zone", obj{"name": strings.ToUpper(tn.name), "interfaces": []string{tn.dev}})
	}
	rule := func(from, to string, fields obj) {
		fields["from"], fields["to"] = from, to
		x.Add("/firewall/rule", fields)
	}
	tcp := func(ports ...string) obj { return obj{"protocol": []string{"tcp"}, "dst-port": ports} }
	udp := func(ports ...string) obj { return obj{"protocol": []string{"udp"}, "dst-port": ports} }
	rule("TRUST", "INTERNET", obj{"name": "trust-out"})
	rule("TRUST", "SERVERS", tcp("22", "443"))
	rule("TRUST", "PRINTERS", tcp("9100"))
	for _, z := range []string{"TRUST", "SERVERS", "IOT", "DMZ", "GUEST"} {
		rule("MGMT", z, tcp("22"))
	}
	rule("IOT", "INTERNET", tcp("443"))
	rule("GUEST", "INTERNET", tcp("80", "443"))
	rule("KIDS", "INTERNET", tcp("80", "443"))
	rule("SERVERS", "INTERNET", tcp("443"))
	rule("BACKUP", "SERVERS", tcp("22"))
	rule("VOIP", "INTERNET", udp("5060"))
	rule("CAMERAS", "NVR", tcp("554"))
	rule("NVR", "INTERNET", tcp("443"))
	rule("INTERNET", "DMZ", tcp("443"))
	rule("DMZ", "INTERNET", udp("53"))
	rule("VPNCLIENT", "VPN", obj{"name": "clients-vpn"})
	rule("SITE", "TRUST", tcp("443"))
	rule("ROAD", "SERVERS", tcp("22"))
	x.Add("/firewall/policy", obj{"from": "LAB", "to": "INTERNET", "default-action": "accept"})
	x.Add("/firewall/policy", obj{"from": "LAB", "to": "TRUST", "default-action": "reject"})
	for _, p := range []string{"PUBLIC", "PUBLIC2"} {
		x.Add("/firewall/policy", obj{"from": "INTERNET", "to": p, "tracking": "stateless"})
		x.Add("/firewall/policy", obj{"from": p, "to": "INTERNET", "tracking": "stateless"})
		rule("INTERNET", p, tcp("443"))
		rule(p, "INTERNET", obj{"protocol": []string{"tcp"}, "src-port": []string{"443"}, "name": "back-" + p})
	}
	// public starts its own connections out, and they're stateless too.
	rule("PUBLIC", "INTERNET", tcp("443"))
	rule("PUBLIC", "INTERNET", udp("53"))
	rule("INTERNET", "PUBLIC", obj{"protocol": []string{"tcp"}, "src-port": []string{"443"}})
	rule("INTERNET", "PUBLIC", obj{"protocol": []string{"udp"}, "src-port": []string{"53"}})
	x.apply()
	// Where each far address really is. Every host answers, and the box routes by its connected
	// prefixes. Tunnels need their handshakes.
	for _, tn := range tuns {
		tn := tn
		eventually(t, 15*time.Second, "tunnel "+tn.name+" is up", func() bool {
			return strings.Contains(l.hosts[tn.name].ns.Run("wg", "show", "wgp", "latest-handshakes"), "\t") &&
				!strings.HasSuffix(strings.TrimSpace(l.hosts[tn.name].ns.Run("wg", "show", "wgp", "latest-handshakes")), "\t0")
		})
	}
	return l
}

// run one row: a real connection, and who answered.
func (l *refLab) run(t *testing.T, f family, r matrixRow) (ok bool, detail string) {
	src, dst := l.hosts[r.src], l.hosts[r.dst]
	if !r.allow {
		// The control for this very path: the destination's own responder, on this address and port,
		// answers when asked from inside its namespace, so silence below can only be the box.
		if own := ask(t, dst.ns, r.proto, joinPort(dst.addr(f), r.port), "", 0); own != r.dst {
			return false, fmt.Sprintf("the control failed: %s's own responder on %s answered %q, so a deny here would prove nothing", r.dst, joinPort(dst.addr(f), r.port), own)
		}
	}
	got := ask(t, src.ns, r.proto, joinPort(dst.addr(f), r.port), "", 0)
	switch {
	case r.allow && got == r.dst:
		return true, ""
	case !r.allow && got == "":
		return true, ""
	case r.allow:
		return false, fmt.Sprintf("should reach %s, and got %q", r.dst, got)
	}
	return false, fmt.Sprintf("should be denied, and %q answered", got)
}

func (r matrixRow) String() string {
	return fmt.Sprintf("%s -> %s %s/%d", r.src, r.dst, r.proto, r.port)
}

// controlGaps lists the denies in a matrix that nothing in the table proves can ever be reached: a deny
// whose source has allows elsewhere, but whose destination host has none from any source, is a deny a
// dead responder or a missing address would pass. That is what a per-source control missed.
//
// A host that the policy lets nobody reach can't have an allow, so it is listed in exempt with the
// reason, and its denies rest on the runtime control alone (the responder's own answer, in run). An
// exemption that is not needed any more fails.
func controlGaps(rows []matrixRow, exempt map[string]string) []string {
	reached := map[string]bool{}
	for _, r := range rows {
		if r.allow {
			reached[r.dst] = true
		}
	}
	var out []string
	used := map[string]bool{}
	for _, r := range rows {
		if r.allow || reached[r.dst] {
			continue
		}
		if why := exempt[r.dst]; strings.TrimSpace(why) != "" {
			used[r.dst] = true
			continue
		}
		out = append(out, fmt.Sprintf("%s denies, and nothing in the matrix is allowed to reach %s, so a destination that is down would pass it", r, r.dst))
	}
	for h := range exempt {
		if !used[h] {
			out = append(out, fmt.Sprintf("%s is exempt from the destination control and doesn't need to be: remove it", h))
		}
	}
	sort.Strings(out)
	return out
}

// matrixUnreached are the hosts the policy deliberately lets nobody reach, so no allow row can prove
// their responder; the runtime control in run checks it instead.
var matrixUnreached = map[string]string{
	"kids":    "a client network: it opens connections out, and no rule lets another zone open one to it",
	"backup":  "a client of the servers: its rule is outbound only",
	"cameras": "a source only: the cameras push to the NVR, and the NVR is denied the other way",
	"mgmt":    "the management client: its rules are outbound only, and the internet is denied toward it",
	"site":    "a remote site: it reaches the trusted zone, and the trusted zone is denied toward it",
}

// The real matrix, as a table (no lab needed): every deny's destination is reached by an allow.
func TestMatrixTableHasControls(t *testing.T) {
	for _, g := range controlGaps(matrix, matrixUnreached) {
		t.Error(g)
	}
}

// A table that can fail: the first case is the control.
func TestMatrixControlCheckCanFail(t *testing.T) {
	ok := []matrixRow{{"a", "b", "tcp", 22, al}, {"a", "c", "tcp", 22, al}, {"a", "c", "tcp", 80, de}}
	if g := controlGaps(ok, nil); len(g) != 0 {
		t.Fatalf("a good table failed: %v", g)
	}
	// Source "a" has allows, as the old per-source check wanted, and "d" is reached by nobody.
	bad := append(append([]matrixRow(nil), ok...), matrixRow{"a", "d", "tcp", 22, de})
	if g := controlGaps(bad, nil); len(g) != 1 || !strings.Contains(g[0], "a -> d") {
		t.Fatalf("a deny to an unreachable destination passed: %v", g)
	}
	if g := controlGaps(bad, map[string]string{"d": "nobody reaches it"}); len(g) != 0 {
		t.Fatalf("an exempt destination failed: %v", g)
	}
	if g := controlGaps(bad, map[string]string{"d": "x", "c": "now reached, so stale", "e": ""}); len(g) != 2 {
		t.Fatalf("stale or empty exemptions passed: %v", g)
	}
}

// The whole policy matrix, on both families, on the reference topology, with its rules. It also runs
// after a restart, which replaces nothing, and after a commit changes something else.
func TestPolicyMatrix(t *testing.T) {
	// Every deny needs a positive control on the same path: the destination has to be reachable
	// by somebody, so a deny can't pass because its destination is down. The runtime half is below, where
	// each deny first checks its own responder answers.
	for _, g := range controlGaps(matrix, matrixUnreached) {
		t.Error(g)
	}
	l := newRefLab(t)
	runAll := func(what string) {
		t.Helper()
		for _, f := range fams {
			type res struct {
				r      matrixRow
				ok     bool
				detail string
			}
			out := make([]res, len(matrix))
			var wg sync.WaitGroup
			sem := make(chan struct{}, 12)
			for i, r := range matrix {
				wg.Add(1)
				sem <- struct{}{}
				go func(i int, r matrixRow) {
					defer wg.Done()
					defer func() { <-sem }()
					ok, d := l.run(t, f, r)
					out[i] = res{r, ok, d}
				}(i, r)
			}
			wg.Wait()
			failed, allowed, denied := 0, 0, 0
			for _, x := range out {
				if x.r.allow {
					allowed++
				} else {
					denied++
				}
				if !x.ok {
					failed++
					t.Errorf("%s, %s: %s: %s", what, f.name, x.r, x.detail)
				}
			}
			t.Logf("%s, %s: %d rows, %d allowed, %d denied, %d wrong", what, f.name, len(matrix), allowed, denied, failed)
		}
	}
	runAll("as committed")
	// The matrix view agrees: a pair with a row, a pair with no row, and how many there are.
	m := l.b.Action("/rest/firewall/policy/action/matrix", obj{})
	pairs, _ := m["pairs"].([]any)
	zones := len(plainZones) + 3 + 2
	if want := zones*zones + 2*zones; len(pairs) != want {
		t.Errorf("the matrix has %d pairs, for %d zones, and should have %d", len(pairs), zones, want)
	}
	seen := 0
	for _, it := range pairs {
		p := it.(obj)
		if p["from"] == "IOT" && p["to"] == "GUEST" {
			seen++
			if p["verdict"] != "deny (no row)" || p["explicit"] != false {
				t.Errorf("a pair with no row: %v", p)
			}
		}
		if p["from"] == "LAB" && p["to"] == "TRUST" {
			seen++
			if p["verdict"] != "reject" || p["explicit"] != true {
				t.Errorf("a pair with a row: %v", p)
			}
		}
	}
	if seen != 2 {
		t.Errorf("the matrix was missing pairs: %d", seen)
	}
	// A reject answers, and a drop doesn't: read from what comes back, on both families.
	for _, f := range fams {
		start := time.Now()
		l.hosts["lab"].ns.Try("sh", "-c", fmt.Sprintf("nc -z -w 3 %s 443", l.hosts["trust"].addr(f)))
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: a reject took %s, like a drop", f.name, d)
		}
	}
	// Nothing changed by a restart.
	l.b.Stop()
	l.b.Start()
	runAll("after a restart")
	x := l.b.Begin()
	// Other rules' own chains (A-767) are there, so one replaced would show below.
	if n := strings.Count(nftList(t, l.b.NS), "\tchain rl_"); n == 0 {
		t.Error("no rule has a chain of its own, so the check below can't see one replaced")
	}
	id := x.Add("/firewall/rule", obj{"from": "GUEST", "to": "KIDS", "dst-address": []string{"192.0.2.77", "2001:db8:ffff::77"}, "name": "unrelated"})
	r := x.apply()
	own := 0
	for _, op := range r.Plan {
		if op.Subsystem != "firewall" && op.Subsystem != "conntrack-settings" {
			t.Errorf("a firewall rule planned something elsewhere: %+v", op)
		}
		// The first rule in a pair gives its reverse a reply row, and those are the only two it can
		// touch, besides the new rule's own chains, one a family here, named by its new id (A-767).
		if strings.HasPrefix(op.Object, "chain rl_"+id+"_") {
			own++
			continue
		}
		if strings.HasPrefix(op.Object, "chain ") && op.Object != "chain pair_GUEST.KIDS" && op.Object != "chain pair_KIDS.GUEST" {
			t.Errorf("one rule replaced another chain: %s", op.Object)
		}
	}
	if own != 2 {
		t.Errorf("the new rule's own chains, one a family: %d", own)
	}
	runAll("after an unrelated commit")
}
