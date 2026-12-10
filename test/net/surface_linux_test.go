//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/all"
)

// statusLater names status fields with nothing to report yet, each with a reason. Anything
// else the schema declares has to be in every reply, so status can't silently fall behind.
var statusLater = map[string]string{
	"/ip/address missing-reason":               "only when it's missing: TestConfigWaitsForAnInterfaceToAppear and TestIPv6AddressesComeBackAfterAnMTUDip",
	"/ipv6/address missing-reason":               "only when it's missing: TestIPv6AddressesComeBackAfterAnMTUDip",
	"/ipv6/settings/interface return-table":      "only with the return path in effect: TestReturnPathCompiles, IPv6 side",
	"/ipv6/settings/interface return-dropped":    "only with the return path and the firewall: TestReturnPathWhenAWANDies, IPv6 side",
	"/ipv6/settings/interface wan-guard-dropped": "only with the return path in effect and two WANs or more: TestMultiWANFailoverEndsFlowsBothWays, IPv6 side",
	"/ip/settings/interface return-table":      "only with the return path in effect: TestReturnPathCompiles",
	"/ip/settings/interface return-dropped":    "only with the return path and the firewall: TestReturnPathWhenAWANDies",
	"/ip/settings/interface wan-guard-dropped": "only with the return path in effect and two WANs or more, as the guard is made with them: TestMultiWANFailoverEndsFlowsBothWays and TestMultiWANSourceNATFollowsFailover",
	"/ip/route bird-attributes":                "BGP and OSPF only, at M11",
	"/ipv6/route bird-attributes":              "BGP and OSPF only, at M11",
	"/ip/route bgp-peer":                       "BGP only, at M11",
	"/ipv6/route bgp-peer":                     "BGP only, at M11",
	"/ip/route ospf-metric1":                   "OSPF only, at M11",
	"/ipv6/route ospf-metric1":                 "OSPF only, at M11",
	"/ip/route ospf-metric2":                   "OSPF only, at M11",
	"/ipv6/route ospf-metric2":                 "OSPF only, at M11",
	"/ip/route ospf-tag":                       "OSPF only, at M11",
	"/ipv6/route ospf-tag":                     "OSPF only, at M11",
	"/ip/route ospf-router-id":                 "OSPF only, at M11",
	"/ipv6/route ospf-router-id":               "OSPF only, at M11",
	"/ip/route age":                            "the kernel keeps no such time, so BIRD's, at M11",
	"/ipv6/route age":                          "the kernel keeps no such time, so BIRD's, at M11",
	// Each of these is only known once something has happened, and a reply leaves it out
	// rather than make up a value. Each has its own test where it appears.
	"last-link-up-time":                                  "only once the watcher has seen the carrier move: TestBondModes",
	"last-link-down-time":                                "only once the watcher has seen the carrier move: TestBondModes",
	"/interface/wireguard/peer endpoint-resolved":        "a hostname endpoint only: TestWireGuardHostnameEndpoint",
	"/interface/wireguard/peer endpoint-last-resolve":    "a hostname endpoint only: TestWireGuardHostnameEndpoint",
	"/interface/wireguard/peer endpoint-last-change":     "a hostname endpoint only: TestWireGuardHostnameEndpoint",
	"/interface/wireguard/peer current-endpoint-address": "only once the peer has been heard from: TestWireGuardPeers",
	"/interface/wireguard/peer current-endpoint-port":    "only once the peer has been heard from: TestWireGuardPeers",
	"/interface/bond lacp-aggregator":                    "802.3ad only: TestBondLACP",
	"/interface/bond lacp-actor-key":                     "802.3ad only: TestBondLACP",
	"/interface/bond lacp-partner-key":                   "802.3ad only: TestBondLACP",
	"/interface/bond lacp-partner-system-id":             "802.3ad only: TestBondLACP",
	"/interface/bond partner-sys-priority":               "802.3ad only: TestBondLACP",
	// A typed value that is not known is left out (A-3462): a time before it has happened, a length of
	// time while nothing runs, a reading the kernel or the box does not give.
	"/ip/route local-address":                  "only when the kernel route has a preferred source",
	"/ipv6/route local-address":                "only when the kernel route has a preferred source",
	"/interface/wireguard/peer last-handshake": "only once the peer has completed a handshake: TestWireGuardPeers",
	"/system/user totp-enrolled":               "only once TOTP is enrolled",
	"/system/user password-changed":            "only once a password has been set through the core",
	"/system/user last-logged-in":              "only once the user has logged in",
	"/system/resource core-state":              "only when the core found a problem reading the kernel's state",
	"/container uptime":                        "only while the container runs",
	"/routing/bird uptime":                     "only while BIRD runs",
	"/routing/bgp/session uptime":              "only while a session is Established",
	"/ip/dns uptime":                           "only while the resolver runs",
	"/ip/dhcp-server/settings uptime":          "only while Kea runs",
	"/ipv6/dhcp-server/settings uptime":        "only while Kea runs",
	"/interface/pppoe-client uptime":           "only while the session is up",
	"/interface/l2tp-client uptime":            "only while the session is up",
	"/system/addon uptime":                     "only while the addon runs",
	"/system/settings smt-active":              "only when the kernel gives it",
	"/system/settings module-lock-active":      "only when the kernel gives it",
	"/system/settings module-lock-next-boot":   "only when the box keeps a boot file",
	"/ip/neighbor is-router":                   "only with an entry in the kernel",
	"/ip/neighbor used-seconds":                "only with an entry in the kernel",
	"/ip/neighbor confirmed-seconds":           "only with an entry in the kernel",
	"/ip/neighbor updated-seconds":             "only with an entry in the kernel",
}

// Every object: a row made through REST, read back, its live status holding every field the
// schema declares, and its actions answering.
func TestEveryObjectAnswersOnEverySurface(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	for i := 1; i <= 6; i++ {
		veth(t, b.NS, fmt.Sprintf("s%d", i), peer, fmt.Sprintf("r%d", i))
	}
	b.moveNIC("eth1", "nic1")
	b.Start()
	_, peerPub := genKey(t)
	x := b.Begin()
	ids := map[string]string{}
	add := func(path string, f obj) { ids[path] = x.Add(path, f) }
	add("/interface/ethernet", obj{"default-name": "nic1"})
	x.Add("/interface/ethernet", obj{"default-name": "s1"}) // not through add: ids["/interface/ethernet"] stays nic1's row
	add("/interface/vlan", obj{"name": "sv", "vlan-id": 5, "parent": "s1"})
	add("/interface/bridge", obj{"name": "sb", "vlan-filtering": true})
	add("/interface/bridge/port", obj{"interface": "s2", "bridge": "sb", "frame-types": "admit-all"})
	add("/interface/bridge/vlan", obj{"bridge": "sb", "vlan-ids": []string{"7"}, "tagged": []string{"s2"}})
	add("/interface/bond", obj{"name": "sd", "mode": "active-backup", "slaves": []string{"s3"}})
	add("/interface/loopback", obj{"name": "sl"})
	add("/interface/veth", obj{"name": "sve", "peer-name": "svf"})
	add("/routing/nexthop", obj{"name": "snh", "blackhole": true, "family": "ipv6"})
	add("/interface/gre", obj{"name": "sg", "local-address": "198.51.100.1", "remote-address": "198.51.100.2"})
	add("/interface/ipip", obj{"name": "si", "local-address": "198.51.100.1", "remote-address": "198.51.100.3"})
	add("/interface/sit", obj{"name": "st", "local-address": "198.51.100.1", "remote-address": "198.51.100.4"})
	add("/interface/vxlan", obj{"name": "sx", "vni": 5, "local-address": "198.51.100.1"})
	add("/interface/wireguard", obj{"name": "sw"})
	wg := ids["/interface/wireguard"]
	add("/interface/wireguard/peer", obj{"interface": wg, "public-key": peerPub, "allowed-address": []string{"192.0.2.9/32"}})
	add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "sl"})
	add("/ipv6/address", obj{"address": "2001:db8::1/64", "interface": "sl"})
	add("/ip/neighbor", obj{"address": "192.0.2.5", "interface": "sb", "mac-address": "02:00:00:00:00:05"})
	add("/ip/settings/interface", obj{"interface": "sl"})
	add("/ipv6/settings/interface", obj{"interface": "sl"})
	add("/routing/table", obj{"name": "st1"})
	add("/ipv6/route", obj{"dst-address": "2001:db8:5::/48", "type": "blackhole"})
	add("/routing/rule", obj{"table": "st1"})
	add("/routing/check", obj{"name": "sc1", "target": "2001:db8::1"})
	add("/ip/mdns-relay", obj{"name": "sm", "from": []string{"s5"}, "to": []string{"s6"}, "services": []string{"_googlecast._tcp"}})
	add("/system/snmp/user", obj{"name": "su", "authentication-password": "surface12", "encryption-password": "surface34", "allowed-from": []string{"192.0.2.0/24"}})
	add("/system/snmp/trap-target", obj{"address": "2001:db8::9", "user": "su"})
	add("/system/ntp/client/server", obj{"address": "2001:db8::123"})
	x.Commit()

	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	statusFields, actions := 0, 0
	for path, id := range ids {
		o := reg.Object(path)
		if o == nil {
			t.Fatalf("no object %s", path)
		}
		row := b.Get("/rest" + path + "/" + id)
		if row["id"] != id {
			t.Errorf("%s: reading the row: %v", path, row)
		}
		st := b.Get("/rest" + path + "/" + id + "/status")
		// A value the core had to remove because it did not fit its declared type is named here (A-3462).
		if faults, bad := st["status-faults"]; bad {
			t.Errorf("%s status has values that do not fit their declared types: %v", path, faults)
		}
		for _, s := range o.Status {
			if _, ok := st[s.Name]; ok {
				statusFields++
				continue
			}
			// A field the driver can't report is left out, and driver-unreported says which, with the reason.
			if told := fmt.Sprint(st["driver-unreported"]); path == "/interface/ethernet" && strings.Contains(told, s.Name) {
				statusFields++
				continue
			}
			_, a := statusLater[path+" "+s.Name]
			_, c := statusLater[s.Name]
			if !a && !c {
				t.Errorf("%s status has no %s, and nothing says why", path, s.Name)
			}
		}
		for _, act := range o.Actions {
			switch act.Name {
			case "show-routes", "explain", "reapply", "probe-now":
				b.Action("/rest"+path+"/"+id+"/action/"+act.Name, obj{})
				actions++
			case "monitor", "monitor-slaves", "reset-counters", "show-effective":
				b.Action("/rest"+path+"/"+id+"/action/"+act.Name, obj{})
				actions++
			}
		}
	}
	t.Logf("%d status fields read back on %d objects, %d actions run", statusFields, len(ids), actions)

	// The rest of the actions, each doing what it says, read from the kernel.
	for _, table := range []string{"/ip/address", "/ipv6/address"} {
		got := b.Action("/rest"+table+"/"+ids[table]+"/action/reapply", obj{})
		if got["result"] != "ok" {
			t.Errorf("reapply on %s: %v", table, got)
		}
	}
	got := obj{}
	got = b.Action("/rest/ip/settings/interface/"+ids["/ip/settings/interface"]+"/action/reapply", obj{})
	if num(got["written"]) == 0 {
		t.Errorf("settings reapply: %v", got)
	}
	got = b.Action("/rest/ipv6/settings/interface/"+ids["/ipv6/settings/interface"]+"/action/show-effective", obj{})
	if !strings.Contains(fmt.Sprint(got), "keep_addr_on_down") {
		t.Errorf("show-effective: %v", got)
	}
	// The IPv4 row's answer has its own sysctls and none of IPv6's (the control: the two tables differ).
	got = b.Action("/rest/ip/settings/interface/"+ids["/ip/settings/interface"]+"/action/show-effective", obj{})
	if !strings.Contains(fmt.Sprint(got), "accept_redirects") || strings.Contains(fmt.Sprint(got), "keep_addr_on_down") {
		t.Errorf("IPv4 show-effective: %v", got)
	}
	// reset-mac-address on the real NIC.
	perm := show(b.NS.LinkJSON("nic1")["permaddr"])
	if perm == "" {
		perm = show(b.NS.LinkJSON("nic1")["address"])
	}
	b.NS.IP("link", "set", "nic1", "address", "02:00:00:00:00:99")
	b.Action("/rest/interface/ethernet/"+ids["/interface/ethernet"]+"/action/reset-mac-address", obj{})
	if now := show(b.NS.LinkJSON("nic1")["address"]); now != perm {
		t.Errorf("reset-mac-address left %s, not %s", now, perm)
	}
	// The neighbour actions. The entry is a dynamic one, added here.
	b.NS.IP("neigh", "add", "192.0.2.6", "lladdr", "02:00:00:00:00:06", "dev", "sb", "nud", "stale")
	b.NS.IP("neigh", "add", "2001:db8:6::6", "lladdr", "02:00:00:00:00:06", "dev", "sb", "nud", "stale")
	b.Action("/rest/ip/neighbor/action/remove-dynamic", obj{"address": "192.0.2.6", "interface": "sb"})
	if strings.Contains(b.NS.IP("neigh", "show", "dev", "sb", "nud", "all"), "192.0.2.6") {
		t.Error("remove-dynamic left the entry")
	}
	b.Action("/rest/ipv6/neighbor/action/flush", obj{"interface": "sb"})
	now := b.NS.IP("neigh", "show", "dev", "sb", "nud", "all")
	if strings.Contains(now, "2001:db8:6::6") {
		t.Errorf("flush left the entry: %s", now)
	}
	if !strings.Contains(now, "192.0.2.5") {
		t.Errorf("flush took the static entry: %s", now)
	}
	// A static entry can't be removed that way, as it belongs to the config.
	code, _ := b.do("POST", "/rest/ip/neighbor/action/remove-dynamic", "", obj{"address": "192.0.2.5", "interface": "sb"})
	if code < 400 {
		t.Errorf("remove-dynamic took a static entry: %d", code)
	}
	// An action that doesn't exist, or an argument that doesn't, is an error.
	if code, _ := b.do("POST", "/rest/interface/bond/"+ids["/interface/bond"]+"/action/nope", "", obj{}); code < 400 {
		t.Errorf("an unknown action: %d", code)
	}
	if code, _ := b.do("POST", "/rest/interface/bond/"+ids["/interface/bond"]+"/action/set-active-slave", "", obj{"member": "s3", "extra": 1}); code < 400 {
		t.Errorf("an unknown argument: %d", code)
	}
	if code, _ := b.do("POST", "/rest/interface/bond/"+ids["/interface/bond"]+"/action/set-active-slave", "", obj{}); code < 400 {
		t.Errorf("a missing argument: %d", code)
	}
}

// /interface shows every interface, whatever made it, from the kernel, and takes no writes. An
// address or neighbour view is the kernel's whole table, with what no row asked for marked.
func TestReadOnlyViews(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "p0", peer, "q0")
	b.moveNIC("eth1", "nic1")
	b.Start()
	x := b.Begin()
	x.Add("/interface/loopback", obj{"name": "l0"})
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "l0"})
	x.Commit()
	b.NS.IP("link", "add", "hand0", "type", "dummy")
	b.NS.IP("addr", "add", "203.0.113.5/32", "dev", "p0")
	b.NS.IP("neigh", "add", "198.51.100.5", "lladdr", "02:00:00:00:00:05", "dev", "p0", "nud", "stale")

	rows := map[string]obj{}
	for _, r := range b.Rows("/rest/interface") {
		rows[fmt.Sprint(r["name"])] = r
	}
	checks := map[string]string{"l0": "loopback", "hand0": "loopback", "p0": "veth", "nic1": "ethernet", "lo": "loopback"}
	for n, typ := range checks {
		r, ok := rows[n]
		if !ok {
			t.Fatalf("%s isn't in the view: %v", n, rows)
		}
		if r["type"] != typ {
			t.Errorf("%s: type %v, not %s", n, r["type"], typ)
		}
		if num(r["mtu"]) != b.NS.MTU(n) {
			t.Errorf("%s: mtu %v, and the kernel says %d", n, r["mtu"], b.NS.MTU(n))
		}
		// A link with no hardware address (the loopback's is all zeros) has none left out of its row.
		want := show(b.NS.LinkJSON(n)["address"])
		if want == "00:00:00:00:00:00" {
			if r["mac-address"] != nil {
				t.Errorf("%s: the kernel has no hardware address, and the row says %v", n, r["mac-address"])
			}
		} else if r["mac-address"] != want {
			t.Errorf("%s: mac %v, and the kernel says %s", n, r["mac-address"], want)
		}
	}
	if rows["hand0"]["dynamic"] != true || rows["l0"]["dynamic"] != false {
		t.Errorf("dynamic: hand0 %v, l0 %v", rows["hand0"]["dynamic"], rows["l0"]["dynamic"])
	}
	if !strings.Contains(fmt.Sprint(rows["l0"]["flags"]), "R") {
		t.Errorf("l0's flags: %v", rows["l0"]["flags"])
	}
	if rows["nic1"]["default-name"] != "nic1" {
		t.Errorf("default-name: %v", rows["nic1"]["default-name"])
	}
	if one := b.Get("/rest/interface/l0"); one["name"] != "l0" {
		t.Errorf("one row: %v", one)
	}
	// No writes, by any verb.
	tx := b.Begin()
	for _, c := range []struct {
		method, path string
		body         any
	}{{"POST", "/rest/interface", obj{"name": "x"}}, {"PATCH", "/rest/interface/l0", obj{"mtu": 1400}}, {"DELETE", "/rest/interface/l0", nil}} {
		code, data := b.do(c.method, c.path, tx.id, c.body)
		if code < 400 {
			t.Errorf("%s %s: %d %s", c.method, c.path, code, data)
		}
	}
	// The kernel's address table, including what nobody configured.
	var external, static bool
	for _, r := range b.Rows("/rest/ip/address?view=kernel") {
		switch r["address"] {
		case "203.0.113.5/32":
			external = r["owner"] == "external" && r["dynamic"] == true
		case "192.0.2.1/24":
			static = r["owner"] == "static" && r["dynamic"] == false
		}
	}
	if !external || !static {
		t.Errorf("the address view: external %v, static %v: %v", external, static, b.Rows("/rest/ip/address?view=kernel"))
	}
	var dyn bool
	for _, r := range b.Rows("/rest/ip/neighbor?view=kernel") {
		if r["address"] == "198.51.100.5" {
			dyn = r["dynamic"] == true && r["state"] == "stale"
		}
	}
	if !dyn {
		t.Errorf("the neighbour view: %v", b.Rows("/rest/ip/neighbor?view=kernel"))
	}
}

// T-SCHEMA-5, on the objects that hold addresses: every spelling is one value. A respelt value
// isn't a diff, a conflict or a second row, and a zone is refused.
func TestAddressSpellingsAreOneValue(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "p0", peer, "q0")
	b.Start()
	_, pub := genKey(t)
	x := b.Begin()
	a := x.Add("/ipv6/address", obj{"address": "2001:DB8:0:0::1/64", "interface": "p0"})
	bare := x.Add("/ipv6/address", obj{"address": "2001:db8:1::1", "interface": "p0"})
	bareV4 := x.Add("/ip/address", obj{"address": "192.0.2.1", "interface": "p0"})
	n := x.Add("/ipv6/neighbor", obj{"address": "2001:DB8::5", "interface": "p0", "mac-address": "02:00:00:00:00:05"})
	g := x.Add("/interface/gre", obj{"name": "g1", "local-address": "2001:DB8::1", "remote-address": "2001:0db8::2"})
	v := x.Add("/interface/vxlan", obj{"name": "v1", "vni": 5, "local-address": "2001:DB8::1", "vtep": []string{"2001:0DB8::9"}})
	d := x.Add("/interface/bond", obj{"name": "d1", "mode": "active-backup", "slaves": []string{"nosuch"}, "miimon": "0s", "link-monitoring": "arp", "arp-interval": "100ms", "ns-ip6-targets": []string{"2001:0DB8::77"}})
	w := x.Add("/interface/wireguard", obj{"name": "w1"})
	p := x.Add("/interface/wireguard/peer", obj{"interface": w, "public-key": pub, "endpoint-address": "2001:0DB8::2", "endpoint-port": 51820, "allowed-address": []string{"2001:DB8:0::/48"}})
	x.Commit()
	// Stored in one form, as the kernel has it.
	checks := []struct {
		path, id, field string
		want            any
	}{
		{"/ipv6/address", a, "address", "2001:db8::1/64"}, {"/ipv6/address", bare, "address", "2001:db8:1::1/128"}, {"/ip/address", bareV4, "address", "192.0.2.1/32"},
		{"/ipv6/neighbor", n, "address", "2001:db8::5"}, {"/interface/gre", g, "remote-address", "2001:db8::2"}, {"/interface/wireguard/peer", p, "endpoint-address", "2001:db8::2"},
	}
	for _, c := range checks {
		row := b.Get("/rest" + c.path + "/" + c.id)
		if row[c.field] != c.want {
			t.Errorf("%s %s: %v, want %v", c.path, c.field, row[c.field], c.want)
		}
	}
	if !contains(b.NS.Addrs("p0"), "2001:db8::1/64") || !contains(b.NS.Addrs("p0"), "2001:db8:1::1/128") || !contains(b.NS.Addrs("p0"), "192.0.2.1/32") {
		t.Errorf("the kernel's addresses: %v", b.NS.Addrs("p0"))
	}
	if !strings.Contains(strings.Join(strings.Fields(b.NS.Run("bridge", "fdb", "show", "dev", "v1")), " "), "dst 2001:db8::9") {
		t.Errorf("vtep: %s", b.NS.Run("bridge", "fdb", "show", "dev", "v1"))
	}
	if !strings.Contains(fmt.Sprint(b.NS.LinkJSON("d1")["linkinfo"]), "2001:db8::77") {
		t.Errorf("ns target: %v", b.NS.LinkJSON("d1")["linkinfo"])
	}
	// Other spellings of the same thing change nothing. The kernel has its own spelling of
	// each, so a wrong comparison would keep planning.
	x = b.Begin()
	x.Set("/ipv6/address", a, obj{"address": "2001:db8::0:1/64"})
	x.Set("/ipv6/neighbor", n, obj{"address": "2001:0db8:0::5"})
	x.Set("/interface/gre", g, obj{"remote-address": "2001:DB8:0::2", "local-address": "2001:0DB8::1"})
	x.Set("/interface/vxlan", v, obj{"vtep": []string{"2001:db8::0:9"}})
	x.Set("/interface/wireguard/peer", p, obj{"allowed-address": []string{"2001:0db8::/48"}, "endpoint-address": "2001:DB8::2"})
	x.Set("/interface/bond", d, obj{"ns-ip6-targets": []string{"2001:db8::77"}})
	if r := x.CommitRaw(); r.Status != "no-change" {
		t.Errorf("respelling made a change: %s", r)
	}
	// A second row with a respelt key is one address, and is refused as a duplicate.
	x = b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:0DB8::1/64", "interface": "p0"})
	if r := x.CommitRaw(); r.Status != "rejected" {
		t.Errorf("a duplicate address, respelt: %s", r.Status)
	}
	// A zone is refused where a link isn't what's meant, and mapped isn't an interface address.
	for _, c := range []struct {
		path string
		f    obj
	}{
		{"/ipv6/address", obj{"address": "fe80::1%p0/64", "interface": "p0"}},
		{"/ipv6/neighbor", obj{"address": "fe80::1%p0", "interface": "p0", "mac-address": "02:00:00:00:00:05"}},
		{"/interface/gre", obj{"name": "g2", "remote-address": "fe80::1%p0"}},
	} {
		tx := b.Begin()
		if code, data := b.do("POST", "/rest"+c.path, tx.id, c.f); code < 400 {
			t.Errorf("%s took a zone: %d %s", c.path, code, data)
		}
	}
	x = b.Begin()
	x.Add("/ip/address", obj{"address": "::ffff:192.0.2.1/128", "interface": "p0"})
	if r := x.CommitRaw(); r.Status != "rejected" {
		t.Errorf("a mapped address as an interface address: %s", r.Status)
	}
	// A link-local address is one, and goes on as asked.
	commitOf(b, func(x *Tx) { x.Add("/ipv6/address", obj{"address": "fe80::77/64", "interface": "p0"}) })
	if !contains(b.NS.Addrs("p0"), "fe80::77/64") {
		t.Errorf("a static link-local: %v", b.NS.Addrs("p0"))
	}
}

// A name in use by something Flintwall didn't make is refused, and the something isn't touched.
func TestForeignInterfaceIsNotTaken(t *testing.T) {
	b := newBox(t, "fw")
	b.Start()
	b.NS.IP("link", "add", "shared", "type", "dummy")
	idx := b.NS.Index("shared")
	x := b.Begin()
	x.Add("/interface/gre", obj{"name": "shared", "remote-address": "198.51.100.2"})
	r := x.commitAcked() // Its warnings come first, and it's refused when it's planned
	if r.Status != "rejected" {
		t.Errorf("a name in use: %s", r)
	}
	if b.NS.Index("shared") != idx {
		t.Error("the foreign interface was touched")
	}
	info, _ := b.NS.LinkJSON("shared")["linkinfo"].(map[string]any)
	if info["info_kind"] != "dummy" {
		t.Errorf("it's now a %v", info["info_kind"])
	}
	// The same, for a tunnel.
	x = b.Begin()
	x.Add("/interface/wireguard", obj{"name": "shared"})
	if r := x.commitAcked(); r.Status != "rejected" {
		t.Errorf("a tunnel's name in use: %s", r)
	}
	// Removing a loopback row that adopted a same-kind interface removes what's on record, and
	// a foreign interface next to it stays.
	b.NS.IP("link", "add", "beside", "type", "dummy")
	x = b.Begin()
	id := x.Add("/interface/loopback", obj{"name": "mine"})
	x.Commit()
	x = b.Begin()
	x.Del("/interface/loopback", id)
	x.Commit()
	if b.NS.Has("mine") {
		t.Error("a removed row's interface is still there")
	}
	if !b.NS.Has("beside") {
		t.Error("a removal took something else")
	}
}

// What a recreate takes with it is in the preview, says why, and comes back: on IPv4 and IPv6,
// and a dry run shows the same plan a commit then carries out.
func TestRecreateSaysWhatGoesAndItComesBack(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "p0", peer, "q0")
	b.Start()
	x := b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "p0"})
	v := x.Add("/interface/vlan", obj{"name": "v5", "vlan-id": 5, "parent": "p0"})
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "v5"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:5::1/64", "interface": "v5"})
	x.Add("/ip/neighbor", obj{"address": "192.0.2.9", "interface": "v5", "mac-address": "02:00:00:00:00:09"})
	x.Add("/ip/settings/interface", obj{"interface": "v5", "proxy-arp": true})
	x.Add("/interface/vlan", obj{"name": "v6", "vlan-id": 6, "parent": "v5"})
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "v6"})
	x.Commit()
	idx := b.NS.Index("v5")
	child := b.NS.Index("v6")

	x = b.Begin()
	x.Set("/interface/vlan", v, obj{"vlan-id": 7})
	code, data := b.do("POST", "/rest/commit", x.id, obj{"dry-run": true, "acknowledge": []string{"W-VLAN-QINQ"}})
	if code >= 300 {
		t.Fatalf("dry run: %d %s", code, data)
	}
	dry := string(data)
	r := x.Commit()
	for _, want := range []string{`"recreate"`, "192.0.2.1/24 on v5", "2001:db8:5::1/64 on v5", "192.0.2.9 on v5", "v6"} {
		if !strings.Contains(dry, want) {
			t.Errorf("the dry run doesn't mention %s:\n%s", want, dry)
		}
		if !strings.Contains(r.raw, want) {
			t.Errorf("the commit's report doesn't mention %s", want)
		}
	}
	because := 0
	for _, p := range r.Plan {
		if strings.Contains(p.Object, " on v5") && strings.Contains(p.Because, "v5") {
			because++
		}
	}
	if because < 3 {
		t.Errorf("the preview doesn't say why the addresses come back: %+v", r.Plan)
	}
	// It happened as the preview said, read from the kernel.
	if b.NS.Index("v5") == idx {
		t.Error("the interface wasn't recreated")
	}
	if b.NS.Index("v6") == child {
		t.Error("the VLAN stacked on it wasn't recreated")
	}
	info, _ := b.NS.LinkJSON("v5")["linkinfo"].(map[string]any)
	if d, _ := info["info_data"].(map[string]any); show(d["id"]) != "7" {
		t.Errorf("the id is %v", d["id"])
	}
	for _, want := range []string{"192.0.2.1/24", "2001:db8:5::1/64"} {
		if !contains(b.NS.Addrs("v5"), want) {
			t.Errorf("%s didn't come back: %v", want, b.NS.Addrs("v5"))
		}
	}
	if !contains(b.NS.Addrs("v6"), "198.51.100.1/24") {
		t.Errorf("the child's address: %v", b.NS.Addrs("v6"))
	}
	if !strings.Contains(b.NS.IP("neigh", "show", "dev", "v5", "nud", "all"), "192.0.2.9") {
		t.Error("the neighbour didn't come back")
	}
	if got := b.NS.Sysctl("net.ipv4.conf.v5.proxy_arp"); got != "1" {
		t.Errorf("the setting didn't come back: %s", got)
	}
}

// A stable address survives the interface being lost, for a bridge and a VXLAN, so anything
// keyed on it stays put after a reboot. Commit-time limits come from the driver.
func TestStableAddressesAndDriverLimits(t *testing.T) {
	b := newBox(t, "fw")
	b.moveNIC("eth2", "e0")
	b.Start()
	drv := b.NS.Run("ethtool", "-i", "e0")
	if !strings.Contains(drv, "e1000") {
		t.Fatalf("this NIC isn't an e1000: %s", drv)
	}
	x := b.Begin()
	x.Add("/interface/bridge", obj{"name": "b1"})
	x.Add("/interface/vxlan", obj{"name": "x1", "vni": 5})
	id := x.Add("/interface/ethernet", obj{"default-name": "e0"})
	x.Commit()
	macs := map[string]string{"b1": show(b.NS.LinkJSON("b1")["address"]), "x1": show(b.NS.LinkJSON("x1")["address"])}
	b.Kill()
	b.NS.IP("link", "del", "b1")
	b.NS.IP("link", "del", "x1")
	b.Start()
	for n, m := range macs {
		if got := show(b.NS.LinkJSON(n)["address"]); got != m {
			t.Errorf("%s came back with %s, not %s", n, got, m)
		}
	}
	// Above what the driver takes: refused at the check, with nothing changed, and the near
	// miss goes through.
	max := num(b.NS.LinkJSON("e0")["max_mtu"])
	before := b.NS.MTU("e0")
	x = b.Begin()
	x.Set("/interface/ethernet", id, obj{"l2mtu": max + 1})
	r := x.CommitRaw()
	if r.Status != "rejected" {
		t.Errorf("an MTU over the driver's %d: %s", max, r)
	}
	if b.NS.MTU("e0") != before {
		t.Error("a refused MTU changed something")
	}
	commitOf(b, func(x *Tx) { x.Set("/interface/ethernet", id, obj{"l2mtu": 1508}) })
	if got := b.NS.MTU("e0"); got != 1508 {
		t.Errorf("mtu %d", got)
	}
	// blink answers, on a driver that has it, and says so on one that doesn't.
	code, data := b.do("POST", "/rest/interface/ethernet/"+id+"/action/blink", "", obj{})
	t.Logf("blink on %s: %d %s", strings.Fields(drv)[1], code, data)
}

// A warning is asked about once, by the commit that causes it. It stays in the report, and
// doesn't hold up every commit after.
func TestAWarningIsAskedAboutOnce(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "p0", peer, "q0")
	b.Start()
	x := b.Begin()
	x.Add("/interface/bond", obj{"name": "d1", "mode": "balance-rr", "slaves": []string{"p0"}})
	r := x.CommitRaw()
	if r.Status != "needs-ack" {
		t.Fatalf("the commit causing a warning: %s", r)
	}
	x = b.Begin()
	x.Add("/interface/bond", obj{"name": "d1", "mode": "balance-rr", "slaves": []string{"p0"}})
	r = x.CommitRaw("W-BOND-RR", "W-FW-01") // This box has no firewall running, and its config still has no zone
	if r.Status != "applied" {
		t.Fatalf("acknowledged: %s", r)
	}
	// Something unrelated goes straight through, with the warning still on show.
	x = b.Begin()
	x.Add("/interface/loopback", obj{"name": "l0"})
	r = x.CommitRaw()
	if r.Status != "applied" {
		t.Fatalf("an unrelated commit: %s", r)
	}
	seen := false
	for _, p := range r.Problems {
		seen = seen || p.Code == "W-BOND-RR"
	}
	if !seen {
		t.Errorf("the warning isn't in the report: %s", r)
	}
	// A second thing with the same warning is new, so it's asked about.
	veth(t, b.NS, "p1", peer, "q1")
	x = b.Begin()
	x.Add("/interface/bond", obj{"name": "d2", "mode": "balance-rr", "slaves": []string{"p1"}})
	if r := x.CommitRaw(); r.Status != "needs-ack" {
		t.Errorf("a new row with the same warning: %s", r.Status)
	}
}

// A change to the global forwarding switch writes every interface, and resets other settings.
// A row's own value has to survive that, in the same commit, on both families.
func TestForwardingKeepsPerInterfaceRows(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "p0", peer, "q0")
	veth(t, b.NS, "p1", peer, "q1")
	b.Start()
	commitOf(b, func(x *Tx) {
		x.Add("/ip/settings/interface", obj{"interface": "p0", "forwarding": "no", "accept-redirects": "yes", "proxy-arp": true})
		x.Add("/ipv6/settings/interface", obj{"interface": "p0", "forwarding": "no", "accept-redirects": "yes"})
	})
	for _, flip := range []bool{false, true, false, true} {
		commitOf(b, func(x *Tx) { x.Set("/ip/settings", "", obj{"forward": flip}); x.Set("/ipv6/settings", "", obj{"forward": flip}) })
		want := "0"
		if flip {
			want = "1"
		}
		for s, v := range map[string]string{
			"net.ipv4.ip_forward": want, "net.ipv6.conf.all.forwarding": want,
			"net.ipv4.conf.p1.forwarding": want, "net.ipv6.conf.p1.forwarding": want,
			"net.ipv4.conf.p0.forwarding": "0", "net.ipv6.conf.p0.forwarding": "0",
			"net.ipv4.conf.p0.accept_redirects": "1", "net.ipv6.conf.p0.accept_redirects": "1", "net.ipv4.conf.p0.proxy_arp": "1",
		} {
			if got := b.NS.Sysctl(s); got != v {
				t.Errorf("forwarding %v: %s is %s, not %s", flip, s, got, v)
			}
		}
	}
	// Positive control: forwarding really goes by that switch, on a host behind it.
	host := newNS(t, "host")
	veth(t, b.NS, "h0", host, "h1")
	commitOf(b, func(x *Tx) {
		x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "p1"})
		x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "p1"})
		x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "h0"})
		x.Add("/ipv6/address", obj{"address": "2001:db8:2::1/64", "interface": "h0"})
	})
	peer.IP("addr", "add", "192.0.2.2/24", "dev", "q1")
	peer.IP("addr", "add", "2001:db8:1::2/64", "dev", "q1")
	peer.IP("route", "add", "198.51.100.0/24", "via", "192.0.2.1")
	peer.IP("-6", "route", "add", "2001:db8:2::/64", "via", "2001:db8:1::1")
	host.IP("addr", "add", "198.51.100.2/24", "dev", "h1")
	host.IP("addr", "add", "2001:db8:2::2/64", "dev", "h1")
	host.IP("route", "add", "default", "via", "198.51.100.1")
	host.IP("-6", "route", "add", "default", "via", "2001:db8:2::1")
	if !host.Ping("192.0.2.2") || !host.Ping("2001:db8:1::2") {
		t.Fatal("no forwarding with it on")
	}
	commitOf(b, func(x *Tx) { x.Set("/ip/settings", "", obj{"forward": false}); x.Set("/ipv6/settings", "", obj{"forward": false}) })
	if host.Ping("192.0.2.2") {
		t.Error("IPv4 forwarded with forwarding off")
	}
	if host.Ping("2001:db8:1::2") {
		t.Error("IPv6 forwarded with forwarding off")
	}
}

// An idle box does nothing: with everything settled, and with config that's waiting on things
// that aren't there, passes go by with no changes, no audit entries and no writes to disk. A plan
// that never converges would be drift.repair in the audit log every 30 seconds for ever.
func TestAnIdleBoxDoesNothing(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "p0", peer, "q0")
	veth(t, b.NS, "p1", peer, "q1")
	b.moveNIC("eth1", "nic1")
	b.Args = append(b.Args, "--reconcile-interval", "1s")
	b.Start()
	_, pub := genKey(t)
	x := b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "nic1", "comment": "here"})
	x.Add("/interface/bridge", obj{"name": "br0", "vlan-filtering": true})
	x.Add("/interface/bridge/port", obj{"interface": "p0", "bridge": "br0"})
	x.Add("/interface/bridge/vlan", obj{"bridge": "br0", "vlan-ids": []string{"7"}, "tagged": []string{"p0"}})
	x.Add("/interface/bond", obj{"name": "bd", "mode": "active-backup", "slaves": []string{"p1"}})
	x.Add("/interface/vxlan", obj{"name": "vx", "vni": 5, "local-address": "198.51.100.1", "vtep": []string{"198.51.100.2"}})
	x.Add("/interface/gre", obj{"name": "gr", "local-address": "198.51.100.1", "remote-address": "198.51.100.2"})
	w := x.Add("/interface/wireguard", obj{"name": "wg0"})
	x.Add("/interface/wireguard/peer", obj{"interface": w, "public-key": pub, "allowed-address": []string{"192.0.2.9/32"}})
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "br0", "label": "br0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8::1/64", "interface": "br0"})
	x.Add("/ip/neighbor", obj{"address": "192.0.2.5", "interface": "br0", "mac-address": "02:00:00:00:00:05"})
	x.Add("/ipv6/settings/interface", obj{"interface": "br0", "proxy-ndp": true})
	// And what can't be finished yet: a port that isn't there, things stacked on it, a table
	// entry for it, a tunnel bound to it, and an address and neighbour on it.
	x.Add("/interface/ethernet", obj{"default-name": "gone0"})
	x.Add("/interface/vlan", obj{"name": "vg", "vlan-id": 9, "parent": "gone0"})
	x.Add("/interface/vlan", obj{"name": "vg2", "vlan-id": 10, "parent": "vg"})
	x.Add("/interface/bridge/port", obj{"interface": "gone0", "bridge": "br0"})
	x.Add("/interface/bridge/vlan", obj{"bridge": "br0", "vlan-ids": []string{"8"}, "tagged": []string{"gone0"}})
	x.Add("/interface/gre", obj{"name": "gb", "local-address": "198.51.100.1", "remote-address": "198.51.100.9", "interface": "gone0"})
	x.Add("/interface/vxlan", obj{"name": "vy", "vni": 6, "local-address": "198.51.100.1", "interface": "gone0"})
	x.Add("/ip/address", obj{"address": "203.0.113.1/24", "interface": "gone0"})
	x.Add("/ip/neighbor", obj{"address": "203.0.113.5", "interface": "gone0", "mac-address": "02:00:00:00:00:06"})
	x.Add("/ip/settings/interface", obj{"interface": "gone0"})
	x.Commit()
	// Settled. From here, passes every second should do nothing at all.
	eventually(t, 15*time.Second, "the box to settle", func() bool {
		before := strings.Count(b.Log(), "drift: putting it back")
		time.Sleep(2500 * time.Millisecond)
		return strings.Count(b.Log(), "drift: putting it back") == before
	})
	logBefore := strings.Count(b.Log(), "drift: putting it back")
	stateFile := filepath.Join(b.dir, "root", "netdev", "state.json")
	stat := func() time.Time {
		info, err := os.Stat(stateFile)
		if err != nil {
			t.Fatal(err)
		}
		return info.ModTime()
	}
	audit := func() int {
		n := 0
		filepath.Walk(filepath.Join(b.dir, "root"), func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				if c, err := os.ReadFile(p); err == nil {
					n += strings.Count(string(c), "drift.repair")
				}
			}
			return nil
		})
		return n
	}
	auditBefore, modified := audit(), stat()
	stop := watchLinks(t, b.NS)
	time.Sleep(6 * time.Second)
	events := stop()
	if got := strings.Count(b.Log(), "drift: putting it back"); got != logBefore {
		t.Errorf("%d changes on an idle box:\n%s", got-logBefore, b.Log())
	}
	if got := audit(); got != auditBefore {
		t.Errorf("%d audit entries on an idle box", got-auditBefore)
	}
	if !stat().Equal(modified) {
		t.Error("an idle box keeps writing its record to disk")
	}
	// The kernel ages neighbours by itself, with hosts on the far side talking to each other. Those
	// aren't changes anything here made.
	for _, l := range strings.Split(events, "\n") {
		if l == "" || strings.Contains(l, "REACHABLE") || strings.Contains(l, "STALE") || strings.Contains(l, "DELAY") || strings.Contains(l, "PROBE") || strings.Contains(l, "FAILED") {
			continue
		}
		t.Errorf("the kernel saw a change on an idle box: %s", l)
	}
	// All of it is said, in /system/drift, with why.
	drift := fmt.Sprint(b.Rows("/rest/system/drift"))
	for _, want := range []string{"ethernet gone0", "vlan vg", "gre gb", "203.0.113.1/24 on gone0"} {
		if !strings.Contains(drift, want) {
			t.Errorf("/system/drift doesn't say %q is waiting:\n%s", want, drift)
		}
	}
	// A rename onto a name in use is refused, and neither interface changes.
	b.NS.IP("link", "add", "taken0", "type", "dummy")
	ownIdx, otherIdx := b.NS.Index("gr"), b.NS.Index("taken0")
	x = b.Begin()
	x.Set("/interface/gre", "gr", obj{"name": "taken0"})
	// Refused before anything changes, by the check, and not by the kernel halfway through an apply.
	if r := x.CommitRaw(); r.Status != "rejected" {
		t.Errorf("a rename onto a name in use: %s", r)
	}
	if b.NS.Index("gr") != ownIdx || b.NS.Index("taken0") != otherIdx {
		t.Error("the refused rename changed something")
	}
}

// A port that's someone else's stays in a bridge or bond Flintwall made. Only a row, or a join on
// record, can take one out. And a member whose own row says disabled stays down.
func TestMembersThatArentOursStay(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "p0", peer, "q0")
	veth(t, b.NS, "p1", peer, "q1")
	b.moveNIC("eth1", "nic1")
	b.Start()
	x := b.Begin()
	x.Add("/interface/bridge", obj{"name": "br0", "vlan-filtering": true})
	pid := x.Add("/interface/bridge/port", obj{"interface": "p0", "bridge": "br0"})
	x.Commit()
	// A port added from a shell, with a VLAN of its own.
	b.NS.IP("link", "set", "p1", "master", "br0")
	b.NS.Run("bridge", "vlan", "add", "dev", "p1", "vid", "50")
	b.Action("/rest/system/drift/action/repair", obj{})
	if m := b.NS.LinkJSON("p1")["master"]; m != "br0" {
		t.Errorf("a port from a shell was taken out: master %v", m)
	}
	if !strings.Contains(b.NS.Run("bridge", "vlan", "show", "dev", "p1"), "50") {
		t.Error("a port from a shell lost its VLAN")
	}
	// A row's join is on record, so removing the row takes the port out: the positive control.
	commitOf(b, func(x *Tx) { x.Del("/interface/bridge/port", pid) })
	if m := b.NS.LinkJSON("p0")["master"]; m != nil {
		t.Errorf("a joined port's row went, and it's still in %v", m)
	}
	// A member whose own row is disabled joins, and stays down.
	x = b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "nic1", "disabled": true})
	x.Add("/interface/bond", obj{"name": "bd", "mode": "active-backup", "slaves": []string{"nic1"}})
	r := x.Commit()
	if r.Status != "applied" {
		t.Fatalf("%s", r)
	}
	if m := b.NS.LinkJSON("nic1")["master"]; m != "bd" {
		t.Errorf("master %v", m)
	}
	for _, f := range b.NS.LinkJSON("nic1")["flags"].([]any) {
		if f == "UP" {
			t.Error("a disabled member came up")
		}
	}
	// A proxy neighbour's row going takes the kernel's entry with it.
	x = b.Begin()
	n := x.Add("/ipv6/neighbor", obj{"address": "2001:db8::5", "interface": "br0", "published": true})
	x.Commit()
	if !strings.Contains(b.NS.IP("neigh", "show", "proxy", "dev", "br0"), "2001:db8::5") {
		t.Fatal("the proxy entry didn't go on")
	}
	commitOf(b, func(x *Tx) { x.Del("/ip/neighbor", n) })
	if strings.Contains(b.NS.IP("neigh", "show", "proxy", "dev", "br0"), "2001:db8::5") {
		t.Error("the proxy entry stayed after its row went")
	}
}

// An address with a lifetime goes when it ends, and isn't put back. A row given a longer one
// comes back. So does one after a reboot, which the record's boot id is there for: that part
// is pure, in internal/recon/netdev.
func TestAnAddressLifetimeEnds(t *testing.T) {
	b := newBox(t, "fw")
	b.Args = append(b.Args, "--reconcile-interval", "1s")
	b.Start()
	x := b.Begin()
	x.Add("/interface/loopback", obj{"name": "l0"})
	a := x.Add("/ipv6/address", obj{"address": "2001:db8::1/64", "interface": "l0", "preferred-lifetime": 1, "valid-lifetime": 3})
	x.Commit()
	if !contains(b.NS.Addrs("l0"), "2001:db8::1/64") {
		t.Fatal("the address didn't go on")
	}
	eventually(t, 15*time.Second, "the kernel to remove it", func() bool { return !contains(b.NS.Addrs("l0"), "2001:db8::1/64") })
	time.Sleep(3 * time.Second)
	if contains(b.NS.Addrs("l0"), "2001:db8::1/64") {
		t.Error("an expired address was put back")
	}
	if st := b.Status("/ip/address", a); st["missing-reason"] != "expired" {
		t.Errorf("status: %v", st)
	}
	commitOf(b, func(x *Tx) { x.Set("/ip/address", a, obj{"valid-lifetime": 3000, "preferred-lifetime": 2000}) })
	if !contains(b.NS.Addrs("l0"), "2001:db8::1/64") {
		t.Error("a longer lifetime didn't bring it back")
	}
}
