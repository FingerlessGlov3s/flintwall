//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// T-ROUTE-5: a public host on a VLAN with no address, on both families. The host gets an answer for
// its gateway and reaches the far side, the router reaches it from its loopback address, and it
// still works with every other interface down. With arp-ignore=1 it fails, and commit warned.
func TestPublicHostOnAVLANWithNoAddress(t *testing.T) {
	b := newBox(t, "fw")
	up := wan(t, b, 1, "isp")
	host := newNS(t, "host")
	veth(t, b.NS, "trunk", host, "h0")
	host.IP("link", "add", "h0.123", "link", "h0", "type", "vlan", "id", "123")
	host.IP("link", "set", "h0.123", "up")
	const hostV4, hostV6, rtrV4, rtrV6 = "203.0.113.50", "2001:db8:50::50", "198.51.100.1", "2001:db8:100::1"
	host.IP("addr", "add", hostV4+"/32", "dev", "h0.123")
	host.IP("route", "add", rtrV4, "dev", "h0.123")
	host.IP("route", "add", "default", "via", rtrV4)
	host.IP("-6", "addr", "add", hostV6+"/128", "dev", "h0.123", "nodad")
	up.NS.IP("route", "add", hostV4, "via", up.addr4)
	up.NS.IP("-6", "route", "add", hostV6, "via", up.addr6)
	up.NS.IP("route", "add", rtrV4, "via", up.addr4)
	up.NS.IP("-6", "route", "add", rtrV6, "via", up.addr6)
	b.Start()
	x := b.Begin()
	addWAN(x, up)
	x.Add("/interface/loopback", obj{"name": "lo0"})
	x.Add("/ip/address", obj{"address": rtrV4 + "/32", "interface": "lo0"})
	x.Add("/ip/address", obj{"address": rtrV6 + "/128", "interface": "lo0"})
	x.Add("/interface/ethernet", obj{"default-name": "trunk"})
	x.Add("/interface/vlan", obj{"name": "vlan123", "vlan-id": 123, "parent": "trunk"})
	x.Add("/ip/route", obj{"dst-address": hostV4 + "/32", "gateway": []string{"vlan123"}, "pref-src": rtrV4})
	x.Add("/ipv6/route", obj{"dst-address": hostV6 + "/128", "gateway": []string{"vlan123"}, "pref-src": rtrV6})
	x.Add("/ip/route", obj{"dst-address": "0.0.0.0/0", "gateway": []string{up.gw4}})
	x.Add("/ipv6/route", obj{"dst-address": "::/0", "gateway": []string{up.gw6}})
	r := x.Commit()
	if d := r.routingDrift(); len(d) != 0 {
		t.Fatalf("drift: %v", d)
	}
	if addrs := b.NS.Addrs("vlan123"); len(addrs) != 1 || !strings.HasPrefix(addrs[0], "fe80:") {
		t.Fatalf("the VLAN should have only its link-local: %v", addrs)
	}
	// IPv6 is different: the kernel only answers solicitations for addresses on the incoming
	// interface, so the host's gateway is the VLAN's link-local, and needs no global address.
	ll := strings.Split(b.NS.Addrs("vlan123")[0], "/")[0]
	host.IP("-6", "route", "add", "default", "via", ll, "dev", "h0.123")

	if got := b.NS.route(ipv4, "main", hostV4, 1000); got == nil || got["dev"] != "vlan123" || got["prefsrc"] != rtrV4 || got["scope"] != "link" {
		t.Errorf("IPv4 route: %v", got)
	}
	if got := b.NS.route(ipv6, "main", hostV6, 1000); got == nil || got["dev"] != "vlan123" || got["prefsrc"] != rtrV6 {
		t.Errorf("IPv6 route: %v", got)
	}
	reach := func(what string) {
		t.Helper()
		if !host.Ping(rtrV4) {
			t.Errorf("%s: the host can't reach the router's IPv4 address", what)
		}
		if !host.Ping(rtrV6) {
			t.Errorf("%s: the host can't reach the router's IPv6 address", what)
		}
	}
	reach("at the start")
	if got := host.IP("neigh", "show", rtrV4); !strings.Contains(got, "lladdr") {
		t.Errorf("no ARP reply for the gateway: %q", got)
	}
	if got := host.IP("-6", "neigh", "show", ll); !strings.Contains(got, "lladdr") {
		t.Errorf("no neighbour reply for the gateway: %q", got)
	}
	// The host reaches past the router, by a token only that side has.
	serve(t, up.NS, "tcp", ":7000", "isp")
	for _, f := range both {
		if got := ask(t, host, "tcp", joinPort(farIP(f), 7000), f.pick(hostV4, hostV6), 0); got != "isp" {
			t.Errorf("%s: the host reaching the far side: %q", f.name, got)
		}
	}
	// The router reaches it from the loopback address, read from a capture at the host.
	for _, f := range both {
		src, dst := f.pick(rtrV4, rtrV6), f.pick(hostV4, hostV6)
		stop := pcapCount(t, host, "h0.123", f.pick("icmp", "icmp6")+" and src host "+src+" and dst host "+dst)
		if !b.NS.Ping(dst) {
			t.Errorf("%s: the router can't reach the host", f.name)
		}
		if n := stop(); n == 0 {
			t.Errorf("%s: nothing arrived from the loopback address", f.name)
		}
	}
	// Every other interface down, and it still works. It isn't using any of them.
	b.NS.IP("link", "set", up.dev, "down")
	time.Sleep(300 * time.Millisecond)
	x = b.Begin()
	x.Set("/ip/settings", "", obj{"icmp-rate-limit": 500})
	x.Commit()
	reach("with the WAN down")
	b.NS.IP("link", "set", up.dev, "up")
	// IPv4 has the setting that breaks it, and commit warns. IPv6 has no such setting.
	x = b.Begin()
	x.Add("/ip/settings/interface", obj{"interface": "vlan123", "arp-ignore": "1"})
	r = x.CommitRaw()
	if r.Status != "needs-ack" || !r.hasProblem("W-ROUTE-ARP", "warning") {
		// A warning has to be on the row it's about. This is the route's row, on the interface's.
		t.Errorf("arp-ignore=1 didn't warn: %s", r)
	}
	r = x.CommitRaw("W-ROUTE-ARP")
	if r.Status != "applied" {
		t.Fatalf("with the warning accepted: %s", r)
	}
	host.IP("neigh", "flush", "all")
	if host.Ping(rtrV4) {
		t.Errorf("with arp-ignore=1 the host still got an answer, so this test can't fail")
	}
	if !host.Ping(rtrV6) {
		t.Errorf("arp-ignore is IPv4's, and IPv6 should still work")
	}
}

// failover is one family's T-ROUTE-6.
func failover(t *testing.T, f family) {
	b := newBox(t, "fw")
	w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
	b.Start()
	def := f.pick("0.0.0.0/0", "::/0")
	x := b.Begin()
	addWAN(x, w1)
	addWAN(x, w2)
	primary := x.Add(f.route(), obj{"dst-address": def, "gateway": []string{w1.gw(f)}})
	x.Add(f.route(), obj{"dst-address": def, "gateway": []string{w2.gw(f)}, "distance": 10})
	x.Add(f.route(), obj{"dst-address": def, "type": "blackhole", "distance": 250})
	x.Commit()
	serve(t, w1.NS, "tcp", ":7000", "isp1")
	serve(t, w2.NS, "tcp", ":7000", "isp2")
	addr := joinPort(farIP(f), 7000)
	who := func() string { return ask(t, b.NS, "tcp", addr, "", 0) }
	if !hasRoute(b.NS, f, "main", "default", 1000) || !hasRoute(b.NS, f, "main", "default", 10000) || !hasRoute(b.NS, f, "main", "default", 250000) {
		t.Fatalf("all three should be in the kernel: %v", b.NS.routes(f, "main"))
	}
	if got := who(); got != "isp1" {
		t.Fatalf("the lower distance is active: %q", got)
	}
	st := b.Status(f.route(), primary)
	if st["active"] != true {
		t.Errorf("status of the lower: %v", st)
	}
	var backup obj
	for _, r := range b.Rows("/rest" + f.route()) {
		if num(r["distance"]) == 10 {
			backup = r
		}
	}
	if st := b.Status(f.route(), backup["id"].(string)); st["active"] != false || st["installed"] != true || st["inactive-reason"] != "higher-metric" {
		t.Errorf("status of the higher: %v", st)
	}
	// Removed.
	x = b.Begin()
	x.Set(f.route(), primary, obj{"disabled": true})
	x.Commit()
	if got := who(); got != "isp2" {
		t.Errorf("with the first removed, the second takes over: %q", got)
	}
	if st := b.Status(f.route(), primary); st["inactive-reason"] != "disabled" {
		t.Errorf("status: %v", st)
	}
	x = b.Begin()
	x.Set(f.route(), primary, obj{"disabled": false})
	x.Commit()
	if got := who(); got != "isp1" {
		t.Errorf("it fails back: %q", got)
	}
	// Its interface goes down, by carrier. This is the far end going away.
	w1.NS.IP("link", "set", w1.far, "down")
	eventually(t, 10*time.Second, "takes over on carrier loss", func() bool { return who() == "isp2" })
	eventually(t, 10*time.Second, "status says why", func() bool {
		st := b.Status(f.route(), primary)
		return st["active"] == false && st["inactive-reason"] == "no-carrier"
	})
	w1.farUp(t)
	eventually(t, 10*time.Second, "fails back with carrier", func() bool { return who() == "isp1" })
	// By admin state: the kernel removes routes through it, and they come back with the link, with
	// no commit. No row configures this interface, so it stays down until someone brings it up.
	b.NS.IP("link", "set", w1.dev, "down")
	eventually(t, 10*time.Second, "takes over with the link down", func() bool { return who() == "isp2" })
	eventually(t, 10*time.Second, "status says why", func() bool {
		return b.Status(f.route(), primary)["inactive-reason"] == "interface-down"
	})
	b.NS.IP("link", "set", w1.dev, "up")
	eventually(t, 10*time.Second, "fails back with the link up", func() bool { return who() == "isp1" })
	// The second gone too: a blackhole takes over last, so nothing answers at all.
	x = b.Begin()
	x.Set(f.route(), primary, obj{"disabled": true})
	x.Set(f.route(), backup["id"].(string), obj{"disabled": true})
	x.Commit()
	if got := who(); got != "" {
		t.Errorf("the blackhole should take it, and %q answered", got)
	}
	if got := b.NS.routeGet(f, farIP(f)); !strings.Contains(got, "blackhole") && !strings.Contains(got, "Invalid") && !strings.Contains(got, "invalid") {
		t.Errorf("the kernel says %q", got)
	}
	// And all three coming back, in order.
	x = b.Begin()
	x.Set(f.route(), backup["id"].(string), obj{"disabled": false})
	x.Commit()
	if got := who(); got != "isp2" {
		t.Errorf("the second back: %q", got)
	}
	x = b.Begin()
	x.Set(f.route(), primary, obj{"disabled": false})
	x.Commit()
	if got := who(); got != "isp1" {
		t.Errorf("the first back: %q", got)
	}
}

// T-ROUTE-6, on both families: two routes to one destination at different distances.
func TestDistanceDecidesAndFailsOver(t *testing.T) {
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) { failover(t, f) })
	}
}

// A check withdraws its route when its target goes, and brings it back. Its path doesn't depend on
// the route it controls, with nothing else in the table but a blackhole, which is when a reply
// has no way past IPv4's reverse-path check. IPv6 has no such check, which is why both are here.
func TestCheckControlsItsRoute(t *testing.T) {
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newBox(t, "fw")
			w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
			b.Start()
			def := f.pick("0.0.0.0/0", "::/0")
			x := b.Begin()
			addWAN(x, w1)
			addWAN(x, w2)
			check := x.Add("/routing/check", obj{"name": "up1", "target": farIP(f), "gateway": w1.gw(f), "source-interface": w1.dev, "interval": "1s", "timeout": "500ms", "fail-threshold": 2, "recover-threshold": 2})
			route := x.Add(f.route(), obj{"dst-address": def, "gateway": []string{w1.gw(f)}, "check": "up1"})
			x.Add(f.route(), obj{"dst-address": def, "type": "blackhole", "distance": 250})
			r := x.Commit()
			if r.Failed != nil {
				t.Fatal(r)
			}
			// The fail-safe: it's held out until enough successes, as the check starts down. Each read says
			// what the check said at that moment, as it can't be known how far it's got.
			if st := b.Status(f.route(), route); st["active"] == true && st["check-state"] != "up" {
				t.Errorf("in the kernel before the check is up: %v", st)
			}
			eventually(t, 10*time.Second, "up after enough successes", func() bool { return hasRoute(b.NS, f, "main", "default", 1000) })
			st := b.Status("/routing/check", check)
			if st["state"] != "up" || num(st["received"]) == 0 || st["latency"] == "" || !strings.Contains(fmt.Sprint(st["drives"]), def) {
				t.Errorf("status: %v", st)
			}
			if rs := b.Status(f.route(), route); rs["check-state"] != "up" || rs["check-latency"] == "" {
				t.Errorf("route status: %v", rs)
			}
			// The probe really is on its own path: its table, read from the kernel.
			var private string
			for _, row := range b.Rows("/rest/routing/table?view=kernel") {
				if row["name"] == "check-up1" {
					private = strconv.Itoa(num(row["id"]))
					if row["read-only"] != true || row["kind"] != "managed" {
						t.Errorf("the check's table is read-only: %v", row)
					}
				}
			}
			if private == "" {
				t.Fatalf("no private table: %v", b.Rows("/rest/routing/table?view=kernel"))
			}
			target := farIP(f)
			if got := b.NS.route(f, private, target, 1000); got == nil || got["gateway"] != w1.gw(f) || got["dev"] != w1.dev {
				t.Errorf("the private route: %v", b.NS.routes(f, private))
			}
			serve(t, w1.NS, "tcp", ":7000", "isp1")
			addr := joinPort(farIP(f), 7000)
			if got := ask(t, b.NS, "tcp", addr, "", 0); got != "isp1" {
				t.Errorf("with the check up: %q", got)
			}
			// Its target goes: the route's out of the kernel, config stays, and traffic has nowhere.
			w1.NS.IP(f.flag, "addr", "del", target+f.pick("/32", "/128"), "dev", "lo")
			eventually(t, 15*time.Second, "withdrawn when the target goes", func() bool { return !hasRoute(b.NS, f, "main", "default", 1000) })
			if st := b.Status(f.route(), route); st["inactive-reason"] != "check-failed" || st["installed"] != false {
				t.Errorf("status while down: %v", st)
			}
			if st := b.Status("/routing/check", check); st["state"] != "down" || num(st["probes-failed"]) == 0 {
				t.Errorf("check status while down: %v", st)
			}
			if !hasRoute(b.NS, f, "main", "default", 250000) {
				t.Errorf("the blackhole is what's left")
			}
			// An error line that says something failed: not an alarm line (the console alarm is at error level on a
			// lab VM whose command line names a console it hasn't), and not the word inside "check-failed".
			for _, ln := range strings.Split(b.Log(), "\n") {
				if strings.Contains(ln, "level=ERROR") && !strings.Contains(ln, `msg="alarm raised"`) && strings.Contains(ln, "failed") {
					t.Errorf("an error in the log: %s", ln)
				}
			}
			// It comes back by itself, though with nothing else in main. This is the hard part.
			w1.NS.IP(f.flag, "addr", "add", target+f.pick("/32", "/128"), "dev", "lo")
			eventually(t, 15*time.Second, "back when the target returns", func() bool { return hasRoute(b.NS, f, "main", "default", 1000) })
			eventually(t, 5*time.Second, "traffic follows it", func() bool { return ask(t, b.NS, "tcp", addr, "", 0) == "isp1" })
			// Probes didn't go by anything but that interface. The other WAN never saw any.
			stop := pcapCount(t, w2.NS, w2.far, f.pick("icmp", "icmp6")+" and host "+target)
			time.Sleep(2500 * time.Millisecond)
			if n := stop(); n != 0 {
				t.Errorf("%d probes left by the other WAN", n)
			}
			// The other half of its private path. With no interface to hold it there, and another default
			// in main, a probe whose private route has gone could find that one, and call a dead path
			// healthy. It has to stay down, with none of its probes on the other WAN.
			x = b.Begin()
			x.Add(f.route(), obj{"dst-address": def, "gateway": []string{w2.gw(f)}, "distance": 200})
			x.Set("/routing/check", check, obj{"source-interface": nil})
			x.Commit()
			eventually(t, 15*time.Second, "up again with no interface bound", func() bool { return b.Status("/routing/check", check)["state"] == "up" })
			serve(t, w2.NS, "tcp", ":7002", "isp2")
			eventually(t, 10*time.Second, "the check's route is the one in use", func() bool { return ask(t, b.NS, "tcp", joinPort(farIP(f), 7000), "", 0) == "isp1" })
			stop = pcapCount(t, w2.NS, w2.far, f.pick("icmp", "icmp6")+" and host "+target)
			w1.NS.IP("link", "set", w1.far, "down")
			eventually(t, 15*time.Second, "down with the link gone", func() bool { return b.Status("/routing/check", check)["state"] == "down" })
			if e := b.Status("/routing/check", check)["last-error"]; e == "" {
				t.Errorf("no reason for being down")
			}
			eventually(t, 5*time.Second, "traffic takes the other WAN", func() bool { return ask(t, b.NS, "tcp", joinPort(farIP(f), 7002), "", 0) == "isp2" })
			time.Sleep(2 * time.Second)
			if n := stop(); n != 0 {
				t.Errorf("%d probes found their way out by the other WAN", n)
			}
		})
	}
}

// Every type of check, each with a real server, on both families. Each failure mode the type has
// is seen by it, and the positive control is that it was up first.
func TestEveryCheckType(t *testing.T) {
	b := newBox(t, "fw")
	w := wan(t, b, 1, "isp")
	b.Start()
	x := b.Begin()
	addWAN(x, w)
	x.Commit()
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b.t, b.NS.t = t, t
			base := obj{"gateway": w.gw(f), "source-interface": w.dev, "interval": "1s", "timeout": "500ms", "fail-threshold": 1, "recover-threshold": 1}
			with := func(name string, more obj) obj {
				o := obj{"name": name + f.pick("4", "6"), "target": w.gw(f)}
				for k, v := range base {
					o[k] = v
				}
				delete(o, "gateway") // the target is the gateway, which is on the link
				for k, v := range more {
					o[k] = v
				}
				return o
			}
			stopDNS := serve(t, w.NS, "udp", joinPort(w.gw(f), 5353), "dns")
			serve(t, w.NS, "udp", joinPort(w.gw(f), 5354), "rcode2")
			stopTCP := serve(t, w.NS, "tcp", joinPort(w.gw(f), 7001), "isp")
			serve(t, w.NS, "http", joinPort(w.gw(f), 8080), "204")
			serve(t, w.NS, "http", joinPort(w.gw(f), 8081), "500")
			x := b.Begin()
			ids := map[string]string{}
			ids["icmp"] = x.Add("/routing/check", with("icmp", obj{"type": "icmp"}))
			ids["tcp"] = x.Add("/routing/check", with("tcp", obj{"type": "tcp", "port": 7001}))
			ids["tcpshut"] = x.Add("/routing/check", with("tcpshut", obj{"type": "tcp", "port": 7999}))
			ids["dns"] = x.Add("/routing/check", with("dns", obj{"type": "dns", "port": 5353, "dns-name": "example.test", "dns-type": f.pick("A", "AAAA")}))
			ids["dnserr"] = x.Add("/routing/check", with("dnserr", obj{"type": "dns", "port": 5354, "dns-name": "example.test"}))
			ids["http"] = x.Add("/routing/check", with("http", obj{"type": "http", "port": 8080, "http-expect-status": "200-299"}))
			ids["http500"] = x.Add("/routing/check", with("http500", obj{"type": "http", "port": 8081}))
			ids["silent"] = x.Add("/routing/check", with("silent", obj{"type": "icmp", "target": f.pick("198.51.100.29", "2001:db8:101::99")}))
			ids["missing"] = x.Add("/routing/check", with("missing", obj{"type": "icmp", "source-interface": "nosuchif"}))
			x.Commit()
			state := func(name string) string { return fmt.Sprint(b.Status("/routing/check", ids[name])["state"]) }
			errOf := func(name string) string { return fmt.Sprint(b.Status("/routing/check", ids[name])["last-error"]) }
			for _, name := range []string{"icmp", "tcp", "dns", "http"} {
				name := name
				eventually(t, 15*time.Second, name+" up", func() bool { return state(name) == "up" })
			}
			if st := b.Status("/routing/check", ids["http"]); num(st["last-http-status"]) != 204 {
				t.Errorf("http status: %v", st)
			}
			for name, word := range map[string]string{"tcpshut": "refused", "dnserr": "wrong-status", "http500": "wrong-status", "silent": "timeout", "missing": "interface-missing"} {
				name, word := name, word
				eventually(t, 15*time.Second, name+" down: "+word, func() bool { return state(name) == "down" && strings.Contains(errOf(name), word) })
			}
			if got := b.Action("/rest/routing/check/"+ids["icmp"]+"/action/probe-now", obj{}); got["ok"] != true {
				t.Errorf("probe-now: %v", got)
			}
			if got := b.Action("/rest/routing/check/"+ids["silent"]+"/action/probe-now", obj{}); got["ok"] != false {
				t.Errorf("probe-now on a dead target: %v", got)
			}
			// Each comes down when its server does.
			stopTCP()
			stopDNS()
			eventually(t, 15*time.Second, "tcp down with its server", func() bool { return state("tcp") == "down" })
			eventually(t, 15*time.Second, "dns down with its server", func() bool { return state("dns") == "down" })
			x = b.Begin()
			for _, id := range ids {
				x.Del("/routing/check", id)
			}
			x.Commit()
		})
		b.t, b.NS.t = t, t
	}
	// The checks that fired said so, on the bus and in the log.
	if !strings.Contains(b.Log(), "carrier") && !strings.Contains(b.Log(), "check ") {
		t.Errorf("a check changing state left nothing in the log: %s", b.Log())
	}
}

// check-gateway: a route's own probe of its own gateway, on the design's timing, and on an IPv6
// link-local gateway too. It's withdrawn after 2 failures, and back after 1 success.
func TestCheckGateway(t *testing.T) {
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newBox(t, "fw")
			w := wan(t, b, 1, "isp")
			b.Start()
			x := b.Begin()
			addWAN(x, w)
			gw := w.gw(f) + "%" + w.dev
			if f.v == 6 {
				// A router's link-local, which is how a real IPv6 next hop usually looks.
				var addrs []struct {
					AddrInfo []struct {
						Local string `json:"local"`
					} `json:"addr_info"`
				}
				if err := json.Unmarshal([]byte(w.NS.IP("-6", "-j", "addr", "show", "dev", w.far, "scope", "link")), &addrs); err != nil {
					t.Fatalf("no link-local: %v", err)
				}
				for _, a := range addrs {
					for _, i := range a.AddrInfo {
						if i.Local != "" {
							gw = i.Local + "%" + w.dev
						}
					}
				}
				t.Logf("the gateway is %q", gw)
			}
			dst := f.pick("192.0.2.0/24", "2001:db8:60::/48")
			route := x.Add(f.route(), obj{"dst-address": dst, "gateway": []string{gw}, "check-gateway": "icmp"})
			x.Commit()
			eventually(t, 30*time.Second, "in once the gateway answers", func() bool { return hasRoute(b.NS, f, "main", dst, 1000) })
			if st := b.Status(f.route(), route); st["check-state"] != "up" {
				t.Errorf("status: %v", st)
			}
			// The gateway stops answering. Echo only, so nothing else about the link has changed.
			w.NS.Run("sysctl", "-qw", f.pick("net.ipv4.icmp_echo_ignore_all=1", "net.ipv6.icmp.echo_ignore_all=1"))
			eventually(t, 40*time.Second, "out after two failures", func() bool { return !hasRoute(b.NS, f, "main", dst, 1000) })
			if st := b.Status(f.route(), route); st["inactive-reason"] != "check-failed" {
				t.Errorf("status: %v", st)
			}
			w.NS.Run("sysctl", "-qw", f.pick("net.ipv4.icmp_echo_ignore_all=0", "net.ipv6.icmp.echo_ignore_all=0"))
			eventually(t, 30*time.Second, "back after one success", func() bool { return hasRoute(b.NS, f, "main", dst, 1000) })
			// An interface gateway has nothing to probe, and that's refused.
			x = b.Begin()
			x.Add(f.route(), obj{"dst-address": f.pick("203.0.113.0/24", "2001:db8:61::/48"), "gateway": []string{w.dev}, "check-gateway": "icmp"})
			if r := x.CommitRaw(); r.Status == "applied" || !r.hasProblem("E-ROUTE-CHECK", "error") {
				t.Errorf("check-gateway on an interface: %s", r)
			}
		})
	}
}

// Recursive gateways: the kernel gets the flat result, it follows the route it resolved through,
// scope decides what may resolve what, and a loop or an overrun is said out loud.
func TestRecursiveGateways(t *testing.T) {
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newBox(t, "fw")
			w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
			b.Start()
			far := f.pick("192.0.2.10", "2001:db8:70::10")
			farPrefix := far + f.pick("/32", "/128")
			dst := f.pick("203.0.113.0/24", "2001:db8:71::/48")
			x := b.Begin()
			addWAN(x, w1)
			addWAN(x, w2)
			host := x.Add(f.route(), obj{"dst-address": farPrefix, "gateway": []string{w1.gw(f)}, "scope": 10})
			top := x.Add(f.route(), obj{"dst-address": dst, "gateway": []string{far}, "target-scope": 11})
			r := x.Commit()
			if d := r.routingDrift(); len(d) != 0 {
				t.Fatalf("drift: %v", d)
			}
			got := b.NS.route(f, "main", dst, 1000)
			if got == nil || got["gateway"] != w1.gw(f) || got["dev"] != w1.dev {
				t.Fatalf("the kernel should have the flat result: %v", b.NS.routes(f, "main"))
			}
			st := b.Status(f.route(), top)
			if st["immediate-gw"] != w1.gw(f) || st["immediate-interface"] != w1.dev || !strings.Contains(fmt.Sprint(st["recursion-chain"]), farPrefix) {
				t.Errorf("status: %v", st)
			}
			if e := b.Action("/rest"+f.route()+"/"+top+"/action/explain", obj{}); !strings.Contains(fmt.Sprint(e["candidates"]), farPrefix) {
				t.Errorf("explain: %v", e)
			}
			// The route it went through moves, and it follows, with one replace and no window: its
			// key doesn't change, and read from the monitor it never goes away.
			stop := watchRouting(t, b.NS)
			x = b.Begin()
			x.Set(f.route(), host, obj{"gateway": []string{w2.gw(f)}})
			x.Commit()
			lines := stop()
			for _, l := range lines {
				if strings.HasPrefix(l, "Deleted") && strings.Contains(l, dst) {
					t.Errorf("the route was removed on the way: %q", lines)
				}
			}
			if got := b.NS.route(f, "main", dst, 1000); got == nil || got["gateway"] != w2.gw(f) {
				t.Errorf("it should follow: %v", got)
			}
			// What it depends on going away withdraws it, and says why.
			x = b.Begin()
			x.Set(f.route(), host, obj{"disabled": true})
			r = x.Commit()
			if hasRoute(b.NS, f, "main", dst, 1000) {
				t.Errorf("with nothing to resolve its gateway, it's still in the kernel")
			}
			if st := b.Status(f.route(), top); st["inactive-reason"] != "gateway-unresolved" {
				t.Errorf("status: %v", st)
			}
			if r.Status != "applied" {
				t.Errorf("that isn't the commit's failure: %s", r)
			}
			x = b.Begin()
			x.Set(f.route(), host, obj{"disabled": false})
			x.Commit()
			if !hasRoute(b.NS, f, "main", dst, 1000) {
				t.Errorf("it should be back")
			}
			// Scope: below the rank of the route that would resolve it, it can't.
			x = b.Begin()
			x.Set(f.route(), top, obj{"target-scope": 9})
			r = x.CommitRaw()
			if !r.hasProblem("W-ROUTE-RESOLVE", "warning") {
				t.Errorf("the warning that it won't resolve: %s", r)
			}
			r = x.CommitRaw("W-ROUTE-RESOLVE")
			if st := b.Status(f.route(), top); st["inactive-reason"] != "gateway-unresolved" {
				t.Errorf("with scope too low: %v", st)
			}
			x = b.Begin()
			x.Set(f.route(), top, obj{"target-scope": 11})
			x.Commit()
			// A loop: two routes that resolve through each other.
			a := f.pick("192.0.2.20", "2001:db8:70::20")
			c := f.pick("192.0.2.21", "2001:db8:70::21")
			x = b.Begin()
			one := x.Add(f.route(), obj{"dst-address": a + f.pick("/32", "/128"), "gateway": []string{c}, "scope": 10, "target-scope": 10})
			two := x.Add(f.route(), obj{"dst-address": c + f.pick("/32", "/128"), "gateway": []string{a}, "scope": 10, "target-scope": 10})
			r = x.Commit()
			if r.Failed != nil {
				t.Errorf("a loop isn't a failed commit: %s", r)
			}
			for _, id := range []string{one, two} {
				if st := b.Status(f.route(), id); st["inactive-reason"] != "recursion-limit" {
					t.Errorf("a loop: %v", st)
				}
			}
			x = b.Begin()
			x.Del(f.route(), one)
			x.Del(f.route(), two)
			// The limit is 8. A chain of 8 routes resolves, and of 9 doesn't.
			ids := make([]string, 0, 10)
			at := func(i int) string {
				return f.pick(fmt.Sprintf("192.0.2.%d", 100+i), fmt.Sprintf("2001:db8:72::%d", 100+i))
			}
			for i := 0; i < 9; i++ {
				gw := at(i + 1)
				if i == 8 {
					gw = w1.gw(f)
				}
				ids = append(ids, x.Add(f.route(), obj{"dst-address": at(i) + f.pick("/32", "/128"), "gateway": []string{gw}, "scope": 10, "target-scope": 10}))
			}
			x.Commit()
			if st := b.Status(f.route(), ids[0]); st["inactive-reason"] != "recursion-limit" {
				t.Errorf("the head of a chain of 9: %v", st)
			}
			if st := b.Status(f.route(), ids[1]); st["active"] != true {
				t.Errorf("a chain of 8 is allowed: %v", st)
			}
		})
	}
}

// Multipath: separate rows with one key are one kernel route, whichever way they're written, on
// both families. IPv6 used to have no real model for this, so it's read back carefully: one route
// with two next hops, no siblings left behind on a change, and weights honoured.
func TestMultipath(t *testing.T) {
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newBox(t, "fw")
			w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
			b.Start()
			dst := f.pick("203.0.113.0/24", "2001:db8:80::/48")
			dst2 := f.pick("192.0.2.0/24", "2001:db8:81::/48")
			x := b.Begin()
			addWAN(x, w1)
			addWAN(x, w2)
			list := x.Add(f.route(), obj{"dst-address": dst, "gateway": []string{w1.gw(f), w2.gw(f)}, "weight": []int{3, 1}})
			one := x.Add(f.route(), obj{"dst-address": dst2, "gateway": []string{w1.gw(f)}})
			two := x.Add(f.route(), obj{"dst-address": dst2, "gateway": []string{w2.gw(f)}})
			x.Commit()
			hops := func(d string) map[string]int {
				t.Helper()
				out := map[string]int{}
				count := 0
				for _, r := range b.NS.routes(f, "main") {
					if r["dst"] != d {
						continue
					}
					count++
					nh, _ := r["nexthops"].([]any)
					if len(nh) == 0 {
						out[show(r["gateway"])] = 1
					}
					for _, h := range nh {
						m := h.(map[string]any)
						out[show(m["gateway"])] = num(m["weight"])
					}
				}
				if count != 1 {
					t.Errorf("%s is %d kernel routes, not one: %v", d, count, b.NS.routes(f, "main"))
				}
				return out
			}
			got := hops(dst)
			if len(got) != 2 || got[w1.gw(f)] != 3 || got[w2.gw(f)] != 1 {
				t.Errorf("a list, with weights: %v", got)
			}
			got = hops(dst2)
			if len(got) != 2 || got[w1.gw(f)] != 1 || got[w2.gw(f)] != 1 {
				t.Errorf("two rows: %v", got)
			}
			st := b.Status(f.route(), list)
			if st["ecmp"] != true || !strings.Contains(fmt.Sprint(st["next-hops"]), "weight 3") {
				t.Errorf("status: %v", st)
			}
			// Nothing changing means nothing touched: read back as the same on the next pass.
			x = b.Begin()
			x.Set("/ip/settings", "", obj{"icmp-rate-limit": 300})
			if r := x.Commit(); r.Touches("rules") || r.Touches("routes") {
				t.Errorf("an unrelated commit touched routing: %s", r)
			}
			// One hop leaves: it's replaced in place, and nothing is left behind.
			x = b.Begin()
			x.Set(f.route(), list, obj{"gateway": []string{w1.gw(f)}, "weight": nil})
			x.Del(f.route(), two)
			x.Commit()
			if got := hops(dst); len(got) != 1 || got[w1.gw(f)] == 0 {
				t.Errorf("after a list shrinks: %v", got)
			}
			if got := hops(dst2); len(got) != 1 || got[w1.gw(f)] == 0 {
				t.Errorf("after a row goes: %v", got)
			}
			if st := b.Status(f.route(), one); st["ecmp"] != false {
				t.Errorf("status: %v", st)
			}
			// One interface of a pair down leaves the other, and it comes back with no commit.
			x = b.Begin()
			x.Set(f.route(), list, obj{"gateway": []string{w1.gw(f) + "%" + w1.dev, w2.gw(f) + "%" + w2.dev}})
			x.Commit()
			b.NS.IP("link", "del", w2.dev)
			eventually(t, 10*time.Second, "the other hop stays", func() bool {
				r := b.NS.route(f, "main", dst, 1000)
				return r != nil && r["gateway"] == w1.gw(f) && r["nexthops"] == nil
			})
		})
	}
}

// A-2063: a route's status lists the interface of every next hop, each once, in the kernel's order, not just the
// first hop's (immediate-interface). The expected list is read from the kernel with ip -d -j, hop by hop.
// An ECMP default over two WANs has both, a default with one gateway has its one (the control: the field is the
// route's own hops, not "everything on the box"), and the first-hop field stays the first hop's. Both families.
func TestRouteStatusHopInterfaces(t *testing.T) {
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newBox(t, "fw")
			w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
			b.Start()
			x := b.Begin()
			addWAN(x, w1)
			addWAN(x, w2)
			def := f.pick("0.0.0.0/0", "::/0")
			multi := x.Add(f.route(), obj{"dst-address": def, "gateway": []string{w1.gw(f), w2.gw(f)}})
			dst2 := f.pick("192.0.2.0/24", "2001:db8:81::/48")
			single := x.Add(f.route(), obj{"dst-address": dst2, "gateway": []string{w2.gw(f)}})
			x.Commit()
			// What the kernel has: the dev of each hop, from the route's own nexthops (or its one dev).
			kernelDevs := func(dst string) []string {
				t.Helper()
				var devs []string
				for _, r := range b.NS.routes(f, "main") {
					if r["dst"] != dst {
						continue
					}
					if nh, _ := r["nexthops"].([]any); len(nh) > 0 {
						for _, h := range nh {
							devs = append(devs, show(h.(map[string]any)["dev"]))
						}
					} else {
						devs = append(devs, show(r["dev"]))
					}
				}
				return devs
			}
			read := func(id string) []string {
				t.Helper()
				l, ok := b.Status(f.route(), id)["hop-interfaces"].([]any)
				if !ok {
					t.Fatalf("status has no hop-interfaces list: %v", b.Status(f.route(), id))
				}
				var out []string
				for _, v := range l {
					out = append(out, fmt.Sprint(v))
				}
				return out
			}
			want := kernelDevs(f.pick("default", "default"))
			if len(want) != 2 || want[0] == want[1] {
				t.Fatalf("the kernel's ECMP default has hops %v, want two different interfaces", want)
			}
			if got := read(multi); fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("hop-interfaces %v, the kernel's hops %v", got, want)
			}
			if st := b.Status(f.route(), multi); st["immediate-interface"] != want[0] {
				t.Errorf("immediate-interface %v, want the first hop's %s", st["immediate-interface"], want[0])
			}
			wantOne := kernelDevs(dst2)
			if len(wantOne) != 1 || wantOne[0] != w2.dev {
				t.Fatalf("the kernel's one-hop route has %v, want [%s]", wantOne, w2.dev)
			}
			if got := read(single); fmt.Sprint(got) != fmt.Sprint(wantOne) {
				t.Errorf("one hop: hop-interfaces %v, the kernel's %v", got, wantOne)
			}
		})
	}
}

// What's different about IPv6 route handling, each of which has its own test.
func TestIPv6RouteEdges(t *testing.T) {
	b := newBox(t, "fw")
	w := wan(t, b, 1, "isp")
	b.Start()
	x := b.Begin()
	addWAN(x, w)
	x.Add("/interface/loopback", obj{"name": "lo0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:90::1/128", "interface": "lo0"})
	// /128 hosts, and /127 links.
	x.Add("/ipv6/route", obj{"dst-address": "2001:db8:91::1/128", "gateway": []string{w.gw6}})
	x.Add("/ipv6/route", obj{"dst-address": "2001:db8:91::2/127", "gateway": []string{w.dev}})
	// Spellings: one value, and never a second route.
	row := x.Add("/ipv6/route", obj{"dst-address": "2001:DB8:0092:0::/48", "gateway": []string{"2001:DB8:101:0::2"}, "pref-src": "2001:db8:90:0::1"})
	r := x.Commit()
	if d := r.routingDrift(); len(d) != 0 {
		t.Fatalf("drift: %v", d)
	}
	if got := b.Get("/rest/ipv6/route/" + row); got["dst-address"] != "2001:db8:92::/48" || fmt.Sprint(got["gateway"]) != "[2001:db8:101::2]" {
		t.Errorf("not stored in one form: %v", got)
	}
	if !hasRoute(b.NS, ipv6, "main", "2001:db8:91::1", 1000) || !hasRoute(b.NS, ipv6, "main", "2001:db8:91::2/127", 1000) {
		t.Errorf("/128 or /127: %v", b.NS.routes(ipv6, "main"))
	}
	x = b.Begin()
	x.Set("/ipv6/route", row, obj{"gateway": []string{"2001:db8:0101::2"}})
	if r := x.Commit(); r.Status == "applied" && r.Touches("routes") {
		t.Errorf("a respelt gateway was a change: %s", r)
	}
	// Metric: 0 isn't possible here, as IPv6 would change it to 1024, and connected routes stay
	// below every distance, at 256.
	if got := b.NS.route(ipv6, "main", "2001:db8:101::/64", -1); got == nil || num(got["metric"]) >= 1000 {
		t.Errorf("connected should stay below distance 1: %v", got)
	}
	// A pref-src that's tentative: the kernel refuses it, with an error that isn't a failure of
	// the commit. The route waits, and comes in when duplicate detection is done. Three probes, so
	// it's seen while it's going on.
	b.NS.Run("sysctl", "-qw", "net.ipv6.conf."+w.dev+".accept_dad=1", "net.ipv6.conf.all.accept_dad=1", "net.ipv6.conf."+w.dev+".dad_transmits=3")
	x = b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:101::77/64", "interface": w.dev})
	tent := x.Add("/ipv6/route", obj{"dst-address": "2001:db8:93::/48", "gateway": []string{w.gw6}, "pref-src": "2001:db8:101::77"})
	r = x.Commit()
	if r.Status != "applied" {
		t.Fatalf("a tentative pref-src shouldn't fail a commit: %s", r)
	}
	if got := b.NS.IP("-6", "addr", "show", "dev", w.dev); !strings.Contains(got, "tentative") {
		t.Errorf("not tentative by now, so this proves nothing: %s", got)
	} else if hasRoute(b.NS, ipv6, "main", "2001:db8:93::/48", 1000) {
		t.Errorf("the route went in with its source tentative")
	} else if st := b.Status("/ipv6/route", tent); st["inactive-reason"] != "pref-src-not-local" {
		t.Errorf("while tentative: %v", st)
	}
	eventually(t, 15*time.Second, "in once duplicate detection is done", func() bool { return hasRoute(b.NS, ipv6, "main", "2001:db8:93::/48", 1000) })
	// IPv4 too can't take a source that isn't local, and it waits on the same terms.
	x = b.Begin()
	wait := x.Add("/ip/route", obj{"dst-address": "203.0.113.0/24", "gateway": []string{w.gw4}, "pref-src": "192.0.2.123"})
	x.Commit()
	if st := b.Status("/ip/route", wait); st["inactive-reason"] != "pref-src-not-local" {
		t.Errorf("IPv4 waiting: %v", st)
	}
	b.NS.IP("addr", "add", "192.0.2.123/32", "dev", "lo0")
	eventually(t, 15*time.Second, "IPv4 in once its source is local", func() bool { return hasRoute(b.NS, ipv4, "main", "203.0.113.0/24", 1000) })
	// An MTU under 1280 takes IPv6 off an interface, routes too (D-73), and they come back.
	x = b.Begin()
	x.Add("/ipv6/route", obj{"dst-address": "2001:db8:94::/48", "gateway": []string{w.gw6}})
	x.Commit()
	if !hasRoute(b.NS, ipv6, "main", "2001:db8:94::/48", 1000) {
		t.Fatalf("no route to start from")
	}
	b.NS.IP("link", "set", w.dev, "mtu", "1279")
	eventually(t, 10*time.Second, "gone with IPv6", func() bool { return !hasRoute(b.NS, ipv6, "main", "2001:db8:94::/48", 1000) })
	b.NS.IP("link", "set", w.dev, "mtu", "1500")
	eventually(t, 15*time.Second, "back with no commit", func() bool { return hasRoute(b.NS, ipv6, "main", "2001:db8:94::/48", 1000) })
}

// There's no reverse-path filter on IPv6. A packet from a source with no route back is dropped on
// IPv4 with rp-filter on, and delivered on IPv6 with the same setting, so a rule of this design
// that relies on one has to be a firewall rule there (M5).
func TestNoReversePathFilterOnIPv6(t *testing.T) {
	b := newBox(t, "fw")
	lan := newNS(t, "lan")
	veth(t, b.NS, "lan0", lan, "c0")
	for _, f := range both {
		lan.IP(f.flag, "addr", "add", f.pick("192.0.2.2/24", "2001:db8:a0::2/64"), "dev", "c0")
		lan.IP(f.flag, "addr", "add", f.pick("198.51.100.7/32", "2001:db8:a1::7/128"), "dev", "c0")
		lan.IP(f.flag, "route", "add", "default", "via", f.pick("192.0.2.1", "2001:db8:a0::1"))
	}
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:a0::1/64", "interface": "lan0", "no-dad": true})
	x.Add("/interface/loopback", obj{"name": "lo0"})
	x.Add("/ip/address", obj{"address": "203.0.113.1/32", "interface": "lo0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:a2::1/128", "interface": "lo0"})
	x.Add("/ip/settings/interface", obj{"interface": "lan0", "rp-filter": "strict"})
	x.Commit()
	// The positive control on each family is from the address that does have a route back.
	if !lan.pingFrom("192.0.2.2", "203.0.113.1") || !lan.pingFrom("2001:db8:a0::2", "2001:db8:a2::1") {
		t.Fatalf("the control failed")
	}
	stop4 := pcapCount(t, b.NS, "lo0", "icmp and src host 198.51.100.7")
	lan.pingFrom("198.51.100.7", "203.0.113.1")
	if n := stop4(); n != 0 {
		t.Errorf("IPv4 with rp-filter=strict let in %d from a source with no route back", n)
	}
	// IPv6 delivers it, as nothing filters it. It only can't answer, having no route back.
	stop6 := pcapCount(t, b.NS, "any", "icmp6 and src host 2001:db8:a1::7 and dst host 2001:db8:a2::1")
	lan.pingFrom("2001:db8:a1::7", "2001:db8:a2::1")
	if n := stop6(); n == 0 {
		t.Errorf("IPv6 didn't deliver it, so the kernel filters after all, and the spec's wrong")
	} else {
		t.Logf("IPv6 had no filter: %d arrived", n)
	}
}

// A socket bound to an interface, with no gateway set: while the route it controls is out, the
// kernel takes the target as being on the link, and asks for it there, so a far target never
// answers and the check can't recover. That's why commit warns, and why gateway is what's needed.
// Set, the same check recovers, which is the control.
func TestBoundCheckNeedsAGateway(t *testing.T) {
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newBox(t, "fw")
			w := wan(t, b, 1, "isp")
			b.Start()
			def := f.pick("0.0.0.0/0", "::/0")
			x := b.Begin()
			addWAN(x, w)
			c := x.Add("/routing/check", obj{"name": "b", "target": farIP(f), "source-interface": w.dev, "interval": "1s", "timeout": "500ms", "fail-threshold": 1, "recover-threshold": 1, "initial-state": "up"})
			x.Add(f.route(), obj{"dst-address": def, "gateway": []string{w.gw(f)}, "check": "b"})
			r := x.CommitRaw()
			if !r.hasProblem("W-CHECK-BOUND", "warning") {
				t.Errorf("no warning: %s", r)
			}
			x.Commit()
			eventually(t, 10*time.Second, "up to begin with", func() bool {
				return b.Status("/routing/check", c)["state"] == "up" && hasRoute(b.NS, f, "main", "default", 1000)
			})
			w.NS.IP(f.flag, "addr", "del", farIP(f)+f.pick("/32", "/128"), "dev", "lo")
			eventually(t, 15*time.Second, "out when the target goes", func() bool { return !hasRoute(b.NS, f, "main", "default", 1000) })
			w.NS.IP(f.flag, "addr", "add", farIP(f)+f.pick("/32", "/128"), "dev", "lo")
			time.Sleep(4 * time.Second)
			if hasRoute(b.NS, f, "main", "default", 1000) {
				t.Errorf("it recovered with no gateway, so the warning is wrong: %v", b.Status("/routing/check", c))
			}
			x = b.Begin()
			x.Set("/routing/check", c, obj{"gateway": w.gw(f)})
			x.Commit()
			eventually(t, 15*time.Second, "with a gateway it recovers", func() bool { return hasRoute(b.NS, f, "main", "default", 1000) })
		})
	}
}

// A probe only counts its own reply. The target stops answering it and goes on answering someone
// else on this box, whose replies a raw socket sees too. With nothing to tell them apart, a dead
// path would look healthy.
func TestProbeIgnoresOtherReplies(t *testing.T) {
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newBox(t, "fw")
			w := wan(t, b, 1, "isp")
			b.Start()
			other := f.pick("198.51.100.20", "2001:db8:101::20")
			x := b.Begin()
			addWAN(x, w)
			x.Add("/ipv6/address", obj{"address": other + f.pick("/28", "/64"), "interface": w.dev, "no-dad": f.v == 6})
			c := x.Add("/routing/check", obj{"name": "own", "target": w.gw(f), "source-interface": w.dev, "interval": "1s", "timeout": "500ms", "fail-threshold": 2, "recover-threshold": 1,
				// 16 bytes, so the probes are a different size from ping's, which the default 56 isn't.
				"packet-size": 16})
			x.Commit()
			eventually(t, 10*time.Second, "up with the target answering", func() bool { return b.Status("/routing/check", c)["state"] == "up" })
			// Someone else keeps getting answers throughout, which is what the control reads.
			ping := exec.Command("ip", append([]string{"netns", "exec", b.NS.Name, "ping"}, f.pick("-4", "-6"), "-i", "0.1", "-I", other, w.gw(f))...)
			if err := ping.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { ping.Process.Kill(); ping.Wait() })
			replies := pcapCount(t, b.NS, w.dev, f.pick("icmp", "icmp6")+" and src host "+w.gw(f)+" and dst host "+other)
			// Probes are told from ping by their size: 24 bytes of ICMP against ping's 64. Not by source, as
			// a socket bound to one wouldn't see someone else's replies, and this wouldn't test anything.
			nftOn(t, w.NS, fmt.Sprintf(`table inet denyecho { chain inbound { type filter hook input priority 0; policy accept;
				%s type echo-request %s length %d drop
			}
			}`, f.pick("icmp", "icmpv6"), f.pick("ip", "ip6"), map[int]int{4: 44, 6: 24}[f.v]))
			eventually(t, 15*time.Second, "down with only someone else getting answers", func() bool { return b.Status("/routing/check", c)["state"] == "down" })
			if n := replies(); n == 0 {
				t.Errorf("nobody else got an answer, so this proves nothing")
			} else {
				t.Logf("someone else's replies meanwhile: %d", n)
			}
		})
	}
}
