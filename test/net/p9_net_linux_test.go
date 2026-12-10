//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A-3725: a NAT or mangle row with both a connection-limit and a dst-limit has the chain split of a
// rule. The kernel takes the two statements on those hooks and the row acts on what is over the count
// and within the rate (a dst-limit matches the packets within its rate, as limit does; the first lab run
// read it as "over", a fault of the test, A-3780). One host opens eight connections to the far side
// against a count of 5. A NAT row acts on a connection's first packet only, so its counter counts
// connections: the count alone acts on 3 (the 6th to the 8th), a rate of 1 an hour with a burst of 1 on
// top lets only the first of those match (1), and a generous rate matches all 3. Both families. A mangle
// row's counter counts packets: some with the count alone, 1 with the tiny rate, about the count alone's
// with the generous rate.
func TestANATOrMangleRowWithACountAndARateActsOnWhatIsOverBoth(t *testing.T) {
	l := newMatchLab(t)
	stop := serveStream(t, l.wan.ns, ":6200")
	defer stop()
	okRow := obj{"from": "LAN", "to": "WAN", "name": "ok"}
	x0 := l.b.Begin()
	okID := x0.Add("/firewall/rule", okRow)
	x0.commitAcked()
	defer l.dropRule(okID)
	run := func(t *testing.T, f family, path string, row obj, limit obj) int {
		t.Helper()
		row["counters"] = true
		row["name"] = "p9"
		for k, v := range limit {
			row[k] = v
		}
		x := l.b.Begin()
		id := x.Add(path, row)
		if r := x.commitAcked(); r.Status != "applied" {
			t.Fatalf("%s %v: not applied: %s", f.name, limit, r)
		}
		defer func() {
			y := l.b.Begin()
			y.Del(path, id)
			y.commitAcked()
		}()
		l.b.NS.Try("conntrack", "-F")
		var stops []func()
		for i := 0; i < 8; i++ {
			stops = append(stops, connectAndWait(t, l.lan.ns, l.lan.addr(f), joinPort(l.wan.addr(f), 6200)))
			time.Sleep(150 * time.Millisecond)
		}
		time.Sleep(time.Second)
		for _, s := range stops {
			s()
		}
		sets, _ := l.b.NS.Try("nft", "list", "ruleset")
		n := nftCounter(t, l.b.NS, "c_"+id)
		t.Logf("%s %s %v: the row acted on %d\n%s", path, f.name, limit, n, firstLinesWith(sets, "rc_"))
		return n
	}
	generous := obj{"connection-limit": "5", "dst-limit": "1000/second:1000,src-address,1m"}
	tiny := obj{"connection-limit": "5", "dst-limit": "1/hour:1,src-address,1m"}
	count := obj{"connection-limit": "5"}
	for _, f := range fams {
		fam := fmt.Sprintf("ipv%d", f.v)
		nat := func() obj {
			return obj{"action": "masquerade", "family": fam, "out-interface": "wan0", "protocol": []string{"tcp"}, "dst-port": []string{"6200"}}
		}
		if got := run(t, f, "/firewall/nat", nat(), count); got != 3 {
			t.Errorf("nat %s: a count of 5 alone acted on %d of 8 connections, want 3", f.name, got)
		}
		if got := run(t, f, "/firewall/nat", nat(), tiny); got != 1 {
			t.Errorf("nat %s: a count of 5 with a rate of 1 an hour (burst 1) acted on %d, want 1: of the 3 over the count, one is within the rate", f.name, got)
		}
		if got := run(t, f, "/firewall/nat", nat(), generous); got != 3 {
			t.Errorf("nat %s: a count of 5 with a generous rate acted on %d, want 3: all three over the count are within the rate", f.name, got)
		}
		mg := func() obj {
			return obj{"chain": "forward", "action": "change-dscp", "new-dscp": "af11", "family": fam, "protocol": []string{"tcp"}, "dst-port": []string{"6200"}}
		}
		c := run(t, f, "/firewall/mangle", mg(), count)
		if c == 0 {
			t.Errorf("mangle %s: a count alone acted on nothing", f.name)
		}
		// dst-limit matches the packets within the rate (as limit does), so the row acts on the packets
		// over the count and within the rate: one packet at a burst of 1 an hour, all of them (as the
		// count alone) at a generous rate. The count alone's packets vary a little by run.
		if got := run(t, f, "/firewall/mangle", mg(), tiny); got != 1 {
			t.Errorf("mangle %s: a count and a rate of 1 an hour (burst 1) acted on %d packets, want 1", f.name, got)
		}
		if got := run(t, f, "/firewall/mangle", mg(), generous); got < c*8/10 || got > c*12/10 {
			t.Errorf("mangle %s: a count with a generous rate acted on %d packets, want about the count alone's %d", f.name, got, c)
		}
	}
}

func firstLinesWith(text, sub string) string {
	var out []string
	for _, ln := range strings.Split(text, "\n") {
		if strings.Contains(ln, sub) {
			out = append(out, ln)
		}
	}
	return strings.Join(out, "\n")
}

// A-3728: the proxy-ndp entries the core makes are recorded (firewall/proxy-ndp.json in its state), and a
// recorded entry no row wants is removed when the core starts, with a row on the interface or with none
// at all. An entry added by hand is never touched. Steps: an NPTv6 row makes its entry and the record
// names it; with the core stopped an orphan is put in the kernel and the record, beside a by-hand entry,
// and the core starts with the row still there (the orphan goes, the row's entry and the by-hand one
// stay); the row is removed (its entry goes, the by-hand one stays); with the core stopped another orphan
// is recorded, and the core starts with no rows at all (it goes, the by-hand one stays). IPv6 only: proxy
// neighbour entries have no IPv4 form.
func TestAnOrphanedProxyEntryGoesAtStartAndAHandMadeOneStays(t *testing.T) {
	l := newNPTLab(t, "fd00:db8:1::100", "fd00:db8:1::101")
	onLink := "2001:db8:1002::/64"
	x := l.b.Begin()
	x.Add("/ipv6/settings/interface", obj{"interface": "wan0", "proxy-ndp": true})
	natID := x.Add("/firewall/nat", obj{"action": "nptv6", "family": "ipv6", "inside-prefix": nptInside, "outside-prefix": onLink, "out-interface": "wan0", "name": "npt", "proxy-ndp": true, "proxy-ndp-hold": "unlimited", "proxy-ndp-addresses": []string{"fd00:db8:1::100"}})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("%s", r)
	}
	proxies := func() string { return l.b.NS.IP("-6", "neigh", "show", "proxy") }
	has := func(a string) bool { return strings.Contains(proxies(), a+" dev wan0") }
	record := filepath.Join(l.b.dir, "root", "firewall", "proxy-ndp.json")
	mine, orphan, orphan2, hand := "2001:db8:1002::100", "2001:db8:1002::200", "2001:db8:1002::300", "2001:db8:1002::777"
	eventually(t, 30*time.Second, "the row's own entry", func() bool { return has(mine) })
	raw, err := os.ReadFile(record)
	if err != nil || !strings.Contains(string(raw), mine) {
		t.Fatalf("the record does not name the row's entry: %v %s", err, raw)
	}
	l.b.NS.Run("ip", "-6", "neigh", "add", "proxy", hand, "dev", "wan0")
	t.Logf("before: %s", strings.ReplaceAll(proxies(), "\n", "; "))

	// An orphan an earlier process made, with the row still there.
	l.b.Stop()
	l.b.NS.Run("ip", "-6", "neigh", "add", "proxy", orphan, "dev", "wan0")
	write := func(addrs ...string) {
		var es []string
		for _, a := range addrs {
			es = append(es, fmt.Sprintf(`{"iface":"wan0","addr":%q}`, a))
		}
		if err := os.WriteFile(record, []byte(`{"entries":[`+strings.Join(es, ",")+`]}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(mine, orphan)
	l.b.Start()
	eventually(t, 45*time.Second, "the orphan goes at start with the row there", func() bool { return !has(orphan) })
	if !has(mine) || !has(hand) {
		t.Errorf("the row's entry or the hand-made one went: %s", proxies())
	}

	// No rows: the row's own entry goes, the hand-made one stays.
	y := l.b.Begin()
	y.Del("/firewall/nat", natID)
	y.commitAcked()
	eventually(t, 45*time.Second, "the row's entry goes with its row", func() bool { return !has(mine) })
	if !has(hand) {
		t.Errorf("the hand-made entry went with the row: %s", proxies())
	}

	// An orphan recorded while the core is stopped, and no rows at all at start.
	l.b.Stop()
	l.b.NS.Run("ip", "-6", "neigh", "add", "proxy", orphan2, "dev", "wan0")
	write(orphan2)
	l.b.Start()
	eventually(t, 45*time.Second, "the orphan goes at start with no rows", func() bool { return !has(orphan2) })
	if !has(hand) {
		t.Errorf("the hand-made entry went at start with no rows: %s", proxies())
	}
}

// A-3729: a check that follows the router the advertised default goes by. Two routers advertise on one
// link (a switch namespace joins them with the box's wan0). Both answer for 2001:db8:fa::250, a host
// past them. The check has gateway=current-router and that target; the box's ra-default-check names it.
// The router that holds the default is stopped with no word (its link is taken down, so it stops
// advertising and answering): the check goes down, the box gives that router up after its check has been
// down for 30 s, the check follows to the other router, comes up there, and the default is back by the
// other router. The kernel's route table and the check's probe path are read. The control is the same
// with a fixed gateway (the first holder's address): it stays down and the default never comes back
// as up, while the other router is alive and reachable by ping from the box, so the failure is the
// check's and not the link's. IPv6 only: advertised routers have no IPv4 form.
func TestACheckFollowsTheRouterWhenTheDefaultMoves(t *testing.T) {
	for _, mode := range []string{"current-router", "fixed gateway (control)"} {
		t.Run(mode, func(t *testing.T) {
			b := newBox(t, "fw")
			sw := newNS(t, "sw")
			veth(t, b.NS, "wan0", sw, "p0")
			routers := make([]*isp, 2)
			for i := range routers {
				n := newNS(t, fmt.Sprintf("r%d", i+1))
				dev := fmt.Sprintf("p%d", i+1)
				veth(t, sw, dev, n, "u0")
				n.Run("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
				n.IP("addr", "add", fmt.Sprintf("2001:db8:ffff::%d/64", i+1), "dev", "u0", "nodad")
				n.IP("-6", "addr", "add", "2001:db8:fa::250/128", "dev", "lo")
				r := &isp{t: t, ns: n, dir: t.TempDir()}
				r.conf = filepath.Join(r.dir, "radvd.conf")
				os.WriteFile(r.conf, []byte("interface u0 {\n\tAdvSendAdvert on;\n\tMinRtrAdvInterval 3;\n\tMaxRtrAdvInterval 4;\n\tAdvDefaultLifetime 1800;\n\tprefix 2001:db8:ffff::/64 { AdvAutonomous off; };\n};\n"), 0o644)
				t.Cleanup(r.stop)
				routers[i] = r
			}
			sw.Run("ip", "link", "add", "br0", "type", "bridge")
			for _, p := range []string{"p0", "p1", "p2"} {
				sw.Run("ip", "link", "set", p, "master", "br0")
				sw.Run("ip", "link", "set", p, "up")
			}
			sw.Run("ip", "link", "set", "br0", "up")
			b.Start()
			for _, r := range routers {
				r.start()
			}
			lls := []string{linkLocalOf(t, routers[0].ns, "u0"), linkLocalOf(t, routers[1].ns, "u0")}
			x := b.Begin()
			x.Add("/ipv6/address", obj{"address": "2001:db8:ffff::10/64", "interface": "wan0", "no-dad": true})
			check := obj{"name": "far", "target": "2001:db8:fa::250", "source-interface": "wan0", "interval": "1s", "timeout": "500ms", "fail-threshold": 2, "recover-threshold": 2}
			if mode == "current-router" {
				check["gateway"] = "current-router"
			} else {
				// A fixed gateway: the first router's, until the holder is known and it is set to that one.
				check["gateway"] = lls[0]
			}
			chk := x.Add("/routing/check", check)
			set := x.Add("/ipv6/settings/interface", obj{"interface": "wan0", "accept-ra": "2", "ra-default-check": chk})
			x.Commit()
			dflt := func() string {
				out, _ := b.NS.Try("ip", "-6", "route", "show", "default")
				return strings.TrimSpace(out)
			}
			show := func() string {
				return fmt.Sprintf("default %q; check %v (%v); settings %v", dflt(), b.Status("/routing/check", chk)["state"], b.Status("/routing/check", chk)["probe-path"], b.Status("/ipv6/settings/interface", set)["ra-default-router"])
			}
			holder := -1
			until(t, 45*time.Second, "a checked default by one of the routers", func() (bool, string) {
				for i, ll := range lls {
					if strings.Contains(dflt(), "via "+ll+" dev wan0") {
						holder = i
					}
				}
				return holder >= 0, show()
			})
			if mode == "current-router" && !strings.Contains(fmt.Sprint(b.Status("/routing/check", chk)["probe-path"]), "gateway "+lls[holder]) {
				t.Errorf("the check does not go by the router holding the default: %s", show())
			}
			other := 1 - holder
			if mode != "current-router" {
				y := b.Begin()
				y.Set("/routing/check", chk, obj{"gateway": lls[holder]})
				y.Commit()
				until(t, 30*time.Second, "the fixed check up through the holder", func() (bool, string) {
					return fmt.Sprint(b.Status("/routing/check", chk)["state"]) == "up" && strings.Contains(dflt(), "via "+lls[holder]), show()
				})
			}
			// Stop the holder with no word: its link goes down, so nothing more is advertised or answered.
			routers[holder].ns.Run("ip", "link", "set", "u0", "down")
			if mode == "current-router" {
				until(t, 5*time.Minute, "the default back by the other router, with its check up", func() (bool, string) {
					return strings.Contains(dflt(), "via "+lls[other]+" dev wan0") && fmt.Sprint(b.Status("/routing/check", chk)["state"]) == "up", show()
				})
				if !strings.Contains(fmt.Sprint(b.Status("/routing/check", chk)["probe-path"]), "gateway "+lls[other]) {
					t.Errorf("the check did not move to the other router: %s", show())
				}
				return
			}
			// The control: the other router is alive (a ping to it works) and the fixed check stays down.
			time.Sleep(90 * time.Second)
			if out, err := b.NS.Try("ping", "-6", "-c", "2", "-W", "2", "-I", "wan0", lls[other]); err != nil {
				t.Fatalf("the control's other router isn't reachable, so the check's failure proves nothing: %v\n%s", err, out)
			}
			if st := fmt.Sprint(b.Status("/routing/check", chk)["state"]); st != "down" {
				t.Errorf("a check on a fixed gateway that died came up: %s", show())
			}
			if strings.Contains(dflt(), "via") {
				t.Errorf("a default is in the table while its check is down: %s", show())
			}
		})
	}
}

// slaacRouter runs radvd in a host's namespace on its cable, advertising an autonomous prefix, so the
// box's interface (accept-ra 2) makes a real SLAAC address.
func slaacRouter(t *testing.T, h *fwHost, prefix string) {
	t.Helper()
	h.ns.Run("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
	r := &isp{t: t, ns: h.ns, dir: t.TempDir()}
	r.conf = filepath.Join(r.dir, "radvd.conf")
	os.WriteFile(r.conf, []byte(fmt.Sprintf("interface %s {\n\tAdvSendAdvert on;\n\tMinRtrAdvInterval 3;\n\tMaxRtrAdvInterval 4;\n\tAdvDefaultLifetime 0;\n\tprefix %s { AdvOnLink on; AdvAutonomous on; AdvValidLifetime 3600; AdvPreferredLifetime 1800; };\n};\n", h.dev, prefix)), 0o644)
	t.Cleanup(r.stop)
	r.start()
}

// A-3733: a dynamic-ipv6-host alias, read by the firewall and by an AAAA record's address-alias, holds
// the host parts on a SLAAC address's prefix as well as on the static one, on a real kernel with a real
// router advertisement. Read from the kernel's own address list (ip), the oracle. Controls: the static
// prefix's address in the same alias, a link-local address on the interface (never an answer), and the
// IPv4 side: an A record answered over IPv4 and over IPv6 transport beside the AAAA answers.
func TestAnAliasOfAnInterfaceHoldsItsSLAACPrefixToo(t *testing.T) {
	const slaacPrefix = "2001:db8:3a::/64"
	wantFW, wantDNS := "2001:db8:3a::10", "2001:db8:3a::10"
	t.Run("dns record", func(t *testing.T) {
		l := newDNSLab(t, false)
		l.startUpstream(t, "", "")
		slaacRouter(t, l.lan, slaacPrefix)
		x := l.b.Begin()
		x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
		l.allowLAN(x)
		x.Add("/ipv6/settings/interface", obj{"interface": "lan0", "accept-ra": "2"})
		x.Add("/firewall/alias-list", obj{"name": "hosts", "type": "dynamic-ipv6-host", "interface": "lan0", "entries": []string{"::10"}})
		x.Add("/ip/dns/static", obj{"name": "srv.lan.test", "type": "AAAA", "address-alias": "hosts", "ttl": "30s"})
		x.Add("/ip/dns/static", obj{"name": "v4.lan.test", "type": "A", "address": "192.0.2.7"})
		x.Add("/ipv6/address", obj{"address": "fe80::1234/64", "interface": "lan0", "no-dad": true})
		x.Commit()
		var kernel string
		until(t, 60*time.Second, "a SLAAC address on lan0 by the kernel's own list", func() (bool, string) {
			kernel, _ = l.b.NS.Try("ip", "-6", "addr", "show", "dev", "lan0")
			return strings.Contains(kernel, "2001:db8:3a:") && strings.Contains(kernel, "mngtmpaddr"), kernel
		})
		for _, f := range fams {
			f := f
			until(t, 30*time.Second, f.name+": the record holds the SLAAC prefix's host", func() (bool, string) {
				got := dig(t, l.lan.ns, l.lan.gw(f), "srv.lan.test", "AAAA")
				return got.has(wantDNS) && got.has("2001:db8:1001::10"), fmt.Sprint(got.records)
			})
			got := dig(t, l.lan.ns, l.lan.gw(f), "srv.lan.test", "AAAA")
			for _, r := range got.records {
				if strings.HasPrefix(fmt.Sprint(r), "fe80") {
					t.Errorf("%s: a link-local address is an answer: %v", f.name, got.records)
				}
			}
			if c := dig(t, l.lan.ns, l.lan.gw(f), "v4.lan.test", "A"); !c.has("192.0.2.7") {
				t.Errorf("%s: control, the A record: %s %v", f.name, c.status, c.records)
			}
		}
	})
	t.Run("firewall alias", func(t *testing.T) {
		b := newFWBox(t, "fw")
		lan := addHost(t, b, "lan0", 1)
		b.Start()
		slaacRouter(t, lan, slaacPrefix)
		x := b.Begin()
		lan.addrRows(x)
		x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
		x.Add("/ipv6/settings/interface", obj{"interface": "lan0", "accept-ra": "2"})
		al := x.Add("/firewall/alias-list", obj{"name": "hosts", "type": "dynamic-ipv6-host", "interface": "lan0", "entries": []string{"::10"}})
		x.Add("/firewall/rule", obj{"from": "LAN", "to": "LAN", "name": "uses", "action": "accept", "family": "ipv6", "src-alias": "hosts"})
		x.Commit()
		_ = al
		until(t, 60*time.Second, "the SLAAC prefix's host in the firewall's alias", func() (bool, string) {
			sets := nftList(t, b.NS)
			return strings.Contains(sets, wantFW) && strings.Contains(sets, "2001:db8:1001::10"), sets
		})
	})
}
