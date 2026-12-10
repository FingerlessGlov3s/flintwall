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

// driftLines is each "drift: putting it back" line of a log.
func driftLines(log string) []string {
	var out []string
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, "drift: putting it back") {
			out = append(out, l)
		}
	}
	return out
}

// A-5530. A second WAN on a VLAN, added by a commit as the real box's LTE line
// was: the firewall is built before the VLAN and its addresses are in, so the pass after them adds the
// VLAN's WAN guard counter and its return chain. That pass follows the build and logs no drift, IPv4 and
// IPv6 addresses alike, and the same holds at a power cut's start. The positive control is a chain
// emptied by hand, which is still drift, put back and logged at warning; the scenario's own control is the
// info line for the WAN guard counter, which says the pass did the work it used to call drift.
func TestANewWANsFirewallIsNotDrift(t *testing.T) {
	b := newFWBox(t, "fw")
	wan := addHost(t, b, "wan0", 2)
	b.Start()
	x := b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "wan0"})
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "WAN1", "interfaces": []string{"wan0"}, "role": "wan"})
	x.Add("/ip/route", obj{"dst-address": "0.0.0.0/0", "gateway": []string{wan.addr4}})
	x.Add("/ipv6/route", obj{"dst-address": "::/0", "gateway": []string{wan.addr6}})
	x.apply()
	settle := func() { b.Action("/rest/system/drift/action/repair", obj{}) }
	settle()

	guardOK := func() bool {
		if _, err := b.NS.Try("nft", "list", "counter", "inet", "flintwall", "wan_guard_vlan12"); err != nil {
			return false
		}
		g, _ := b.NS.Try("nft", "list", "chain", "inet", "flintwall", "wan_guard")
		return strings.Contains(g, "198.51.100.1") && strings.Contains(g, "2001:db8:12::1")
	}
	check := func(what string, mark int) {
		t.Helper()
		if !poll(30*time.Second, guardOK) {
			out, _ := b.NS.Try("nft", "list", "table", "inet", "flintwall")
			t.Fatalf("%s: the WAN guard never covered vlan12's addresses:\n%s\n%s", what, out, b.Log()[mark:])
		}
		time.Sleep(3 * time.Second) // the passes after the link and address events
		settle()
		log := b.Log()[mark:]
		if d := driftLines(log); len(d) > 0 {
			t.Errorf("%s: %d drift lines for the box's own change:\n%s", what, len(d), strings.Join(d, "\n"))
		}
		follows := false
		for _, l := range strings.Split(log, "\n") {
			if strings.Contains(l, "following a change of our own") && strings.Contains(l, "wan_guard_vlan12") {
				follows = true
				t.Logf("%s: %s", what, l)
			}
		}
		if !follows {
			t.Errorf("%s: no pass added vlan12's WAN guard after the build, so this did not reproduce the case:\n%s", what, log)
		}
	}

	mark := len(b.Log())
	x = b.Begin()
	x.Add("/interface/vlan", obj{"name": "vlan12", "vlan-id": 12, "parent": "wan0"})
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "vlan12"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:12::1/64", "interface": "vlan12", "no-dad": true})
	x.Add("/firewall/zone", obj{"name": "LTE", "interfaces": []string{"vlan12"}, "role": "wan"})
	x.Add("/ip/route", obj{"dst-address": "0.0.0.0/0", "gateway": []string{"198.51.100.254"}, "distance": 20})
	x.Add("/ipv6/route", obj{"dst-address": "::/0", "gateway": []string{"2001:db8:12::fe"}, "distance": 20})
	x.apply()
	check("the commit that adds the VLAN", mark)

	// Positive control: the same chain emptied by hand is drift, said at warning and put back.
	mark = len(b.Log())
	before, _ := b.NS.Try("nft", "list", "chain", "inet", "flintwall", "to_vlan12_o")
	if !strings.Contains(before, "198.51.100.1") {
		t.Fatalf("to_vlan12_o has no IPv4 return source to begin with:\n%s", before)
	}
	b.NS.Run("nft", "flush", "chain", "inet", "flintwall", "to_vlan12_o")
	settle()
	d := driftLines(b.Log()[mark:])
	if len(d) == 0 || !strings.Contains(strings.Join(d, "\n"), "to_vlan12_o") {
		t.Errorf("a chain emptied by hand is not drift:\n%s", b.Log()[mark:])
	}
	if after, _ := b.NS.Try("nft", "list", "chain", "inet", "flintwall", "to_vlan12_o"); !strings.Contains(after, "198.51.100.1") {
		t.Errorf("the emptied chain was not put back:\n%s", after)
	}

	// A power cut: the kernel loses the VLAN and the table, and the boot's restore builds the firewall
	// before the VLAN is made again.
	b.Kill()
	b.NS.IP("link", "del", "vlan12")
	b.NS.Run("nft", "delete", "table", "inet", "flintwall")
	b.Start() // a new process: its log starts empty
	check("the start after a power cut", 0)
}

// A-5531. The IP database's first check runs before a route to the provider is in:
// it fails with no route, says so in last-error with no alarm, and is tried again; once the route is in, the
// retry downloads, and last-error and the alarm are empty with no update by hand. One box for each family,
// the provider's address being of that family. The control is the same start with the provider refusing
// (401) and the route in: the alarm is raised at once.
func TestIPDatabaseCheckWaitsForTheRoute(t *testing.T) {
	type fam struct{ name, far, farNet, url string }
	for _, f := range []fam{
		{"ipv4", "203.0.113.80", "203.0.113.0/24", "http://203.0.113.80:8000/{edition}.tar.gz"},
		{"ipv6", "2001:db8:80::80", "2001:db8:80::/64", "http://[2001:db8:80::80]:8000/{edition}.tar.gz"},
	} {
		t.Run(f.name, func(t *testing.T) {
			v6 := f.name == "ipv6"
			b := newFWBox(t, "fw")
			wan := addHost(t, b, "wan0", 2)
			if v6 {
				wan.ns.IP("-6", "addr", "add", f.far+"/128", "dev", "lo", "nodad")
			} else {
				wan.ns.IP("addr", "add", f.far+"/32", "dev", "lo")
			}
			feed := startFeed(t, wan.ns, joinPort(f.far, 8000))
			c := newMMWriter("GeoLite2-Country")
			c.add("192.0.2.0/24", countryRecord("GB"))
			c.add("2001:db8:1::/48", countryRecord("GB"))
			writeTarGz(t, filepath.Join(feed.dir, "GeoLite2-Country.tar.gz"), "GeoLite2-Country.mmdb", c.bytes())
			b.Args = append(b.Args, "--ip-database-dir", filepath.Join(t.TempDir(), "db"), "--ip-database-url", f.url)
			b.Start()
			x := b.Begin()
			wan.addrRows(x)
			x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
			x.Set("/firewall/ip-database", "", obj{"provider": "maxmind", "account-id": "12345", "license-key": "planted-key", "asn-edition": "none"})
			x.apply()
			st := func() obj { return b.Status("/firewall/ip-database", "") }
			alarmed := func() bool {
				for _, a := range b.alarms() {
					if strings.Contains(a, "ip-database-failed") {
						return true
					}
				}
				return false
			}
			eventually(t, 20*time.Second, "the first check to fail with no route", func() bool {
				return strings.Contains(fmt.Sprint(st()["last-error"]), "no route yet")
			})
			t.Logf("before the route: last-error %q, next-check %v", st()["last-error"], st()["next-check"])
			if !strings.Contains(fmt.Sprint(st()["last-error"]), "unreachable") {
				t.Errorf("last-error does not carry the kernel's word: %v", st()["last-error"])
			}
			if alarmed() {
				t.Errorf("no route at the start raised the alarm: %v", b.alarms())
			}
			// The route comes in, as the boot's did 9 s later.
			x = b.Begin()
			if v6 {
				x.Add("/ipv6/route", obj{"dst-address": f.farNet, "gateway": []string{wan.addr6}})
			} else {
				x.Add("/ip/route", obj{"dst-address": f.farNet, "gateway": []string{wan.addr4}})
			}
			x.apply()
			start := time.Now()
			eventually(t, 150*time.Second, "the retry to download", func() bool {
				s := st()
				return fmt.Sprint(s["last-error"]) == "" && strings.Contains(fmt.Sprint(s["state"]), "country: ok")
			})
			t.Logf("downloaded %s after the route, next-check %v", time.Since(start).Round(time.Second), st()["next-check"])
			if alarmed() {
				t.Errorf("the alarm stands after the retry worked: %v", b.alarms())
			}
			if _, err := os.Stat(filepath.Join(feed.dir, "GeoLite2-Country.tar.gz")); err != nil {
				t.Fatal(err)
			}

			// Control: a refusal at the start is an alarm at once.
			feed.status(t, 401)
			b.Kill()
			b.Start()
			eventually(t, 30*time.Second, "a refused key to raise the alarm at the start", alarmed)
			if !strings.Contains(fmt.Sprint(st()["last-error"]), "401") {
				t.Errorf("last-error after a refusal: %v", st()["last-error"])
			}
		})
	}
}
