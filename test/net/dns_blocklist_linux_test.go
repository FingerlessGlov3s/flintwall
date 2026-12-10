//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// setFile writes one of a feed server's files, with a date of its own, as fakeFeed.set does.
func (f *fakeFeed) setFile(t *testing.T, name, body string) {
	t.Helper()
	p := filepath.Join(f.dir, name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	f.versions++
	at := time.Now().Add(time.Duration(f.versions) * time.Second)
	os.Chtimes(p, at, at)
	os.Remove(filepath.Join(f.dir, "status"))
}

// blocklistUpstream is the upstream's own answers for every name the feeds hold, so each block is
// against a name that otherwise answers.
const blocklistUpstream = `local-zone: "example.net." static
	local-data: "ads.example.net. 300 IN A 192.0.2.91"
	local-data: "ads.example.net. 300 IN AAAA 2001:db8::91"
	local-data: "sub.ads.example.net. 300 IN A 192.0.2.92"
	local-data: "track.example.net. 300 IN A 192.0.2.93"
	local-data: "track.example.net. 300 IN AAAA 2001:db8::93"
	local-data: "rpz-hit.example.net. 300 IN A 192.0.2.94"
	local-data: "rpz-pass.example.net. 300 IN A 192.0.2.95"
	local-data: "clean.example.net. 300 IN A 192.0.2.96"
	local-data: "mal.example.net. 300 IN A 192.0.2.97"`

// T-DNS-12, A-310: blocklists in each format, fetched from a feed server in a namespace, one over
// IPv4 and one over IPv6, asked about by a LAN client over both families. Each blocked name answers
// as its feed's action says, a name under it too, and a name in no feed answers from the upstream:
// the control, as is every name before the feeds. An RPZ feed's own passthru lets its name through.
// blocklist-allow lets a blocked name through, against its neighbour still blocked. Each feed's
// count is the names its list holds, unbound's own zone serial is the one written, and unbound's
// num.rpz.action counters moved. A feed that shrinks past max-shrink, or fails, is refused with an
// alarm and the last good list stays, across a restart of the core; a good one clears the alarm.
func TestDNSBlocklists(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, blocklistUpstream, "")
	feeds := addHost(t, l.b, "fd0", 3)
	x := l.b.Begin()
	feeds.addrRows(x)
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	l.allowLAN(x)
	x.apply()
	f4 := startFeed(t, feeds.ns, joinPort(feeds.addr4, 8000))
	f6 := startFeed(t, feeds.ns, joinPort(feeds.addr6, 8001))
	f4.setFile(t, "hosts.txt", "# test hosts\n127.0.0.1 localhost\n0.0.0.0 ads.example.net\n0.0.0.0 x1.example.org x2.example.org x3.example.org\n")
	f6.setFile(t, "domains.txt", "! test list\n||track.example.net^\n")
	f4.setFile(t, "feed.rpz", "$TTL 60\n@ SOA ns. h. 1 1 1 1 1\n@ NS ns.\nrpz-hit.example.net CNAME .\nrpz-pass.example.net CNAME rpz-passthru.\nmal.example.net A 0.0.0.0\n")
	base := func(addr string) string {
		if strings.Contains(addr, ":") {
			return "http://[" + addr + "]"
		}
		return "http://" + addr
	}
	ask := func(f family, name, qtype string) answer { return dig(t, l.lan.ns, l.lan.gw(f), name, qtype) }
	for _, f := range fams {
		for _, n := range []string{"ads.example.net", "sub.ads.example.net", "track.example.net", "rpz-hit.example.net", "mal.example.net"} {
			if a := ask(f, n, "A"); a.status != "NOERROR" || len(a.records) == 0 {
				t.Fatalf("before any feed, %s over %s: %s %v", n, f.name, a.status, a.records)
			}
		}
	}

	x = l.b.Begin()
	x.Add("/ip/dns/blocklist", obj{"name": "hosts", "url": base(feeds.addr4) + ":8000/hosts.txt", "allow-http": true, "format": "hosts", "max-shrink": 50})
	x.Add("/ip/dns/blocklist", obj{"name": "domains", "url": base(feeds.addr6) + ":8001/domains.txt", "allow-http": true, "format": "domains", "action": "null"})
	x.Add("/ip/dns/blocklist", obj{"name": "rpzfeed", "url": base(feeds.addr4) + ":8000/feed.rpz", "allow-http": true, "format": "rpz", "action": "as-feed", "log": true})
	x.apply()
	loaded := func(name string) bool {
		st := l.b.Status("/ip/dns/blocklist", name)
		s := fmt.Sprint(st["loaded-serial"])
		return st["state"] == "ok" && s != "" && !strings.Contains(s, "hasn't read")
	}
	eventually(t, 30*time.Second, "every feed fetched and loaded by unbound", func() bool { return loaded("hosts") && loaded("domains") && loaded("rpzfeed") })

	for _, f := range fams {
		t.Run(f.name, func(t *testing.T) {
			l.control(t, "flush_zone", ".")
			for _, n := range []string{"ads.example.net", "sub.ads.example.net", "rpz-hit.example.net"} {
				if a := ask(f, n, "A"); a.status != "NXDOMAIN" {
					t.Errorf("%s: %s %v, want NXDOMAIN", n, a.status, a.records)
				}
			}
			if a := ask(f, "track.example.net", "A"); !a.has("0.0.0.0") || a.has("192.0.2.93") {
				t.Errorf("track.example.net A, null: %s %v", a.status, a.records)
			}
			if a := ask(f, "track.example.net", "AAAA"); !a.has("::") {
				t.Errorf("track.example.net AAAA, null: %s %v", a.status, a.records)
			}
			if a := ask(f, "mal.example.net", "A"); !a.has("0.0.0.0") {
				t.Errorf("mal.example.net, the RPZ feed's own A: %s %v", a.status, a.records)
			}
			// The controls: the RPZ feed's passthru, and a name in no feed.
			if a := ask(f, "rpz-pass.example.net", "A"); !a.has("192.0.2.95") {
				t.Errorf("rpz-pass.example.net, passthru: %s %v", a.status, a.records)
			}
			if a := ask(f, "clean.example.net", "A"); !a.has("192.0.2.96") {
				t.Errorf("clean.example.net: %s %v", a.status, a.records)
			}
		})
	}
	if st := l.b.Status("/ip/dns/blocklist", "hosts"); fmt.Sprint(st["entries"]) != "4" {
		t.Errorf("hosts holds 4 names, and status says %v", st["entries"])
	}
	if st := l.b.Status("/ip/dns/blocklist", "rpzfeed"); fmt.Sprint(st["entries"]) != "3" {
		t.Errorf("rpzfeed holds 3 names, and status says %v", st["entries"])
	}
	stats := l.control(t, "stats_noreset")
	if !regexp.MustCompile(`num.rpz.action.rpz-nxdomain=[1-9]`).MatchString(stats) {
		t.Errorf("unbound counted no RPZ NXDOMAIN:\n%s", stats)
	}
	if b := fmt.Sprint(l.b.Status("/ip/dns", "")["blocked"]); !strings.Contains(b, "rpz-nxdomain=") {
		t.Errorf("status blocked: %s", b)
	}

	// The allowlist: a blocked name through, its neighbour still blocked.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"blocklist-allow": []string{"ads.example.net"}})
	x.apply()
	l.control(t, "flush_zone", ".")
	for _, f := range fams {
		if a := ask(f, "sub.ads.example.net", "A"); !a.has("192.0.2.92") {
			t.Errorf("allowed, sub.ads.example.net over %s: %s %v", f.name, a.status, a.records)
		}
		if a := ask(f, "rpz-hit.example.net", "A"); a.status != "NXDOMAIN" {
			t.Errorf("not allowed, rpz-hit.example.net over %s: %s", f.name, a.status)
		}
	}
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"blocklist-allow": nil})
	x.apply()

	// A list shrunk past max-shrink: refused, an alarm, the last good list stays.
	f4.setFile(t, "hosts.txt", "0.0.0.0 ads.example.net\n")
	l.b.Action("/rest/ip/dns/blocklist/hosts/action/fetch-now", obj{})
	eventually(t, 15*time.Second, "the shrink is an alarm", func() bool { return strings.Contains(fmt.Sprint(l.b.alarms()), "dns-blocklist-failed:hosts") })
	if st := l.b.Status("/ip/dns/blocklist", "hosts"); !strings.Contains(fmt.Sprint(st["state"]), "max-shrink") || fmt.Sprint(st["entries"]) != "4" {
		t.Errorf("after a shrink: %v", st)
	}
	l.control(t, "flush_zone", ".")
	if a := ask(ipv6, "x2.example.org", "A"); a.status != "NXDOMAIN" {
		t.Errorf("the last good list should still block x2.example.org: %s", a.status)
	}
	// The server failing, then the core restarting: the list stays.
	f4.status(t, 500)
	l.b.Action("/rest/ip/dns/blocklist/hosts/action/fetch-now", obj{})
	eventually(t, 15*time.Second, "a failed fetch said so", func() bool {
		return strings.Contains(fmt.Sprint(l.b.Status("/ip/dns/blocklist", "hosts")["state"]), "500")
	})
	l.b.Stop()
	l.b.Start()
	l.control(t, "flush_zone", ".")
	if a := ask(ipv4, "x3.example.org", "A"); a.status != "NXDOMAIN" {
		t.Errorf("after a restart with the feed failing, x3.example.org: %s", a.status)
	}
	// The alarm is up while the feed is failing, through the restart: the control for the read below.
	eventually(t, 15*time.Second, "the failing feed's alarm after the restart", func() bool {
		return strings.Contains(fmt.Sprint(l.b.alarms()), "dns-blocklist-failed:hosts")
	})
	// A good list clears the alarm.
	f4.setFile(t, "hosts.txt", "0.0.0.0 ads.example.net x1.example.org x2.example.org x3.example.org x4.example.org\n")
	l.b.Action("/rest/ip/dns/blocklist/hosts/action/fetch-now", obj{})
	until(t, 20*time.Second, "a good list clears the alarm", func() (bool, string) {
		st := l.b.Status("/ip/dns/blocklist", "hosts")
		al := fmt.Sprint(l.b.alarms())
		return !strings.Contains(al, "dns-blocklist-failed:hosts") && fmt.Sprint(st["entries"]) == "5", fmt.Sprint(st, al)
	})
	// The alarm list is read again once the next fetch and pass have run: it stays clear, and the row says
	// the last fetch worked (an alarm held by anything but the failure would come back or never leave).
	time.Sleep(3 * time.Second)
	l.b.Action("/rest/ip/dns/blocklist/hosts/action/fetch-now", obj{})
	time.Sleep(2 * time.Second)
	if al := l.b.alarms(); strings.Contains(fmt.Sprint(al), "dns-blocklist-failed:hosts") {
		t.Errorf("a recovered feed's alarm is back: %v", al)
	}
	if st := l.b.Status("/ip/dns/blocklist", "hosts"); !strings.HasPrefix(fmt.Sprint(st["state"]), "ok") {
		t.Errorf("after the good list: %v", st)
	}

	// Feeds gone: unbound answers every name from the upstream again.
	x = l.b.Begin()
	for _, n := range []string{"hosts", "domains", "rpzfeed"} {
		x.Del("/ip/dns/blocklist", n)
	}
	x.apply()
	l.control(t, "flush_zone", ".")
	if a := ask(ipv4, "ads.example.net", "A"); !a.has("192.0.2.91") {
		t.Errorf("with no feeds, ads.example.net: %s %v", a.status, a.records)
	}
}
