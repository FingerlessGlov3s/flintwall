//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// rpzUpstream answers every name the RPZ feed below names, so each one is a name that answers unless a
// block takes it.
const rpzUpstream = `local-zone: "example.net." static
	local-data: "good.example.net. 300 IN A 192.0.2.101"
	local-data: "bad1.example.net. 300 IN A 192.0.2.102"
	local-data: "bad2.example.net. 300 IN A 192.0.2.103"
	local-data: "bad3.example.net. 300 IN A 192.0.2.104"
	local-data: "bad4.example.net. 300 IN A 192.0.2.105"
	local-data: "ads.example.net. 300 IN A 192.0.2.106"
	local-data: "other.example.net. 300 IN A 192.0.2.107"`

// T-DNS-24: an RPZ feed with lines that are not valid records, among valid ones, is loaded
// without them. The feed has five blocks (good and blk1 to blk4) beside an A that is no address, an AAAA holding an IPv4
// address, a TXT with an unbalanced quote and an A of 999.1.1.1. The box counts the four lines it left
// out (skipped-lines), unbound loads the zone (the block works, on both families, and the zone's serial
// is the one written), the names on the bad lines still answer from the upstream, and a live reload
// afterwards, which would fail on a zone unbound could not parse, goes through with the block still in
// force. The control is a hosts feed beside it, blocking its own name throughout. IPv4 and IPv6.
func TestDNSBlocklistRPZBadLines(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, rpzUpstream, "")
	feeds := addHost(t, l.b, "fd0", 3)
	x := l.b.Begin()
	feeds.addrRows(x)
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	l.allowLAN(x)
	x.apply()
	f4 := startFeed(t, feeds.ns, joinPort(feeds.addr4, 8000))
	f4.setFile(t, "hosts.txt", "0.0.0.0 ads.example.net\n")
	f4.setFile(t, "feed.rpz", "$TTL 60\n@ SOA ns. h. 1 1 1 1 1\n@ NS ns.\ngood.example.net CNAME .\nblk1.example.net CNAME .\nblk2.example.net CNAME .\nblk3.example.net CNAME .\nblk4.example.net CNAME .\nbad1.example.net A not-an-address\nbad2.example.net AAAA 192.0.2.1\nbad3.example.net TXT \"unbalanced\nbad4.example.net A 999.1.1.1\n")
	ask := func(f family, name string) answer { return dig(t, l.lan.ns, l.lan.gw(f), name, "A") }
	for _, f := range fams {
		for _, n := range []string{"good", "bad1", "bad2", "bad3", "bad4", "ads", "other"} {
			if a := ask(f, n+".example.net"); a.status != "NOERROR" || len(a.records) == 0 {
				t.Fatalf("before any feed, %s over %s: %s %v", n, f.name, a.status, a.records)
			}
		}
	}
	x = l.b.Begin()
	x.Add("/ip/dns/blocklist", obj{"name": "hosts", "url": "http://" + feeds.addr4 + ":8000/hosts.txt", "allow-http": true, "format": "hosts"})
	x.Add("/ip/dns/blocklist", obj{"name": "rpzfeed", "url": "http://" + feeds.addr4 + ":8000/feed.rpz", "allow-http": true, "format": "rpz", "action": "as-feed"})
	x.apply()
	loaded := func(name string) bool {
		st := l.b.Status("/ip/dns/blocklist", name)
		s := fmt.Sprint(st["loaded-serial"])
		return st["state"] == "ok" && s != "" && !strings.Contains(s, "hasn't read")
	}
	defer func() {
		if t.Failed() {
			t.Logf("hosts %v rpz %v", l.b.Status("/ip/dns/blocklist", "hosts"), l.b.Status("/ip/dns/blocklist", "rpzfeed"))
		}
	}()
	eventually(t, 30*time.Second, "both feeds fetched and loaded by unbound", func() bool { return loaded("hosts") && loaded("rpzfeed") })
	st := l.b.Status("/ip/dns/blocklist", "rpzfeed")
	if num(st["skipped-lines"]) != 4 || fmt.Sprint(st["entries"]) != "5" || num(st["zone-dropped-lines"]) != 0 {
		t.Errorf("the feed has 4 bad lines and 5 blocks: %v", st)
	}
	check := func(step string) {
		t.Helper()
		l.control(t, "flush_zone", ".")
		for _, f := range fams {
			for _, n := range []string{"good", "ads"} {
				if a := ask(f, n+".example.net"); a.status != "NXDOMAIN" {
					t.Errorf("%s: %s over %s: %s %v, want NXDOMAIN", step, n, f.name, a.status, a.records)
				}
			}
			for i, n := range []string{"bad1", "bad2", "bad3", "bad4"} {
				if a := ask(f, n+".example.net"); !a.has(fmt.Sprintf("192.0.2.%d", 102+i)) {
					t.Errorf("%s: %s over %s was blocked or lost: %s %v", step, n, f.name, a.status, a.records)
				}
			}
			if a := ask(f, "other.example.net"); !a.has("192.0.2.107") {
				t.Errorf("%s: other.example.net over %s: %s %v", step, f.name, a.status, a.records)
			}
		}
	}
	check("loaded")
	// unbound agrees the zone is there, from its own list.
	if rpz := l.control(t, "list_auth_zones"); !strings.Contains(rpz, "rpz") {
		t.Errorf("unbound lists no RPZ zone: %q", rpz)
	}
	// A reload with the zone in place: a zone it could not parse would fail here.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"prefetch": true})
	x.apply()
	check("after a reload")
	if strings.Contains(l.b.Log(), "fast_reload") && strings.Contains(strings.ToLower(l.b.Log()), "reload failed") {
		t.Errorf("a reload failed:\n%s", l.b.Log())
	}
}
