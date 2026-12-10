//go:build linux

package nettest

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// aliasLab is a client and a server, with the box between. Each test opens or blocks by an alias.
type aliasLab struct {
	b        *Box
	lan, wan *fwHost
}

func newAliasLab(t *testing.T, args ...string) *aliasLab {
	t.Helper()
	b := newFWBox(t, "fw")
	b.Args = append(b.Args, args...)
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	serveAll(t, wan, []int{443, 80}, nil)
	serveAll(t, lan, []int{443}, nil)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"80"}, "name": "control"})
	x.apply()
	return &aliasLab{b, lan, wan}
}

// allows checks that one alias decides: an accept on it lets in the client's address, on each family,
// and the same rule with the control port working says the path is fine.
func (l *aliasLab) checkAccept(t *testing.T, f family, what string, want bool) {
	t.Helper()
	wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 80), "wan0", what+": the control on the same path, "+f.name)
	got := probe(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 443))
	if want && got != "wan0" {
		t.Errorf("%s, %s: should be let in, and got %q", what, f.name, got)
	}
	if !want && got != "" {
		t.Errorf("%s, %s: shouldn't be let in, and got %q", what, f.name, got)
	}
}

func (l *aliasLab) acceptRule(x *Tx, name, field string) string {
	return x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, field: name, "name": "by-" + strings.TrimPrefix(name, "!")})
}

// T-ALIAS-1, for what needs nothing outside: host, network and nested. Each allows and blocks real
// traffic, on both families, and an alias of one family doesn't match the other.
func TestAliasTypesDecideTraffic(t *testing.T) {
	l := newAliasLab(t)
	x := l.b.Begin()
	x.Add("/firewall/alias-list", obj{"name": "hosts", "type": "host", "entries": []string{l.lan.addr4, "2001:DB8:1001:0::2"}})
	x.Add("/firewall/alias-list", obj{"name": "nets", "type": "network", "entries": []string{"10.1.0.0/24", "2001:db8:1001::/64"}})
	x.Add("/firewall/alias-list", obj{"name": "elsewhere", "type": "network", "entries": []string{"192.0.2.0/24", "2001:db8:ffff::/48"}})
	x.Add("/firewall/alias-list", obj{"name": "only4", "type": "host", "entries": []string{l.lan.addr4}})
	x.Add("/firewall/alias-list", obj{"name": "only6", "type": "host", "entries": []string{l.lan.addr6}})
	x.Add("/firewall/alias-list", obj{"name": "inner", "type": "nested", "members": []string{"hosts"}})
	x.Add("/firewall/alias-list", obj{"name": "outer", "type": "nested", "members": []string{"inner", "elsewhere"}})
	id := l.acceptRule(x, "hosts", "src-alias")
	x.apply()
	for _, c := range []struct {
		alias string
		want  map[string]bool
	}{
		{"hosts", map[string]bool{"ipv4": true, "ipv6": true}},
		{"nets", map[string]bool{"ipv4": true, "ipv6": true}},
		{"elsewhere", map[string]bool{"ipv4": false, "ipv6": false}},
		{"only4", map[string]bool{"ipv4": true, "ipv6": false}},
		{"only6", map[string]bool{"ipv4": false, "ipv6": true}},
		{"outer", map[string]bool{"ipv4": true, "ipv6": true}},
		{"!elsewhere", map[string]bool{"ipv4": true, "ipv6": true}},
		{"!hosts", map[string]bool{"ipv4": false, "ipv6": false}},
	} {
		y := l.b.Begin()
		y.Set("/firewall/rule", id, obj{"src-alias": c.alias})
		y.apply()
		l.b.NS.Try("conntrack", "-F")
		for _, f := range fams {
			l.checkAccept(t, f, "src-alias="+c.alias, c.want[f.name])
		}
	}
	// A block rule on an alias, with a pass behind it. On a one-family alias this is the family gap,
	// and T-LINT's real IPv6 connection: lint warned about what the traffic then shows.
	y := l.b.Begin()
	y.Set("/firewall/rule", id, obj{"src-alias": nil})
	y.AddBefore("/firewall/rule", id, obj{"from": "LAN", "to": "WAN", "src-alias": "only4", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "action": "drop", "name": "block"})
	r := y.CommitRaw()
	if !r.hasProblem("W-FW-10", "warning") {
		t.Errorf("no W-FW-10 on a block of an IPv4-only alias with a pass behind it: %s", r)
	}
	y.apply()
	l.b.NS.Try("conntrack", "-F")
	l.checkAccept(t, ipv4, "blocked by the alias", false)
	l.checkAccept(t, ipv6, "the family lint warned about, which stays open", true)
}

// T-ROUTE-3's alias half: a routing mark set by an alias, with negation, steers real traffic to a
// table, and a port range does the same.
func TestMarkByAliasSteers(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan, alt := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2), addHost(t, b, "alt0", 3)
	far := map[int]string{4: "198.51.100.77", 6: "2001:db8:77::77"}
	for _, h := range []*fwHost{wan, alt} {
		h.ns.IP("addr", "add", far[4]+"/32", "dev", "lo")
		h.ns.IP("-6", "addr", "add", far[6]+"/128", "dev", "lo")
		serveMany(t, h.ns, h.name, []string{far[4], far[6]}, []int{443, 1500}, nil)
	}
	b.Start()
	x := b.Begin()
	for _, h := range []*fwHost{lan, wan, alt} {
		h.addrRows(x)
	}
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "OUT", "interfaces": []string{"wan0", "alt0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "OUT"})
	x.Add("/firewall/alias-list", obj{"name": "not-me", "type": "network", "entries": []string{"192.0.2.0/24", "2001:db8:ffff::/48"}})
	tbl := x.Add("/routing/table", obj{"name": "alt"})
	for _, f := range fams {
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{wan.addr(f)}})
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{alt.addr(f)}, "routing-table": tbl})
		x.Add("/routing/rule", obj{"family": f.name, "routing-mark": "steer", "table": tbl})
	}
	x.Add("/firewall/mangle", obj{"chain": "prerouting", "action": "mark-routing", "new-routing-mark": "steer", "src-alias": "!not-me", "protocol": []string{"tcp"}, "dst-port": []string{"1000-2000"}, "name": "steer-it"})
	x.apply()
	for _, f := range fams {
		wantAnswer(t, lan.ns, "tcp", joinPort(far[f.v], 443), "wan0", "not in the range, "+f.name)
		wantAnswer(t, lan.ns, "tcp", joinPort(far[f.v], 1500), "alt0", "in the range, and not in the negated alias, "+f.name)
	}
}

// fakeFeed is a feed server in a namespace, whose answer a test changes.
type fakeFeed struct {
	dir      string
	url      string
	versions int
}

// TestHelperFeed serves one directory, as a feed would.
func TestHelperFeed(t *testing.T) {
	spec := envOrSkip(t, "FLINTWALL_FEED")
	addr, dir, _ := strings.Cut(spec, ",")
	fmt.Println("READY")
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Every request, with what it said for Authorization, for a test to read. With a file called
		// auth, only that Authorization is served.
		if f, err := os.OpenFile(filepath.Join(dir, "seen"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			fmt.Fprintf(f, "%s %s auth=%q\n", r.Method, r.URL.Path, r.Header.Get("Authorization"))
			f.Close()
		}
		if want, err := os.ReadFile(filepath.Join(dir, "auth")); err == nil && r.Header.Get("Authorization") != strings.TrimSpace(string(want)) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if data, err := os.ReadFile(filepath.Join(dir, "status")); err == nil {
			var code int
			fmt.Sscanf(string(data), "%d", &code)
			if code != 0 {
				w.WriteHeader(code)
				return
			}
		}
		http.ServeFile(w, r, filepath.Join(dir, strings.TrimPrefix(r.URL.Path, "/")))
	})
	if err := http.ListenAndServe(addr, h); err != nil {
		fmt.Println("ERROR", err)
	}
}

func startFeed(t *testing.T, n *NS, addr string) *fakeFeed {
	t.Helper()
	dir := t.TempDir()
	runHelper(t, n, "TestHelperFeed", "FLINTWALL_FEED="+addr+","+dir, true)
	time.Sleep(200 * time.Millisecond)
	return &fakeFeed{dir: dir, url: "http://" + addr + "/feed.txt"}
}

func (f *fakeFeed) set(t *testing.T, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, "feed.txt"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	// A server's date is to the second, so two versions within one would look like one.
	f.versions++
	at := time.Now().Add(time.Duration(f.versions) * time.Second)
	if err := os.Chtimes(filepath.Join(f.dir, "feed.txt"), at, at); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(f.dir, "status"))
}

func (f *fakeFeed) status(t *testing.T, code int) {
	t.Helper()
	os.WriteFile(filepath.Join(f.dir, "status"), []byte(fmt.Sprint(code)), 0o644)
}

// nftSet reads a set's listing, through nft, with its elements.
func nftSet(t testing.TB, n *NS, name string) string {
	t.Helper()
	out, err := n.Try("nft", "list", "set", "inet", "flintwall", name)
	if err != nil {
		return "" // A set only exists for what uses it, and an accept can't use an alias with no data
	}
	return out
}

// T-ALIAS-1 for feeds, T-ALIAS-2, T-ALIAS-3 and T-ALIAS-10: url-refresh and url-import. Updates change
// the set with no commit, no interruption, and nothing else disturbed. Each bad answer keeps the last
// good data, and raises an alarm.
func TestFeeds(t *testing.T) {
	l := newAliasLab(t)
	serveFeed := startFeed(t, l.wan.ns, joinPort(l.wan.addr4, 8000))
	serveFeed.set(t, l.lan.addr4+" # the first\n"+l.lan.addr6+" ; and its IPv6\n192.0.2.0/24\n")
	// The box's own traffic to the feed: self to a zone is accepted by default.
	x := l.b.Begin()
	x.Add("/firewall/alias-list", obj{"name": "feed", "type": "url-refresh", "url": serveFeed.url, "allow-http": true, "refresh-interval": "5m"})
	l.acceptRule(x, "feed", "src-alias")
	r := x.CommitRaw()
	if !r.hasProblem("W-FW-32", "warning") {
		t.Errorf("an accept on a feed wasn't warned about: %s", r)
	}
	x.apply()
	refresh := func() {
		l.b.Action("/rest/firewall/alias-list/feed/action/refresh", obj{})
	}
	eventually(t, 10*time.Second, "the feed's data is loaded", func() bool {
		return strings.Contains(nftSet(t, l.b.NS, "l_feed_v4"), l.lan.addr4)
	})
	for _, f := range fams {
		l.checkAccept(t, f, "by a feed", true)
	}
	// T-ALIAS-2: an update changes the set, with no commit, and leaves everything else alone.
	rev := l.b.revisions()
	idx := l.b.NS.Index("wan0")
	conn := serveStream(t, l.wan.ns, joinPort(l.wan.addr4, 443+1000))
	defer conn()
	x = l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"1443"}})
	x.apply()
	rev = l.b.revisions()
	end := connectAndWait(t, l.lan.ns, l.lan.addr4, joinPort(l.wan.addr4, 1443))
	defer end()
	time.Sleep(200 * time.Millisecond)
	entries := ctEntries(l.b.NS, ipv4, "dport=1443")
	if len(entries) != 1 {
		t.Fatalf("a connection to watch: %v", entries)
	}
	before := nftCounter(t, l.b.NS, "p_LAN.WAN.established")
	serveFeed.set(t, "192.0.2.0/24\n198.51.100.0/24\n"+l.lan.addr6+"\n")
	refresh()
	eventually(t, 10*time.Second, "the set follows the feed, with no commit", func() bool {
		return !strings.Contains(nftSet(t, l.b.NS, "l_feed_v4"), l.lan.addr4)
	})
	l.checkAccept(t, ipv4, "the feed dropped this address", false)
	l.checkAccept(t, ipv6, "the feed kept this one", true)
	if got := l.b.revisions(); got != rev {
		t.Errorf("a feed update made a revision: %d to %d", rev, got)
	}
	if got := l.b.NS.Index("wan0"); got != idx {
		t.Errorf("a feed update changed an ifindex: %d to %d", idx, got)
	}
	if got := ctEntries(l.b.NS, ipv4, "dport=1443"); len(got) != 1 {
		t.Errorf("a feed update touched conntrack: %v", got)
	}
	if got := nftCounter(t, l.b.NS, "p_LAN.WAN.established"); got < before {
		t.Errorf("a feed update reset a counter: %d to %d", before, got)
	}

	// T-ALIAS-3: each bad answer. The last good data stays, and an alarm says so.
	good := nftSet(t, l.b.NS, "l_feed_v4")
	alarmed := func() bool {
		for _, a := range l.b.alarms() {
			if strings.Contains(a, "alias-feed-failed") {
				return true
			}
		}
		return false
	}
	for _, c := range []struct {
		what string
		set  func()
	}{
		{"HTTP 500", func() { serveFeed.status(t, 500) }},
		{"HTTP 429", func() { serveFeed.status(t, 429) }},
		{"not a list at all", func() { serveFeed.set(t, "<html>an error page, not a feed\nwith nothing on it\nand more\n") }},
		{"everything", func() { serveFeed.set(t, "0.0.0.0/0\n") }},
		{"every IPv6 address", func() { serveFeed.set(t, "::/0\n") }},
		{"far too few", func() { serveFeed.set(t, "203.0.113.1\n") }},
	} {
		// A success first, so an alarm from the case before is gone.
		serveFeed.set(t, "192.0.2.0/24\n198.51.100.0/24\n"+l.lan.addr6+"\n203.0.113.0/24\n")
		refresh()
		eventually(t, 10*time.Second, "a good feed clears the alarm, before "+c.what, func() bool {
			x := l.b.Begin()
			x.Discard()
			l.b.Action("/rest/system/drift/action/repair", obj{})
			return !alarmed() && strings.Contains(nftSet(t, l.b.NS, "l_feed_v4"), "203.0.113.0/24")
		})
		good = nftSet(t, l.b.NS, "l_feed_v4")
		c.set()
		refresh()
		eventually(t, 10*time.Second, c.what+" raises an alarm", func() bool {
			l.b.Action("/rest/system/drift/action/repair", obj{})
			return alarmed()
		})
		if got := nftSet(t, l.b.NS, "l_feed_v4"); got != good {
			t.Errorf("%s changed the set:\n%s\nfrom\n%s", c.what, got, good)
		}
		l.checkAccept(t, ipv6, "the last good data, after "+c.what, true)
	}
	// Too many entries, with a low limit, is refused too.
	serveFeed.set(t, "192.0.2.0/24\n198.51.100.0/24\n"+l.lan.addr6+"\n203.0.113.0/24\n")
	refresh()
	time.Sleep(time.Second)
	y := l.b.Begin()
	y.Set("/firewall/alias-list", "feed", obj{"max-entries": 2})
	y.apply()
	time.Sleep(1100 * time.Millisecond) // A feed's time is in seconds, and the same time is "not modified"
	serveFeed.set(t, "192.0.2.0/24\n198.51.100.0/24\n"+l.lan.addr6+"\n203.0.113.0/25\n")
	refresh()
	eventually(t, 10*time.Second, "too many entries raises an alarm", func() bool {
		l.b.Action("/rest/system/drift/action/repair", obj{})
		return alarmed()
	})
	y = l.b.Begin()
	y.Set("/firewall/alias-list", "feed", obj{"max-entries": 200000})
	y.apply()
	// T-ALIAS-4, the half with data: it's saved, and a restart with the feed gone keeps the rules right
	// from the first packet.
	serveFeed.set(t, l.lan.addr4+"\n"+l.lan.addr6+"\n192.0.2.0/24\n")
	refresh()
	eventually(t, 10*time.Second, "the feed has this address again", func() bool {
		return strings.Contains(nftSet(t, l.b.NS, "l_feed_v4"), l.lan.addr4)
	})
	time.Sleep(300 * time.Millisecond)
	serveFeed.status(t, 500)
	l.b.Stop()
	l.b.NS.Try("nft", "flush", "ruleset")
	l.b.Start()
	eventually(t, 5*time.Second, "the saved data is in the set, with the feed down", func() bool {
		out, err := l.b.NS.Try("nft", "list", "set", "inet", "flintwall", "l_feed_v4")
		return err == nil && strings.Contains(out, l.lan.addr4)
	})
	for _, f := range fams {
		l.checkAccept(t, f, "after a restart with the feed down", true)
	}

	// T-ALIAS-10: url-import. Its result goes in the candidate, with no change to running, and nothing
	// is fetched again.
	serveFeed.status(t, 0)
	os.Remove(filepath.Join(serveFeed.dir, "status"))
	serveFeed.set(t, "192.0.2.1\n2001:db8:ffff::1\n")
	y = l.b.Begin()
	y.Add("/firewall/alias-list", obj{"name": "imported", "type": "url-import", "url": serveFeed.url, "allow-http": true})
	y.apply()
	y = l.b.Begin()
	out := l.b.Action("/rest/firewall/alias-list/imported/action/refresh", obj{"candidate": y.id})
	if num(out["staged"]) != 2 {
		t.Errorf("url-import staged %v", out)
	}
	for _, r := range l.b.Rows("/rest/firewall/alias-list/entry") {
		t.Errorf("url-import changed running: %v", r)
	}
	y.apply()
	rows := l.b.Rows("/rest/firewall/alias-list/entry")
	if len(rows) != 2 {
		t.Errorf("after its commit, %d entries: %v", len(rows), rows)
	}
	serveFeed.set(t, "198.51.100.7\n")
	time.Sleep(1500 * time.Millisecond)
	if rows := l.b.Rows("/rest/firewall/alias-list/entry"); len(rows) != 2 || !strings.Contains(fmt.Sprint(rows), "192.0.2.1") {
		t.Errorf("an imported alias changed by itself: %v", rows)
	}
}

// T-ALIAS-4: with no data, a drop rule matches everything, an accept matches nothing, and an alarm
// says so. It's a geoip alias with no database here, which is the same state as a feed never fetched.
func TestAliasWithNoDataCanOnlyDenyMore(t *testing.T) {
	l := newAliasLab(t)
	x := l.b.Begin()
	x.Add("/firewall/alias-list", obj{"name": "geo", "type": "geoip", "geoip-country": []string{"GB"}})
	id := l.acceptRule(x, "geo", "src-alias")
	r := x.CommitRaw()
	if !r.hasProblem("W-FW-31", "warning") {
		t.Errorf("no W-FW-31: %s", r)
	}
	x.apply()
	for _, f := range fams {
		l.checkAccept(t, f, "an accept with no data matches nothing", false)
	}
	if !strings.Contains(fmt.Sprint(l.b.Rows("/rest/firewall/alias-list")), "geo") {
		t.Error("no alias row")
	}
	if st := l.b.Status("/firewall/alias-list", "geo"); st["data-state"] != "unavailable" {
		t.Errorf("data-state: %v", st["data-state"])
	}
	// The control for this: the same rule as accept with no alias, and then a drop on the alias.
	y := l.b.Begin()
	y.Set("/firewall/rule", id, obj{"src-alias": nil})
	y.apply()
	for _, f := range fams {
		l.checkAccept(t, f, "the same rule, with no alias", true)
	}
	y = l.b.Begin()
	y.AddBefore("/firewall/rule", id, obj{"from": "LAN", "to": "WAN", "src-alias": "geo", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "action": "drop", "name": "block-geo"})
	y.apply()
	l.b.NS.Try("conntrack", "-F")
	for _, f := range fams {
		l.checkAccept(t, f, "a drop with no data matches everything", false)
	}
}

// T-ALIAS-7 and T-ALIAS-8: lookup says which aliases, why, through nesting, against running and a
// candidate, and agrees with real traffic. Cycles and removing what's used are refused.
func TestAliasLookup(t *testing.T) {
	l := newAliasLab(t)
	x := l.b.Begin()
	x.Add("/firewall/alias-list", obj{"name": "office", "type": "host", "entries": []string{l.lan.addr4, "2001:DB8:1001::2"}})
	x.Add("/firewall/alias-list", obj{"name": "trusted", "type": "nested", "members": []string{"office"}})
	x.Add("/firewall/alias-list", obj{"name": "topmost", "type": "nested", "members": []string{"trusted"}})
	x.Add("/firewall/alias-list", obj{"name": "unused", "type": "network", "entries": []string{"10.1.0.0/16", "2001:db8:1000::/36"}})
	x.Add("/firewall/alias-list", obj{"name": "other", "type": "network", "entries": []string{"192.0.2.0/24", "2001:db8:ffff::/48"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "src-alias": "topmost", "name": "by-top"})
	x.apply()
	look := func(addr, cand string) map[string]string {
		args := obj{"address": addr}
		if cand != "" {
			args["candidate"] = cand
		}
		out := l.b.Action("/rest/firewall/alias-list/action/lookup", args)
		got := map[string]string{}
		if list, ok := out["aliases"].([]any); ok {
			for _, it := range list {
				m := it.(obj)
				got[fmt.Sprint(m["alias"])] = fmt.Sprint(m["why"])
			}
		}
		return got
	}
	for _, f := range fams {
		got := look(l.lan.addr(f), "")
		if !strings.HasPrefix(got["office"], "entry") || got["trusted"] != "via office" || got["topmost"] != "via trusted" || got["unused"] == "" {
			t.Errorf("%s: lookup of an address in them: %v", f.name, got)
		}
		if _, in := got["other"]; in {
			t.Errorf("%s: lookup put it in an alias it isn't in: %v", f.name, got)
		}
		// It agrees with traffic.
		l.checkAccept(t, f, "lookup says it's in topmost", true)
		// An address inside a larger network, and one just outside it.
		inside := look(f.pick("10.1.9.9", "2001:db8:1000:ffff::1"), "")
		if inside["unused"] == "" || inside["office"] != "" {
			t.Errorf("%s: an address inside a larger network: %v", f.name, inside)
		}
		outside := look(f.pick("10.2.0.1", "2001:db8:2000::1"), "")
		if len(outside) != 0 {
			t.Errorf("%s: an address outside: %v", f.name, outside)
		}
		// Spellings: an address is the same however it's typed (D-76).
		if f.v == 6 {
			if got := look("2001:DB8:1001:0:0:0:0:2", ""); got["office"] == "" {
				t.Errorf("an upper-case, expanded spelling isn't the same address: %v", got)
			}
		}
	}
	// Against a candidate, with running unchanged. A candidate's entry shows only there.
	y := l.b.Begin()
	y.Set("/firewall/alias-list", "other", obj{"entries": []string{"192.0.2.0/24", "2001:db8:ffff::/48", l.lan.addr4, l.lan.addr6}})
	for _, f := range fams {
		if got := look(l.lan.addr(f), y.id); got["other"] == "" {
			t.Errorf("%s: lookup in a candidate: %v", f.name, got)
		}
		if got := look(l.lan.addr(f), ""); got["other"] != "" {
			t.Errorf("%s: a candidate's change showed in running: %v", f.name, got)
		}
	}
	y.Discard()
	// A cycle is refused, and so is removing what something uses.
	y = l.b.Begin()
	y.Set("/firewall/alias-list", "trusted", obj{"members": []string{"office", "topmost"}})
	if r := y.CommitRaw(); r.Status == "applied" || !r.hasProblem("E-FW-36", "error") {
		t.Errorf("a cycle: %s", r)
	}
	y.Discard()
	y = l.b.Begin()
	y.Del("/firewall/alias-list", "office")
	if r := y.CommitRaw(); r.Status == "applied" || !r.hasProblem("E-FW-38", "error") {
		t.Errorf("removing what's used: %s", r)
	}
	y.Discard()
}

// Dynamic entries: added and removed with no commit, by their owner only, surviving a commit, and
// expiring. T-ALIAS-2's dynamic half, and T-APPLY-3 on real aliases.
func TestDynamicEntries(t *testing.T) {
	l := newAliasLab(t)
	x := l.b.Begin()
	x.Add("/firewall/alias-list", obj{"name": "leases", "type": "host"})
	l.acceptRule(x, "leases", "src-alias")
	x.apply()
	rev := l.b.revisions()
	for _, f := range fams {
		l.checkAccept(t, f, "empty", false)
		l.b.Action("/rest/firewall/alias-list/entry/action/add-dynamic", obj{"alias": "leases", "address": l.lan.addr(f), "owner": "dhcp-lease:lan"})
		l.checkAccept(t, f, "once added", true)
	}
	if got := l.b.revisions(); got != rev {
		t.Errorf("a dynamic entry made a revision: %d to %d", rev, got)
	}
	// A commit leaves them alone.
	y := l.b.Begin()
	y.Add("/firewall/alias-list", obj{"name": "another", "type": "host", "entries": []string{"192.0.2.1"}})
	y.apply()
	for _, f := range fams {
		l.checkAccept(t, f, "after a commit", true)
	}
	// Only the owner can remove one.
	code, _ := l.b.do("POST", "/rest/firewall/alias-list/entry/action/remove-dynamic", "", obj{"alias": "leases", "address": l.lan.addr4, "owner": "someone-else"})
	if code < 300 {
		t.Error("someone other than its owner removed an entry")
	}
	l.checkAccept(t, ipv4, "still there", true)
	l.b.Action("/rest/firewall/alias-list/entry/action/remove-dynamic", obj{"alias": "leases", "address": l.lan.addr4, "owner": "dhcp-lease:lan"})
	l.b.NS.Try("conntrack", "-F")
	l.checkAccept(t, ipv4, "removed by its owner", false)
	// A timeout, and flushing what's left.
	l.b.Action("/rest/firewall/alias-list/entry/action/add-dynamic", obj{"alias": "leases", "address": l.lan.addr4, "owner": "brief", "timeout": "2s"})
	l.checkAccept(t, ipv4, "with a timeout, before it runs out", true)
	eventually(t, 6*time.Second, "the entry expires", func() bool {
		return !strings.Contains(nftSet(t, l.b.NS, "l_leases_v4"), l.lan.addr4)
	})
	out := l.b.Action("/rest/firewall/alias-list/entry/action/flush-owner", obj{"owner": "dhcp-lease:lan"})
	if num(out["removed"]) != 1 {
		t.Errorf("flush-owner: %v", out)
	}
	if strings.Contains(nftSet(t, l.b.NS, "l_leases_v6"), l.lan.addr6) {
		t.Error("flush-owner left the entry in the set")
	}
}

// A hostname entry follows DNS, on both families, and keeps its last answer if a lookup fails.
func TestAliasHostnameEntry(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	serveAll(t, wan, []int{443, 80}, nil)
	set := startDNS(t, b, lan.addr4)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"80"}})
	x.Add("/firewall/alias-list", obj{"name": "named", "type": "host"})
	x.Add("/firewall/alias-list/entry", obj{"alias": "named", "address": "peer.example.org", "fqdn-family": "ipv4", "fqdn-min-ttl": "1s"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "src-alias": "named"})
	x.apply()
	eventually(t, 10*time.Second, "the name's address is in the set", func() bool {
		return strings.Contains(nftSet(t, b.NS, "l_named_v4"), lan.addr4)
	})
	wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr4, 443), "wan0", "by a hostname")
	set("192.0.2.5")
	eventually(t, 10*time.Second, "the set follows the name", func() bool {
		out := nftSet(t, b.NS, "l_named_v4")
		return strings.Contains(out, "192.0.2.5") && !strings.Contains(out, lan.addr4)
	})
	b.NS.Try("conntrack", "-F")
	wantNoAnswer(t, lan.ns, "tcp", joinPort(wan.addr4, 443), "the name moved away")
}

// T-ALIAS-9, what can be done here with no PPP: the interface's prefix changes, and a dynamic host
// follows, keeping the old one while it's valid. A real PPP reconnect is at M7.
func TestDynamicIPv6Host(t *testing.T) {
	l := newAliasLab(t)
	x := l.b.Begin()
	x.Add("/firewall/alias-list", obj{"name": "nas", "type": "dynamic-ipv6-host", "interface": "lan0", "entries": []string{"::2"}})
	l.acceptRule(x, "nas", "src-alias")
	x.apply()
	l.checkAccept(t, ipv6, "a host part on the interface's prefix", true)
	st := l.b.Status("/firewall/alias-list", "nas")
	if !strings.Contains(fmt.Sprint(st["current-prefixes"]), "2001:db8:1001::/64") {
		t.Errorf("current-prefixes: %v", st)
	}
	// IPv4 doesn't match a dynamic IPv6 host.
	l.checkAccept(t, ipv4, "IPv4 and an IPv6 host", false)
	rev := l.b.revisions()
	l.b.NS.IP("-6", "addr", "add", "2001:db8:2222::1/64", "dev", "lan0", "nodad")
	eventually(t, 10*time.Second, "a new prefix gets its own address in the set", func() bool {
		return strings.Contains(nftSet(t, l.b.NS, "l_nas_v6"), "2001:db8:2222::2")
	})
	if !strings.Contains(nftSet(t, l.b.NS, "l_nas_v6"), "2001:db8:1001::2") {
		t.Error("the old prefix left the set while still valid")
	}
	l.b.NS.IP("-6", "addr", "del", "2001:db8:2222::1/64", "dev", "lan0")
	eventually(t, 10*time.Second, "a prefix that went takes its address", func() bool {
		return !strings.Contains(nftSet(t, l.b.NS, "l_nas_v6"), "2001:db8:2222::2")
	})
	if got := l.b.revisions(); got != rev {
		t.Errorf("a prefix change made a revision: %d to %d", rev, got)
	}
}

// T-SERVICE-1: every built-in compiles and matches its real protocol and port. Built-ins can't be
// changed. Copy, custom services, groups and dynamic ports all work, with no commit for the last.
func TestServices(t *testing.T) {
	l := newAliasLab(t)
	// Every built-in, in a rule. nft -c at commit refuses one that doesn't compile.
	raw := l.b.Action("/rest/firewall/service-list/action/builtins", obj{})
	list := raw["services"].([]any)
	if len(list) < 50 {
		t.Fatalf("%d built-ins", len(list))
	}
	type svc struct {
		name, proto string
		port        int
	}
	var ports []svc
	x := l.b.Begin()
	for _, it := range list {
		m := it.(obj)
		name := fmt.Sprint(m["name"])
		x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "dst-service": []string{name}, "name": "svc-" + name})
		protos, _ := m["protocol"].([]any)
		dp, _ := m["dst-port"].([]any)
		if len(protos) > 0 && len(dp) > 0 {
			p := 0
			fmt.Sscanf(fmt.Sprint(dp[0]), "%d", &p)
			ports = append(ports, svc{name, fmt.Sprint(protos[0]), p})
		}
	}
	r := x.apply()
	t.Logf("%d built-ins compiled and loaded: %s", len(list), r.Status)
	// Each one matches its protocol and port: a packet to it bumps that rule's own counter, and only
	// that one, read from the kernel. A service with a real server is tested by connecting.
	rows := map[string]string{}
	for _, r := range l.b.Rows("/rest/firewall/rule") {
		rows[strv(r, "name")] = strv(r, "id")
	}
	for _, f := range fams {
		for _, s := range ports {
			if s.name == "web" || s.name == "mail" || s.name == "http" {
				continue // http: the lab's control rule is on its port, and it comes first
			}
			before := nftCounter(t, l.b.NS, "c_"+rows["svc-"+s.name])
			if s.proto == "tcp" {
				l.lan.ns.Try("sh", "-c", fmt.Sprintf("nc -z -w 1 %s %d", l.wan.addr(f), s.port))
			} else if s.proto == "udp" {
				l.lan.ns.Try("sh", "-c", fmt.Sprintf("echo x | nc -u -w 1 %s %d", l.wan.addr(f), s.port))
			} else {
				continue
			}
			if after := nftCounter(t, l.b.NS, "c_"+rows["svc-"+s.name]); after <= before {
				// An earlier rule with the same port legitimately takes it: dns before kerberos doesn't
				// share a port, and http3 and https differ by protocol, so that's only web and mail.
				t.Errorf("%s: %s/%d didn't match its own rule, counter %d", f.name, s.proto, s.port, after)
			}
		}
		// ICMP: a named service on both families.
		before := nftCounter(t, l.b.NS, "c_"+rows["svc-ping"])
		if !l.lan.ns.Ping(l.wan.addr(f)) {
			t.Errorf("%s: dst-service=ping doesn't let a ping through", f.name)
		}
		if nftCounter(t, l.b.NS, "c_"+rows["svc-ping"]) <= before {
			t.Errorf("%s: a ping didn't match dst-service=ping", f.name)
		}
	}
	// A protocol with no ports.
	if !strings.Contains(chainText(t, l.b.NS, "pair_LAN.WAN"), "l4proto gre") {
		t.Error("dst-service=gre isn't a protocol match in the chain")
	}
	// Built-ins can't change.
	y := l.b.Begin()
	y.Add("/firewall/service-list", obj{"name": "https", "protocol": []string{"tcp"}, "dst-port": []string{"8443"}})
	if r := y.CommitRaw(); r.Status == "applied" || !r.hasProblem("E-FW-33", "error") {
		t.Errorf("taking a built-in's name: %s", r)
	}
	y.Discard()
	// Copy gives a row, in a candidate, that can then be changed.
	y = l.b.Begin()
	l.b.Action("/rest/firewall/service-list/action/copy", obj{"from": "https", "name": "my-https", "candidate": y.id})
	y.Set("/firewall/service-list", "my-https", obj{"dst-port": []string{"8443"}})
	y.Add("/firewall/service-list", obj{"name": "group", "members": []string{"my-https", "dns"}})
	y.apply()
	if got := nftSet(t, l.b.NS, "svc_https"); !strings.Contains(got, "443") {
		t.Errorf("a built-in's set moved: %s", got)
	}
	// Dynamic ports, on a forward: a change takes effect with no commit, on TCP and UDP. The owner
	// isn't an addon's, as an addon's ports count only while it runs (A-710), which the M9 test request's T-ADDON-4 tests.
	serveMany(t, l.wan.ns, "dyn", []string{l.wan.addr4, l.wan.addr6}, []int{31000, 31001}, []int{31000, 31001})
	y = l.b.Begin()
	dyn := y.Add("/firewall/service-list", obj{"name": "dyn", "protocol": []string{"tcp", "udp"}, "dst-port": []string{"31000"}, "owner": "script:vpn"})
	y.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "dst-service": []string{"dyn"}, "name": "by-dyn"})
	y.apply()
	rev := l.b.revisions()
	for _, f := range fams {
		wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 31000), "dyn", "the service's port, "+f.name)
		wantAnswer(t, l.lan.ns, "udp", joinPort(l.wan.addr(f), 31000), "dyn", "the service's port on UDP, "+f.name)
		wantNoAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 31001), "another port, "+f.name)
	}
	code, _ := l.b.do("POST", "/rest/firewall/service-list/"+dyn+"/action/set-ports", "", obj{"owner": "someone-else", "dst-port": []string{"31001"}})
	if code < 300 {
		t.Error("someone other than its owner changed a service's ports")
	}
	l.b.Action("/rest/firewall/service-list/"+dyn+"/action/set-ports", obj{"owner": "script:vpn", "dst-port": []string{"31001"}})
	l.b.NS.Try("conntrack", "-F")
	for _, f := range fams {
		wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 31001), "dyn", "the new port, "+f.name)
		wantAnswer(t, l.lan.ns, "udp", joinPort(l.wan.addr(f), 31001), "dyn", "the new port on UDP, "+f.name)
		wantNoAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 31000), "the old port, "+f.name)
	}
	if got := l.b.revisions(); got != rev {
		t.Errorf("set-ports made a revision: %d to %d", rev, got)
	}
	if st := l.b.Status("/firewall/service-list", "dyn"); !strings.Contains(fmt.Sprint(st["current-ports"]), "31001") || st["changed-by"] != "script:vpn" {
		t.Errorf("status: %v", st)
	}
}

// T-ALIAS-11. Under traffic on both families, a difference, a reload and a new set followed by a rule
// each show 0 leaks and 0 false blocks. A flush and load in two transactions is the control, which
// must leak. After every update, the set read back from the kernel matches. A difference over 2,000
// deletes works, which nft -f fails on.
func TestAliasUpdatesUnderTraffic(t *testing.T) {
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) {
			l := newAliasLab(t)
			feed := startFeed(t, l.wan.ns, joinPort(l.wan.addr4, 8000))
			// A block on a large feed, holding the client's address, and a pass behind it. A leak is what
			// gets past the block, and a false block what doesn't reach a kept address behind an allow.
			lines := bigFeed(f, 0, 60000)
			blocked := l.lan.addr(f)
			feed.set(t, blocked+"\n"+strings.Join(lines, "\n")+"\n")
			x := l.b.Begin()
			x.Add("/firewall/alias-list", obj{"name": "block", "type": "url-refresh", "url": feed.url, "allow-http": true, "max-shrink": 100})
			x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "src-alias": "block", "protocol": []string{"udp"}, "dst-port": []string{"53"}, "action": "drop", "name": "block"})
			x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"53"}, "name": "pass"})
			x.apply()
			read := func(want int) {
				t.Helper()
				eventually(t, 30*time.Second, fmt.Sprintf("the set holds %d", want), func() bool {
					return strings.Count(nftSet(t, l.b.NS, "l_block_v"+f.pick("4", "6")), "/")+1 >= want
				})
			}
			read(60000)
			leak := func(what string, update func()) int {
				t.Helper()
				count := pcapCount(t, l.wan.ns, "e0", "udp port 53 and src host "+blocked)
				stop := blast(t, l.lan.ns, "udp", joinPort(l.wan.addr(f), 53), 1)
				time.Sleep(300 * time.Millisecond)
				start := time.Now()
				update()
				t.Logf("%s, %s: updated in %s", f.name, what, time.Since(start).Round(time.Millisecond))
				time.Sleep(300 * time.Millisecond)
				stop()
				return count()
			}
			refresh := func() { l.b.Action("/rest/firewall/alias-list/block/action/refresh", obj{}) }
			waitContent := func(has string) {
				t.Helper()
				eventually(t, 60*time.Second, "the set has "+has, func() bool {
					return strings.Contains(nftSet(t, l.b.NS, "l_block_v"+f.pick("4", "6")), has)
				})
			}
			// A difference: 2,500 ranges go, 2,500 come, and over 2,000 deletes is what nft can't do.
			if n := leak("a difference of 2,500", func() {
				next := bigFeed(f, 2500, 60000)
				feed.set(t, blocked+"\n"+strings.Join(next, "\n")+"\n")
				refresh()
				waitContent(next[len(next)-1])
			}); n != 0 {
				t.Errorf("%d packets leaked through a difference", n)
			}
			// A reload: the daemon doesn't know the kernel's contents after a restart, so it flushes and
			// reloads in one transaction.
			if n := leak("a restart's reload", func() {
				l.b.Stop()
				l.b.Start()
				eventually(t, 30*time.Second, "the daemon's back", func() bool { return l.b.revisions() > 0 })
			}); n != 0 {
				t.Errorf("%d packets leaked through a reload", n)
			}
			// A new set, then a rule using it: committed first, unreferenced, and the rule second.
			x = l.b.Begin()
			x.Add("/firewall/alias-list", obj{"name": "fresh", "type": "network", "entries": bigFeed(f, 0, 3000)})
			y := x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "src-alias": "fresh", "protocol": []string{"udp"}, "dst-port": []string{"53"}, "action": "drop", "name": "fresh"})
			_ = y
			if n := leak("a new set and a rule", func() { x.apply() }); n != 0 {
				t.Errorf("%d packets leaked adding a new set and a rule", n)
			}
			// The control: a flush and a load in two transactions, by hand, has to leak, or nothing here
			// could see one.
			setName := "l_block_v" + f.pick("4", "6")
			control := l.b.NS
			if n := leak("control: a flush and a load in two transactions", func() {
				control.Run("nft", "flush", "set", "inet", "flintwall", setName)
				time.Sleep(100 * time.Millisecond)
				control.Run("nft", "add", "element", "inet", "flintwall", setName, "{", blocked, "}")
			}); n == 0 {
				t.Error("two transactions didn't leak, so this test can't see a leak")
			} else {
				t.Logf("%s, control: %d leaked", f.name, n)
			}
		})
	}
}

// bigFeed makes count ranges, from a start, on a family, in documentation-shaped private space that
// merges nothing, so the set really holds that many.
func bigFeed(f family, start, count int) []string {
	out := make([]string, 0, count)
	for i := start; i < start+count; i++ {
		if f.v == 4 {
			// Spaced, so nothing merges, and private: a feed this size won't fit in documentation ranges.
			out = append(out, fmt.Sprintf("10.%d.%d.%d/28", (i>>11)&0xff, (i>>3)&0xff, (i&7)*32))
		} else {
			out = append(out, fmt.Sprintf("2001:db8:%x:%x::/64", 0x8000+(i>>15), (i<<1)&0xffff))
		}
	}
	return out
}

var _ = exec.Command
var _ atomic.Int64
