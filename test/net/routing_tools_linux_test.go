//go:build linux

package nettest

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The routing tools: /routing/filter test and /routing/table mrt-dump. An FRR peer announces three
// prefixes on each family beside its default, and the box's running chain accepts everything. A
// candidate chain rejects one prefix per family, lowers the local preference of another, and accepts
// the rest. The test reads what BIRD would do with the candidate before it is committed, then commits
// it and reads what BIRD did, so a prediction that was wrong shows. Expected counts come from the
// announcements and the chain written here, never from the tool.

type rtRoute struct {
	prefix string
	v6     bool
	reject bool // the candidate rejects it
	lower  bool // the candidate lowers its local preference
}

var rtRoutes = []rtRoute{
	{prefix: "198.51.100.0/24", reject: true},
	{prefix: "203.0.113.0/24", lower: true},
	{prefix: "192.0.2.0/24"},
	{prefix: "2001:db8:100::/48", v6: true, reject: true},
	{prefix: "2001:db8:200::/48", v6: true, lower: true},
	{prefix: "2001:db8:300::/48", v6: true},
}

type rtLab struct {
	tp *birdTopology
}

// newRTLab is one box and one FRR peer, a session per family, the running chain accepting all.
func newRTLab(t *testing.T, table ...string) *rtLab {
	requireBIRD(t)
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	veth(t, b.NS, "wan0", isp, "isp0")
	isp.Run("sysctl", "-w", "net.ipv6.conf.isp0.keep_addr_on_down=1")
	isp.IP("addr", "add", "203.0.113.1/30", "dev", "isp0")
	isp.IP("-6", "addr", "add", "2001:db8:a::1/64", "dev", "isp0", "nodad")
	var extra []string
	for _, r := range rtRoutes {
		extra = append(extra, r.prefix)
	}
	fa := startFRR(t, isp, map[string]string{"bgpd": ispBGP(64500, "203.0.113.1", "203.0.113.2", "2001:db8:a::2", extra...)})
	b.Start()
	x := b.Begin()
	x.Add("/interface/loopback", obj{"name": "lo0"})
	x.Add("/ip/address", obj{"address": "192.0.2.1/32", "interface": "lo0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/128", "interface": "lo0"})
	x.Add("/ip/address", obj{"address": "203.0.113.2/30", "interface": "wan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:a::2/64", "interface": "wan0"})
	ib := obj{"name": "edge", "as": 64512}
	if len(table) > 0 {
		// A table of its own for the instance, dumped by the action on its row.
		ib["routing-table"] = x.Add("/routing/table", obj{"name": table[0]})
	}
	inst := x.Add("/routing/bgp/instance", ib)
	x.Add("/routing/filter", obj{"chain": "all", "action": "accept"})
	tp := &birdTopology{b: b, ispA: isp, fa: fa, x: x}
	for _, p := range []struct{ name, addr string }{{"a4", "203.0.113.1"}, {"a6", "2001:db8:a::1"}} {
		// The guard's special-purpose part would reject every documentation prefix, which is the
		// right thing for it to do and not what is under test: it is off here and on in the control.
		tp.peers = append(tp.peers, x.Add("/routing/bgp/peer", obj{"name": p.name, "instance": inst, "remote-address": p.addr, "remote-as": 64500,
			"in-filter": "all", "source-interface": "wan0", "hold-time": 9, "keepalive-time": 3, "guard-special-purpose": false}))
	}
	x.Commit()
	tp.established(t, "a4", "a6")
	return &rtLab{tp}
}

// call runs an action and returns its status code and body.
func (l *rtLab) call(path string, args obj) (int, obj) {
	l.tp.b.t.Helper()
	code, data := l.tp.b.do("POST", path, "", args)
	var out obj
	json.Unmarshal(data, &out)
	if code != 200 {
		out = obj{"error": string(data)}
	}
	return code, out
}

// rtPeerResult finds one peer's family in a test result.
func rtPeerResult(t *testing.T, res obj, peer, fam string) obj {
	t.Helper()
	list, _ := res["peers"].([]any)
	for _, p := range list {
		if m, ok := p.(obj); ok && m["peer"] == peer && m["family"] == fam {
			return m
		}
	}
	t.Fatalf("no result for %s %s in %v", peer, fam, res)
	return nil
}

func rtNum(v any) int {
	n, _ := strconv.Atoi(fmt.Sprint(v))
	return n
}

// rtExamplePrefixes is the prefixes of a list of examples.
func rtExamplePrefixes(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, e := range list {
		if m, ok := e.(obj); ok {
			out = append(out, fmt.Sprint(m["prefix"]))
		}
	}
	return out
}

// TestFilterTestBeforeCommit is T-FILTER-1, /routing/filter test, both families, the candidate against the
// running config as the control, then the commit against the prediction.
func TestFilterTestBeforeCommit(t *testing.T) {
	l := newRTLab(t)
	tp := l.tp
	b := tp.b
	// Each family's routes the peer sent, by BIRD's import table, which no part of the tool reads
	// for this count: the default and the three announcements.
	want := 4
	for _, fam := range []string{"4", "6"} {
		eventually(t, 30*time.Second, "IPv"+fam+" routes in the import table", func() bool {
			out := birdc(b, fmt.Sprintf("show route import table bgp_%s.ipv%s count", strings.ToLower(tp.peers[(map[string]int{"4": 0, "6": 1})[fam]]), fam))
			return strings.Contains(out, fmt.Sprintf("%d of", want))
		})
	}
	// The candidate: reject, lower, accept the rest, on each family, on both peers.
	cand := b.Begin()
	cand.Add("/routing/filter", obj{"chain": "cand", "match-prefix": []string{"198.51.100.0/24"}, "action": "reject"})
	cand.Add("/routing/filter", obj{"chain": "cand", "match-prefix": []string{"2001:db8:100::/48"}, "action": "reject"})
	cand.Add("/routing/filter", obj{"chain": "cand", "match-prefix": []string{"203.0.113.0/24"}, "set-local-pref": 50, "action": "accept"})
	cand.Add("/routing/filter", obj{"chain": "cand", "match-prefix": []string{"2001:db8:200::/48"}, "set-local-pref": 50, "action": "accept"})
	cand.Add("/routing/filter", obj{"chain": "cand", "action": "accept"})
	for _, p := range tp.peers {
		cand.Set("/routing/bgp/peer", p, obj{"in-filter": "cand"})
	}
	test := func(args obj) (int, obj) { return l.call("/rest/routing/filter/action/test", args) }

	// The control: the running config's chain accepts all, so nothing is rejected or changed.
	code, run := test(obj{})
	if code != 200 {
		t.Fatalf("the test of the running config: %d %v", code, run)
	}
	for _, c := range []struct{ peer, fam string }{{"a4", "ipv4"}, {"a6", "ipv6"}} {
		r := rtPeerResult(t, run, c.peer, c.fam)
		if rtNum(r["received"]) != want || rtNum(r["accepted"]) != want || rtNum(r["rejected"]) != 0 || rtNum(r["changed"]) != 0 {
			t.Errorf("control, %s %s: %v", c.peer, c.fam, r)
		}
	}
	// The candidate, before any commit.
	code, res := test(obj{"candidate": cand.id, "examples": 10})
	if code != 200 {
		t.Fatalf("the test of the candidate: %d %v", code, res)
	}
	if !strings.Contains(fmt.Sprint(res["evaluated-by"]), "BIRD") {
		t.Errorf("the result doesn't say BIRD did the evaluating: %v", res["evaluated-by"])
	}
	for _, c := range []struct {
		peer, fam string
		v6        bool
	}{{"a4", "ipv4", false}, {"a6", "ipv6", true}} {
		var wantRej, wantChg []string
		for _, r := range rtRoutes {
			if r.v6 == c.v6 && r.reject {
				wantRej = append(wantRej, r.prefix)
			}
			if r.v6 == c.v6 && r.lower {
				wantChg = append(wantChg, r.prefix)
			}
		}
		r := rtPeerResult(t, res, c.peer, c.fam)
		if rtNum(r["received"]) != want || rtNum(r["rejected"]) != len(wantRej) || rtNum(r["accepted"]) != want-len(wantRej) || rtNum(r["changed"]) != len(wantChg) {
			t.Errorf("%s %s: %v", c.peer, c.fam, r)
		}
		if got := rtExamplePrefixes(r["rejected-examples"]); strings.Join(got, ",") != strings.Join(wantRej, ",") {
			t.Errorf("%s %s rejected examples %v, want %v", c.peer, c.fam, got, wantRej)
		}
		if got := rtExamplePrefixes(r["changed-examples"]); strings.Join(got, ",") != strings.Join(wantChg, ",") {
			t.Errorf("%s %s changed examples %v, want %v", c.peer, c.fam, got, wantChg)
		}
		if ch, _ := r["changed-examples"].([]any); len(ch) == 1 && !strings.Contains(fmt.Sprint(ch[0]), "bgp_local_pref: 100 -> 50") {
			t.Errorf("%s %s: the change isn't the local preference going from 100 to 50: %v", c.peer, c.fam, ch[0])
		}
	}
	// Narrowing: one prefix, and the other family's prefix leaves the other family out.
	_, one := test(obj{"candidate": cand.id, "prefix": "203.0.113.0/24"})
	if r := rtPeerResult(t, one, "a4", "ipv4"); rtNum(r["received"]) != 1 || rtNum(r["changed"]) != 1 {
		t.Errorf("prefix 203.0.113.0/24: %v", r)
	}
	if list, _ := one["peers"].([]any); len(list) != 1 {
		t.Errorf("an IPv4 prefix should leave the IPv6 peer out: %v", list)
	}
	_, one6 := test(obj{"candidate": cand.id, "prefix": "2001:db8:100::/48"})
	if r := rtPeerResult(t, one6, "a6", "ipv6"); rtNum(r["received"]) != 1 || rtNum(r["rejected"]) != 1 {
		t.Errorf("prefix 2001:db8:100::/48: %v", r)
	}
	_, onePeer := test(obj{"candidate": cand.id, "peer": "a6"})
	if list, _ := onePeer["peers"].([]any); len(list) != 1 {
		t.Errorf("peer a6 alone: %v", list)
	}
	// The guard: with it on for the special-purpose prefixes, every documentation prefix is rejected,
	// and the default is not. The same peers with it off (above) accepted them.
	g := b.Begin()
	for _, p := range tp.peers {
		g.Set("/routing/bgp/peer", p, obj{"guard-special-purpose": true})
	}
	_, gr := test(obj{"candidate": g.id})
	if r := rtPeerResult(t, gr, "a4", "ipv4"); rtNum(r["rejected"]) != 3 || rtNum(r["accepted"]) != 1 {
		t.Errorf("the guard on, IPv4: %v", r)
	}
	if r := rtPeerResult(t, gr, "a6", "ipv6"); rtNum(r["rejected"]) != 3 || rtNum(r["accepted"]) != 1 {
		t.Errorf("the guard on, IPv6: %v", r)
	}
	g.Discard()
	// Refusals, each beside the call that worked.
	for _, bad := range []struct {
		what string
		args obj
		in   string
	}{
		{"a peer that doesn't exist", obj{"peer": "nobody"}, "no BGP peer"},
		{"a candidate that doesn't exist", obj{"candidate": "no-such-candidate"}, "candidate"},
		{"a prefix that isn't one", obj{"prefix": "nonsense"}, "must be an ip prefix"},
	} {
		if code, out := test(bad.args); code == 200 || !strings.Contains(strings.ToLower(fmt.Sprint(out)), strings.ToLower(bad.in)) {
			t.Errorf("%s: %d %v", bad.what, code, out)
		}
	}
	// The prediction against the commit: BIRD's own routes after it. The rejected prefixes are gone
	// from the kernel, the others are there, and the lowered ones carry the local preference 50.
	if r := cand.commitAcked(); r.Status != "applied" {
		t.Fatalf("committing the candidate: %s", r)
	}
	eventually(t, 30*time.Second, "the candidate's filters applied", func() bool {
		return !strings.Contains(birdRoutes(b.NS), "198.51.100.0/24")
	})
	kernel := birdRoutes(b.NS)
	for _, r := range rtRoutes {
		if got := strings.Contains(kernel, r.prefix); got == r.reject {
			t.Errorf("after the commit %s is in the kernel: %v, and the test said it would be rejected: %v", r.prefix, got, r.reject)
		}
	}
	for _, r := range rtRoutes {
		if !r.lower {
			continue
		}
		out := birdc(b, "show route "+r.prefix+" all")
		if !strings.Contains(out, "bgp_local_pref: 50") {
			t.Errorf("after the commit %s should carry local preference 50: %s", r.prefix, out)
		}
	}
	// The same test after the commit: the candidate is now the running config, and it predicts itself.
	_, after := test(obj{})
	if r := rtPeerResult(t, after, "a4", "ipv4"); rtNum(r["rejected"]) != 1 {
		t.Logf("after the commit the running config's test of IPv4: %v", r)
	}
}

var rtReCountNets = regexp.MustCompile(`for (\d+) networks`)


// rtMRTCounts reads an MRT file (RFC 6396) with nothing of the product's: the type of every record,
// and how many prefixes it has for each family.
func rtMRTCounts(t *testing.T, file string) (types map[int]int, v4, v6, generic int) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	types = map[int]int{}
	first := true
	for len(data) >= 12 {
		typ := int(binary.BigEndian.Uint16(data[4:6]))
		sub := int(binary.BigEndian.Uint16(data[6:8]))
		n := int(binary.BigEndian.Uint32(data[8:12]))
		if 12+n > len(data) {
			t.Fatalf("%s: a record of %d bytes runs past the file", file, n)
		}
		types[typ]++
		if typ == 13 {
			if first && sub != 1 {
				t.Errorf("%s: the first TABLE_DUMP_V2 record is subtype %d, not the peer index table", file, sub)
			}
			switch sub {
			case 2, 3, 8, 9: // IPv4 unicast, multicast, and the add-path forms
				v4++
			case 4, 5, 10, 11:
				v6++
			case 6, 12:
				// RIB_GENERIC: a route that isn't a BGP unicast one, whatever its family.
				generic++
			default:
				if sub != 1 {
					t.Errorf("%s: TABLE_DUMP_V2 subtype %d", file, sub)
				}
			}
		}
		first = false
		data = data[12+n:]
	}
	if len(data) != 0 {
		t.Errorf("%s: %d bytes left over after the last record", file, len(data))
	}
	return
}

// rtCheckDump reads each file of a dump result with nothing of the product's and compares its prefix
// count with BIRD's own count of the table, for each family it holds. It returns the families seen.
func rtCheckDump(t *testing.T, b *Box, out obj, wantFiles int) map[string]int {
	t.Helper()
	files, _ := out["files"].([]any)
	if len(files) != wantFiles {
		t.Fatalf("a dump for each family BIRD holds: %v", files)
	}
	seen := map[string]int{}
	for _, f := range files {
		m := f.(obj)
		table, fam := fmt.Sprint(m["table"]), fmt.Sprint(m["family"])
		types, v4, v6, generic := rtMRTCounts(t, fmt.Sprint(m["file"]))
		// BIRD's own count of the networks in the table, which the file has to match.
		cnt := rtReCountNets.FindStringSubmatch(birdc(b, "show route table "+table+" count"))
		if cnt == nil {
			t.Fatalf("BIRD's count of %s", table)
		}
		nets, _ := strconv.Atoi(cnt[1])
		got, other := v4, v6
		if fam == "ipv6" {
			got, other = v6, v4
		}
		// The unicast records of the family, and the generic ones for what isn't a BGP route (the
		// table's device routes), are all of BIRD's networks.
		if got+generic != nets || other != 0 || types[13] != got+generic+1 {
			t.Errorf("%s (%s): the file has %d unicast prefixes of its family, %d generic and %d of the other family, %d TABLE_DUMP_V2 records; BIRD counts %d networks", table, fam, got, generic, other, types[13], nets)
			t.Logf("BIRD's routes in %s:\n%s", table, birdc(b, "show route table "+table+" all"))
		}
		if nets < 4 {
			t.Errorf("%s: only %d networks, so the count proves little", table, nets)
		}
		seen[fam] = got
		t.Logf("%s: %v bytes, %d unicast and %d generic prefixes, BIRD counts %d networks", table, m["bytes"], got, generic, nets)
	}
	return seen
}

// TestMRTDump is T-MRT-1, /routing/table mrt-dump on both families: the file is a TABLE_DUMP_V2 file whose
// prefix count is BIRD's own count of networks in the table, for the table BIRD holds, and a table
// BIRD holds nothing for is refused.
func TestMRTDump(t *testing.T) {
	l := newRTLab(t, "dump")
	b := l.tp.b
	spareID := b.Begin()
	spare := spareID.Add("/routing/table", obj{"name": "spare"})
	spareID.Commit()
	main := ""
	for _, r := range b.Rows("/rest/routing/table") {
		if r["name"] == "dump" {
			main = fmt.Sprint(r["id"])
		}
	}
	if main == "" {
		t.Fatalf("no table dump in %v", b.Rows("/rest/routing/table"))
	}
	// The tables BIRD holds for the instance's table: the kernel protocols' names carry its number.
	eventually(t, 30*time.Second, "BIRD has the peer's routes in the instance's table", func() bool {
		num := regexp.MustCompile(`kernel4_(\d+)`).FindStringSubmatch(birdc(b, "show protocols"))
		if num == nil {
			return false
		}
		for _, fam := range []string{"4", "6"} {
			m := rtReCountNets.FindStringSubmatch(birdc(b, "show route table t"+fam+"_"+num[1]+" count"))
			if m == nil {
				return false
			}
			if n, _ := strconv.Atoi(m[1]); n < 4 { // the default and three routes
				return false
			}
		}
		return true
	})
	code, out := l.call("/rest/routing/table/"+main+"/action/mrt-dump", obj{})
	if code != 200 {
		t.Fatalf("mrt-dump: %d %v", code, out)
	}
	rtCheckDump(t, b, out, 2)
	// The control for the main table below: with the instance in a table of its own, BIRD holds
	// nothing for main, and asking for it is refused.
	if code, out := l.call("/rest/routing/table/action/mrt-dump", obj{"table": "main"}); code == 200 || !strings.Contains(fmt.Sprint(out), "holds nothing") {
		t.Errorf("main with no instance on it: %d %v", code, out)
	}
	// A table nothing dynamic uses: refused, and the table that works was dumped just above.
	if code, out := l.call("/rest/routing/table/"+spare+"/action/mrt-dump", obj{}); code == 200 || !strings.Contains(fmt.Sprint(out), "holds nothing") {
		t.Errorf("a table BIRD holds nothing for: %d %v", code, out)
	}
	// The kernel's own action on the same path still answers.
	if code, out := l.call("/rest/routing/table/"+main+"/action/show-routes", obj{}); code != 200 || out["routes"] == nil {
		t.Errorf("show-routes on the table after mrt-dump was added: %d %v", code, out)
	}
}

// TestMRTDumpMain is T-MRT-1 for the main table, which has no row: with the BGP instance on the default
// table, the action with table=main dumps the table of each family, and each file's prefix count is
// BIRD's own count of master4 and master6. The kernel routes BIRD learned are in them too, so the
// count is read from BIRD, never worked out here. Local and default are refused, beside the dump.
func TestMRTDumpMain(t *testing.T) {
	l := newRTLab(t)
	b := l.tp.b
	eventually(t, 30*time.Second, "BIRD has the peer's routes in master4 and master6", func() bool {
		for _, fam := range []string{"4", "6"} {
			m := rtReCountNets.FindStringSubmatch(birdc(b, "show route table master"+fam+" count"))
			if m == nil {
				return false
			}
			if n, _ := strconv.Atoi(m[1]); n < 4 {
				return false
			}
		}
		return true
	})
	code, out := l.call("/rest/routing/table/action/mrt-dump", obj{"table": "main"})
	if code != 200 {
		t.Fatalf("mrt-dump of main: %d %v", code, out)
	}
	seen := rtCheckDump(t, b, out, 2)
	for _, fam := range []string{"ipv4", "ipv6"} {
		if seen[fam] < 4 {
			t.Errorf("main %s: %d prefixes in the dump", fam, seen[fam])
		}
	}
	for _, name := range []string{"local", "default"} {
		if code, out := l.call("/rest/routing/table/action/mrt-dump", obj{"table": name}); code == 200 || !strings.Contains(fmt.Sprint(out), "holds nothing") {
			t.Errorf("built-in %s: %d %v", name, code, out)
		}
	}
	if code, out := l.call("/rest/routing/table/action/mrt-dump", obj{}); code == 200 {
		t.Errorf("no table and no argument: %d %v", code, out)
	}
	if code, out := l.call("/rest/routing/table/action/mrt-dump", obj{"table": "bogus"}); code == 200 {
		t.Errorf("an unknown built-in name: %d %v", code, out)
	}
}

// Against BIRD (A-3839): a filter test with match-next-hop sees the route's BGP next hop, on both
// families, not the static route's: a chain rejecting the peer's own address rejects every route the peer
// sent, and a chain naming an unrelated address (the control) rejects none. A chain using match-protocol
// is named in the result's warnings as one whose answer can differ live, and the plain chain is not.
func TestFilterTestSeesTheBGPNextHop(t *testing.T) {
	l := newRTLab(t)
	tp := l.tp
	b := tp.b
	want := 4
	for _, fam := range []string{"4", "6"} {
		eventually(t, 30*time.Second, "IPv"+fam+" routes in the import table", func() bool {
			out := birdc(b, fmt.Sprintf("show route import table bgp_%s.ipv%s count", strings.ToLower(tp.peers[(map[string]int{"4": 0, "6": 1})[fam]]), fam))
			return strings.Contains(out, fmt.Sprintf("%d of", want))
		})
	}
	test := func(args obj) (int, obj) { return l.call("/rest/routing/filter/action/test", args) }
	build := func(chain string, nexthops []string) *Tx {
		cand := b.Begin()
		cand.Add("/routing/filter", obj{"chain": chain, "match-next-hop": nexthops, "action": "reject"})
		cand.Add("/routing/filter", obj{"chain": chain, "action": "accept"})
		for _, p := range tp.peers {
			cand.Set("/routing/bgp/peer", p, obj{"in-filter": chain})
		}
		return cand
	}
	t.Logf("BIRD's IPv6 route:\n%s\nBIRD's IPv4 route:\n%s", birdc(b, "show route 2001:db8:100::/48 all"), birdc(b, "show route 198.51.100.0/24 all"))
	hit := build("nh-hit", []string{"203.0.113.1", "2001:db8:a::1"})
	code, res := test(obj{"candidate": hit.id})
	if code != 200 {
		t.Fatalf("the test of the next hop chain: %d %v", code, res)
	}
	for _, c := range []struct{ peer, fam string }{{"a4", "ipv4"}, {"a6", "ipv6"}} {
		if r := rtPeerResult(t, res, c.peer, c.fam); rtNum(r["received"]) != want || rtNum(r["rejected"]) != want {
			t.Errorf("match-next-hop on the peer's address, %s: %v", c.fam, r)
		}
	}
	// The control: an address that is no route's next hop, one family at a time and both together.
	for _, nh := range [][]string{{"198.51.100.99"}, {"2001:db8:ffff::99"}, {"198.51.100.99", "2001:db8:ffff::99"}} {
		miss := build("nh-miss", nh)
		_, res = test(obj{"candidate": miss.id})
		for _, c := range []struct{ peer, fam string }{{"a4", "ipv4"}, {"a6", "ipv6"}} {
			if r := rtPeerResult(t, res, c.peer, c.fam); rtNum(r["received"]) != want || rtNum(r["rejected"]) != 0 {
				t.Errorf("control, match-next-hop %v, %s: %v", nh, c.fam, r)
			}
		}
		miss.Discard()
	}
	miss := build("nh-miss2", []string{"198.51.100.99", "2001:db8:ffff::99"})
	_, res = test(obj{"candidate": miss.id})
	for _, c := range []struct{ peer, fam string }{{"a4", "ipv4"}, {"a6", "ipv6"}} {
		if r := rtPeerResult(t, res, c.peer, c.fam); rtNum(r["received"]) != want || rtNum(r["rejected"]) != 0 {
			t.Errorf("control, match-next-hop on an unrelated address, %s: %v", c.fam, r)
		}
		if strings.Contains(fmt.Sprint(res["warnings"]), "match-protocol") {
			t.Errorf("a chain with no match-protocol was named as using it: %v", res["warnings"])
		}
	}
	proto := b.Begin()
	proto.Add("/routing/filter", obj{"chain": "proto", "match-protocol": []string{"bgp"}, "action": "reject"})
	proto.Add("/routing/filter", obj{"chain": "proto", "action": "accept"})
	for _, p := range tp.peers {
		proto.Set("/routing/bgp/peer", p, obj{"in-filter": "proto"})
	}
	_, res = test(obj{"candidate": proto.id})
	if !strings.Contains(fmt.Sprint(res["warnings"]), "match-protocol") {
		t.Errorf("a chain using match-protocol was not named in the warnings: %v", res)
	}
}
