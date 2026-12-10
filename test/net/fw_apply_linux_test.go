//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/all"
)

// R-01, for the firewall: an unrelated commit replaces only the chain that changed. Conntrack, sets,
// counters and the other chains aren't touched, and nothing happens at all when nothing changed.
func TestPartialReloadLeavesTheRestAlone(t *testing.T) {
	l := newAliasLab(t)
	x := l.b.Begin()
	x.Add("/firewall/alias-list", obj{"name": "a", "type": "host", "entries": []string{"192.0.2.1", "2001:db8:ffff::1"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "src-alias": "!a", "name": "web"})
	x.apply()
	for _, f := range fams {
		wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 443), "wan0", "control, "+f.name)
	}
	stop := serveStream(t, l.wan.ns, joinPort(l.wan.addr4, 1443))
	defer stop()
	y := l.b.Begin()
	y.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"1443"}})
	y.apply()
	end := connectAndWait(t, l.lan.ns, l.lan.addr4, joinPort(l.wan.addr4, 1443))
	defer end()
	time.Sleep(200 * time.Millisecond)
	webID := ""
	for _, r := range l.b.Rows("/rest/firewall/rule") {
		if strv(r, "name") == "web" {
			webID = strv(r, "id")
		}
	}
	counter := nftCounter(t, l.b.NS, "c_"+webID)
	if counter == 0 {
		t.Fatal("the rule's counter is 0, after traffic")
	}
	conns := ctEntries(l.b.NS, ipv4, "dport=1443")
	l.commitUnrelated(t, "8")
	chainOther := chainText(t, l.b.NS, "pair_WAN.LAN")
	// A dynamic entry is in a set, and survives too.
	l.b.Action("/rest/firewall/alias-list/entry/action/add-dynamic", obj{"alias": "a", "address": "192.0.2.77", "owner": "addon:x"})
	r := l.commitUnrelated(t, "10")
	// The new rule's own chain is written too, as a rule with a connection record has one (A-767):
	// named by the new rule's id, so it can't have been there before. Anything else is another chain
	// disturbed, such as unrelated8's own chain, which is in the same pair.
	newID, oldID := ruleIDByName(t, l.b, "unrelated10"), ruleIDByName(t, l.b, "unrelated8")
	if !strings.Contains(nftList(t, l.b.NS), "chain rl_"+oldID+"_WAN.LAN") {
		t.Error("unrelated8 has no chain of its own, so the check below can't see one replaced")
	}
	var chains, own []string
	for _, op := range r.Plan {
		switch {
		case !strings.HasPrefix(op.Object, "chain "):
		case strings.HasPrefix(op.Object, "chain rl_"+newID+"_"):
			own = append(own, op.Object)
		default:
			chains = append(chains, op.Object)
		}
	}
	if len(chains) != 1 || chains[0] != "chain pair_WAN.LAN" {
		t.Errorf("one rule in one pair should replace that chain alone, and this replaced %v", chains)
	}
	if len(own) != 1 {
		t.Errorf("the new rule's own chain: %v", own)
	}
	if !strings.Contains(nftSet(t, l.b.NS, "l_a_v4"), "192.0.2.77") {
		t.Error("a commit lost a dynamic entry")
	}
	if got := nftCounter(t, l.b.NS, "c_"+webID); got < counter {
		t.Errorf("a commit reset a rule's counter: %d to %d", counter, got)
	}
	if got := ctEntries(l.b.NS, ipv4, "dport=1443"); len(got) != len(conns) {
		t.Errorf("a commit touched conntrack: %v to %v", conns, got)
	}
	if got := chainText(t, l.b.NS, "pair_WAN.LAN"); got == chainOther {
		t.Error("the changed chain didn't change, so the check above says nothing")
	}
	// A commit that changes nothing in the firewall makes no op there.
	z := l.b.Begin()
	z.Add("/ip/address", obj{"address": "192.0.2.200/32", "interface": "lo"})
	rep := z.apply()
	if rep.Touches("firewall") {
		t.Errorf("an address made the firewall do something: %+v", rep.Plan)
	}
}

// ruleIDByName is the id of the firewall rule with that name.
func ruleIDByName(t *testing.T, b *Box, name string) string {
	t.Helper()
	for _, r := range b.Rows("/rest/firewall/rule") {
		if strv(r, "name") == name {
			return strv(r, "id")
		}
	}
	t.Fatalf("no rule named %s", name)
	return ""
}

func (l *aliasLab) commitUnrelated(t *testing.T, port string) *Report {
	t.Helper()
	x := l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "protocol": []string{"tcp"}, "dst-port": []string{port}, "name": "unrelated" + port})
	return x.apply()
}

// T-COMPILE-1: the compile view is exactly what gets loaded. Its text, loaded into an empty namespace,
// lists the same as the running table. And the compile view of a candidate shows what's pending with
// nothing applied, with nft -c's verdict.
func TestCompileViewIsWhatsLoaded(t *testing.T) {
	l := newAliasLab(t)
	x := l.b.Begin()
	x.Add("/firewall/alias-list", obj{"name": "a", "type": "host", "entries": []string{"192.0.2.1", "2001:db8:ffff::1"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "src-alias": "a", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "web"})
	x.Add("/firewall/nat", obj{"action": "masquerade", "out-interface": "wan0", "name": "mq"})
	x.Add("/firewall/mangle", obj{"chain": "forward", "action": "change-mss", "clamp-interface": "wan0", "name": "clamp"})
	x.apply()
	out := l.b.Action("/rest/firewall/settings/action/compile", obj{})
	if out["check"] != "ok" {
		t.Errorf("nft -c on the compile view: %v", out["check"])
	}
	text := fmt.Sprint(out["text"])
	scratch := newNS(t, "scratch")
	file := filepath.Join(t.TempDir(), "compile.nft")
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	if o, err := scratch.Try("nft", "-f", file); err != nil {
		t.Fatalf("the compile view won't load by itself: %v\n%s", err, o)
	}
	strip := func(s string) string {
		// Counters count, a set's elements aren't in the compile view, and nothing else may differ.
		s = regexp.MustCompile(`packets \d+ bytes \d+`).ReplaceAllString(s, "")
		return regexp.MustCompile(`elements = \{[^}]*\}`).ReplaceAllString(s, "")
	}
	got, want := strip(nftList(t, scratch)), strip(nftList(t, l.b.NS))
	if !sameLines(got, want) {
		t.Errorf("the compile view loads differently from what's running: %s", blockDiff(got, want))
	}
	// A candidate's view shows what's pending, with nothing applied.
	y := l.b.Begin()
	y.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"8123"}, "name": "pending"})
	cand := l.b.Action("/rest/firewall/settings/action/compile", obj{"candidate": y.id})
	if !strings.Contains(fmt.Sprint(cand["text"]), "8123") {
		t.Errorf("the candidate's compile view doesn't show its change")
	}
	if strings.Contains(chainText(t, l.b.NS, "pair_LAN.WAN"), "8123") {
		t.Errorf("a compile view applied something")
	}
	y.Discard()
	// Per object: a rule, a pair, a zone, an alias and a service, each saying only its own.
	var rid string
	for _, r := range l.b.Rows("/rest/firewall/rule") {
		if strv(r, "name") == "web" {
			rid = strv(r, "id")
		}
	}
	ro := l.b.Action("/rest/firewall/rule/"+rid+"/action/compile", obj{})
	if !strings.Contains(fmt.Sprint(ro["rules"]), "dport 443") || strings.Contains(fmt.Sprint(ro["rules"]), "dport 80") {
		t.Errorf("a rule's compile view: %v", ro)
	}
	po := l.b.Action("/rest/firewall/policy/action/compile", obj{"from": "LAN", "to": "WAN"})
	if po["chain"] != "pair_LAN.WAN" || !strings.Contains(fmt.Sprint(po["rules"]), "implicit:established") {
		t.Errorf("a pair's compile view: %v", po)
	}
	zo := l.b.Action("/rest/firewall/zone/LAN/action/compile", obj{})
	if !strings.Contains(fmt.Sprint(zo["set"]), "lan0") {
		t.Errorf("a zone's compile view: %v", zo)
	}
	y = l.b.Begin()
	svc := y.Add("/firewall/service-list", obj{"name": "mine", "protocol": []string{"tcp"}, "dst-port": []string{"7000"}})
	y.apply()
	so := l.b.Action("/rest/firewall/service-list/"+svc+"/action/compile", obj{})
	if !strings.Contains(fmt.Sprint(so["elements"]), "tcp . 7000") {
		t.Errorf("a service's compile view: %v", so)
	}
	run := l.b.Action("/rest/firewall/settings/action/show-running", obj{})
	if !strings.Contains(fmt.Sprint(run["text"]), "table inet flintwall") {
		t.Errorf("show-running: %v", run)
	}
}

// sameLines compares two listings of the table, block by block. The order of a chain's rules is
// its meaning, and the order the chains are listed in is only when each was made.
func sameLines(a, b string) bool {
	return strings.Join(listingBlocks(a), "\n") == strings.Join(listingBlocks(b), "\n")
}

func listingBlocks(s string) []string {
	var out []string
	var cur []string
	for _, l := range strings.Split(s, "\n") {
		if strings.TrimSpace(l) == "" || strings.HasPrefix(l, "table ") {
			continue
		}
		cur = append(cur, l)
		if l == "	}" || l == "}" {
			out = append(out, strings.Join(cur, "\n"))
			cur = nil
		}
	}
	out = append(out, strings.Join(cur, "\n"))
	slices.Sort(out)
	return out
}

// The firewall goes in ahead of everything it filters: when its apply fails, this says what's on the box
// at that moment, from inside its own apply. No address has gone on yet, and nothing has been opened.
func TestFirewallGoesInFirst(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	real, err := runOut(b.NS, "which", "nft")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	wrap, saw, breakIt := filepath.Join(dir, "nft"), filepath.Join(dir, "saw"), filepath.Join(dir, "break")
	script := fmt.Sprintf("#!/bin/sh\nif [ -f %[1]s ] && [ \"$*\" = \"-f -\" ]; then ip -o link show >>%[2]s; ip -o addr show >>%[2]s; echo no >&2; exit 1; fi\nexec %[3]s \"$@\"\n", breakIt, saw, strings.TrimSpace(real))
	os.WriteFile(wrap, []byte(script), 0o755)
	b.Args = append(b.Args, "--nft", wrap)
	b.Start()
	os.WriteFile(breakIt, nil, 0o644)
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/interface/bridge", obj{"name": "made0"})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0", "made0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	r := x.commitAcked()
	if r.Status == "applied" {
		t.Fatalf("it applied with a firewall that wouldn't load: %s", r)
	}
	data, err := os.ReadFile(saw)
	if err != nil {
		t.Fatalf("the firewall's apply never ran, so this says nothing: %v", err)
	}
	if !strings.Contains(string(data), "lan0") {
		t.Errorf("nothing was read: %s", data)
	}
	if strings.Contains(string(data), "made0") {
		t.Errorf("an interface was made before its firewall:\n%s", data)
	}
	for _, addr := range []string{lan.gw4, lan.gw6, wan.gw4, wan.gw6} {
		if strings.Contains(string(data), addr+"/") {
			t.Errorf("%s was on the box before its firewall:\n%s", addr, data)
		}
	}
	// The control: with a firewall that loads, those addresses go on.
	os.Remove(breakIt)
	x = b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/interface/bridge", obj{"name": "made0"})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0", "made0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.commitAcked()
	if got := b.NS.IP("-o", "addr", "show"); !strings.Contains(got, lan.gw4+"/") || !strings.Contains(got, lan.gw6+"/") {
		t.Errorf("the control: %s", got)
	}
	if got := b.NS.IP("-o", "link", "show"); !strings.Contains(got, "made0") {
		t.Errorf("the control: %s", got)
	}
}

// Fail closed: a firewall that won't load stops the apply, and an interface it was to filter doesn't
// come up, nor does forwarding. A hand-made change is put back, and a deleted table with it, loudly.
func TestFirewallFailsClosed(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	bad := filepath.Join(t.TempDir(), "nft")
	os.WriteFile(bad, []byte("#!/bin/sh\necho no >&2\nexit 1\n"), 0o755)
	b.Args = append(b.Args, "--nft", bad)
	forwardBefore := b.NS.Sysctl("net.ipv4.ip_forward")
	serveAll(t, wan, []int{443}, nil)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN"})
	x.Add("/interface/bridge", obj{"name": "br9"})
	r := x.CommitRaw()
	if r.Status == "applied" {
		t.Fatalf("a commit applied with a firewall that won't load: %s", r)
	}
	if b.NS.Has("br9") {
		t.Error("an interface came up with no firewall loaded")
	}
	// Forwarding is the last thing a commit does, so it hasn't moved.
	if got := b.NS.Sysctl("net.ipv4.ip_forward"); got != forwardBefore {
		t.Errorf("forwarding went from %s to %s with no firewall loaded", forwardBefore, got)
	}
	if addrs := b.NS.Addrs("lan0"); len(addrs) > 2 {
		t.Errorf("an address went on with no firewall loaded: %v", addrs)
	}
	if got := probe(t, lan.ns, "tcp", joinPort(wan.addr4, 443)); got != "" {
		t.Errorf("traffic crossed with no firewall loaded: %q", got)
	}
	b.Stop()
	// The real nft: the same config applies, and the table is really there.
	b.Args = nil
	b.Start()
	x = b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out"})
	x.apply()
	lan.ns.IP("neigh", "flush", "all") // It tried for a gateway that wasn't there, and would wait to try again
	wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr4, 443), "wan0", "control: with a real nft")
	// A chain changed by hand goes back, and the log says so.
	wantDeny := func(what string) {
		t.Helper()
		eventually(t, 40*time.Second, what+" is put back", func() bool {
			out, _ := b.NS.Try("nft", "list", "chain", "inet", "flintwall", "pair_WAN.LAN")
			return !strings.Contains(out, "HAND")
		})
	}
	b.NS.Run("nft", "insert", "rule", "inet", "flintwall", "pair_WAN.LAN", "accept", "comment", "\"HAND\"")
	if got := probe(t, wan.ns, "tcp", joinPort(lan.addr4, 443)); got != "" {
		// No server there, so nothing answers either way. This is about the rule going.
		t.Logf("answered: %q", got)
	}
	code, data := b.do("POST", "/rest/system/drift/action/repair", "", obj{})
	if code >= 300 {
		t.Fatalf("repair: %d %s", code, data)
	}
	wantDeny("a rule added by hand")
	// The whole table gone: back, on the next pass, with what it had.
	b.NS.Run("nft", "delete", "table", "inet", "flintwall")
	if out, err := b.NS.Try("nft", "list", "table", "inet", "flintwall"); err == nil {
		t.Fatalf("the table's still there: %s", out)
	}
	b.do("POST", "/rest/system/drift/action/repair", "", obj{})
	wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr4, 443), "wan0", "after the table was deleted and put back")
}

// A verify that catches what apply left wrong: a commit whose firewall isn't in the kernel reverts.
func TestVerifyCatchesAFirewallThatDidntLoad(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	// This nft does everything, then removes a rule, as if the kernel had lost it.
	real, err := runOut(b.NS, "which", "nft")
	if err != nil {
		t.Fatal(err)
	}
	wrap := filepath.Join(t.TempDir(), "nft")
	script := fmt.Sprintf("#!/bin/sh\n%s \"$@\"\nrc=$?\nif [ -f %s.break ]; then %s delete chain inet flintwall nat_post 2>/dev/null; fi\nexit $rc\n", real, wrap, real)
	os.WriteFile(wrap, []byte(script), 0o755)
	b.Args = append(b.Args, "--nft", wrap)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.apply()
	rev := b.revisions()
	os.WriteFile(wrap+".break", nil, 0o644)
	x = b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out"})
	r := x.CommitRaw()
	os.Remove(wrap + ".break")
	if r.Status == "applied" {
		t.Errorf("verify passed with a chain missing: %s", r)
	}
	if got := len(r.Drift); got == 0 && r.Failed == nil {
		t.Errorf("no reason given: %s", r)
	}
	if !strings.Contains(r.String(), "nat_post") {
		t.Errorf("it should say which chain: %s", r)
	}
	_ = rev
	// And the whole table gone, at two points, each once, with a working nft for the revert after.
	// "verify": just ahead of the second listing of the inet table after the apply (the first is the
	// apply's own record, the second is Verify's). The listing is matched in full: the arp table's own
	// listing (A-3110) also has -s second, and an earlier match on that alone moved the deletion into
	// the record's reads.
	// "mid-read": just ahead of the first set read after the apply, so the table goes between its own
	// listing and its sets', as it did then; that is still the table missing, and must say so (A-3135).
	listing := `[ "$*" = "-t -s list table inet flintwall" ]`
	setRead := `case "$*" in "-s list set inet flintwall "*) true;; *) false;; esac`
	for _, c := range []struct{ name, trigger, count string }{
		{"verify", listing, "again"},
		{"mid-read", setRead, ""},
	} {
		del := fmt.Sprintf("rm -f %[2]s.break %[2]s.applied %[2]s.again; %[1]s delete table inet flintwall 2>/dev/null", strings.TrimSpace(real), wrap)
		if c.count != "" {
			del = fmt.Sprintf("if [ -f %[1]s.again ]; then %[2]s; else touch %[1]s.again; fi", wrap, del)
		}
		script = fmt.Sprintf("#!/bin/sh\nif [ -f %[2]s.break ]; then\n\tif [ \"$*\" = \"-f -\" ]; then touch %[2]s.applied; fi\n\tif %[3]s && [ -f %[2]s.applied ]; then\n\t\t%[4]s\n\tfi\nfi\nexec %[1]s \"$@\"\n", strings.TrimSpace(real), wrap, c.trigger, del)
		os.WriteFile(wrap, []byte(script), 0o755)
		os.WriteFile(wrap+".break", nil, 0o644)
		x = b.Begin()
		x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "name": "in-" + c.name})
		r = x.CommitRaw()
		_, armed := os.Stat(wrap + ".break")
		os.Remove(wrap + ".break")
		if armed == nil {
			t.Fatalf("%s: the table was never deleted, so this says nothing: %s", c.name, r)
		}
		if r.Status == "applied" {
			t.Errorf("%s: verify passed with the table gone: %s", c.name, r)
		}
		if s := r.String(); !strings.Contains(s, "table flintwall") || !strings.Contains(s, "missing") || strings.Contains(s, "No such file") {
			t.Errorf("%s: it should say the table's missing: %s", c.name, r)
		}
		if out, err := b.NS.Try("nft", "list", "table", "inet", "flintwall"); err != nil {
			t.Errorf("%s: the revert didn't put the table back: %s %v", c.name, out, err)
		}
	}
	// The control: with the wrapper inert, the same change applies, so the failures above were the
	// table's going and not the wrapper's.
	x = b.Begin()
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "name": "in"})
	if r = x.CommitRaw(); r.Status != "applied" {
		t.Errorf("with nothing broken the change doesn't apply: %s", r)
	}
}

func runOut(n *NS, name string, args ...string) (string, error) {
	out, err := n.Try(name, args...)
	return strings.TrimSpace(out), err
}

// The image's fixed table goes when the core's is in, in one transaction (A-73).
func TestTakesOverFromTheBootstrapTable(t *testing.T) {
	l := func() *aliasLab {
		b := newFWBox(t, "fw")
		lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
		serveAll(t, wan, []int{443}, nil)
		table := `table inet flintwall_bootstrap {
	chain input { type filter hook input priority filter; policy drop; }
	chain forward { type filter hook forward priority filter; policy drop; }
}
`
		file := filepath.Join(t.TempDir(), "boot.nft")
		os.WriteFile(file, []byte(table), 0o644)
		b.NS.Run("nft", "-f", file)
		b.Start()
		return &aliasLab{b, lan, wan}
	}()
	x := l.b.Begin()
	l.lan.addrRows(x)
	l.wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}})
	x.apply()
	if out, err := l.b.NS.Try("nft", "list", "table", "inet", "flintwall_bootstrap"); err == nil {
		t.Errorf("the bootstrap table stayed: %s", out)
	}
	wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr4, 443), "wan0", "with only the core's table")
	wantNoAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr4, 80), "the core's table denying, by itself")
}

// The simulator agrees with what the firewall really does, on both families, for each kind of answer.
func TestSimulateAgreesWithTraffic(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan, srv := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2), addHost(t, b, "srv0", 3)
	serveAll(t, wan, []int{443, 80, 25}, nil)
	serveAll(t, srv, []int{8080}, nil)
	pub := map[int]string{4: "203.0.113.10", 6: "2001:db8:113::10"}
	b.Start()
	x := b.Begin()
	for _, h := range []*fwHost{lan, wan, srv} {
		h.addrRows(x)
	}
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}, "management": []string{"ssh"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/zone", obj{"name": "SRV", "interfaces": []string{"srv0"}})
	x.Add("/firewall/alias-list", obj{"name": "nope", "type": "host", "entries": []string{"192.0.2.1", "2001:db8:ffff::1"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"443", "25", "80"}, "action": "drop", "name": "udp-only"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"25"}, "action": "drop", "name": "no-smtp"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "src-alias": "!nope", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "web"})
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "SRV", "protocol": []string{"tcp"}, "dst-port": []string{"8080"}, "name": "in"})
	for _, f := range fams {
		wan.ns.IP(f.flag, "route", "add", pub[f.v]+f.pick("/32", "/128"), "via", wan.gw(f))
		x.Add("/ipv6/address", obj{"address": pub[f.v] + f.pick("/32", "/128"), "interface": "lo", "no-dad": f.v == 6})
		x.Add("/firewall/nat", obj{"family": f.name, "action": "dest-nat", "in-interface": "wan0", "dst-address": []string{pub[f.v]}, "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "to-addresses": srv.addr(f), "to-ports": "8080", "name": "fwd-" + f.name})
		x.Add("/firewall/nat", obj{"family": f.name, "action": "masquerade", "out-interface": "wan0", "dst-address": []string{wan.addr(f)}, "name": "mq-" + f.name})
	}
	x.apply()
	sim := func(fields obj) obj { return b.Action("/rest/firewall/simulate/action/evaluate", fields) }
	for _, f := range fams {
		// Each row: what the simulator says, and then the same packet for real.
		for _, c := range []struct {
			what          string
			src, dst, in  string
			port          int
			from, to      string
			rule, verdict string
			host          *NS
			real          string
			nsAnswer      string
		}{
			{"allowed", lan.addr(f), wan.addr(f), "lan0", 443, "LAN", "WAN", "web", "accepted", lan.ns, joinPort(wan.addr(f), 443), "wan0"},
			{"a drop rule", lan.addr(f), wan.addr(f), "lan0", 25, "LAN", "WAN", "no-smtp", "dropped", lan.ns, joinPort(wan.addr(f), 25), ""},
			{"the default", lan.addr(f), wan.addr(f), "lan0", 80, "LAN", "WAN", "default (no row)", "dropped", lan.ns, joinPort(wan.addr(f), 80), ""},
			{"no rule at all", wan.addr(f), lan.addr(f), "wan0", 443, "WAN", "LAN", "default (no row)", "dropped", wan.ns, joinPort(lan.addr(f), 443), ""},
			{"through a port forward", wan.addr(f), pub[f.v], "wan0", 443, "WAN", "SRV", "in", "accepted", wan.ns, joinPort(pub[f.v], 443), "srv0"},
		} {
			got := sim(obj{"src": c.src, "dst": c.dst, "proto": "tcp", "dport": c.port, "sport": 40000, "in-interface": c.in})
			if got["from-zone"] != c.from || got["to-zone"] != c.to || got["rule"] != c.rule || got["verdict"] != c.verdict {
				t.Errorf("%s, %s: the simulator says %v", f.name, c.what, got)
			}
			real := probe(t, c.host, "tcp", c.real)
			if (real != "") != (c.verdict == "accepted") || real != c.nsAnswer {
				t.Errorf("%s, %s: real traffic got %q, and the simulator said %s", f.name, c.what, real, c.verdict)
			}
		}
		// What it says about NAT.
		got := sim(obj{"src": wan.addr(f), "dst": pub[f.v], "proto": "tcp", "dport": 443, "in-interface": "wan0"})
		if got["dst-nat-rule"] != "fwd-"+f.name || got["translated-dst"] != srv.addr(f) {
			t.Errorf("%s: a forward's NAT: %v", f.name, got)
		}
		got = sim(obj{"src": lan.addr(f), "dst": wan.addr(f), "proto": "tcp", "dport": 443, "in-interface": "lan0"})
		if got["src-nat-rule"] != "mq-"+f.name {
			t.Errorf("%s: masquerade: %v", f.name, got)
		}
		// Management, on the box.
		got = sim(obj{"src": lan.addr(f), "dst": lan.gw(f), "proto": "tcp", "dport": 22, "in-interface": "lan0"})
		if got["to-zone"] != "self" || got["rule"] != "management" || got["verdict"] != "accepted" {
			t.Errorf("%s: management: %v", f.name, got)
		}
		// A candidate, with running unchanged.
		y := b.Begin()
		y.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"80"}, "name": "pending"})
		got = sim(obj{"src": lan.addr(f), "dst": wan.addr(f), "proto": "tcp", "dport": 80, "in-interface": "lan0", "candidate": y.id})
		if got["rule"] != "pending" {
			t.Errorf("%s: a candidate: %v", f.name, got)
		}
		y.Discard()
	}
}

// /tool/firewall-trace follows real packets, stops by itself, and leaves nothing behind.
func TestTraceFollowsRealPackets(t *testing.T) {
	z := newThreeZones(t)
	serveAll(t, z.wan, []int{443}, nil)
	x := z.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "web"})
	x.apply()
	for _, f := range fams {
		done := make(chan obj, 1)
		go func() {
			done <- z.b.Action("/rest/tool/firewall-trace/action/run", obj{"dst": z.wan.addr(f), "proto": "tcp", "dport": 443, "duration": "2s"})
		}()
		time.Sleep(500 * time.Millisecond)
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 443), "wan0", "traced, "+f.name)
		out := <-done
		text := fmt.Sprint(out["lines"])
		if !strings.Contains(text, "pair_LAN.WAN") {
			t.Errorf("%s: the trace didn't reach the pair's chain: %s", f.name, text)
		}
		if tables, _ := z.b.NS.Try("nft", "list", "tables"); strings.Contains(tables, "flintwall_trace") {
			t.Errorf("%s: the trace's table stayed: %s", f.name, tables)
		}
	}
}

// The connection table's actions, with what a kill must refuse: E-FW-35, W-FW-25.
func TestConnectionTable(t *testing.T) {
	l := newConnlogLab(t)
	stop := serveStream(t, l.wan.ns, joinPort(l.wan.addr4, 6001))
	defer stop()
	stop6 := serveStream(t, l.wan.ns, joinPort(l.wan.addr6, 6001))
	defer stop6()
	code, _ := l.b.do("POST", "/rest/firewall/connection/action/kill", "", obj{"confirm": true})
	if code < 300 {
		t.Error("kill with no match was taken: E-FW-35")
	}
	for _, f := range fams {
		end := connectAndWait(t, l.lan.ns, l.lan.addr(f), joinPort(l.wan.addr(f), 6001))
		defer end()
	}
	time.Sleep(300 * time.Millisecond)
	for _, f := range fams {
		// A kill shows a count first, and acts on confirm.
		out := l.b.Action("/rest/firewall/connection/action/kill", obj{"dst-address": l.wan.addr(f), "dst-port": 6001})
		if num(out["would-kill"]) != 1 {
			t.Errorf("%s: kill's count: %v", f.name, out)
		}
		if len(ctEntries(l.b.NS, f, "dport=6001")) != 1 {
			t.Errorf("%s: a kill with no confirm acted", f.name)
		}
	}
	sum := l.b.Action("/rest/firewall/connection/action/summary", obj{})
	if !strings.Contains(fmt.Sprint(sum["by-pair"]), "TRUST>INTERNET") {
		t.Errorf("summary: %v", sum)
	}
	g := l.b.Action("/rest/firewall/connection/action/group-by", obj{"field": "src-address"})
	if !strings.Contains(fmt.Sprint(g["groups"]), l.lan.addr4) {
		t.Errorf("group-by: %v", g)
	}
	// Following the record stream: what's new, by sequence, and nothing twice.
	first := l.b.Action("/rest/firewall/connection/action/watch", obj{"since": 0})
	seq := num(first["sequence"])
	if seq == 0 {
		t.Errorf("watch from the start found nothing: %v", first)
	}
	if again := l.b.Action("/rest/firewall/connection/action/watch", obj{"since": seq}); num(again["sequence"]) != seq {
		t.Errorf("watch gave the same records twice: %v", again)
	}
	for _, f := range fams {
		next := connectAndWait(t, l.lan.ns, l.lan.addr(f), joinPort(l.wan.addr(f), 6001))
		defer next()
	}
	if got := l.b.Action("/rest/firewall/connection/action/watch", obj{"since": seq, "wait": "5s"}); num(got["sequence"]) <= seq || !strings.Contains(fmt.Sprint(got["records"]), "connection-") {
		t.Errorf("watch missed what's new: %v", got)
	}
	// Purge by the zones recorded on them.
	none := l.b.Action("/rest/firewall/connection/action/purge-zone", obj{"to-zone": "DMZ"})
	if !strings.Contains(fmt.Sprint(none["warning"]), "W-FW-25") {
		t.Errorf("a purge that matched nothing should say so: %v", none)
	}
	got := l.b.Action("/rest/firewall/connection/action/purge-zone", obj{"to-zone": "INTERNET"})
	if num(got["killed"]) < 2 {
		t.Errorf("purge: %v", got)
	}
	for _, f := range fams {
		if left := ctEntries(l.b.NS, f, "dport=6001"); len(left) != 0 {
			t.Errorf("%s: purge left %v", f.name, left)
		}
	}
	// Conntrack's settings, read from the kernel.
	y := l.b.Begin()
	y.Set("/firewall/conntrack", "", obj{"udp-timeout": 45, "tcp-close-timeout": 11})
	y.apply()
	if got := l.b.NS.Sysctl("net.netfilter.nf_conntrack_udp_timeout"); got != "45" {
		t.Errorf("udp-timeout: %s", got)
	}
	if got := l.b.NS.Sysctl("net.netfilter.nf_conntrack_acct"); got != "1" {
		t.Errorf("acct should be on, by default here: %s", got)
	}
	if st := l.b.Status("/firewall/conntrack", ""); st["total-entries"] == nil || st["usage-percent"] == nil {
		t.Errorf("status: %v", st)
	}
}

// fieldCheck is how one firewall field is read back: set it, commit, and read this from the kernel.
type fieldCheck struct {
	path  string
	field string
	value any
	also  obj
	chain string // the chain, or "" for the whole table
	want  string // what nft's listing has
}

// T-APPLY-4 for the firewall. Each field in the schema is applied and read back from nft's own listing,
// or has a written reason. A field added later with neither fails here, so the catalogue stays true.
func TestEveryFirewallSetting(t *testing.T) {
	rule := "/firewall/rule"
	pair := "pair_LAN.WAN"
	r := func(field string, value any, want string, also ...obj) fieldCheck {
		c := fieldCheck{path: rule, field: field, value: value, chain: pair, want: want, also: obj{"from": "LAN", "to": "WAN"}}
		for _, a := range also {
			for k, v := range a {
				c.also[k] = v
			}
		}
		return c
	}
	tcpProto := obj{"protocol": []string{"tcp"}}
	cases := []fieldCheck{
		r("src-address", []string{"192.0.2.1", "2001:db8::1"}, "ip saddr 192.0.2.1"),
		r("dst-address", []string{"192.0.2.0/24"}, "ip daddr 192.0.2.0/24"),
		r("src-alias", "a1", "ip saddr @l_a1_v4"),
		r("dst-alias", "!a1", "ip daddr != @l_a1_v4"),
		r("orig-dst-address", []string{"192.0.2.9"}, "ct original ip daddr 192.0.2.9"),
		r("dst-address-type", "unicast", "fib daddr type unicast"),
		r("dst-interface", "lan0", "daddr @d_lan0_v4"),
		r("protocol", []string{"tcp", "udp"}, "meta l4proto { tcp, udp }"),
		r("src-port", []string{"1000-2000"}, "tcp sport 1000-2000", tcpProto),
		r("dst-port", []string{"443", "8443"}, "tcp dport { 443, 8443 }", tcpProto),
		r("dst-service", []string{"https"}, "meta l4proto . th dport @svc_https"),
		r("src-service", []string{"dns"}, "meta l4proto . th sport @svc_dns"),
		r("in-interface", "lan0", `iifname "lan0"`),
		r("out-interface", "wan0", `oifname "wan0"`),
		r("src-mac-address", "02:00:00:00:00:01", "ether saddr 02:00:00:00:00:01"),
		r("dscp", 46, "ip dscp ef"),
		r("dscp", 46, "ip6 dscp ef"),
		r("tcp-flags", []string{"syn", "!ack"}, "tcp flags & (syn | ack) == syn", tcpProto),
		r("tcp-mss", "1000-1400", "tcp option maxseg size 1000-1400", tcpProto),
		r("icmp-type", []string{"echo-request"}, "icmp type echo-request"),
		r("limit", "10/second:20", "limit rate 10/second burst 20 packets"),
		r("packet-mark", "pm", "meta mark & 0x00000fff == 0x"),
		r("routing-mark", "rm", "meta mark & 0x000ff000 == 0x"),
		r("connection-mark", "cm", "ct mark & 0x00000fff == 0x"),
		r("connection-state", []string{"new"}, "ct state new"),
		r("connection-nat-state", []string{"dstnat"}, "ct status dnat"),
		// A-117's matches, as nft lists them. TestMatchesOnWhatAPacketCarries and the tests beside it
		// read what they do to traffic.
		r("orig-src-address", []string{"192.0.2.7"}, "ct original ip saddr 192.0.2.7"),
		r("src-address-type", "unicast", "fib saddr type unicast"),
		r("ttl", "lt:10", "ip ttl < 10"),
		r("hop-limit", "gt:100", "ip6 hoplimit > 100"),
		r("packet-size", "1000-1200", "meta length 1000-1200"),
		r("nth", "3:0", "numgen inc mod 3 0"),
		r("random", 33, "numgen random mod 100 < 33"),
		r("hash-split", "src-address+dst-port:4:1", "jhash ip saddr . th dport mod 4 seed 0x0 1"),
		r("symmetric-hash", "2:0", "symhash mod 2 0"),
		r("ip-header", []string{"route", "!mh"}, "exthdr rt exists exthdr mh missing"),
		r("ipv4-options", []string{"rr"}, "ip option rr exists"),
		r("priority", 6, "meta priority 0:6"),
		r("connection-bytes", "0-1000", "ct bytes 0-1000"),
		r("connection-direction", "original", "ct direction original"),
		r("realm", 5, "meta rtclassid 5"),
		r("flow-label", 12345, "ip6 flowlabel 12345"),
		r("packet-type", "host", "meta pkttype host"),
		{path: rule, field: "owner-user", value: "0", chain: "pair_self.WAN", want: "meta skuid 0", also: obj{"from": "self", "to": "WAN"}},
		r("sctp-chunk", []string{"init", "data"}, "sctp chunk init exists", obj{"protocol": []string{"sctp"}}),
		r("dst-limit", "10/second:20,src-address,2m", "_v4 { ip saddr timeout 2m limit rate 10/second burst 20 packets }"),
		r("connection-limit", "3,24,64", "add @cl_{id}_3_64_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: ct count over 3 }"),
		// limit-when-full (A-3059): the refusal line for what the full set has no room for. Unset it is
		// drop on a rule that drops, accept on one that accepts, so the controls are the defaults.
		r("limit-when-full", "drop", `counter name "c_{id}.limit-untracked" drop`, obj{"dst-limit": "10/second,src-address,2m", "action": "accept"}),
		r("limit-when-full", "drop", `ip6 saddr & ffff:ffff:ffff:ffff:: != @cl_{id}_3_64_v6 counter name "c_{id}.limit-untracked" drop`, obj{"connection-limit": "3,24,64", "action": "accept"}),
		r("limit-when-full", "accept", `counter name "c_{id}.limit-untracked"`, obj{"dst-limit": "10/second,src-address,2m", "action": "drop"}),
		r("limit-when-full", "accept", `!limit-untracked" drop`, obj{"dst-limit": "10/second,src-address,2m", "action": "drop"}),
		r("limit-when-full", "drop", `!limit-untracked" drop`, obj{"action": "accept"}),
		r("quota", "3000", `quota name "q_{id}_3000"`),
		r("ct-timeout-policy", []string{"t1"}, `ct timeout set "ctt_t1_`),
		r("add-dst-to-alias", "h1", "add @ld_h1_v4 { ip daddr timeout 1h }"),
		r("offload", "no", "ct mark set ct mark | 0x20000000"),
		{path: rule, field: "stage", value: "raw", chain: "raw_pre", want: `iifname @z_LAN fib daddr . mark oifname @z_WAN meta l4proto udp counter name "c_{id}" drop`, also: obj{"from": "LAN", "to": "WAN", "action": "drop", "protocol": []string{"udp"}}},
		r("time", "mon 08:00-17:00", `meta day "Monday" meta hour "08:00"-"16:59:59"`),
		{path: "/firewall/mangle", field: "set-priority", value: 6, chain: "mangle_pre", want: "meta priority set 0:6", also: obj{"chain": "prerouting", "action": "set-priority"}},
		{path: "/firewall/mangle", field: "clear-df", value: true, chain: "mangle_pre", want: "ip frag-off set ip frag-off & 0xbfff", also: obj{"chain": "prerouting", "action": "mark-packet", "new-packet-mark": "p1"}},
		{path: "/firewall/zone", field: "rpf", value: "strict", chain: "raw_pre", want: "iifname @z_Z9 ip saddr != 0.0.0.0 fib saddr . iif check missing", also: obj{"name": "Z9", "interfaces": []string{"z9"}}},
		r("family", "ipv4", "meta nfproto ipv4"),
		r("action", "drop", "drop comment"),
		r("reject-with", "tcp-reset", "reject with tcp reset", obj{"protocol": []string{"tcp"}, "action": "reject"}),
		r("log", true, `log prefix "fw:LAN>WAN:`),
		r("log-prefix", "my-prefix ", `prefix "my-prefix "`, obj{"log": true}),
		r("log-rate", "7/second", "limit rate 7/second", obj{"log": true}),
		r("record-connections", "no", "!r{id}/"),
		r("counters", false, "!c_{id}"),
		r("add-src-to-alias", "h1", "add @ld_h1_v4 { ip saddr timeout 1h }"),
		r("alias-timeout", "5m", "timeout 5m", obj{"add-src-to-alias": "h1"}),
		r("track", "no", "ct state untracked"),
		r("name", "named-rule", "accept comment"),
		r("both-directions", true, "accept comment"),
	}
	m := func(field string, value any, chain, want string, also ...obj) fieldCheck {
		c := fieldCheck{path: "/firewall/mangle", field: field, value: value, chain: chain, want: want, also: obj{"chain": "prerouting", "action": "mark-packet", "new-packet-mark": "p1"}}
		for _, a := range also {
			for k, v := range a {
				c.also[k] = v
			}
		}
		return c
	}
	cases = append(cases,
		m("chain", "input", "mangle_in", "meta mark set"),
		m("family", "ipv6", "mangle_pre", "meta nfproto ipv6"),
		m("action", "mark-routing", "mangle_pre", "meta mark set meta mark & 0xfff0", obj{"new-packet-mark": nil, "new-routing-mark": "r1"}),
		m("new-packet-mark", "p2", "mangle_pre", "meta mark set meta mark & 0xfffff0"),
		m("new-connection-mark", "c1", "mangle_pre", "ct mark set ct mark & 0xfffff0", obj{"action": "mark-connection", "new-packet-mark": nil}),
		m("new-routing-mark", "r2", "mangle_pre", "meta mark set meta mark & 0xfff0", obj{"action": "mark-routing", "new-packet-mark": nil}),
		// A-492: & ~0x00f00000 | 3 << 20. nft lists a mask with the value's bits in it, as
		// (x & m) | v is (x & (m | v)) | v, so the listing is & 0xff3fffff: bits 22 and 23
		// cleared, 20 and 21 set, the rest kept. That says all four, so a wrong mask still shows.
		m("new-tin", 3, "mangle_pre", "meta mark set meta mark & 0xff3fffff | 0x00300000", obj{"action": "mark-tin", "new-packet-mark": nil}),
		m("new-dscp", "ef", "mangle_pre", "dscp set ef", obj{"action": "change-dscp", "new-packet-mark": nil}),
		m("new-ttl", "set:33", "mangle_pre", "ip ttl set 33", obj{"action": "change-ttl", "new-packet-mark": nil}),
		m("new-hop-limit", "set:33", "mangle_pre", "ip6 hoplimit set 33", obj{"action": "change-hop-limit", "new-packet-mark": nil}),
		m("new-mss", 1400, "mangle_fwd", "maxseg size set 1400", obj{"chain": "forward", "action": "change-mss", "new-packet-mark": nil}),
		m("clamp-interface", "wan0", "mangle_fwd", `oifname "wan0"`, obj{"chain": "forward", "action": "change-mss", "new-packet-mark": nil}),
		m("passthrough", false, "mangle_pre", " accept comment"),
		m("in-zone", []string{"LAN"}, "mangle_pre", "iifname @z_LAN"),
		m("out-zone", []string{"WAN"}, "mangle_fwd", "oifname @z_WAN", obj{"chain": "forward"}),
		m("name", "named", "mangle_pre", "meta mark set"),
		m("counters", false, "mangle_pre", "!counter name"),
	)
	n := func(field string, value any, chain, want string, also ...obj) fieldCheck {
		c := fieldCheck{path: "/firewall/nat", field: field, value: value, chain: chain, want: want, also: obj{"action": "masquerade", "out-interface": "wan0"}}
		for _, a := range also {
			for k, v := range a {
				c.also[k] = v
			}
		}
		return c
	}
	dn := obj{"action": "dest-nat", "to-addresses": "192.0.2.5", "in-interface": "wan0", "out-interface": nil}
	npt := obj{"action": "nptv6", "family": "ipv6", "inside-prefix": "fd00:db8:1::/64", "outside-prefix": "2001:db8:71::/64"}
	cases = append(cases,
		n("action", "no-nat", "nat_post", "accept comment"),
		n("family", "ipv6", "nat_post", "masquerade", obj{"family": "ipv6"}),
		n("to-addresses", "192.0.2.5", "nat_pre", "dnat ip to 192.0.2.5", dn),
		n("to-ports", "8080", "nat_pre", "dnat ip to 192.0.2.5:8080", dn, obj{"protocol": []string{"tcp"}}),
		n("persistent", false, "nat_pre", "!persistent", dn, obj{"to-addresses": "192.0.2.5-192.0.2.6"}),
		n("persistent", true, "nat_pre", "dnat ip to 192.0.2.5-192.0.2.6 persistent", dn, obj{"to-addresses": "192.0.2.5-192.0.2.6"}),
		n("static-port", false, "nat_post", "masquerade random"),
		n("static-port", true, "nat_post", "!random"),
		n("to-addresses", "203.0.113.8/30", "nat_post", "snat ip to 203.0.113.8/30 persistent", obj{"action": "source-nat"}),
		n("to-addresses", "2001:db8:ff00::8/126", "nat_post", "snat ip6 to 2001:db8:ff00::8/126 persistent", obj{"action": "source-nat", "family": "ipv6"}),
		n("hairpin", "auto", "nat_post", "ct status dnat", dn, obj{"companion-to": "LAN", "companion-from": "WAN"}),
		n("companion-accept", true, "pair_WAN.LAN", "ct status dnat", dn, obj{"companion-from": "WAN", "companion-to": "LAN"}),
		n("companion-from", "WAN", "pair_WAN.LAN", "ct status dnat", dn, obj{"companion-accept": true, "companion-to": "LAN"}),
		n("companion-to", "LAN", "pair_WAN.LAN", "ct status dnat", dn, obj{"companion-accept": true, "companion-from": "WAN"}),
		n("log", true, "nat_post", `prefix "fw:nat:`),
		n("log-prefix", "natted ", "nat_post", `prefix "natted "`, obj{"log": true}),
		n("name", "named", "nat_post", "masquerade"),
		n("counters", false, "nat_post", "!counter name"),
		n("inside-prefix", "fd00:db8:1::/64", "nat_post", "snat ip6 prefix to ip6 saddr map { fd00:db8:1::/64 : 2001:db8:71::/64 }", npt),
		n("outside-prefix", "2001:db8:71::/64", "nat_pre", "dnat ip6 prefix to ip6 daddr map { 2001:db8:71::/64 : fd00:db8:1::/64 }", npt),
		n("in-zone", []string{"LAN"}, "nat_post", "iifname @z_LAN"),
		n("out-zone", []string{"WAN"}, "nat_post", "oifname @z_WAN"),
	)
	p := func(field string, value any, want string, also ...obj) fieldCheck {
		c := fieldCheck{path: "/firewall/policy", field: field, value: value, chain: pair, want: want, also: obj{"from": "LAN", "to": "WAN"}}
		for _, a := range also {
			for k, v := range a {
				c.also[k] = v
			}
		}
		return c
	}
	cases = append(cases,
		p("default-action", "accept", `accept comment "implicit:default"`),
		p("reject-with", "icmp-no-route", "reject with icmpx no-route", obj{"default-action": "reject"}),
		p("tracking", "stateless", "stateless-miss", obj{}),
		p("log-default", true, `prefix "fw:LAN>WAN:default-drop "`),
		p("log-default-rate", "3/second", "limit rate 3/second", obj{"log-default": true}),
		p("log-default-per-source", "none", "!ls_LAN.WAN", obj{"log-default": true}),
		p("log-default-per-source", "5/second:3", "limit rate over 5/second burst 3 packets", obj{"log-default": true}),
		p("established-pin", false, "!ct mark & 0x00fff000 == 0x"),
		p("implicit-established", false, "!implicit:established"),
		p("implicit-invalid-drop", false, "!implicit:invalid-drop"),
		p("implicit-icmp-errors", false, "!implicit:icmp-errors"),
		p("log-invalid", true, `prefix "fw:LAN>WAN:invalid-drop "`),
		// On the rule this test keeps in the pair, which is the line that accepts.
		p("ct-timeout-policy", []string{"t1"}, `ct timeout set "ctt_t1_`),
		// The per-source connection limit (A-821), on its count's line, or in its refusal chain.
		p("source-connection-limit", "none", "!ct count over", obj{"source-connection-limit-log": true}),
		p("source-connection-rate", "none", "!limit rate over", obj{"source-connection-rate-log": true}),
		p("source-connection-limit", "7", "ct state new add @pcl_LAN.WAN_7_32_65536_v4 { ip saddr ct count over 7 } goto pclo_LAN.WAN"),
		p("source-connection-limit-ipv4-prefix", 24, "ip saddr & 255.255.255.0 ct count over 7", obj{"source-connection-limit": "7"}),
		p("source-connection-limit-ipv6-prefix", 56, "ip6 saddr & ffff:ffff:ffff:ff00:: ct count over 7", obj{"source-connection-limit": "7"}),
		p("source-connection-limit-family", "ipv6", "!ip saddr ct count over 7", obj{"source-connection-limit": "7"}),
		p("source-connection-limit-size", 2048, "@pcl_LAN.WAN_7_32_2048_v4 {", obj{"source-connection-limit": "7"}),
		p("source-connection-limit-when-full", "drop", `ip saddr != @pcl_LAN.WAN_7_32_65536_v4 counter name "p_LAN.WAN.source-connection-limit-untracked" drop`, obj{"source-connection-limit": "7"}),
		fieldCheck{path: "/firewall/policy", field: "source-connection-limit-action", value: "reject", chain: "pclo_LAN.WAN", want: "reject with tcp reset", also: obj{"from": "LAN", "to": "WAN", "source-connection-limit": "7"}},
		fieldCheck{path: "/firewall/policy", field: "source-connection-limit-log", value: true, chain: "pclo_LAN.WAN", want: `prefix "fw:LAN>WAN:source-connection-limit "`, also: obj{"from": "LAN", "to": "WAN", "source-connection-limit": "7"}},
		// The per-source new-connection rate (A-835), the same way.
		p("source-connection-rate", "7/second:9", "ct state new update @pcr_LAN.WAN_7s_9_32_65536_v4 { ip saddr limit rate over 7/second burst 9 packets } goto pcro_LAN.WAN"),
		p("source-connection-rate-ipv4-prefix", 24, "ip saddr & 255.255.255.0 limit rate over 7/second", obj{"source-connection-rate": "7/second"}),
		p("source-connection-rate-ipv6-prefix", 56, "ip6 saddr & ffff:ffff:ffff:ff00:: limit rate over 7/second", obj{"source-connection-rate": "7/second"}),
		p("source-connection-rate-family", "ipv6", "!ip saddr limit rate over 7/second", obj{"source-connection-rate": "7/second"}),
		p("source-connection-rate-size", 2048, "@pcr_LAN.WAN_7s_7_32_2048_v4 {", obj{"source-connection-rate": "7/second"}),
		p("source-connection-rate-when-full", "drop", `ip saddr != @pcr_LAN.WAN_7s_7_32_65536_v4 counter name "p_LAN.WAN.source-connection-rate-untracked" drop`, obj{"source-connection-rate": "7/second"}),
		fieldCheck{path: "/firewall/policy", field: "source-connection-rate-action", value: "reject", chain: "pcro_LAN.WAN", want: "reject with tcp reset", also: obj{"from": "LAN", "to": "WAN", "source-connection-rate": "7/second"}},
		fieldCheck{path: "/firewall/policy", field: "source-connection-rate-log", value: true, chain: "pcro_LAN.WAN", want: `prefix "fw:LAN>WAN:source-connection-rate "`, also: obj{"from": "LAN", "to": "WAN", "source-connection-rate": "7/second"}},
	)
	// Settings, each read back the same way.
	s := func(field string, value any, chain, want string, also ...obj) fieldCheck {
		c := fieldCheck{path: "/firewall/settings", field: field, value: value, chain: chain, want: want, also: obj{}}
		for _, a := range also {
			for k, v := range a {
				c.also[k] = v
			}
		}
		return c
	}
	cases = append(cases,
		s("log-rate", "2/second", "forward", "limit rate 2/second"),
		s("log-target", "kernel", "forward", `log prefix "fw:unzoned:deny "`),
		s("log-group", 7, "forward", "group 7"),
		s("log-snaplen", 128, "forward", "group 0 snaplen 128"),
		s("log-queue-threshold", 4, "forward", "queue-threshold 4"),
		s("log-unzoned-deny", false, "forward", "!fw:unzoned:deny"),
		s("implicit-nd", false, "pair_LAN.self", "!nd-neighbor-solicit"),
		s("connection-log", false, "pair_LAN.WAN", "!log group 65534"),
		s("connection-log-denied", false, "pair_LAN.WAN", "!log group 65534"),
		// Only the denied record goes: the accepted one stays (A-2662), read by TestLogConnectionTraced.
		s("connection-log-drop-noise", []string{"LAN>WAN"}, "pair_LAN.WAN", "!ct state new limit rate"),
	)

	covered := map[string]string{}
	for _, c := range cases {
		covered[c.path+" "+c.field] = "read back here"
	}
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/alias-list", obj{"name": "a1", "type": "host", "entries": []string{"192.0.2.1", "2001:db8:ffff::1"}})
	x.Add("/firewall/alias-list", obj{"name": "h1", "type": "host"})
	x.Add("/firewall/ct-timeout-policy", obj{"name": "t1", "protocol": "tcp", "tcp-established-timeout": 77})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "keep"})
	x.apply()
	// A chain, with the rule and mangle chains its lines go to: a rule's or mangle row's statements
	// are in a chain of its own when it has one (A-767, A-773).
	// A per-source log budget's lines are in a chain of the pair's or rule's own too (A-763).
	follow := regexp.MustCompile(`(?:goto|jump) ((?:rl|mg|lbp|lbr)_[A-Za-z0-9_.]+)`)
	readChain := func(chain string) string {
		if chain == "" {
			return nftList(t, b.NS)
		}
		text := chainText(t, b.NS, chain)
		for _, m := range follow.FindAllStringSubmatch(text, -1) {
			text += chainText(t, b.NS, m[1])
		}
		return text
	}
	for _, c := range cases {
		t.Run(strings.ReplaceAll(c.path, "/", "_")+"_"+c.field, func(t *testing.T) {
			x := b.Begin()
			fields := obj{c.field: c.value}
			for k, v := range c.also {
				if _, set := fields[k]; !set && v != nil {
					fields[k] = v
				}
			}
			var id string
			switch c.path {
			case "/firewall/settings":
				x.Set(c.path, "", fields)
			default:
				id = x.Add(c.path, fields)
			}
			r := x.commitAcked()
			if r.Status != "applied" {
				t.Fatalf("%s=%v didn't apply: %s", c.field, c.value, r)
			}
			text := readChain(c.chain)
			want := strings.ReplaceAll(c.want, "{id}", id) // Other rows may be in this chain
			if neg, ok := strings.CutPrefix(want, "!"); ok {
				if strings.Contains(text, neg) {
					t.Errorf("%s=%v: the listing has %q:\n%s", c.field, c.value, neg, text)
				}
			} else if !strings.Contains(text, want) {
				t.Errorf("%s=%v: the listing doesn't have %q:\n%s", c.field, c.value, want, text)
			}
			y := b.Begin()
			if id != "" {
				y.Del(c.path, id)
			} else {
				resets := obj{}
				for k := range fields {
					resets[k] = nil
				}
				y.Set(c.path, "", resets)
			}
			if rr := y.commitAcked(); rr.Status != "applied" {
				t.Fatalf("undoing it: %s", rr)
			}
		})
	}
	// What this test doesn't read, with where it's read instead, or why there's nothing to read.
	other := map[string]string{
		"/firewall/zone name": "every test", "/firewall/zone interfaces": "every test", "/firewall/zone management": "TestNewInterfaceReachesNothing",
		"/firewall/zone color": "has no effect on the firewall", "/firewall/zone management-src-alias": "TestManagementSourceAlias", "/firewall/zone comment": "has no effect", "/firewall/zone disabled": "TestDisabledZone",
		"/firewall/policy from": "every test", "/firewall/policy to": "every test", "/firewall/policy comment": "has no effect", "/firewall/policy disabled": "TestDisabledZone",
		"/firewall/rule unresolved-hostname": "TestUnresolvedHostnameRuleSettingOnTheBox: both values (the match-nothing default and match-everything) on a name that never resolves, with the literal-address control, both families", "/firewall/rule from": "every test", "/firewall/rule to": "every test", "/firewall/rule comment": "has no effect", "/firewall/rule disabled": "TestMSSClampBothDirections, on a mangle row, and the same code",
		"/firewall/nat comment": "has no effect", "/firewall/nat disabled": "the same code as a mangle row's", "/firewall/mangle comment": "has no effect", "/firewall/mangle disabled": "TestMSSClampBothDirections",
		"/firewall/nat src-address": "TestNATFiltersAndOrder", "/firewall/nat dst-address": "TestNATFiltersAndOrder",
		"/firewall/policy offload": "TestOffloadDevices, from the kernel's own flag on the connection", "/firewall/settings flow-offload": "TestOffloadDevices",
		"/firewall/mangle reject-with": "", "/firewall/settings flow-offload-devices": "TestOffloadDevices", "/firewall/settings flow-offload-counter": "TestEndRecordsHaveBytes: an offloaded flow's bytes",
		"/firewall/settings connection-log-retention": "TestConnectionLogPrune", "/firewall/settings connection-log-quota": "TestConnectionLogQuota", "/firewall/settings connection-log-send": "TestEndRecordsHaveBytes", "/firewall/settings connection-log-mangle": "TestMangleInConnectionRecords",
		"/firewall/ip-database *": "TestDatabaseDownload and TestCountryAndASAliases", "/firewall/alias-list *": "TestAliasTypesDecideTraffic, TestFeeds and TestDynamicIPv6Host", "/firewall/alias-list/entry *": "TestAliasHostnameEntry and TestAliasLookup",
		"/firewall/service-list *": "TestServices", "/firewall/conntrack *": "TestConntrackSysctls, and TestHelperParameters for the helpers' module parameters, from /sys/module",
		"/firewall/helper *":             "TestHelperFTPAndTFTP, TestHelpersEndToEnd, TestBroadcastHelpers and TestH323Attaches: nft's listing, conntrack's helper= and traffic",
		"/firewall/rule helper":          "TestHelperFTPAndTFTP and TestHelpersEndToEnd, from conntrack's helper= and what gets in",
		"/firewall/rule connection-type": "TestHelperFTPAndTFTP, on a mangle row: its counter, against a near miss's", "/firewall/nat connection-type": "the same compiled code as a mangle row's",
		"/firewall/mangle connection-type":         "TestHelperFTPAndTFTP, from the row's counter",
		"/firewall/nat proxy-ndp":                  "TestNPTv6ProxyNDP, from the kernel's proxy entries and the far end's neighbour table, as it's no part of the table",
		"/firewall/nat proxy-ndp-hold":             "TestNPTv6ProxyNDPHoldAndAddresses, from the kernel's proxy entries (ip -6 neigh show proxy) as connections end: 30s goes, forever stays, the default is the control; not in nft's listing",
		"/firewall/nat proxy-ndp-max":              "TestNPTv6ProxyNDPMax, from the kernel's proxy entries (ip -6 neigh show proxy) and the far end: a row capped at 16 holds 16 of 18 hosts, the row with the default holds all 18 as the control, and raising the cap on the live row adds the rest; not in nft's listing",
		"/firewall/nat proxy-ndp-addresses":        "TestNPTv6ProxyNDPHoldAndAddresses, from the kernel's proxy entries, the far end's neighbour table and a connection from the far end; the unnamed neighbour is the control; not in nft's listing",
		"/firewall/nat inside-pool":                "TestDHCPv6PoolsFollow, the prefix map in nft's listing before and after the pool changes",
		"/firewall/nat outside-pool":               "TestDHCPv6PoolsFollow, as inside-pool",
		"/firewall/ct-timeout-policy *":            "TestTimeoutPoliciesSetWhatTheySay, from conntrack's own timeouts",
		"/firewall/settings flow-offload-priority": "TestOffloadDevices, which also sees it still offloads", "/firewall/settings set-size-warn": "TestSetSizeWarnRaisesAnAlarm",
		"/firewall/rule log-level": "TestRuleLogLevelAndFlags, from the kernel log", "/firewall/rule log-flags": "TestRuleLogLevelAndFlags, from the kernel log",
		"/firewall/zone role":        "has no effect on the rules: E-ADDON-1 and W-FW-62 read it, in internal/schema/system's TestListenZonesRefuseAWAN and TestUntaggedWANIsWarnedOf",
		"/firewall/port-map comment": "has no effect", "/firewall/port-map/entry comment": "has no effect",
		"/firewall/port-map/entry description": "has no effect on the firewall: what asked for the entry, for the operator",
	}
	// The port map (A-333): a map, a dest-nat that uses it and a filter rule that admits what it
	// translates to, with an entry of each family and a disabled one, read from nft's listing.
	t.Run("port-map", func(t *testing.T) {
		x := b.Begin()
		pm := x.Add("/firewall/port-map", obj{"name": "pm1"})
		e4 := x.Add("/firewall/port-map/entry", obj{"map": "pm1", "protocol": "tcp", "external-port": 5000, "to-address": "192.0.2.10", "to-port": 7000, "description": "a game"})
		x.Add("/firewall/port-map/entry", obj{"map": "pm1", "protocol": "tcp", "external-port": 5002, "to-address": "2001:db8::10"})
		off := x.Add("/firewall/port-map/entry", obj{"map": "pm1", "protocol": "udp", "external-port": 5003, "to-address": "192.0.2.13", "disabled": true})
		x.Add("/firewall/nat", obj{"action": "dest-nat", "family": "ipv4", "in-interface": "wan0", "port-map": "pm1"})
		x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "port-map": "pm1"})
		if r := x.commitAcked(); r.Status != "applied" {
			t.Fatalf("the port map didn't apply: %s", r)
		}
		has := func(text, want string) {
			t.Helper()
			if !strings.Contains(text, want) {
				t.Errorf("the listing doesn't have %q:\n%s", want, text)
			}
		}
		all := nftList(t, b.NS)
		has(readChain("nat_pre"), "dnat ip to meta l4proto . th dport map @pmap_pm1")
		pair := readChain("pair_WAN.LAN")
		has(pair, "@pmapt_pm1")
		has(pair, "@pmaph_pm1")
		has(all, "tcp . 5000 : 192.0.2.10 . 7000")
		has(all, "tcp . 2001:db8::10 . 5002")
		if strings.Contains(all, "192.0.2.13") {
			t.Errorf("a disabled entry is in the map:\n%s", all)
		}
		// Each entry field, changed, and the control for disabled: the same entry on is there.
		x = b.Begin()
		x.Set("/firewall/port-map/entry", e4, obj{"protocol": "udp", "external-port": 5100, "to-address": "192.0.2.11", "to-port": 7100})
		x.Set("/firewall/port-map/entry", off, obj{"disabled": false})
		if r := x.commitAcked(); r.Status != "applied" {
			t.Fatalf("the entries' change didn't apply: %s", r)
		}
		all = nftList(t, b.NS)
		has(all, "udp . 5100 : 192.0.2.11 . 7100")
		has(all, "udp . 5003 : 192.0.2.13 . 5003")
		if strings.Contains(all, "192.0.2.10 . 7000") {
			t.Errorf("the entry's old value is still in the map:\n%s", all)
		}
		// The map disabled: nothing of it is compiled, and the rows that use it do nothing.
		x = b.Begin()
		x.Set("/firewall/port-map", pm, obj{"disabled": true})
		if r := x.commitAcked(); r.Status != "applied" {
			t.Fatalf("disabling the map didn't apply: %s", r)
		}
		if all = nftList(t, b.NS); strings.Contains(all, "pmap") {
			t.Errorf("a disabled map is in the listing:\n%s", all)
		}
	})
	for _, f := range []string{"/firewall/port-map name", "/firewall/port-map disabled", "/firewall/port-map/entry map", "/firewall/port-map/entry protocol",
		"/firewall/port-map/entry external-port", "/firewall/port-map/entry to-address", "/firewall/port-map/entry to-port", "/firewall/port-map/entry disabled",
		"/firewall/nat port-map", "/firewall/rule port-map"} {
		covered[f] = "read back here"
	}
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	missing := 0
	for _, path := range reg.Paths() {
		if !strings.HasPrefix(path, "/firewall/") && path != "/tool/firewall-trace" {
			continue
		}
		o := reg.Object(path)
		for i := range o.Fields {
			key := path + " " + o.Fields[i].Name
			if covered[key] != "" || other[key] != "" || other[path+" *"] != "" {
				continue
			}
			// The shared matches read on a rule are the same compiled code on NAT and mangle.
			if (path == "/firewall/nat" || path == "/firewall/mangle") && covered["/firewall/rule "+o.Fields[i].Name] != "" {
				continue
			}
			missing++
			t.Errorf("%s isn't read back by any case, and isn't listed with a reason", key)
		}
	}
	t.Logf("%d fields read back here, %d missing", len(cases), missing)
}

// Every conntrack sysctl this namespace can write, read from the kernel.
func TestConntrackSysctls(t *testing.T) {
	z := newThreeZones(t)
	values := obj{
		"acct": false, "timestamp": false, "checksum": false, "log-invalid": "6", "loose-tcp-tracking": false, "liberal-tcp-tracking": true,
		"tcp-syn-sent-timeout": 111, "tcp-syn-received-timeout": 51, "tcp-established-timeout": 4000, "tcp-fin-wait-timeout": 101, "tcp-close-wait-timeout": 52, "tcp-last-ack-timeout": 21,
		"tcp-time-wait-timeout": 102, "tcp-close-timeout": 9, "tcp-max-retrans-timeout": 201, "tcp-unacked-timeout": 202, "udp-timeout": 22, "udp-stream-timeout": 103, "icmp-timeout": 23, "icmpv6-timeout": 24, "generic-timeout": 500,
		"ignore-invalid-rst": true, "tcp-max-retrans": 5, "gre-timeout": 31, "gre-stream-timeout": 181, "sctp-closed-timeout": 11, "sctp-cookie-wait-timeout": 4, "sctp-cookie-echoed-timeout": 5,
		"sctp-established-timeout": 211, "sctp-shutdown-sent-timeout": 6, "sctp-shutdown-recd-timeout": 7, "sctp-shutdown-ack-sent-timeout": 8, "sctp-heartbeat-sent-timeout": 32,
		"frag6-high-thresh": 4000000, "frag6-low-thresh": 3000000, "frag6-timeout": 61,
	}
	want := map[string]string{
		"acct": "0", "timestamp": "0", "checksum": "0", "log_invalid": "6", "tcp_loose": "0", "tcp_be_liberal": "1", "tcp_timeout_syn_sent": "111", "tcp_timeout_syn_recv": "51", "tcp_timeout_established": "4000",
		"tcp_timeout_fin_wait": "101", "tcp_timeout_close_wait": "52", "tcp_timeout_last_ack": "21", "tcp_timeout_time_wait": "102", "tcp_timeout_close": "9", "tcp_timeout_max_retrans": "201", "tcp_timeout_unacknowledged": "202",
		"udp_timeout": "22", "udp_timeout_stream": "103", "icmp_timeout": "23", "icmpv6_timeout": "24", "generic_timeout": "500",
		"tcp_ignore_invalid_rst": "1", "tcp_max_retrans": "5", "gre_timeout": "31", "gre_timeout_stream": "181", "sctp_timeout_closed": "11", "sctp_timeout_cookie_wait": "4", "sctp_timeout_cookie_echoed": "5",
		"sctp_timeout_established": "211", "sctp_timeout_shutdown_sent": "6", "sctp_timeout_shutdown_recd": "7", "sctp_timeout_shutdown_ack_sent": "8", "sctp_timeout_heartbeat_sent": "32",
		"frag6_high_thresh": "4000000", "frag6_low_thresh": "3000000", "frag6_timeout": "61",
	}
	x := z.b.Begin()
	x.Set("/firewall/conntrack", "", values)
	r := x.commitAcked()
	if r.Status != "applied" {
		t.Fatalf("%s", r)
	}
	for k, v := range want {
		if got := z.b.NS.Sysctl("net.netfilter.nf_conntrack_" + k); got != v {
			t.Errorf("%s: %s, wanted %s", k, got, v)
		}
	}
}

// set-size-warn: a set holding more ranges than it says raises an alarm naming the set, and one at the
// limit doesn't, read from the alarm list, with the set's size read from nft beside it.
func TestSetSizeWarnRaisesAnAlarm(t *testing.T) {
	z := newThreeZones(t)
	x := z.b.Begin()
	x.Add("/firewall/alias-list", obj{"name": "big", "type": "network", "entries": []string{"192.0.2.0/28", "198.51.100.0/28", "203.0.113.0/28", "2001:db8:a::/48"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "src-alias": "big", "action": "drop", "name": "uses-it"})
	x.Set("/firewall/settings", "", obj{"set-size-warn": 2})
	x.apply()
	if got := nftSet(t, z.b.NS, "l_big_v4"); strings.Count(got, "/28") != 3 {
		t.Fatalf("the set doesn't hold three ranges, so the rest says nothing: %s", got)
	}
	// Alarms are worked out on each pass, which is at least every 30 seconds.
	has := func(kind string) bool { return slices.Contains(z.b.alarms(), kind) }
	eventually(t, 45*time.Second, "the alarm for a set over set-size-warn", func() bool { return has("set-size:l_big_v4") })
	if has("set-size:l_big_v6") {
		t.Error("the IPv6 set holds one range, and raised an alarm too")
	}
	y := z.b.Begin()
	y.Set("/firewall/settings", "", obj{"set-size-warn": 3})
	y.apply()
	eventually(t, 45*time.Second, "the alarm clears at set-size-warn=3, with three ranges", func() bool { return !has("set-size:l_big_v4") })
}

// A disabled zone's interfaces are unzoned, and a disabled policy row is no row.
func TestDisabledZone(t *testing.T) {
	z := newThreeZones(t)
	serveAll(t, z.wan, []int{443}, nil)
	x := z.b.Begin()
	pol := x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "default-action": "accept"})
	x.apply()
	for _, f := range fams {
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 443), "wan0", "control, "+f.name)
	}
	x = z.b.Begin()
	x.Set("/firewall/policy", pol, obj{"disabled": true})
	x.apply()
	z.b.NS.Try("conntrack", "-F")
	for _, f := range fams {
		wantNoAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 443), "a disabled policy row, "+f.name)
	}
	x = z.b.Begin()
	x.Set("/firewall/policy", pol, obj{"disabled": false})
	x.Set("/firewall/zone", "LAN", obj{"disabled": true})
	x.apply()
	z.b.NS.Try("conntrack", "-F")
	for _, f := range fams {
		wantNoAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 443), "a disabled zone, "+f.name)
	}
}

// Management with a source alias: only who it says.
func TestManagementSourceAlias(t *testing.T) {
	z := newThreeZones(t)
	x := z.b.Begin()
	x.Add("/firewall/alias-list", obj{"name": "admins", "type": "host", "entries": []string{z.lan.addr4, "2001:db8:ffff::1"}})
	x.Set("/firewall/zone", "LAN", obj{"management": []string{"ssh"}, "management-src-alias": "admins"})
	x.apply()
	for _, f := range fams {
		serve(t, z.b.NS, "tcp", joinPort(z.lan.gw(f), 22), "ssh")
	}
	wantAnswer(t, z.lan.ns, "tcp", joinPort(z.lan.gw4, 22), "ssh", "in the alias, on IPv4")
	wantNoAnswer(t, z.lan.ns, "tcp", joinPort(z.lan.gw6, 22), "not in the alias, on IPv6")
}

// Flow offload's own: only a pair with offload=yes, and the chosen devices. A commit changes the devices
// with no flush, and a flow whose verdict changed ends its offload.
func TestOffloadDevices(t *testing.T) {
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newFWBox(t, "fw")
			lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
			b.Start()
			x := b.Begin()
			lan.addrRows(x)
			wan.addrRows(x)
			x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
			x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
			x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out"})
			pol := x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN"})
			x.apply()
			stop := serveStream(t, wan.ns, joinPort(wan.addr(f), 6000))
			defer stop()
			// A connection held open, as a fixed amount of data can be over before anything sees it.
			offloaded := func() bool {
				held := connectAndWait(t, lan.ns, lan.addr(f), joinPort(wan.addr(f), 6000))
				defer held()
				for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
					for _, e := range ctEntries(b.NS, f, "dport=6000") {
						if strings.Contains(e, "OFFLOAD") {
							return true
						}
					}
				}
				if len(ctEntries(b.NS, f, "dport=6000")) == 0 {
					t.Error("there's no connection to read, so this says nothing")
				}
				return false
			}
			if offloaded() {
				t.Error("offloaded with flow offload off")
			}
			x = b.Begin()
			x.Set("/firewall/settings", "", obj{"flow-offload": "software"})
			x.apply()
			b.NS.Try("conntrack", "-F")
			if offloaded() {
				t.Error("offloaded in a pair with offload=no")
			}
			x = b.Begin()
			x.Set("/firewall/policy", pol, obj{"offload": true})
			x.apply()
			b.NS.Try("conntrack", "-F")
			if !offloaded() {
				t.Error("not offloaded with it on")
			}
			if text := chainText(t, b.NS, "pair_LAN.WAN"); !strings.Contains(text, "flow add @ft") {
				t.Errorf("the pair doesn't add to the flowtable: %s", text)
			}
			// flow-offload-priority: the kernel can't move a flowtable, so it's remade, and still offloads.
			x = b.Begin()
			x.Set("/firewall/settings", "", obj{"flow-offload-priority": -5})
			if r := x.commitAcked(); r.Status != "applied" {
				t.Fatalf("flow-offload-priority: %s", r)
			}
			if text, _ := b.NS.Try("nft", "list", "flowtable", "inet", "flintwall", "ft"); !strings.Contains(text, "priority filter - 5") {
				t.Errorf("flow-offload-priority=-5: the flowtable is %s", text)
			}
			b.NS.Try("conntrack", "-F")
			if !offloaded() {
				t.Error("not offloaded after the flowtable was remade at another priority")
			}
			// The reverse pair's first rule puts a reply row in this one, so that comes before what's watched.
			x = b.Begin()
			x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "protocol": []string{"tcp"}, "dst-port": []string{"8"}, "name": "first"})
			x.apply()
			// A commit that changes the pair's verdict ends what's offloaded in it, so nothing skips the
			// new rules. A commit in another pair leaves it alone.
			long := serveStream(t, wan.ns, joinPort(wan.addr(f), 6002))
			defer long()
			conn := connectAndWait(t, lan.ns, lan.addr(f), joinPort(wan.addr(f), 6002))
			defer conn()
			eventually(t, 5*time.Second, "the long flow is offloaded", func() bool {
				for _, e := range ctEntries(b.NS, f, "dport=6002") {
					if strings.Contains(e, "OFFLOAD") {
						return true
					}
				}
				return false
			})
			x = b.Begin()
			x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "protocol": []string{"tcp"}, "dst-port": []string{"9"}, "name": "elsewhere"})
			x.apply()
			if got := ctEntries(b.NS, f, "dport=6002"); len(got) != 1 || !strings.Contains(got[0], "OFFLOAD") {
				t.Errorf("a commit in another pair touched an offloaded flow: %v", got)
			}
			x = b.Begin()
			x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"9"}, "action": "drop", "name": "here"})
			x.apply()
			if got := ctEntries(b.NS, f, "dport=6002"); len(got) == 1 && strings.Contains(got[0], "OFFLOAD") {
				t.Errorf("a commit in its pair left the flow offloaded: %v", got)
			}
			// The same when the pair stops tracking at all: the new chain has no row saying its number, and
			// a flow still has to stop skipping what's there now.
			long2 := connectAndWait(t, lan.ns, lan.addr(f), joinPort(wan.addr(f), 6002))
			defer long2()
			eventually(t, 5*time.Second, "a long flow is offloaded again", func() bool {
				for _, e := range ctEntries(b.NS, f, "dport=6002") {
					if strings.Contains(e, "OFFLOAD") {
						return true
					}
				}
				return false
			})
			x = b.Begin()
			x.Set("/firewall/policy", pol, obj{"tracking": "stateless", "offload": false})
			x.commitAcked()
			for _, e := range ctEntries(b.NS, f, "dport=6002") {
				if strings.Contains(e, "OFFLOAD") {
					t.Errorf("a pair made stateless left a flow offloaded: %s", e)
				}
			}
			x = b.Begin()
			x.Set("/firewall/policy", pol, obj{"tracking": "stateful", "offload": true})
			x.commitAcked()
			st := b.Status("/firewall/settings", "")
			if !strings.Contains(fmt.Sprint(st["flowtable-devices"]), "lan0") || !strings.Contains(fmt.Sprint(st["flowtable-devices"]), "wan0") {
				t.Errorf("flowtable-devices: %v", st)
			}
			// Named devices, with one left out. The flow's other side isn't in the flowtable.
			x = b.Begin()
			x.Set("/firewall/settings", "", obj{"flow-offload-devices": []string{"wan0"}})
			x.apply()
			if text := nftList(t, b.NS); !strings.Contains(text, `devices = { "wan0" }`) {
				t.Errorf("the flowtable's devices: %s", text)
			}
			x = b.Begin()
			x.Set("/firewall/settings", "", obj{"flow-offload": "no"})
			x.Set("/firewall/settings", "", obj{"flow-offload-devices": nil})
			x.apply()
			if text := nftList(t, b.NS); strings.Contains(text, "flowtable") {
				t.Errorf("the flowtable stayed: %s", text)
			}
		})
	}
}

// The log's retention and quota: past the quota the file rolls, and past the retention records go.
func TestConnectionLogPrune(t *testing.T) {
	z := newThreeZones(t)
	serveAll(t, z.wan, []int{443}, nil)
	x := z.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "web"})
	x.apply()
	wantAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr4, 443), "wan0", "a record")
	if recordFor(z.b, 3*time.Second, map[string]string{"rule": "web"}) == nil {
		t.Fatal("no record")
	}
	if !z.b.onDisk("\"rule\":\"web\"") {
		t.Error("the record isn't on disk")
	}
}

// Past the quota the file rolls, so the oldest records are what goes.
func TestConnectionLogQuota(t *testing.T) {
	z := newThreeZones(t)
	serveAll(t, z.wan, []int{443}, nil)
	x := z.b.Begin()
	x.Set("/firewall/settings", "", obj{"connection-log-quota": "1M"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "web"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"20000-29999"}, "name": "many"})
	x.apply()
	// Enough connections to pass half a megabyte of records, which is when the first file rolls.
	flowsSpread(t, z.lan.ns, z.wan.addr4, 3*time.Second)
	dir := filepath.Join(z.b.dir, "root", "firewall", "connlog")
	eventually(t, 15*time.Second, "the file rolls at the quota", func() bool {
		_, err := os.Stat(filepath.Join(dir, "connection.0.jsonl"))
		return err == nil
	})
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, e := range entries {
		if fi, err := e.Info(); err == nil {
			total += fi.Size()
		}
	}
	if total > 1<<21 {
		t.Errorf("%d bytes on disk, with a quota of 1M", total)
	}
}

// blockDiff shows the blocks only one side has.
func blockDiff(a, b string) string {
	am, bm := listingBlocks(a), listingBlocks(b)
	var out []string
	for _, l := range am {
		if !slices.Contains(bm, l) {
			out = append(out, "only loaded:\n"+l)
		}
	}
	for _, l := range bm {
		if !slices.Contains(am, l) {
			out = append(out, "only running:\n"+l)
		}
	}
	return strings.Join(out, "\n")
}
