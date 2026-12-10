//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A-4604: a rule's packets and bytes in its status are read from the kernel by netlink, with no nft process.
// They must be the kernel's own counters: after traffic on each family through its own rule, the status (a
// row's, and the list's) says exactly what nft says of the same counter, read independently. A rule of each
// family keeps IPv4 and IPv6 apart; a rule nothing matched is the control, 0 in both.
func TestRuleCountersAreTheKernelsOnBothFamilies(t *testing.T) {
	z := newThreeZones(t)
	serveAll(t, z.wan, []int{443}, nil)
	x := z.b.Begin()
	id4 := x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "family": "ipv4", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "web4"})
	id6 := x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "family": "ipv6", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "web6"})
	idle := x.Add("/firewall/rule", obj{"from": "LAN", "to": "DMZ", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "idle"})
	x.Commit()
	for i := 0; i < 2; i++ {
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr4, 443), "wan0", "IPv4 through its rule")
	}
	for i := 0; i < 3; i++ {
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr6, 443), "wan0", "IPv6 through its rule")
	}
	list := map[string]obj{}
	for _, r := range z.b.Get("/rest/firewall/rule?view=status&fields=packets,bytes")["rows"].([]any) {
		row := r.(obj)
		list[fmt.Sprint(row["id"])] = row
	}
	for _, c := range []struct {
		name, id string
		some     bool
	}{{"IPv4", id4, true}, {"IPv6", id6, true}, {"no traffic", idle, false}} {
		kernel := nftCounter(t, z.b.NS, "c_"+c.id)
		row := z.b.Status("/firewall/rule", c.id)
		got := int(row["packets"].(float64))
		if got != kernel {
			t.Errorf("%s: the row's status says %d packets, nft says %d", c.name, got, kernel)
		}
		st, _ := list[c.id]["status"].(obj)
		if st == nil {
			t.Errorf("%s: the list's status has no row: %v", c.name, list[c.id])
		} else if n := int(st["packets"].(float64)); n != kernel {
			t.Errorf("%s: the list's status says %d packets, nft says %d", c.name, n, kernel)
		}
		if (kernel > 0) != c.some {
			t.Errorf("%s: nft says %d packets", c.name, kernel)
		}
		if c.some && row["bytes"].(float64) <= 0 {
			t.Errorf("%s: %d packets and no bytes: %v", c.name, got, row)
		}
	}
}

// ruleHandle finds a rule by its counter's name in the table's listing: its chain and handle.
func ruleHandle(t testing.TB, n *NS, counter string) (chain, handle string) {
	t.Helper()
	out, err := n.Try("nft", "-a", "list", "table", "inet", "flintwall")
	if err != nil {
		t.Fatalf("nft list: %v\n%s", err, out)
	}
	cur := ""
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "chain" {
			cur = f[1]
		}
		if strings.Contains(l, `counter name "`+counter+`"`) {
			if i := strings.LastIndex(l, "# handle "); i >= 0 {
				return cur, strings.TrimSpace(l[i+len("# handle "):])
			}
		}
	}
	return "", ""
}

// A-4601: a pass that applied nothing verifies against the read it made for its plan, so the periodic pass reads
// the table once and not twice. A rule removed by hand must still be found by the next periodic pass and put back,
// and its traffic pass again on both families. The control is the kernel's listing right after the removal, read
// by nft itself, without the rule.
func TestARuleRemovedByHandIsPutBackByThePeriodicPass(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	b.Args = append(b.Args, "--reconcile-interval", "2s")
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	id := x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "web"})
	x.Commit()
	serveMany(t, wan.ns, wan.name, []string{wan.addr4, wan.addr6}, []int{443}, nil)
	for _, f := range fams {
		wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), 443), "wan0", "before, "+f.name)
	}
	for round := 0; round < 2; round++ {
		chain, handle := ruleHandle(t, b.NS, "c_"+id)
		if handle == "" {
			t.Fatalf("round %d: the rule is not in the table", round)
		}
		b.NS.Run("nft", "delete", "rule", "inet", "flintwall", chain, "handle", handle)
		if _, h := ruleHandle(t, b.NS, "c_"+id); h != "" {
			t.Fatalf("control, round %d: the rule is still there after nft deleted it (handle %s)", round, h)
		}
		eventually(t, 15*time.Second, "the rule put back by the periodic pass", func() bool {
			_, h := ruleHandle(t, b.NS, "c_"+id)
			return h != ""
		})
		for _, f := range fams {
			wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), 443), "wan0", fmt.Sprintf("round %d, after the repair, %s", round, f.name))
		}
	}
	if !strings.Contains(b.Log(), "drift: putting it back") {
		t.Error("the repair was not logged")
	}
}

// A-4605: the periodic pass reads the table again only when the kernel's ruleset generation (or the
// interfaces) moved. With nft wrapped to count its listings of the table, passes every 2 s over a quiet table
// list it at most once in 10 s (the five-minute full read is not reached); a rule removed by hand moves the
// generation, and the next pass reads the table, finds it and puts it back, on both families. The control for
// the count is the same box while something changes: each change is read.
func TestThePeriodicPassReadsTheTableOnlyWhenItChanged(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	real, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	calls := filepath.Join(b.dir, "nft-calls")
	prog := filepath.Join(b.dir, "nft-counting")
	os.WriteFile(prog, []byte(fmt.Sprintf("#!/bin/sh\necho \"$*\" >> %q\nexec %q \"$@\"\n", calls, real)), 0o755)
	b.Args = append(b.Args, "--reconcile-interval", "2s", "--nft", prog)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	id := x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "web"})
	x.Commit()
	serveMany(t, wan.ns, wan.name, []string{wan.addr4, wan.addr6}, []int{443}, nil)
	listings := func() int {
		data, _ := os.ReadFile(calls)
		return strings.Count(string(data), "list table inet flintwall\n")
	}
	time.Sleep(4 * time.Second) // settled after the commit
	before := listings()
	time.Sleep(10 * time.Second) // five periodic passes
	if n := listings() - before; n > 1 {
		t.Errorf("a quiet table was listed %d times in 10 s of passes every 2 s", n)
	}
	for _, f := range fams {
		wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), 443), "wan0", "before, "+f.name)
	}
	// Control: a change by hand is read by the next pass, and put back.
	before = listings()
	chain, handle := ruleHandle(t, b.NS, "c_"+id)
	b.NS.Run("nft", "delete", "rule", "inet", "flintwall", chain, "handle", handle)
	if _, h := ruleHandle(t, b.NS, "c_"+id); h != "" {
		t.Fatal("control: the rule is still there after nft deleted it")
	}
	eventually(t, 15*time.Second, "the rule put back", func() bool {
		_, h := ruleHandle(t, b.NS, "c_"+id)
		return h != ""
	})
	if n := listings() - before; n < 1 {
		t.Errorf("the table was put back with no listing of it read: %d", n)
	}
	for _, f := range fams {
		wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), 443), "wan0", "after the repair, "+f.name)
	}
}
