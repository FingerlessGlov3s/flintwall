//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// connlogLab is a client, a server and a public address, for every kind of NAT.
type connlogLab struct {
	b             *Box
	lan, wan, srv *fwHost
	pub           map[int]string
	wanNet        map[int]string
}

func newConnlogLab(t *testing.T) *connlogLab {
	t.Helper()
	b := newFWBox(t, "fw")
	lan, wan, srv := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2), addHost(t, b, "srv0", 3)
	serveAll(t, wan, []int{443, 25, 8081}, []int{53})
	serveAll(t, srv, []int{8080}, nil)
	pub := map[int]string{4: "203.0.113.10", 6: "2001:db8:113::10"}
	b.Start()
	x := b.Begin()
	for _, h := range []*fwHost{lan, wan, srv} {
		h.addrRows(x)
	}
	x.Add("/firewall/zone", obj{"name": "TRUST", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "INTERNET", "interfaces": []string{"wan0"}})
	x.Add("/firewall/zone", obj{"name": "DMZ", "interfaces": []string{"srv0"}})
	x.Add("/firewall/rule", obj{"from": "TRUST", "to": "INTERNET", "dst-port": []string{"25"}, "protocol": []string{"tcp"}, "action": "drop", "name": "deny-smtp"})
	x.Add("/firewall/rule", obj{"from": "TRUST", "to": "INTERNET", "name": "trust-internet"})
	x.Add("/firewall/rule", obj{"from": "INTERNET", "to": "DMZ", "name": "web-in", "protocol": []string{"tcp"}, "dst-port": []string{"8080"}})
	x.Add("/firewall/rule", obj{"from": "TRUST", "to": "DMZ", "name": "lan-to-web"})
	x.Add("/firewall/policy", obj{"from": "DMZ", "to": "DMZ", "default-action": "accept"})
	for _, f := range fams {
		wan.ns.IP(f.flag, "route", "add", pub[f.v]+f.pick("/32", "/128"), "via", wan.gw(f))
		x.Add("/ipv6/address", obj{"address": pub[f.v] + f.pick("/32", "/128"), "interface": "lo", "no-dad": f.v == 6})
		x.Add("/firewall/nat", obj{"family": f.name, "action": "dest-nat", "in-interface": "wan0", "dst-address": []string{pub[f.v]}, "protocol": []string{"tcp"}, "dst-port": []string{"443"},
			"to-addresses": srv.addr(f), "to-ports": "8080", "name": "dnat-web-" + f.name})
		x.Add("/firewall/nat", obj{"family": f.name, "action": "dest-nat", "in-interface": "lan0", "dst-address": []string{pub[f.v]}, "protocol": []string{"tcp"}, "dst-port": []string{"443"},
			"to-addresses": srv.addr(f), "to-ports": "8080", "name": "dnat-in-" + f.name})
		x.Add("/firewall/nat", obj{"family": f.name, "action": "masquerade", "out-interface": "srv0", "in-interface": "lan0", "dst-address": []string{srv.addr(f)}, "name": "hairpin-src-" + f.name})
	}
	x.apply()
	return &connlogLab{b, lan, wan, srv, pub, nil}
}

// T-CONNLOG-1. For each kind of NAT and for none, a record has the right zones, interfaces, rule, NAT
// rule and all addresses, against what a capture on each side really shows, within 3 seconds.
func TestConnectionRecordsAgainstCaptures(t *testing.T) {
	l := newConnlogLab(t)
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) {
			// No NAT, first: the addresses are the same on both sides, and the record says none.
			start := time.Now()
			serverSide := capText(t, l.wan.ns, "e0", "tcp port 443")
			wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 443), "wan0", "no NAT")
			seen := serverSide()
			r := recordFor(l.b, 3*time.Second, map[string]string{"rule": "trust-internet", "dst": joinPort(l.wan.addr(f), 443)})
			if r == nil {
				t.Fatalf("no record within 3 s of the first packet: %v", logRecords(l.b, ""))
			}
			t.Logf("no NAT: the record came within %s", time.Since(start).Round(10*time.Millisecond))
			for k, want := range map[string]string{"from-zone": "TRUST", "to-zone": "INTERNET", "in-interface": "lan0", "out-interface": "wan0", "nat": "none", "verdict": "accepted", "event": "connection-start", "protocol": "tcp"} {
				if got := strv(r, k); got != want {
					t.Errorf("no NAT: %s is %q, wanted %q: %v", k, got, want, r)
				}
			}
			if !strings.Contains(seen, l.lan.addr(f)) || !strings.Contains(strv(r, "src"), l.lan.addr(f)) {
				t.Errorf("no NAT: the record's source %s doesn't agree with the capture:\n%s", strv(r, "src"), seen)
			}
			if f.v == 6 && !strings.HasPrefix(strv(r, "dst"), "[") {
				t.Errorf("an IPv6 address with a port has to be bracketed: %s", strv(r, "dst"))
			}

			// Masquerade: the far side's capture shows what the record says it became.
			x := l.b.Begin()
			mq := x.Add("/firewall/nat", obj{"family": f.name, "action": "masquerade", "out-interface": "wan0", "name": "wan-nat-" + f.name})
			x.apply()
			l.b.NS.Try("conntrack", "-F")
			serverSide = capText(t, l.wan.ns, "e0", "tcp port 8081")
			wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 8081), "wan0", "masquerade")
			seen = serverSide()
			r = recordFor(l.b, 3*time.Second, map[string]string{"src-nat-rule": "wan-nat-" + f.name, "dst": joinPort(l.wan.addr(f), 8081)})
			if r == nil {
				t.Fatalf("masquerade: no record: %v", logRecords(l.b, ""))
			}
			newSrc := strv(r, "translated-src")
			host := l.wan.gw(f)
			if !strings.Contains(newSrc, host) || !strings.Contains(seen, host) || strv(r, "nat") != "source" {
				t.Errorf("masquerade: the record says it became %q, nat=%s, and the far side saw:\n%s", newSrc, strv(r, "nat"), seen)
			}
			if p := regexp.MustCompile(regexp.QuoteMeta(host) + `\.(\d+) >`).FindStringSubmatch(seen); p == nil || !strings.HasSuffix(newSrc, ":"+p[1]) {
				t.Errorf("masquerade: the record's port in %q doesn't agree with the capture:\n%s", newSrc, seen)
			}
			x = l.b.Begin()
			x.Del("/firewall/nat", mq)
			x.apply()

			// A port forward: the public address the client used, and the real server.
			serverSide = capText(t, l.srv.ns, "e0", "tcp port 8080")
			wantAnswer(t, l.wan.ns, "tcp", joinPort(l.pub[f.v], 443), "srv0", "port forward")
			seen = serverSide()
			r = recordFor(l.b, 3*time.Second, map[string]string{"dst-nat-rule": "dnat-web-" + f.name, "rule": "web-in"})
			if r == nil {
				t.Fatalf("port forward: no record: %v", logRecords(l.b, ""))
			}
			if strv(r, "dst") != joinPort(l.pub[f.v], 443) || strv(r, "translated-dst") != joinPort(l.srv.addr(f), 8080) || strv(r, "nat") != "destination" {
				t.Errorf("port forward: %v", r)
			}
			if strv(r, "from-zone") != "INTERNET" || strv(r, "to-zone") != "DMZ" || strv(r, "in-interface") != "wan0" || strv(r, "out-interface") != "srv0" {
				t.Errorf("port forward's zones or interfaces: %v", r)
			}
			if !strings.Contains(seen, l.srv.addr(f)) {
				t.Errorf("port forward: the server's capture:\n%s", seen)
			}

			// Hairpin: both kinds in one record, and the zones are where it really went.
			serverSide = capText(t, l.srv.ns, "e0", "tcp port 8080")
			wantAnswer(t, l.lan.ns, "tcp", joinPort(l.pub[f.v], 443), "srv0", "hairpin")
			seen = serverSide()
			r = recordFor(l.b, 3*time.Second, map[string]string{"dst-nat-rule": "dnat-in-" + f.name, "rule": "lan-to-web"})
			if r == nil {
				t.Fatalf("hairpin: no record: %v", logRecords(l.b, ""))
			}
			if strv(r, "nat") != "both" || strv(r, "src-nat-rule") != "hairpin-src-"+f.name || strv(r, "from-zone") != "TRUST" || strv(r, "to-zone") != "DMZ" {
				t.Errorf("hairpin: %v", r)
			}
			if !strings.Contains(strv(r, "translated-src"), l.srv.gw(f)) || !strings.Contains(seen, l.srv.gw(f)) {
				t.Errorf("hairpin: the record says %q, and the server saw:\n%s", strv(r, "translated-src"), seen)
			}

			// A denied connection: one record with a count, and with its addresses.
			c := make(chan string, 1)
			go func() { c <- probe(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 25)) }()
			r = recordFor(l.b, 3*time.Second, map[string]string{"rule": "deny-smtp", "dst": joinPort(l.wan.addr(f), 25)})
			if got := <-c; got != "" {
				t.Errorf("the denied connection was answered, by %q", got)
			}
			if r == nil {
				t.Fatalf("denied: no record within 3 s: %v", logRecords(l.b, ""))
			}
			if strv(r, "event") != "connection-denied" || strv(r, "verdict") != "dropped" || !strings.Contains(strv(r, "src"), l.lan.addr(f)) {
				t.Errorf("denied: %v", r)
			}
			time.Sleep(1500 * time.Millisecond)
			var same []map[string]any
			for _, x := range logRecords(l.b, "?rule=deny-smtp") {
				if strv(x, "dst") == joinPort(l.wan.addr(f), 25) {
					same = append(same, x)
				}
			}
			if len(same) != 1 || num(same[0]["count"]) < 2 {
				t.Errorf("one attempt, retried, should be one record with a count: %v", same)
			}
			// A denied port forward keeps the public address the client used.
			x = l.b.Begin()
			den := x.Add("/firewall/nat", obj{"family": f.name, "action": "dest-nat", "in-interface": "wan0", "dst-address": []string{l.pub[f.v]}, "protocol": []string{"tcp"}, "dst-port": []string{"444"},
				"to-addresses": l.srv.addr(f), "to-ports": "9999", "name": "denied-fwd-" + f.name})
			x.apply()
			wantNoAnswer(t, l.wan.ns, "tcp", joinPort(l.pub[f.v], 444), "a forward with no accept")
			r = recordFor(l.b, 3*time.Second, map[string]string{"dst": joinPort(l.pub[f.v], 444), "event": "connection-denied"})
			if r == nil || strv(r, "translated-dst") != joinPort(l.srv.addr(f), 9999) {
				t.Errorf("a denied port forward should show both addresses: %v", r)
			}
			x = l.b.Begin()
			x.Del("/firewall/nat", den)
			x.apply()
		})
	}
}

// The live table agrees with the history, a rename leaves old records alone, and a restart says
// unknown rather than a wrong answer. T-CONNLOG-3.
func TestLiveTableAgreesWithHistory(t *testing.T) {
	l := newConnlogLab(t)
	stop := serveStream(t, l.wan.ns, joinPort(l.wan.addr4, 6001))
	defer stop()
	stop6 := serveStream(t, l.wan.ns, joinPort(l.wan.addr6, 6001))
	defer stop6()
	for _, f := range fams {
		end := connectAndWait(t, l.lan.ns, l.lan.addr(f), joinPort(l.wan.addr(f), 6001))
		defer end()
		r := recordFor(l.b, 3*time.Second, map[string]string{"dst": joinPort(l.wan.addr(f), 6001)})
		if r == nil {
			t.Fatalf("%s: no record: %v", f.name, logRecords(l.b, ""))
		}
		rows := l.b.Rows("/rest/firewall/connection?dst-port=6001&dst-address=" + l.wan.addr(f))
		if len(rows) != 1 {
			t.Fatalf("%s: the live table has %d rows: %v", f.name, len(rows), rows)
		}
		row := rows[0]
		for _, k := range []string{"rule", "from-zone", "to-zone", "in-interface", "out-interface"} {
			if strv(row, k) != strv(r, k) {
				t.Errorf("%s: %s: the live table says %q, and the history %q", f.name, k, strv(row, k), strv(r, k))
			}
		}
		if strv(row, "src-address") != l.lan.addr(f) || !strings.Contains(strv(row, "flags"), "R") {
			t.Errorf("%s: the live row: %v", f.name, row)
		}
	}
	// A rename: old records keep the name they had, and new ones have the new one.
	id := ""
	for _, r := range l.b.Rows("/rest/firewall/rule") {
		if strv(r, "name") == "trust-internet" {
			id = strv(r, "id")
		}
	}
	x := l.b.Begin()
	x.Set("/firewall/rule", id, obj{"name": "renamed"})
	x.apply()
	if r := recordFor(l.b, time.Second, map[string]string{"rule": "trust-internet", "dst": joinPort(l.wan.addr4, 6001)}); r == nil {
		t.Error("the old record lost the name it had")
	} else if strv(r, "rule-id") != id {
		t.Errorf("the record's permanent id is %q, and the row's is %s", strv(r, "rule-id"), id)
	}
	wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr4, 443), "wan0", "a new connection")
	if r := recordFor(l.b, 3*time.Second, map[string]string{"rule": "renamed", "dst": joinPort(l.wan.addr4, 443)}); r == nil {
		t.Errorf("a new connection isn't under the new name: %v", logRecords(l.b, ""))
	}
	seqBefore := 0
	for _, r := range logRecords(l.b, "") {
		if s := num(r["sequence"]); s > seqBefore {
			seqBefore = s
		}
	}
	// A restart: the old flows are unknown, the history is still there, and numbers carry on.
	time.Sleep(1200 * time.Millisecond)
	l.b.Stop()
	l.b.Start()
	eventually(t, 5*time.Second, "history survives a restart", func() bool {
		return recordFor(l.b, 0, map[string]string{"rule": "trust-internet", "dst": joinPort(l.wan.addr4, 6001)}) != nil
	})
	rows := l.b.Rows("/rest/firewall/connection?dst-port=6001")
	if len(rows) == 0 {
		t.Fatal("the old flow should have survived the restart")
	}
	for _, r := range rows {
		if strv(r, "rule") != "unknown" {
			t.Errorf("a flow from before the restart claims rule %q", strv(r, "rule"))
		}
	}
	wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr4, 8081), "wan0", "after a restart")
	r := recordFor(l.b, 3*time.Second, map[string]string{"dst": joinPort(l.wan.addr4, 8081), "rule": "renamed"})
	if r == nil {
		t.Fatalf("a record after a restart: %v", logRecords(l.b, ""))
	}
	if num(r["sequence"]) <= seqBefore {
		t.Errorf("sequence went back: %v after %d", r["sequence"], seqBefore)
	}
}

// S-4: the connection log helper runs behind a system call filter (seccomp mode 2), with no_new_privs
// and a 4 GiB address space limit, and does its work that way: a record is made and the live table is
// read. The control is the box's own core, which has no filter.
func TestTheHelperIsConfined(t *testing.T) {
	l := newConnlogLab(t)
	status := func(pid int) map[string]string {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]string{}
		for _, ln := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(ln, ":"); ok {
				m[k] = strings.TrimSpace(v)
			}
		}
		return m
	}
	stats := func() obj { return l.b.Action("/rest/firewall/connection-log/action/stats", obj{}) }
	var helper int
	eventually(t, 15*time.Second, "the helper running", func() bool {
		st := stats()
		helper = num(st["helper-pid"])
		return helper != 0 && st["helper-state"] == "running"
	})
	if h := status(helper); h["Seccomp"] != "2" || h["NoNewPrivs"] != "1" {
		t.Errorf("the helper: Seccomp %q, NoNewPrivs %q", h["Seccomp"], h["NoNewPrivs"])
	}
	if core := status(l.b.cmd.Process.Pid); core["Seccomp"] != "0" {
		t.Errorf("control: the core has Seccomp %q", core["Seccomp"])
	}
	limits, _ := os.ReadFile(fmt.Sprintf("/proc/%d/limits", helper))
	if !strings.Contains(string(limits), "Max address space") || !strings.Contains(string(limits), "4294967296") {
		t.Errorf("the helper's limits:\n%s", limits)
	}
	// It works that way, on both families, and the live table is read through the slices
	stop := serveStream(t, l.wan.ns, joinPort(l.wan.addr4, 6001))
	defer stop()
	stop6 := serveStream(t, l.wan.ns, joinPort(l.wan.addr6, 6001))
	defer stop6()
	for _, f := range fams {
		end := connectAndWait(t, l.lan.ns, l.lan.addr(f), joinPort(l.wan.addr(f), 6001))
		defer end()
		if r := recordFor(l.b, 3*time.Second, map[string]string{"dst": joinPort(l.wan.addr(f), 6001)}); r == nil {
			t.Fatalf("%s: no record from the confined helper", f.name)
		}
		if rows := l.b.Rows("/rest/firewall/connection?dst-port=6001&dst-address=" + l.wan.addr(f)); len(rows) != 1 {
			t.Fatalf("%s: the live table has %d rows", f.name, len(rows))
		}
	}
	if st := stats(); num(st["helper-restarts"]) != 0 {
		t.Errorf("the helper was restarted: %v", st["helper-last-exit"])
	}
}

// T-CONNLOG-5: a record says what each mangle action really did, against a capture at the far end.
func TestMangleInConnectionRecords(t *testing.T) {
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newFWBox(t, "fw")
			lan, wan, other := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2), addHost(t, b, "oth0", 3)
			serveAll(t, wan, []int{8081, 8082}, nil)
			serveAll(t, other, []int{8083}, nil)
			b.Start()
			b.NS.IP("link", "set", "wan0", "mtu", "1420")
			x := b.Begin()
			lan.addrRows(x)
			wan.addrRows(x)
			other.addrRows(x)
			x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
			x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0", "oth0"}})
			x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out"})
			x.Add("/firewall/mangle", obj{"chain": "forward", "action": "change-mss", "clamp-interface": "wan0", "name": "wan-clamp"})
			x.Add("/firewall/mangle", obj{"chain": "prerouting", "action": "mark-routing", "new-routing-mark": "steer", "protocol": []string{"tcp"}, "dst-port": []string{"8082"}, "name": "route-it"})
			x.Add("/firewall/mangle", obj{"chain": "forward", "action": "mark-connection", "new-connection-mark": "tagged", "protocol": []string{"tcp"}, "dst-port": []string{"8082"}, "name": "tag"})
			x.Add("/firewall/mangle", obj{"chain": "forward", "action": "change-dscp", "new-dscp": "ef", "protocol": []string{"tcp"}, "dst-port": []string{"8082"}, "name": "voice"})
			if f.v == 4 {
				x.Add("/firewall/mangle", obj{"chain": "forward", "family": "ipv4", "action": "change-ttl", "new-ttl": "set:33", "protocol": []string{"tcp"}, "dst-port": []string{"8082"}, "name": "hops"})
			} else {
				x.Add("/firewall/mangle", obj{"chain": "forward", "family": "ipv6", "action": "change-hop-limit", "new-hop-limit": "set:33", "protocol": []string{"tcp"}, "dst-port": []string{"8082"}, "name": "hops"})
			}
			x.apply()
			target, full := 1420-f.pick2(40, 60), 1500-f.pick2(40, 60)

			cs := capText(t, wan.ns, "e0", "tcp port 8081")
			cc := capText(t, lan.ns, "e0", "tcp port 8081")
			wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), 8081), "wan0", "clamped")
			syn, ack := mssOfFlag(cs(), "S"), mssOfFlag(cc(), "S.")
			r := recordFor(b, 3*time.Second, map[string]string{"dst": joinPort(wan.addr(f), 8081), "mss-clamped": "true"})
			if r == nil {
				t.Fatalf("no record of the clamp: %v", logRecords(b, ""))
			}
			text := fmt.Sprint(r["mangle"])
			if !strings.Contains(text, fmt.Sprintf("wan-clamp mss %d>%d", full, syn)) || !strings.Contains(text, fmt.Sprintf("wan-clamp reply mss %d>%d", full, ack)) {
				t.Errorf("the record's clamp doesn't match the wire: capture %d and %d, record %s", syn, ack, text)
			}
			if num(r["mss"]) != syn || num(r["reply-mss"]) != ack || num(r["mss-before"]) != full || num(r["reply-mss-before"]) != full {
				t.Errorf("the fields don't match the wire, %d and %d: %v", syn, ack, r)
			}
			if syn != target {
				t.Errorf("the wire shows %d, wanted %d", syn, target)
			}

			// A clamp that changed nothing says so, and doesn't claim a clamp.
			lan.ns.IP(f.flag, "route", "replace", "default", "via", lan.gw(f), "advmss", "1200")
			b.NS.Try("conntrack", "-F")
			cs = capText(t, wan.ns, "e0", "tcp port 8081")
			wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), 8081), "wan0", "already low")
			if got := mssOfFlag(cs(), "S"); got != 1200 {
				t.Errorf("1200 reached the server as %d", got)
			}
			var low map[string]any
			eventually(t, 3*time.Second, "a record of a clamp that changed nothing", func() bool {
				for _, x := range logRecords(b, "") {
					if strings.Contains(fmt.Sprint(x["mangle"]), "wan-clamp mss 1200 unchanged") {
						low = x
						return true
					}
				}
				return false
			})
			if low != nil && strv(low, "mss") != "1200" {
				t.Errorf("the unchanged clamp's record: %v", low)
			}
			lan.ns.IP(f.flag, "route", "replace", "default", "via", lan.gw(f))

			// DSCP, TTL or hop limit, routing and connection marks, with the first two on the wire.
			cs = capText(t, wan.ns, "e0", "tcp port 8082")
			wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), 8082), "wan0", "mangled")
			wire := cs()
			r = recordFor(b, 3*time.Second, map[string]string{"dst": joinPort(wan.addr(f), 8082)})
			if r == nil {
				t.Fatalf("no record of the mangled connection: %v", logRecords(b, ""))
			}
			text = fmt.Sprint(r["mangle"])
			first := strings.Split(wire, "\n")
			firstLine := ""
			for _, line := range first {
				if strings.Contains(line, f.pick("tos", "IP6")) {
					firstLine = line
					break
				}
			}
			tos := f.pick("tos 0xb8", "class 0xb8")
			hop := f.pick("ttl 33", "hlim 33")
			if !strings.Contains(firstLine, tos) || !strings.Contains(text, "voice dscp 0>46") || num(r["dscp-set"]) != 46 {
				t.Errorf("DSCP: the wire says %q, the record %q, dscp-set %v", firstLine, text, r["dscp-set"])
			}
			if !strings.Contains(firstLine, hop) || !regexp.MustCompile(`hops ttl \d+>33`).MatchString(text) || num(r["ttl-set"]) != 33 {
				t.Errorf("TTL: the wire says %q, the record %q", firstLine, text)
			}
			if !strings.Contains(text, "route-it mark") || !strings.Contains(fmt.Sprint(r["marks-set"]), "routing:steer") {
				t.Errorf("routing mark: %q, marks-set %v", text, r["marks-set"])
			}
			if !strings.Contains(text, "tag ct-mark") || !strings.Contains(fmt.Sprint(r["marks-set"]), "connection:tagged") {
				t.Errorf("connection mark: %q, marks-set %v", text, r["marks-set"])
			}
			rows := b.Rows("/rest/firewall/connection?dst-port=8082")
			if len(rows) == 0 || strv(rows[0], "connection-mark") != "tagged" {
				t.Errorf("the live table's connection mark: %v", rows)
			}

			// A control that matched no row says nothing, and has a record, so that absence means something.
			wantAnswer(t, lan.ns, "tcp", joinPort(other.addr(f), 8083), "oth0", "control")
			r = recordFor(b, 3*time.Second, map[string]string{"dst": joinPort(other.addr(f), 8083)})
			if r == nil {
				t.Fatal("the control has no record")
			}
			if r["mangle"] != nil {
				t.Errorf("a connection no mangle row matched claims one did: %v", r["mangle"])
			}

			// A SYN-ACK that never comes: it's still recorded, within 3 seconds.
			start := time.Now()
			go probe(t, lan.ns, "tcp", joinPort(f.pick("10.2.0.99", "2001:db8:1002::99"), 8081))
			r = recordFor(b, 3*time.Second, map[string]string{"dst": joinPort(f.pick("10.2.0.99", "2001:db8:1002::99"), 8081)})
			if r == nil {
				t.Fatalf("a SYN that's never answered has no record within 3 s: %v", logRecords(b, ""))
			}
			if strv(r, "reply-mss") != "" {
				t.Errorf("a record claims a reply MSS with no reply: %v", r)
			}
			t.Logf("unanswered: recorded after %s", time.Since(start).Round(10*time.Millisecond))
		})
	}
}

// TestHelperFlows opens as many short UDP flows as it can for a time, and says how many were answered.
// It's flows' child, run in a client's namespace with FLINTWALL_FLOWS set, and skips in the suite's
// own run by design: "helper" is the test's, not flintwall-connlog. TestHelperFlowsSpread is the same.
func TestHelperFlows(t *testing.T) {
	spec := envOrSkip(t, "FLINTWALL_FLOWS")
	parts := strings.Split(spec, ",")
	addr := parts[0]
	dur, _ := time.ParseDuration(parts[1])
	end := time.Now().Add(dur)
	sent, got := 0, 0
	buf := make([]byte, 64)
	for time.Now().Before(end) {
		c, err := netDial(addr)
		if err != nil {
			continue
		}
		sent++
		c.Write([]byte("x"))
		c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, err := c.Read(buf); err == nil {
			got++
		}
		c.Close()
	}
	fmt.Println("FLOWS", sent, got)
}

func flows(t testing.TB, n *NS, addr string, d time.Duration) (int, int) {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperFlows$", "-test.v")
	cmd.Env = append(os.Environ(), "FLINTWALL_FLOWS="+addr+","+d.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("flows: %v\n%s", err, out)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if s, ok := strings.CutPrefix(strings.TrimSpace(l), "FLOWS "); ok {
			p := strings.Fields(s)
			a, _ := strconv.Atoi(p[0])
			b, _ := strconv.Atoi(p[1])
			return a, b
		}
	}
	return 0, 0
}

// T-CONNLOG-2: new connections per second with the log on and off. A VM's numbers, so they're reported,
// and what's asserted is what doesn't depend on the machine: under an overload, forced by stopping the
// reader, forwarding carries on, what's lost is counted, and no record claims the wrong rule.
func TestConnectionLogUnderLoad(t *testing.T) {
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newFWBox(t, "fw")
			lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
			serveAll(t, wan, nil, []int{53, 54})
			b.Start()
			x := b.Begin()
			lan.addrRows(x)
			wan.addrRows(x)
			x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
			x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
			x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"53"}, "name": "port-53"})
			x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"54"}, "name": "port-54"})
			x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"20000-29999"}, "name": "many"})
			x.apply()
			stats := func() obj { return b.Action("/rest/firewall/connection-log/action/stats", obj{}) }
			settle := func() int {
				start := time.Now()
				last, still := num(stats()["records"]), time.Now()
				for time.Since(still) < 2*time.Second && time.Since(start) < 60*time.Second {
					time.Sleep(200 * time.Millisecond)
					if n := num(stats()["records"]); n != last {
						last, still = n, time.Now()
					}
				}
				return last
			}
			d := 5 * time.Second
			sentOn, gotOn := flows(t, lan.ns, joinPort(wan.addr(f), 53), d)
			t.Logf("%s, log on: %d flows sent, %d answered, %.0f a second", f.name, sentOn, gotOn, float64(gotOn)/d.Seconds())
			records := settle()
			// A source port comes round again, and that's the same connection, so conntrack says how many
			// there really were. It's read before a UDP entry can time out.
			conns := len(ctEntries(b.NS, f, "dport=53"))
			t.Logf("%s: %d records for %d connections: %v", f.name, records, conns, stats())
			if records != conns {
				t.Errorf("%s: %d records for %d connections, with no overload", f.name, records, conns)
			}
			y := b.Begin()
			off := b.Rows("/rest/firewall/rule")
			y.Set("/firewall/settings", "", obj{"connection-log": false})
			y.apply()
			sentOff, gotOff := flows(t, lan.ns, joinPort(wan.addr(f), 54), d)
			t.Logf("%s, log off: %d flows sent, %d answered, %.0f a second", f.name, sentOff, gotOff, float64(gotOff)/d.Seconds())
			if gotOn == 0 || gotOff == 0 {
				t.Errorf("no flows were answered: on %d, off %d", gotOn, gotOff)
			}
			_ = off
			y = b.Begin()
			y.Set("/firewall/settings", "", obj{"connection-log": true})
			y.apply()
			// Off stopped the readers (A-768). Once the commit that turns the log on is applied they're
			// listening again, as its record lines are loaded: a connection in between would have no
			// record and nothing counting it, which is what the overload below found (A-790).
			if st := stats(); st["engine"] == "off" || st["listening"] != true {
				t.Errorf("%s: the commit that turned the log on is applied, and its readers aren't listening: %v", f.name, st)
			}

			// The overload: the reader stops, and connections keep coming, each new.
			before := stats()
			if err := syscall.Kill(-b.cmd.Process.Pid, syscall.SIGSTOP); err != nil {
				t.Fatal(err)
			}
			cont := func() { syscall.Kill(-b.cmd.Process.Pid, syscall.SIGCONT) }
			defer cont()
			sentStop, gotStop := flowsSpread(t, lan.ns, wan.addr(f), 8*time.Second)
			serveCheck, _ := flows(t, lan.ns, joinPort(wan.addr(f), 54), time.Second)
			cont()
			t.Logf("%s, with the reader stopped: %d flows sent, %d answered, and then %d more", f.name, sentStop, gotStop, serveCheck)
			if sentStop == 0 || serveCheck == 0 {
				t.Errorf("forwarding stopped with the reader: %d, %d", sentStop, serveCheck)
			}
			after := settle()
			// What's counted comes in its own time: a message held for its event is a lost event after
			// 5 s, and a gap in the group's numbering shows at the next message. So nothing held, then
			// one more logged connection, then what's counted. Before A-768 the log-off phase's events
			// were counted in this window too, which passed this check whatever the overload did.
			eventually(t, 30*time.Second, "nothing held", func() bool { return num(stats()["held"]) == 0 })
			flows(t, lan.ns, joinPort(wan.addr(f), 53), 100*time.Millisecond)
			after = settle()
			st := stats()
			lost := num(st["lost-events"]) + num(st["lost-log-messages"]) + num(st["events-with-no-message"]) - num(before["lost-events"]) - num(before["lost-log-messages"]) - num(before["events-with-no-message"])
			t.Logf("%s: after the overload: %d records, up from %d: %v", f.name, after, num(before["records"]), st)
			if after-num(before["records"]) < sentStop && lost == 0 {
				t.Errorf("%s: %d connections have no record, and nothing says so: %v", f.name, sentStop-(after-num(before["records"])), st)
			}
			// It comes back by itself: a new connection after all that has its record.
			time.Sleep(6 * time.Second)
			serveMany(t, wan.ns, "late", []string{wan.addr(f)}, []int{8088}, nil)
			y = b.Begin()
			y.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"8088"}, "name": "late"})
			y.apply()
			wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), 8088), "late", "after the overload")
			if r := recordFor(b, 5*time.Second, map[string]string{"rule": "late"}); r == nil {
				t.Errorf("%s: no record of a new connection after the overload: %v", f.name, stats())
			}
			wrong := 0
			for _, r := range logRecords(b, "") {
				dst := strv(r, "dst")
				port, _ := strconv.Atoi(dst[strings.LastIndex(dst, ":")+1:])
				switch {
				case port == 53 && strv(r, "rule") != "port-53", port == 54 && strv(r, "rule") != "port-54", port >= 20000 && strv(r, "rule") != "many":
					wrong++
				}
			}
			if wrong != 0 {
				t.Errorf("%d records claim the wrong rule", wrong)
			}
		})
	}
}

// TestHelperFlowsSpread opens new UDP flows to many ports, unanswered, so each is a new connection.
func TestHelperFlowsSpread(t *testing.T) {
	spec := envOrSkip(t, "FLINTWALL_SPREAD")
	host, ds, _ := strings.Cut(spec, ",")
	dur, _ := time.ParseDuration(ds)
	end := time.Now().Add(dur)
	sent := 0
	for time.Now().Before(end) {
		c, err := netDial(joinPort(host, 20000+sent%10000))
		if err != nil {
			continue
		}
		c.Write([]byte("x"))
		c.Close()
		sent++
	}
	fmt.Println("FLOWS", sent, 0)
}

func flowsSpread(t testing.TB, n *NS, host string, d time.Duration) (int, int) {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperFlowsSpread$", "-test.v")
	cmd.Env = append(os.Environ(), "FLINTWALL_SPREAD="+host+","+d.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("flows: %v\n%s", err, out)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if s, ok := strings.CutPrefix(strings.TrimSpace(l), "FLOWS "); ok {
			p := strings.Fields(s)
			a, _ := strconv.Atoi(p[0])
			return a, 0
		}
	}
	return 0, 0
}

// With connection-log-send=both, end records have correct bytes, including an offloaded flow's.
func TestEndRecordsHaveBytes(t *testing.T) {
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
			x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out", "record-connections": "both"})
			x.Set("/firewall/settings", "", obj{"flow-offload": "software"})
			x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "offload": true})
			x.Add("/firewall/policy", obj{"from": "WAN", "to": "LAN"})
			x.apply()
			size := 20000000
			stop := serveBulk(t, wan.ns, joinPort(wan.addr(f), 6000), size)
			defer stop()
			if got := fetchBulk(t, lan.ns, lan.addr(f), joinPort(wan.addr(f), 6000)); got != int64(size) {
				t.Fatalf("fetched %d of %d", got, size)
			}
			var end map[string]any
			out, err := b.NS.Try("conntrack", "-D", "-p", "tcp", "--dport", "6000")
			t.Logf("conntrack -D: %v %s", err, out)
			eventually(t, 10*time.Second, "an end record", func() bool {
				end = recordFor(b, 0, map[string]string{"event": "connection-end", "rule": "out"})
				return end != nil
			})
			got := num(end["reply-bytes"])
			t.Logf("%s: %d bytes in the end record, for %d bytes of data", f.name, got, size)
			if got < size {
				t.Errorf("the end record says %d bytes, and %d came through", got, size)
			}
			if got > size*11/10 {
				t.Errorf("the end record says %d bytes, far over the %d that came through", got, size)
			}
			if strv(end, "connection-id") == "" {
				t.Errorf("an end record needs its id, to link it: %v", end)
			}
		})
	}
}
