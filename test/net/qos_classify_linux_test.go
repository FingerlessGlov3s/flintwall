//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func init() {
	coveredBy(map[string]string{
		"/firewall/mangle new-tin": "TestQoSClassifies, by the tin each mark's packets land in",
	})
}

// tinPackets is the packets each of a CAKE qdisc's tins has sent, from tc.
func tinPackets(q map[string]any) []int64 {
	var out []int64
	tins, _ := q["tins"].([]any)
	for _, x := range tins {
		out = append(out, tcNum(x.(map[string]any)["sent_packets"]))
	}
	return out
}

// classLab is a LAN host and a WAN host with LAN to WAN open, for shaping what crosses.
func classLab(t *testing.T) *aliasLab {
	t.Helper()
	l := newMatchLab(t)
	x := l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out"})
	x.apply()
	return l
}

// T-QOS-1's classifying half, on both families. CAKE's tin for a packet comes from its DSCP, from a
// mangle row's change-dscp, from set-priority naming the qdisc's own handle, or from the mark's tin
// field. Each is read from the tins' own packet counters on wan0, with a control that sends the
// same packets without the row, which land in the tin DSCP 0 picks.
func TestQoSClassifies(t *testing.T) {
	l := classLab(t)
	x := l.b.Begin()
	x.Add("/queue/shaper", obj{"interface": "wan0", "direction": "egress", "bandwidth": "100M", "diffserv": "diffserv4", "fwmark": "tin-mark"})
	x.apply()
	const bulk, best, video, voice = 0, 1, 2, 3
	send := func(f family, dport uint16, tos int) {
		var raws [][]byte
		for i := 0; i < 20; i++ {
			p := newPkt(l.lan.addr(f), l.wan.addr(f))
			p.dport, p.tos = dport, tos
			raws = append(raws, p.bytes())
		}
		sendRaw(t, l.lan.ns, raws...)
	}
	// expect sends 20 packets and says which tin gained them. Others may gain a few from the box's
	// own neighbour discovery.
	expect := func(what string, f family, dport uint16, tos, tin int) {
		t.Helper()
		before := tinPackets(rootQdisc(t, l.b.NS, "wan0"))
		send(f, dport, tos)
		time.Sleep(300 * time.Millisecond)
		after := tinPackets(rootQdisc(t, l.b.NS, "wan0"))
		if len(after) != 4 {
			t.Fatalf("%s: tc shows %d tins", what, len(after))
		}
		for i := range after {
			d := after[i] - before[i]
			if i == tin && d < 20 || i != tin && d >= 10 {
				t.Errorf("%s %s: tin %d gained %d packets (all: %v to %v), want the packets in tin %d", what, f.name, i, d, before, after, tin)
			}
		}
	}
	for _, f := range fams {
		expect("DSCP 0", f, 7000, 0, best)
		expect("DSCP EF", f, 7000, 0xb8, voice)
		expect("DSCP AF41", f, 7000, 0x88, video)
		expect("DSCP CS1", f, 7000, 0x20, bulk)
	}

	// change-dscp: the same packets, now matched by port, change tin. Ports that don't match stay.
	y := l.b.Begin()
	y.Add("/firewall/mangle", obj{"chain": "postrouting", "action": "change-dscp", "new-dscp": "ef", "protocol": []string{"udp"}, "dst-port": []string{"7101"}})
	y.Add("/firewall/mangle", obj{"chain": "postrouting", "action": "set-priority", "set-priority": 0xf10001, "protocol": []string{"udp"}, "dst-port": []string{"7102"}})
	y.Add("/firewall/mangle", obj{"chain": "postrouting", "action": "set-priority", "set-priority": 0xf10003, "protocol": []string{"udp"}, "dst-port": []string{"7103"}})
	y.Add("/firewall/mangle", obj{"chain": "postrouting", "action": "mark-tin", "new-tin": 4, "protocol": []string{"udp"}, "dst-port": []string{"7104"}})
	y.Add("/firewall/mangle", obj{"chain": "postrouting", "action": "mark-tin", "new-tin": 1, "protocol": []string{"udp"}, "dst-port": []string{"7105"}})
	y.apply()
	for _, f := range fams {
		expect("change-dscp ef on port 7101", f, 7101, 0, voice)
		expect("no row on port 7100", f, 7100, 0, best)
		// set-priority 0xf1000N is the Nth tin in the order tc lists them. Measured on diffserv4:
		// 1 is bulk, 2 best effort, 3 video, 4 voice.
		expect("set-priority f1:1", f, 7102, 0, bulk)
		expect("set-priority f1:3", f, 7103, 0, video)
		expect("mark-tin 4", f, 7104, 0, voice)
		expect("mark-tin 1", f, 7105, 0, bulk)
		// A set-priority wins over DSCP, so a packet marked EF with f1:1 is in bulk.
		expect("set-priority over DSCP", f, 7102, 0xb8, bulk)
	}
	if got := fmt.Sprint(rootQdisc(t, l.b.NS, "wan0")["handle"]); got != "f1:" {
		t.Errorf("wan0's root is %s, so set-priority's major isn't ours", got)
	}
}

// classDelta is the packets a tc class has sent, by its classid.
func classPackets(t testing.TB, n *NS, dev, classid string) int64 {
	t.Helper()
	for _, c := range tcJSON(t, n, "class", "show", "dev", dev) {
		if c["handle"] == classid {
			st, _ := c["stats"].(map[string]any)
			return tcNum(st["packets"])
		}
	}
	t.Fatalf("no class %s on %s", classid, dev)
	return 0
}

// iperfConcurrent runs several iperf3 clients at once and gives each one's rate.
func iperfConcurrent(t testing.TB, n *NS, addr string, ports []int, secs int) []float64 {
	t.Helper()
	out := make([]float64, len(ports))
	var wg sync.WaitGroup
	for i, p := range ports {
		wg.Add(1)
		go func() {
			defer wg.Done()
			args := []string{"-J", "-c", addr, "-p", fmt.Sprint(p), "-t", fmt.Sprint(secs), "-O", "1"}
			o, err := n.Try("iperf3", args...)
			if err != nil {
				out[i] = -1
				return
			}
			out[i] = parseReceivedBPS(o)
		}()
	}
	wg.Wait()
	return out
}

// parseReceivedBPS is the received bits a second in iperf3's JSON.
func parseReceivedBPS(o string) float64 {
	k := strings.Index(o, `"sum_received"`)
	if k < 0 {
		return -1
	}
	rest := o[k:]
	j := strings.Index(rest, `"bits_per_second"`)
	if j < 0 {
		return -1
	}
	var v float64
	fmt.Sscanf(strings.TrimLeft(rest[j+len(`"bits_per_second"`):], ": "), "%g", &v)
	return v
}

// T-QOS-4's HTB half, on both families. A class gets its guaranteed rate under load against a bulk
// class, picked by packet mark, and a flow in the default class is held to what is left. The control
// swaps which port is marked: the shares swap with it, so it was the mark that decided.
func TestQoSHTBPriorityUnderLoad(t *testing.T) {
	l := classLab(t)
	iperfServer(t, l.wan.ns, 5201, 5202)
	x := l.b.Begin()
	rootID := x.Add("/queue/htb", obj{"kind": "root", "name": "wan-root", "interface": "wan0", "default-class": "lo"})
	_ = rootID
	x.Add("/queue/htb", obj{"kind": "class", "name": "top", "parent": "wan-root", "rate": "40M", "ceil": "40M"})
	x.Add("/queue/htb", obj{"kind": "class", "name": "hi", "parent": "top", "rate": "30M", "ceil": "40M", "prio": 0, "packet-mark": []string{"hi"}})
	x.Add("/queue/htb", obj{"kind": "class", "name": "lo", "parent": "top", "rate": "10M", "ceil": "40M", "prio": 1})
	m1 := x.Add("/firewall/mangle", obj{"chain": "forward", "action": "mark-packet", "new-packet-mark": "hi", "protocol": []string{"tcp"}, "dst-port": []string{"5201"}})
	x.apply()
	handles := map[string]string{}
	for _, c := range l.b.Rows("/rest/queue/htb") {
		if strv(c, "kind") == "class" {
			handles[strv(c, "name")] = strv(l.b.Status("/queue/htb", strv(c, "id")), "handle")
		}
	}
	if handles["hi"] == "" || handles["lo"] == "" || handles["hi"] == handles["lo"] {
		t.Fatalf("class handles: %v", handles)
	}
	if r := rootQdisc(t, l.b.NS, "wan0"); r == nil || r["kind"] != "htb" || r["handle"] != "f1:" {
		t.Fatalf("wan0's root: %v", r)
	}
	for _, f := range fams {
		hiBefore, loBefore := classPackets(t, l.b.NS, "wan0", handles["hi"]), classPackets(t, l.b.NS, "wan0", handles["lo"])
		got := iperfConcurrent(t, l.lan.ns, l.wan.addr(f), []int{5201, 5202}, 5)
		hiAfter, loAfter := classPackets(t, l.b.NS, "wan0", handles["hi"]), classPackets(t, l.b.NS, "wan0", handles["lo"])
		t.Logf("%s: port 5201 (hi) %s, port 5202 (lo) %s; class packets hi +%d lo +%d", f.name, mbit(got[0]), mbit(got[1]), hiAfter-hiBefore, loAfter-loBefore)
		if got[0] < 21e6 || got[1] > 16e6 || got[0] < 2*got[1] {
			t.Errorf("%s: with 5201 marked hi: hi %s, lo %s, want hi near 30 and lo near 10 Mbit/s", f.name, mbit(got[0]), mbit(got[1]))
		}
		if hiAfter-hiBefore < 1000 || loAfter-loBefore < 100 {
			t.Errorf("%s: the classes' own counters moved by %d and %d packets", f.name, hiAfter-hiBefore, loAfter-loBefore)
		}
	}
	// The control: mark port 5202 instead, and the shares swap.
	y := l.b.Begin()
	y.Set("/firewall/mangle", m1, obj{"dst-port": []string{"5202"}})
	// QOS-1: the fq_codel leaves still list a class for each flow they held, beside the tree's
	// own, and a plan that took those for HTB classes removed them by minor on f1:, which could be
	// one of the tree's own (the default class went, and 5201 went unshaped through the direct
	// queue, or the class was in use and the commit failed with EBUSY). A commit that changes
	// one mangle row has nothing to do in the QoS subsystem.
	flows := 0
	for _, c := range tcJSON(t, l.b.NS, "class", "show", "dev", "wan0") {
		if c["class"] != "htb" {
			flows++
		}
	}
	rep := y.apply()
	for _, p := range rep.Plan {
		if p.Subsystem == "qos" {
			t.Errorf("changing a mangle row planned %s %s in qos (the leaves listed %d flow classes)", p.Kind, p.Object, flows)
		}
	}
	if flows == 0 {
		t.Logf("the leaves listed no flow classes before the swap, so the check above wasn't exercised")
	}
	for _, f := range fams {
		got := iperfConcurrent(t, l.lan.ns, l.wan.addr(f), []int{5201, 5202}, 5)
		t.Logf("%s, swapped: port 5201 %s, port 5202 (hi) %s", f.name, mbit(got[0]), mbit(got[1]))
		if got[1] < 21e6 || got[0] > 16e6 || got[1] < 2*got[0] {
			t.Errorf("%s: with 5202 marked hi: 5201 %s, 5202 %s, the shares didn't follow the mark", f.name, mbit(got[0]), mbit(got[1]))
		}
	}
}
