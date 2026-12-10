package nettest

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func init() {
	by := "TestQoSHTBLeafCake, the leaf's options by tc"
	cov := map[string]string{}
	for _, n := range []string{"flow-mode", "nat", "wash", "split-gso", "ack-filter", "ingress-mode", "diffserv", "rtt", "target", "overhead-scheme",
		"ether-vlan", "overhead", "mpu", "atm", "fwmark", "memlimit"} {
		cov["/queue/htb cake-"+n] = by
	}
	cov["/queue/htb cake-flow-mode"] = "TestQoSHTBLeafCake by tc, and TestQoSHTBLeafCakeFairness by traffic on both families"
	coveredBy(cov)
}

// T-QOS-5's settings half: a CAKE leaf under an HTB class takes the cake- settings (A-831), each
// read back from the leaf's own qdisc, and a change is made to the leaf in place.
func TestQoSHTBLeafCake(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "sh0", peer, "p0")
	b.NS.IP("addr", "add", "192.0.2.1/24", "dev", "sh0")
	b.NS.IP("addr", "add", "2001:db8:54::1/64", "dev", "sh0", "nodad")
	peer.IP("addr", "add", "192.0.2.2/24", "dev", "p0")
	peer.IP("addr", "add", "2001:db8:54::2/64", "dev", "p0", "nodad")
	b.Start()
	x := b.Begin()
	x.Add("/queue/htb", obj{"kind": "root", "name": "r", "interface": "sh0", "default-class": "c1"})
	c1 := x.Add("/queue/htb", obj{"kind": "class", "name": "c1", "parent": "r", "rate": "40M", "ceil": "40M", "leaf-qdisc": "cake"})
	x.apply()
	h1 := strv(b.Status("/queue/htb", c1), "handle")
	leaf := func() map[string]any { return qdiscAt(t, b.NS, "sh0", h1) }
	if q := leaf(); q == nil || q["kind"] != "cake" {
		t.Fatalf("the leaf is %v", q)
	}
	// CAKE's own defaults, and no rate of its own: HTB shapes.
	o := opts(leaf())
	if tcNum(o["bandwidth"]) != 0 || o["flowmode"] != "triple-isolate" || o["diffserv"] != "diffserv3" || o["nat"] != false || o["ingress"] != false {
		t.Errorf("defaults: %v", o)
	}
	cases := []struct {
		set   obj
		check func(o, q map[string]any) bool
	}{
		{obj{"cake-flow-mode": "dual-srchost", "cake-nat": true}, func(o, _ map[string]any) bool { return o["flowmode"] == "dual-srchost" && o["nat"] == true }},
		{obj{"cake-flow-mode": "dual-dsthost", "cake-nat": false}, func(o, _ map[string]any) bool { return o["flowmode"] == "dual-dsthost" && o["nat"] == false }},
		{obj{"cake-wash": true}, func(o, _ map[string]any) bool { return o["wash"] == true }},
		{obj{"cake-split-gso": false}, func(o, _ map[string]any) bool { return o["split_gso"] == false }},
		{obj{"cake-ack-filter": "aggressive"}, func(o, _ map[string]any) bool { return o["ack-filter"] == "aggressive" }},
		{obj{"cake-ingress-mode": true}, func(o, _ map[string]any) bool { return o["ingress"] == true }},
		{obj{"cake-diffserv": "diffserv4"}, func(o, _ map[string]any) bool { return o["diffserv"] == "diffserv4" }},
		{obj{"cake-rtt": "50ms"}, func(o, _ map[string]any) bool { return tcNum(o["rtt"]) == 50000 }},
		{obj{"cake-rtt": "internet", "cake-target": "10ms"}, func(_, q map[string]any) bool { return leafTin(q, "target_us") == 10000 }},
		{obj{"cake-target": "auto"}, func(_, q map[string]any) bool { return leafTin(q, "target_us") == 5000 }},
		{obj{"cake-overhead-scheme": "ethernet"}, func(o, _ map[string]any) bool {
			return tcNum(o["overhead"]) == 38 && tcNum(o["mpu"]) == 84 && o["raw"] != true
		}},
		{obj{"cake-ether-vlan": 2}, func(o, _ map[string]any) bool { return tcNum(o["overhead"]) == 46 }},
		{obj{"cake-overhead-scheme": "none", "cake-ether-vlan": 0, "cake-overhead": 18}, func(o, _ map[string]any) bool {
			return tcNum(o["overhead"]) == 18 && o["raw"] != true
		}},
		{obj{"cake-mpu": 64}, func(o, _ map[string]any) bool { return tcNum(o["mpu"]) == 64 }},
		{obj{"cake-atm": "ptm"}, func(o, _ map[string]any) bool { return o["atm"] == "ptm" }},
		{obj{"cake-overhead-scheme": "raw", "cake-overhead": nil, "cake-mpu": 0, "cake-atm": "none"}, func(o, _ map[string]any) bool { return o["raw"] == true }},
		{obj{"cake-fwmark": "0x0000ff00"}, func(o, _ map[string]any) bool { return tcNum(o["fwmark"]) == 0xff00 }},
		{obj{"cake-fwmark": "tin-mark"}, func(o, _ map[string]any) bool { return tcNum(o["fwmark"]) == 0xf00000 }},
		{obj{"cake-memlimit": "4M"}, func(o, _ map[string]any) bool { return tcNum(o["memlimit"]) == 4<<20 }},
	}
	for i, c := range cases {
		peer.Run("ping", "-c", "3", "-i", "0.05", "-q", "192.0.2.1")
		peer.Run("ping", "-6", "-c", "3", "-i", "0.05", "-q", "2001:db8:54::1")
		before := tcNum(leaf()["bytes"])
		y := b.Begin()
		y.Set("/queue/htb", c1, c.set)
		r := y.commitAcked()
		q := leaf()
		if r.Status != "applied" || q == nil || q["kind"] != "cake" || !c.check(opts(q), q) {
			raw, _ := json.Marshal(q)
			t.Errorf("case %d %v: %s, tc has %s\n%s", i, c.set, r.Status, raw, r)
			continue
		}
		if after := tcNum(q["bytes"]); after < before || before == 0 {
			t.Errorf("case %d %v: the leaf's counters went from %d to %d, so it was replaced, not changed", i, c.set, before, after)
		}
		if k := rootQdisc(t, b.NS, "sh0"); k["kind"] != "htb" || k["handle"] != "f1:" {
			t.Errorf("case %d: the root is %v", i, k)
		}
	}
	// The class's own overhead and mpu are HTB's, and don't reach CAKE: the control for the
	// cake- names.
	y := b.Begin()
	y.Set("/queue/htb", c1, obj{"overhead": 40, "mpu": 100, "cake-overhead-scheme": "none", "cake-overhead": 18, "cake-mpu": 0})
	y.apply()
	if o := opts(leaf()); tcNum(o["overhead"]) != 18 || (o["mpu"] != nil && tcNum(o["mpu"]) != 0) {
		t.Errorf("the class's overhead reached CAKE: %v", o)
	}
	for _, cl := range tcJSON(t, b.NS, "class", "show", "dev", "sh0") {
		if cl["handle"] == h1 && tcNum(cl["overhead"]) != 40 {
			t.Errorf("the class's own overhead is %v, want 40", cl["overhead"])
		}
	}
	// A cake- setting on a leaf that isn't CAKE is refused (E-QOS-22), and the near miss applies.
	z := b.Begin()
	z.Set("/queue/htb", c1, obj{"leaf-qdisc": "sfq", "cake-nat": true})
	if r := z.commitAcked(); r.Status == "applied" || !strings.Contains(fmt.Sprint(r), "E-QOS-22") {
		t.Errorf("a cake- setting on an sfq leaf: %s", r)
	}
	if q := leaf(); q == nil || q["kind"] != "cake" {
		t.Errorf("a refused commit changed the leaf: %v", q)
	}
}

// leafTin is a field of the leaf's tin running at the leaf's whole (unlimited) rate: the first.
func leafTin(q map[string]any, field string) int64 {
	tins, _ := q["tins"].([]any)
	if len(tins) == 0 {
		return -1
	}
	return tcNum(tins[len(tins)-1].(map[string]any)[field])
}

// T-QOS-5's traffic half, on both families. Behind one HTB class capped at 40 Mbit/s, host A sends
// with one stream and host B with eight. With the leaf's CAKE isolating per destination host, A gets
// about half of the class; with it isolating per flow, about a ninth. The second is the control: the
// same traffic, class and measurement, with only the leaf's flow-mode changed, so the first can't
// pass by A being slow or the class being idle.
func TestQoSHTBLeafCakeFairness(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "sh0", peer, "p0")
	b.NS.IP("addr", "add", "192.0.2.1/24", "dev", "sh0")
	b.NS.IP("addr", "add", "2001:db8:54::1/64", "dev", "sh0", "nodad")
	hosts := map[string][2]string{"IPv4": {"192.0.2.2", "192.0.2.3"}, "IPv6": {"2001:db8:54::2", "2001:db8:54::3"}}
	for _, h := range hosts {
		for _, a := range h {
			if strings.Contains(a, ":") {
				peer.IP("addr", "add", a+"/64", "dev", "p0", "nodad")
			} else {
				peer.IP("addr", "add", a+"/24", "dev", "p0")
			}
		}
	}
	b.Start()
	iperfServer(t, b.NS, 5201, 5202)
	x := b.Begin()
	x.Add("/queue/htb", obj{"kind": "root", "name": "r", "interface": "sh0", "default-class": "c1"})
	c1 := x.Add("/queue/htb", obj{"kind": "class", "name": "c1", "parent": "r", "rate": "40M", "ceil": "40M", "leaf-qdisc": "cake", "cake-flow-mode": "flows"})
	x.apply()
	// share runs A (one stream) and B (eight) together, the box sending to both, and returns A's
	// share of what the two received and the total.
	share := func(srv string, a, bh string) (float64, float64) {
		var wg sync.WaitGroup
		var ra, rb float64
		run := func(dst *float64, bind string, port, streams int) {
			defer wg.Done()
			out, err := peer.Try("iperf3", "-J", "-c", srv, "-p", fmt.Sprint(port), "-t", "6", "-O", "2", "-R", "-B", bind, "-P", fmt.Sprint(streams))
			if err != nil {
				t.Errorf("iperf3 from %s: %v\n%s", bind, err, out)
				return
			}
			var doc struct {
				End struct {
					SumReceived struct {
						BPS float64 `json:"bits_per_second"`
					} `json:"sum_received"`
				} `json:"end"`
			}
			if err := json.Unmarshal([]byte(out), &doc); err != nil {
				t.Errorf("iperf3 JSON: %v\n%s", err, out)
				return
			}
			*dst = doc.End.SumReceived.BPS
		}
		wg.Add(2)
		go run(&ra, a, 5201, 1)
		go run(&rb, bh, 5202, 8)
		wg.Wait()
		return ra / (ra + rb), ra + rb
	}
	for _, fam := range []string{"IPv4", "IPv6"} {
		srv := "192.0.2.1"
		if fam == "IPv6" {
			srv = "2001:db8:54::1"
		}
		h := hosts[fam]
		// The control first: per-flow fairness gives the single stream its ninth.
		y := b.Begin()
		y.Set("/queue/htb", c1, obj{"cake-flow-mode": "flows"})
		y.apply()
		s, total := share(srv, h[0], h[1])
		if s > 0.25 || !rateWithin(total, 40e6) {
			t.Errorf("%s, flows: host A got %.0f%% of %s, want a ninth of a class held at 40 Mbit/s", fam, s*100, mbit(total))
		}
		y = b.Begin()
		y.Set("/queue/htb", c1, obj{"cake-flow-mode": "dual-dsthost"})
		y.apply()
		s2, total2 := share(srv, h[0], h[1])
		if s2 < 0.38 || s2 > 0.62 || !rateWithin(total2, 40e6) {
			t.Errorf("%s, dual-dsthost: host A got %.0f%% of %s, want about half of a class held at 40 Mbit/s", fam, s2*100, mbit(total2))
		}
		t.Logf("%s: host A (1 stream) got %.0f%% with flows and %.0f%% with dual-dsthost, of %s and %s", fam, s*100, s2*100, mbit(total), mbit(total2))
	}
}

// statusList is a status field that is a list of numbers.
func statusList(st obj, k string) []int64 {
	l, _ := st[k].([]any)
	out := make([]int64, 0, len(l))
	for _, v := range l {
		out = append(out, tcNum(v))
	}
	return out
}

// A CAKE leaf's tins are on its HTB class's status (A-865), read from the leaf's qdisc. Four DSCPs go
// to four tins of a diffserv4 leaf on both families, and each time the class row's tin-packets
// gain the packets in the tin the DSCP policy names, and the same as tc's own count for the leaf.
// The controls: a class with an fq_codel leaf and the root row have empty tin lists, and the
// row's counters moved, so it can't pass by being zero.
func TestQoSHTBLeafCakeTinStatus(t *testing.T) {
	l := classLab(t)
	x := l.b.Begin()
	rt := x.Add("/queue/htb", obj{"kind": "root", "name": "r", "interface": "wan0", "default-class": "c1"})
	c1 := x.Add("/queue/htb", obj{"kind": "class", "name": "c1", "parent": "r", "rate": "100M", "ceil": "100M", "leaf-qdisc": "cake", "cake-diffserv": "diffserv4"})
	c2 := x.Add("/queue/htb", obj{"kind": "class", "name": "c2", "parent": "r", "rate": "10M", "ceil": "10M", "leaf-qdisc": "fq_codel"})
	x.apply()
	h1 := strv(l.b.Status("/queue/htb", c1), "handle")
	st := l.b.Status("/queue/htb", c1)
	if n := fmt.Sprint(st["tin"]); n != "[Bulk Best Effort Video Voice]" {
		t.Errorf("the tin names are %s", n)
	}
	for _, f := range []string{"tin-packets", "tin-bytes", "tin-drops", "tin-target", "tin-threshold", "tin-sparse-flows"} {
		if got := len(statusList(st, f)); got != 4 {
			t.Errorf("%s has %d entries, want 4", f, got)
		}
	}
	send := func(f family, tos int) {
		var raws [][]byte
		for i := 0; i < 20; i++ {
			p := newPkt(l.lan.addr(f), l.wan.addr(f))
			p.dport, p.tos = 7000, tos
			raws = append(raws, p.bytes())
		}
		sendRaw(t, l.lan.ns, raws...)
	}
	for _, f := range fams {
		for _, c := range []struct {
			what string
			tos  int
			tin  int
		}{{"CS1", 0x20, 0}, {"DSCP 0", 0, 1}, {"AF41", 0x88, 2}, {"EF", 0xb8, 3}} {
			beforeSt := statusList(l.b.Status("/queue/htb", c1), "tin-packets")
			beforeTc := tinPackets(qdiscAt(t, l.b.NS, "wan0", h1))
			send(f, c.tos)
			// A status read keeps its answer for a second (statusKeep in recon/qos): a read made sooner than
			// that after the "before" read is the same answer, with the packets not in it. Wait it out.
			time.Sleep(1200 * time.Millisecond)
			afterSt := statusList(l.b.Status("/queue/htb", c1), "tin-packets")
			afterTc := tinPackets(qdiscAt(t, l.b.NS, "wan0", h1))
			if len(afterSt) != 4 || len(afterTc) != 4 {
				t.Fatalf("%s %s: status has %d tins, tc %d", c.what, f.name, len(afterSt), len(afterTc))
			}
			for i := range afterSt {
				d, dt := afterSt[i]-beforeSt[i], afterTc[i]-beforeTc[i]
				if i == c.tin && d < 20 || i != c.tin && d >= 10 || d != dt {
					t.Errorf("%s %s: tin %d gained %d in status and %d in tc (status %v to %v), want 20 or more in tin %d only", c.what, f.name, i, d, dt, beforeSt, afterSt, c.tin)
				}
			}
		}
	}
	if b := statusList(l.b.Status("/queue/htb", c1), "tin-bytes"); b[3] == 0 || b[0] == 0 {
		t.Errorf("tin-bytes is %v after traffic in every tin", b)
	}
	// Controls: an fq_codel leaf and a root have no tins, and the class row is the one that counted.
	for name, id := range map[string]string{"fq_codel class": c2, "root": rt} {
		s := l.b.Status("/queue/htb", id)
		for _, f := range []string{"tin", "tin-packets", "tin-bytes"} {
			if got, _ := s[f].([]any); len(got) != 0 {
				t.Errorf("%s: %s is %v, want none", name, f, got)
			}
		}
	}
	// QOS-3: compile on a class and on the root names the class ids the kernel has, with the CAKE leaf.
	for what, id := range map[string]string{"class": c1, "root": rt} {
		out := l.b.Action("/rest/queue/htb/"+id+"/action/compile", obj{})
		cmds := strings.Join(toStrings(out["commands"]), "\n")
		for _, want := range []string{"classid f1:" + strings.TrimPrefix(h1, "f1:") + " htb rate 100000000bit", "diffserv4", "default "} {
			if !strings.Contains(cmds, want) {
				t.Errorf("compile on the %s lacks %q:\n%s", what, want, cmds)
			}
		}
		if strings.Contains(cmds, "default 0") {
			t.Errorf("compile on the %s has no default class (the row's class ids were missing):\n%s", what, cmds)
		}
	}
}

func toStrings(v any) []string {
	var out []string
	l, _ := v.([]any)
	for _, x := range l {
		out = append(out, fmt.Sprint(x))
	}
	return out
}
