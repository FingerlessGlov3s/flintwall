//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func init() {
	coveredBy(map[string]string{
		"/queue/shaper interface":        "TestQoSShaperLimitsRate, by tc and iperf3",
		"/queue/shaper direction":        "TestQoSShaperLimitsRate, by tc and iperf3",
		"/queue/shaper disabled":         "TestQoSShaperLimitsRate, the qdisc gone and the rate back",
		"/queue/shaper comment":          "control plane only",
		"/queue/shaper bandwidth":        "TestQoSShaperLimitsRate, by iperf3, and TestQoSCakeSettings by tc",
		"/queue/shaper autorate-ingress": "TestQoSCakeSettings, by tc",
		"/queue/shaper rtt":              "TestQoSCakeSettings, by tc",
		"/queue/shaper target":           "TestQoSCakeSettings, the full-rate tin's target_us",
		"/queue/shaper flow-mode":        "TestQoSCakeSettings, by tc",
		"/queue/shaper nat":              "TestQoSCakeSettings, by tc",
		"/queue/shaper wash":             "TestQoSCakeSettings, by tc",
		"/queue/shaper split-gso":        "TestQoSCakeSettings, by tc",
		"/queue/shaper ack-filter":       "TestQoSCakeSettings, by tc",
		"/queue/shaper ingress-mode":     "TestQoSCakeSettings, by tc",
		"/queue/shaper diffserv":         "TestQoSCakeSettings, by tc, and TestQoSClassifies by each tin's counters",
		"/queue/shaper overhead-scheme":  "TestQoSCakeSettings, by tc",
		"/queue/shaper ether-vlan":       "TestQoSCakeSettings, by tc",
		"/queue/shaper overhead":         "TestQoSCakeSettings, by tc",
		"/queue/shaper mpu":              "TestQoSCakeSettings, by tc",
		"/queue/shaper atm":              "TestQoSCakeSettings, by tc",
		"/queue/shaper fwmark":           "TestQoSCakeSettings by tc, and TestQoSClassifies by the tin a mark picks",
		"/queue/shaper memlimit":         "TestQoSCakeSettings, by tc",
		"/queue/shaper ifb-name":         "TestQoSCakeSettings, by ip link",
		"/queue/shaper rate-by-check":    "not yet tested on a kernel: only the schema (E-QOS-15) is, in the unit tests. Needs a WAN whose check goes down and up (left to do)",
		"/queue/shaper attach-to-lower":  "TestQoSFollowsPPP, by tc on the PPPoE client's VLAN parent",
	})
}

// T-QOS-1's rate half, on both families: an egress and an ingress shaper limit what crosses the
// box, measured by iperf3 through it. Before and after, with no shaper, the same flows run far faster,
// which is what shows the measurement could see a limit that wasn't there.
func TestQoSShaperLimitsRate(t *testing.T) {
	l := newMatchLab(t)
	iperfServer(t, l.wan.ns, 5201)
	x := l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out"})
	x.apply()
	free := map[string]float64{}
	for _, f := range fams {
		free[f.name] = medianRate(t, l.lan.ns, l.wan.addr(f), 5201, false)
		if free[f.name] < 100e6 {
			t.Fatalf("%s: unshaped, only %s, so a 20 Mbit/s limit couldn't be told from it", f.name, mbit(free[f.name]))
		}
	}
	y := l.b.Begin()
	eg := y.Add("/queue/shaper", obj{"interface": "wan0", "direction": "egress", "bandwidth": "20M"})
	in := y.Add("/queue/shaper", obj{"interface": "wan0", "direction": "ingress", "bandwidth": "10M"})
	y.apply()

	// The kernel's view: CAKE on wan0, CAKE on its IFB, and the redirect.
	if o := opts(rootQdisc(t, l.b.NS, "wan0")); tcNum(o["bandwidth"]) != 2500000 {
		t.Errorf("wan0's root: %v", rootQdisc(t, l.b.NS, "wan0"))
	}
	if o := opts(rootQdisc(t, l.b.NS, "ifb-wan0")); tcNum(o["bandwidth"]) != 1250000 || o["ingress"] != true {
		t.Errorf("ifb-wan0's root: %v", rootQdisc(t, l.b.NS, "ifb-wan0"))
	}
	filters, _ := json.Marshal(tcJSON(t, l.b.NS, "filter", "show", "dev", "wan0", "ingress"))
	if !strings.Contains(string(filters), "matchall") || !strings.Contains(string(filters), "ifb-wan0") {
		t.Errorf("wan0's ingress filters: %s", filters)
	}
	for _, f := range fams {
		if got := medianRate(t, l.lan.ns, l.wan.addr(f), 5201, false); !rateWithin(got, 20e6) {
			t.Errorf("%s egress at 20 Mbit/s measured %s", f.name, mbit(got))
		} else {
			t.Logf("%s egress at 20 Mbit/s: %s, unshaped %s", f.name, mbit(got), mbit(free[f.name]))
		}
		if got := medianRate(t, l.lan.ns, l.wan.addr(f), 5201, true); !rateWithin(got, 10e6) {
			t.Errorf("%s ingress at 10 Mbit/s measured %s", f.name, mbit(got))
		} else {
			t.Logf("%s ingress at 10 Mbit/s: %s", f.name, mbit(got))
		}
	}
	st := l.b.Status("/queue/shaper", eg)
	if st["state"] != "active" || st["attached-to"] != "wan0" || num(st["sent-bytes"]) == 0 || len(st["tin"].([]any)) != 3 {
		t.Errorf("egress status: %v", st)
	}
	st = l.b.Status("/queue/shaper", in)
	if st["state"] != "active" || st["ifb"] != "ifb-wan0" || num(st["sent-packets"]) == 0 {
		t.Errorf("ingress status: %v", st)
	}

	// Disabled, both go, with the IFB and the redirect, and the rate is back.
	z := l.b.Begin()
	z.Set("/queue/shaper", eg, obj{"disabled": true})
	z.Set("/queue/shaper", in, obj{"disabled": true})
	z.apply()
	if r := rootQdisc(t, l.b.NS, "wan0"); r != nil && r["handle"] == "f1:" {
		t.Errorf("disabled, wan0 still has %v", r)
	}
	if l.b.NS.Has("ifb-wan0") {
		t.Error("disabled, the IFB is still there")
	}
	if got := medianRate(t, l.lan.ns, l.wan.addr4, 5201, true); got < 50e6 {
		t.Errorf("disabled, ingress is still %s", mbit(got))
	}
}

// Every CAKE setting, set on a live shaper and read back from tc, on top of the one before. Each
// is a change in place: the qdisc's counters carry on, which a replace would have zeroed.
func TestQoSCakeSettings(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "sh0", peer, "p0")
	b.NS.IP("addr", "add", "192.0.2.1/24", "dev", "sh0")
	peer.IP("addr", "add", "192.0.2.2/24", "dev", "p0")
	b.Start()
	x := b.Begin()
	id := x.Add("/queue/shaper", obj{"interface": "sh0", "direction": "egress", "bandwidth": "50M"})
	x.apply()
	cases := []struct {
		set   obj
		check func(o map[string]any, q map[string]any) bool
	}{
		{obj{"bandwidth": "30M"}, func(o, _ map[string]any) bool { return tcNum(o["bandwidth"]) == 3750000 }},
		{obj{"rtt": "50ms"}, func(o, _ map[string]any) bool { return tcNum(o["rtt"]) == 50000 }},
		{obj{"rtt": "satellite"}, func(o, _ map[string]any) bool { return tcNum(o["rtt"]) == 1000000 }},
		{obj{"rtt": "internet", "target": "10ms"}, func(_, q map[string]any) bool { return fullRateTin(q, "target_us") == 10000 }},
		{obj{"target": "auto"}, func(_, q map[string]any) bool { return fullRateTin(q, "target_us") == 5000 }},
		{obj{"flow-mode": "dual-dsthost"}, func(o, _ map[string]any) bool { return o["flowmode"] == "dual-dsthost" }},
		{obj{"nat": true}, func(o, _ map[string]any) bool { return o["nat"] == true }},
		{obj{"wash": true}, func(o, _ map[string]any) bool { return o["wash"] == true }},
		{obj{"split-gso": false}, func(o, _ map[string]any) bool { return o["split_gso"] == false }},
		{obj{"ack-filter": "aggressive"}, func(o, _ map[string]any) bool { return o["ack-filter"] == "aggressive" }},
		{obj{"ingress-mode": true}, func(o, _ map[string]any) bool { return o["ingress"] == true }},
		{obj{"diffserv": "diffserv4"}, func(o, _ map[string]any) bool { return o["diffserv"] == "diffserv4" }},
		{obj{"overhead-scheme": "ethernet"}, func(o, _ map[string]any) bool {
			return tcNum(o["overhead"]) == 38 && tcNum(o["mpu"]) == 84 && o["raw"] != true
		}},
		{obj{"ether-vlan": 2}, func(o, _ map[string]any) bool { return tcNum(o["overhead"]) == 46 }},
		{obj{"overhead-scheme": "none", "ether-vlan": 0, "overhead": 18}, func(o, _ map[string]any) bool {
			return tcNum(o["overhead"]) == 18 && o["raw"] != true
		}},
		{obj{"mpu": 64}, func(o, _ map[string]any) bool { return tcNum(o["mpu"]) == 64 }},
		{obj{"atm": "ptm"}, func(o, _ map[string]any) bool { return o["atm"] == "ptm" }},
		{obj{"overhead-scheme": "pppoe-vcmux", "atm": "none", "overhead": nil, "mpu": 0}, func(o, _ map[string]any) bool {
			return tcNum(o["overhead"]) == 32 && o["atm"] == "atm"
		}},
		{obj{"overhead-scheme": "raw"}, func(o, _ map[string]any) bool { return o["raw"] == true }},
		{obj{"fwmark": "0x0000ff00"}, func(o, _ map[string]any) bool { return tcNum(o["fwmark"]) == 0xff00 }},
		{obj{"fwmark": "tin-mark"}, func(o, _ map[string]any) bool { return tcNum(o["fwmark"]) == 0xf00000 }},
		{obj{"memlimit": "4M"}, func(o, _ map[string]any) bool { return tcNum(o["memlimit"]) == 4<<20 }},
		{obj{"autorate-ingress": true}, func(o, _ map[string]any) bool { return o["autorate"] == "autorate-ingress" }},
	}
	for i, c := range cases {
		peer.Run("ping", "-c", "3", "-i", "0.05", "-q", "192.0.2.1")
		before := tcNum(rootQdisc(t, b.NS, "sh0")["bytes"])
		y := b.Begin()
		y.Set("/queue/shaper", id, c.set)
		r := y.commitAcked()
		q := rootQdisc(t, b.NS, "sh0")
		o := opts(q)
		if r.Status != "applied" || q["handle"] != "f1:" || !c.check(o, q) {
			raw, _ := json.Marshal(q)
			t.Errorf("case %d %v: %s, tc has %s\n%s", i, c.set, r.Status, raw, r)
			continue
		}
		if after := tcNum(q["bytes"]); after < before || before == 0 {
			t.Errorf("case %d %v: the counters went from %d to %d, so the qdisc was replaced, not changed", i, c.set, before, after)
		}
	}
	// ifb-name, on an ingress row: the IFB is made with that name, and the auto one isn't.
	y := b.Begin()
	in := y.Add("/queue/shaper", obj{"interface": "sh0", "direction": "ingress", "bandwidth": "10M", "ifb-name": "shape-in"})
	y.apply()
	if !b.NS.Has("shape-in") || b.NS.Has("ifb-sh0") {
		t.Errorf("ifb-name: shape-in %v, ifb-sh0 %v", b.NS.Has("shape-in"), b.NS.Has("ifb-sh0"))
	}
	if st := b.Status("/queue/shaper", in); st["ifb"] != "shape-in" || st["state"] != "active" {
		t.Errorf("status: %v", st)
	}
	// The IFB isn't listed as a stranger's interface.
	drift, _ := json.Marshal(b.Rows("/rest/system/drift"))
	if strings.Contains(string(drift), "shape-in") {
		t.Errorf("the IFB shows as drift: %s", drift)
	}
	// compile prints the tc commands.
	got := b.Action("/rest/queue/shaper/"+in+"/action/compile", obj{})
	if s := fmt.Sprint(got["commands"]); !strings.Contains(s, "ip link add shape-in type ifb") || !strings.Contains(s, "mirred egress redirect dev shape-in") {
		t.Errorf("compile: %v", got)
	}
	// reset-stats zeroes the counters.
	peer.Run("ping", "-c", "3", "-i", "0.05", "-q", "192.0.2.1")
	if tcNum(rootQdisc(t, b.NS, "sh0")["packets"]) == 0 {
		t.Fatal("no packets counted before reset-stats, so it can't be told to work")
	}
	b.Action("/rest/queue/shaper/"+id+"/action/reset-stats", obj{})
	if n := tcNum(rootQdisc(t, b.NS, "sh0")["packets"]); n > 2 {
		t.Errorf("after reset-stats, %d packets", n)
	}
	// reattach puts back what a shell took away.
	b.NS.Run("tc", "filter", "del", "dev", "sh0", "ingress")
	b.Action("/rest/queue/shaper/"+in+"/action/reattach", obj{})
	if f, _ := json.Marshal(tcJSON(t, b.NS, "filter", "show", "dev", "sh0", "ingress")); !strings.Contains(string(f), "shape-in") {
		t.Errorf("reattach didn't put the redirect back: %s", f)
	}
	_ = time.Second
}

// fullRateTin is a field of the tin running at the qdisc's whole bandwidth.
func fullRateTin(q map[string]any, field string) int64 {
	bw := tcNum(opts(q)["bandwidth"])
	tins, _ := q["tins"].([]any)
	for _, x := range tins {
		m := x.(map[string]any)
		if tcNum(m["threshold_rate"]) == bw {
			return tcNum(m[field])
		}
	}
	return -1
}
