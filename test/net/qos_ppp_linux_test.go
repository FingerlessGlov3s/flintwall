//go:build linux

package nettest

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// T-QOS-4: shaping follows a PPPoE session. A shaper on the session's interface is put back, with
// its IFB and redirect, when the session drops and is dialled again, with no commit, and the rate
// is the configured one again on both families. With attach-to-lower the shaper is on the device
// beneath, which stays, and the session's own interface carries none.
func TestQoSFollowsPPP(t *testing.T) {
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	trunk(t, b, isp, 1508)
	k := startConcentrator(t, isp, concConf{Iface: "isp0.7", ACName: "test-ac", ServiceName: "test-svc"})
	iperfServer(t, isp, 5201)
	b.Start()
	x := b.Begin()
	wanVLAN(x, 1508)
	x.Add("/interface/pppoe-client", pppoeClient(nil))
	eg := x.Add("/queue/shaper", obj{"interface": "ppp0", "direction": "egress", "bandwidth": "20M", "overhead-scheme": "pppoe-ptm"})
	in := x.Add("/queue/shaper", obj{"interface": "ppp0", "direction": "ingress", "bandwidth": "10M"})
	x.Commit()
	defer pppDebug(t, b, "ppp0")
	waitConnected(t, b, "ppp0", 20*time.Second)

	targets := func() map[string]string {
		return map[string]string{"ipv4": "198.51.100.1", "ipv6": "fe80::1%ppp0"}
	}
	check := func(when string) {
		t.Helper()
		var q map[string]any
		eventually(t, 15*time.Second, when+": CAKE on ppp0", func() bool {
			q = rootQdisc(t, b.NS, "ppp0")
			return q != nil && q["handle"] == "f1:" && b.NS.Has("ifb-ppp0")
		})
		if o := opts(q); tcNum(o["bandwidth"]) != 2500000 || o["atm"] != "ptm" || tcNum(o["overhead"]) != 30 {
			t.Errorf("%s: ppp0's root: %v", when, q)
		}
		if f, _ := json.Marshal(tcJSON(t, b.NS, "filter", "show", "dev", "ppp0", "ingress")); !strings.Contains(string(f), "ifb-ppp0") {
			t.Errorf("%s: no redirect to the IFB: %s", when, f)
		}
		for fam, addr := range targets() {
			if got := medianRate(t, b.NS, addr, 5201, false); !rateWithin(got, 20e6) {
				t.Errorf("%s: %s egress at 20 Mbit/s measured %s", when, fam, mbit(got))
			} else {
				t.Logf("%s: %s egress %s", when, fam, mbit(got))
			}
			if got := medianRate(t, b.NS, addr, 5201, true); !rateWithin(got, 10e6) {
				t.Errorf("%s: %s ingress at 10 Mbit/s measured %s", when, fam, mbit(got))
			}
		}
	}
	check("first session")

	// The session drops: the interface is gone, the status says it is waiting, and nothing is
	// committed while it comes back.
	k.Stop()
	eventually(t, 20*time.Second, "ppp0 gone", func() bool { return !b.NS.Has("ppp0") })
	eventually(t, 10*time.Second, "waiting", func() bool { return b.Status("/queue/shaper", eg)["state"] == "waiting" })
	k.start()
	waitConnected(t, b, "ppp0", 40*time.Second)
	check("second session")
	st := b.Status("/queue/shaper", eg)
	if st["state"] != "active" || num(st["reattach-count"]) < 1 {
		t.Errorf("after the redial: %v", st)
	}
	if st := b.Status("/queue/shaper", in); st["state"] != "active" || num(st["reattach-count"]) < 1 {
		t.Errorf("ingress after the redial: %v", st)
	}

	// attach-to-lower: the shaper moves to the real device beneath, wan0 under the VLAN wan7, and
	// ppp0 has none. The rate is the control: only a qdisc on the path can set it.
	y := b.Begin()
	y.Set("/queue/shaper", eg, obj{"attach-to-lower": true})
	y.Set("/queue/shaper", in, obj{"disabled": true})
	y.apply()
	if r := rootQdisc(t, b.NS, "wan0"); r == nil || r["handle"] != "f1:" {
		t.Errorf("wan0's root: %v", r)
	}
	if r := rootQdisc(t, b.NS, "ppp0"); r != nil && r["handle"] == "f1:" {
		t.Errorf("ppp0 still has ours: %v", r)
	}
	if st := b.Status("/queue/shaper", eg); st["attached-to"] != "wan0" {
		t.Errorf("attached-to: %v", st["attached-to"])
	}
	for fam, addr := range targets() {
		if got := medianRate(t, b.NS, addr, 5201, false); !rateWithin(got, 20e6) {
			t.Errorf("%s through wan0 at 20 Mbit/s measured %s", fam, mbit(got))
		}
	}
}
