//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func init() {
	cov := map[string]string{
		"/queue/interface interface":    "TestQoSInterfaceTypes and TestQoSInterfaceSettings, by tc",
		"/queue/interface type":         "TestQoSInterfaceTypes, every type, by tc, with traffic through each",
		"/queue/interface multiqueue":   "TestQoSInterfaceTypes, mq with a child on each of four queues, and one qdisc without it",
		"/queue/interface limit":        "TestQoSInterfaceSettings, by tc",
		"/queue/interface tx-queue-len": "TestQoSInterfaceSettings, by ip link",
		"/queue/interface disabled":     "TestQoSInterfaceTypes, the root back to the kernel's",
		"/queue/interface comment":      "control plane only",

		"/queue/htb kind":                           "TestQoSHTBSettings, root and class, by tc",
		"/queue/htb name":                           "TestQoSHTBSettings, default-class and parent follow it",
		"/queue/htb interface":                      "TestQoSHTBSettings, by tc",
		"/queue/htb direction":                      "TestQoSHTBSettings, ingress through an IFB, by tc",
		"/queue/htb default-class":                  "TestQoSHTBSettings, htb's default, and TestQoSHTBPriorityUnderLoad by traffic",
		"/queue/htb r2q":                            "TestQoSHTBSettings, by tc",
		"/queue/htb direct-qlen":                    "TestQoSHTBSettings, by tc",
		"/queue/htb hw-offload":                     "TestQoSHTBSettings: a driver that can't refuses the commit, which reverts",
		"/queue/htb parent":                         "TestQoSHTBSettings, a class under a class, and TestQoSHTBPriorityUnderLoad",
		"/queue/htb classid":                        "TestQoSHTBSettings, the handle the row's status names is the one tc has",
		"/queue/htb rate":                           "TestQoSHTBSettings, by tc, and TestQoSHTBPriorityUnderLoad by traffic",
		"/queue/htb ceil":                           "TestQoSHTBSettings, by tc",
		"/queue/htb burst":                          "TestQoSHTBSettings, by tc",
		"/queue/htb cburst":                         "TestQoSHTBSettings, by tc",
		"/queue/htb prio":                           "TestQoSHTBSettings, by tc, and TestQoSHTBPriorityUnderLoad by traffic",
		"/queue/htb quantum":                        "TestQoSHTBSettings, by tc",
		"/queue/htb overhead":                       "TestQoSHTBSettings, by tc",
		"/queue/htb mpu":                            "TestQoSHTBSettings, by tc",
		"/queue/htb linklayer":                      "TestQoSHTBSettings, by tc",
		"/queue/htb packet-mark":                    "TestQoSHTBPriorityUnderLoad, by the class's packet counter and the rate",
		"/queue/htb leaf-qdisc":                     "TestQoSHTBSettings, each kind, by tc",
		"/queue/htb disabled":                       "TestQoSHTBSettings, the hierarchy gone",
		"/queue/htb comment":                        "control plane only",
		"/queue/htb fq-codel-limit":                 "TestQoSHTBSettings, the leaf's options by tc",
		"/queue/htb fq-codel-flows":                 "TestQoSHTBSettings, the leaf's options by tc",
		"/queue/htb fq-codel-target":                "TestQoSHTBSettings, the leaf's options by tc",
		"/queue/htb fq-codel-interval":              "TestQoSHTBSettings, the leaf's options by tc",
		"/queue/htb fq-codel-quantum":               "TestQoSHTBSettings, the leaf's options by tc",
		"/queue/htb fq-codel-ecn":                   "TestQoSHTBSettings, the leaf's options by tc",
		"/queue/htb fq-codel-ce-threshold":          "TestQoSHTBSettings, the leaf's options by tc",
		"/queue/htb fq-codel-ce-threshold-selector": "TestQoSHTBSettings, the leaf's options by tc",
		"/queue/htb fq-codel-memory-limit":          "TestQoSHTBSettings, the leaf's options by tc",
		"/queue/htb fq-codel-drop-batch":            "TestQoSHTBSettings, the leaf's options by tc",

		"/queue/settings default-qdisc": "Plan's unit test for what it does; the sysctl exists in the first network namespace only, so TestQoSDefaultQdisc reads the refusal to pretend in a box",
		"/queue/settings comment":       "control plane only",
	}
	// Every type-specific field of /queue/interface is checked by its own case in
	// TestQoSInterfaceSettings, which fails if a field of the schema isn't in a case.
	for _, f := range interfaceFieldCases {
		cov["/queue/interface "+f] = "TestQoSInterfaceSettings, by tc"
	}
	cov["/queue/interface bql-limit-max"] = "TestQoSInterfaceSettings, by sysfs on an emulated NIC"
	cov["/queue/interface bql-limit-min"] = "TestQoSInterfaceSettings, by sysfs on an emulated NIC"
	cov["/queue/interface bql-hold-time"] = "TestQoSInterfaceSettings, by sysfs on an emulated NIC"
	coveredBy(cov)
}

// want is what an option should read: a number within a couple of units (the kernel keeps times in
// coarser steps), a bool, a list, or absent.
type optWant map[string]any

var absent = struct{}{}

func (w optWant) check(o map[string]any) []string {
	var bad []string
	for k, v := range w {
		got, has := o[k]
		switch x := v.(type) {
		case int:
			if n := tcNum(got); !has || n < int64(x)-2 || n > int64(x)+2 {
				bad = append(bad, fmt.Sprintf("%s is %v, want %d", k, got, x))
			}
		case bool:
			if got != x && !(!x && !has) {
				bad = append(bad, fmt.Sprintf("%s is %v, want %v", k, got, x))
			}
		case string:
			if got != x {
				bad = append(bad, fmt.Sprintf("%s is %v, want %q", k, got, x))
			}
		case []any:
			if !reflect.DeepEqual(got, v) {
				bad = append(bad, fmt.Sprintf("%s is %v, want %v", k, got, x))
			}
		default:
			if v == absent && has && got != nil {
				bad = append(bad, fmt.Sprintf("%s is %v, want none", k, got))
			}
		}
	}
	return bad
}

func floats(n ...int) []any {
	var out []any
	for _, v := range n {
		out = append(out, float64(v))
	}
	return out
}

// interfaceCase is a row of /queue/interface and what tc should read for it.
type interfaceCase struct {
	name string
	row  obj
	opts optWant
}

// interfaceFieldCases lists the type-specific fields the cases below set.
var interfaceFieldCases = []string{
	"fq-codel-flows", "fq-codel-target", "fq-codel-interval", "fq-codel-quantum", "fq-codel-ecn", "fq-codel-ce-threshold",
	"fq-codel-ce-threshold-selector", "fq-codel-memory-limit", "fq-codel-drop-batch",
	"fq-maxrate", "fq-flow-limit", "fq-quantum", "fq-initial-quantum", "fq-pacing", "fq-horizon", "fq-horizon-drop", "fq-buckets",
	"fq-ce-threshold", "fq-low-rate-threshold", "fq-orphan-mask", "fq-timer-slack", "fq-refill-delay", "fq-priomap", "fq-weights",
	"pie-target", "pie-tupdate", "pie-alpha", "pie-beta", "pie-ecn", "pie-bytemode", "pie-dq-rate-estimator", "pie-flows", "pie-quantum",
	"pie-memory-limit", "pie-ecn-prob", "codel-target", "codel-interval", "codel-ecn", "codel-ce-threshold",
	"sfq-perturb", "sfq-quantum", "sfq-divisor", "sfq-headdrop", "sfq-depth",
}

var interfaceCases = []interfaceCase{
	{"fq_codel", obj{"type": "fq_codel", "limit": 2000, "fq-codel-flows": 512, "fq-codel-target": "7ms", "fq-codel-interval": "120ms", "fq-codel-quantum": 1000,
		"fq-codel-ecn": false, "fq-codel-ce-threshold": "3ms", "fq-codel-memory-limit": "2M", "fq-codel-drop-batch": 32},
		optWant{"limit": 2000, "flows": 512, "target": 7000, "interval": 120000, "quantum": 1000, "ecn": false, "ce_threshold": 3000, "memory_limit": 2 << 20, "drop_batch": 32}},
	{"fq_codel ecn on, as the control for ecn off", obj{"type": "fq_codel", "fq-codel-ecn": true}, optWant{"ecn": true}},
	{"fq_codel selector", obj{"type": "fq_codel", "fq-codel-ce-threshold": "3ms", "fq-codel-ce-threshold-selector": "0x20/0xfc"},
		optWant{"ce_threshold": 3000, "ce_threshold_selector": 32, "ce_threshold_mask": 252}},
	{"fq", obj{"type": "fq", "limit": 5000, "fq-maxrate": "50M", "fq-flow-limit": 50, "fq-quantum": 3000, "fq-initial-quantum": 15000, "fq-pacing": false,
		"fq-horizon": "5s", "fq-horizon-drop": false, "fq-buckets": 512, "fq-ce-threshold": "4ms", "fq-low-rate-threshold": "1M", "fq-orphan-mask": 63,
		"fq-timer-slack": 20, "fq-refill-delay": "20ms"},
		optWant{"limit": 5000, "maxrate": 6250000, "flow_limit": 50, "quantum": 3000, "initial_quantum": 15000, "pacing": false, "horizon": 5000000, "buckets": 512,
			"ce_threshold": 4000, "low_rate_threshold": 125000, "orphan_mask": 63, "timer_slack": 20000, "refill_delay": 20000, "horizon_drop": absent}},
	{"fq horizon-drop on, as the control", obj{"type": "fq", "fq-horizon-drop": true}, nil},
	{"fq bands", obj{"type": "fq", "fq-priomap": []any{0, 0, 1, 1, 2, 2, 0, 0, 1, 1, 2, 2, 0, 0, 1, 1}, "fq-weights": []any{100000, 50000, 25000}},
		optWant{"priomap ": floats(0, 0, 1, 1, 2, 2, 0, 0, 1, 1, 2, 2, 0, 0, 1, 1), "weights ": floats(100000, 50000, 25000)}},
	{"fq_pie", obj{"type": "fq_pie", "limit": 4000, "pie-target": "10ms", "pie-tupdate": "20ms", "pie-alpha": 3, "pie-beta": 30, "pie-ecn": true, "pie-bytemode": true,
		"pie-dq-rate-estimator": true, "pie-flows": 256, "pie-quantum": 2000, "pie-memory-limit": "2M", "pie-ecn-prob": 20},
		optWant{"limit": 4000, "target": 10000, "tupdate": 20000, "alpha": 3, "beta": 30, "ecn": true, "bytemode": true, "dq_rate_estimator": true, "flows": 256,
			"quantum": 2000, "memory_limit": 2 << 20, "ecn_prob": 20}},
	{"pie", obj{"type": "pie", "limit": 3000, "pie-target": "10ms", "pie-tupdate": "20ms", "pie-alpha": 3, "pie-beta": 30, "pie-ecn": false, "pie-bytemode": true,
		"pie-dq-rate-estimator": true},
		optWant{"limit": 3000, "target": 10000, "tupdate": 20000, "alpha": 3, "beta": 30, "ecn": false, "bytemode": true, "dq_rate_estimator": true}},
	{"codel", obj{"type": "codel", "limit": 900, "codel-target": "7ms", "codel-interval": "120ms", "codel-ecn": false, "codel-ce-threshold": "3ms"},
		optWant{"limit": 900, "target": 7000, "interval": 120000, "ecn": false, "ce_threshold": 3000}},
	{"codel ecn on, as the control", obj{"type": "codel", "codel-ecn": true}, optWant{"ecn": true}},
	{"sfq", obj{"type": "sfq", "limit": 100, "sfq-perturb": "10s", "sfq-quantum": 2000, "sfq-divisor": 512, "sfq-headdrop": true, "sfq-depth": 50},
		optWant{"limit": 100, "perturb": 10, "quantum": 2000, "divisor": 512, "headdrop": true, "depth": 50}},
	{"pfifo", obj{"type": "pfifo", "limit": 333}, optWant{"limit": 333}},
	{"bfifo", obj{"type": "bfifo", "limit": 44444}, optWant{"limit": 44444}},
	{"cake", obj{"type": "cake"}, nil},
	{"pfifo_fast", obj{"type": "pfifo_fast"}, nil},
	{"noqueue", obj{"type": "noqueue"}, nil},
}

// T-QOS-4: every type's settings, set on a device and read back from tc, each beside a case that
// flips the setting the other way so a read of the default couldn't pass. The device's txqueuelen
// and the byte queue limits are read from ip and sysfs on an emulated NIC, which has BQL.
func TestQoSInterfaceSettings(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "sh0", peer, "p0")
	b.NS.IP("addr", "add", "203.0.113.1/24", "dev", "sh0")
	b.NS.IP("addr", "add", "2001:db8:52::1/64", "dev", "sh0", "nodad")
	peer.IP("addr", "add", "203.0.113.2/24", "dev", "p0")
	peer.IP("addr", "add", "2001:db8:52::2/64", "dev", "p0", "nodad")
	b.moveNIC("eth2", "e0")
	b.Start()
	id := ""
	for _, c := range interfaceCases {
		y := b.Begin()
		if id != "" {
			y.Del("/queue/interface", id)
		}
		row := obj{"interface": "sh0", "multiqueue": false}
		for k, v := range c.row {
			row[k] = v
		}
		id = y.Add("/queue/interface", row)
		if r := y.commitAcked(); r.Status != "applied" {
			t.Errorf("%s: %s\n%s", c.name, r.Status, r)
			continue
		}
		q := rootQdisc(t, b.NS, "sh0")
		if q == nil || q["kind"] != c.row["type"] {
			t.Errorf("%s: tc has %v", c.name, q)
			continue
		}
		if bad := c.opts.check(opts(q)); len(bad) > 0 {
			raw, _ := json.Marshal(opts(q))
			t.Errorf("%s: %s\ntc: %s", c.name, strings.Join(bad, "; "), raw)
		}
	}
	// The horizon: tc names the drop setting only when it is on (the fq case above read it absent).
	y := b.Begin()
	y.Del("/queue/interface", id)
	id = y.Add("/queue/interface", obj{"interface": "sh0", "multiqueue": false, "type": "fq", "fq-horizon-drop": true})
	y.apply()
	if _, has := opts(rootQdisc(t, b.NS, "sh0"))["horizon_drop"]; !has {
		t.Errorf("horizon-drop on: tc has %v", opts(rootQdisc(t, b.NS, "sh0")))
	}

	// tx-queue-len, by ip, and a limit on a live qdisc is a change in place.
	y = b.Begin()
	y.Set("/queue/interface", id, obj{"tx-queue-len": 777, "limit": 4321})
	y.apply()
	if q := b.NS.LinkJSON("sh0")["txqlen"]; tcNum(q) != 777 {
		t.Errorf("txqlen is %v", q)
	}
	if l := opts(rootQdisc(t, b.NS, "sh0"))["limit"]; tcNum(l) != 4321 {
		t.Errorf("limit on a live fq is %v, want 4321", l)
	}

	// A fixed option against a live one (A-495). fq_codel takes flows only when it's made, so a
	// new value makes the qdisc again: tc reads the new value, and the counters start again. A
	// target is changed in place, and the counters carry on, which is the control. Each is read
	// after pings across sh0 on both families, whose replies its root counts.
	traffic := func() int64 {
		t.Helper()
		for _, a := range []string{"203.0.113.1", "2001:db8:52::1"} {
			if out, err := peer.Try("ping", "-c", "20", "-i", "0.02", "-q", a); err != nil {
				t.Errorf("ping %s across sh0: %v %s", a, err, out)
			}
		}
		return tcPackets(rootQdisc(t, b.NS, "sh0"))
	}
	fx := b.Begin()
	fx.Del("/queue/interface", id)
	id = fx.Add("/queue/interface", obj{"interface": "sh0", "multiqueue": false, "type": "fq_codel", "fq-codel-flows": 512})
	fx.apply()
	counted := traffic()
	if counted < 40 {
		t.Fatalf("sh0's root counted %d packets for 40 pings, so a reset couldn't be seen", counted)
	}
	fy := b.Begin()
	fy.Set("/queue/interface", id, obj{"fq-codel-flows": 256})
	if r := fy.commitAcked(); r.Status != "applied" {
		t.Errorf("fq-codel-flows 512 to 256: %s\n%s", r.Status, r)
	}
	q := rootQdisc(t, b.NS, "sh0")
	if bad := (optWant{"flows": 256}).check(opts(q)); len(bad) > 0 {
		t.Errorf("fq-codel-flows 512 to 256: %s", strings.Join(bad, "; "))
	}
	if n := tcPackets(q); n >= counted {
		t.Errorf("fq-codel-flows 512 to 256 kept the counters (%d, %d before), so the qdisc wasn't made again", n, counted)
	}
	counted = traffic()
	fz := b.Begin()
	fz.Set("/queue/interface", id, obj{"fq-codel-target": "9ms"})
	fz.apply()
	q = rootQdisc(t, b.NS, "sh0")
	if bad := (optWant{"target": 9000, "flows": 256}).check(opts(q)); len(bad) > 0 {
		t.Errorf("fq-codel-target 9ms: %s", strings.Join(bad, "; "))
	}
	if n := tcPackets(q); n < counted {
		t.Errorf("fq-codel-target changed in place reset the counters: %d to %d", counted, n)
	}

	// Byte queue limits, on the emulated NIC.
	z := b.Begin()
	bq := z.Add("/queue/interface", obj{"interface": "e0", "type": "fq_codel", "multiqueue": false, "bql-limit-max": "100000", "bql-limit-min": "3000", "bql-hold-time": "500ms"})
	z.apply()
	read := func(f string) string {
		out, err := b.NS.Try("cat", "/sys/class/net/e0/queues/tx-0/byte_queue_limits/"+f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		return strings.TrimSpace(out)
	}
	if read("limit_max") != "100000" || read("limit_min") != "3000" || read("hold_time") != "500" {
		t.Errorf("BQL: max %s min %s hold %s", read("limit_max"), read("limit_min"), read("hold_time"))
	}
	// Taken back to auto, the kernel's own defaults return (DQL_MAX_LIMIT and 0), which is the
	// control for the above: a limit set once doesn't stay unseen.
	z2 := b.Begin()
	z2.Set("/queue/interface", bq, obj{"bql-limit-max": "auto", "bql-limit-min": "auto"})
	z2.apply()
	if read("limit_max") != "1879048192" || read("limit_min") != "0" || read("hold_time") != "500" {
		t.Errorf("BQL back to auto: max %s min %s hold %s, want 1879048192, 0 and 500", read("limit_max"), read("limit_min"), read("hold_time"))
	}
	_ = time.Second
	_ = os.Getenv
}

// T-QOS-4's other half: every type on each kind of device, with and without multiqueue. Single
// queue NICs of three drivers, and a veth with four queues, where mq gets a child on each. Pings
// on both families cross each, and disabling the row puts the kernel's own root back.
func TestQoSInterfaceTypes(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	b.NS.IP("link", "add", "mq0", "numtxqueues", "4", "numrxqueues", "4", "type", "veth", "peer", "name", "pmq", "netns", peer.Name)
	b.NS.IP("link", "set", "mq0", "up")
	peer.IP("link", "set", "pmq", "up")
	b.NS.IP("addr", "add", "192.0.2.1/24", "dev", "mq0")
	b.NS.IP("addr", "add", "2001:db8:51::1/64", "dev", "mq0", "nodad")
	peer.IP("addr", "add", "192.0.2.2/24", "dev", "pmq")
	peer.IP("addr", "add", "2001:db8:51::2/64", "dev", "pmq", "nodad")
	b.moveNIC("eth1", "n1")
	b.moveNIC("eth2", "n2")
	b.moveNIC("eth3", "n3")
	b.Start()
	devs := []string{"mq0", "n1", "n2", "n3"}
	var ids = map[string]string{}
	for _, mq := range []bool{true, false} {
		for _, typ := range []string{"fq_codel", "fq", "cake", "fq_pie", "pie", "codel", "sfq", "pfifo", "bfifo", "pfifo_fast", "noqueue"} {
			y := b.Begin()
			for _, d := range devs {
				if ids[d] != "" {
					y.Del("/queue/interface", ids[d])
				}
				ids[d] = y.Add("/queue/interface", obj{"interface": d, "type": typ, "multiqueue": mq})
			}
			if r := y.commitAcked(); r.Status != "applied" && r.Status != "no-change" {
				t.Errorf("%s multiqueue=%v: %s\n%s", typ, mq, r.Status, r)
				continue
			}
			for _, d := range devs {
				q := rootQdisc(t, b.NS, d)
				queues := 1
				if d == "mq0" {
					queues = 4
				}
				if mq && queues > 1 && typ != "noqueue" {
					if q == nil || q["kind"] != "mq" {
						t.Errorf("%s multiqueue=true on %s: root is %v", typ, d, q)
						continue
					}
					kids := 0
					for _, c := range tcJSON(t, b.NS, "qdisc", "show", "dev", d) {
						if c["kind"] == typ && fmt.Sprint(c["parent"]) != "" && c["root"] != true {
							kids++
						}
					}
					if kids != queues {
						t.Errorf("%s on %s: %d children of mq, want %d", typ, d, kids, queues)
					}
				} else if q == nil || q["kind"] != typ {
					t.Errorf("%s multiqueue=%v on %s: root is %v", typ, mq, d, q)
				}
			}
			if typ == "fq_codel" || typ == "pfifo" || typ == "noqueue" {
				// pfifo_fast and noqueue are the kernel's own; traffic still has to cross them all.
				for _, a := range []string{"192.0.2.1", "2001:db8:51::1"} {
					if out, err := peer.Try("ping", "-c", "3", "-i", "0.05", "-q", a); err != nil {
						t.Errorf("%s multiqueue=%v: ping %s: %v %s", typ, mq, a, err, out)
					}
				}
			}
		}
	}
	// mq's children are planned queue by queue (A-495). A live option is changed on each child in
	// place, which keeps its handle, and a commit about another device leaves them; a fixed one
	// makes each again, with a new handle from the kernel, which is the control that a handle
	// would show a child made again.
	kids := func() map[string]string {
		out := map[string]string{}
		for _, c := range tcJSON(t, b.NS, "qdisc", "show", "dev", "mq0") {
			if c["root"] != true && c["kind"] == "fq_codel" {
				out[fmt.Sprint(c["parent"])] = fmt.Sprint(c["handle"])
			}
		}
		return out
	}
	m := b.Begin()
	m.Set("/queue/interface", ids["mq0"], obj{"type": "fq_codel", "multiqueue": true})
	m.apply()
	k0 := kids()
	if len(k0) != 4 {
		t.Fatalf("mq0 with fq_codel on each queue: %v", k0)
	}
	lv := b.Begin()
	lv.Set("/queue/interface", ids["mq0"], obj{"limit": 3000})
	lv.apply()
	if k := kids(); !maps.Equal(k, k0) {
		t.Errorf("a live limit made mq0's children again: %v to %v", k0, k)
	}
	for _, c := range tcJSON(t, b.NS, "qdisc", "show", "dev", "mq0") {
		if c["root"] != true && c["kind"] == "fq_codel" && tcNum(opts(c)["limit"]) != 3000 {
			t.Errorf("mq0's child under %v has limit %v, want 3000", c["parent"], opts(c)["limit"])
		}
	}
	un := b.Begin()
	un.Set("/queue/interface", ids["n1"], obj{"type": "sfq"})
	un.apply()
	if k := kids(); !maps.Equal(k, k0) {
		t.Errorf("a commit about n1 made mq0's children again: %v to %v", k0, k)
	}
	fx := b.Begin()
	fx.Set("/queue/interface", ids["mq0"], obj{"fq-codel-flows": 256})
	fx.apply()
	k2 := kids()
	if len(k2) != 4 {
		t.Errorf("mq0 after flows 256: %v", k2)
	}
	for p, h := range k2 {
		if k0[p] == h {
			t.Errorf("fq-codel-flows 256 kept mq0's child %s under %s, so a handle can't show a child made again", h, p)
		}
	}
	for _, c := range tcJSON(t, b.NS, "qdisc", "show", "dev", "mq0") {
		if c["root"] != true && c["kind"] == "fq_codel" && (tcNum(opts(c)["flows"]) != 256 || tcNum(opts(c)["limit"]) != 3000) {
			t.Errorf("mq0's child under %v after flows 256: %v", c["parent"], opts(c))
		}
	}
	for _, a := range []string{"192.0.2.1", "2001:db8:51::1"} {
		if out, err := peer.Try("ping", "-c", "3", "-i", "0.05", "-q", a); err != nil {
			t.Errorf("mq0 with its children made again: ping %s: %v %s", a, err, out)
		}
	}

	// Disabled, the rows' roots go and the kernel's own default is back. The control is that
	// the qdisc a row put there was ours (handle f1:) just before.
	if q := rootQdisc(t, b.NS, "n1"); q == nil || q["handle"] != "f1:" {
		t.Fatalf("before disabling, n1's root is %v", q)
	}
	y := b.Begin()
	for _, d := range devs {
		y.Set("/queue/interface", ids[d], obj{"disabled": true})
	}
	y.apply()
	for _, d := range devs {
		if q := rootQdisc(t, b.NS, d); q != nil && q["handle"] == "f1:" {
			t.Errorf("%s still has ours after disabling: %v", d, q)
		}
	}
}

var htbLeaves = []struct {
	kind string
	opts optWant
}{
	{"sfq", nil}, {"pfifo", nil}, {"bfifo", nil}, {"cake", nil},
}

// T-QOS-4: every HTB setting read back from tc, a leaf of each kind, a class under a class, the
// handle status names, hardware offload refused by a driver that has none, and ingress through an
// IFB.
func TestQoSHTBSettings(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "sh0", peer, "p0")
	veth(t, b.NS, "sh1", peer, "p1")
	b.Start()
	x := b.Begin()
	x.Add("/queue/htb", obj{"kind": "root", "name": "r", "interface": "sh0", "default-class": "c1", "r2q": 20, "direct-qlen": 500})
	top := x.Add("/queue/htb", obj{"kind": "class", "name": "top", "parent": "r", "rate": "40M", "ceil": "40M"})
	c1 := x.Add("/queue/htb", obj{"kind": "class", "name": "c1", "parent": "top", "rate": "8M", "ceil": "20M", "burst": 20000, "cburst": 30000, "prio": 3, "quantum": 3000,
		"overhead": 18, "mpu": 64, "linklayer": "atm", "fq-codel-limit": 2000, "fq-codel-flows": 256, "fq-codel-target": "7ms", "fq-codel-interval": "120ms",
		"fq-codel-quantum": 1000, "fq-codel-ecn": false, "fq-codel-ce-threshold": "3ms", "fq-codel-memory-limit": "2M", "fq-codel-drop-batch": 32})
	x.apply()
	classes := func(dev string) map[string]map[string]any {
		out := map[string]map[string]any{}
		for _, c := range tcJSON(t, b.NS, "class", "show", "dev", dev) {
			out[fmt.Sprint(c["handle"])] = c
		}
		return out
	}
	h1 := strv(b.Status("/queue/htb", c1), "handle")
	hTop := strv(b.Status("/queue/htb", top), "handle")
	cl := classes("sh0")
	c := cl[h1]
	if c == nil || !regexp.MustCompile(`^f1:[0-9a-f]+$`).MatchString(h1) {
		t.Fatalf("status names class %q, tc has %v", h1, cl)
	}
	minor := h1[len("f1:"):]
	for k, w := range map[string]any{"rate": 1000000, "ceil": 2500000, "burst": 20000, "cburst": 30000, "prio": 3, "quantum": 3000, "overhead": 18, "mpu_rate": 64, "mpu_ceil": 64} {
		if n := tcNum(c[k]); n != int64(w.(int)) {
			t.Errorf("class c1 %s is %v, want %v", k, c[k], w)
		}
	}
	if c["linklayer"] != "atm" || c["leaf"] != "0x1"+strings.Repeat("0", 3-len(minor))+minor {
		t.Errorf("class c1: linklayer %v leaf %v (minor %s)", c["linklayer"], c["leaf"], minor)
	}
	if p := classes("sh0")[hTop]; p == nil || p["root"] != true {
		t.Errorf("top is %v, want a class directly under the qdisc", p)
	}
	if fmt.Sprint(c["root"]) == "true" {
		t.Errorf("c1 is directly under the qdisc, but its parent is top")
	}
	root := rootQdisc(t, b.NS, "sh0")
	o := opts(root)
	if root["kind"] != "htb" || root["handle"] != "f1:" || fmt.Sprint(o["default"]) != "0x"+minor || tcNum(o["r2q"]) != 20 || tcNum(o["direct_qlen"]) != 500 {
		t.Errorf("root: %v", root)
	}
	leaf := qdiscAt(t, b.NS, "sh0", h1)
	if leaf == nil || leaf["kind"] != "fq_codel" {
		t.Fatalf("c1's leaf: %v", leaf)
	}
	if bad := (optWant{"limit": 2000, "flows": 256, "target": 7000, "interval": 120000, "quantum": 1000, "ecn": false, "ce_threshold": 3000, "memory_limit": 2 << 20, "drop_batch": 32}).check(opts(leaf)); len(bad) > 0 {
		t.Errorf("c1's fq_codel: %s", strings.Join(bad, "; "))
	}
	y := b.Begin()
	y.Set("/queue/htb", c1, obj{"fq-codel-ecn": true, "fq-codel-ce-threshold-selector": "0x20/0xfc"})
	y.apply()
	if bad := (optWant{"ecn": true, "ce_threshold_selector": 32, "ce_threshold_mask": 252}).check(opts(qdiscAt(t, b.NS, "sh0", h1))); len(bad) > 0 {
		t.Errorf("c1's fq_codel after ecn on: %s", strings.Join(bad, "; "))
	}
	// Each leaf kind.
	for _, l := range htbLeaves {
		y := b.Begin()
		y.Set("/queue/htb", c1, obj{"leaf-qdisc": l.kind})
		y.apply()
		if q := qdiscAt(t, b.NS, "sh0", h1); q == nil || q["kind"] != l.kind {
			t.Errorf("leaf-qdisc %s: tc has %v", l.kind, q)
		}
	}
	// A disabled root takes the whole hierarchy with it.
	z := b.Begin()
	z.Set("/queue/htb", top, obj{"disabled": true})
	z.Set("/queue/htb", c1, obj{"disabled": true})
	z.commitAcked()
	// hw-offload: veth has no offload, so the driver's refusal fails the commit, and the box carries on.
	hw := b.Begin()
	hw.Add("/queue/htb", obj{"kind": "root", "name": "h", "interface": "sh1", "hw-offload": true, "default-class": "x"})
	hw.Add("/queue/htb", obj{"kind": "class", "name": "x", "parent": "h", "rate": "5M"})
	if r := hw.commitAcked(); r.Status == "applied" {
		t.Errorf("hw-offload on a veth applied: %s", r)
	}
	if q := rootQdisc(t, b.NS, "sh1"); q != nil && q["handle"] == "f1:" {
		t.Errorf("a refused hw-offload left %v", q)
	}
	// Ingress: an IFB with the hierarchy, and the redirect.
	in := b.Begin()
	in.Add("/queue/htb", obj{"kind": "root", "name": "i", "interface": "sh1", "direction": "ingress", "default-class": "y"})
	in.Add("/queue/htb", obj{"kind": "class", "name": "y", "parent": "i", "rate": "5M"})
	in.apply()
	if q := rootQdisc(t, b.NS, "ifb-sh1"); q == nil || q["kind"] != "htb" || q["handle"] != "f1:" {
		t.Errorf("ifb-sh1's root: %v", q)
	}
	if f, _ := json.Marshal(tcJSON(t, b.NS, "filter", "show", "dev", "sh1", "ingress")); !strings.Contains(string(f), "ifb-sh1") {
		t.Errorf("sh1's ingress filters: %s", f)
	}
}

// A box has no net.core.default_qdisc, as the sysctl is in the first network namespace only. The
// setting is accepted, nothing is attempted and nothing fails, and status says so, rather than the
// core claiming a default it didn't set. The row on an interface, as the control, still applies.
func TestQoSDefaultQdisc(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "sh0", peer, "p0")
	b.Start()
	if _, err := os.Stat("/proc/sys/net/core/default_qdisc"); err != nil {
		t.Logf("the test's own namespace: %v", err)
	}
	if out, err := b.NS.Try("cat", "/proc/sys/net/core/default_qdisc"); err == nil {
		t.Skipf("this namespace has default_qdisc (%s), and the case is the one without", strings.TrimSpace(out))
	}
	x := b.Begin()
	x.Add("/queue/interface", obj{"interface": "sh0", "type": "pfifo", "multiqueue": false})
	x.Set("/queue/settings", "", obj{"default-qdisc": "fq"})
	x.apply()
	st := b.Status("/queue/settings", "")
	if s := fmt.Sprint(st["kernel-default-qdisc"]); !strings.Contains(s, "no") && !strings.Contains(s, "none") && !strings.Contains(s, "namespace") {
		t.Errorf("kernel-default-qdisc: %q", s)
	}
	if q := rootQdisc(t, b.NS, "sh0"); q == nil || q["kind"] != "pfifo" {
		t.Errorf("the row's qdisc: %v", q)
	}
}

var devEvent = regexp.MustCompile(`\bdev (wan0|lan0|ifb-wan0|fr0)\b`)

// htbClass says a class tc lists is one of HTB's, which a row made. tc names a class's kind under
// "class". CAKE and fq_codel list a class for each flow that has packets queued or had them lately
// (cake_walk, fq_codel_walk), which come and go with the traffic and aren't anything a commit made.
func htbClass(o map[string]any) bool { return o["class"] == "htb" || o["kind"] == "htb" }

// T-APPLY-1 for shaping: commits that touch nothing of shaping leave what the subsystem owns alone,
// its qdiscs with their handles, parents and options, HTB's classes with their settings, its
// filters and its counters, and a root somebody else put on another device, watched by tc monitor
// and by reading each back. Three controls: a live change shows in the monitor and the snapshot and
// keeps the counters, and a rebuilt root shows in the monitor and zeroes its counters, so neither
// check could pass by not looking.
func TestQoSUnrelatedCommitLeavesShapingAlone(t *testing.T) {
	l := classLab(t)
	iperfServer(t, l.wan.ns, 5201)
	x := l.b.Begin()
	eg := x.Add("/queue/shaper", obj{"interface": "wan0", "direction": "egress", "bandwidth": "50M"})
	x.Add("/queue/shaper", obj{"interface": "wan0", "direction": "ingress", "bandwidth": "50M"})
	lanRoot := x.Add("/queue/htb", obj{"kind": "root", "name": "lan-root", "interface": "lan0", "default-class": "d"})
	x.Add("/queue/htb", obj{"kind": "class", "name": "d", "parent": "lan-root", "rate": "40M", "ceil": "40M"})
	x.Add("/queue/htb", obj{"kind": "class", "name": "m", "parent": "lan-root", "rate": "10M", "ceil": "40M", "packet-mark": []string{"m1"}})
	x.Add("/firewall/mangle", obj{"chain": "forward", "action": "mark-packet", "new-packet-mark": "m1", "protocol": []string{"tcp"}, "dst-port": []string{"5201"}})
	x.apply()
	// A device with a root that isn't ours, which no commit may take (A-494).
	l.b.NS.IP("link", "add", "fr0", "type", "dummy")
	l.b.NS.IP("link", "set", "fr0", "up")
	l.b.NS.Run("tc", "qdisc", "add", "dev", "fr0", "root", "handle", "77:", "sfq")
	for _, f := range fams {
		iperf(t, l.lan.ns, l.wan.addr(f), 5201, 2, false)
		iperf(t, l.lan.ns, l.wan.addr(f), 5201, 2, true)
	}
	devs := []string{"wan0", "lan0", "ifb-wan0", "fr0"}
	snap := func() string {
		var parts []string
		for _, dev := range devs {
			for _, o := range tcJSON(t, l.b.NS, "qdisc", "show", "dev", dev) {
				parts = append(parts, fmt.Sprintf("%s qdisc %v %v %v %v", dev, o["handle"], o["kind"], o["parent"], o["options"]))
			}
			for _, o := range tcJSON(t, l.b.NS, "class", "show", "dev", dev) {
				if htbClass(o) {
					parts = append(parts, fmt.Sprintf("%s class %v parent %v root %v leaf %v rate %v ceil %v burst %v cburst %v prio %v quantum %v linklayer %v",
						dev, o["handle"], o["parent"], o["root"], o["leaf"], o["rate"], o["ceil"], o["burst"], o["cburst"], o["prio"], o["quantum"], o["linklayer"]))
				}
			}
			if dev == "fr0" {
				continue // no qdisc of ours, so no filter of ours to read
			}
			for _, parent := range [][]string{{"ingress"}, {"parent", "f1:"}} {
				for _, o := range tcJSON(t, l.b.NS, append([]string{"filter", "show", "dev", dev}, parent...)...) {
					if k, _ := o["options"].(map[string]any); k != nil {
						parts = append(parts, fmt.Sprintf("%s filter %v %v %v %v %v", dev, o["kind"], o["pref"], k["handle"], k["classid"], k["actions"] != nil))
					}
				}
			}
		}
		return strings.Join(parts, "\n")
	}
	counters := func() map[string]int64 {
		out := map[string]int64{}
		for _, dev := range devs {
			for _, k := range []string{"qdisc", "class"} {
				for _, o := range tcJSON(t, l.b.NS, k, "show", "dev", dev) {
					if k == "class" && !htbClass(o) {
						continue
					}
					out[fmt.Sprintf("%s %s %v", dev, k, o["handle"])] = tcBytes(o)
				}
			}
		}
		return out
	}
	before, c0 := snap(), counters()
	if c0["wan0 qdisc f1:"] == 0 || c0["lan0 qdisc f1:"] == 0 || c0["ifb-wan0 qdisc f1:"] == 0 {
		t.Fatalf("no traffic counted before, so the counters couldn't show a reset: %v", c0)
	}
	if !strings.Contains(before, "lan0 class f1:") || !strings.Contains(before, "fr0 qdisc 77: sfq") {
		t.Fatalf("the snapshot has no HTB class or no foreign root, so it couldn't see one change:\n%s", before)
	}
	stop := tcMonitor(t, l.b.NS)
	// Commits that don't touch shaping: a rule, a bridge, an address, a mangle row with a new mark
	// name (so the mark allocator moves), and a rule removed.
	a := l.b.Begin()
	ruleID := a.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "name": "unrelated", "protocol": []string{"tcp"}, "dst-port": []string{"9999"}})
	a.apply()
	bb := l.b.Begin()
	bb.Add("/interface/bridge", obj{"name": "brq0"})
	bb.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "brq0"})
	bb.Add("/firewall/mangle", obj{"chain": "forward", "action": "mark-packet", "new-packet-mark": "other", "protocol": []string{"udp"}, "dst-port": []string{"9998"}})
	bb.apply()
	cc := l.b.Begin()
	cc.Del("/firewall/rule", ruleID)
	cc.apply()
	events := stop()
	var ours []string
	for _, e := range events {
		if devEvent.MatchString(e) {
			ours = append(ours, e)
		}
	}
	if len(ours) > 0 {
		t.Errorf("unrelated commits touched shaping:\n%s", strings.Join(ours, "\n"))
	}
	if after := snap(); after != before {
		t.Errorf("shaping changed:\n%s\nto\n%s", before, after)
	}
	for k, v := range c0 {
		if now := counters()[k]; now < v {
			t.Errorf("%s: counter went from %d to %d", k, v, now)
		}
	}

	// The control: a real change shows in the monitor and keeps the counters.
	stop = tcMonitor(t, l.b.NS)
	y := l.b.Begin()
	y.Set("/queue/shaper", eg, obj{"bandwidth": "45M"})
	y.apply()
	events = stop()
	seen := false
	for _, e := range events {
		if devEvent.MatchString(e) {
			seen = true
		}
	}
	if !seen {
		t.Errorf("a changed bandwidth didn't show in tc monitor, so it couldn't have shown a touch: %v", events)
	}
	if now := counters()["wan0 qdisc f1:"]; now < c0["wan0 qdisc f1:"] {
		t.Errorf("a live change reset wan0's counters: %d to %d", c0["wan0 qdisc f1:"], now)
	}
	if snap() == before {
		t.Errorf("a changed bandwidth didn't show in the snapshot, so it couldn't have shown a change")
	}

	// The control for a rebuild: HTB takes r2q only when its root is made, so a new one replaces
	// lan0's root (A-495), which the monitor shows and which starts its counters again.
	c1 := counters()
	stop = tcMonitor(t, l.b.NS)
	z := l.b.Begin()
	z.Set("/queue/htb", lanRoot, obj{"r2q": 20})
	z.apply()
	seen = false
	for _, e := range stop() {
		if strings.Contains(e, "dev lan0") {
			seen = true
		}
	}
	if !seen {
		t.Errorf("lan0's root made again didn't show in tc monitor")
	}
	if now := counters()["lan0 qdisc f1:"]; now >= c1["lan0 qdisc f1:"] {
		t.Errorf("lan0's root made again kept its counters (%d, %d before), so the counter check couldn't see a rebuild", now, c1["lan0 qdisc f1:"])
	}
	_ = time.Second
}

// tcBytes is a qdisc's or class's byte counter from tc -s -j, which puts it beside the rest or
// under "stats" by version.
func tcBytes(o map[string]any) int64 {
	if st, ok := o["stats"].(map[string]any); ok {
		return tcNum(st["bytes"])
	}
	return tcNum(o["bytes"])
}

// tcPackets is the same for packets.
func tcPackets(o map[string]any) int64 {
	if st, ok := o["stats"].(map[string]any); ok {
		return tcNum(st["packets"])
	}
	return tcNum(o["packets"])
}

// A link made, and a link made again, by the same commit as the shaping on it. The commit plans
// the qdiscs onto the link the links subsystem is about to make (recon.Cascader), rather than
// finding them missing at Verify and reverting: a /queue/interface row on egress and a shaper on
// ingress, read from tc, with pings on both families across the VLAN. The link's ifindex changing
// is the control that it was made again, so the second half isn't the first one twice.
func TestQoSOnALinkTheCommitMakes(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "p0", peer, "q0")
	b.Start()
	// The peer has one tag at a time: with both up and the same prefixes on each, its routes would
	// send everything out the first, whatever tag the box had.
	peerVLAN := func(id string) {
		peer.IP("link", "add", "link", "q0", "name", "q0."+id, "type", "vlan", "id", id)
		peer.IP("link", "set", "q0."+id, "up")
		peer.IP("addr", "add", "198.51.100.2/24", "dev", "q0."+id)
		peer.IP("addr", "add", "2001:db8:53::2/64", "dev", "q0."+id, "nodad")
	}
	peerVLAN("7")
	shaped := func(what string) {
		t.Helper()
		q := rootQdisc(t, b.NS, "v7")
		if q == nil || q["handle"] != "f1:" || q["kind"] != "fq_codel" || tcNum(opts(q)["limit"]) != 1234 {
			t.Errorf("%s: v7's root is %v", what, q)
		}
		if q := rootQdisc(t, b.NS, "ifb-v7"); q == nil || q["handle"] != "f1:" || q["kind"] != "cake" {
			t.Errorf("%s: ifb-v7's root is %v", what, q)
		}
		if f, _ := json.Marshal(tcJSON(t, b.NS, "filter", "show", "dev", "v7", "ingress")); !strings.Contains(string(f), "ifb-v7") {
			t.Errorf("%s: v7's ingress filters: %s", what, f)
		}
		for _, a := range []string{"198.51.100.1", "2001:db8:53::1"} {
			eventually(t, 10*time.Second, what+": ping "+a, func() bool {
				_, err := peer.Try("ping", "-c", "1", "-W", "1", a)
				return err == nil
			})
		}
	}
	x := b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "p0"})
	vl := x.Add("/interface/vlan", obj{"name": "v7", "vlan-id": 7, "parent": "p0"})
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "v7"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:53::1/64", "interface": "v7"})
	x.Add("/queue/interface", obj{"interface": "v7", "type": "fq_codel", "multiqueue": false, "limit": 1234})
	x.Add("/queue/shaper", obj{"interface": "v7", "direction": "ingress", "bandwidth": "50M"})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("a VLAN with shaping, in one commit: %s\n%s", r.Status, r)
	}
	shaped("made")
	idx := b.NS.LinkJSON("v7")["ifindex"]

	// The tag can't change in place, so the VLAN is made again, without its qdiscs and filter.
	y := b.Begin()
	y.Set("/interface/vlan", vl, obj{"vlan-id": 8})
	if r := y.commitAcked(); r.Status != "applied" {
		t.Fatalf("the VLAN's tag changed under its shaping: %s\n%s", r.Status, r)
	}
	if now := b.NS.LinkJSON("v7")["ifindex"]; now == idx {
		t.Fatalf("v7 kept ifindex %v, so it wasn't made again and this proves nothing", now)
	}
	peer.IP("link", "del", "q0.7")
	peerVLAN("8")
	shaped("made again")
}
