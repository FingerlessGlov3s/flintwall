package qos

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	q "flintwall.org/flintwall/internal/schema/qos"
)

// classRow reads a class row of /queue/htb with its defaults, as an effective row does.
type classRow struct{ r schema.Row }

func (c classRow) Get(n string) schema.Value { return q.Get(&q.HTB, c.r, n) }

func mkClass(t *testing.T, set map[string]any) classRow {
	t.Helper()
	r := schema.NewRow("01J00000000000000000000001", "")
	base := map[string]any{"kind": "class", "name": "c1", "parent": "root", "rate": "5M", "leaf-qdisc": "cake"}
	for k, v := range set {
		base[k] = v
	}
	for k, v := range base {
		f := q.HTB.Field(k)
		if f == nil {
			t.Fatalf("no field %s", k)
		}
		nv, err := f.Type.Normalize(v)
		if err != nil {
			t.Fatalf("%s=%v: %v", k, v, err)
		}
		r = r.With(k, nv)
	}
	return classRow{r}
}

// The expected options come from tc-cake(8) and pkt_sched.h, written out by hand, not from the code
// under test: the defaults are CAKE's own (triple-isolate, diffserv3, nonat, split-gso, 100ms), a
// leaf has no rate, and the class's own overhead is HTB's, not CAKE's.
func TestLeafCakeOptions(t *testing.T) {
	want := func(extra Opts, drop ...string) Opts {
		o := Opts{"base_rate": 0, "autorate": 0, "rtt": 100000, "target": 5000, "flow_mode": 7, "nat": 0, "wash": 0, "split_gso": 1,
			"ack_filter": 0, "ingress": 0, "diffserv": 0, "overhead": 0, "raw": 1, "atm": 0, "mpu": 0, "fwmark": 0, "memory": 0}
		for k, v := range extra {
			o[k] = v
		}
		return o
	}
	cases := []struct {
		name string
		set  map[string]any
		dir  string
		want Opts
	}{
		{"defaults, egress root", nil, "egress", want(nil)},
		{"defaults, ingress root follows the direction", nil, "ingress", want(Opts{"ingress": 1})},
		{"ingress-mode no overrides an ingress root", m{"cake-ingress-mode": false}, "ingress", want(nil)},
		{"ingress-mode yes overrides an egress root", m{"cake-ingress-mode": true}, "egress", want(Opts{"ingress": 1})},
		{"per-host fairness behind NAT", m{"cake-flow-mode": "dual-srchost", "cake-nat": true, "cake-ack-filter": "aggressive", "cake-wash": true, "cake-split-gso": false},
			"egress", want(Opts{"flow_mode": 5, "nat": 1, "ack_filter": 2, "wash": 1, "split_gso": 0})},
		{"diffserv4 and a tin mark", m{"cake-diffserv": "diffserv4", "cake-fwmark": "tin-mark"}, "egress", want(Opts{"diffserv": 1, "fwmark": 0x00f00000})},
		{"a mask", m{"cake-fwmark": "0x0000ff00"}, "egress", want(Opts{"fwmark": 0xff00})},
		{"rtt and target", m{"cake-rtt": "satellite", "cake-target": "20ms"}, "egress", want(Opts{"rtt": 1000000, "target": 20000})},
		{"target follows rtt", m{"cake-rtt": "lan"}, "egress", want(Opts{"rtt": 1000, "target": 50})},
		{"a PPPoE-over-PTM scheme", m{"cake-overhead-scheme": "pppoe-ptm"}, "egress", want(Opts{"overhead": 30, "raw": 0, "atm": 2})},
		{"overhead replaces the scheme's, with a VLAN tag", m{"cake-overhead-scheme": "ethernet", "cake-overhead": 20, "cake-ether-vlan": 1}, "egress",
			want(Opts{"overhead": 24, "raw": 0, "mpu": 84})},
		{"mpu and atm over none", m{"cake-mpu": 64, "cake-atm": "atm", "cake-overhead": 10}, "egress", want(Opts{"overhead": 10, "raw": 0, "mpu": 64, "atm": 1})},
		{"raw", m{"cake-overhead-scheme": "raw"}, "egress", want(nil)},
		{"memlimit", m{"cake-memlimit": 1 << 20}, "egress", want(Opts{"memory": 1 << 20})},
		// The class's own overhead and mpu are for HTB's rate. They must not reach CAKE.
		{"the class's HTB overhead is not CAKE's", m{"overhead": 40, "mpu": 100, "linklayer": "atm"}, "egress", want(nil)},
	}
	for _, c := range cases {
		qd := leafQdisc(mkClass(t, c.set), c.dir)
		if qd.Kind != "cake" {
			t.Fatalf("%s: kind %s", c.name, qd.Kind)
		}
		for k, w := range c.want {
			if g, ok := qd.Opts[k]; !ok || g != w {
				t.Errorf("%s: %s = %d (set %v), want %d", c.name, k, g, ok, w)
			}
		}
		for k := range qd.Opts {
			if _, ok := c.want[k]; !ok {
				t.Errorf("%s: unexpected option %s", c.name, k)
			}
		}
	}
	// The control: a leaf that isn't CAKE ignores the cake- settings and has no CAKE options.
	if qd := leafQdisc(mkClass(t, m{"leaf-qdisc": "sfq", "cake-nat": true}), "egress"); qd.Kind != "sfq" || len(qd.Opts) != 0 {
		t.Errorf("sfq leaf: %v", qd)
	}
}

type m = map[string]any

// A CAKE leaf already in the kernel as wanted is left alone, and a changed cake- setting is a live
// update of the leaf, not a new qdisc.
func TestLeafCakePlan(t *testing.T) {
	leaf := leafQdisc(mkClass(t, m{"cake-flow-mode": "dual-srchost", "cake-nat": true}), "egress")
	tr := &Tree{Dev: "eth1", Root: Qdisc{Kind: "htb", Opts: Opts{"r2q": 10, "default": 0}}, Classes: []Class{
		{Minor: 0x10, Parent: 2, Rate: 400000, Ceil: 400000, Name: "a", Leaf: leaf}}}
	h := have(tr, 1)
	if ops := Plan(desired(tr), actual(h)); len(ops) != 0 {
		t.Fatalf("matching leaf was planned over: %s", opKinds(ops))
	}
	if got := Check(tr, h, nil); len(got) != 0 {
		t.Fatalf("matching leaf is drift: %v", got)
	}
	// The control: the kernel's leaf without dual-srchost is a change that says so.
	for i := range h.Qdiscs {
		if h.Qdiscs[i].Kind == "cake" {
			h.Qdiscs[i].Opts["flow_mode"] = 7
		}
	}
	ops := Plan(desired(tr), actual(h))
	if len(ops) != 1 || ops[0].Data.(step).Do != "leafchange" {
		t.Fatalf("flow-mode changed: %s", opKinds(ops))
	}
	if got := Check(tr, h, nil); len(got) != 1 {
		t.Fatalf("flow-mode drift: %v", got)
	}
}

// compile's words for a leaf: its settings, and no bandwidth, as it has none.
func TestLeafCakeWords(t *testing.T) {
	qd := leafQdisc(mkClass(t, m{"cake-flow-mode": "dual-srchost", "cake-nat": true, "cake-overhead": 18}), "egress")
	got := tcWords(*qd)
	for _, w := range []string{"cake unlimited", "dual-srchost", " nat ", "overhead 18"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q is missing %q", got, w)
		}
	}
	if strings.Contains(got, "bandwidth") {
		t.Errorf("a leaf has no bandwidth: %q", got)
	}
}
