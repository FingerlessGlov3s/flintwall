package qos

import (
	"slices"
	"testing"
)

func cake(rate int64, autorate int64) Qdisc {
	return Qdisc{Kind: "cake", Opts: Opts{"base_rate": rate, "autorate": autorate, "rtt": 100000, "target": 5000, "diffserv": 0}}
}

// With autorate-ingress, CAKE moves its own rate: the kernel's estimate is neither a change to make
// nor drift, until a new bandwidth is asked for.
func TestPlanAutorate(t *testing.T) {
	tr := &Tree{Dev: "ifb-eth1", Root: cake(1250000, 1)}
	moved := have(tr, 1)
	moved.Qdiscs[0].Opts["base_rate"] = 987654
	a := actual(moved)
	a.Written = map[string]Opts{wkey("ifb-eth1", handleRoot): cp(tr.Root.Opts)}
	if ops := Plan(desired(tr), a); len(ops) != 0 {
		t.Fatalf("CAKE's own estimate was planned over: %s", opKinds(ops))
	}
	if got := Check(tr, moved, a.Written); len(got) != 0 {
		t.Fatalf("CAKE's own estimate is drift: %v", got)
	}
	// After a restart nothing was written yet, and the kernel's estimate still stands.
	if ops := Plan(desired(tr), actual(moved)); len(ops) != 0 {
		t.Fatalf("after a restart: %s", opKinds(ops))
	}
	// A change of another option leaves the estimate alone: base_rate isn't sent.
	washed := &Tree{Dev: "ifb-eth1", Root: cake(1250000, 1)}
	washed.Root.Opts["wash"] = 1
	ops := Plan(desired(washed), a)
	if len(ops) != 1 || ops[0].Data.(step).Do != "change" {
		t.Fatalf("wash on: %s", opKinds(ops))
	}
	if _, sent := ops[0].Data.(step).Qdisc.Opts["base_rate"]; sent {
		t.Fatalf("a change of wash resets the estimate: %v", ops[0].Data.(step).Qdisc)
	}
	// The control: a new bandwidth is a change that sends it.
	faster := &Tree{Dev: "ifb-eth1", Root: cake(2500000, 1)}
	ops = Plan(desired(faster), a)
	if len(ops) != 1 || ops[0].Data.(step).Qdisc.Opts["base_rate"] != 2500000 {
		t.Fatalf("a new bandwidth: %s", opKinds(ops))
	}
	// And without autorate a moved rate is a change, as it would be drift.
	fixed := &Tree{Dev: "ifb-eth1", Root: cake(1250000, 0)}
	still := have(fixed, 1)
	still.Qdiscs[0].Opts["base_rate"] = 987654
	if ops := Plan(desired(fixed), actual(still)); len(ops) != 1 {
		t.Fatalf("a rate that moved with no autorate: %s", opKinds(ops))
	}
	if got := Check(fixed, still, nil); len(got) != 1 {
		t.Fatalf("a rate that moved with no autorate isn't drift: %v", got)
	}
}

// An option this core set and no longer wants can't be changed back to the kernel's default, so
// the qdisc is made again; one it never set is left as the kernel has it.
func TestPlanUnsetOption(t *testing.T) {
	was := &Tree{Dev: "eth1", Root: Qdisc{Kind: "fq_codel", Opts: Opts{"limit": 2000, "target": 7000}}}
	now := &Tree{Dev: "eth1", Root: Qdisc{Kind: "fq_codel", Opts: Opts{"limit": 2000}}}
	a := actual(have(was, 1))
	a.Written = map[string]Opts{wkey("eth1", handleRoot): cp(was.Root.Opts)}
	if ops := Plan(desired(now), a); len(ops) != 1 || ops[0].Data.(step).Do != "tree" {
		t.Fatalf("target unset: %s", opKinds(ops))
	}
	// The control: with nothing written (after a restart), the same kernel is left alone.
	if ops := Plan(desired(now), actual(have(was, 1))); len(ops) != 0 {
		t.Fatalf("with nothing written: %s", opKinds(ops))
	}
	// The same for an mq child and an HTB leaf.
	child := Qdisc{Kind: "fq_codel", Opts: Opts{"limit": 2000}}
	mq := &Tree{Dev: "eth1", Root: Qdisc{Kind: "mq"}, Child: &child}
	a = actual(have(mq, 2))
	a.Written = map[string]Opts{wkey("eth1", RootHandle|2): {"limit": 2000, "ecn": 0}}
	if ops := Plan(desired(mq), a); len(ops) != 1 || ops[0].Data.(step).Do != "child" || ops[0].Data.(step).Parent != RootHandle|2 {
		t.Fatalf("a child's option unset: %s", opKinds(ops))
	}
	tr := htbTree()
	a = actual(have(tr, 1))
	a.Written = map[string]Opts{wkey("eth1", RootHandle|0x10): {"limit": 500, "flows": 1024, "ce_threshold": 3000}}
	if ops := Plan(desired(tr), a); len(ops) != 1 || ops[0].Data.(step).Do != "leaf" {
		t.Fatalf("a leaf's option unset: %s", opKinds(ops))
	}
}

// The default qdisc goes on the config's interfaces whose root is the kernel's own, not on one of
// ours, an IFB, or a root somebody else put there, and the sysctl is written before any root of
// ours is taken away, so that interface gets the new default too.
func TestPlanDefaultQdisc(t *testing.T) {
	kernel := &DevState{Name: "eth1", Index: 2, TxQueues: 1, Qdiscs: []QdiscState{{Kind: "fq_codel", Handle: 0, Parent: handleRoot}}}
	bare := &DevState{Name: "eth2", Index: 3, TxQueues: 1}
	foreign := &DevState{Name: "eth3", Index: 4, TxQueues: 1, Qdiscs: []QdiscState{{Kind: "sfq", Handle: 0x8001 << 16, Parent: handleRoot}}}
	ours := have(&Tree{Dev: "eth4", Root: fqc(1000)}, 1)
	ifb := &DevState{Name: "ifb-eth1", Kind: "ifb", Index: 6, TxQueues: 1}
	d := Desired{Trees: map[string]*Tree{}, Default: "fq", Reset: []string{"eth1", "eth2", "eth3", "eth4", "ifb-eth1"}}
	a := actual(kernel, bare, foreign, ours, ifb)
	a.Default, a.DefaultOK = "fq_codel", true
	ops := Plan(d, a)
	var def *step
	for i := range ops {
		if s := ops[i].Data.(step); s.Do == "default" {
			def = &s
		}
	}
	if def == nil || !slices.Equal(def.Reset, []string{"eth1", "eth2"}) {
		t.Fatalf("default: %+v from %s", def, opKinds(ops))
	}
	if !slices.Contains(dos(ops), "unroot") || slices.Index(order, "default") > slices.Index(order, "unroot") {
		t.Fatalf("eth4's root of ours should go, after the sysctl is written: %v", dos(ops))
	}
	// The control: the sysctl already right plans nothing, and a namespace without it nothing.
	a.Default = "fq"
	if slices.Contains(dos(Plan(d, a)), "default") {
		t.Fatal("a right sysctl was planned")
	}
	a.Default, a.DefaultOK = "fq_codel", false
	if slices.Contains(dos(Plan(d, a)), "default") {
		t.Fatal("a namespace with no sysctl was planned")
	}
}

// A link the same pass recreates or makes has none of its qdiscs, so they're planned rather than
// found missing afterwards; a link that only comes up keeps what was read.
func TestWithout(t *testing.T) {
	s := New(Options{})
	tr := &Tree{Dev: "vlan10", Root: fqc(1000)}
	a := actual(have(tr, 1))
	if ops := s.Plan(desired(tr), a); len(ops) != 0 {
		t.Fatalf("held as wanted: %s", opKinds(ops))
	}
	recreated := s.Without(a, []string{"iface:vlan10", "new:vlan10"})
	if ops := s.Plan(desired(tr), recreated); len(ops) != 1 || ops[0].Data.(step).Do != "tree" {
		t.Fatalf("a recreated link: %s", opKinds(ops))
	}
	if a.Devs["vlan10"].Fresh || len(a.Devs["vlan10"].Qdiscs) == 0 {
		t.Fatal("Without changed what it was given")
	}
	// The control: a link that only comes up has its qdisc still.
	if ops := s.Plan(desired(tr), s.Without(a, []string{"new:vlan10"})); len(ops) != 0 {
		t.Fatalf("a link coming up: %s", opKinds(ops))
	}
	// A new link with an ingress row and queue settings: everything is planned on it.
	in := &Tree{Dev: "ifb-vlan20", Root: fqc(1000), IFB: true, Iface: "vlan20"}
	d := desired(in)
	d.IFBs = map[string]string{"ifb-vlan20": "vlan20"}
	d.Redirects = map[string]string{"vlan20": "ifb-vlan20"}
	d.Knobs = map[string]Knobs{"vlan20": {TxQLen: 500, BQLMax: BQLMaxDefault, BQLMin: BQLMinDefault, BQLHold: BQLHoldDefault}}
	got := dos(s.Plan(d, s.Without(actual(), []string{"new:vlan20"})))
	for _, w := range []string{"ifb", "tree", "redirect", "knobs"} {
		if !slices.Contains(got, w) {
			t.Fatalf("a new link with an ingress row: %v, no %s", got, w)
		}
	}
	// A removed link is waiting: nothing on it, and nothing taken off it.
	if ops := s.Plan(desired(tr), s.Without(a, []string{"iface:vlan10"})); len(ops) != 0 {
		t.Fatalf("a removed link: %s", opKinds(ops))
	}
}

// A-4437: a link renamed in the same pass keeps its qdiscs under the new name, so nothing is made
// again. Control: the same link planned as a new one has its tree written, which is the flap the
// rename must not cause.
func TestWithoutFollowsARename(t *testing.T) {
	s := New(Options{})
	want := &Tree{Dev: "e-lan", Root: fqc(1000)}
	a := actual(have(&Tree{Dev: "eth0", Root: fqc(1000)}, 1))
	if ops := s.Plan(desired(want), s.Without(a, []string{"rename:eth0>e-lan"})); len(ops) != 0 {
		t.Fatalf("a renamed link: %s", opKinds(ops))
	}
	if a.Devs["eth0"] == nil || a.Devs["e-lan"] != nil {
		t.Fatal("Without changed what it was given")
	}
	if got := dos(s.Plan(desired(want), s.Without(a, []string{"new:e-lan"}))); !slices.Contains(got, "tree") {
		t.Fatalf("control, as a new link: %v", got)
	}
}

// A class that moves to another parent is deleted and made again, and a filter bound to it goes
// first and comes back, as the kernel won't delete a class a filter uses.
func TestPlanClassMoves(t *testing.T) {
	tr := htbTree()
	moved := htbTree()
	moved.Classes[1].Parent = 0 // a, with mark 1, from under top to under the qdisc
	got := dos(Plan(desired(moved), actual(have(tr, 1))))
	fw, cl := slices.Index(got, "delfw"), slices.Index(got, "delclass")
	if fw < 0 || cl < 0 || fw > cl || !slices.Contains(got, "fw") || !slices.Contains(got, "class") || !slices.Contains(got, "leaf") {
		t.Fatalf("a class moved: %v", got)
	}
	// The control: unmoved, nothing.
	if got := dos(Plan(desired(tr), actual(have(tr, 1)))); len(got) != 0 {
		t.Fatalf("unmoved: %v", got)
	}
}

// prio and quantum are a leaf's: an inner class's, which the kernel keeps from when it was a leaf,
// aren't compared, and a leaf's are.
func TestPlanInnerClassPrio(t *testing.T) {
	tr := htbTree()
	d := have(tr, 1)
	d.Classes[0].Opts["prio"] = 5 // top, which has classes under it
	if ops := Plan(desired(tr), actual(d)); len(ops) != 0 {
		t.Fatalf("an inner class's old prio: %s", opKinds(ops))
	}
	d.Classes[1].Opts["prio"] = 5 // a, a leaf: the control
	if ops := Plan(desired(tr), actual(d)); len(ops) != 1 || ops[0].Data.(step).Class.Minor != 0x10 {
		t.Fatalf("a leaf's prio: %s", opKinds(ops))
	}
}

// Byte queue limits: auto is the kernel's own default, which a limit set before goes back to; a
// device with none, such as a veth, is fine at the default and wrong at anything else.
func TestKnobDefaults(t *testing.T) {
	k := Knobs{TxQLen: -1, BQLMax: BQLMaxDefault, BQLMin: BQLMinDefault, BQLHold: BQLHoldDefault}
	set := &DevState{Name: "eth1", BQL: []BQL{{LimitMax: 100000, LimitMin: 0, HoldTime: 1000}}}
	if got := knobDiff(k, set); len(got) != 1 {
		t.Fatalf("a limit left from before: %v", got)
	}
	none := &DevState{Name: "veth0", BQL: []BQL{{LimitMax: -1, LimitMin: -1, HoldTime: -1}}}
	if got := knobDiff(k, none); len(got) != 0 {
		t.Fatalf("a veth at the defaults: %v", got)
	}
	k.BQLMax = 100000
	if got := knobDiff(k, none); len(got) != 1 {
		t.Fatalf("a veth asked for a limit: %v", got)
	}
	if got := knobDiff(k, set); len(got) != 0 {
		t.Fatalf("a limit as wanted: %v", got)
	}
}
