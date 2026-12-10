package qos

import (
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// have is a device that already holds a tree exactly as it is wanted.
func have(t *Tree, queues int) *DevState {
	d := &DevState{Name: t.Dev, Index: 3, Up: true, TxQueues: queues}
	root, child := t.effective(queues)
	d.Qdiscs = append(d.Qdiscs, QdiscState{Kind: root.Kind, Handle: RootHandle, Parent: handleRoot, Opts: cp(root.Opts)})
	if child != nil {
		for i := 0; i < queues; i++ {
			d.Qdiscs = append(d.Qdiscs, QdiscState{Kind: child.Kind, Handle: uint32(0x2000+i) << 16, Parent: RootHandle | uint32(i+1), Opts: cp(child.Opts)})
		}
	}
	for _, c := range t.Classes {
		h := RootHandle | uint32(c.Minor)
		level := int64(0)
		if HasChild(t, c.Minor) {
			level = 1
		}
		o := classOpts(c)
		o["level"] = level
		parent := RootHandle | uint32(c.Parent)
		if c.Parent == 0 {
			parent = handleRoot // the kernel reports a class under the qdisc as a child of TC_H_ROOT
		}
		d.Classes = append(d.Classes, ClassState{Kind: "htb", Handle: h, Parent: parent, Opts: o})
		if c.Leaf != nil {
			d.Qdiscs = append(d.Qdiscs, QdiscState{Kind: c.Leaf.Kind, Handle: LeafHandle(c.Minor), Parent: h, Opts: cp(c.Leaf.Opts)})
		}
		for _, m := range c.Marks {
			d.Filters = append(d.Filters, FilterState{Kind: "fw", Prio: FwPrio, Handle: m, Mask: PacketMask, ClassID: h})
		}
	}
	return d
}

func HasChild(t *Tree, minor uint16) bool {
	for _, c := range t.Classes {
		if c.Parent == minor {
			return true
		}
	}
	return false
}

func cp(o Opts) Opts {
	out := Opts{}
	for k, v := range o {
		out[k] = v
	}
	return out
}

func fqc(limit int64) Qdisc {
	return Qdisc{Kind: "fq_codel", Opts: Opts{"limit": limit, "flows": 1024}}
}

func desired(ts ...*Tree) Desired {
	d := Desired{Trees: map[string]*Tree{}}
	for _, t := range ts {
		d.Trees[t.Dev] = t
	}
	return d
}

func actual(ds ...*DevState) *Actual {
	a := &Actual{Devs: map[string]*DevState{}}
	for _, d := range ds {
		a.Devs[d.Name] = d
	}
	return a
}

func opKinds(ops []recon.Op) string {
	var s []string
	for _, o := range ops {
		s = append(s, o.Kind+" "+o.Object)
	}
	return strings.Join(s, " | ")
}

func dos(ops []recon.Op) []string {
	var s []string
	for _, o := range ops {
		s = append(s, o.Data.(step).Do)
	}
	return s
}

func TestPlanUntouchedAndChange(t *testing.T) {
	tr := &Tree{Dev: "eth1", Root: fqc(1000)}
	if ops := Plan(desired(tr), actual(have(tr, 1))); len(ops) != 0 {
		t.Fatalf("a device already as wanted got ops: %s", opKinds(ops))
	}
	// The control: one option differs, and the plan is a change, which keeps the counters.
	got := have(&Tree{Dev: "eth1", Root: fqc(2000)}, 1)
	ops := Plan(desired(tr), actual(got))
	if len(ops) != 1 || ops[0].Data.(step).Do != "change" || ops[0].Kind != "update" {
		t.Fatalf("a changed limit should be one change: %s", opKinds(ops))
	}
}

func TestPlanReplaceNotChange(t *testing.T) {
	tr := &Tree{Dev: "eth1", Root: fqc(1000)}
	// A kind change recreates.
	other := &Tree{Dev: "eth1", Root: Qdisc{Kind: "pfifo", Opts: Opts{"limit": 1000}}}
	if ops := Plan(desired(tr), actual(have(other, 1))); len(ops) != 1 || ops[0].Data.(step).Do != "tree" || ops[0].Kind != "recreate" {
		t.Fatalf("a kind change: %s", opKinds(ops))
	}
	// So does a fixed option, which the kernel refuses to change.
	flows := &Tree{Dev: "eth1", Root: Qdisc{Kind: "fq_codel", Opts: Opts{"limit": 1000, "flows": 512}}}
	if ops := Plan(desired(tr), actual(have(flows, 1))); len(ops) != 1 || ops[0].Data.(step).Do != "tree" {
		t.Fatalf("a flows change: %s", opKinds(ops))
	}
	// The control: a root that isn't ours (another handle) is replaced even if the kind is right.
	foreign := have(tr, 1)
	foreign.Qdiscs[0].Handle = 0x8001 << 16
	if ops := Plan(desired(tr), actual(foreign)); len(ops) != 1 || ops[0].Kind != "recreate" {
		t.Fatalf("a foreign root: %s", opKinds(ops))
	}
}

func TestPlanMQ(t *testing.T) {
	child := fqc(1000)
	tr := &Tree{Dev: "eth1", Root: Qdisc{Kind: "mq"}, Child: &child}
	// With four queues: the mq root and a child on each.
	ops := Plan(desired(tr), actual(&DevState{Name: "eth1", Index: 3, Up: true, TxQueues: 4}))
	if len(ops) != 1 || ops[0].Data.(step).Do != "tree" {
		t.Fatalf("a bare device: %s", opKinds(ops))
	}
	if ops := Plan(desired(tr), actual(have(tr, 4))); len(ops) != 0 {
		t.Fatalf("four queues held as wanted: %s", opKinds(ops))
	}
	// One child differing is one change, on that queue alone.
	d := have(tr, 4)
	for i := range d.Qdiscs {
		if d.Qdiscs[i].Parent == RootHandle|3 {
			d.Qdiscs[i].Opts["limit"] = 5
		}
	}
	ops = Plan(desired(tr), actual(d))
	if len(ops) != 1 || ops[0].Data.(step).Do != "childchange" || ops[0].Data.(step).Parent != RootHandle|3 {
		t.Fatalf("one queue's limit: %s", opKinds(ops))
	}
	// A single-queue device gets the child qdisc as its root, with no mq.
	one := have(tr, 1)
	if one.Qdiscs[0].Kind != "fq_codel" || len(one.Qdiscs) != 1 {
		t.Fatalf("one queue should hold the child alone: %+v", one.Qdiscs)
	}
	if ops := Plan(desired(tr), actual(one)); len(ops) != 0 {
		t.Fatalf("one queue held as wanted: %s", opKinds(ops))
	}
}

func htbTree() *Tree {
	leaf := fqc(500)
	return &Tree{Dev: "eth1", Root: Qdisc{Kind: "htb", Opts: Opts{"default": 0x10, "r2q": 10}}, Classes: []Class{
		{Minor: 2, Parent: 0, Rate: 1000000, Ceil: 1000000, Name: "top"},
		{Minor: 0x10, Parent: 2, Rate: 400000, Ceil: 1000000, Name: "a", Leaf: &leaf, Marks: []uint32{1}},
		{Minor: 0x11, Parent: 2, Rate: 600000, Ceil: 1000000, Name: "b", Leaf: &leaf, Marks: []uint32{2}},
	}}
}

func TestPlanClasses(t *testing.T) {
	tr := htbTree()
	if ops := Plan(desired(tr), actual(have(tr, 1))); len(ops) != 0 {
		t.Fatalf("classes held as wanted: %s", opKinds(ops))
	}
	// From nothing under the root: parents before children, and the filters last.
	bare := have(tr, 1)
	bare.Classes, bare.Filters = nil, nil
	bare.Qdiscs = bare.Qdiscs[:1]
	ops := Plan(desired(tr), actual(bare))
	want := []string{"class", "class", "class", "leaf", "leaf", "fw", "fw"}
	if got := dos(ops); !slices.Equal(got, []string{"class", "class", "leaf", "class", "leaf", "fw", "fw"}) && !slices.Equal(got, want) {
		t.Fatalf("order: %v", got)
	}
	if first := ops[0].Data.(step).Class.Minor; first != 2 {
		t.Fatalf("the parent has to be first, got %#x", first)
	}
	// One rate changed is one class update, and the leaf alone is untouched.
	d := have(tr, 1)
	d.Classes[1].Opts["rate"] = 1
	ops = Plan(desired(tr), actual(d))
	if len(ops) != 1 || ops[0].Kind != "update" || ops[0].Data.(step).Class.Minor != 0x10 {
		t.Fatalf("a changed rate: %s", opKinds(ops))
	}
	// A class dropped from the config: its filter goes first, then the class.
	less := htbTree()
	less.Classes = less.Classes[:2]
	less.Classes[1].Marks = []uint32{1}
	ops = Plan(desired(less), actual(have(tr, 1)))
	got := dos(ops)
	fw, cl := slices.Index(got, "delfw"), slices.Index(got, "delclass")
	if fw < 0 || cl < 0 || fw > cl {
		t.Fatalf("the filter has to go before its class: %v", got)
	}
	// Children are removed before their parent.
	gone := &Tree{Dev: "eth1", Root: tr.Root}
	ops = Plan(desired(gone), actual(have(tr, 1)))
	var removed []uint16
	for _, o := range ops {
		if s := o.Data.(step); s.Do == "delclass" {
			removed = append(removed, s.Minor)
		}
	}
	if len(removed) != 3 || removed[len(removed)-1] != 2 {
		t.Fatalf("removal order: %#x", removed)
	}
	// A filter sending a mark to the wrong class is replaced.
	d = have(tr, 1)
	d.Filters[0].ClassID = RootHandle | 0x11
	ops = Plan(desired(tr), actual(d))
	if got := dos(ops); !slices.Equal(got, []string{"delfw", "fw"}) {
		t.Fatalf("a wrong filter: %v", got)
	}
}

// QOS-1: a leaf's own classes, which the kernel's class dump lists beside the tree's (an fq_codel
// leaf has one for each flow it holds, 1010:2 under 1010:), are not the tree's. Each minor here is
// one of the tree's own, so a plan that took them for HTB classes would remove top, a or b. The
// control is a stray HTB class on f1:, which does go.
func TestPlanLeavesALeafsFlowClassesAlone(t *testing.T) {
	tr := htbTree()
	d := have(tr, 1)
	for _, c := range tr.Classes {
		if c.Leaf == nil {
			continue
		}
		leaf := LeafHandle(c.Minor)
		for _, m := range []uint32{2, 0x10, 0x11} {
			d.Classes = append(d.Classes, ClassState{Kind: c.Leaf.Kind, Handle: leaf | m, Parent: leaf})
		}
	}
	d.Classes = append(d.Classes, ClassState{Kind: "cake", Handle: LeafHandle(0x10) | 0x1, Parent: LeafHandle(0x10)})
	if ops := Plan(desired(tr), actual(d)); len(ops) != 0 {
		t.Fatalf("a leaf's flow classes were planned for: %s", opKinds(ops))
	}
	d.Classes = append(d.Classes, ClassState{Kind: "htb", Handle: RootHandle | 0x99, Parent: RootHandle | 2, Opts: Opts{"level": 0}})
	ops := Plan(desired(tr), actual(d))
	if len(ops) != 1 || ops[0].Data.(step).Do != "delclass" || ops[0].Data.(step).Minor != 0x99 {
		t.Fatalf("the control, a stray class f1:99: %s", opKinds(ops))
	}
}

func TestPlanRemovalAndWaiting(t *testing.T) {
	tr := &Tree{Dev: "eth1", Root: fqc(1000)}
	// No row for a device whose root is ours: it goes back to the default.
	ops := Plan(desired(), actual(have(tr, 1)))
	if len(ops) != 1 || ops[0].Data.(step).Do != "unroot" || !ops[0].Remove {
		t.Fatalf("an unwanted root of ours: %s", opKinds(ops))
	}
	// The control: a root that isn't ours is never taken away.
	foreign := have(tr, 1)
	foreign.Qdiscs[0].Handle = 0x8001 << 16
	if ops := Plan(desired(), actual(foreign)); len(ops) != 0 {
		t.Fatalf("a foreign root was touched: %s", opKinds(ops))
	}
	// A row for an interface that isn't there yet plans nothing, and a full apply plans it.
	if ops := Plan(desired(tr), actual()); len(ops) != 0 {
		t.Fatalf("waiting for the interface: %s", opKinds(ops))
	}
	if ops := Plan(desired(tr), nil); len(ops) != 1 || ops[0].Kind != "create" {
		t.Fatalf("full apply: %s", opKinds(ops))
	}
	// The interface coming back with a bare root is planned again.
	if ops := Plan(desired(tr), actual(&DevState{Name: "eth1", Index: 9, Up: true, TxQueues: 1})); len(ops) != 1 {
		t.Fatalf("a device back with nothing: %s", opKinds(ops))
	}
}

func TestPlanIngress(t *testing.T) {
	tr := &Tree{Dev: "ifb-eth1", Root: fqc(1000), IFB: true, Iface: "eth1"}
	d := desired(tr)
	d.IFBs = map[string]string{"ifb-eth1": "eth1"}
	d.Redirects = map[string]string{"eth1": "ifb-eth1"}
	eth := &DevState{Name: "eth1", Index: 2, Up: true, TxQueues: 1}
	// Nothing there: the IFB is made first, then its qdisc, then the redirect.
	ops := Plan(d, actual(eth))
	if got := dos(ops); !slices.Equal(got, []string{"ifb", "tree", "redirect"}) {
		t.Fatalf("ingress from nothing: %v", got)
	}
	// All there: nothing.
	ifb := have(tr, 1)
	ifb.Kind, ifb.Alias, ifb.Index = "ifb", IFBAlias+"eth1", 7
	eth.Clsact = true
	eth.Filters = []FilterState{{Kind: "matchall", Prio: RedirectPrio, Redirect: 7}}
	if ops := Plan(d, actual(eth, ifb)); len(ops) != 0 {
		t.Fatalf("ingress held as wanted: %s", opKinds(ops))
	}
	// The IFB recreated with another index leaves a stale redirect, which is made again.
	ifb.Index = 8
	if ops := Plan(d, actual(eth, ifb)); len(ops) != 1 || ops[0].Data.(step).Do != "redirect" {
		t.Fatalf("a stale redirect: %s", opKinds(ops))
	}
}

// A PPP session's interface that came up between a commit's apply and its check has its kernel
// default, not the shaper: that's reported, and the session's own reconcile puts it on, but it
// mustn't revert the commit, which it did on the lab's PPPoE runs (scaling round 2, part C). The
// control: the same interface not a session's, and a session's tree that's right, which is no drift.
func TestASessionsLateShaperDoesntRevert(t *testing.T) {
	tr := &Tree{Dev: "ppp0", Root: fqc(1000)}
	bare := &DevState{Name: "ppp0", Index: 7, Up: true, TxQueues: 1, Qdiscs: []QdiscState{{Kind: "noqueue", Handle: 0, Parent: handleRoot}}}
	d := desired(tr)
	d.Sessions = map[string]bool{"ppp0": true}
	got := Drifts(d, actual(bare))
	if len(got) == 0 {
		t.Fatal("a session's interface without its shaper wasn't reported at all")
	}
	for _, x := range got {
		if x.MustHold {
			t.Errorf("a session's late shaper reverts the commit: %+v", x)
		}
	}
	other := desired(&Tree{Dev: "ppp0", Root: fqc(1000)})
	held := false
	for _, x := range Drifts(other, actual(bare)) {
		held = held || x.MustHold
	}
	if !held {
		t.Error("control: the same drift on an interface that isn't a session's must still revert")
	}
	right := have(tr, 1)
	right.Name = "ppp0"
	if x := Drifts(d, actual(right)); len(x) != 0 {
		t.Errorf("control: a session's tree that's right is drift: %+v", x)
	}
}

// Verify says what Plan would remove. A class or an fw filter in the kernel that the config
// doesn't have is drift, so a hand-added one is shown before the next pass removes it. Each case
// pairs Check with Plan, and a clean tree and a leaf's own flow classes are the controls.
func TestCheckReportsWhatPlanWouldRemove(t *testing.T) {
	tr := htbTree()
	cases := []struct {
		name  string
		edit  func(d *DevState)
		drift bool
	}{
		{"as wanted", func(d *DevState) {}, false},
		{"a leaf's flow class is not the tree's", func(d *DevState) {
			d.Classes = append(d.Classes, ClassState{Kind: "fq_codel", Handle: LeafHandle(0x10) | 0x2, Parent: LeafHandle(0x10)})
		}, false},
		{"a stray class", func(d *DevState) {
			d.Classes = append(d.Classes, ClassState{Kind: "htb", Handle: RootHandle | 0x99, Parent: RootHandle | 2, Opts: Opts{"level": 0}})
		}, true},
		{"a filter for a mark no class has", func(d *DevState) {
			d.Filters = append(d.Filters, FilterState{Kind: "fw", Prio: 0xc8f1, Handle: 9, Mask: PacketMask, ClassID: RootHandle | 0x10})
		}, true},
		{"a class under another parent", func(d *DevState) {
			d.Classes[2].Parent = RootHandle | 0x10
		}, true},
	}
	for _, c := range cases {
		d := have(tr, 1)
		c.edit(d)
		got := Check(tr, d, nil)
		planned := Plan(desired(tr), actual(d))
		if (len(got) > 0) != c.drift {
			t.Errorf("%s: Check says %q, wanted drift=%v", c.name, got, c.drift)
		}
		if (len(planned) > 0) != c.drift {
			t.Errorf("%s: Plan says %s, wanted drift=%v", c.name, opKinds(planned), c.drift)
		}
	}
}
