package qos

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// Actual is the kernel's queueing, every device of the namespace.
type Actual struct {
	Devs map[string]*DevState
	// Default is net.core.default_qdisc, and DefaultOK says this namespace has it.
	Default   string
	DefaultOK bool
	// Written is the options this core last sent each qdisc, by wkey, since it started. The kernel
	// reports every option, set or not, so this is how an option that's no longer wanted is told
	// from the kernel's default, and CAKE's own estimate under autorate-ingress from a new
	// bandwidth. Empty after a restart, when what the kernel has is taken as it is.
	Written map[string]Opts
}

// wkey names one qdisc for Written: its device and its parent.
func wkey(dev string, parent uint32) string { return dev + " " + HandleString(parent) }

// unset says an option this core last wrote is no longer wanted. A change can't take an option
// back to its default, so only a new qdisc does.
func unset(want, wrote Opts) bool {
	for k := range wrote {
		if _, ok := want[k]; !ok {
			return true
		}
	}
	return false
}

// settled is what a root's options should read. With autorate-ingress, CAKE moves its own rate as
// it estimates the line, so the kernel's rate is right and is left out, of the comparison and of
// any change, unless a new bandwidth has been asked for since this core last wrote one.
func settled(want Qdisc, have *QdiscState, wrote Opts) Qdisc {
	if want.Kind != "cake" || want.Opts["autorate"] != 1 || have == nil || have.Kind != "cake" || have.Opts["autorate"] != 1 {
		return want
	}
	if b, ok := wrote["base_rate"]; ok && b != want.Opts["base_rate"] {
		return want
	}
	o := maps.Clone(want.Opts)
	delete(o, "base_rate")
	return Qdisc{Kind: want.Kind, Opts: o}
}

// IFBAlias marks an IFB as this subsystem's, and names the interface it serves.
const IFBAlias = "flintwall-qos ingress of "

// step is one op's payload.
type step struct {
	Do     string // ifb, tree, change, child, childchange, class, delclass, leaf, leafchange, fw, delfw, redirect, unredirect, unroot, delifb, knobs, default
	Dev    string
	Tree   *Tree
	Qdisc  Qdisc
	Parent uint32
	Handle uint32
	Class  Class
	Minor  uint16
	Mark   uint32
	IFB    string
	Knobs  Knobs
	Reset  []string
	// Rows are the rows a redirect serves, for counting how often it's put back.
	Rows []string
}

// fixed are the options a kind takes only when it's made: a change replaces the qdisc.
var fixed = map[string][]string{
	"fq_codel": {"flows"}, "fq_pie": {"flows"}, "fq": {"buckets_log"}, "sfq": {"divisor"},
	"htb": {"r2q", "default", "direct_qlen", "offload"},
}

// closeEnough compares one option, allowing for how the kernel keeps it: CoDel's times in units of
// 1024 ns, PIE's and fq's in jiffies, and HTB's bursts as time at the rate.
func closeEnough(kind, key string, want, got int64) bool {
	if want == got {
		return true
	}
	switch {
	case (kind == "fq_codel" || kind == "codel") && (key == "target" || key == "interval" || key == "ce_threshold"):
		w := ((want * 1000) >> 10 << 10) / 1000
		return got >= w-1 && got <= w+1
	case (kind == "pie" || kind == "fq_pie") && key == "tupdate", kind == "fq" && key == "refill_delay":
		return abs64(got-want) <= 10000
	case kind == "class" && (key == "burst" || key == "cburst"):
		return abs64(got-want) <= max(want/50, 64)
	}
	return false
}

func abs64(n int64) int64 {
	if n < 0 {
		return -n
	}
	return n
}

// diff lists the options the kernel doesn't have as wanted.
func diff(kind string, want, got Opts) []string {
	var out []string
	for _, k := range slices.Sorted(maps.Keys(want)) {
		g, ok := got[k]
		if !ok || !closeEnough(kind, k, want[k], g) {
			out = append(out, fmt.Sprintf("%s %d, the kernel has %s", k, want[k], gotStr(g, ok)))
		}
	}
	return out
}

func gotStr(v int64, ok bool) string {
	if !ok {
		return "none"
	}
	return fmt.Sprint(v)
}

func fixedDiffers(kind string, want, got Opts) bool {
	for _, k := range fixed[kind] {
		if w, ok := want[k]; ok && w != got[k] {
			return true
		}
	}
	return false
}

// effective is a tree's root for a device with n transmit queues: mq only where there's more than one.
func (t *Tree) effective(n int) (root Qdisc, child *Qdisc) {
	if t.Root.Kind == "mq" && t.Child != nil {
		if n <= 1 {
			return *t.Child, nil
		}
		return t.Root, t.Child
	}
	return t.Root, nil
}

// classOpts is what a class should read. prio and quantum are a leaf's: (code) htb_change_class
// sets them only on a class with nothing under it, so an inner class keeps what it had when it was
// a leaf, and they aren't compared (E-QOS-21 refuses them on one).
func classOpts(c Class) Opts {
	o := Opts{"rate": int64(c.Rate), "ceil": int64(c.Ceil), "overhead": int64(c.Overhead), "mpu": int64(c.MPU),
		"linklayer": int64(c.Linklayer), "burst": int64(c.Burst), "cburst": int64(c.CBurst)}
	if c.Leaf != nil {
		o["prio"] = int64(c.Prio)
		if c.Quantum > 0 {
			o["quantum"] = int64(c.Quantum)
		}
	}
	return o
}

// LeafHandle is the handle of a class's leaf qdisc.
func LeafHandle(minor uint16) uint32 { return uint32(leafBase+uint32(minor)) << 16 }

// Plan works out the ops. Pure. A nil actual plans everything, for the full apply.
func Plan(d Desired, a *Actual) []recon.Op {
	var ops []recon.Op
	full := a == nil
	if full {
		a = &Actual{Devs: map[string]*DevState{}}
	}
	add := func(kind, object, detail string, impact schema.Impact, s step) {
		ops = append(ops, recon.Op{Kind: kind, Object: object, Detail: detail, Impact: impact, Data: s, Remove: strings.HasPrefix(s.Do, "un") || strings.HasPrefix(s.Do, "del") && s.Do != "delclass" && s.Do != "delfw"})
	}
	for _, ifb := range slices.Sorted(maps.Keys(d.IFBs)) {
		dev := a.Devs[ifb]
		if dev == nil || dev.Alias != IFBAlias+d.IFBs[ifb] || !dev.Up {
			add("create", "ifb "+ifb, "for "+d.IFBs[ifb]+"'s ingress", schema.Live, step{Do: "ifb", Dev: ifb, IFB: d.IFBs[ifb]})
		}
	}
	for _, name := range slices.Sorted(maps.Keys(d.Trees)) {
		t := d.Trees[name]
		dev := a.Devs[name]
		if dev == nil && !(t.IFB || full) {
			continue // waiting for the interface
		}
		queues := 1
		if dev != nil && !dev.Fresh {
			queues = dev.TxQueues
		}
		root, child := t.effective(queues)
		if dev == nil || full || dev.Fresh {
			add("create", "qdisc on "+name, t.Root.String(), schema.Flap, step{Do: "tree", Dev: name, Tree: t})
			continue
		}
		have := dev.Root()
		wrote := a.Written[wkey(name, handleRoot)]
		if have == nil || have.Handle != RootHandle || have.Kind != root.Kind || fixedDiffers(root.Kind, root.Opts, have.Opts) || unset(root.Opts, wrote) {
			what := "none"
			if have != nil {
				what = have.Kind + " " + HandleString(have.Handle)
			}
			add("recreate", "qdisc on "+name, root.String()+", in place of "+what, schema.Flap, step{Do: "tree", Dev: name, Tree: t})
			continue
		}
		want := settled(root, have, wrote)
		if ds := diff(root.Kind, want.Opts, have.Opts); len(ds) > 0 {
			add("update", "qdisc on "+name, strings.Join(ds, "; "), schema.Live, step{Do: "change", Dev: name, Qdisc: want})
		}
		if child != nil {
			for i := 0; i < queues; i++ {
				p := RootHandle | uint32(i+1)
				c := dev.Child(p)
				obj := fmt.Sprintf("qdisc on %s queue %d", name, i+1)
				switch {
				case c == nil || c.Kind != child.Kind || fixedDiffers(child.Kind, child.Opts, c.Opts) || unset(child.Opts, a.Written[wkey(name, p)]):
					add("recreate", obj, child.String(), schema.Flap, step{Do: "child", Dev: name, Parent: p, Qdisc: *child})
				case len(diff(child.Kind, child.Opts, c.Opts)) > 0:
					add("update", obj, strings.Join(diff(child.Kind, child.Opts, c.Opts), "; "), schema.Live, step{Do: "childchange", Dev: name, Parent: p, Qdisc: *child, Handle: c.Handle})
				}
			}
		}
		if root.Kind == "htb" {
			ops = append(ops, planClasses(name, t, dev, a.Written)...)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(a.Devs)) {
		dev := a.Devs[name]
		if _, want := d.Trees[name]; !want && dev.Ours() {
			add("remove", "qdisc on "+name, dev.Root().Kind+", back to the kernel's default", schema.Flap, step{Do: "unroot", Dev: name})
		}
	}
	for _, ifn := range slices.Sorted(maps.Keys(d.Redirects)) {
		ifb := d.Redirects[ifn]
		dev := a.Devs[ifn]
		if dev == nil && !full {
			continue
		}
		target := 0
		if b := a.Devs[ifb]; b != nil {
			target = b.Index
		}
		if full || dev == nil || dev.Fresh || target == 0 || !redirectsTo(dev, target) {
			add("create", "redirect on "+ifn, "ingress to "+ifb, schema.Live, step{Do: "redirect", Dev: ifn, IFB: ifb, Rows: rowsOf(d, ifb)})
		}
	}
	for _, name := range slices.Sorted(maps.Keys(a.Devs)) {
		dev := a.Devs[name]
		if _, want := d.Redirects[name]; !want && hasRedirect(dev) {
			add("remove", "redirect on "+name, "", schema.Live, step{Do: "unredirect", Dev: name})
		}
		if strings.HasPrefix(dev.Alias, IFBAlias) && dev.Kind == "ifb" {
			if _, want := d.IFBs[name]; !want {
				add("remove", "ifb "+name, "", schema.Live, step{Do: "delifb", Dev: name})
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(d.Knobs)) {
		k := d.Knobs[name]
		dev := a.Devs[name]
		if dev == nil && !full {
			continue
		}
		if full || dev.Fresh || len(knobDiff(k, dev)) > 0 {
			detail := ""
			if dev != nil && !dev.Fresh {
				detail = strings.Join(knobDiff(k, dev), "; ")
			}
			add("update", "queue settings of "+name, detail, schema.Live, step{Do: "knobs", Dev: name, Knobs: k})
		}
	}
	if a.DefaultOK && d.Default != "" && a.Default != d.Default {
		// Only a device whose root is the kernel's own, handle 0:, takes the new default. Ours is
		// another row's, and any other handle is a root somebody put there (A-494).
		var reset []string
		for _, n := range d.Reset {
			if dev := a.Devs[n]; dev != nil && dev.Kind != "ifb" && (dev.Root() == nil || dev.Root().Handle == 0) {
				reset = append(reset, n)
			}
		}
		add("update", "net.core.default_qdisc", fmt.Sprintf("%s, in place of %s, and on %s", d.Default, a.Default, orNone(reset)), schema.Flap,
			step{Do: "default", Qdisc: Qdisc{Kind: d.Default}, Reset: reset})
	}
	return ops
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "no interface yet"
	}
	return strings.Join(s, ", ")
}

func redirectsTo(dev *DevState, idx int) bool {
	for _, f := range dev.Filters {
		if f.Kind == "matchall" && f.Redirect == idx {
			return true
		}
	}
	return false
}

func hasRedirect(dev *DevState) bool {
	for _, f := range dev.Filters {
		if f.Kind == "matchall" {
			return true
		}
	}
	return false
}

func knobDiff(k Knobs, dev *DevState) []string {
	var out []string
	if k.TxQLen >= 0 && int64(dev.TxQLen) != k.TxQLen {
		out = append(out, fmt.Sprintf("tx-queue-len %d, the kernel has %d", k.TxQLen, dev.TxQLen))
	}
	for i, b := range dev.BQL {
		for _, x := range bqlKnobs(k, b) {
			switch {
			case x.want < 0:
			case x.got < 0 && x.want != x.def:
				// A device with no byte queue limits, such as a veth, can't take one; its default
				// is only what it doesn't have.
				out = append(out, fmt.Sprintf("tx-%d %s %d, the device has no byte queue limits", i, x.file, x.want))
			case x.got >= 0 && x.got != x.want:
				out = append(out, fmt.Sprintf("tx-%d %s %d, the kernel has %d", i, x.file, x.want, x.got))
			}
		}
	}
	return out
}

type bqlKnob struct {
	file           string
	want, got, def int64
}

func bqlKnobs(k Knobs, b BQL) []bqlKnob {
	return []bqlKnob{{"limit_max", k.BQLMax, b.LimitMax, BQLMaxDefault}, {"limit_min", k.BQLMin, b.LimitMin, BQLMinDefault},
		{"hold_time", k.BQLHold, b.HoldTime, BQLHoldDefault}}
}

// planClasses compares an HTB tree's classes, leaves and filters, with its root already right.
func planClasses(name string, t *Tree, dev *DevState, written map[string]Opts) []recon.Op {
	var ops []recon.Op
	add := func(kind, object, detail string, impact schema.Impact, s step) {
		ops = append(ops, recon.Op{Kind: kind, Object: object, Detail: detail, Impact: impact, Data: s})
	}
	marks := markClasses(t)
	gone := strayClasses(t, dev)
	removed := map[uint32]bool{}
	for _, c := range gone {
		removed[c.Handle] = true
	}
	// Filters that go first: a filter bound to a class keeps it in use, and the kernel refuses to
	// delete a class in use (EBUSY), so one pointing at a class that goes goes too, and comes back.
	have := fwFilters(dev)
	for _, m := range strayFilters(marks, have, removed) {
		add("remove", fmt.Sprintf("fw filter on %s mark %#x", name, m), "", schema.Live, step{Do: "delfw", Dev: name, Mark: m})
		delete(have, m)
	}
	// Then the classes, children first.
	sort.SliceStable(gone, func(i, j int) bool { return gone[i].Opts["level"] < gone[j].Opts["level"] })
	for _, c := range gone {
		add("remove", "class "+HandleString(c.Handle)+" on "+name, "", schema.Flap, step{Do: "delclass", Dev: name, Minor: uint16(c.Handle & 0xffff), Parent: uint32(classParent(c.Parent))})
	}
	for _, c := range parentsFirst(t.Classes) {
		h := RootHandle | uint32(c.Minor)
		cs := dev.Class(h)
		obj := "class " + HandleString(h) + " on " + name + " (" + c.Name + ")"
		switch {
		case cs == nil || removed[h]:
			add("create", obj, fmt.Sprintf("rate %d ceil %d bytes/s", c.Rate, c.Ceil), schema.Live, step{Do: "class", Dev: name, Class: c})
		case len(diff("class", classOpts(c), cs.Opts)) > 0:
			add("update", obj, strings.Join(diff("class", classOpts(c), cs.Opts), "; "), schema.Live, step{Do: "class", Dev: name, Class: c})
		}
		if c.Leaf == nil {
			continue
		}
		lf := dev.Child(h)
		lobj := "qdisc under " + HandleString(h) + " on " + name
		switch {
		case cs == nil || removed[h] || lf == nil || lf.Kind != c.Leaf.Kind || lf.Handle != LeafHandle(c.Minor) || fixedDiffers(c.Leaf.Kind, c.Leaf.Opts, lf.Opts) ||
			unset(c.Leaf.Opts, written[wkey(name, h)]):
			add("recreate", lobj, c.Leaf.String(), schema.Flap, step{Do: "leaf", Dev: name, Parent: h, Handle: LeafHandle(c.Minor), Qdisc: *c.Leaf})
		case len(diff(c.Leaf.Kind, c.Leaf.Opts, lf.Opts)) > 0:
			add("update", lobj, strings.Join(diff(c.Leaf.Kind, c.Leaf.Opts, lf.Opts), "; "), schema.Live, step{Do: "leafchange", Dev: name, Parent: h, Handle: LeafHandle(c.Minor), Qdisc: *c.Leaf})
		}
	}
	for _, m := range slices.Sorted(maps.Keys(marks)) {
		if f, ok := have[m]; !ok || f.ClassID != RootHandle|uint32(marks[m]) || f.Mask != PacketMask {
			add("create", fmt.Sprintf("fw filter on %s mark %#x", name, m), "to "+HandleString(RootHandle|uint32(marks[m])), schema.Live,
				step{Do: "fw", Dev: name, Mark: m, Minor: marks[m]})
		}
	}
	return ops
}

// markClasses is the class minor each packet mark is sent to.
func markClasses(t *Tree) map[uint32]uint16 {
	marks := map[uint32]uint16{}
	for _, c := range t.Classes {
		for _, m := range c.Marks {
			marks[m] = c.Minor
		}
	}
	return marks
}

// fwFilters is the device's fw filters by mark.
func fwFilters(dev *DevState) map[uint32]FilterState {
	have := map[uint32]FilterState{}
	for _, f := range dev.Filters {
		if f.Kind == "fw" {
			have[f.Handle] = f
		}
	}
	return have
}

// strayClasses are the tree's classes the kernel has that go: not wanted, or under another parent
// now, which the kernel can't move. Plan removes them, and Check reports them.
func strayClasses(t *Tree, dev *DevState) []ClassState {
	want := map[uint32]Class{}
	for _, c := range t.Classes {
		want[RootHandle|uint32(c.Minor)] = c
	}
	var gone []ClassState
	for _, c := range dev.Classes {
		// The kernel's class dump has every qdisc's classes on the device, a leaf's too: an
		// fq_codel or CAKE leaf lists a class for each of its flows, such as 1005:165, while the
		// flow has packets or is still on its lists. Those aren't ours to remove, and DelClass would
		// read their minor as one of ours (f1:165), which can be a real class of this tree (QOS-1).
		if !isTreeClass(c) {
			continue
		}
		if w, ok := want[c.Handle]; !ok || classParent(c.Parent) != w.Parent {
			gone = append(gone, c)
		}
	}
	return gone
}

// strayFilters are the marks of fw filters that go: for a mark no class has, sending it to another
// class than the config's, or to a class that goes (removed).
func strayFilters(marks map[uint32]uint16, have map[uint32]FilterState, removed map[uint32]bool) []uint32 {
	var out []uint32
	for _, m := range slices.Sorted(maps.Keys(have)) {
		if minor, ok := marks[m]; !ok || have[m].ClassID != RootHandle|uint32(minor) || removed[have[m].ClassID] {
			out = append(out, m)
		}
	}
	return out
}

// isTreeClass is a class of the HTB qdisc this subsystem puts at the root, f1:, and not one a
// leaf qdisc under it reports, such as an fq_codel or CAKE flow.
func isTreeClass(c ClassState) bool {
	return c.Kind == "htb" && c.Handle&0xffff0000 == RootHandle
}

// parentsFirst orders classes so each comes after its parent.
func parentsFirst(cs []Class) []Class {
	byMinor := map[uint16]Class{}
	for _, c := range cs {
		byMinor[c.Minor] = c
	}
	depth := func(c Class) int {
		n := 0
		for p := c.Parent; p != 0 && n < 64; n++ {
			p = byMinor[p].Parent
		}
		return n
	}
	out := slices.Clone(cs)
	sort.SliceStable(out, func(i, j int) bool { return depth(out[i]) < depth(out[j]) })
	return out
}

// Check compares a tree with the kernel, for Verify. Empty is right.
func Check(t *Tree, dev *DevState, written map[string]Opts) []string {
	var out []string
	root, child := t.effective(dev.TxQueues)
	have := dev.Root()
	if have == nil || have.Handle != RootHandle || have.Kind != root.Kind {
		what := "none"
		if have != nil {
			what = have.Kind + " " + HandleString(have.Handle)
		}
		return []string{"root qdisc " + root.Kind + " f1:, the kernel has " + what}
	}
	want := settled(root, have, written[wkey(t.Dev, handleRoot)])
	for _, d := range diff(root.Kind, want.Opts, have.Opts) {
		out = append(out, "root "+d)
	}
	if child != nil {
		for i := 0; i < dev.TxQueues; i++ {
			c := dev.Child(RootHandle | uint32(i+1))
			if c == nil || c.Kind != child.Kind {
				out = append(out, fmt.Sprintf("queue %d has no %s", i+1, child.Kind))
				continue
			}
			for _, d := range diff(child.Kind, child.Opts, c.Opts) {
				out = append(out, fmt.Sprintf("queue %d %s", i+1, d))
			}
		}
	}
	for _, c := range t.Classes {
		h := RootHandle | uint32(c.Minor)
		cs := dev.Class(h)
		if cs == nil {
			out = append(out, "class "+HandleString(h)+" is missing")
			continue
		}
		for _, d := range diff("class", classOpts(c), cs.Opts) {
			out = append(out, "class "+HandleString(h)+" "+d)
		}
		if c.Leaf != nil {
			lf := dev.Child(h)
			if lf == nil || lf.Kind != c.Leaf.Kind {
				out = append(out, "class "+HandleString(h)+" has no "+c.Leaf.Kind)
				continue
			}
			for _, d := range diff(c.Leaf.Kind, c.Leaf.Opts, lf.Opts) {
				out = append(out, "leaf of "+HandleString(h)+" "+d)
			}
		}
		for _, m := range c.Marks {
			found := false
			for _, f := range dev.Filters {
				if f.Kind == "fw" && f.Handle == m && f.ClassID == h {
					found = true
				}
			}
			if !found {
				out = append(out, fmt.Sprintf("no fw filter for mark %#x to %s", m, HandleString(h)))
			}
		}
	}
	if root.Kind == "htb" {
		// What Plan would remove, shown as it is for what is missing.
		for _, g := range strayClasses(t, dev) {
			out = append(out, "class "+HandleString(g.Handle)+" is in the kernel and not in the config, or is under another parent")
		}
		for _, m := range strayFilters(markClasses(t), fwFilters(dev), nil) {
			out = append(out, fmt.Sprintf("fw filter for mark %#x is in the kernel and not in the config, or sends it to another class", m))
		}
	}
	return out
}

// rowsOf is the rows of the tree on an IFB.
func rowsOf(d Desired, ifb string) []string {
	if t := d.Trees[ifb]; t != nil {
		return t.Rows
	}
	return nil
}

// classParent is a class's parent minor as the kernel reports it: a class directly under the qdisc
// has TC_H_ROOT for a parent, which is minor 0 here.
func classParent(p uint32) uint16 {
	if p == handleRoot {
		return 0
	}
	return uint16(p & 0xffff)
}
