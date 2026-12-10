package qos

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	q "flintwall.org/flintwall/internal/schema/qos"
)

// Options say how the subsystem reaches the rest of the core.
type Options struct {
	Log *slog.Logger
	// Checks reads each /routing/check's state by row id, for rate-by-check. Nil is none.
	Checks func() map[string]string
}

// Subsystem is shaping.
type Subsystem struct {
	o  Options
	mu sync.Mutex
	in Input
	// seen is the ifindex each tree was last put on, and reattach what's been put back on a device
	// that went and came, by row.
	seen     map[string]int
	reattach map[string]int
	last     map[string]time.Time
	errs     map[string]string
	ifbs     map[string]bool
	drops    map[string][2]uint64
	// written is what was last sent each qdisc, by wkey (Actual.Written).
	written map[string]Opts
	// cache holds the reads a status listing shares.
	cache statusCache
}

// New returns the subsystem.
func New(o Options) *Subsystem {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return &Subsystem{o: o, seen: map[string]int{}, reattach: map[string]int{}, last: map[string]time.Time{}, errs: map[string]string{},
		ifbs: map[string]bool{}, drops: map[string][2]uint64{}, written: map[string]Opts{}}
}

// wrote records the options sent a qdisc. A change sends only some, so it adds to what was there.
func (s *Subsystem) wrote(dev string, parent uint32, o Opts, change bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := wkey(dev, parent)
	if !change || s.written[k] == nil {
		s.written[k] = Opts{}
	}
	maps.Copy(s.written[k], o)
}

// forget drops what was written to a device's qdiscs, all of them or those under one parent.
func (s *Subsystem) forget(dev string, parent uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if parent != 0 {
		delete(s.written, wkey(dev, parent))
		return
	}
	for k := range s.written {
		if strings.HasPrefix(k, dev+" ") {
			delete(s.written, k)
		}
	}
}

// Without implements recon.Cascader. A link recreated or removed takes its qdiscs, clsact and
// filters with it, and one made in the same pass has none yet, so what's wanted on it is planned
// rather than found missing by Verify afterwards. A link that's already there and only comes up is
// left as it was read.
func (s *Subsystem) Without(actual recon.State, gone []string) recon.State {
	a, ok := actual.(*Actual)
	if !ok || a == nil {
		return actual
	}
	out := *a
	out.Devs = maps.Clone(a.Devs)
	// A renamed link keeps its qdiscs, clsact and filters under its new name (A-4437): they're
	// found there, not made again. All names move at once, so two links that trade names each
	// keep their own.
	moved := map[string]string{}
	for _, g := range gone {
		if rest, ok := strings.CutPrefix(g, "rename:"); ok {
			if from, to, ok := strings.Cut(rest, ">"); ok && from != "" && to != "" {
				moved[from] = to
			}
		}
	}
	if len(moved) > 0 {
		for from := range moved {
			delete(out.Devs, from)
		}
		for from, to := range moved {
			if d := a.Devs[from]; d != nil {
				c := *d
				c.Name = to
				out.Devs[to] = &c
			} else {
				delete(out.Devs, to)
			}
		}
		out.Written = map[string]Opts{}
		for k, v := range a.Written {
			dev, rest, _ := strings.Cut(k, " ")
			if to, ok := moved[dev]; ok {
				k = to + " " + rest
			}
			out.Written[k] = v
		}
	}
	for _, g := range gone {
		if n, ok := strings.CutPrefix(g, "iface:"); ok {
			delete(out.Devs, n)
		}
	}
	for _, g := range gone {
		if n, ok := strings.CutPrefix(g, "new:"); ok && out.Devs[n] == nil {
			out.Devs[n] = &DevState{Name: n, Fresh: true}
		}
	}
	return &out
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "qos" }

// DependsOn implements recon.Subsystem: a qdisc goes on an interface the links subsystem made.
func (s *Subsystem) DependsOn() []string { return []string{"links"} }

// Prepare implements recon.Preparer: the checks' states, for rate-by-check.
func (s *Subsystem) Prepare(context.Context, *schema.Effective) {
	var c map[string]string
	if s.o.Checks != nil {
		c = s.o.Checks()
	}
	s.mu.Lock()
	s.in.Checks = c // running-state: the routing checks' states now, whatever the config
	s.mu.Unlock()
}

// Desired implements recon.Subsystem.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	s.mu.Lock()
	in := s.in
	s.mu.Unlock()
	return Build(e, in), nil
}

// Owns says an interface is one of this subsystem's IFBs, which netdev then doesn't list as foreign.
func (s *Subsystem) Owns(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ifbs[name]
}

// Actual implements recon.Subsystem.
func (s *Subsystem) Actual(context.Context) (recon.State, error) {
	devs, err := ReadDevices()
	if err != nil {
		return nil, err
	}
	a := &Actual{Devs: devs}
	a.Default, a.DefaultOK = ReadDefaultQdisc()
	s.mu.Lock()
	for n, d := range devs {
		if d.Kind == "ifb" && strings.HasPrefix(d.Alias, IFBAlias) {
			s.ifbs[n] = true
		}
	}
	a.Written = make(map[string]Opts, len(s.written))
	for k, o := range s.written {
		a.Written[k] = maps.Clone(o)
	}
	s.mu.Unlock()
	return a, nil
}

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d, _ := desired.(Desired)
	a, _ := actual.(*Actual)
	return Plan(d, a)
}

// Check implements recon.Subsystem.
func (s *Subsystem) Check(context.Context, []recon.Op) error { return nil }

// order runs ops so each finds what it needs: IFBs, then qdiscs, then redirects; on the way out,
// redirects before the IFBs they point at.
var order = []string{"ifb", "tree", "change", "child", "childchange", "delfw", "delclass", "class", "leaf", "leafchange", "fw",
	"redirect", "knobs", "default", "unredirect", "unroot", "delifb"}

// Apply implements recon.Subsystem.
func (s *Subsystem) Apply(ctx context.Context, ops []recon.Op) error {
	defer s.clearCache()
	ops = slices.Clone(ops)
	sort.SliceStable(ops, func(i, j int) bool {
		return slices.Index(order, ops[i].Data.(step).Do) < slices.Index(order, ops[j].Data.(step).Do)
	})
	var errs []error
	for _, op := range ops {
		st := op.Data.(step)
		if err := s.apply(st); err != nil {
			s.mu.Lock()
			s.errs[st.Dev] = err.Error()
			s.mu.Unlock()
			errs = append(errs, fmt.Errorf("%s %s: %w", op.Kind, op.Object, err))
			continue
		}
		s.mu.Lock()
		delete(s.errs, st.Dev)
		s.mu.Unlock()
	}
	return errors.Join(errs...)
}

// linkByName is the lookup apply makes; a test replaces it.
var linkByName = LinkByName

// applyResets puts each interface through a root qdisc of ours and then none, so it takes the new default.
func (s *Subsystem) applyResets(names []string) error {
	// Each interface takes the new default when its root goes: a qdisc of ours, then none.
	for _, n := range names {
		l, err := linkByName(n)
		if err != nil {
			var gone netlink.LinkNotFoundError
			if errors.As(err, &gone) {
				continue
			}
			return fmt.Errorf("%s: %w", n, err)
		}
		idx := l.Attrs().Index
		if err := SetQdisc(idx, RootHandle, handleRoot, Qdisc{Kind: "pfifo"}, true); err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
		if err := DelQdisc(idx, RootHandle, handleRoot); err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
	}
	return nil
}

func (s *Subsystem) apply(st step) error {
	if st.Do == "default" {
		if err := WriteDefaultQdisc(st.Qdisc.Kind); err != nil {
			return err
		}
		return s.applyResets(st.Reset)
	}
	if st.Do == "ifb" {
		_, err := MakeIFB(st.Dev, IFBAlias+st.IFB)
		if err == nil {
			s.mu.Lock()
			s.ifbs[st.Dev] = true
			s.mu.Unlock()
		}
		return err
	}
	if st.Do == "delifb" {
		s.mu.Lock()
		delete(s.ifbs, st.Dev)
		s.mu.Unlock()
		s.forget(st.Dev, 0)
		return DelLink(st.Dev)
	}
	l, err := linkByName(st.Dev)
	if err != nil {
		var gone netlink.LinkNotFoundError
		if errors.As(err, &gone) {
			return nil // gone since: the row waits, and the next pass puts it back
		}
		return fmt.Errorf("%s: %w", st.Dev, err) // any other failure is the step's, not "gone"
	}
	idx := l.Attrs().Index
	// record notes what a qdisc was sent once the kernel has taken it.
	record := func(err error, parent uint32, change bool) error {
		if err == nil {
			s.wrote(st.Dev, parent, st.Qdisc.Opts, change)
		}
		return err
	}
	switch st.Do {
	case "tree":
		return s.applyTree(st.Tree, idx, l.Attrs().NumTxQueues)
	case "change":
		return record(SetQdisc(idx, RootHandle, handleRoot, st.Qdisc, false), handleRoot, true)
	case "child":
		return record(replaceQdisc(idx, 0, st.Parent, st.Qdisc), st.Parent, false)
	case "childchange":
		return record(SetQdisc(idx, st.Handle, st.Parent, st.Qdisc, false), st.Parent, true)
	case "class":
		return SetClass(idx, st.Class)
	case "delclass":
		s.forget(st.Dev, RootHandle|uint32(st.Minor))
		return DelClass(idx, st.Minor, uint16(st.Parent&0xffff))
	case "leaf":
		return record(replaceQdisc(idx, st.Handle, st.Parent, st.Qdisc), st.Parent, false)
	case "leafchange":
		return record(SetQdisc(idx, st.Handle, st.Parent, st.Qdisc, false), st.Parent, true)
	case "fw":
		return SetFw(l, st.Mark, PacketMask, st.Minor)
	case "delfw":
		return DelFw(l, st.Mark)
	case "redirect":
		b, err := LinkByName(st.IFB)
		if err != nil {
			return fmt.Errorf("its IFB %s isn't there", st.IFB)
		}
		qs, _ := ReadQdiscs(idx)
		clsact := slices.ContainsFunc(qs, func(x QdiscState) bool { return x.Kind == "clsact" })
		if err := SetRedirect(l, b.Attrs().Index, clsact); err != nil {
			return err
		}
		// An ingress row is put back when its interface is, though its IFB never left.
		s.mu.Lock()
		defer s.mu.Unlock()
		key := "redirect " + st.Dev
		if was, ok := s.seen[key]; ok && was != idx {
			for _, r := range st.Rows {
				s.reattach[r]++
				s.last[r] = time.Now().UTC()
			}
		}
		s.seen[key] = idx
		return nil
	case "unredirect":
		return DelRedirect(l)
	case "unroot":
		s.forget(st.Dev, 0)
		return DelQdisc(idx, RootHandle, handleRoot)
	case "knobs":
		if st.Knobs.TxQLen >= 0 {
			if err := SetTxQLen(st.Dev, uint32(st.Knobs.TxQLen)); err != nil {
				return err
			}
		}
		n := l.Attrs().NumTxQueues
		for _, x := range bqlKnobs(st.Knobs, BQL{}) {
			if x.want >= 0 {
				if err := WriteBQL(st.Dev, n, x.file, x.want, x.def); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return fmt.Errorf("unknown step %s", st.Do)
}

// replaceQdisc puts a new qdisc in place of what's at a parent. A replace naming a handle that's
// there is a change to the kernel, which refuses another kind or a fixed option, so what's there
// goes first. One with handle 0, the kernel's own default, is grafted over.
func replaceQdisc(idx int, handle, parent uint32, qd Qdisc) error {
	qs, err := ReadQdiscs(idx)
	if err != nil {
		return err
	}
	for _, x := range qs {
		if x.Parent == parent && x.Handle != 0 {
			if err := DelQdisc(idx, x.Handle, parent); err != nil {
				return err
			}
		}
	}
	return SetQdisc(idx, handle, parent, qd, true)
}

// applyTree puts a whole tree on a device, in place of whatever is there.
func (s *Subsystem) applyTree(t *Tree, idx, queues int) error {
	if queues == 0 {
		queues = 1
	}
	root, child := t.effective(queues)
	s.forget(t.Dev, 0)
	if err := replaceQdisc(idx, RootHandle, handleRoot, root); err != nil {
		return err
	}
	s.wrote(t.Dev, handleRoot, root.Opts, false)
	if child != nil {
		for i := 0; i < queues; i++ {
			if err := replaceQdisc(idx, 0, RootHandle|uint32(i+1), *child); err != nil {
				return fmt.Errorf("queue %d: %w", i+1, err)
			}
			s.wrote(t.Dev, RootHandle|uint32(i+1), child.Opts, false)
		}
	}
	if root.Kind == "htb" {
		l, err := LinkByName(t.Dev)
		if err != nil {
			return err
		}
		for _, c := range parentsFirst(t.Classes) {
			if err := SetClass(idx, c); err != nil {
				return fmt.Errorf("class %s: %w", c.Name, err)
			}
			if c.Leaf != nil {
				if err := SetQdisc(idx, LeafHandle(c.Minor), RootHandle|uint32(c.Minor), *c.Leaf, true); err != nil {
					return fmt.Errorf("class %s's %s: %w", c.Name, c.Leaf.Kind, err)
				}
				s.wrote(t.Dev, RootHandle|uint32(c.Minor), c.Leaf.Opts, false)
			}
		}
		for _, c := range t.Classes {
			for _, m := range c.Marks {
				if err := SetFw(l, m, PacketMask, c.Minor); err != nil {
					return fmt.Errorf("class %s's filter: %w", c.Name, err)
				}
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if was, ok := s.seen[t.Dev]; ok && was != idx {
		for _, r := range t.Rows {
			s.reattach[r]++
			s.last[r] = time.Now().UTC()
		}
	}
	s.seen[t.Dev] = idx
	return nil
}

// Verify implements recon.Subsystem: what's there, read back and compared. A tree whose interface
// isn't there is waiting, which isn't drift.
func (s *Subsystem) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	d, _ := desired.(Desired)
	got, err := s.Actual(ctx)
	if err != nil {
		return []recon.Drift{{Object: "qdiscs", Field: "read", Want: "readable", Got: err.Error(), MustHold: true}}
	}
	return Drifts(d, got.(*Actual))
}

// Drifts compares what's wanted with what was read. Pure. Drift on a PPP session's interface is
// reported but doesn't revert the commit (Desired.Sessions); everywhere else it does.
func Drifts(d Desired, a *Actual) []recon.Drift {
	var out []recon.Drift
	for _, name := range sortedKeys(d.Trees) {
		dev := a.Devs[name]
		if dev == nil {
			continue
		}
		for _, p := range Check(d.Trees[name], dev, a.Written) {
			out = append(out, recon.Drift{Object: "qdisc on " + name, Field: "tree", Want: "as configured", Got: p, MustHold: !d.Sessions[name]})
		}
	}
	for _, ifn := range sortedKeys(d.Redirects) {
		dev, ifb := a.Devs[ifn], a.Devs[d.Redirects[ifn]]
		if dev == nil {
			continue
		}
		if ifb == nil || !ifb.Up {
			out = append(out, recon.Drift{Object: "ifb " + d.Redirects[ifn], Field: "present", Want: "up", Got: "not there, or down", MustHold: !d.Sessions[ifn]})
			continue
		}
		if !redirectsTo(dev, ifb.Index) {
			out = append(out, recon.Drift{Object: "redirect on " + ifn, Field: "ingress", Want: "to " + ifb.Name, Got: "not there", MustHold: !d.Sessions[ifn]})
		}
	}
	for _, name := range sortedKeys(d.Knobs) {
		if dev := a.Devs[name]; dev != nil {
			for _, p := range knobDiff(d.Knobs[name], dev) {
				out = append(out, recon.Drift{Object: "queue settings of " + name, Field: "knobs", Want: "as configured", Got: p, MustHold: !d.Sessions[name]})
			}
		}
	}
	if a.DefaultOK && d.Default != "" && a.Default != d.Default {
		out = append(out, recon.Drift{Object: "net.core.default_qdisc", Field: "value", Want: d.Default, Got: a.Default, MustHold: true})
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// IDsNeeded implements recon.IDNeeder: an HTB class's packet marks are named marks, which need
// their numbers whether or not the firewall uses them.
func (s *Subsystem) IDsNeeded(c *schema.Config) map[schema.PoolName][]string {
	out := map[schema.PoolName][]string{}
	for _, r := range c.Rows(q.HTBPath) {
		for _, it := range r.Get("packet-mark").Items() {
			out[schema.PoolPacketMark] = append(out[schema.PoolPacketMark], schema.NamedOwner(it.Str()))
		}
	}
	return out
}
