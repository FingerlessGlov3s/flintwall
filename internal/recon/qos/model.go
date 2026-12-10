// Package qos is shaping and queueing: CAKE shapers with their IFBs, HTB hierarchies, each
// interface's own qdisc and the default one, through netlink (A-490). Every root qdisc it makes is
// handle f1:, which is how it knows its own.
package qos

import (
	"math/bits"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/schema/ppp"
	q "flintwall.org/flintwall/internal/schema/qos"
)

// Tree is what goes on one device's egress: a root qdisc, mq's children, or HTB's classes.
type Tree struct {
	Dev  string `json:"dev"`
	Root Qdisc  `json:"root"`
	// Child is each transmit queue's qdisc, with Root an mq.
	Child   *Qdisc  `json:"child,omitempty"`
	Classes []Class `json:"classes,omitempty"`
	// Rows are the rows this tree carries out.
	Rows []string `json:"rows"`
	// Iface is the configured interface it serves, and IFB says Dev is that interface's IFB.
	Iface string `json:"iface"`
	IFB   bool   `json:"ifb,omitempty"`
}

// Knobs are an interface's own queue settings outside its qdisc. -1 leaves one alone.
type Knobs struct {
	TxQLen, BQLMax, BQLMin, BQLHold int64
}

// The kernel's own byte queue limits, which auto, and a hold time left unset, put back: (code)
// DQL_MAX_LIMIT in include/linux/dynamic_queue_limits.h, 0, and HZ, which sysfs shows in
// milliseconds. Without this a limit set once would stay after auto, unseen.
const (
	BQLMaxDefault  = 1879048192
	BQLMinDefault  = 0
	BQLHoldDefault = 1000
)

// Desired is the whole of shaping.
type Desired struct {
	Trees map[string]*Tree
	// IFBs maps each IFB to the interface whose ingress it takes.
	IFBs map[string]string
	// Redirects maps an interface to the IFB its arriving traffic goes to.
	Redirects map[string]string
	Knobs     map[string]Knobs
	// Default is net.core.default_qdisc, and Reset the interfaces it's put on when it changes.
	Default string
	Reset   []string
	// Sessions are the PPP clients' interfaces, which come and go with their sessions. Their trees
	// are put on by the reconcile each session's hook asks for, so one that's wrong when a commit is
	// checked is reported, not reverted: the session can come up between the apply, which found no
	// interface and waited, and the check.
	Sessions map[string]bool
}

func kbps(v schema.Value) uint64 { return uint64(v.Int() / 8) }

func us(v schema.Value) int64 {
	d, err := schema.ParseDuration(v.Str())
	if err != nil {
		return 0
	}
	return int64(d / time.Microsecond)
}

var diffserv = map[string]int64{"diffserv3": 0, "diffserv4": 1, "diffserv8": 2, "besteffort": 3, "precedence": 4}
var flowModes = map[string]int64{"flowblind": 0, "srchost": 1, "dsthost": 2, "hosts": 3, "flows": 4, "dual-srchost": 5, "dual-dsthost": 6, "triple-isolate": 7}
var ackFilters = map[string]int64{"none": 0, "filter": 1, "aggressive": 2}
var atmModes = map[string]int64{"none": 0, "atm": 1, "ptm": 2}

func b2i(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// TinNames are each diffserv mode's tins, in tin order, from sch_cake.c.
var TinNames = map[int64][]string{
	0: {"Bulk", "Best Effort", "Voice"},
	1: {"Bulk", "Best Effort", "Video", "Voice"},
	2: {"Tin 0", "Tin 1", "Tin 2", "Tin 3", "Tin 4", "Tin 5", "Tin 6", "Tin 7"},
	3: {"Best Effort"},
	4: {"Tin 0", "Tin 1", "Tin 2", "Tin 3", "Tin 4", "Tin 5", "Tin 6", "Tin 7"},
}

// Cake is a shaper row's CAKE, with bps the bandwidth in force, which rate-by-check may have chosen.
func Cake(r row, bps int64) Qdisc {
	return cakeFrom(r, bps, r.Get("direction").Str() == "ingress")
}

// cakeFrom builds CAKE's options from a row's shaper-named settings. ingress is ingress-mode's default.
func cakeFrom(r row, bps int64, ingress bool) Qdisc {
	g := func(n string) schema.Value { return r.Get(n) }
	o := Opts{}
	o["base_rate"] = bps / 8
	o["autorate"] = b2i(g("autorate-ingress").Bool())
	rtt := int64(0)
	if d, ok := q.Presets[g("rtt").Str()]; ok {
		rtt = int64(d / time.Microsecond)
	} else {
		rtt = us(g("rtt"))
	}
	o["rtt"] = rtt
	if t := g("target"); t.IsWord("auto") || t.IsZero() {
		o["target"] = max(rtt/20, 1)
	} else {
		o["target"] = us(t)
	}
	o["flow_mode"] = flowModes[g("flow-mode").Str()]
	o["nat"] = b2i(g("nat").Bool())
	o["wash"] = b2i(g("wash").Bool())
	o["split_gso"] = b2i(g("split-gso").Bool())
	o["ack_filter"] = ackFilters[g("ack-filter").Str()]
	if v := r.Get("ingress-mode"); !v.IsZero() {
		ingress = v.Bool()
	}
	o["ingress"] = b2i(ingress)
	o["diffserv"] = diffserv[g("diffserv").Str()]
	// Overhead, the way tc-cake(8)'s keywords add up: the scheme's, overhead in its place, then 4
	// bytes for each VLAN tag. raw, or none with nothing set, compensates nothing.
	scheme := g("overhead-scheme").Str()
	over, atm, mpu, compensate := int64(0), "none", int64(0), false
	if s, ok := q.Schemes[scheme]; ok {
		over, atm, mpu, compensate = int64(s.Overhead), s.ATM, int64(s.MPU), true
	}
	if v := r.Get("overhead"); !v.IsZero() {
		over, compensate = v.Int(), true
	}
	if n := g("ether-vlan").Int(); n > 0 {
		over += 4 * n
		compensate = true
	}
	if scheme == "raw" {
		compensate = false
	}
	if a := g("atm").Str(); a != "none" {
		atm = a
	}
	if m := g("mpu").Int(); m > 0 {
		mpu = m
	}
	if compensate {
		o["overhead"], o["raw"] = over, 0
	} else {
		o["overhead"], o["raw"] = 0, 1
	}
	o["atm"], o["mpu"] = atmModes[atm], mpu
	o["fwmark"] = 0
	if v := r.Get("fwmark"); v.IsWord("tin-mark") {
		o["fwmark"] = q.TinMarkMask
	} else if !v.IsZero() {
		o["fwmark"] = int64(q.ParseMask(v.Str()))
	}
	o["memory"] = 0
	if v := g("memlimit"); !v.IsWord("auto") && !v.IsZero() {
		o["memory"] = v.Int()
	}
	return Qdisc{Kind: "cake", Opts: o}
}

// Bandwidth is a shaper row's rate in force: the first rate-by-check entry whose check is up, or
// bandwidth. 0 is unlimited.
func Bandwidth(r row, e *schema.Effective, checks map[string]string) int64 {
	for _, it := range r.Get("rate-by-check").Items() {
		name, bps, ok := q.ParseCheckRate(it.Str())
		if !ok {
			continue
		}
		for _, c := range e.Rows("/routing/check") {
			if c.Get("name").Str() == name && checks[c.ID] == "up" {
				return bps
			}
		}
	}
	if v := r.Get("bandwidth"); !v.IsWord("unlimited") && !v.IsZero() {
		return v.Int()
	}
	return 0
}

// InterfaceQdisc is a /queue/interface row's qdisc.
func InterfaceQdisc(r row) Qdisc {
	typ := r.Get("type").Str()
	o := Opts{}
	set := func(field, key string, f func(schema.Value) int64) {
		if v := r.Get(field); !v.IsZero() {
			o[key] = f(v)
		}
	}
	n := func(v schema.Value) int64 { return v.Int() }
	b := func(v schema.Value) int64 { return b2i(v.Bool()) }
	set("limit", "limit", n)
	switch typ {
	case "fq_codel":
		set("fq-codel-flows", "flows", n)
		set("fq-codel-target", "target", us)
		set("fq-codel-interval", "interval", us)
		set("fq-codel-quantum", "quantum", n)
		set("fq-codel-ecn", "ecn", b)
		set("fq-codel-ce-threshold", "ce_threshold", us)
		set("fq-codel-memory-limit", "memory_limit", n)
		set("fq-codel-drop-batch", "drop_batch", n)
		if v := r.Get("fq-codel-ce-threshold-selector"); !v.IsZero() {
			o["ce_threshold_selector"], o["ce_threshold_mask"] = selector(v.Str())
		}
	case "fq":
		set("fq-flow-limit", "flow_limit", n)
		set("fq-quantum", "quantum", n)
		set("fq-initial-quantum", "initial_quantum", n)
		set("fq-pacing", "pacing", b)
		set("fq-maxrate", "maxrate", func(v schema.Value) int64 { return v.Int() / 8 })
		set("fq-buckets", "buckets_log", func(v schema.Value) int64 { return int64(bits.Len64(uint64(v.Int())) - 1) })
		set("fq-refill-delay", "refill_delay", us)
		set("fq-orphan-mask", "orphan_mask", n)
		set("fq-low-rate-threshold", "low_rate_threshold", func(v schema.Value) int64 { return v.Int() / 8 })
		set("fq-ce-threshold", "ce_threshold", us)
		set("fq-timer-slack", "timer_slack", func(v schema.Value) int64 { return v.Int() * 1000 })
		set("fq-horizon", "horizon", us)
		set("fq-horizon-drop", "horizon_drop", b)
		for i, it := range r.Get("fq-priomap").Items() {
			o["priomap"+strconv.Itoa(i)] = it.Int()
		}
		for i, it := range r.Get("fq-weights").Items() {
			o["weight"+strconv.Itoa(i)] = it.Int()
		}
	case "pie", "fq_pie":
		set("pie-target", "target", us)
		set("pie-tupdate", "tupdate", us)
		set("pie-alpha", "alpha", n)
		set("pie-beta", "beta", n)
		set("pie-ecn", "ecn", b)
		set("pie-bytemode", "bytemode", b)
		set("pie-dq-rate-estimator", "dq_rate_estimator", b)
		set("pie-flows", "flows", n)
		set("pie-quantum", "quantum", n)
		set("pie-memory-limit", "memory_limit", n)
		set("pie-ecn-prob", "ecn_prob", n)
	case "codel":
		set("codel-target", "target", us)
		set("codel-interval", "interval", us)
		set("codel-ecn", "ecn", b)
		set("codel-ce-threshold", "ce_threshold", us)
	case "sfq":
		set("sfq-perturb", "perturb", func(v schema.Value) int64 { return us(v) / 1e6 })
		set("sfq-quantum", "quantum", n)
		set("sfq-divisor", "divisor", n)
		set("sfq-headdrop", "headdrop", b)
		set("sfq-depth", "depth", n)
	case "cake":
		return Qdisc{Kind: "cake", Opts: Opts{}}
	}
	return Qdisc{Kind: typ, Opts: o}
}

func selector(s string) (int64, int64) {
	v, m, _ := strings.Cut(s, "/")
	a, _ := strconv.ParseInt(strings.TrimPrefix(v, "0x"), 16, 64)
	c, _ := strconv.ParseInt(strings.TrimPrefix(m, "0x"), 16, 64)
	return a, c
}

// leafQdisc is an HTB class's leaf.
func leafQdisc(r row, dir string) *Qdisc {
	g := func(n string) schema.Value { return r.Get(n) }
	switch kind := g("leaf-qdisc").Str(); kind {
	case "fq_codel":
		o := Opts{"limit": g("fq-codel-limit").Int(), "flows": g("fq-codel-flows").Int(), "target": us(g("fq-codel-target")),
			"interval": us(g("fq-codel-interval")), "quantum": g("fq-codel-quantum").Int(), "ecn": b2i(g("fq-codel-ecn").Bool()),
			"memory_limit": g("fq-codel-memory-limit").Int(), "drop_batch": g("fq-codel-drop-batch").Int()}
		if v := r.Get("fq-codel-ce-threshold"); !v.IsZero() {
			o["ce_threshold"] = us(v)
		}
		if v := r.Get("fq-codel-ce-threshold-selector"); !v.IsZero() {
			o["ce_threshold_selector"], o["ce_threshold_mask"] = selector(v.Str())
		}
		return &Qdisc{Kind: kind, Opts: o}
	case "cake":
		// CAKE under a class has no rate: HTB shapes, so it's CAKE's flow isolation and tins (A-831).
		qd := cakeFrom(leafCake{r}, 0, dir == "ingress")
		return &qd
	default:
		return &Qdisc{Kind: kind, Opts: Opts{}}
	}
}

// leafCake reads a class row's cake- settings as a shaper row's, so a leaf's CAKE is built by the
// same code as a shaper's.
// autorate-ingress isn't a leaf's: it moves a rate, and a leaf has none.
type leafCake struct {
	r row
}

func (l leafCake) Get(n string) schema.Value {
	switch n {
	case "autorate-ingress":
		return schema.Value{}
	}
	return l.r.Get("cake-" + n)
}

// Input is what Desired reads besides the config: the checks' states.
type Input struct {
	Checks map[string]string
}

// Build works out what shaping the config wants. Pure.
func Build(e *schema.Effective, in Input) Desired {
	d := Desired{Trees: map[string]*Tree{}, IFBs: map[string]string{}, Redirects: map[string]string{}, Knobs: map[string]Knobs{}, Sessions: map[string]bool{}}
	c := e.Config
	for n := range ppp.Names(c) {
		d.Sessions[n] = true
	}
	device := func(r row, ifn string) string {
		if r.Get("attach-to-lower").Bool() {
			if low := q.Lower(c, ifn); len(low) > 0 {
				return low[len(low)-1]
			}
		}
		return ifn
	}
	ingressTo := func(ifn, ifb string) {
		d.IFBs[ifb] = ifn
		d.Redirects[ifn] = ifb
	}
	for _, r := range e.Rows(q.ShaperPath) {
		if !r.Enabled() {
			continue
		}
		ifn := r.Get("interface").Str()
		dev := device(r, ifn)
		qd := Cake(r, Bandwidth(r, e, in.Checks))
		t := &Tree{Dev: dev, Root: qd, Rows: []string{r.ID}, Iface: ifn}
		if r.Get("direction").Str() == "ingress" {
			ifb := ifbName(r, ifn)
			ingressTo(dev, ifb)
			t.Dev, t.IFB = ifb, true
		}
		d.Trees[t.Dev] = t
	}
	// HTB: each root, with its classes under it.
	rows := e.Rows(q.HTBPath)
	byName := map[string]schema.EffRow{}
	for _, r := range rows {
		byName[r.Get("name").Str()] = r
	}
	for _, r := range rows {
		if !r.Enabled() || r.Get("kind").Str() != "root" {
			continue
		}
		ifn := r.Get("interface").Str()
		g := func(n string) schema.Value { return r.Get(n) }
		o := Opts{"r2q": g("r2q").Int(), "default": 0}
		if v := r.Get("direct-qlen"); !v.IsZero() {
			o["direct_qlen"] = v.Int()
		}
		if g("hw-offload").Bool() {
			o["offload"] = 1
		}
		if def, ok := byName[r.Get("default-class").Str()]; ok {
			if id, ok := e.ID(schema.PoolHTBClass, def.ID); ok {
				o["default"] = int64(id)
			}
		}
		t := &Tree{Dev: ifn, Root: Qdisc{Kind: "htb", Opts: o}, Rows: []string{r.ID}, Iface: ifn}
		if g("direction").Str() == "ingress" {
			ifb := q.AutoIFB(ifn)
			ingressTo(ifn, ifb)
			t.Dev, t.IFB = ifb, true
		}
		for _, cr := range rows {
			if !cr.Enabled() || cr.Get("kind").Str() != "class" {
				continue
			}
			rr, _ := c.Row(q.HTBPath, cr.ID)
			top, ok := q.RootOf(c, rr)
			if !ok || top.ID != r.ID {
				continue
			}
			minor, ok := e.ID(schema.PoolHTBClass, cr.ID)
			if !ok {
				continue
			}
			cl := htbClass(e, cr, uint16(minor), byName, r.ID)
			if !q.HasChildren(c, cr.Get("name").Str()) {
				cl.Leaf = leafQdisc(cr, g("direction").Str())
			}
			t.Classes = append(t.Classes, cl)
			t.Rows = append(t.Rows, cr.ID)
		}
		sort.Slice(t.Classes, func(i, j int) bool { return t.Classes[i].Minor < t.Classes[j].Minor })
		d.Trees[t.Dev] = t
	}
	for _, r := range e.Rows(q.InterfacePath) {
		if !r.Enabled() {
			continue
		}
		ifn := r.Get("interface").Str()
		qd := InterfaceQdisc(r)
		t := &Tree{Dev: ifn, Rows: []string{r.ID}, Iface: ifn}
		if r.Get("multiqueue").Bool() && qd.Kind != "noqueue" {
			// mq goes on only where there's more than one queue, which Plan finds out.
			t.Root, t.Child = Qdisc{Kind: "mq", Opts: Opts{}}, &qd
		} else {
			t.Root = qd
		}
		if _, taken := d.Trees[ifn]; !taken {
			d.Trees[ifn] = t
		}
		k := Knobs{TxQLen: -1, BQLMax: BQLMaxDefault, BQLMin: BQLMinDefault, BQLHold: BQLHoldDefault}
		if v := r.Get("tx-queue-len"); !v.IsZero() {
			k.TxQLen = v.Int()
		}
		if v := r.Get("bql-limit-max"); !v.IsWord("auto") && !v.IsZero() {
			k.BQLMax = v.Int()
		}
		if v := r.Get("bql-limit-min"); !v.IsWord("auto") && !v.IsZero() {
			k.BQLMin = v.Int()
		}
		if v := r.Get("bql-hold-time"); !v.IsZero() {
			k.BQLHold = us(v) / 1000
		}
		d.Knobs[ifn] = k
	}
	set, _ := e.Row(q.SettingsPath, schema.SingletonID)
	d.Default = set.Get("default-qdisc").Str()
	names := iface.Names(c)
	for n := range ppp.Names(c) {
		names[n] = ""
	}
	for n := range names {
		if _, has := d.Trees[n]; !has {
			d.Reset = append(d.Reset, n)
		}
	}
	sort.Strings(d.Reset)
	return d
}

func htbClass(e *schema.Effective, r schema.EffRow, minor uint16, byName map[string]schema.EffRow, rootID string) Class {
	g := func(n string) schema.Value { return r.Get(n) }
	c := Class{Minor: minor, Row: r.ID, Name: r.Get("name").Str()}
	if p, ok := byName[r.Get("parent").Str()]; ok && p.Get("kind").Str() == "class" {
		if id, ok := e.ID(schema.PoolHTBClass, p.ID); ok {
			c.Parent = uint16(id)
		}
	}
	c.Rate = kbps(r.Get("rate"))
	c.Ceil = c.Rate
	if v := r.Get("ceil"); !v.IsZero() {
		c.Ceil = kbps(v)
	}
	// tc's burst: rate over HZ, which /proc/net/psched gives as 10^9 for a high-resolution clock,
	// plus an MTU of 1600.
	c.Burst = uint32(c.Rate/1e9 + 1600)
	if v := g("burst"); !v.IsWord("auto") && !v.IsZero() {
		c.Burst = uint32(v.Int())
	}
	c.CBurst = uint32(c.Ceil/1e9 + 1600)
	if v := g("cburst"); !v.IsWord("auto") && !v.IsZero() {
		c.CBurst = uint32(v.Int())
	}
	c.Prio = uint32(g("prio").Int())
	if v := r.Get("quantum"); !v.IsZero() {
		c.Quantum = uint32(v.Int())
	}
	c.Overhead, c.MPU = uint16(g("overhead").Int()), uint16(g("mpu").Int())
	c.Linklayer = 1
	if ll := g("linklayer").Str(); ll == "atm" || ll == "adsl" {
		c.Linklayer = 2
	}
	for _, it := range r.Get("packet-mark").Items() {
		if id, ok := e.ID(schema.PoolPacketMark, schema.NamedOwner(it.Str())); ok {
			c.Marks = append(c.Marks, schema.Pools[schema.PoolPacketMark].Encode(id))
		}
	}
	return c
}

// row is a row read with its defaults, as schema.EffRow does.
type row interface {
	Get(string) schema.Value
}

func ifbName(r row, ifn string) string {
	if v := r.Get("ifb-name"); !v.IsWord("auto") && !v.IsZero() {
		return v.Str()
	}
	return q.AutoIFB(ifn)
}
