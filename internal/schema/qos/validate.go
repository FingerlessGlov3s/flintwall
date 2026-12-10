package qos

import (
	"fmt"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/schema/ppp"
)

// Paths outside this package, named here so the firewall's schema can read the queues without a cycle.
const (
	zonePath     = "/firewall/zone"
	policyPath   = "/firewall/policy"
	fwSetPath    = "/firewall/settings"
	checkPath    = "/routing/check"
	vlanPath     = "/interface/vlan"
	ethernetPath = "/interface/ethernet"
	bondPath     = "/interface/bond"
)

// root is one shaper or HTB root that wants a device's root qdisc in one direction. dev is the
// device the qdisc goes on: the row's interface, or with attach-to-lower the bottom device beneath it.
type root struct {
	path, id, iface, dev, dir string
}

// device is where a shaper's qdisc goes, as the reconciler's Build works it out.
func device(c *schema.Config, ifn string, attachToLower bool) string {
	if attachToLower {
		if low := Lower(c, ifn); len(low) > 0 {
			return low[len(low)-1]
		}
	}
	return ifn
}

// roots lists every enabled shaper row and HTB root, which each want a root qdisc.
func roots(c *schema.Config) []root {
	var out []root
	for _, r := range c.Rows(ShaperPath) {
		if !r.Get("disabled").Bool() {
			ifn := r.Get("interface").Str()
			out = append(out, root{ShaperPath, r.ID, ifn, device(c, ifn, get(&Shaper, r, "attach-to-lower").Bool()), get(&Shaper, r, "direction").Str()})
		}
	}
	for _, r := range c.Rows(HTBPath) {
		if !r.Get("disabled").Bool() && r.Get("kind").Str() == "root" {
			ifn := r.Get("interface").Str()
			out = append(out, root{HTBPath, r.ID, ifn, ifn, get(&HTB, r, "direction").Str()})
		}
	}
	return out
}

// IngressIFBs maps each IFB the config's ingress rows use to the interface it serves, with the
// row that names it.
func IngressIFBs(c *schema.Config) map[string][2]string {
	out := map[string][2]string{}
	for _, r := range c.Rows(ShaperPath) {
		if !r.Get("disabled").Bool() && get(&Shaper, r, "direction").Str() == "ingress" {
			out[IFBName(r)] = [2]string{r.Get("interface").Str(), r.ID}
		}
	}
	for _, r := range c.Rows(HTBPath) {
		if !r.Get("disabled").Bool() && r.Get("kind").Str() == "root" && get(&HTB, r, "direction").Str() == "ingress" {
			out[AutoIFB(r.Get("interface").Str())] = [2]string{r.Get("interface").Str(), r.ID}
		}
	}
	return out
}

// Lower is the real device beneath an interface the config makes: a PPPoE client's interface, a
// VLAN's parent, followed down. The chain is every device on the way, nearest first. Empty when
// the config has nothing beneath it.
func Lower(c *schema.Config, name string) []string {
	var chain []string
	seen := map[string]bool{name: true}
	for {
		next := ""
		for _, r := range c.Rows(ppp.PPPoEPath) {
			if r.Get("name").Str() == name {
				next = r.Get("interface").Str()
			}
		}
		for _, r := range c.Rows(vlanPath) {
			if r.Get("name").Str() == name {
				next = r.Get("parent").Str()
			}
		}
		if next == "" || seen[next] {
			return chain
		}
		seen[next] = true
		chain = append(chain, next)
		name = next
	}
}

// ShapedUppers lists each interface a shaper or HTB root is on, whose packets a flowtable holding a
// device beneath it would take past the shaper: PPPoE and VLAN interfaces, with the devices beneath
// each. A row with attach-to-lower isn't here, as it shapes the device beneath.
func ShapedUppers(c *schema.Config) map[string][]string {
	out := map[string][]string{}
	for _, r := range c.Rows(ShaperPath) {
		if r.Get("disabled").Bool() || get(&Shaper, r, "attach-to-lower").Bool() {
			continue
		}
		if low := Lower(c, r.Get("interface").Str()); len(low) > 0 {
			out[r.Get("interface").Str()] = low
		}
	}
	for _, r := range c.Rows(HTBPath) {
		if r.Get("disabled").Bool() || r.Get("kind").Str() != "root" {
			continue
		}
		if low := Lower(c, r.Get("interface").Str()); len(low) > 0 {
			out[r.Get("interface").Str()] = low
		}
	}
	return out
}

func configured(c *schema.Config) map[string]string {
	out := iface.Names(c)
	for n, p := range ppp.Names(c) {
		out[n] = p
	}
	return out
}

func validateShaper(c *schema.RowCheck) {
	r := c.Row
	g := func(n string) schema.Value { return get(&Shaper, r, n) }
	name, dir := r.Get("interface").Str(), g("direction").Str()
	if r.Get("disabled").Bool() {
		return
	}
	offloadNotice(c, name)
	dev := device(c.Config, name, g("attach-to-lower").Bool())
	for _, o := range roots(c.Config) {
		if o.id == r.ID || o.dev != dev || o.dir != dir {
			continue
		}
		where := fmt.Sprintf("%s, %s", name, dir)
		if dev != name {
			where = fmt.Sprintf("%s, %s (%s attaches to %s)", dev, dir, name, dev)
		}
		if o.path == ShaperPath {
			c.Error("E-QOS-01", "interface", "duplicate", fmt.Sprintf("another shaper is on %s (%s)", where, o.iface))
		} else {
			c.Error("E-QOS-12", "interface", "htb-root", fmt.Sprintf("an HTB root is on %s, and both want its root qdisc", where))
		}
	}
	scheme := g("overhead-scheme").Str()
	if scheme == "raw" && !r.Get("overhead").IsZero() {
		c.Error("E-QOS-02", "overhead", "raw", "overhead-scheme=raw compensates nothing, so it contradicts an overhead")
	}
	if scheme == "raw" && r.Get("ether-vlan").Int() > 0 {
		c.Error("E-QOS-02", "ether-vlan", "raw", "overhead-scheme=raw compensates nothing, so it contradicts ether-vlan's 4 bytes a tag")
	}
	if s, ok := Schemes[scheme]; ok {
		if a := g("atm").Str(); a != "none" && a != s.ATM {
			c.Error("E-QOS-03", "atm", "scheme", fmt.Sprintf("overhead-scheme=%s fixes atm at %s", scheme, s.ATM))
		}
	}
	commonIFB(c, name)
	if dir == "ingress" {
		ifb := IFBName(r)
		for n, use := range IngressIFBs(c.Config) {
			if n == ifb && use[0] != name {
				c.Error("E-QOS-05", "ifb-name", "taken", fmt.Sprintf("%s is the IFB for %s already", ifb, use[0]))
			}
		}
		if p, ok := configured(c.Config)[ifb]; ok {
			c.Error("E-QOS-05", "ifb-name", "taken", fmt.Sprintf("%s already names an interface of %s", ifb, p))
		}
	}
	if g("attach-to-lower").Bool() && len(Lower(c.Config, name)) == 0 {
		c.Error("E-QOS-14", "attach-to-lower", "no-lower", name+" isn't a PPPoE or VLAN interface in the config, so there's no device beneath it")
	}
	for _, it := range r.Get("rate-by-check").Items() {
		check, _, ok := ParseCheckRate(it.Str())
		if !ok {
			c.Error("E-QOS-23", "rate-by-check", "rate", it.Str()+" isn't a check name, =, and a rate from 1 kbit to 1 Tbit, such as wan1=10M")
			continue
		}
		found := false
		for _, k := range c.Config.Rows(checkPath) {
			if k.Get("name").Str() == check {
				found = true
			}
		}
		if !found {
			c.Error("E-QOS-15", "rate-by-check", "no-check", "there's no /routing/check called "+check)
		}
	}
	if g("bandwidth").IsWord("unlimited") && !g("autorate-ingress").Bool() && len(r.Get("rate-by-check").Items()) == 0 {
		c.Warn("W-QOS-01", "bandwidth", "unlimited", fmt.Sprintf("Shaper on %s (%s) has no bandwidth set, so it does not shape. The queue will build in the upstream device instead.", name, dir))
	}
	if g("autorate-ingress").Bool() && dir == "egress" {
		c.Warn("W-QOS-02", "autorate-ingress", "egress", "autorate-ingress estimates from arriving traffic, which an egress shaper doesn't see")
	}
	if g("nat").Bool() {
		if fm := g("flow-mode").Str(); fm == "flowblind" || fm == "flows" {
			c.Warn("W-QOS-03", "nat", "flow-mode", "nat only matters with a host-aware flow-mode, and "+fm+" isn't one")
		} else if allStateless(c.Config, name) {
			c.Warn("W-QOS-03", "nat", "stateless", "every zone pair through "+name+" is stateless, so there's no conntrack entry for nat to look up")
		}
	}
	if !r.Get("fwmark").IsZero() {
		if dir == "ingress" {
			c.Warn("W-QOS-04", "fwmark", "ingress", "on ingress the firewall hasn't run yet, so no mark is set when CAKE reads it")
		} else if offloadOn(c.Config) {
			c.Warn("W-QOS-04", "fwmark", "offload", "flow offload is on, and an offloaded flow's packets skip mangle, so their mark isn't set")
		}
	}
	if g("wash").Bool() && g("diffserv").Str() != "besteffort" && dir == "egress" {
		c.Warn("W-QOS-05", "wash", "egress", "wash on egress clears DSCP after queuing, so what's downstream loses the markings")
	}
	if dir == "ingress" && !r.Get("ingress-mode").IsZero() && !r.Get("ingress-mode").Bool() {
		c.Warn("W-QOS-06", "ingress-mode", "off", "an ingress shaper with ingress-mode=no counts what it drops as not sent, so it shapes below the line's rate")
	}
	if hardwareOffload(c.Config) {
		c.Warn("W-QOS-07", "interface", "hardware-offload", "flow-offload=hardware-if-available: a flow in hardware never reaches the host's queues")
	}
}

// commonIFB is E-QOS-04: a shaper or HTB root on an IFB another row's ingress uses.
func commonIFB(c *schema.RowCheck, name string) {
	if use, ok := IngressIFBs(c.Config)[name]; ok {
		c.Error("E-QOS-04", "interface", "managed-ifb", fmt.Sprintf("%s is the IFB the core manages for %s's ingress", name, use[0]))
	}
}

func zoneOf(c *schema.Config, name string) string {
	for _, z := range c.Rows(zonePath) {
		if z.Get("disabled").Bool() {
			continue
		}
		for _, it := range z.Get("interfaces").Items() {
			if it.Str() == name {
				return z.ID
			}
		}
	}
	return ""
}

func allStateless(c *schema.Config, name string) bool {
	z := zoneOf(c, name)
	if z == "" {
		return false
	}
	n := 0
	for _, p := range c.Rows(policyPath) {
		if p.Get("disabled").Bool() || (p.Get("from").Str() != z && p.Get("to").Str() != z) {
			continue
		}
		n++
		if p.Get("tracking").Str() != "stateless" {
			return false
		}
	}
	return n > 0
}

func offloadOn(c *schema.Config) bool {
	s, ok := c.Row(fwSetPath, schema.SingletonID)
	if !ok || s.Get("flow-offload").Str() == "no" || s.Get("flow-offload").IsZero() {
		return false
	}
	for _, p := range c.Rows(policyPath) {
		if !p.Get("disabled").Bool() && p.Get("offload").Bool() {
			return true
		}
	}
	return false
}

func hardwareOffload(c *schema.Config) bool {
	s, ok := c.Row(fwSetPath, schema.SingletonID)
	return ok && s.Get("flow-offload").Str() == "hardware-if-available" && offloadOn(c)
}

func validateInterface(c *schema.RowCheck) {
	r := c.Row
	name := r.Get("interface").Str()
	if r.Get("disabled").Bool() {
		return
	}
	for _, o := range roots(c.Config) {
		if o.dev == name && o.dir == "egress" {
			c.Error("E-QOS-06", "interface", "shaped", name+" has a shaper or HTB root on egress, which owns its root qdisc")
		}
	}
	commonIFB(c, name)
	typ := get(&Interface, r, "type").Str()
	for field, types := range ParamTypes {
		if !r.Get(field).IsZero() && !slices.Contains(types, typ) {
			c.Error("E-QOS-07", field, "other-type", fmt.Sprintf("%s is for type=%s, and this is type=%s", field, strings.Join(types, " or "), typ))
		}
	}
	if !r.Get("limit").IsZero() && (typ == "noqueue" || typ == "pfifo_fast" || typ == "cake") {
		c.Error("E-QOS-07", "limit", "other-type", "type="+typ+" takes no limit")
	}
	if p, ok := r.Get("fq-priomap"), true; ok && !p.IsZero() && len(p.Items()) != 16 {
		c.Error("E-QOS-16", "fq-priomap", "length", "fq-priomap needs 16 bands, one for each priority")
	}
	if w := r.Get("fq-weights"); !w.IsZero() && len(w.Items()) != 3 {
		c.Error("E-QOS-16", "fq-weights", "length", "fq-weights needs 3, one for each band")
	}
	for _, f := range []string{"fq-buckets", "sfq-divisor"} {
		if v := r.Get(f); !v.IsZero() && v.Int()&(v.Int()-1) != 0 {
			c.Error("E-QOS-16", f, "power-of-2", f+" has to be a power of 2")
		}
	}
	if v := r.Get("tx-queue-len"); !v.IsZero() {
		for _, p := range []string{ethernetPath, vlanPath, bondPath, "/interface/bridge", "/interface/veth", "/interface/loopback"} {
			for _, o := range c.Config.Rows(p) {
				n := o.Get("name").Str()
				if p == ethernetPath && n == "" {
					n = o.Get("default-name").Str()
				}
				if n == name && !o.Get("tx-queue-len").IsZero() && o.Get("tx-queue-len").Int() != v.Int() {
					c.Error("E-QOS-17", "tx-queue-len", "differs", fmt.Sprintf("%s's own row sets tx-queue-len to %d", name, o.Get("tx-queue-len").Int()))
				}
			}
		}
	}
	if typ == "noqueue" && hasQueue(c.Config, name) {
		c.Warn("W-QOS-13", "type", "noqueue", "with noqueue, packets can't wait, so a busy link drops rather than queues")
	}
	if !get(&Interface, r, "multiqueue").Bool() && hasQueue(c.Config, name) {
		c.Warn("W-QOS-14", "multiqueue", "one-qdisc", "with multiqueue=no, one qdisc serves every transmit queue, and so every CPU's traffic, which can cost throughput")
	}
}

// hasQueue says an interface is a kind that has a transmit queue of its own: a port, a bond, a PPP
// session. VLANs, bridges, tunnels and the like have none.
func hasQueue(c *schema.Config, name string) bool {
	for _, o := range c.Rows(ethernetPath) {
		if o.Get("name").Str() == name || o.Get("default-name").Str() == name {
			return true
		}
	}
	for _, p := range []string{bondPath, ppp.PPPoEPath, ppp.L2TPPath} {
		for _, o := range c.Rows(p) {
			if o.Get("name").Str() == name {
				return true
			}
		}
	}
	return false
}

// rootOf follows a class's parents to its root row, or says why it can't.
func rootOf(c *schema.Config, r schema.Row) (schema.Row, string) {
	byName := map[string]schema.Row{}
	var tops []schema.Row
	for _, o := range c.Rows(HTBPath) {
		byName[o.Get("name").Str()] = o
		if o.Get("kind").Str() == "root" && !o.Get("disabled").Bool() {
			tops = append(tops, o)
		}
	}
	// root, as a parent, is the one root row there is. A row called root is that row.
	if _, named := byName["root"]; !named {
		if len(tops) == 1 {
			byName["root"] = tops[0]
		} else if r.Get("parent").Str() == "root" {
			return schema.Row{}, "ambiguous"
		}
	}
	seen := map[string]bool{}
	cur := r
	for cur.Get("kind").Str() == "class" {
		if seen[cur.ID] {
			return schema.Row{}, "cycle"
		}
		seen[cur.ID] = true
		p := cur.Get("parent").Str()
		if p == "" {
			return schema.Row{}, "no-parent"
		}
		next, ok := byName[p]
		if !ok {
			return schema.Row{}, "unknown"
		}
		cur = next
	}
	return cur, ""
}

// RootOf is a class's root row, by following parents.
func RootOf(c *schema.Config, r schema.Row) (schema.Row, bool) {
	root, why := rootOf(c, r)
	return root, why == ""
}

var rootOnly = []string{"interface", "default-class", "r2q", "direct-qlen", "hw-offload"}
// classOnly are a class's settings, which a root refuses. They are two groups: classShared are
// a class's whether or not it has classes under it, and leafOnly only mean something on a class
// with nothing under it (the kernel sets them on a leaf alone), so an inner class refuses them.
var classShared = []string{"parent", "rate", "ceil", "burst", "cburst", "prio", "quantum", "overhead", "mpu", "linklayer"}
var leafOnly = []string{"packet-mark", "leaf-qdisc",
	"fq-codel-limit", "fq-codel-flows", "fq-codel-target", "fq-codel-interval", "fq-codel-quantum", "fq-codel-ecn", "fq-codel-ce-threshold",
	"fq-codel-ce-threshold-selector", "fq-codel-memory-limit", "fq-codel-drop-batch"}

// cakeLeaf are a class's cake- settings, for a leaf whose leaf-qdisc is cake.
var cakeLeaf = []string{"cake-flow-mode", "cake-nat", "cake-wash", "cake-split-gso", "cake-ack-filter", "cake-ingress-mode", "cake-diffserv",
	"cake-rtt", "cake-target", "cake-overhead-scheme", "cake-ether-vlan", "cake-overhead", "cake-mpu", "cake-atm", "cake-fwmark", "cake-memlimit"}

var classOnly []string

func init() {
	leafOnly = append(leafOnly, cakeLeaf...)
	classOnly = append(append(classOnly, classShared...), leafOnly...)
}

// HasChildren says whether an HTB class has classes under it.
func HasChildren(c *schema.Config, name string) bool {
	for _, o := range c.Rows(HTBPath) {
		if !o.Get("disabled").Bool() && o.Get("kind").Str() == "class" && o.Get("parent").Str() == name {
			return true
		}
	}
	return false
}

func validateHTB(c *schema.RowCheck) {
	r := c.Row
	if r.Get("disabled").Bool() {
		return
	}
	g := func(n string) schema.Value { return get(&HTB, r, n) }
	name := r.Get("name").Str()
	if r.Get("kind").Str() == "root" {
		for _, f := range classOnly {
			if !r.Get(f).IsZero() {
				c.Error("E-QOS-21", f, "class-only", f+" is a class's, and this is a root")
			}
		}
		ifn := r.Get("interface").Str()
		offloadNotice(c, ifn)
		if ifn == "" {
			c.Error("E-QOS-18", "interface", "required", "a root needs an interface")
			return
		}
		dir := g("direction").Str()
		for _, o := range roots(c.Config) {
			if o.id == r.ID || o.dev != ifn || o.dir != dir {
				continue
			}
			if o.path == HTBPath {
				c.Error("E-QOS-01", "interface", "duplicate", fmt.Sprintf("another HTB root is on %s, %s", ifn, dir))
			} else {
				c.Error("E-QOS-12", "interface", "shaper", fmt.Sprintf("a shaper is on %s, %s, and both want its root qdisc", ifn, dir))
			}
		}
		commonIFB(c, ifn)
		if dir == "ingress" {
			ifb := AutoIFB(ifn)
			if p, ok := configured(c.Config)[ifb]; ok {
				c.Error("E-QOS-05", "interface", "taken", fmt.Sprintf("%s, its IFB, already names an interface of %s", ifb, p))
			}
		}
		def := r.Get("default-class").Str()
		if def == "" {
			c.Warn("W-QOS-10", "default-class", "none", "with no default-class, traffic no filter classifies goes to HTB's direct queue, unshaped")
		} else {
			ok := false
			for _, o := range c.Config.Rows(HTBPath) {
				if o.Get("name").Str() == def && o.Get("kind").Str() == "class" && !o.Get("disabled").Bool() {
					if top, why := rootOf(c.Config, o); why == "" && top.ID == r.ID {
						ok = true
					}
				}
			}
			if !ok {
				c.Error("E-QOS-20", "default-class", "unknown", "there's no class "+def+" under this root")
			}
		}
		if hardwareOffload(c.Config) {
			c.Warn("W-QOS-07", "interface", "hardware-offload", "flow-offload=hardware-if-available: a flow in hardware never reaches the host's queues")
		}
		return
	}
	for _, f := range rootOnly {
		if !r.Get(f).IsZero() {
			c.Error("E-QOS-21", f, "root-only", f+" is a root's, and this is a class")
		}
	}
	if r.Get("rate").IsZero() {
		c.Error("E-QOS-19", "rate", "required", "a class needs a rate")
	}
	if r.Get("parent").IsZero() {
		c.Error("E-QOS-19", "parent", "required", "a class needs a parent: a class's name, or root")
	}
	if ceil := r.Get("ceil"); !ceil.IsZero() && ceil.Int() < r.Get("rate").Int() {
		c.Error("E-QOS-11", "ceil", "below-rate", "ceil is below rate")
	}
	// HTB keeps a burst as the time it takes at the rate, in 64 ns ticks of a 32-bit field: 274.8
	// seconds is the most, and past it the number wraps to one the operator never typed.
	rate := r.Get("rate").Int()
	capRate := rate
	if ceil := r.Get("ceil"); !ceil.IsZero() {
		capRate = ceil.Int()
	}
	for _, b := range []struct {
		field string
		rate  int64
		of    string
	}{{"burst", rate, "rate"}, {"cburst", capRate, "ceil (or rate, with no ceil)"}} {
		if v := r.Get(b.field); !v.IsZero() && !v.IsWord("auto") && b.rate > 0 && v.Int() > MaxBurst(b.rate) {
			c.Error("E-QOS-24", b.field, "too-long", fmt.Sprintf("%s is more than HTB can keep at this %s: the most is %d bytes, 270 seconds' worth", b.field, b.of, MaxBurst(b.rate)))
		}
	}
	top, why := rootOf(c.Config, r)
	switch why {
	case "cycle":
		c.Error("E-QOS-13", "parent", "cycle", "following parent from "+name+" comes back to it")
	case "unknown":
		c.Error("E-QOS-13", "parent", "unknown", "parent names no row of /queue/htb")
	case "ambiguous":
		c.Error("E-QOS-13", "parent", "ambiguous", "there's more than one root, so parent has to name one")
	}
	if why == "" && top.Get("disabled").Bool() {
		c.Error("E-QOS-13", "parent", "disabled", "its root, "+top.Get("name").Str()+", is disabled")
	}
	if !HasChildren(c.Config, name) {
		validateLeafCake(c, top, why == "")
	}
	if HasChildren(c.Config, name) {
		// prio and quantum too: (code) htb_change_class sets them only on a leaf, so the kernel
		// would keep an inner class's from when it had nothing under it.
		for _, f := range append([]string{"prio", "quantum"}, leafOnly...) {
			if v := r.Get(f); !v.IsZero() && !(f == "prio" && v.Int() == 0) {
				c.Error("E-QOS-21", f, "not-leaf", f+" is for a class with nothing under it, and "+name+" has classes under it")
			}
		}
		total := int64(0)
		for _, o := range c.Config.Rows(HTBPath) {
			if !o.Get("disabled").Bool() && o.Get("kind").Str() == "class" && o.Get("parent").Str() == name {
				total += o.Get("rate").Int()
			}
		}
		if rate := r.Get("rate").Int(); rate > 0 && total > rate {
			c.Warn("W-QOS-12", "rate", "oversubscribed", fmt.Sprintf("the classes under %s are guaranteed %d bit/s between them, more than its own %d, so the guarantee isn't real", name, total, rate))
		}
	}
}

// offloadNotice is N-QOS-01: with the flowtable's devices on auto, the devices beneath a shaped
// interface are left out of it. A VLAN's flows then go through the firewall's slow path and the
// shaper. A PPP session's interface is itself in the flowtable when its zone is, and its flows are
// offloaded on it, where its qdiscs still see them both ways (measured, scaling round 2 part C).
func offloadNotice(c *schema.RowCheck, ifn string) {
	if len(ShapedUppers(c.Config)[ifn]) == 0 {
		return
	}
	set, ok := c.Config.Row("/firewall/settings", schema.SingletonID)
	if !ok {
		return
	}
	devs := set.Get("flow-offload-devices")
	if set.Get("flow-offload").Str() == "no" || set.Get("flow-offload").IsZero() || !(devs.IsZero() || devs.IsWord("auto")) {
		return
	}
	for _, p := range c.Config.Rows("/firewall/policy") {
		if !p.Get("disabled").Bool() && p.Get("offload").Bool() {
			if _, session := ppp.Names(c.Config)[ifn]; session {
				c.Notice("N-QOS-01", "interface", "offload-skipped", fmt.Sprintf("%s has a shaper, so the devices beneath it are left out of the flowtable: its flows are offloaded on %s itself, which keeps them in its shaper", ifn, ifn))
				return
			}
			c.Notice("N-QOS-01", "interface", "offload-skipped", fmt.Sprintf("%s has a shaper, so the devices beneath it are left out of the flowtable and flows on it aren't offloaded", ifn))
			return
		}
	}
}

// validateLeafCake checks a leaf's cake- settings (A-831) the way validateShaper checks a shaper's:
// the same rules, on the same settings. top is the class's root, when it has one.
func validateLeafCake(c *schema.RowCheck, top schema.Row, haveTop bool) {
	r := c.Row
	if get(&HTB, r, "leaf-qdisc").Str() != "cake" {
		for _, f := range cakeLeaf {
			if !r.Get(f).IsZero() {
				c.Error("E-QOS-22", f, "not-cake", f+" is for a leaf whose leaf-qdisc is cake, and this one's is "+get(&HTB, r, "leaf-qdisc").Str())
			}
		}
		return
	}
	g := func(n string) schema.Value { return get(&HTB, r, n) }
	scheme := g("cake-overhead-scheme").Str()
	if scheme == "raw" && !r.Get("cake-overhead").IsZero() {
		c.Error("E-QOS-02", "cake-overhead", "raw", "cake-overhead-scheme=raw compensates nothing, so it contradicts a cake-overhead")
	}
	if scheme == "raw" && r.Get("cake-ether-vlan").Int() > 0 {
		c.Error("E-QOS-02", "cake-ether-vlan", "raw", "cake-overhead-scheme=raw compensates nothing, so it contradicts cake-ether-vlan's 4 bytes a tag")
	}
	if s, ok := Schemes[scheme]; ok {
		if a := g("cake-atm").Str(); a != "none" && a != s.ATM {
			c.Error("E-QOS-03", "cake-atm", "scheme", fmt.Sprintf("cake-overhead-scheme=%s fixes cake-atm at %s", scheme, s.ATM))
		}
	}
	dir, ifn := "egress", ""
	if haveTop {
		dir, ifn = get(&HTB, top, "direction").Str(), top.Get("interface").Str()
	}
	if g("cake-nat").Bool() {
		if fm := g("cake-flow-mode").Str(); fm == "flowblind" || fm == "flows" {
			c.Warn("W-QOS-03", "cake-nat", "flow-mode", "cake-nat only matters with a host-aware cake-flow-mode, and "+fm+" isn't one")
		} else if ifn != "" && allStateless(c.Config, ifn) {
			c.Warn("W-QOS-03", "cake-nat", "stateless", "every zone pair through "+ifn+" is stateless, so there's no conntrack entry for cake-nat to look up")
		}
	}
	if !r.Get("cake-fwmark").IsZero() {
		if dir == "ingress" {
			c.Warn("W-QOS-04", "cake-fwmark", "ingress", "on ingress the firewall hasn't run yet, so no mark is set when CAKE reads it")
		} else if offloadOn(c.Config) {
			c.Warn("W-QOS-04", "cake-fwmark", "offload", "flow offload is on, and an offloaded flow's packets skip mangle, so their mark isn't set")
		}
	}
	if g("cake-wash").Bool() && g("cake-diffserv").Str() != "besteffort" && dir == "egress" {
		c.Warn("W-QOS-05", "cake-wash", "egress", "cake-wash on egress clears DSCP after queuing, so what's downstream loses the markings")
	}
	if dir == "ingress" && !r.Get("cake-ingress-mode").IsZero() && !r.Get("cake-ingress-mode").Bool() {
		c.Warn("W-QOS-06", "cake-ingress-mode", "off", "an ingress leaf with cake-ingress-mode=no counts what it drops as not sent, so it shapes below the line's rate")
	}
}

// MaxBurst is the most bytes of burst HTB can keep at a rate in bits a second: 270 seconds of it, a
// little under the 274.8 its 32-bit tick field holds.
func MaxBurst(rateBits int64) int64 { return rateBits / 8 * 270 }
