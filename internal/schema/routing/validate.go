package routing

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

const (
	// The clients whose defaults a check can withdraw, by path, as their packages import this one.
	dhcp4ClientPath = "/ip/dhcp-client"
	pppoeClientPath = "/interface/pppoe-client"
	l2tpClientPath  = "/interface/l2tp-client"
	settingsPath    = "/ip/settings/interface"
	settings6Path   = "/ipv6/settings/interface"
	// RoutingMarkField is the routing mark's place in the packet mark. See firewall.md.
	RoutingMarkField = uint32(0xff) << 12
	// CheckReservedMarks are the packet mark's bits a check's own fwmark may not use: the routing
	// marks, the return path's field (bits 24 to 28) and the tools' probe marks (bits 29 to 31,
	// A-515), which Flintwall's rules match on.
	CheckReservedMarks = RoutingMarkField | uint32(0x1f)<<24 | uint32(0x7)<<29
	// ManagedPrefix starts the name of every table Flintwall keeps by itself, so none can
	// be mistaken for a row.
	ManagedPrefix = "return-"
	// UnderlayPrefix starts the name of an L2TP client's own underlay table, underlay-<client>,
	// which Flintwall keeps by itself too (A-751).
	UnderlayPrefix = "underlay-"
)

// builtinTable reports main, local or default.
func builtinTable(name string) bool { return name == "main" || name == "local" || name == "default" }

// RuleFamilies says which families a rule runs on: 4, 6 or both.
func RuleFamilies(fam, src, dst string) []int {
	switch fam {
	case "ipv4":
		return []int{4}
	case "ipv6":
		return []int{6}
	case "both":
		return []int{4, 6}
	}
	for _, s := range []string{src, dst} {
		if p, err := netip.ParsePrefix(s); err == nil {
			if p.Addr().Is4() {
				return []int{4}
			}
			return []int{6}
		}
	}
	return []int{4, 6}
}

func ruleFamilies(r schema.Row) []int {
	return RuleFamilies(r.Get("family").Str(), r.Get("src-address").Str(), r.Get("dst-address").Str())
}

func tableUsers(c *schema.Config, id string) (rules []schema.Row) {
	for _, r := range c.Rows(Rule.Path) {
		if r.Get("table").Str() == id && !r.Get("disabled").Bool() {
			rules = append(rules, r)
		}
	}
	return rules
}

func isLookupOnly(r schema.Row) bool { return r.Get("action").Str() == "lookup-only-in-table" }

func validateTable(c *schema.RowCheck) {
	name := c.Row.Get("name").Str()
	if builtinTable(name) {
		c.Error("E-TABLE-BUILTIN", "name", "built-in", name+" is built in, and shows in the kernel view")
	}
	for _, p := range []string{ManagedPrefix, UnderlayPrefix} {
		if strings.HasPrefix(name, p) {
			c.Error("E-TABLE-MANAGED", "name", "managed-name", "names starting "+p+" are kept for the tables Flintwall manages itself")
		}
	}
	if v := c.Get("table-id"); !v.IsWord("auto") {
		id := v.Int()
		if id >= 253 && id <= 255 {
			c.Error("E-TABLE-ID", "table-id", "reserved", "253 to 255 are default, main and local")
		}
		if id >= 1000 {
			c.Warn("W-TABLE-ID", "table-id", "auto-range", "this is inside the range numbers are handed out from, so it may be refused later if one has that number")
		}
		for _, o := range c.Config.Rows(Table.Path) {
			if o.ID != c.Row.ID && o.Get("table-id") == v {
				c.Error("E-TABLE-ID", "table-id", "duplicate", "another table has this number")
			}
		}
	}
	for _, u := range tableUsers(c.Config, c.Row.ID) {
		if !c.Get("fib").Bool() {
			c.Error("E-TABLE-FIB", "fib", "rule-needs-it", "a rule uses this table, and with fib=no nothing could forward")
		}
		if !isLookupOnly(u) {
			continue
		}
		if c.Get("terminal").Str() == "none" {
			c.Error("E-TABLE-TERMINAL", "terminal", "rule-needs-it", "a lookup-only-in-table rule uses this table, and it would fall through with no terminal")
		}
		tf := c.Get("terminal-family").Str()
		for _, fam := range ruleFamilies(u) {
			if tf == "ipv4" && fam == 6 || tf == "ipv6" && fam == 4 {
				c.Error("E-TABLE-TERMINAL", "terminal-family", "rule-needs-it", "a lookup-only-in-table rule of the other family uses this table")
			}
		}
	}
}

// Gateways reads a route's gateway list.
func Gateways(r schema.Row) []string {
	items := r.Get("gateway").Items()
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.Str()
	}
	return out
}

func refusedVRF(c *schema.RowCheck) {
	if v := c.Row.Get("vrf").Str(); v != "" && v != "main" {
		c.Error("E-NOT-YET", "vrf", "no-such-vrf", "VRFs aren't built yet, so only main can be named, and this would do nothing")
	}
}

func familyOf(a netip.Addr) int {
	if a.Is4() {
		return 4
	}
	return 6
}

// configHasAddress reports whether a row puts this address on the box.
func configHasAddress(c *schema.Config, a netip.Addr) bool {
	for _, r := range ipfam.Addresses(c) {
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && p.Addr() == a && !r.Get("disabled").Bool() {
			return true
		}
	}
	return false
}

func tunnelNames(c *schema.Config) map[string]bool {
	out := map[string]bool{}
	for _, o := range []*schema.Object{&iface.WireGuard, &iface.GRE, &iface.IPIP, &iface.SIT, &iface.VXLAN} {
		for _, r := range c.Rows(o.Path) {
			out[r.Get("name").Str()] = true
		}
	}
	return out
}

func validateRoute(c *schema.RowCheck) {
	refusedVRF(c)
	dst, err := netip.ParsePrefix(c.Row.Get("dst-address").Str())
	if err != nil {
		return // the required check says so
	}
	if dst.Addr().Is4In6() {
		c.Error("E-ROUTE-MAPPED", "dst-address", "mapped", "a route can't be to an IPv4-mapped prefix")
		return
	}
	fam := familyOf(dst.Addr())
	kind := c.Get("type").Str()
	// The family's own fields are only on its table (A-5217), so E-ROUTE-V4 and E-ROUTE-V6 are retired: the
	// field types refuse the other family's destination, and an IPv4 field is not on /ipv6/route.
	if v := c.Row.Get("realm").Str(); v != "" && !realmOK(v) {
		c.Error("E-ROUTE-REALM", "realm", "range", "a realm runs from 0 to 65535")
	}
	if !c.Row.Get("src-address").IsZero() {
		for _, o := range ipfam.Routes(c.Config) {
			if o.ID != c.Row.ID && o.Get("dst-address") == c.Row.Get("dst-address") && o.Get("src-address").IsZero() &&
				o.Get("routing-table").String() == c.Row.Get("routing-table").String() && !o.Get("disabled").Bool() {
				c.Warn("W-ROUTE-SHADOW", "src-address", "shadows-plain", "with a source route to this destination, the kernel stops using the one without a source: traffic from anywhere else takes a less specific route, such as the default")
				break
			}
		}
	}
	if c.Get("tos").Int()&3 != 0 {
		c.Error("E-ROUTE-TOS", "tos", "ecn-bits", "the kernel takes only a DS field with ECN's two bits 0, such as 16")
	}
	gws := Gateways(c.Row)
	nh := c.Row.Get("nexthop-group").Str() != ""
	routeNexthop(c, fam)
	if kind != "unicast" && len(gws) > 0 {
		c.Error("E-ROUTE-GW", "gateway", "type-takes-none", "a "+kind+" route has no gateway")
	}
	if kind == "unicast" && len(gws) == 0 && !nh {
		c.Error("E-ROUTE-GW", "gateway", "required", "a unicast route needs a gateway or a nexthop-group")
	}
	interfaceOnly := len(gws) > 0
	for _, g := range gws {
		a, dev := schema.SplitGateway(g)
		if !a.IsValid() {
			if c.Get("onlink").Bool() {
				c.Error("E-ROUTE-ONLINK", "onlink", "needs-address", "onlink is about a gateway's address, and this one is only an interface")
			}
			continue
		}
		interfaceOnly = false
		if a.Is4In6() {
			c.Error("E-ROUTE-GW", "gateway", "mapped", "a gateway can't be an IPv4-mapped address")
			continue
		}
		if familyOf(a) != fam {
			c.Error("E-ROUTE-GW", "gateway", "family", "a gateway has to be the same family as dst-address")
		}
		if a.Is6() && a.IsLinkLocalUnicast() && dev == "" {
			c.Error("E-ROUTE-GW", "gateway", "link-local-needs-interface", "a link-local gateway means nothing without an interface: write address%interface")
		}
		if c.Get("onlink").Bool() && dev == "" {
			c.Error("E-ROUTE-ONLINK", "onlink", "needs-interface", "onlink needs an interface in the gateway: write address%interface")
		}
	}
	// Found by test: the kernel refuses this with EINVAL, as it has no way to multipath over IPv6
	// with a device alone.
	if fam == 6 && len(gws) > 1 {
		for _, g := range gws {
			if a, _ := schema.SplitGateway(g); !a.IsValid() {
				c.Error("E-ROUTE-MULTIPATH", "gateway", "ipv6-device", "IPv6 can only multipath between gateways with addresses, and this one is only an interface")
			}
		}
	}
	if len(gws) > 0 && kind == "unicast" {
		routeGatewayWarnings(c, gws, dst)
	}
	if w := c.Row.Get("weight").Items(); len(w) > 0 && len(w) != len(gws) {
		c.Error("E-ROUTE-WEIGHT", "weight", "length", "weight needs one value per gateway")
	}
	switch c.Get("check-gateway").Str() {
	case "arp":
		c.Error("E-NOT-YET", "check-gateway", "not-built", "arp isn't built yet, so it would do nothing. icmp is")
	case "bfd":
		c.Error("E-NOT-YET", "check-gateway", "needs-bfd", "the route side of bfd, withdrawing a route while its BFD session is down, is not built, so it would do nothing. icmp works now")
	case "icmp":
		if interfaceOnly {
			c.Error("E-ROUTE-CHECK", "check-gateway", "interface-gateway", "an interface gateway has no address to test. Use check")
		}
		if kind != "unicast" {
			c.Error("E-ROUTE-CHECK", "check-gateway", "no-gateway", "this route has no gateway to test")
		}
	}
	if iface, pool, ok := SplitAtPool(c.Row.Get("pref-src").Str()); ok {
		n := 0
		for _, a := range ipfam.Addresses(c.Config) {
			if a.Get("interface").Str() == iface && a.Get("from-pool").Str() == pool {
				n++
			}
		}
		switch {
		case fam != 6:
			c.Error("E-ROUTE-SRC", "pref-src", "pool-on-ipv4", "a pool is IPv6, so <interface>@<pool> is for an IPv6 route")
		case n != 1:
			c.Error("E-ROUTE-SRC", "pref-src", "pool-address", fmt.Sprintf("%s has %d addresses from pool %s, and this needs exactly one", iface, n, pool))
		}
	} else if s := c.Row.Get("pref-src").Str(); s != "" {
		a, err := netip.ParseAddr(s)
		if err == nil && familyOf(a) != fam {
			c.Error("E-ROUTE-SRC", "pref-src", "family", "pref-src has to be the same family as dst-address")
		} else if err == nil && !configHasAddress(c.Config, a) {
			c.Warn("W-ROUTE-SRC", "pref-src", "not-local", "no row puts this address on the box. The route waits until it's local")
		}
	}
	if !c.Row.Get("advmss").IsZero() {
		c.Warn("W-ROUTE-ADVMSS", "advmss", "local-only", "this only affects TCP from this box. Forwarded traffic is clamped by the firewall")
	}
	// Only when set by hand: it's on by default, and a route with no check has nothing for it to do.
	if c.Row.Get("flush-on-withdraw").Bool() && c.Row.Get("check").IsZero() && !c.Get("check-gateway").IsWord("icmp") {
		c.Warn("W-ROUTE-FLUSH", "flush-on-withdraw", "no-check", "nothing withdraws this route: flush-on-withdraw acts only when a check or check-gateway takes it out")
	}
	if kind != "unicast" {
		for _, a := range ipfam.Addresses(c.Config) {
			if p, err := netip.ParsePrefix(a.Get("address").Str()); err == nil && p.Masked().Overlaps(dst) && p.Bits() < p.Addr().BitLen() {
				c.Warn("W-ROUTE-CONNECTED", "dst-address", "overlaps-connected", "this "+kind+" overlaps a connected network, "+p.Masked().String())
			}
		}
	}
	mergeRules(c, dst)
}

func routeGatewayWarnings(c *schema.RowCheck, gws []string, dst netip.Prefix) {
	names := iface.Names(c.Config)
	// A PPP client's session interface is named by its own row, which this package can't import
	// (ppp imports routing): a route through it is through a known interface, not a missing one
	for _, p := range []string{"/interface/pppoe-client", "/interface/l2tp-client"} {
		for _, r := range c.Config.Rows(p) {
			names[r.Get("name").Str()] = p
		}
	}
	for _, g := range gws {
		a, dev := schema.SplitGateway(g)
		if dev != "" {
			if p, known := names[dev]; !known {
				c.Warn("W-ROUTE-IFACE", "gateway", "unknown", "no row defines "+dev+". It's saved, and shows interface-missing until an interface of this name appears")
			} else if p == iface.Loopback.Path && dst.Bits() < dst.Addr().BitLen() {
				c.Warn("W-ROUTE-LOOPBACK", "gateway", "loopback", "traffic sent out a loopback is discarded")
			}
		}
		if a.IsValid() && !c.Get("onlink").Bool() && !(a.Is6() && a.IsLinkLocalUnicast()) && !gatewayResolves(c.Config, a, dev, c.Row.ID, c.Get("target-scope").Int()) {
			c.Warn("W-ROUTE-RESOLVE", "gateway", "unresolved", "nothing configured reaches this gateway, so the route waits with gateway-unresolved")
		}
		if !a.IsValid() && dev != "" && dst.Addr().Is4() && !c.Row.Get("pref-src").IsZero() {
			arpIgnoreWarning(c, dev)
		}
	}
}

// arpIgnoreWarning is the address-less VLAN: its host asks for the router's address on a loopback,
// and an explicit arp-ignore means nobody answers.
func arpIgnoreWarning(c *schema.RowCheck, dev string) {
	for _, r := range ipfam.Addresses(c.Config) {
		if r.Get("interface").Str() == dev {
			if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && p.Addr().Is4() {
				return
			}
		}
	}
	for _, s := range c.Config.Rows(settingsPath) {
		if s.Get("interface").Str() != dev {
			continue
		}
		if v := s.Get("arp-ignore").Str(); v != "" && v != "auto" && v != "0" {
			c.Warn("W-ROUTE-ARP", "gateway", "arp-ignore", dev+" has no address of its own, so its host's gateway is one of this box's other addresses, and arp-ignore="+v+" stops the reply")
		}
	}
}

// gatewayResolves is the same question the reconciler asks, of what's in the config alone: an
// address that's about to be made counts, and a dynamic one can't be known here, which is why
// the answer is only a warning.
func gatewayResolves(c *schema.Config, a netip.Addr, dev, self string, target int64) bool {
	for _, r := range ipfam.Addresses(c) {
		if r.Get("disabled").Bool() || dev != "" && r.Get("interface").Str() != dev {
			continue
		}
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && p.Masked().Contains(a) {
			return true
		}
		if n, err := netip.ParseAddr(r.Get("network").Str()); err == nil && n == a {
			return true
		}
	}
	for _, r := range ipfam.Routes(c) {
		if r.ID == self || r.Get("disabled").Bool() {
			continue
		}
		if p, err := netip.ParsePrefix(r.Get("dst-address").Str()); err == nil && p.Contains(a) {
			scope := int64(30)
			if v := r.Get("scope"); !v.IsZero() {
				scope = v.Int()
			}
			if scope <= target {
				return true
			}
		}
	}
	return false
}

// mergeRules: separate rows with one table, destination and distance are one kernel route, as
// the kernel's key allows only one, so everything else about them has to agree.
func mergeRules(c *schema.RowCheck, dst netip.Prefix) {
	table := c.Get("routing-table").Str()
	dist := c.Get("distance").Int()
	if c.Get("disabled").Bool() {
		return
	}
	mine := Gateways(c.Row)
	// The rows of this key, from an index made once for the config.
	for _, o := range schema.Derived(c.Config, mergeIndexKey{}, buildMergeIndex)[mergeKey(table, dst.String(), dist)] {
		if o.ID == c.Row.ID {
			continue
		}
		okind := o.Get("type").Str()
		if okind == "" {
			okind = "unicast"
		}
		if okind != c.Get("type").Str() {
			c.Error("E-ROUTE-MERGE", "type", "same-key", "another route has this table, destination and distance with a different type, and the kernel keeps only one")
			continue
		}
		if okind != "unicast" {
			c.Error("E-ROUTE-DUP", "dst-address", "duplicate", "another route has this table, destination, distance and type")
			continue
		}
		for _, field := range MergedSettings {
			if settingOf(c, o, field) != settingOf(c, c.Row, field) {
				msg := "another route has this table, destination and distance, so they're one kernel route, and they disagree on this"
				if field == "ha-role" {
					msg += ". Give the standby's route another distance, so it's a route of its own with its own role"
				}
				c.Error("E-ROUTE-MERGE", field, "same-key", msg)
			}
		}
		if (o.Get("nexthop-group").Str() != "") != (c.Row.Get("nexthop-group").Str() != "") {
			c.Error("E-ROUTE-MERGE", "nexthop-group", "same-key", "another route has this table, destination and distance, and one of them sends by a nexthop and the other by a gateway: the route goes by the nexthop and the gateway is never used")
		}
		for _, g := range Gateways(o) {
			if a, _ := schema.SplitGateway(g); dst.Addr().Is6() && !a.IsValid() {
				c.Error("E-ROUTE-MULTIPATH", "gateway", "ipv6-device", "these rows are one multipath route, and IPv6 can only multipath between gateways with addresses")
			}
			if slices.Contains(mine, g) {
				c.Error("E-ROUTE-DUP", "gateway", "duplicate", "another route has this table, destination, distance and gateway")
			}
		}
	}
}

func parsePorts(s string) (lo, hi int, ok bool) {
	a, b, ranged := strings.Cut(s, "-")
	lo, err := strconv.Atoi(a)
	if err != nil {
		return 0, 0, false
	}
	hi = lo
	if ranged {
		if hi, err = strconv.Atoi(b); err != nil {
			return 0, 0, false
		}
	}
	return lo, hi, lo >= 0 && hi <= 65535 && lo <= hi
}

// gotoAfter says whether a goto's target comes after the rule, in the order preferences are given
// out: rules ahead of VRFs first, then the rest, each in list order.
func gotoAfter(c *schema.RowCheck, target string) bool {
	rank := schema.Derived(c.Config, ruleRankKey{}, func(cfg *schema.Config) map[string]int {
		rank := map[string]int{}
		n := 0
		for _, front := range []bool{true, false} {
			for _, r := range cfg.Rows(Rule.Path) {
				isFront := r.Get("before-vrf").Bool() || r.Get("vrf").Str() != "" && r.Get("vrf").Str() != "main"
				if isFront == front {
					rank[r.ID] = n
					n++
				}
			}
		}
		return rank
	})
	t, ok := rank[target]
	return ok && t > rank[c.Row.ID]
}

func validateRule(c *schema.RowCheck) {
	refusedVRF(c)
	action := c.Get("action").Str()
	lookup := action == "lookup" || action == "lookup-only-in-table"
	tableV := c.Row.Get("table")
	src, dst := c.Row.Get("src-address").Str(), c.Row.Get("dst-address").Str()
	fams := RuleFamilies(c.Get("family").Str(), src, dst)
	gotoV := c.Row.Get("goto").Str()
	if gotoV != "" {
		switch {
		case action != "lookup":
			c.Error("E-RULE-GOTO", "goto", "action", "a goto jumps rather than looking up, so it goes with action lookup and no table")
		case !tableV.IsZero():
			c.Error("E-RULE-GOTO", "goto", "with-table", "a goto jumps rather than looking up, so it takes no table")
		case !gotoAfter(c, gotoV):
			c.Error("E-RULE-GOTO", "goto", "backward", "a goto has to jump to a rule after this one, as the kernel refuses a jump back")
		}
	}
	if !c.Row.Get("dscp").IsZero() && !c.Row.Get("tos").IsZero() {
		c.Error("E-RULE-DSCP", "dscp", "with-tos", "dscp and tos are the same field, so only one can be set")
	}
	if !c.Row.Get("flow-label").IsZero() && slices.Contains(fams, 4) {
		c.Error("E-RULE-FLOWLABEL", "flow-label", "ipv6-only", "only IPv6 has a flow label, so set family to ipv6")
	}
	if lookup && tableV.IsZero() && gotoV == "" {
		c.Error("E-RULE-TABLE", "table", "required", action+" needs a table")
	}
	if !lookup && !tableV.IsZero() {
		c.Error("E-RULE-TABLE", "table", "action-takes-none", action+" ends the search, and takes no table")
	}
	if action == "lookup-only-in-table" {
		for _, f := range []string{"suppress-prefixlength", "suppress-ifgroup"} {
			if !c.Row.Get(f).IsZero() {
				c.Error("E-RULE-SUPPRESS", f, "would-fall-through", "the terminal is a /0, so a suppression would let this lookup miss")
			}
		}
		if builtinTable(tableV.Str()) {
			c.Error("E-RULE-TABLE", "table", "built-in", "main, local and default can't be a fail-closed table. Use lookup, or a table of its own")
		}
	}
	if lookup && !tableV.IsZero() && !builtinTable(tableV.Str()) {
		if t, ok := c.Config.Row(Table.Path, tableV.Str()); ok {
			if t.Get("disabled").Bool() {
				c.Error("E-RULE-TABLE", "table", "disabled", "this table is disabled")
			}
			if !t.Get("fib").IsZero() && !t.Get("fib").Bool() {
				c.Error("E-RULE-TABLE", "table", "fib-off", "this table has fib=no, so nothing could forward")
			}
			if action == "lookup-only-in-table" && t.Get("terminal").Str() == "none" {
				c.Error("E-RULE-TABLE", "table", "no-terminal", "this table has terminal=none, so the lookup could fall through")
			}
			if action == "lookup" {
				failOpenWarning(c, tableV.Str(), fams)
			}
		}
	}
	if !c.Row.Get("routing-mark").IsZero() && !c.Row.Get("fwmark").IsZero() {
		c.Error("E-RULE-MARK", "routing-mark", "both", "routing-mark and fwmark can't both be set")
	}
	if !c.Row.Get("fwmask").IsZero() && c.Row.Get("fwmark").IsZero() {
		c.Error("E-RULE-MARK", "fwmask", "needs-fwmark", "fwmask only means something with fwmark")
	}
	if v := c.Row.Get("fwmark"); !v.IsZero() {
		mask := uint32(c.Get("fwmask").Int())
		if uint32(v.Int())&mask&RoutingMarkField != 0 {
			c.Error("E-RULE-MARK", "fwmark", "reserved-field", "bits 12 to 19 are the named routing marks. Use routing-mark, or a mark outside them")
		}
	}
	portsOK := func(field string) {
		v := c.Row.Get(field).Str()
		if v == "" {
			return
		}
		if _, _, ok := parsePorts(v); !ok {
			c.Error("E-RULE-PORT", field, "range", "ports run from 0 to 65535, lowest first")
		}
		switch p := c.Row.Get("ip-protocol"); {
		case p.IsZero(), p.IsWord("tcp"), p.IsWord("udp"), p.IsWord("sctp"):
		case p.Int() == 6, p.Int() == 17, p.Int() == 132:
		default:
			c.Error("E-RULE-PORT", field, "no-ports", "this protocol has no ports")
		}
	}
	portsOK("dst-port")
	portsOK("src-port")
	// A service says its own protocols and ports, and the kernel takes one of each a rule (A-115).
	if !c.Row.Get("dst-service").IsZero() || !c.Row.Get("src-service").IsZero() {
		for _, field := range []string{"dst-port", "src-port", "ip-protocol"} {
			if !c.Row.Get(field).IsZero() {
				c.Error("E-RULE-SERVICE", field, "with-service", "a service says its own protocols and ports, so "+field+" can't be set with dst-service or src-service")
			}
		}
	}
	if s, d := src, dst; s != "" && d != "" {
		a, e1 := netip.ParsePrefix(s)
		b, e2 := netip.ParsePrefix(d)
		if e1 == nil && e2 == nil && a.Addr().Is4() != b.Addr().Is4() {
			c.Error("E-RULE-FAMILY", "dst-address", "family", "src-address and dst-address have to be one family")
		}
	}
	if c.Get("family").IsWord("both") && (src != "" || dst != "") {
		c.Error("E-RULE-FAMILY", "family", "both-with-address", "an address is one family, so this rule can't be both. Leave family on auto")
	}
	if fam := c.Get("family").Str(); fam == "ipv4" || fam == "ipv6" {
		for _, field := range []string{"src-address", "dst-address"} {
			if p, err := netip.ParsePrefix(c.Row.Get(field).Str()); err == nil && (p.Addr().Is4() != (fam == "ipv4")) {
				c.Error("E-RULE-FAMILY", field, "family", "this isn't "+fam)
			}
		}
	}
	if v := c.Row.Get("tos"); !v.IsZero() {
		if v.Int()&3 != 0 {
			c.Error("E-RULE-TOS", "tos", "ecn", "the two lowest bits are ECN, which the kernel refuses here")
		}
		if slices.Contains(fams, 4) && v.Int()&^0x1c != 0 {
			c.Error("E-RULE-TOS", "tos", "ipv4-bits", "on IPv4 the kernel only takes bits 2 to 4, so 0x04 to 0x1c. Set family=ipv6 for the whole DS field")
		}
	}
	if v := c.Row.Get("dscp").Str(); v != "" && !numberWithMask(v, 0x3f) {
		c.Error("E-RULE-DSCP", "dscp", "range", "a DSCP runs from 0 to 63, and so does its mask (decimal, or 0x for hex)")
	}
	if v := c.Row.Get("flow-label").Str(); v != "" && !numberWithMask(v, 0xfffff) {
		c.Error("E-RULE-FLOWLABEL", "flow-label", "range", "a flow label has 20 bits, 0 to 0xfffff (1048575), and so does its mask (decimal, or 0x for hex)")
	}
	if v := c.Row.Get("uid-range").Str(); v != "" {
		a, b, _ := strings.Cut(v, "-")
		lo, e1 := strconv.ParseUint(a, 10, 32)
		hi, e2 := strconv.ParseUint(b, 10, 32)
		// 4294967295 is the kernel's "no user", which it refuses at either end of a range.
		if e1 != nil || e2 != nil || lo > hi || hi > 4294967294 {
			c.Error("E-RULE-UID", "uid-range", "range", "user ids run from 0 to 4294967294, lowest first")
		}
	}
	if v := c.Row.Get("realm").Str(); v != "" {
		if !realmOK(v) {
			c.Error("E-RULE-REALM", "realm", "range", "a realm runs from 0 to 65535")
		}
		if slices.Contains(fams, 6) {
			c.Error("E-RULE-REALM", "realm", "ipv4-only", "realms are IPv4 only, and the kernel ignores one on an IPv6 rule. Give the rule an IPv4 address or set family to ipv4")
		}
	}
	if v := c.Row.Get("suppress-prefixlength"); !v.IsZero() && v.Int() > 32 && slices.Contains(fams, 4) {
		c.Error("E-RULE-SUPPRESS", "suppress-prefixlength", "ipv4-length", "IPv4 prefixes stop at 32. Set family=ipv6")
	}
	in := c.Row.Get("interface").Str()
	if in != "" && in != "lo" && (!c.Row.Get("uid-range").IsZero() || !c.Row.Get("oif").IsZero()) {
		c.Warn("W-RULE-LOCAL", "interface", "local-only", "uid-range and oif only match this box's own sockets, and this rule also asks for an arriving interface")
	}
	if src != "" && in != "" {
		for _, s := range c.Config.Rows(settingsPath) {
			if s.Get("interface").Str() == in && s.Get("rp-filter").Str() == "strict" {
				c.Warn("W-RULE-RP", "src-address", "rp-strict", in+" has rp-filter=strict, which can drop what this rule steers")
			}
		}
	}
	if c.Get("before-vrf").Bool() {
		c.Warn("W-RULE-BEFORE", "before-vrf", "ahead-of-the-rest", "this runs ahead of the other rules, and a wide match can capture traffic meant for what they steer")
	}
	unreachableWarning(c, fams)
}

func failOpenWarning(c *schema.RowCheck, table string, fams []int) {
	tun := tunnelNames(c.Config)
	for _, r := range ipfam.Routes(c.Config) {
		if r.Get("routing-table").Str() != table || r.Get("disabled").Bool() {
			continue
		}
		p, err := netip.ParsePrefix(r.Get("dst-address").Str())
		if err != nil || p.Bits() != 0 || !slices.Contains(fams, familyOf(p.Addr())) {
			continue
		}
		for _, g := range Gateways(r) {
			if _, dev := schema.SplitGateway(g); tun[dev] {
				c.Warn("W-RULE-FAILOPEN", "action", "fail-open", "this table's default goes through a tunnel. If the tunnel goes, this lookup falls through. lookup-only-in-table wouldn't")
				return
			}
		}
	}
}

// unreachableWarning says when an earlier rule takes everything this one could match.
func unreachableWarning(c *schema.RowCheck, fams []int) {
	if c.Get("disabled").Bool() {
		return
	}
	wider := func(o schema.Row, field string) bool {
		a, b := o.Get(field).Str(), c.Row.Get(field).Str()
		if a == "" {
			return true
		}
		pa, e1 := netip.ParsePrefix(a)
		pb, e2 := netip.ParsePrefix(b)
		return e1 == nil && e2 == nil && pa.Bits() <= pb.Bits() && pa.Contains(pb.Addr())
	}
	same := []string{"interface", "oif", "routing-mark", "fwmark", "fwmask", "dst-port", "src-port", "ip-protocol", "uid-range", "tos"}
	// Only an earlier rule that ends the search can shadow this one, so those are indexed once.
	idx := schema.Derived(c.Config, terminalRulesKey{}, buildTerminalRules)
	mine, known := idx.pos[c.Row.ID]
	for i, o := range idx.rows {
		if known && idx.at[i] >= mine {
			break
		}
		if !wider(o, "src-address") || !wider(o, "dst-address") {
			continue
		}
		covers := true
		for _, field := range same {
			if v := o.Get(field); !v.IsZero() && v != c.Row.Get(field) {
				covers = false
			}
		}
		theirs := RuleFamilies(o.Get("family").Str(), o.Get("src-address").Str(), o.Get("dst-address").Str())
		for _, fam := range fams {
			if !slices.Contains(theirs, fam) {
				covers = false
			}
		}
		if covers {
			c.Warn("W-RULE-UNREACHABLE", "action", "shadowed", "an earlier rule ends the search for everything this one matches, so it's never reached")
			return
		}
	}
}

// NexthopFamily is the family a nexthop row is: its gateway's, what it says, or a group's members'.
// 0 for a group of both, or one that names nothing.
func NexthopFamily(c *schema.Config, r schema.Row) int {
	return nexthopFamily(c, r, 0)
}

func nexthopFamily(c *schema.Config, r schema.Row, depth int) int {
	if members := r.Get("group").Items(); len(members) > 0 {
		if depth > 0 {
			return 0
		}
		fam := -1
		for _, m := range members {
			o, ok := c.Row(Nexthop.Path, m.Str())
			if !ok {
				continue
			}
			f := nexthopFamily(c, o, depth+1)
			if fam == -1 {
				fam = f
			} else if fam != f {
				return 0
			}
		}
		return max(fam, 0)
	}
	if a, err := netip.ParseAddr(r.Get("gateway").Str()); err == nil {
		return familyOf(a)
	}
	if r.Get("family").Str() == "ipv6" {
		return 6
	}
	return 4
}

func validateNexthop(c *schema.RowCheck) {
	if v := c.Get("nexthop-id"); !v.IsWord("auto") && !v.IsZero() {
		if v.Int() >= 1000 {
			c.Warn("W-NH-ID", "nexthop-id", "auto-range", "this is inside the range numbers are handed out from, so it may be refused later if one has that number")
		}
		if !c.Get("disabled").Bool() {
			for _, o := range c.Config.Rows(Nexthop.Path) {
				if o.ID != c.Row.ID && !o.Get("disabled").Bool() && o.Get("nexthop-id").String() == v.String() {
					c.Error("E-NH-ID", "nexthop-id", "duplicate", "another nexthop has this number")
				}
			}
		}
	}
	members := c.Row.Get("group").Items()
	gw, dev := c.Row.Get("gateway").Str(), c.Row.Get("interface").Str()
	bh, fdb := c.Get("blackhole").Bool(), c.Get("fdb").Bool()
	single := gw != "" || dev != "" || bh
	switch {
	case len(members) > 0 && single:
		c.Error("E-NH-KIND", "group", "group-and-single", "a group takes nothing but its members: no gateway, interface or blackhole")
	case len(members) == 0 && !single:
		c.Error("E-NH-KIND", "gateway", "nothing", "a nexthop needs a gateway, an interface, blackhole, or a group")
	case bh && (gw != "" || dev != ""):
		c.Error("E-NH-KIND", "blackhole", "with-gateway", "a blackhole takes no gateway or interface")
	}
	if a, err := netip.ParseAddr(gw); err == nil {
		if a.Is4In6() {
			c.Error("E-NH-GW", "gateway", "mapped", "a gateway can't be an IPv4-mapped address")
		}
		if fam := c.Get("family").Str(); fam == "ipv4" && a.Is6() || fam == "ipv6" && a.Is4() {
			c.Error("E-NH-FAMILY", "family", "gateway", "family has to be the gateway's")
		}
		if a.Is6() && a.IsLinkLocalUnicast() && dev == "" {
			c.Error("E-NH-GW", "gateway", "link-local-needs-interface", "a link-local gateway means nothing without an interface")
		}
		// The kernel takes a gateway on an interface only if an address there has it connected, or onlink.
		if dev != "" && !c.Get("onlink").Bool() && !(a.Is6() && a.IsLinkLocalUnicast()) && !gatewayResolves(c.Config, a, dev, "", -1) {
			c.Warn("W-NH-RESOLVE", "gateway", "unresolved", "no address configured on "+dev+" has this gateway in its network, so the nexthop waits with gateway-unreachable until one does, or until a route on the interface with no gateway of its own reaches it")
		}
	}
	if c.Get("onlink").Bool() && (gw == "" || dev == "") {
		c.Error("E-NH-ONLINK", "onlink", "needs-both", "onlink needs a gateway and an interface")
	}
	if fdb && (dev != "" || bh || gw == "") && len(members) == 0 {
		c.Error("E-NH-FDB", "fdb", "gateway-only", "the kernel takes an fdb nexthop with a gateway and nothing else")
	}
	if dev != "" {
		if _, known := iface.Names(c.Config)[dev]; !known {
			c.Warn("W-NH-IFACE", "interface", "unknown", "no row defines "+dev+". It's saved, and goes in when an interface of this name appears")
		}
	}
	if len(members) == 0 {
		for _, f := range []string{"weight", "buckets", "idle-timer", "unbalanced-timer", "hw-stats"} {
			if !c.Row.Get(f).IsZero() {
				c.Error("E-NH-GROUP", f, "group-only", "this is about a group's members, and this nexthop has none")
			}
		}
		if c.Get("group-type").Str() != "mpath" {
			c.Error("E-NH-GROUP", "group-type", "group-only", "this is about a group's members, and this nexthop has none")
		}
		return
	}
	if w := c.Row.Get("weight").Items(); len(w) > 0 && len(w) != len(members) {
		c.Error("E-NH-WEIGHT", "weight", "length", "weight needs one value per member")
	}
	if c.Get("group-type").Str() != "resilient" {
		for _, f := range []string{"buckets", "idle-timer", "unbalanced-timer"} {
			if !c.Row.Get(f).IsZero() {
				c.Error("E-NH-GROUP", f, "resilient-only", "this is about a resilient group")
			}
		}
	}
	seen := map[string]bool{}
	allFDB, anyFDB := true, false
	for _, m := range members {
		if seen[m.Str()] {
			c.Error("E-NH-MEMBER", "group", "twice", "the kernel takes a member only once in a group")
		}
		seen[m.Str()] = true
		o, ok := c.Config.Row(Nexthop.Path, m.Str())
		if !ok {
			continue // the reference check says so
		}
		if m.Str() == c.Row.ID || len(o.Get("group").Items()) > 0 {
			c.Error("E-NH-MEMBER", "group", "nested", "a member can't be a group: the kernel has no groups of groups")
		}
		if o.Get("blackhole").Bool() && len(members) > 1 {
			c.Error("E-NH-MEMBER", "group", "blackhole", "the kernel takes a blackhole only alone in a group")
		}
		if o.Get("fdb").Bool() {
			anyFDB = true
		} else {
			allFDB = false
		}
	}
	if fdb && !allFDB {
		c.Error("E-NH-FDB", "group", "fdb-members", "an fdb group can only hold fdb nexthops")
	}
	if !fdb && anyFDB {
		c.Error("E-NH-FDB", "group", "fdb-member", "an fdb nexthop can only be in an fdb group")
	}
}

// routeNexthop checks a route that names a nexthop: it takes nothing else that says where to send,
// and an IPv6 route can only use an IPv6 one. The kernel refuses both, and an fdb one.
func routeNexthop(c *schema.RowCheck, fam int) {
	ref := c.Row.Get("nexthop-group").Str()
	if ref == "" {
		return
	}
	for _, f := range []string{"gateway", "weight", "check-gateway"} {
		if v := c.Row.Get(f); !v.IsZero() && !v.IsWord("none") {
			c.Error("E-ROUTE-NH", f, "with-nexthop", "a route with a nexthop-group takes where to send from it, so this can't be set too")
		}
	}
	if c.Get("onlink").Bool() {
		c.Error("E-ROUTE-NH", "onlink", "with-nexthop", "onlink belongs on the nexthop")
	}
	if k := c.Get("type").Str(); k != "unicast" {
		c.Error("E-ROUTE-NH", "type", "with-nexthop", "a "+k+" route takes no nexthop. A blackhole nexthop does what a blackhole route does")
	}
	o, ok := c.Config.Row(Nexthop.Path, ref)
	if !ok {
		return
	}
	if fam == 6 {
		if nf := NexthopFamily(c.Config, o); nf != 6 {
			c.Error("E-ROUTE-NH", "nexthop-group", "ipv4-nexthop", "the kernel only takes IPv6 nexthops for an IPv6 route, and this one has IPv4 in it. Set family=ipv6 on an interface or blackhole nexthop")
		}
	}
	if o.Get("fdb").Bool() {
		c.Error("E-ROUTE-NH", "nexthop-group", "fdb", "an fdb nexthop is for forwarding entries, and the kernel won't take a route through it")
	}
}

func validateCheck(c *schema.RowCheck) {
	refusedVRF(c)
	kind := c.Get("type").Str()
	targets := CheckTargets(c.Row.Get("target"))
	addrs := CheckTargetAddrs(c.Row.Get("target"))
	// addr is the first target's, for the family the path has to have: every target is of it (A-5170).
	var addr netip.Addr
	err := errors.New("no address")
	if len(addrs) > 0 {
		addr, err = addrs[0], nil
	}
	followTarget := slices.Contains(targets, CheckCurrentRouter)
	if followTarget && len(targets) > 1 {
		c.Error("E-CHECK-TARGET", "target", "current-router-alone", CheckCurrentRouter+" follows one router, so it is the only target of its check. Probe other targets with a check of their own")
	}
	checkFollowsRouter(c, followTarget, err == nil && addr.Is4())
	for _, t := range targets {
		if _, e := netip.ParseAddr(t); e == nil || t == CheckCurrentRouter {
			continue
		}
		if kind == "dns" || kind == "http" {
			c.Error("E-NOT-YET", "target", "needs-dns", "a host name ("+t+") has no resolver path of its own, and could depend on the route the check controls. Use an address")
		} else {
			c.Error("E-CHECK-TARGET", "target", "needs-address", "this type of check needs an address, and "+t+" isn't one")
		}
		break
	}
	for _, a := range addrs[min(1, len(addrs)):] {
		if familyOf(a) != familyOf(addr) {
			c.Error("E-CHECK-TARGET", "target", "one-family", "the targets of one check are of one family, as its path is: "+addrs[0].String()+" and "+a.String()+" aren't. Use a check for each family")
			break
		}
	}
	checkQuorumValid(c, len(targets))
	if kind == "dns" && c.Row.Get("dns-name").IsZero() {
		c.Error("E-CHECK-DNS", "dns-name", "required", "a dns check needs a name to ask for")
	}
	if kind == "tcp" && c.Row.Get("port").IsZero() {
		c.Error("E-CHECK-PORT", "port", "required", "a tcp check needs a port")
	}
	if v := c.Row.Get("http-url-path").Str(); kind == "http" && v != "" && !httpPathOK(v) {
		c.Error("E-CHECK-HTTP", "http-url-path", "path", "the path starts with / and has no spaces or control characters, such as /health or /status?probe=1")
	}
	if !c.Row.Get("fwmark").IsZero() && (!c.Row.Get("gateway").IsZero() || c.Get("routing-table").Str() != "main") {
		c.Error("E-CHECK-MARK", "fwmark", "path-marks", "a check with a gateway or a routing-table marks its probes already, to take them to their table")
	}
	// The fields Flintwall's own rules match on, so a probe with one of their bits would go by
	// another check's path, a return table, or a tool's probe table.
	if v := c.Row.Get("fwmark"); !v.IsZero() && uint32(v.Int())&CheckReservedMarks != 0 {
		c.Error("E-CHECK-MARK", "fwmark", "reserved-field", fmt.Sprintf("bits 12 to 19 are the routing marks, 24 to 28 the return path's and 29 to 31 the tools' probes, so a mark with any of them (%#x) takes another path's rules. Use bits 0 to 11 or 20 to 23", uint32(v.Int())&CheckReservedMarks))
	}
	if !c.Row.Get("http-tls-ca").IsZero() {
		c.Error("E-NOT-YET", "http-tls-ca", "no-such-certificate", "the check doesn't read a certificate to check the server's against yet, so naming one would do nothing. The system store is used")
	}
	if c.Get("packet-count").Int() > 1 && c.Get("packet-count").Int()*dur(c.Get("packet-interval")) >= dur(c.Get("interval")) {
		c.Error("E-CHECK-ROUND", "packet-count", "longer-than-interval", "packet-count times packet-interval has to fit in the interval")
	}
	if !c.Row.Get("dns-expect").IsZero() {
		if a, e := netip.ParseAddr(c.Row.Get("dns-expect").Str()); e == nil && (a.Is4() != (c.Get("dns-type").Str() == "A")) {
			c.Error("E-CHECK-DNS", "dns-expect", "type", "dns-expect has to be an IPv4 address with dns-type A, and an IPv6 one with AAAA")
		}
	}
	if err == nil {
		for _, field := range []string{"source-address", "gateway"} {
			if s, e := netip.ParseAddr(c.Row.Get(field).Str()); e == nil && familyOf(s) != familyOf(addr) {
				c.Error("E-CHECK-FAMILY", field, "family", "this has to be the same family as target")
			}
		}
	}
	// A link-local target has no zone without an interface, so every probe fails with EINVAL.
	for _, a := range addrs {
		if a.Is6() && a.IsLinkLocalUnicast() && c.Row.Get("source-interface").IsZero() {
			c.Error("E-CHECK-TARGET", "target", "link-local-needs-interface", "a link-local target needs source-interface, to say which link it's on")
			break
		}
	}
	// A-1749: gateway=dhcp follows a DHCPv4 lease's router, so it needs the interface the lease is on,
	// a DHCP client there, and an IPv4 target, as DHCPv6 carries no route.
	if c.Row.Get("gateway").IsWord("dhcp") {
		dev := c.Row.Get("source-interface").Str()
		switch {
		case dev == "":
			c.Error("E-CHECK-DHCPGW", "gateway", "needs-interface", "gateway=dhcp follows the router of a DHCP lease, so it needs source-interface, the interface the lease is on")
		case !dhcpClientOn(c.Config, dev):
			c.Error("E-CHECK-DHCPGW", "gateway", "no-client", "gateway=dhcp needs an enabled /ip/dhcp-client on "+dev+", whose lease gives the router")
		}
		if err == nil && addr.Is6() {
			c.Error("E-CHECK-DHCPGW", "gateway", "ipv4-only", "a DHCP lease gives an IPv4 router only, so gateway=dhcp needs an IPv4 target")
		}
	}
	if g := c.Row.Get("gateway").Str(); g != "" {
		if a, e := netip.ParseAddr(g); e == nil && a.Is6() && a.IsLinkLocalUnicast() && c.Row.Get("source-interface").IsZero() {
			c.Error("E-CHECK-GW", "gateway", "link-local-needs-interface", "a link-local gateway needs source-interface")
		}
		if slices.Contains(targets, g) {
			c.Warn("W-CHECK-HOP", "target", "first-hop", "a target ("+g+") is the gateway, so it only tests that hop")
		}
	}
	if dur(c.Get("interval")) < dur(c.Get("timeout")) {
		c.Error("E-CHECK-TIME", "interval", "shorter-than-timeout", "the interval has to be at least the timeout")
	}
	if !c.Get("http-tls-verify").Bool() && c.Get("type").Str() == "http" {
		c.Warn("W-CHECK-TLS", "http-tls-verify", "off", "this accepts any certificate")
	}
	if v := c.Row.Get("http-expect-status").Str(); v != "" {
		for _, part := range strings.Split(v, ",") {
			lo, hi, ok := parsePorts(part)
			if !ok || lo < 100 || hi > 599 {
				c.Error("E-CHECK-STATUS", "http-expect-status", "range", "statuses run from 100 to 599, lowest first")
			}
		}
	}
	checkDrives(c, addrs)
}

// checkQuorumValid refuses a down-when or up-when above the number of targets, and a pair that could both
// be true at once, which would leave the check's state to the order its probes came back in (A-5170).
func checkQuorumValid(c *schema.RowCheck, n int) {
	if n < 1 {
		return
	}
	dw, uw := QuorumWord(c.Get("down-when")), QuorumWord(c.Get("up-when"))
	for _, x := range []struct{ field, v string }{{"down-when", dw}, {"up-when", uw}} {
		if k, err := strconv.Atoi(x.v); err == nil && k > n {
			c.Error("E-CHECK-QUORUM", x.field, "more-than-targets", fmt.Sprintf("%s=%d, and the check has %d %s. Use at most %d, or all", x.field, k, n, plural(n, "target", "targets"), n))
			return
		}
	}
	down, up := CheckQuorum(dw, uw, n)
	if down+up <= n {
		c.Error("E-CHECK-QUORUM", "up-when", "both-at-once", fmt.Sprintf("with %d targets, %d failing (down-when) and %d passing (up-when) can both be true at once. Make the two add up to more than %d, or leave up-when at auto", n, down, up, n))
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// checkFollowsRouter is the rules for a check that follows the router with the advertised default
// (A-3729): it has to say which interface, that interface's settings have to name this check as
// ra-default-check, the probe has to be IPv6, and a target that is the router has no gateway of its own.
func checkFollowsRouter(c *schema.RowCheck, followTarget, v4Target bool) {
	followGw := c.Row.Get("gateway").IsWord(CheckCurrentRouter)
	if !followTarget && !followGw {
		return
	}
	dev := c.Row.Get("source-interface").Str()
	named := false
	for _, r := range c.Config.Rows(settings6Path) {
		if !r.Get("disabled").Bool() && dev != "" && r.Get("interface").Str() == dev && r.Get("ra-default-check").Str() == c.Row.ID {
			named = true
		}
	}
	switch {
	case dev == "":
		c.Error("E-CHECK-RAGW", "source-interface", "needs-interface", CheckCurrentRouter+" follows the router advertising the default to an interface, so it needs source-interface, the interface the router is on")
	case !named:
		c.Error("E-CHECK-RAGW", "source-interface", "not-named", CheckCurrentRouter+" needs ra-default-check on the settings of "+dev+" to name this check, as the router it follows is the one that default goes by")
	}
	if v4Target {
		c.Error("E-CHECK-RAGW", "target", "ipv6-only", "advertised routers are IPv6, so a check that follows one needs an IPv6 target")
	}
	if followTarget && !c.Row.Get("gateway").IsZero() && !followGw {
		c.Error("E-CHECK-RAGW", "gateway", "target-is-router", "with target="+CheckCurrentRouter+" the probe goes to the router itself, so leave gateway unset or set it to "+CheckCurrentRouter)
	}
}

// dhcpClientOn says whether an enabled DHCPv4 client runs on an interface.
func dhcpClientOn(c *schema.Config, dev string) bool {
	for _, r := range c.Rows("/ip/dhcp-client") {
		if !r.Get("disabled").Bool() && r.Get("interface").Str() == dev {
			return true
		}
	}
	return false
}

func dur(v schema.Value) int64 {
	d, err := schema.ParseDuration(v.Str())
	if err != nil {
		return 0
	}
	return int64(d)
}

// checkDrives looks at the routes depending on this check, for each of its targets.
func checkDrives(c *schema.RowCheck, targets []netip.Addr) {
	table := c.Get("routing-table").Str()
	escaped := !c.Row.Get("gateway").IsZero()
	bound := !c.Row.Get("source-interface").IsZero()
	for _, d := range checkDependents(c.Config, c.Row.ID) {
		dst := d.dst
		if c.Get("initial-state").Str() == "up" && dst.Bits() == 0 {
			c.Warn("W-CHECK-INITIAL", "initial-state", "default-route", "this drives a default route, and initial-state=up starts traffic on a path nobody has proved")
		}
		if c.Row.Get("disabled").Bool() {
			c.Warn("W-CHECK-DISABLED", "disabled", "drives-a-route", "a route depends on this, and it stays in its last state")
		}
		rt := d.table
		if rt == "" {
			rt = "main"
		}
		if rt != table || escaped {
			continue
		}
		for _, target := range targets {
			if !dst.Contains(target) {
				continue
			}
			if !bound {
				c.Error("E-CHECK-SELF", "target", "depends-on-its-route", "this check's path to "+target.String()+" uses the route it controls ("+d.what+"), so once that's withdrawn it could never recover. Set gateway, or source-interface on a point-to-point link")
			} else if !d.pointToPoint && !onConnected(c.Config, target, c.Row.Get("source-interface").Str()) {
				// Found by test: bound to a device with no route, the kernel takes the target as on the
				// link, and asks for its neighbour there. A far target never answers.
				c.Warn("W-CHECK-BOUND", "source-interface", "no-gateway", "once the route is withdrawn, a socket bound to this interface looks for "+target.String()+" directly on the link, so a far target can't recover it. Set gateway, or gateway=dhcp to follow a DHCP lease's router")
			}
			break
		}
	}
	checkShared(c)
}

// checkShared warns when one target's failure alone takes this check and another down: they share a
// target and each goes down on one failing target, as every single-target check does. Checks
// that share targets under a quorum of two or more need that many separate targets to fail (A-5175).
func checkShared(c *schema.RowCheck) {
	quorum := func(r schema.Row) (targets []string, down int) {
		targets = CheckTargets(r.Get("target"))
		down, _ = CheckQuorum(QuorumWord(r.Get("down-when")), QuorumWord(r.Get("up-when")), len(targets))
		return targets, down
	}
	mine, down := quorum(c.Row)
	if down != 1 {
		return
	}
	for _, t := range mine {
		shared, total := 0, 0
		for _, o := range c.Config.Rows(Check.Path) {
			total++
			theirs, d := quorum(o)
			if d == 1 && slices.Contains(theirs, t) {
				shared++
			}
		}
		switch {
		case shared == total && total > 1:
			c.Warn("W-CHECK-SHARED", "target", "shared", "every check has "+t+" as a target and goes down when one target fails, so its failure moves every uplink at once")
			return
		case shared > 1:
			// Two are enough for one outage of the target to move both their uplinks.
			c.Warn("W-CHECK-SHARED", "target", "shared-some", "another check has "+t+" as a target, and both go down when one target fails, so its failure moves both their uplinks at once. Give each uplink a target of its own, or give both several targets and a down-when of 2 or more")
			return
		}
	}
}

// checkDependent is a route a check withdraws: a static route row's, or a default a DHCP or PPP
// client puts in the dynamic layer, which the config never holds as a route row.
type checkDependent struct {
	dst   netip.Prefix
	table string
	what  string
	// pointToPoint is a PPP session's: a socket bound to it reaches any target with no gateway.
	pointToPoint bool
}

// checkDependents is every route the check with this id withdraws.
func checkDependents(c *schema.Config, id string) []checkDependent {
	var out []checkDependent
	for _, r := range ipfam.Routes(c) {
		if r.Get("check").Str() != id {
			continue
		}
		if dst, err := netip.ParsePrefix(r.Get("dst-address").Str()); err == nil {
			out = append(out, checkDependent{dst: dst, table: r.Get("routing-table").Str(), what: "route " + dst.String()})
		}
	}
	v4, v6 := netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")
	for _, r := range c.Rows(dhcp4ClientPath) {
		if r.Get("default-route-check").Str() == id && !r.Get("disabled").Bool() {
			out = append(out, checkDependent{dst: v4, table: r.Get("default-route-table").Str(), what: "the default of the DHCP client on " + r.Get("interface").Str()})
		}
	}
	for _, path := range []string{pppoeClientPath, l2tpClientPath} {
		for _, r := range c.Rows(path) {
			if r.Get("disabled").Bool() {
				continue
			}
			if r.Get("default-route-check").Str() == id {
				out = append(out, checkDependent{dst: v4, table: r.Get("default-route-table").Str(), what: "the IPv4 default of " + r.Get("name").Str(), pointToPoint: true})
			}
			if r.Get("default-route6-check").Str() == id {
				out = append(out, checkDependent{dst: v6, table: r.Get("default-route6-table").Str(), what: "the IPv6 default of " + r.Get("name").Str(), pointToPoint: true})
			}
		}
	}
	// A-1750: the checked copy of a default learned from router advertisements, in main.
	for _, r := range c.Rows(settings6Path) {
		if r.Get("ra-default-check").Str() == id && !r.Get("disabled").Bool() {
			out = append(out, checkDependent{dst: v6, table: "main", what: "the default advertised to " + r.Get("interface").Str()})
		}
	}
	return out
}

func onConnected(c *schema.Config, a netip.Addr, dev string) bool {
	for _, r := range ipfam.Addresses(c) {
		if r.Get("interface").Str() != dev {
			continue
		}
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && p.Masked().Contains(a) {
			return true
		}
	}
	return false
}

// numberWithMask is whether "n" or "n/mask" has both numbers within 0 to max. It reads them as the
// backend does (a 0x prefix is hex), so a value the validator passes is the one the kernel gets.
func numberWithMask(v string, max uint64) bool {
	a, m, masked := strings.Cut(v, "/")
	if n, err := strconv.ParseUint(a, 0, 64); err != nil || n > max {
		return false
	}
	if masked {
		if n, err := strconv.ParseUint(m, 0, 64); err != nil || n > max {
			return false
		}
	}
	return true
}

// httpPathOK: the probe builds scheme://target:port + path, so a path that doesn't start with / is
// an invalid URL or, starting with @, changes the host it dials. Spaces and control characters
// (and DEL) make it invalid too.
func httpPathOK(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] <= ' ' || p[i] == 0x7f {
			return false
		}
	}
	return true
}

// MergedSettings are the route settings the kernel keeps once for a table, destination and distance
// (its key), however many rows share it. The reconciler takes them from one row, so rows of one key
// have to agree on every one. The reconciler's own list of the number metrics is checked against
// this one by a test in its package, so the two can't drift apart.
var MergedSettings = []string{
	"pref-src", "mtu", "advmss", "onlink", "ha-role", "scope", "target-scope", "kernel-scope", "route-pref", "expires",
	"realm", "congctl", "mtu-lock", "quickack", "fastopen-no-cookie", "ecn",
	"hoplimit", "window", "cwnd", "initcwnd", "initrwnd", "ssthresh", "reordering", "rtt", "rttvar", "rto-min",
}

// settingOf is a row's value for a field, or the field's default if the row has none, as a string so
// that one row naming the default and another leaving it out agree.
func settingOf(c *schema.RowCheck, r schema.Row, field string) string {
	if v := r.Get(field); !v.IsZero() {
		return v.String()
	}
	if f := c.Object.Field(field); f != nil {
		return f.DefaultValue().String()
	}
	return ""
}

// realmOK says whether a realm, or source/destination pair, fits the kernel's 16 bits a half. The
// type allows five digits, which is up to 99999.
func realmOK(v string) bool {
	for _, h := range strings.Split(v, "/") {
		n, err := strconv.ParseUint(h, 10, 16)
		if err != nil || n > 65535 {
			return false
		}
	}
	return true
}

// mergeIndexKey keys the index of route rows by their kernel key in schema.Derived.
type mergeIndexKey struct{}

func mergeKey(table, dst string, dist int64) string {
	return table + "\x00" + dst + "\x00" + strconv.FormatInt(dist, 10)
}

// buildMergeIndex groups the enabled route rows by table, destination and distance, which is what
// makes two rows one kernel route. Validating each row against every other was quadratic.
func buildMergeIndex(cfg *schema.Config) map[string][]schema.Row {
	out := map[string][]schema.Row{}
	for _, o := range ipfam.Routes(cfg) {
		if o.Get("disabled").Bool() {
			continue
		}
		ot := o.Get("routing-table").Str()
		if ot == "" {
			ot = "main"
		}
		od := int64(1)
		if v := o.Get("distance"); !v.IsZero() {
			od = v.Int()
		}
		k := mergeKey(ot, o.Get("dst-address").Str(), od)
		out[k] = append(out[k], o)
	}
	return out
}

type ruleRankKey struct{}
type terminalRulesKey struct{}

// terminalRules are the enabled rules that end the search, in rule order, with each one's place in
// the whole list, and every rule's place by id.
type terminalRules struct {
	rows []schema.Row
	at   []int
	pos  map[string]int
}

func buildTerminalRules(cfg *schema.Config) *terminalRules {
	out := &terminalRules{pos: map[string]int{}}
	for i, o := range cfg.Rows(Rule.Path) {
		out.pos[o.ID] = i
		act := o.Get("action").Str()
		if o.Get("disabled").Bool() || act == "" || act == "lookup" {
			continue // a lookup can miss, so what's after it can still be reached
		}
		out.rows = append(out.rows, o)
		out.at = append(out.at, i)
	}
	return out
}
