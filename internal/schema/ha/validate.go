package ha

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/routing"
)

func strs(v schema.Value) []string {
	var out []string
	for _, it := range v.Items() {
		out = append(out, it.Str())
	}
	return out
}

// prefixes reads a list of addresses with or without a length.
func prefixes(v schema.Value) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range strs(v) {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		} else if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

func validateHA(c *schema.RowCheck) {
	if !c.Get("disabled").Bool() && c.Get("config-role").IsZero() {
		c.Error("E-HA-1", "config-role", "required", "HA needs a config-role, primary on one box and secondary on the other")
	}
	for _, s := range strs(c.Get("active-only")) {
		if _, _, ok := SplitActiveOnly(s); !ok {
			c.Error("E-HA-6", "active-only", "path", s+" isn't an object type that can be active-only")
		}
	}
}

func validateSync(c *schema.RowCheck) {
	local, lok := addr(c.Get("local-address"))
	peer, pok := addr(c.Get("peer-address"))
	if lok && pok && local.Is4() != peer.Is4() {
		c.Error("E-HA-42", "peer-address", "family", "local-address and peer-address must be the same family")
	}
	for _, fa := range []struct {
		name string
		a    netip.Addr
		ok   bool
	}{{"local-address", local, lok}, {"peer-address", peer, pok}} {
		if fa.ok && (IsLinkLocal(fa.a) || fa.a.Is4() && fa.a.IsLinkLocalUnicast()) {
			c.Error("E-HA-42", fa.name, "link-local", "a link-local address can't be used: conntrackd's config has no field for its scope. Give the sync link a global or ULA address")
		}
		if fa.ok && fa.a.IsMulticast() {
			c.Error("E-HA-42", fa.name, "multicast", "must be a unicast address")
		}
	}
	if lok && pok && local == peer {
		c.Error("E-HA-42", "peer-address", "same", "local-address and peer-address are the same")
	}
	mode, transport := c.Get("sync-mode").Str(), c.Get("transport").Str()
	if transport == "tcp" && mode != "notrack-replication" {
		c.Error("E-HA-43", "transport", "tcp", "transport=tcp only with sync-mode=notrack-replication, as conntrackd's manual advises")
	}
	if c.Get("disable-internal-cache").Bool() && mode != "notrack-replication" {
		c.Error("E-HA-44", "disable-internal-cache", "mode", "disable-internal-cache only with sync-mode=notrack-replication")
	}
	if c.Get("disable-external-cache").Bool() && mode != "ftfw" {
		c.Error("E-HA-44", "disable-external-cache", "mode", "disable-external-cache only with sync-mode=ftfw")
	}
	for _, n := range []string{"refresh-time", "cache-timeout"} {
		set := !c.Row.Get(n).IsZero()
		if mode == "alarm" && !set {
			c.Error("E-HA-45", n, "required", n+" is required with sync-mode=alarm")
		}
		if mode != "alarm" && set {
			c.Error("E-HA-45", n, "mode", n+" only with sync-mode=alarm")
		}
	}
	for _, n := range []string{"resend-queue-size", "ack-window"} {
		if mode != "ftfw" && !c.Row.Get(n).IsZero() {
			c.Error("E-HA-45", n, "mode", n+" only with sync-mode=ftfw")
		}
	}
	g, gok := addr(c.Get("multicast-group"))
	switch {
	case transport == "multicast" && !gok:
		c.Error("E-HA-48", "multicast-group", "required", "transport=multicast needs a multicast-group")
	case transport != "multicast" && gok:
		c.Error("E-HA-48", "multicast-group", "transport", "multicast-group only with transport=multicast")
	case gok && !g.IsMulticast():
		c.Error("E-HA-48", "multicast-group", "multicast", "must be a multicast address")
	case gok && lok && g.Is4() != local.Is4():
		c.Error("E-HA-48", "multicast-group", "family", "must be the same family as local-address")
	}
	if c.Get("port").Int() == c.Get("config-port").Int() && transport != "tcp" {
		// UDP and TCP could share a number, but the rows and status would be confusing to read.
		c.Error("E-HA-49", "config-port", "same", "port and config-port must differ")
	}
	if c.Get("port").Int() == c.Get("config-port").Int() && transport == "tcp" {
		c.Error("E-HA-49", "config-port", "same", "port and config-port must differ: both are TCP")
	}
	if v := c.Row.Get("commit-timeout"); !v.IsZero() && v.Int() < 180 {
		c.Warn("W-HA-41", "commit-timeout", "low", "conntrackd's man page warns that a low commit-timeout can hang idle TCP, such as SSH without keepalives, after failover")
	}
}

func addr(v schema.Value) (netip.Addr, bool) {
	a, err := netip.ParseAddr(v.Str())
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// Family is an instance's address family, from its first VIP: 4, 6, or 0 with none.
func Family(r interface{ Get(string) schema.Value }) int {
	ps := prefixes(r.Get("virtual-address"))
	if len(ps) == 0 {
		return 0
	}
	if ps[0].Addr().Is4() {
		return 4
	}
	return 6
}

// VMACName is the macvlan keepalived makes for an instance with use-vmac: the same on both boxes,
// and under 15 characters.
func VMACName(vrid int64, family int) string { return fmt.Sprintf("fwv%d-%d", vrid, family) }

// VMAC is the macvlan an instance's virtual addresses are on, or empty when it has no virtual MAC.
func VMAC(r interface{ Get(string) schema.Value }) string {
	if !r.Get("use-vmac").Bool() {
		return ""
	}
	return VMACName(r.Get("virtual-router-id").Int(), Family(r))
}

// VMACs is the one answer to "which devices stand for this interface" (A-3173): for each parent
// interface, the virtual-MAC macvlans of the enabled use-vmac instances on it, sorted, while HA is on.
// Hosts address the virtual MAC, so what they send to the gateway arrives on the macvlan, and every
// match, mark, rule or device list written for the parent by name must take these too. A name an
// interface row of the config has is left out (A-3178): that row is the operator's, not keepalived's.
// nil when there are none.
func VMACs(e *schema.Effective) map[string][]string {
	if e == nil || e.Registry == nil || e.Registry.Object(Path) == nil {
		return nil
	}
	g := e.Rows(Path)
	if len(g) == 0 || g[0].Get("disabled").Bool() {
		return nil
	}
	var taken map[string]string
	var out map[string][]string
	for _, r := range e.Rows(VRRPPath) {
		m := VMAC(r)
		if !r.Enabled() || m == "" {
			continue
		}
		if taken == nil {
			taken = iface.Names(e.Config)
		}
		if _, ok := taken[m]; ok {
			continue
		}
		parent := r.Get("interface").Str()
		if parent == "" || slices.Contains(out[parent], m) {
			continue
		}
		if out == nil {
			out = map[string][]string{}
		}
		out[parent] = append(out[parent], m)
		slices.Sort(out[parent])
	}
	return out
}

// VMACParents is VMACs the other way: each macvlan's parent.
func VMACParents(by map[string][]string) map[string]string {
	if len(by) == 0 {
		return nil
	}
	out := map[string]string{}
	for p, ms := range by {
		for _, m := range ms {
			out[m] = p
		}
	}
	return out
}

// VIPInterface is the interface an instance's virtual addresses are on: its macvlan, or its own.
func VIPInterface(r interface{ Get(string) schema.Value }) string {
	if m := VMAC(r); m != "" {
		return m
	}
	return r.Get("interface").Str()
}

// AdvertInterface is the interface the instance's adverts leave and arrive by: its macvlan, unless
// vmac-xmit-base sends them on the parent.
func AdvertInterface(r interface{ Get(string) schema.Value }) string {
	if r.Get("vmac-xmit-base").Bool() {
		return r.Get("interface").Str()
	}
	return VIPInterface(r)
}

func validateVRRP(c *schema.RowCheck) {
	all := append(prefixes(c.Get("virtual-address")), prefixes(c.Get("virtual-address-extra"))...)
	fam := Family(c)
	for _, p := range all {
		if p.Addr().Is4() != (fam == 4) {
			c.Error("E-HA-21", "virtual-address", "family", "an instance's addresses are all one family: IPv4 and IPv6 are separate instances (RFC 9568)")
			break
		}
	}
	if vips := prefixes(c.Get("virtual-address")); fam == 6 && len(vips) > 0 && !IsLinkLocal(vips[0].Addr()) {
		c.Error("E-HA-22", "virtual-address", "link-local", "an IPv6 instance's first virtual-address must be link-local, such as fe80::1/64: it's the address hosts use as their router (RFC 9568)")
	}
	peers := strs(c.Get("unicast-peer"))
	src, srcOK := addr(c.Get("unicast-source"))
	if len(peers) > 0 && !srcOK {
		c.Error("E-HA-26", "unicast-source", "required", "unicast-peer needs unicast-source")
	}
	if len(peers) == 0 {
		for _, n := range []string{"unicast-source", "unicast-min-ttl", "unicast-max-ttl", "unicast-ttl"} {
			if !c.Row.Get(n).IsZero() {
				c.Error("E-HA-26", n, "no-peer", n+" does nothing without unicast-peer")
			}
		}
	}
	if srcOK && fam != 0 && src.Is4() != (fam == 4) {
		c.Error("E-HA-26", "unicast-source", "family", "unicast-source must be the instance's family")
	}
	for _, p := range peers {
		if a, err := netip.ParseAddr(p); err == nil && fam != 0 && a.Is4() != (fam == 4) {
			c.Error("E-HA-26", "unicast-peer", "family", p+" isn't the instance's family")
		}
	}
	if lo, hi := c.Row.Get("unicast-min-ttl"), c.Row.Get("unicast-max-ttl"); !lo.IsZero() && !hi.IsZero() && lo.Int() > hi.Int() {
		c.Error("E-HA-29", "unicast-min-ttl", "range", "unicast-min-ttl is above unicast-max-ttl")
	}
	if c.Get("vmac-xmit-base").Bool() && !c.Get("use-vmac").Bool() {
		c.Error("E-HA-29", "vmac-xmit-base", "vmac", "vmac-xmit-base only with use-vmac")
	}
	if iv, err := schema.ParseDuration(c.Get("advert-interval").Str()); err == nil {
		if iv < 100*time.Millisecond {
			c.Warn("W-HA-21", "advert-interval", "low", "an advert-interval under 100ms risks a false failover on a loaded box")
		}
		if iv%(10*time.Millisecond) != 0 {
			c.Error("E-HA-21", "advert-interval", "centiseconds", "advert-interval is sent in centiseconds, so it must be a multiple of 10ms")
		}
	}
	preempt := c.Get("preempt").Bool()
	if preempt && c.Get("preempt-delay").Int() == 0 {
		c.Warn("W-HA-23", "preempt-delay", "zero", "preempt=yes with preempt-delay=0 takes the role back the moment a box returns, before its state is resynced")
	}
	if !preempt && !c.Row.Get("preempt-delay").IsZero() {
		c.Warn("W-HA-24", "preempt-delay", "no-preempt", "preempt-delay does nothing with preempt=no")
	}
	if c.Get("track-check-mode").Str() == "absolute" {
		c.Warn("W-HA-11", "track-check-mode", "absolute", "absolute faults on any local check failure, so both boxes can fault together and the LAN loses its gateway")
	}
}

// Lint is HA's cross-object rules, run only while HA is enabled.
func Lint(c *schema.LintCheck) {
	lintSecondary(c)
	e := &schema.Effective{Registry: c.Registry, Config: c.Config}
	ha := e.Rows(Path)
	if len(ha) == 0 || ha[0].Get("disabled").Bool() {
		return
	}
	l := linter{c: c, e: e}
	l.run(ha[0])
}

type linter struct {
	c *schema.LintCheck
	e *schema.Effective
}

func (l linter) err(code, path, id, field, rule, msg string) {
	l.c.Error(schema.Problem{Code: code, Path: path, ID: id, Field: field, Rule: rule, Message: msg})
}

func (l linter) warn(code, path, id, field, rule, msg string) {
	l.c.Warn(schema.Problem{Code: code, Path: path, ID: id, Field: field, Rule: rule, Message: msg})
}

// names lists the enabled rows' names of a path, by their key field.
func (l linter) names(path, key string) map[string]schema.EffRow {
	out := map[string]schema.EffRow{}
	for _, r := range l.e.Rows(path) {
		if r.Enabled() {
			out[r.Get(key).Str()] = r
		}
	}
	return out
}

func (l linter) ifAddrs(iface string) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range ipfam.EffAddresses(l.e) {
		if !r.Enabled() || r.Get("interface").Str() != iface {
			continue
		}
		v := r.Get("address").Str()
		if p, err := netip.ParsePrefix(v); err == nil {
			out = append(out, p)
		} else if a, err := netip.ParseAddr(v); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// bgpNextHop is W-HA-8. A dual-session BGP peer, one not in active-only, runs on both boxes (A-397),
// and each announces what it exports with its own address as next hop unless next-hop-address
// names a VIP. The peer may then pick the standby's path, and the standby's gate drops new
// forwarded connections, so for each family the peer exports on, a VIP of that family is wanted.
// A peer that announces nothing needs none.
func (l linter) bgpNextHop(active map[string]bool, vipIfs map[string][]netip.Prefix) {
	vips := map[netip.Addr]bool{}
	for _, ps := range vipIfs {
		for _, p := range ps {
			vips[p.Addr()] = true
		}
	}
	reg, cfg := l.e.Registry, l.e.Config
	val := func(r schema.EffRow, name string) schema.Value {
		v, _ := routing.PeerValue(reg, cfg, rowOf(l.e, r), name)
		return v
	}
	for _, r := range l.e.Rows(routing.BGPPeerPath) {
		name := r.Get("name").Str()
		if !r.Enabled() || active[routing.BGPPeerPath+":"+name] {
			continue
		}
		exports := len(val(r, "network").Items()) > 0 || val(r, "out-filter").Str() != "" || val(r, "out-filter-ipv6").Str() != "" ||
			len(val(r, "redistribute").Items()) > 0 || val(r, "default-originate").Str() != "never"
		if !exports {
			continue
		}
		fams := strs(val(r, "address-families"))
		if len(fams) == 0 {
			ra := r.Get("remote-address").Str()
			if strings.HasPrefix(ra, "peer%") {
				continue // over PPP, which is active-only anyway (E-HA-3)
			}
			fams = []string{"ipv4"}
			if strings.Contains(ra, ":") {
				fams = []string{"ipv6"}
			}
		}
		have := map[string]bool{}
		for _, s := range strs(val(r, "next-hop-address")) {
			if a, err := netip.ParseAddr(s); err == nil && vips[a] {
				have[map[bool]string{true: "ipv4", false: "ipv6"}[a.Is4()]] = true
			}
		}
		for _, fam := range fams {
			if !have[fam] {
				l.warn("W-HA-8", routing.BGPPeerPath, r.ID, "next-hop-address", "vip", fmt.Sprintf("the peer %s runs on both boxes of the pair, and its %s announcements carry each box's own address as next hop: the peer may send to the standby, which drops new connections. Set next-hop-address to a VIP of that family, or put the peer in /system/ha active-only", name, fam))
			}
		}
	}
}

// haRouterID is W-HA-10. An instance's ha-router-id is the pair's, used by whichever box is active
// for its active-only peers (A-659), while each box's dual-session peers and OSPF keep their own. If
// it's one of this box's own router ids, the other box, once active, speaks with this box's id
// while this box still does too. Each box checks its own ids, which are node fields, so a value the
// peer uses is the peer's to find. Only ids set outright are compared: auto's are BIRD's.
func (l linter) haRouterID() {
	own := map[string]string{}
	if v := l.e.Rows(routing.BirdPath)[0].Get("router-id").Str(); v != "" && v != "auto" {
		own[v] = "/routing/bird's router-id"
	}
	for _, r := range l.e.Rows(routing.BGPInstancePath) {
		if v := r.Get("router-id").Str(); v != "" && v != "auto" {
			own[v] = "instance " + r.Get("name").Str() + "'s router-id"
		}
	}
	for _, r := range l.e.Rows(routing.OSPFInstancePath) {
		if v := r.Get("router-id").Str(); v != "" && v != "auto" {
			own[v] = "OSPF instance " + r.Get("name").Str() + "'s router-id"
		}
	}
	for _, r := range l.e.Rows(routing.BGPInstancePath) {
		v := r.Get("ha-router-id").Str()
		if what, ok := own[v]; ok && v != "" {
			l.warn("W-HA-10", routing.BGPInstancePath, r.ID, "ha-router-id", "own", fmt.Sprintf("ha-router-id %s is %s on this box: once the other box is active, both boxes speak with it. Use an id neither box has", v, what))
		}
	}
}

// rowOf is an effective row as a config row, for the routing package's helpers.
func rowOf(e *schema.Effective, r schema.EffRow) schema.Row {
	row, _ := e.Config.Row(r.Path(), r.ID)
	return row
}

func (l linter) run(ha schema.EffRow) {
	sync := l.e.Rows(SyncPath)[0]
	syncIf := sync.Get("interface").Str()
	var vrrp []schema.EffRow
	for _, r := range l.e.Rows(VRRPPath) {
		if r.Enabled() {
			vrrp = append(vrrp, r)
		}
	}
	if syncIf == "" || sync.Get("local-address").IsZero() || sync.Get("peer-address").IsZero() {
		l.err("E-HA-1", SyncPath, schema.SingletonID, "interface", "required", "HA needs /system/ha/sync interface, local-address and peer-address")
	}
	if len(vrrp) == 0 {
		l.err("E-HA-1", Path, schema.SingletonID, "disabled", "no-instance", "HA needs an enabled /system/ha/vrrp instance")
	}

	// The VIPs, by interface.
	vipIfs := map[string][]netip.Prefix{}
	v6Inst := map[string]netip.Addr{}
	groups := map[string]bool{}
	vrids := map[string]string{}
	vmacs := map[string]string{}
	for _, r := range vrrp {
		iface := r.Get("interface").Str()
		vips := append(prefixes(r.Get("virtual-address")), prefixes(r.Get("virtual-address-extra"))...)
		vipIfs[iface] = append(vipIfs[iface], vips...)
		fam := Family(r)
		if fam == 6 && len(vips) > 0 && IsLinkLocal(vips[0].Addr()) {
			v6Inst[iface] = vips[0].Addr()
		}
		groups[r.Get("sync-group").Str()] = true
		k := fmt.Sprintf("%s/%d/%d", iface, fam, r.Get("virtual-router-id").Int())
		if other, dup := vrids[k]; dup {
			l.err("E-HA-20", VRRPPath, r.ID, "virtual-router-id", "duplicate", fmt.Sprintf("virtual-router-id %d is used twice on %s for IPv%d, by %s too", r.Get("virtual-router-id").Int(), iface, fam, other))
		}
		vrids[k] = r.Get("name").Str()
		if r.Get("use-vmac").Bool() {
			// The macvlan's name is fwv<vrid>-<family>, the same on both boxes, so it must be unique on
			// the box.
			vk := fmt.Sprintf("%d/%d", fam, r.Get("virtual-router-id").Int())
			if other, dup := vmacs[vk]; dup {
				l.err("E-HA-29", VRRPPath, r.ID, "use-vmac", "vmac-name", fmt.Sprintf("use-vmac needs virtual-router-id %d to be unique for IPv%d on the box: %s has it too", r.Get("virtual-router-id").Int(), fam, other))
			}
			vmacs[vk] = r.Get("name").Str()
		}
		if iface == syncIf && syncIf != "" {
			l.err("E-HA-23", VRRPPath, r.ID, "interface", "sync", "an instance can't be on the sync interface")
		}
		for _, t := range strs(r.Get("track-interface")) {
			if t == syncIf && syncIf != "" {
				l.err("E-HA-41", VRRPPath, r.ID, "track-interface", "sync", "the sync interface must not be tracked: when the peer powers off, a direct cable loses carrier, and the surviving box would fault too")
			}
			if l.isPPP(t) {
				l.err("E-HA-24", VRRPPath, r.ID, "track-interface", "ppp", t+" is a PPP interface, which doesn't exist on the standby. Use track-check")
			}
		}
		if l.isPPP(iface) || l.isKind("/interface/wireguard", iface) {
			l.err("E-HA-25", VRRPPath, r.ID, "interface", "point-to-point", iface+" has no shared L2 segment for a VIP")
		}
		if src, ok := addr(r.Get("unicast-source")); ok {
			on := false
			for _, p := range l.ifAddrs(iface) {
				if p.Addr() == src {
					on = true
				}
			}
			if !on {
				l.err("E-HA-26", VRRPPath, r.ID, "unicast-source", "not-local", "unicast-source "+src.String()+" isn't an address of "+iface+" in /ip/address")
			}
		}
	}
	if len(groups) > 1 {
		l.err("E-HA-27", VRRPPath, "", "sync-group", "one-group", "every instance must be in one sync-group, so the box fails over as a whole")
	}
	ifs := map[string]bool{}
	for _, r := range vrrp {
		ifs[r.Get("interface").Str()] = true
	}
	if len(vrrp) > 0 && len(ifs) < 2 {
		l.warn("W-HA-22", VRRPPath, "", "interface", "one-segment", "VRRP on one interface only: a partition of that one segment makes both boxes active")
	}
	// The adverts' firewall rows are a zone's (its pair to self and self to it): an instance on an
	// interface in no zone sends and hears nothing, so both boxes go active (OS test 47, A-1705).
	zoned := map[string]bool{}
	for _, z := range l.e.Rows("/firewall/zone") {
		for _, n := range strs(z.Get("interfaces")) {
			zoned[n] = true
		}
	}
	for _, r := range vrrp {
		if l.e.Registry.Object("/firewall/zone") == nil {
			break // a registry with no firewall, as some tests have: nothing to say
		}
		if iface := r.Get("interface").Str(); iface != "" && !zoned[iface] {
			l.warn("W-HA-43", VRRPPath, r.ID, "interface", "unzoned", iface+" is in no zone, so the firewall drops its VRRP adverts both ways and both boxes go active: put it in a zone")
		}
	}
	// A routing rule on a virtual MAC's parent is written for the macvlan too (A-3175), but an inverted
	// one can't be: traffic arriving by the virtual MAC is not the parent's to it.
	if vm := VMACs(l.e); len(vm) > 0 && l.e.Registry.Object(routing.Rule.Path) != nil {
		for _, r := range l.e.Rows(routing.Rule.Path) {
			if !r.Enabled() || !r.Get("invert").Bool() {
				continue
			}
			for _, field := range []string{"interface", "oif"} {
				if n := r.Get(field).Str(); len(vm[n]) > 0 {
					l.warn("W-HA-44", routing.Rule.Path, r.ID, field, "vmac", fmt.Sprintf("%s=%s with invert=yes: traffic the hosts send to the virtual MAC arrives on %s, which this rule takes as not %s, so it matches. Write the rule without invert to have it apply to them as to %s", field, n, strings.Join(vm[n], " and "), n, n))
				}
			}
		}
	}

	// The sync link.
	if syncIf != "" {
		if len(vipIfs[syncIf]) > 0 {
			l.err("E-HA-40", SyncPath, schema.SingletonID, "interface", "vip", "the sync interface carries a VIP")
		}
		for _, z := range l.e.Rows("/firewall/zone") {
			if slices.Contains(strs(z.Get("interfaces")), syncIf) {
				l.err("E-HA-40", SyncPath, schema.SingletonID, "interface", "zone", syncIf+" is in zone "+z.Get("name").Str()+": the sync interface sits in the built-in zone ha-sync")
			}
		}
		if l.isKind("/interface/vlan", syncIf) || l.isKind("/interface/bridge", syncIf) || l.isKind("/interface/bond", syncIf) {
			l.warn("W-HA-40", SyncPath, schema.SingletonID, "interface", "not-direct", syncIf+" isn't a direct link. conntrackd's manual calls a dedicated link mandatory")
		}
		local, lok := addr(sync.Get("local-address"))
		peer, pok := addr(sync.Get("peer-address"))
		if lok {
			var on *netip.Prefix
			for _, p := range l.ifAddrs(syncIf) {
				if p.Addr() == local {
					p := p
					on = &p
				}
			}
			switch {
			case on == nil:
				l.err("E-HA-42", SyncPath, schema.SingletonID, "local-address", "not-local", local.String()+" isn't an address of "+syncIf+" in /ip/address")
			case pok && !on.Masked().Contains(peer):
				l.err("E-HA-42", SyncPath, schema.SingletonID, "peer-address", "subnet", peer.String()+" isn't in "+syncIf+"'s subnet "+on.Masked().String())
			}
		}
	}
	for _, p := range prefixes(sync.Get("ignore-address")) {
		for _, vs := range vipIfs {
			for _, v := range vs {
				if p.Contains(v.Addr()) {
					l.err("E-HA-46", SyncPath, schema.SingletonID, "ignore-address", "vip", p.String()+" holds the VIP "+v.Addr().String()+": conntrackd tests both sources, so flows terminating on the VIP would never sync")
				}
			}
		}
	}

	// What must be active-only.
	active := map[string]bool{}
	for _, s := range strs(ha.Get("active-only")) {
		active[s] = true
		path, name, ok := SplitActiveOnly(s)
		if !ok {
			continue
		}
		if o := l.c.Registry.Object(path); o != nil && o.Key != "" {
			// A row that exists, enabled or not, as the catalogue has it: the standby's own hold of an
			// active-only row's disabled is checked as config, and a rule wanting it enabled refused
			// every stop (found on the lab, T-CT-9).
			there := false
			for _, r := range l.e.Rows(path) {
				there = there || r.Get(o.Key).Str() == name
			}
			if !there {
				l.err("E-HA-6", Path, schema.SingletonID, "active-only", "missing", s+" names no row")
			}
		}
	}
	need := func(path, why string) {
		o := l.c.Registry.Object(path)
		if o == nil || o.Key == "" {
			return
		}
		names := l.names(path, o.Key)
		keys := make([]string, 0, len(names))
		for n := range names {
			keys = append(keys, n)
		}
		sort.Strings(keys)
		for _, n := range keys {
			if !active[path+":"+n] {
				l.err(why, path, names[n].ID, "", "active-only", fmt.Sprintf("%s:%s must be in /system/ha active-only: a standby running it would take the session, answer beside the active, or reflect twice", path, n))
			}
		}
	}
	for _, path := range []string{"/interface/pppoe-client", "/interface/l2tp-client", "/interface/wireguard", "/ip/dhcp-client", "/ipv6/dhcp-client", "/ip/mdns-relay"} {
		need(path, "E-HA-3")
	}
	for _, path := range []string{"/ip/dhcp-server", "/ipv6/dhcp-server", "/ipv6/nd"} {
		o := l.c.Registry.Object(path)
		if o == nil {
			continue
		}
		key := o.Key
		for _, r := range l.e.Rows(path) {
			if !r.Enabled() || len(vipIfs[r.Get("interface").Str()]) == 0 {
				continue
			}
			if !active[path+":"+r.Get(key).Str()] {
				l.err("E-HA-4", path, r.ID, "interface", "active-only", fmt.Sprintf("%s:%s is on an interface with a VIP, so it must be in /system/ha active-only: two servers on one segment answer twice", path, r.Get(key).Str()))
			}
		}
	}
	l.bgpNextHop(active, vipIfs)
	l.haRouterID()
	// RAs from the VIP's link-local (RFC 9568 6.4.3).
	for _, r := range l.e.Rows("/ipv6/nd") {
		ll, ok := v6Inst[r.Get("interface").Str()]
		if !r.Enabled() || !ok {
			continue
		}
		src := strs(r.Get("ra-src-address"))
		if len(src) == 0 || src[0] != ll.String() {
			l.err("E-HA-7", "/ipv6/nd", r.ID, "ra-src-address", "vip", fmt.Sprintf("on an HA pair, RAs on %s come from the IPv6 instance's link-local VIP: set ra-src-address=%s, so hosts' default router moves with it", r.Get("interface").Str(), ll))
		}
	}
	// NAT out of a VIP interface.
	for _, r := range l.e.Rows("/firewall/nat") {
		if !r.Enabled() {
			continue
		}
		act := r.Get("action").Str()
		outs := strs(r.Get("out-interface"))
		if out := r.Get("out-interface").Str(); len(outs) == 0 && out != "" {
			outs = []string{out}
		}
		for _, o := range outs {
			vips := vipIfs[strings.TrimPrefix(o, "!")]
			if len(vips) == 0 || strings.HasPrefix(o, "!") {
				continue
			}
			if act == "masquerade" {
				l.err("E-HA-5", "/firewall/nat", r.ID, "action", "masquerade", fmt.Sprintf("masquerade out of %s takes the box's own address, which the peer doesn't have, so its flows can't survive failover. Use action=source-nat to-addresses=%s", o, vips[0].Addr()))
			}
			if act == "source-nat" {
				for _, own := range l.ifAddrs(o) {
					if t, ok := addr(r.Get("to-addresses")); ok && t == own.Addr() && !containsAddr(vips, t) {
						l.err("E-HA-5", "/firewall/nat", r.ID, "to-addresses", "own-address", fmt.Sprintf("%s is this box's own address on %s, which the peer doesn't have. Use the VIP %s", t, o, vips[0].Addr()))
					}
				}
			}
		}
		if t, ok := addr(r.Get("to-addresses")); ok && t.Is6() && act != "nptv6" {
			l.warn("W-HA-7", "/firewall/nat", r.ID, "to-addresses", "nat66", "NAT66 flows don't survive failover: conntrackd carries IPv4 NAT attributes only")
		}
	}
	l.dhcpOwnAddress(vipIfs)
	l.dhcpNotVIP(vipIfs)
	l.checkOnActiveOnly(active)
	l.wireguardSource(vipIfs)
	// Policy offload.
	for _, r := range l.e.Rows("/firewall/policy") {
		if r.Enabled() && r.Get("offload").Bool() {
			l.warn("W-HA-4", "/firewall/policy", r.ID, "offload", "ha", "offloaded flows across failover are unverified until failover with offloaded flows has been tested")
		}
	}
	// Preempt with PPP active-only.
	ppp := false
	for s := range active {
		if strings.HasPrefix(s, "/interface/pppoe-client:") || strings.HasPrefix(s, "/interface/l2tp-client:") {
			ppp = true
		}
	}
	for _, r := range vrrp {
		if ppp && r.Get("preempt").Bool() {
			l.warn("W-HA-1", VRRPPath, r.ID, "preempt", "re-dial", "with a PPP WAN in active-only, every failback re-dials it. preempt=no is recommended")
		}
	}
	if ntp := l.e.Rows("/system/ntp/client"); len(ntp) > 0 && ntp[0].Get("disabled").Bool() {
		l.warn("W-HA-5", Path, schema.SingletonID, "disabled", "no-ntp", "HA with no NTP client: clock skew between the boxes breaks WireGuard handshakes after failover")
	}
	if ha.Get("keep-vip-on-stop").Bool() {
		l.warn("W-HA-12", Path, schema.SingletonID, "keep-vip-on-stop", "duplicate", "a box whose keepalived stops keeps answering on the VIPs, and the peer may take over beside it")
	}
	if sync.Get("expectation-sync").Str() == "no" {
		for _, r := range l.e.Rows("/firewall/helper") {
			if r.Enabled() {
				l.warn("W-HA-42", SyncPath, schema.SingletonID, "expectation-sync", "helper", "a helper is in use and expectation-sync=no, so a data channel being set up at failover is refused on the new active")
				break
			}
		}
	}
}

// dhcpOwnAddress is E-HA-9 (A-750): a DHCP server on a VIP interface that hands its clients this
// box's own address there as their gateway or resolver. The peer doesn't have that address, so
// after a failover the clients would still be sent to the box that's gone. self on such an
// interface means the VIP, and so does naming the VIP. An interface with no VIP of the address's
// family has nothing better to hand out, and is left alone.
func (l linter) dhcpOwnAddress(vipIfs map[string][]netip.Prefix) {
	ifs := make([]string, 0, len(vipIfs))
	for iface := range vipIfs {
		ifs = append(ifs, iface)
	}
	sort.Strings(ifs)
	check := func(path, id, field string, v schema.Value, only string) {
		for _, s := range strs(v) {
			a, err := netip.ParseAddr(s)
			if err != nil {
				continue
			}
			for _, iface := range ifs {
				vips := vipIfs[iface]
				if (only != "" && iface != only) || containsAddr(vips, a) || !containsAddr(l.ifAddrs(iface), a) {
					continue
				}
				for _, vip := range vips {
					if vip.Addr().Is4() != a.Is4() || vip.Addr().IsLinkLocalUnicast() {
						continue
					}
					l.err("E-HA-9", path, id, field, "own-address", fmt.Sprintf("%s is this box's own address on %s, which the peer doesn't have, so after a failover clients would still be sent to it. Use self, which means the VIP there, or the VIP %s", a, iface, vip.Addr()))
					break
				}
			}
		}
	}
	// A DHCPv4 network isn't tied to one interface, so its addresses are looked for on every one
	// with a VIP.
	for _, r := range l.e.Rows("/ip/dhcp-server/network") {
		if !r.Enabled() {
			continue
		}
		check("/ip/dhcp-server/network", r.ID, "gateway", r.Get("gateway"), "")
		check("/ip/dhcp-server/network", r.ID, "dns-server", r.Get("dns-server"), "")
	}
	for _, r := range l.e.Rows("/ipv6/dhcp-server") {
		if r.Enabled() {
			check("/ipv6/dhcp-server", r.ID, "dns-server", r.Get("dns-server"), r.Get("interface").Str())
		}
	}
}

func containsAddr(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Addr() == a {
			return true
		}
	}
	return false
}

func (l linter) isKind(path, name string) bool {
	_, ok := l.names(path, "name")[name]
	return ok
}

func (l linter) isPPP(name string) bool {
	return l.isKind("/interface/pppoe-client", name) || l.isKind("/interface/l2tp-client", name)
}
