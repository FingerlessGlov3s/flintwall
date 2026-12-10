package routing

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// PeerValue is a peer's setting as it takes effect: its own, else its template's, else the default.
func PeerValue(reg *schema.Registry, c *schema.Config, peer schema.Row, name string) (schema.Value, string) {
	if v := peer.Get(name); !v.IsZero() {
		return v, "peer"
	}
	if t := peer.Get("template").Str(); t != "" {
		if tr, ok := c.Row(BGPTemplatePath, t); ok {
			if v := tr.Get(name); !v.IsZero() {
				return v, "template " + tr.Get("name").Str()
			}
		}
	}
	if o := reg.Object(BGPPeerPath); o != nil {
		if f := o.Field(name); f != nil {
			return f.DefaultValue(), "default"
		}
	}
	return schema.Value{}, "default"
}

// PeerTemplateDisabled says the peer's template is disabled, which disables every peer that names it (TEMPLATE-1).
func PeerTemplateDisabled(c *schema.Config, peer schema.Row) bool {
	if t := peer.Get("template").Str(); t != "" {
		if tr, ok := c.Row(BGPTemplatePath, t); ok {
			return tr.Get("disabled").Bool()
		}
	}
	return false
}

// PeerInstance is the instance a peer uses: its own, or its template's.
func PeerInstance(c *schema.Config, peer schema.Row) (schema.Row, bool) {
	id := peer.Get("instance").Str()
	if id == "" {
		if tr, ok := c.Row(BGPTemplatePath, peer.Get("template").Str()); ok {
			id = tr.Get("instance").Str()
		}
	}
	if id == "" {
		return schema.Row{}, false
	}
	return c.Row(BGPInstancePath, id)
}

// IsEBGP says whether a peer is external: its remote AS differs from its local one.
func IsEBGP(reg *schema.Registry, c *schema.Config, peer schema.Row) bool {
	ra, _ := PeerValue(reg, c, peer, "remote-as")
	switch ra.Str() {
	case "external":
		return true
	case "internal":
		return false
	}
	local, _ := PeerValue(reg, c, peer, "local-as")
	if local.IsZero() {
		if in, ok := PeerInstance(c, peer); ok {
			local = in.Get("as")
		}
	}
	return local.IsZero() || ra.Int() != local.Int()
}

// Chains returns every chain name in the config, with whether it's used.
func Chains(c *schema.Config) map[string]bool {
	out := map[string]bool{}
	for _, r := range c.Rows(FilterPath) {
		out[r.Get("chain").Str()] = true
	}
	return out
}

// managedTable reports a table name Flintwall keeps by itself.
func managedTable(c *schema.Config, ref string) bool {
	if r, ok := c.Row(Table.Path, ref); ok {
		ref = r.Get("name").Str()
	}
	return strings.HasPrefix(ref, ManagedPrefix) || strings.HasPrefix(ref, UnderlayPrefix) || strings.HasPrefix(ref, "check-")
}

func vrfMain(c *schema.RowCheck) {
	if v := c.Get("vrf").Str(); v != "" && v != "main" {
		c.Error("E-NOT-YET", "vrf", "vrf", "VRFs other than main aren't built yet, so this would do nothing")
	}
}

func routerID(c *schema.RowCheck) {
	if v := c.Get("router-id").Str(); v == "0.0.0.0" || v == "255.255.255.255" {
		c.Error("E-BIRD-ROUTER-ID", "router-id", "zero", "a router id has to be non-zero, and 255.255.255.255 is refused by peers")
	}
}

func validateBird(c *schema.RowCheck) {
	routerID(c)
	if d, _ := schema.ParseDuration(c.Get("watchdog-timeout").Str()); d == 0 {
		c.Warn("W-BIRD-WATCHDOG", "watchdog-timeout", "off", "with no watchdog timeout a stuck BIRD keeps stale sessions until someone notices")
	}
	// A static ROA fills the same tables a cache does, so it turns rov on as a cache does. A box
	// whose only ROAs are static, kept for match-rpki, rejected nothing on import before that: the notice
	// says it does now, at the first commit after the update and after.
	if !c.Get("rov").Bool() && anyEnabled(c.Config, RPKIPath, ROAPath) {
		c.Warn("W-BIRD-ROV", "rov", "off", "an RPKI cache or a static ROA is configured, and invalid routes will be accepted")
	}
	if c.Get("rov").Bool() && !anyEnabled(c.Config, RPKIPath) && anyEnabled(c.Config, ROAPath) {
		c.Notice("N-BIRD-ROV-STATIC", "rov", "static", "with no RPKI cache, the static ROAs alone are checked: routes they make invalid are rejected on eBGP import (a peer's rov=no keeps them)")
	}
}

func validateInstance(c *schema.RowCheck) {
	vrfMain(c)
	routerID(c)
	if v := c.Get("ha-router-id").Str(); v == "0.0.0.0" || v == "255.255.255.255" {
		c.Error("E-BIRD-ROUTER-ID", "ha-router-id", "zero", "a router id has to be non-zero, and 255.255.255.255 is refused by peers")
	}
	as := c.Get("as").Int()
	if as == 23456 {
		c.Error("E-BGP-AS", "as", "as-trans", "23456 is AS_TRANS (RFC 6793), not an AS")
	}
	if conf := c.Get("confederation"); !conf.IsZero() && conf.Int() == as {
		c.Error("E-BGP-CONFED", "confederation", "same-as", "the confederation's AS can't be the member AS")
	}
	if t := c.Get("routing-table").Str(); managedTable(c.Config, t) {
		c.Error("E-BGP-TABLE", "routing-table", "managed", "that table is one Flintwall keeps by itself")
	}
	kernelOnlyTable(c, "E-BGP-TABLE", "routing-table")
	for _, o := range c.Config.Rows(BGPInstancePath) {
		if o.ID != c.Row.ID && o.Get("as").Int() == as && vrfOf(o) == vrfOf(c.Row) {
			c.Error("E-BGP-INSTANCE-DUP", "as", "unique", "another instance, "+o.Get("name").Str()+", has this AS in this VRF")
		}
	}
}

func vrfOf(r schema.Row) string {
	if v := r.Get("vrf").Str(); v != "" {
		return v
	}
	return "main"
}

func validateTemplate(c *schema.RowCheck) {
	defer validateBGPWildcards(c)
	used := false
	for _, p := range c.Config.Rows(BGPPeerPath) {
		if p.Get("template").Str() == c.Row.ID {
			used = true
		}
	}
	if !used {
		c.Notice("N-BGP-TEMPLATE-UNUSED", "name", "unused", "no peer names this template")
	}
	checkChains(c)
	kernelOnlyTable(c, "E-BGP-TABLE", "routing-table", "igp-table")
}

// kernelOnlyTable refuses local and default on a field that names BIRD's table. TableRef takes
// them for a route or a rule, but BIRD's routes go in main or a table of /routing/table, and the generator
// has no table of its own for the kernel's local and default. Each row is checked for its own value, so a
// peer that inherits one from its template is not refused twice.
func kernelOnlyTable(c *schema.RowCheck, code string, fields ...string) {
	for _, f := range fields {
		if v := c.Row.Get(f).Str(); v == "local" || v == "default" {
			c.Error(code, f, "kernel-only", "the routing daemon's routes go in main or a table of /routing/table; "+v+" is one the kernel keeps for itself")
		}
	}
}

// checkChains refuses a chain name that names no chain.
func checkChains(c *schema.RowCheck) {
	chains := Chains(c.Config)
	for _, f := range []string{"in-filter", "in-filter-ipv6", "out-filter", "out-filter-ipv6"} {
		if n := c.Row.Get(f).Str(); n != "" && !chains[n] {
			c.Error("E-FILTER-CHAIN", f, "exists", "no /routing/filter row has chain "+n)
		}
	}
}

func validatePeer(c *schema.RowCheck) {
	defer validateBGPWildcards(c)
	reg := c.Registry
	get := func(n string) schema.Value { v, _ := PeerValue(reg, c.Config, c.Row, n); return v }
	in, ok := PeerInstance(c.Config, c.Row)
	if !ok {
		c.Error("E-BGP-INSTANCE", "instance", "required", "a peer needs an instance, its own or its template's")
	}
	// A template's remote-as stands in for a peer's own (TEMPLATE-1); with neither it is required.
	if get("remote-as").IsZero() {
		c.Error("E-REQUIRED", "remote-as", "required", "must be set on the peer or on its template")
	}
	ebgp := IsEBGP(reg, c.Config, c.Row)
	checkChains(c)
	if ebgp && get("in-filter").IsZero() {
		c.Error("E-BGP-RFC8212", "in-filter", "required", "an eBGP peer needs in-filter, naming a chain that says what to accept (RFC 8212)")
	}
	multihop := get("multihop").Str()
	if multihop == "auto" {
		if ebgp {
			multihop = "no"
		} else {
			multihop = "yes"
		}
	}
	if multihop == "yes" && !get("source-interface").IsZero() {
		c.Error("E-BGP-MULTIHOP", "source-interface", "direct-only", "source-interface is for a direct session, and this one is multihop")
	}
	if get("onlink").Bool() && get("source-interface").IsZero() {
		c.Error("E-BGP-ONLINK", "onlink", "needs-interface", "onlink needs source-interface")
	}
	ra := c.Row.Get("remote-address").Str()
	addr, dev := splitPeerAddress(ra)
	if dev != "" && get("source-interface").Str() != "" && get("source-interface").Str() != dev {
		c.Error("E-BGP-ZONE", "remote-address", "interface", "the address's interface differs from source-interface")
	}
	if strings.HasPrefix(ra, "peer%") {
		if !pppClient(c.Config, dev) {
			c.Error("E-BGP-PEER-LL", "remote-address", "ppp", "peer%"+dev+" takes the far end's link-local from a PPP session, and "+dev+" isn't a PPP client")
		}
	} else if !addr.IsValid() {
		c.Error("E-BGP-ADDRESS", "remote-address", "address", ra+" isn't an address")
	} else if addr.Is6() && addr.IsLinkLocalUnicast() && dev == "" && get("source-interface").IsZero() {
		c.Error("E-BGP-ZONE", "remote-address", "link-local", "a link-local peer needs %interface, or source-interface")
	}
	// BIRD refuses strict bind with nothing to bind to (round 3): a local address or an interface.
	if get("strict-bind").Bool() && net.ParseIP(get("local-address").Str()) == nil && get("source-interface").IsZero() && dev == "" {
		c.Error("E-BGP-STRICT-BIND", "strict-bind", "needs-local", "strict-bind needs a local-address given as an address, or source-interface")
	}
	if _, why := ResolveLocalAddress(c.Config, get("local-address").Str(), addr); why != "" {
		c.Error("E-BGP-LOCAL", "local-address", "resolve", why)
	}
	if get("route-reflector-client").Bool() && ebgp {
		c.Error("E-BGP-RR", "route-reflector-client", "ibgp", "route reflection is iBGP, and this peer is external")
	}
	role := get("role").Str()
	if role != "none" && !ebgp {
		c.Error("E-BGP-ROLE", "role", "ebgp", "roles are for eBGP (RFC 9234)")
	}
	if get("require-role").Bool() && role == "none" {
		c.Error("E-BGP-ROLE", "require-role", "needs-role", "require-role needs a role")
	}
	hold := get("hold-time")
	if h := hold.Int(); h == 1 || h == 2 {
		c.Error("E-BGP-HOLD", "hold-time", "range", "the hold time is 0, or 3 seconds or more (RFC 4271)")
	}
	if k := get("keepalive-time"); !k.IsZero() && hold.Int() != 0 && k.Int() > hold.Int() {
		c.Error("E-BGP-HOLD", "keepalive-time", "below-hold", "keepalive-time is above hold-time")
	}
	fams := familiesOf(get("address-families"), addr, ra)
	for _, n := range get("network").Items() {
		p, err := netip.ParsePrefix(n.Str())
		if err != nil {
			continue
		}
		f := "ipv6"
		if p.Addr().Is4() {
			f = "ipv4"
		}
		if !slices.Contains(fams, f) {
			c.Error("E-BGP-NETWORK-FAMILY", "network", "family", n.Str()+" is "+f+", which isn't one of address-families")
		}
		// The default prefix is announced by default-originate. As a network it also became a policy rule from
		// every source to BGP's table, ahead of the return path's marks, which the kernel shows as "from all" and
		// the commit reverted (lab 2026-11-24).
		if p.Bits() == 0 {
			c.Error("E-BGP-NETWORK-DEFAULT", "network", "default", n.Str()+" is the default prefix: announce it with default-originate")
		}
		if get("network-require-route").Bool() && !get("network-blackhole").Bool() && !networkRouted(c.Config, p.Masked()) {
			c.Warn("W-BGP-NETWORK-ROUTE", "network", "no-route", n.Str()+" has no route here, neither a static route nor a connected network, so it stays unannounced until one appears. network-require-route=no announces it whatever")
		}
	}
	auth := get("authentication").Str()
	pw := !get("password").IsZero()
	keys := 0
	for _, k := range c.Config.Rows(BGPAOKeyPath) {
		if k.Get("peer").Str() == c.Row.ID && !k.Get("disabled").Bool() {
			keys++
		}
	}
	switch auth {
	case "ao":
		c.Error("E-NOT-YET", "authentication", "tcp-ao", noTCPAO)
		if pw {
			c.Error("E-BGP-AUTH", "password", "ao", "TCP-AO and a TCP-MD5 password can't both be on one session")
		}
		if keys == 0 {
			c.Error("E-BGP-AUTH", "authentication", "ao-keys", "authentication=ao needs a /routing/bgp/ao-key for this peer")
		}
	case "md5":
		if !pw {
			c.Error("E-BGP-AUTH", "password", "md5", "authentication=md5 needs a password")
		}
	}
	for _, t := range []string{"routing-table", "igp-table"} {
		if v := get(t).Str(); v != "" && managedTable(c.Config, v) {
			c.Error("E-BGP-TABLE", t, "managed", "that table is one Flintwall keeps by itself")
		}
	}
	kernelOnlyTable(c, "E-BGP-TABLE", "routing-table", "igp-table")
	for _, pair := range [][2]string{{"min-graceful-restart-time", "max-graceful-restart-time"}, {"min-long-lived-stale-time", "max-long-lived-stale-time"}} {
		lo, hi := get(pair[0]), get(pair[1])
		if !lo.IsZero() && !hi.IsZero() && lo.Int() > hi.Int() {
			c.Error("E-BGP-GR", pair[0], "order", pair[0]+" is above "+pair[1])
		}
	}
	bgpPostconfig(c, get, ebgp, multihop, dev, addr)
	if in.ID != "" && vrfOf(in) != "main" {
		c.Error("E-NOT-YET", "instance", "vrf", "its instance's VRF isn't main, and VRFs aren't built yet")
	}
	local := get("local-address").Str()
	for _, o := range c.Config.Rows(BGPPeerPath) {
		if o.ID == c.Row.ID || o.Get("remote-address").Str() != ra {
			continue
		}
		ol, _ := PeerValue(reg, c.Config, o, "local-address")
		if ol.Str() == local {
			c.Error("E-BGP-PEER-DUP", "remote-address", "unique", "another peer, "+o.Get("name").Str()+", has this address and local address")
		}
	}
	if get("allow-as-in").Str() == "any" {
		c.Warn("W-BGP-ALLOW-AS", "allow-as-in", "any", "any turns the AS loop check off")
	}
	if !get("export-limit").IsZero() {
		c.Warn("W-BGP-EXPORT-LIMIT", "export-limit", "experimental", "BIRD marks the export limit experimental: the count can overrun during a reload")
	}
	if get("rov").Str() == "yes" && !anyEnabled(c.Config, RPKIPath, ROAPath) {
		// Asked for and nothing to check against, so nothing is rejected.
		c.Warn("W-BGP-ROV", "rov", "empty", "rov is yes, and no RPKI cache or static ROA is enabled to check against: no route is rejected")
	}
	if ebgp {
		for _, f := range []string{"receive-limit", "receive-limit-ipv6"} {
			if get(f).Str() == "none" {
				c.Warn("W-BGP-NO-LIMIT", f, "none", "a peer that sends a full table by mistake can fill the box's memory")
			}
		}
		for _, f := range []string{"guard", "guard-special-purpose", "guard-own-prefixes", "honour-graceful-shutdown"} {
			if !get(f).Bool() {
				c.Warn("W-BGP-GUARD", f, "off", "this part of the inbound guard RFC 7454 asks for is off")
			}
		}
		for _, f := range []string{"guard-private-as", "scrub-own-communities"} {
			if get(f).Str() == "no" {
				c.Warn("W-BGP-GUARD", f, "off", "this part of the inbound guard RFC 7454 asks for is off")
			}
		}
		if get("advertise-hostname").Bool() {
			c.Warn("W-BGP-HOSTNAME", "advertise-hostname", "ebgp", "this tells the peer /routing/bird hostname")
		}
		if !get("ttl-security").Bool() && multihop == "no" {
			c.Notice("N-BGP-GTSM", "ttl-security", "direct", "RFC 7454 recommends ttl-security on a direct eBGP session, and both sides must agree")
		}
		if get("rov").Str() == "no" && anyEnabled(c.Config, RPKIPath, ROAPath) {
			c.Warn("W-BGP-ROV", "rov", "off", "an RPKI cache or a static ROA is configured, and this peer's invalid routes will be accepted")
		}
	}
}

// bgpPostconfig refuses at commit what BIRD 3.4.0's bgp_postconfig (proto/bgp/bgp.c) refuses or
// warns about, so bird -p never sees it. BIRD's "internal" there is local AS equal to remote AS,
// which is !ebgp here (IsEBGP). A BIRD warning on a combination that does nothing is an error here
// too: a require-* whose capability is off would refuse every session, or none, silently.
func bgpPostconfig(c *schema.RowCheck, get func(string) schema.Value, ebgp bool, multihop, dev string, addr netip.Addr) {
	gr, llgr := get("graceful-restart").Str(), get("long-lived-graceful-restart").Str()
	if llgr != "no" && gr == "no" {
		// cf_error "Long-lived graceful restart requires basic graceful restart".
		c.Error("E-BGP-GR", "long-lived-graceful-restart", "needs-gr", "long-lived graceful restart needs graceful-restart aware or yes")
	}
	if get("require-graceful-restart").Bool() && gr == "no" {
		// cf_warn "Graceful restart required but not enabled".
		c.Error("E-BGP-GR", "require-graceful-restart", "needs-gr", "require-graceful-restart needs graceful-restart aware or yes")
	}
	if get("require-long-lived-graceful-restart").Bool() && llgr == "no" {
		// cf_warn "Long-lived graceful restart required but not enabled" (round 4, everything.conf).
		c.Error("E-BGP-GR", "require-long-lived-graceful-restart", "needs-llgr", "require-long-lived-graceful-restart needs long-lived-graceful-restart aware or yes")
	}
	if get("require-extended-messages").Bool() && !get("extended-messages").Bool() {
		c.Error("E-BGP-CAPS", "require-extended-messages", "needs-extended", "require-extended-messages needs extended-messages")
	}
	if !ebgp {
		// cf_error "Enforce first AS check is requires EBGP sessions" (round 4, probe-bgp-ibgp.conf).
		// The check never applies to iBGP (bgp_decode_as_path in proto/bgp/attrs.c tests
		// !p->is_internal), so the generator leaves it out there, and a value set on purpose says so.
		if v, from := PeerValue(c.Registry, c.Config, c.Row, "enforce-first-as"); v.Bool() && from != "default" {
			c.Warn("W-BGP-FIRST-AS", "enforce-first-as", "ibgp", "enforce-first-as is for eBGP, and this peer is internal, so it isn't written (set on the "+from+")")
		}
		if get("route-server-client").Bool() {
			c.Error("E-BGP-RS", "route-server-client", "ebgp", "a route server client is an external neighbour")
		}
	}
	hold := get("hold-time").Int()
	keep := get("keepalive-time")
	if s := get("send-hold-time"); !s.IsZero() && s.Int() > 0 && s.Int() < hold {
		c.Error("E-BGP-HOLD", "send-hold-time", "below-hold", "send-hold-time is 0, or at least hold-time")
	}
	if m := get("min-hold-time"); !m.IsZero() && m.Int() > hold {
		c.Error("E-BGP-HOLD", "min-hold-time", "above-hold", "min-hold-time is above hold-time")
	}
	ka := hold / 3
	if !keep.IsZero() {
		ka = keep.Int()
	}
	if m := get("min-keepalive-time"); !m.IsZero() && m.Int() > ka {
		c.Error("E-BGP-HOLD", "min-keepalive-time", "above-keepalive", "min-keepalive-time is above the keepalive time")
	}
	if !keep.IsZero() && keep.Int() <= hold && keep.Int() > hold/2 {
		c.Warn("W-BGP-KEEPALIVE", "keepalive-time", "half-hold", "keepalive-time is above half of hold-time, so one lost keepalive can drop the session")
	}
	if multihop == "yes" {
		if get("check-link").Str() == "yes" {
			c.Error("E-BGP-MULTIHOP", "check-link", "direct-only", "check-link is for a direct session, and this one is multihop")
		}
		if dev != "" || addr.IsValid() && addr.Is6() && addr.IsLinkLocalUnicast() {
			c.Error("E-BGP-MULTIHOP", "remote-address", "direct-only", "a link-local or %interface peer is direct, and this one is multihop")
		}
		if get("use-bfd").Str() != "no" && net.ParseIP(get("local-address").Str()) == nil {
			c.Error("E-BGP-BFD", "local-address", "multihop", "BFD on a multihop session needs local-address given as an address")
		}
	}
	if ra := get("remote-as"); ra.Int() > 65535 && (!get("enable-as4").Bool() || !get("capabilities").Bool()) {
		c.Error("E-BGP-AS", "remote-as", "as4", "a four-octet remote-as needs enable-as4 and capabilities")
	}
}

// familiesOf is a peer's channels: as set, or the remote address's family.
func familiesOf(set schema.Value, addr netip.Addr, raw string) []string {
	var out []string
	for _, v := range set.Items() {
		out = append(out, v.Str())
	}
	if len(out) > 0 {
		return out
	}
	if addr.Is4() {
		return []string{"ipv4"}
	}
	if addr.IsValid() || strings.HasPrefix(raw, "peer%") {
		return []string{"ipv6"}
	}
	return nil
}

// PeerFamilies is a peer's channels.
func PeerFamilies(reg *schema.Registry, c *schema.Config, peer schema.Row) []string {
	v, _ := PeerValue(reg, c, peer, "address-families")
	ra := peer.Get("remote-address").Str()
	a, _ := splitPeerAddress(ra)
	return familiesOf(v, a, ra)
}

// splitPeerAddress splits address%interface, and peer%interface, whose address is learned.
func splitPeerAddress(s string) (netip.Addr, string) {
	host, dev, _ := strings.Cut(s, "%")
	if host == "peer" {
		return netip.Addr{}, dev
	}
	a, _ := netip.ParseAddr(host)
	return a, dev
}

// SplitPeerAddress is splitPeerAddress for other packages.
// ResolveLocalAddress turns a local-address into the address BIRD's config can carry, for a session
// with a remote end of remote's family. An address is itself, auto and unset are "no address" (BIRD
// picks the source from the route), and an interface is its one static, non-link-local address of
// that family in /ip/address. The second result is why it can't be written, for a commit error:
// BIRD takes only an address, so the generator never leaves the setting out unsaid.
func ResolveLocalAddress(c *schema.Config, la string, remote netip.Addr) (netip.Addr, string) {
	if la == "" || la == "auto" {
		return netip.Addr{}, ""
	}
	if a, err := netip.ParseAddr(la); err == nil {
		return a, ""
	}
	if strings.Contains(la, "@") {
		return netip.Addr{}, la + " takes an address from a pool, which changes and can't be written into the routing daemon's config: give an address, or the interface"
	}
	if !remote.IsValid() || remote.Is6() && remote.IsLinkLocalUnicast() {
		return netip.Addr{}, la + " can't be resolved for this session: give the local address as an address"
	}
	var found []netip.Addr
	for _, r := range ipfam.Addresses(c) {
		if r.Get("disabled").Bool() || r.Get("interface").Str() != la {
			continue
		}
		p, err := netip.ParsePrefix(r.Get("address").Str())
		if err != nil || p.Addr().Is4() != remote.Is4() || p.Addr().IsLinkLocalUnicast() {
			continue
		}
		if !slices.Contains(found, p.Addr()) {
			found = append(found, p.Addr())
		}
	}
	switch len(found) {
	case 0:
		return netip.Addr{}, la + " has no static address of the peer's family in /ip/address: give the local address as an address"
	case 1:
		return found[0], ""
	}
	return netip.Addr{}, la + " has several addresses of the peer's family: give the local address as an address"
}

func SplitPeerAddress(s string) (netip.Addr, string) { return splitPeerAddress(s) }

func pppClient(c *schema.Config, name string) bool {
	for _, p := range []string{"/interface/pppoe-client", "/interface/l2tp-client"} {
		for _, r := range c.Rows(p) {
			if r.Get("name").Str() == name {
				return true
			}
		}
	}
	return false
}

// noTCPAO is why TCP-AO is refused: the image's kernel, Alpine's linux-lts, is built without it
// (round 1 read CONFIG_TCP_AO not set, CONFIG_TCP_MD5SIG=y). Accepting it would be a session that
// never comes up.
const noTCPAO = "TCP-AO needs a kernel built with CONFIG_TCP_AO, and this image's linux-lts isn't. TCP-MD5, password, works"

func validateAOKey(c *schema.RowCheck) {
	c.Error("E-NOT-YET", "peer", "tcp-ao", noTCPAO)
	id, s, r := c.Row.Get("key-id"), c.Row.Get("send-id"), c.Row.Get("recv-id")
	switch {
	case !id.IsZero() && (!s.IsZero() || !r.IsZero()):
		c.Error("E-BGP-AO-ID", "key-id", "either", "set key-id, or send-id and recv-id, not both")
	case id.IsZero() && (s.IsZero() || r.IsZero()):
		c.Error("E-BGP-AO-ID", "key-id", "required", "set key-id, or both send-id and recv-id")
	}
	sendOf := func(k schema.Row) string {
		if v := k.Get("key-id"); !v.IsZero() {
			return v.String()
		}
		return k.Get("send-id").String()
	}
	recvOf := func(k schema.Row) string {
		if v := k.Get("key-id"); !v.IsZero() {
			return v.String()
		}
		return k.Get("recv-id").String()
	}
	for _, o := range c.Config.Rows(BGPAOKeyPath) {
		if o.ID != c.Row.ID && o.Get("peer") == c.Row.Get("peer") && (sendOf(o) == sendOf(c.Row) || recvOf(o) == recvOf(c.Row)) {
			c.Error("E-BGP-AO-ID", "key-id", "unique", "another key of this peer has the same send or receive id")
		}
	}
	if p, ok := c.Config.Row(BGPPeerPath, c.Row.Get("peer").Str()); ok {
		if v, _ := PeerValue(c.Registry, c.Config, p, "authentication"); v.Str() != "ao" {
			c.Error("E-BGP-AO-PEER", "peer", "ao", "the peer's authentication isn't ao, so this key would do nothing")
		}
	}
}

func validateOSPFInstance(c *schema.RowCheck) {
	vrfMain(c)
	routerID(c)
	v, fam := c.Get("version").Str(), OSPFFamily(c.Row)
	if v == "2" && fam == "ipv6" {
		c.Error("E-OSPF-FAMILY", "address-family", "v2", "OSPFv2 is IPv4 only. Use version 3")
	}
	// BIRD refuses an OSPF protocol with no area: "No configured areas in OSPF" (round 3).
	areas := 0
	for _, a := range c.Config.Rows(OSPFAreaPath) {
		if a.Get("instance").Str() == c.Row.ID && !a.Get("disabled").Bool() {
			areas++
		}
	}
	if areas == 0 && !c.Get("disabled").Bool() {
		c.Error("E-OSPF-NO-AREA", "name", "area", "an OSPF instance needs an /routing/ospf/area, or BIRD refuses it")
	}
	// OSPFv3 with RFC 5838's address families: IPv4 needs it on, and each family has its own
	// instance id range (proto/ospf/config.Y refuses others).
	if v == "3" && fam == "ipv4" && !c.Get("rfc5838").Bool() {
		c.Error("E-OSPF-FAMILY", "rfc5838", "ipv4", "OSPFv3 carrying IPv4 needs rfc5838=yes")
	}
	if id := c.Get("instance-id").Int(); v == "3" && c.Get("rfc5838").Bool() {
		if fam == "ipv4" && (id < 64 || id > 95) || fam == "ipv6" && id > 31 {
			c.Error("E-OSPF-INSTANCE-ID", "instance-id", "rfc5838", "with rfc5838, OSPFv3's instance id is 0 to 31 for IPv6 and 64 to 95 for IPv4")
		}
	}
	if managedTable(c.Config, c.Get("routing-table").Str()) {
		c.Error("E-OSPF-TABLE", "routing-table", "managed", "that table is one Flintwall keeps by itself")
	}
	kernelOnlyTable(c, "E-OSPF-TABLE", "routing-table")
	for _, o := range c.Config.Rows(OSPFInstancePath) {
		if o.ID == c.Row.ID || o.Get("disabled").Bool() {
			continue
		}
		if ov := o.Get("version").Str(); (ov == v || ov == "" && v == "2") && OSPFFamily(o) == fam && o.Get("instance-id").Int() == c.Get("instance-id").Int() && o.Get("routing-table") == c.Row.Get("routing-table") {
			c.Error("E-OSPF-DUP", "instance-id", "unique", "another instance, "+o.Get("name").Str()+", has this version, family, table and instance id")
		}
	}
	if slices.ContainsFunc(c.Get("redistribute").Items(), func(v schema.Value) bool { return v.Str() == "bgp" }) && c.Get("out-filter").IsZero() {
		c.Warn("W-OSPF-REDIST-BGP", "redistribute", "bgp", "redistributing BGP with no out-filter may put a full table into OSPF")
	}
	if c.Row.Get("in-filter").Str() != "" && !Chains(c.Config)[c.Row.Get("in-filter").Str()] {
		c.Error("E-FILTER-CHAIN", "in-filter", "exists", "no /routing/filter row has that chain")
	}
	if c.Row.Get("out-filter").Str() != "" && !Chains(c.Config)[c.Row.Get("out-filter").Str()] {
		c.Error("E-FILTER-CHAIN", "out-filter", "exists", "no /routing/filter row has that chain")
	}
}

// OSPFFamily is an instance's family.
func OSPFFamily(r schema.Row) string {
	if f := r.Get("address-family").Str(); f != "" && f != "auto" {
		return f
	}
	if r.Get("version").Str() == "3" {
		return "ipv6"
	}
	return "ipv4"
}

func validateOSPFArea(c *schema.RowCheck) {
	typ := c.Get("type").Str()
	backbone := areaIsBackbone(c.Row.Get("area-id").Str())
	if backbone && typ != "default" {
		c.Error("E-OSPF-AREA", "type", "backbone", "the backbone can't be a stub or NSSA area")
	}
	if typ == "default" {
		for _, f := range []string{"no-summaries", "default-cost"} {
			if !c.Row.Get(f).IsZero() {
				c.Error("E-OSPF-AREA", f, "stub-only", f+" is for stub and NSSA areas")
			}
		}
	}
	if typ != "nssa" {
		for _, f := range []string{"external-ranges", "nssa-translator", "default-nssa", "default-cost2", "nssa-translator-stability"} {
			if !c.Row.Get(f).IsZero() {
				c.Error("E-OSPF-AREA", f, "nssa-only", f+" is for NSSA areas")
			}
		}
	}
	// proto/ospf/config.Y: an NSSA default needs summary propagation, and a type 2 cost needs it.
	if typ == "nssa" && c.Get("default-nssa").Bool() && c.Get("no-summaries").Bool() {
		c.Error("E-OSPF-AREA", "default-nssa", "summaries", "default-nssa needs summaries, so no-summaries=no")
	}
	if !c.Row.Get("default-cost2").IsZero() && !c.Get("default-nssa").Bool() {
		c.Error("E-OSPF-AREA", "default-cost2", "default-nssa", "default-cost2 is the NSSA default's, and needs default-nssa=yes")
	}
	for _, o := range c.Config.Rows(OSPFAreaPath) {
		if o.ID != c.Row.ID && o.Get("instance") == c.Row.Get("instance") && areaKey(o.Get("area-id").Str()) == areaKey(c.Row.Get("area-id").Str()) {
			c.Error("E-OSPF-AREA-DUP", "area-id", "unique", "another area of this instance has this id")
		}
	}
	if in, ok := c.Config.Row(OSPFInstancePath, c.Row.Get("instance").Str()); ok {
		fam := OSPFFamily(in)
		for _, f := range []string{"ranges", "external-ranges", "stubnets"} {
			for _, v := range c.Row.Get(f).Items() {
				p, err := netip.ParsePrefix(strings.Fields(v.Str())[0])
				if err == nil && (p.Addr().Is4() != (fam == "ipv4")) {
					c.Error("E-OSPF-FAMILY", f, "family", v.Str()+" isn't the instance's family")
				}
			}
		}
	}
}

func areaIsBackbone(id string) bool { return areaKey(id) == 0 }

// areaKey is an area id as a number, so 0 and 0.0.0.0 are one.
func areaKey(id string) uint32 {
	if a, err := netip.ParseAddr(id); err == nil && a.Is4() {
		b := a.As4()
		return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	}
	n, _ := strconv.ParseUint(id, 10, 32) // AreaID has checked it fits
	return uint32(n)
}

// AreaKey is areaKey for other packages.
func AreaKey(id string) uint32 { return areaKey(id) }

// onlyExclusions is true for a non-empty interface list whose every pattern leaves interfaces out.
func onlyExclusions(items []schema.Value) bool {
	for _, it := range items {
		if !strings.HasPrefix(it.Str(), "-") {
			return false
		}
	}
	return len(items) > 0
}

// ospfPatternWarnings says where the firewall's rows for OSPF can't follow BIRD's interface patterns.
// nft reads one wildcard, a * at the end of a name. A pattern with ? or an inner * becomes its literal prefix
// and a *, which covers more than BIRD runs on; an exclusion nft can't say is left out; and a pattern that
// is a wildcard from its first character gives the BFD row no interface match, so it accepts BFD control
// packets on every interface of every zone.
func ospfPatternWarnings(c *schema.RowCheck) {
	for _, it := range c.Row.Get("interfaces").Items() {
		s := it.Str()
		neg := strings.HasPrefix(s, "-")
		p := strings.TrimPrefix(s, "-")
		i := strings.IndexAny(p, "*?")
		if i < 0 || i == len(p)-1 && p[i] == '*' && i > 0 {
			continue // nft reads it as BIRD does
		}
		switch {
		case neg:
			c.Warn("W-OSPF-IFACE-PATTERN", "interfaces", "exclusion", "the firewall's rows can't leave out "+p+": OSPF is accepted there as well, though BIRD does not run on it")
		case i == 0 && c.Row.Get("use-bfd").Bool():
			c.Warn("W-OSPF-IFACE-PATTERN", "interfaces", "bfd-any", p+" matches no fixed start, so the firewall accepts BFD control packets (UDP 3784, TTL 255) on every interface of every zone")
		case i == 0 && p != "*":
			c.Warn("W-OSPF-IFACE-PATTERN", "interfaces", "any", p+" starts with a wildcard: the firewall accepts OSPF on every interface, though BIRD runs on the ones that match")
		case i > 0:
			c.Warn("W-OSPF-IFACE-PATTERN", "interfaces", "wide", "the firewall accepts OSPF on every interface that starts with "+p[:i]+", wider than "+p+" which BIRD runs on")
		}
	}
}

func validateOSPFInterface(c *schema.RowCheck) {
	ifs, vlink := len(c.Row.Get("interfaces").Items()), !c.Row.Get("vlink-neighbor-id").IsZero()
	if ifs == 0 && !vlink || ifs > 0 && vlink {
		c.Error("E-OSPF-IF", "interfaces", "either", "a row names interfaces, or is a virtual link with vlink-neighbor-id, not both")
	}
	if onlyExclusions(c.Row.Get("interfaces").Items()) {
		c.Error("E-OSPF-IF", "interfaces", "positive", "interfaces names only exclusions, so no interface runs OSPF: add a pattern to include, such as *")
	}
	ospfPatternWarnings(c)
	area, aok := c.Config.Row(OSPFAreaPath, c.Row.Get("area").Str())
	var inst schema.Row
	if aok {
		inst, _ = c.Config.Row(OSPFInstancePath, area.Get("instance").Str())
	}
	v3 := inst.Get("version").Str() == "3"
	if vlink {
		if aok && !areaIsBackbone(area.Get("area-id").Str()) {
			c.Error("E-OSPF-VLINK", "area", "backbone", "a virtual link belongs to the backbone")
		}
		if c.Row.Get("vlink-transit-area").IsZero() {
			c.Error("E-OSPF-VLINK", "vlink-transit-area", "required", "a virtual link needs the area it crosses")
		} else if t, ok := c.Config.Row(OSPFAreaPath, c.Row.Get("vlink-transit-area").Str()); ok && areaIsBackbone(t.Get("area-id").Str()) {
			c.Error("E-OSPF-VLINK", "vlink-transit-area", "not-backbone", "a virtual link can't cross the backbone")
		}
		if c.Get("ttl-security").Str() != "no" {
			c.Error("E-OSPF-VLINK", "ttl-security", "vlink", "ttl-security interferes with virtual links (BIRD)")
		}
	}
	if v3 && len(c.Row.Get("networks").Items()) > 0 {
		c.Error("E-OSPF-V3", "networks", "v2-only", "OSPFv3 runs per link and takes no networks")
	}
	auth := c.Get("auth").Str()
	if v3 && auth == "simple" {
		c.Error("E-OSPF-V3", "auth", "simple", "simple authentication is OSPFv2 only")
	}
	if auth != "none" && c.Row.Get("auth-key").IsZero() {
		c.Error("E-OSPF-AUTH", "auth-key", "required", "auth needs auth-key")
	}
	if auth == "none" && !c.Row.Get("auth-key").IsZero() {
		c.Error("E-OSPF-AUTH", "auth", "required", "auth-key does nothing with auth=none")
	}
	// What BIRD 3.4.0's proto/ospf/config.Y refuses or warns about by version.
	if v3 && (auth == "keyed-md5" || auth == "keyed-sha1") {
		c.Error("E-OSPF-V3", "auth", "hmac", "OSPFv3 takes HMAC algorithms only, not keyed ones")
	}
	if v3 && c.Get("real-broadcast").Bool() {
		c.Error("E-OSPF-V2-ONLY", "real-broadcast", "v2", "real-broadcast is OSPFv2 only")
	}
	for _, f := range []string{"ptp-netmask", "ptp-address"} {
		if v := c.Get(f).Str(); v3 && v != "" && v != "auto" {
			c.Error("E-OSPF-V2-ONLY", f, "v2", f+" is OSPFv2 only")
		}
	}
	if !v3 && inst.ID != "" && c.Get("link-lsa-suppression").Bool() {
		c.Error("E-OSPF-V3", "link-lsa-suppression", "v3-only", "link-lsa-suppression is OSPFv3 only")
	}
	if !v3 && auth != "none" && auth != "simple" && c.Get("hello-interval").Int() < 5 {
		c.Warn("W-OSPF-REPLAY", "hello-interval", "crypto", "below 5 s, cryptographic authentication on OSPFv2 is open to replay, as BIRD warns")
	}
	if vlink && v3 && OSPFFamily(inst) == "ipv4" {
		c.Error("E-OSPF-VLINK", "vlink-neighbor-id", "af", "OSPFv3 carrying IPv4 has no virtual links")
	}
	if c.Get("dead-interval").Int() <= c.Get("hello-interval").Int() {
		c.Error("E-OSPF-TIMERS", "dead-interval", "above-hello", "dead-interval has to be above hello-interval")
	}
	if t := c.Get("type").Str(); (t == "nbma" || t == "ptmp") && len(c.Row.Get("neighbors").Items()) == 0 {
		c.Error("E-OSPF-NEIGHBORS", "neighbors", "required", t+" needs neighbors")
	}
	var ll, global bool
	for _, n := range c.Row.Get("neighbors").Items() {
		a, err := netip.ParseAddr(strings.Fields(n.Str())[0])
		if err != nil {
			c.Error("E-OSPF-NEIGHBORS", "neighbors", "address", n.Str()+" isn't an address")
			continue
		}
		if a.IsLinkLocalUnicast() {
			ll = true
		} else {
			global = true
		}
	}
	if v3 && ll && global {
		c.Error("E-OSPF-NEIGHBORS", "neighbors", "mixed", "OSPFv3 neighbours are all link-local or all global, not a mix (BIRD)")
	}
	if c.Get("priority").Int() == 0 && c.Get("type").Str() == "broadcast" {
		c.Notice("N-OSPF-PRIORITY", "priority", "zero", "with priority 0 on every router of a broadcast link, none becomes DR")
	}
}

func validateOSPFAuthKey(c *schema.RowCheck) {
	ifr, ok := c.Config.Row(OSPFInterfacePath, c.Row.Get("interface").Str())
	if ok && (ifr.Get("auth").Str() == "" || ifr.Get("auth").Str() == "none") {
		c.Error("E-OSPF-AUTH", "interface", "auth", "the interface row has auth=none, so this key would do nothing")
	}
	id := c.Row.Get("key-id").Int()
	if ok && ifr.Get("auth-id").Int() == id || ok && ifr.Get("auth-id").IsZero() && id == 1 {
		c.Error("E-OSPF-AUTH", "key-id", "unique", "the interface row's own key has this id")
	}
	for _, o := range c.Config.Rows(OSPFAuthKeyPath) {
		if o.ID != c.Row.ID && o.Get("interface") == c.Row.Get("interface") && o.Get("key-id").Int() == id {
			c.Error("E-OSPF-AUTH", "key-id", "unique", "another key of this interface row has this id")
		}
	}
	for _, p := range [][2]string{{"generate-from", "generate-to"}, {"accept-from", "accept-to"}} {
		a, aok := birdTime(c, p[0])
		b, bok := birdTime(c, p[1])
		if aok && bok && b.Before(a) {
			c.Error("E-OSPF-AUTH", p[1], "order", p[1]+" is before "+p[0])
		}
	}
}

// birdTime reads a key time as tm_parse_time in BIRD 3.4.0's lib/timer.c does: yyyy-mm-dd with an
// optional hh:mm:ss.
func birdTime(c *schema.RowCheck, f string) (time.Time, bool) {
	s := c.Row.Get(f).Str()
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{"2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	c.Error("E-OSPF-AUTH", f, "time", s+" isn't a time as BIRD takes it: yyyy-mm-dd, with hh:mm:ss after if wanted (tm_parse_time in lib/timer.c)")
	return time.Time{}, false
}

func validateBFD(c *schema.RowCheck) {
	vrfMain(c)
	scope := c.Get("scope").Str()
	if scope == "multihop" {
		for _, o := range c.Config.Rows(BFDPath) {
			if o.ID != c.Row.ID && o.Get("scope").Str() == "multihop" && vrfOf(o) == vrfOf(c.Row) && !o.Get("disabled").Bool() {
				c.Error("E-BFD-MULTIHOP", "scope", "one", "one multihop block per VRF, and "+o.Get("name").Str()+" is one")
			}
		}
	}
	if scope == "neighbor" {
		if c.Row.Get("neighbor-address").IsZero() {
			c.Error("E-BFD-NEIGHBOR", "neighbor-address", "required", "scope=neighbor needs neighbor-address")
		}
		na, _ := netip.ParseAddr(strings.SplitN(c.Row.Get("neighbor-address").Str(), "%", 2)[0])
		if _, why := ResolveLocalAddress(c.Config, c.Row.Get("neighbor-local-address").Str(), na); why != "" {
			c.Error("E-BFD-NEIGHBOR", "neighbor-local-address", "resolve", why)
		}
		if c.Get("neighbor-multihop").Bool() && c.Row.Get("neighbor-local-address").IsZero() {
			c.Error("E-BFD-NEIGHBOR", "neighbor-local-address", "multihop", "a multihop neighbour needs neighbor-local-address (BIRD)")
		}
		// The routing daemon gives a named neighbour the parameters of its interface's block, or the multihop block;
		// the neighbour line itself carries none, so a timer, passive or a key set here would never reach it.
		for _, f := range []string{"min-tx", "min-rx", "idle-tx", "multiplier", "passive", "authentication", "password", "password-id"} {
			if !c.Row.Get(f).IsZero() {
				c.Error("E-BFD-NEIGHBOR", f, "own-params", f+" can't be set on a block for a neighbour: its session takes the block of its interface, or the multihop block, so set it there")
			}
		}
	} else {
		for _, f := range []string{"neighbor-address", "neighbor-interface", "neighbor-local-address", "neighbor-multihop"} {
			if !c.Row.Get(f).IsZero() {
				c.Error("E-BFD-NEIGHBOR", f, "scope", f+" is for scope=neighbor")
			}
		}
	}
	if scope == "interface" && onlyExclusions(c.Row.Get("interfaces").Items()) {
		c.Error("E-BFD-SCOPE", "interfaces", "positive", "interfaces names only exclusions, so the block applies to no interface: add a pattern to include, such as *")
	}
	if scope != "interface" && len(c.Row.Get("interfaces").Items()) > 0 {
		c.Error("E-BFD-SCOPE", "interfaces", "scope", "interfaces is for scope=interface")
	}
	if c.Get("authentication").Str() != "none" && c.Row.Get("password").IsZero() {
		c.Error("E-BFD-AUTH", "password", "required", "authentication needs a password")
	}
	for _, f := range []string{"min-tx", "min-rx"} {
		if d, err := schema.ParseDuration(c.Get(f).Str()); err == nil && d > 0 && d < 100*time.Millisecond {
			c.Notice("N-BFD-FAST", f, "fast", "below 100 ms. BIRD says tens of milliseconds is practical, and tunnels are usually slower")
		}
	}
	if scope == "multihop" && c.Get("authentication").Str() == "none" {
		c.Notice("N-BFD-MULTIHOP-AUTH", "authentication", "multihop", "RFC 5883 says multihop sessions SHOULD authenticate. meticulous-keyed-sha1 is the strongest BIRD has")
	}
}

// rawLeaves says why raw filter text could leave the function it is written into, or "" when it can't:
// a brace that closes more than the text opened, braces left open, or the include directive, which BIRD's
// lexer takes anywhere. Strings and comments (# to the end of the line, /* */) are skipped. Without this
// a row could close the function and write protocols, a control socket or a log file into the daemon's
// config, which would make write access to filters write access to all of it.
func rawLeaves(raw string) string {
	depth := 0
	for i := 0; i < len(raw); i++ {
		switch ch := raw[i]; {
		case ch == '"':
			j := strings.IndexByte(raw[i+1:], '"')
			if j < 0 {
				return "a string is never closed"
			}
			i += j + 1
		case ch == '#':
			j := strings.IndexByte(raw[i:], '\n')
			if j < 0 {
				// The comment runs to the end of the text: the depth test below still applies.
				i = len(raw)
				break
			}
			i += j
		case ch == '/' && i+1 < len(raw) && raw[i+1] == '*':
			j := strings.Index(raw[i+2:], "*/")
			if j < 0 {
				return "a comment is never closed"
			}
			i += j + 3
		case ch == '{':
			depth++
		case ch == '}':
			if depth--; depth < 0 {
				return "a } closes more than the text opened"
			}
		case ch == 'i' && strings.HasPrefix(raw[i:], "include") && (i == 0 || !isWordByte(raw[i-1])) && (i+7 >= len(raw) || !isWordByte(raw[i+7])):
			return "include is not allowed in raw text"
		}
	}
	if depth != 0 {
		return "a { is never closed"
	}
	return ""
}

func isWordByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// scopeChains are the chains that routes with a gateway go through: those a BGP peer or template, or an OSPF instance, names
// as an import or export chain, and every chain they jump to.
func scopeChains(c *schema.RowCheck) map[string]bool {
	used := map[string]bool{}
	for _, p := range []struct {
		path   string
		fields []string
	}{
		{BGPPeerPath, []string{"in-filter", "in-filter-ipv6", "out-filter", "out-filter-ipv6"}},
		{BGPTemplatePath, []string{"in-filter", "in-filter-ipv6", "out-filter", "out-filter-ipv6"}},
		{OSPFInstancePath, []string{"in-filter", "out-filter"}},
	} {
		for _, r := range c.Config.Rows(p.path) {
			for _, f := range p.fields {
				if n := r.Get(f).Str(); n != "" {
					used[n] = true
				}
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, r := range c.Config.Rows(FilterPath) {
			if t := r.Get("jump-target").Str(); t != "" && used[r.Get("chain").Str()] && !used[t] {
				used[t] = true
				changed = true
			}
		}
	}
	return used
}

func validateFilter(c *schema.RowCheck) {
	// The kernel refuses a route that has a gateway at link or host scope, and the route is then silently gone.
	if sc := c.Row.Get("set-kernel-scope").Str(); sc == "link" || sc == "host" {
		if ch := c.Row.Get("chain").Str(); scopeChains(c)[ch] {
			c.Error("E-FILTER-SCOPE", "set-kernel-scope", "gateway", "set-kernel-scope "+sc+" in chain "+ch+", which routes with a gateway go through (a BGP or OSPF import or export): the kernel refuses such a route at that scope and it would be left out. Use global or site")
		}
	}
	action := c.Get("action").Str()
	raw := c.Row.Get("raw").Str()
	switch {
	case action == "raw" && raw == "":
		c.Error("E-FILTER-RAW", "raw", "required", "action=raw needs raw")
	case action != "raw" && raw != "":
		c.Error("E-FILTER-RAW", "raw", "action", "raw needs action=raw")
	}
	if action == "raw" {
		for _, n := range c.Row.Names() {
			if strings.HasPrefix(n, "match-") || strings.HasPrefix(n, "set-") || strings.HasPrefix(n, "add-") || strings.HasPrefix(n, "remove-") {
				c.Error("E-FILTER-RAW", n, "raw", "a raw row takes no matches or settings")
			}
		}
		if strings.Contains(raw, "{{") {
			c.Error("E-FILTER-RAW", "raw", "placeholder", "raw text can't hold {{: it is where the box fills in a secret or the router id, and raw text is never one")
		}
		if why := rawLeaves(raw); why != "" {
			c.Error("E-FILTER-RAW", "raw", "braces", "raw text must stay inside the chain: "+why)
		}
		c.Warn("W-FILTER-RAW", "raw", "raw", "raw BIRD text is checked only by bird -p, and may need changing when BIRD's version changes")
	}
	if action == "jump" && c.Row.Get("jump-target").IsZero() {
		c.Error("E-FILTER-JUMP", "jump-target", "required", "action=jump needs jump-target")
	}
	if t := c.Row.Get("jump-target").Str(); t != "" {
		if action != "jump" {
			c.Error("E-FILTER-JUMP", "jump-target", "action", "jump-target needs action=jump")
		} else if !Chains(c.Config)[t] {
			c.Error("E-FILTER-JUMP", "jump-target", "exists", "no row has chain "+t)
		} else if JumpLoop(c.Config, c.Row.Get("chain").Str()) {
			c.Error("E-FILTER-JUMP", "jump-target", "loop", "chain "+c.Row.Get("chain").Str()+" jumps back into itself")
		}
	}
	for _, v := range c.Row.Get("match-prefix").Items() {
		if _, err := ParseMatchPrefix(v.Str()); err != nil {
			c.Error("E-FILTER-PREFIX", "match-prefix", "lengths", err.Error())
		}
	}
	if p := c.Row.Get("match-as-path").Str(); p != "" {
		if _, err := ASPathTest(p); err != nil {
			c.Error("E-FILTER-AS-PATH", "match-as-path", "subset", err.Error())
		}
	}
	if p := c.Row.Get("match-as-path-mask").Str(); p != "" {
		if _, err := ASPathMask(p); err != nil {
			c.Error("E-FILTER-AS-PATH", "match-as-path-mask", "mask", err.Error())
		}
	}
	for _, f := range []string{"match-ext-community", "remove-ext-community"} {
		for _, v := range c.Row.Get(f).Items() {
			if ipKeyWild(v.Str()) {
				c.Error("E-FILTER-EXT-COMMUNITY", f, "set", v.Str()+": a * goes into a BIRD set, which takes AS-number keys only")
			}
		}
	}
	lists := map[string]string{"match-prefix-list": PrefixListPath, "match-community-list": CommunityListPath, "remove-community-list": CommunityListPath, "match-as-path-list": ASPathListPath}
	for f, path := range lists {
		for _, v := range c.Row.Get(f).Items() {
			if !listExists(c.Config, path, v.Str()) {
				c.Error("E-FILTER-LIST", f, "exists", "no "+path+" is named "+v.Str())
			}
		}
	}
	if !c.Row.Get("match-rpki").IsZero() && !anyEnabled(c.Config, RPKIPath, ROAPath) {
		// A disabled cache or ROA declares no table, so the filter would name one that is not there.
		c.Error("E-FILTER-RPKI", "match-rpki", "cache", "match-rpki needs an enabled /routing/rpki cache or static ROA")
	}
	validateFilterWildcards(c)
	da := c.Row.Get("default-action").Str()
	if da != "" {
		for other := range chainDefaults(c.Config)[c.Row.Get("chain")] {
			if other != da {
				c.Error("E-FILTER-DEFAULT", "default-action", "one", "rows of chain "+c.Row.Get("chain").Str()+" disagree on default-action")
				break
			}
		}
	}
}

type chainDefaultsKey struct{}

// chainDefaults is the default-actions each filter chain's rows give, once per config, rather than
// every row read for each row. Shared: never change it.
func chainDefaults(c *schema.Config) map[schema.Value]map[string]bool {
	return schema.Derived(c, chainDefaultsKey{}, func(c *schema.Config) map[schema.Value]map[string]bool {
		out := map[schema.Value]map[string]bool{}
		for _, o := range c.Rows(FilterPath) {
			if d := o.Get("default-action").Str(); d != "" {
				ch := o.Get("chain")
				if out[ch] == nil {
					out[ch] = map[string]bool{}
				}
				out[ch][d] = true
			}
		}
		return out
	})
}

// ipKeyWild is an extended community with an IPv4 key and a * value, which only a set can say, and
// BIRD's sets take number keys only.
func ipKeyWild(s string) bool {
	parts := strings.Split(s, ":")
	return len(parts) == 3 && strings.Contains(parts[1], ".") && parts[2] == "*"
}

func validateCommunityList(c *schema.RowCheck) {
	for _, v := range c.Row.Get("ext-communities").Items() {
		if strings.Contains(strings.Split(v.Str(), ":")[1], ".") {
			c.Error("E-FILTER-EXT-COMMUNITY", "ext-communities", "set", v.Str()+": a list is a BIRD set, which takes AS-number keys only. Use match-ext-community for an IPv4 key")
		}
	}
}

func listExists(c *schema.Config, path, name string) bool {
	for _, r := range c.Rows(path) {
		if r.Get("name").Str() == name {
			return true
		}
	}
	return false
}

// JumpLoop says whether a chain can reach itself by jumps.
func JumpLoop(c *schema.Config, chain string) bool {
	targets := map[string][]string{}
	for _, r := range c.Rows(FilterPath) {
		if r.Get("action").Str() == "jump" && !r.Get("disabled").Bool() {
			targets[r.Get("chain").Str()] = append(targets[r.Get("chain").Str()], r.Get("jump-target").Str())
		}
	}
	seen := map[string]bool{}
	var walk func(string) bool
	walk = func(n string) bool {
		for _, t := range targets[n] {
			if t == chain {
				return true
			}
			if !seen[t] {
				seen[t] = true
				if walk(t) {
					return true
				}
			}
		}
		return false
	}
	return walk(chain)
}

func validatePrefixList(c *schema.RowCheck) {
	for _, v := range c.Row.Get("prefixes").Items() {
		if _, err := ParseMatchPrefix(v.Str()); err != nil {
			c.Error("E-FILTER-PREFIX", "prefixes", "lengths", err.Error())
		}
	}
	// A range past its family's width fits no entry, whatever the alias holds.
	for _, f := range []struct{ field, zero string }{{"alias-lengths", "0.0.0.0/0"}, {"alias-lengths-ipv6", "::/0"}} {
		if l := c.Row.Get(f.field).Str(); l != "" {
			if _, err := ParseMatchPrefix(f.zero + l); err != nil {
				c.Error("E-PREFIX-LIST-ALIAS", f.field, "lengths", f.field+" is not a length range of its family: "+err.Error())
			}
		}
	}
	if a := c.Row.Get("alias").Str(); a != "" {
		ok := false
		for _, r := range c.Config.Rows("/firewall/alias-list") {
			if r.Get("name").Str() == a {
				switch r.Get("type").Str() {
				case "network", "url-import", "url-refresh":
					ok = true
					// A network alias's entries are known now, so alias-lengths is held to each as a
					// prefix of the list's own is. A URL alias's are only known after its fetch, where
					// the generator holds them to the same rule (PREFIX-ALIAS-LENGTHS-1).
					if r.Get("type").Str() == "network" {
						for _, e := range r.Get("entries").Items() {
							pp, err := netip.ParsePrefix(e.Str())
							if err != nil {
								continue
							}
							field := "alias-lengths"
							if pp.Addr().Is6() {
								field = "alias-lengths-ipv6"
							}
							if l := c.Row.Get(field).Str(); l != "" {
								if _, err := ParseMatchPrefix(pp.Masked().String() + l); err != nil {
									c.Error("E-PREFIX-LIST-ALIAS", field, "lengths", field+" does not fit the alias entry "+e.Str()+": "+err.Error())
								}
							}
						}
					}
				default:
					c.Error("E-PREFIX-LIST-ALIAS", "alias", "type", "alias "+a+" isn't of type network, url-import or url-refresh")
					return
				}
			}
		}
		if !ok {
			c.Error("E-PREFIX-LIST-ALIAS", "alias", "exists", "no /firewall/alias-list row is named "+a)
		}
	}
}

func validateASPathList(c *schema.RowCheck) {
	for _, v := range c.Row.Get("patterns").Items() {
		if _, err := ASPathTest(v.Str()); err != nil {
			c.Error("E-FILTER-AS-PATH", "patterns", "subset", err.Error())
		}
	}
}

func validateRPKI(c *schema.RowCheck) {
	vrfMain(c)
	if c.Get("authentication").Str() == "md5" && c.Row.Get("password").IsZero() {
		c.Error("E-RPKI-AUTH", "password", "required", "authentication=md5 needs a password")
	}
	lo, hi := c.Row.Get("min-version"), c.Row.Get("max-version")
	if !lo.IsZero() && !hi.IsZero() && lo.Int() > hi.Int() {
		c.Error("E-RPKI-VERSION", "min-version", "order", "min-version is above max-version")
	}
	if n := 0; true {
		for _, o := range c.Config.Rows(RPKIPath) {
			if !o.Get("disabled").Bool() {
				n++
			}
		}
		if n == 1 {
			c.Notice("N-RPKI-ONE", "remote", "single", "with one cache, losing it leaves only stale data, then none")
		}
	}
}

func validateROA(c *schema.RowCheck) {
	p, err := netip.ParsePrefix(c.Row.Get("prefix").Str())
	if err != nil {
		return
	}
	if m := c.Row.Get("max-length"); !m.IsZero() && (int(m.Int()) < p.Bits() || int(m.Int()) > p.Addr().BitLen()) {
		c.Error("E-ROA-LENGTH", "max-length", "range", fmt.Sprintf("max-length has to be from %d to %d", p.Bits(), p.Addr().BitLen()))
	}
}

func init() {
	Bird.Validate = validateBird
	Instance.Validate = validateInstance
	Template.Validate = validateTemplate
	Peer.Validate = validatePeer
	AOKey.Validate = validateAOKey
	OSPFInstance.Validate = validateOSPFInstance
	OSPFArea.Validate = validateOSPFArea
	OSPFInterface.Validate = validateOSPFInterface
	OSPFAuthKey.Validate = validateOSPFAuthKey
	BFD.Validate = validateBFD
	Filter.Validate = validateFilter
	PrefixList.Validate = validatePrefixList
	CommunityList.Validate = validateCommunityList
	ASPathList.Validate = validateASPathList
	RPKI.Validate = validateRPKI
	ROA.Validate = validateROA
}

// networkRouted says whether config gives a network prefix a route for BGP's network to announce
// while network-require-route is on: an /ip/route or /ipv6/route to exactly it, or an address whose connected
// network it is (BIRD's direct protocol carries those, A-626's export filter selects them).
func networkRouted(c *schema.Config, p netip.Prefix) bool {
	for _, r := range ipfam.Routes(c) {
		if d, err := netip.ParsePrefix(r.Get("dst-address").Str()); err == nil && d.Masked() == p && !r.Get("disabled").Bool() {
			return true
		}
	}
	for _, a := range ipfam.Addresses(c) {
		if q, err := netip.ParsePrefix(a.Get("address").Str()); err == nil && q.Masked() == p && !a.Get("disabled").Bool() {
			return true
		}
	}
	return false
}

// anyEnabled says whether any of these paths has a row that isn't disabled.
func anyEnabled(c *schema.Config, paths ...string) bool {
	for _, p := range paths {
		for _, r := range c.Rows(p) {
			if !r.Get("disabled").Bool() {
				return true
			}
		}
	}
	return false
}

// A * stands for any half of a community only where one is matched or removed against a set. Where a community
// is added, set or sent it is written as one term, and BIRD refuses a * there at its own check with a line of
// generated text.
func wildcardIn(c *schema.RowCheck, fields ...string) {
	for _, f := range fields {
		for _, v := range c.Row.Get(f).Items() {
			if strings.Contains(v.Str(), "*") {
				c.Error("E-COMMUNITY-WILDCARD", f, "wildcard", v.Str()+": a * can't be added, set or sent, only matched or removed: give the whole community")
			}
		}
	}
}

func validateFilterWildcards(c *schema.RowCheck) {
	wildcardIn(c, "add-community", "set-community", "add-large-community", "set-large-community", "add-ext-community", "set-ext-community")
	if c.Row.Get("match-community-mode").Str() == "all" {
		for _, f := range []string{"match-community", "match-large-community", "match-ext-community"} {
			for _, v := range c.Row.Get(f).Items() {
				if strings.Contains(v.Str(), "*") {
					c.Error("E-COMMUNITY-WILDCARD", f, "mode", v.Str()+": match-community-mode=all needs whole communities, a * can't be asked for with all of them")
				}
			}
		}
	}
}

func validateBGPWildcards(c *schema.RowCheck) {
	wildcardIn(c, "output-communities", "output-large-communities", "output-ext-communities")
}
