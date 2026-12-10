package dhcpsrv

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// Objects returns every object type this package declares.
func Objects() []*schema.Object {
	return []*schema.Object{&Server, &Network, &Lease, &Option, &Class, &Settings, &Active, &History, &Pool,
		&Server6, &Lease6, &Option6, &Class6, &Settings6, &Active6, &History6, &Relay, &Relay6}
}

func init() {
	Server.Validate = validateServer
	Network.Validate = validateNetwork
	Lease.Validate = validateLease
	Option.Validate = func(c *schema.RowCheck) { validateOption(c, false) }
	Option6.Validate = func(c *schema.RowCheck) { validateOption(c, true) }
	Class.Validate = func(c *schema.RowCheck) { validateClass(c, false) }
	Class6.Validate = func(c *schema.RowCheck) { validateClass(c, true) }
	Pool.Validate = validatePool
	Server6.Validate = validateServer6
	Lease6.Validate = validateLease6
	Relay.Validate = func(c *schema.RowCheck) { validateRelay(c, false) }
	Relay6.Validate = func(c *schema.RowCheck) { validateRelay(c, true) }
	Settings.Validate = func(c *schema.RowCheck) { validateSettings(c) }
	Settings6.Validate = func(c *schema.RowCheck) { validateSettings(c) }
}

type namesKey struct{ path string }

// names maps each row of a path by name; the last of a name wins. It's built once per config
// So it's shared: never change it.
func names(c *schema.Config, path string) map[string]schema.Row {
	return schema.Derived(c, namesKey{path}, func(c *schema.Config) map[string]schema.Row {
		out := map[string]schema.Row{}
		for _, r := range c.Rows(path) {
			out[r.Get("name").Str()] = r
		}
		return out
	})
}

// leaseValue is one field's value on a server's static leases.
type leaseValue struct {
	server, field string
	v             schema.Value
}

// The fields a static lease is told apart by on its server.
var (
	leaseFields4 = []string{"mac-address", "client-id", "agent-circuit-id", "address", "host-name"}
	leaseFields6 = []string{"duid", "mac-address", "address", "prefix-id"}
)

type leaseCountKey struct{ path string }

// leaseCounts counts each value of the identifying fields over a path's enabled static leases,
// by server, once per config, so the duplicate check isn't a scan of every lease for each lease.
func leaseCounts(c *schema.Config, path string, fields []string) map[leaseValue]int {
	return schema.Derived(c, leaseCountKey{path}, func(c *schema.Config) map[leaseValue]int {
		out := map[leaseValue]int{}
		for _, o := range c.Rows(path) {
			if o.Get("disabled").Bool() {
				continue
			}
			srv := o.Get("server").Str()
			for _, f := range fields {
				if v := o.Get(f); !v.IsZero() {
					out[leaseValue{srv, f, v}]++
				}
			}
		}
		return out
	})
}

// otherLeases is how many other enabled static leases of the server have the row's value of a
// field: the count, less the row itself if it's one of those counted.
func otherLeases(c *schema.RowCheck, counts map[leaseValue]int, server, field string) int {
	v := c.Row.Get(field)
	if v.IsZero() {
		return 0
	}
	n := counts[leaseValue{server, field, v}]
	if r, ok := c.Config.Row(c.Object.Path, c.Row.ID); ok && !r.Get("disabled").Bool() && r.Get("server").Str() == server && r.Get(field) == v {
		n--
	}
	return n
}

func strs(v schema.Value) []string {
	var out []string
	for _, it := range v.Items() {
		out = append(out, it.Str())
	}
	return out
}

func aliasExists(c *schema.Config, name string) bool {
	for _, r := range c.Rows("/firewall/alias-list") {
		if r.Get("name").Str() == name {
			return true
		}
	}
	return false
}

func checkRefs(c *schema.RowCheck, field, path, code, what string) {
	have := names(c.Config, path)
	for _, n := range strs(c.Get(field)) {
		if _, ok := have[n]; !ok {
			c.Error(code, field, "unknown", fmt.Sprintf("no %s is called %s", what, n))
		}
	}
}

func checkAliases(c *schema.RowCheck) {
	for _, a := range strs(c.Get("aliases")) {
		if !aliasExists(c.Config, a) {
			c.Error("E-DHCP-20", "aliases", "unknown", "no alias is called "+a)
		}
	}
}

func checkLifetimes(c *schema.RowCheck, base, min, max string) {
	sec := func(v schema.Value) (int64, bool) {
		if v.IsZero() || v.IsWord("none") || v.IsWord("server") {
			return 0, false
		}
		return Seconds(v), true
	}
	b, okb := sec(c.Get(base))
	lo, okl := sec(c.Get(min))
	hi, okh := sec(c.Get(max))
	if okb && okl && lo > b {
		c.Error("E-DHCP-10", min, "order", min+" is longer than "+base)
	}
	if okb && okh && hi < b {
		c.Error("E-DHCP-10", max, "order", max+" is shorter than "+base)
	}
	if okl && okh && lo > hi {
		c.Error("E-DHCP-10", min, "order", min+" is longer than "+max)
	}
}

// Seconds reads a lifetime or duration as whole seconds: unlimited is 0xffffffff.
func Seconds(v schema.Value) int64 {
	if v.IsWord("unlimited") {
		return 0xffffffff
	}
	d, err := schema.ParseDuration(v.Str())
	if err != nil {
		return 0
	}
	return int64(d.Seconds())
}

func validateTimers(c *schema.RowCheck, life string) {
	r, b := c.Get("renew-time"), c.Get("rebind-time")
	l := Seconds(c.Get(life))
	if !r.IsWord("auto") && !b.IsWord("auto") && Seconds(r) >= Seconds(b) {
		c.Error("E-DHCP-11", "renew-time", "order", "renew-time has to come before rebind-time")
	}
	if !b.IsWord("auto") && l != 0xffffffff && Seconds(b) >= l {
		c.Error("E-DHCP-11", "rebind-time", "order", "rebind-time has to come before the lease ends")
	}
	if c.Get("t1-percent").Int() >= c.Get("t2-percent").Int() {
		c.Error("E-DHCP-11", "t1-percent", "order", "t1-percent has to be below t2-percent")
	}
}

// NetworkOf says which network a v4 address is in.
func NetworkOf(c *schema.Config, a netip.Addr) (schema.Row, bool) {
	for _, n := range c.Rows(NetworkPath) {
		if p, err := netip.ParsePrefix(n.Get("address").Str()); err == nil && p.Contains(a) {
			return n, true
		}
	}
	return schema.Row{}, false
}

// InterfaceAddrs4 lists a config's IPv4 addresses on an interface, from /ip/address.
func InterfaceAddrs4(c *schema.Config, iface string) []netip.Prefix {
	return slices.Clone(ifaceAddrs4(c)[iface])
}

type ifaceAddrsKey struct{}

// ifaceAddrs4 is InterfaceAddrs4 for every interface, once per config. Shared: never change it.
func ifaceAddrs4(c *schema.Config) map[string][]netip.Prefix {
	return schema.Derived(c, ifaceAddrsKey{}, func(c *schema.Config) map[string][]netip.Prefix {
		out := map[string][]netip.Prefix{}
		for _, r := range ipfam.Addresses(c) {
			if r.Get("disabled").Bool() {
				continue
			}
			if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && p.Addr().Is4() {
				iface := r.Get("interface").Str()
				out[iface] = append(out[iface], p)
			}
		}
		return out
	})
}

type networksKey struct{}

type network struct {
	row    schema.Row
	prefix netip.Prefix
}

// networks4 is the enabled /ip/dhcp-server/network rows with their prefixes, once per config.
func networks4(c *schema.Config) []network {
	return schema.Derived(c, networksKey{}, func(c *schema.Config) []network {
		var out []network
		for _, n := range c.Rows(NetworkPath) {
			p, err := netip.ParsePrefix(n.Get("address").Str())
			if err != nil || n.Get("disabled").Bool() {
				continue
			}
			out = append(out, network{n, p})
		}
		return out
	})
}

// ServedNetworks lists the networks a v4 server serves: those its pool's ranges, its interface's
// addresses, or its relays fall in, in address order. A static lease's address does not count: a
// lease outside those networks is E-DHCP-14, not a reason to serve another server's network.
func ServedNetworks(c *schema.Config, srv schema.Row) []schema.Row {
	var points []netip.Addr
	if pool := srv.Get("address-pool").Str(); pool != "" && pool != "static-only" {
		if p, ok := names(c, PoolPath)[pool]; ok {
			for _, rg := range strs(p.Get("ranges")) {
				if first, _, ok := RangeBounds(rg); ok {
					points = append(points, first)
				}
			}
		}
	}
	relays := strs(srv.Get("relay"))
	if len(relays) == 0 {
		for _, p := range ifaceAddrs4(c)[srv.Get("interface").Str()] {
			points = append(points, p.Addr())
		}
	}
	for _, r := range relays {
		if a, err := netip.ParseAddr(r); err == nil {
			points = append(points, a)
		}
	}
	var out []schema.Row
	for _, n := range networks4(c) {
		if slices.ContainsFunc(points, n.prefix.Contains) {
			out = append(out, n.row)
		}
	}
	slices.SortFunc(out, func(a, b schema.Row) int { return strings.Compare(a.Get("address").Str(), b.Get("address").Str()) })
	return out
}

type servedKey struct{}

// servedPrefixes is the prefixes of the networks each v4 server serves, by the server's name (the
// last row of a name, as names has it), once per config, for the check on each static lease.
func servedPrefixes(c *schema.Config) map[string][]netip.Prefix {
	return schema.Derived(c, servedKey{}, func(c *schema.Config) map[string][]netip.Prefix {
		out := map[string][]netip.Prefix{}
		for name, srv := range names(c, ServerPath) {
			for _, n := range ServedNetworks(c, srv) {
				p, _ := netip.ParsePrefix(n.Get("address").Str())
				out[name] = append(out[name], p)
			}
		}
		return out
	})
}

func validateServer(c *schema.RowCheck) {
	name, iface := c.Get("name").Str(), c.Get("interface").Str()
	direct := len(c.Get("relay").Items()) == 0
	for _, o := range c.Config.Rows(ServerPath) {
		if o.ID == c.Row.ID || o.Get("disabled").Bool() || c.Get("disabled").Bool() {
			continue
		}
		if o.Get("interface").Str() == iface && direct && len(o.Get("relay").Items()) == 0 {
			c.Error("E-DHCP-1", "interface", "one-per-interface", "server "+o.Get("name").Str()+" already serves "+iface+" directly")
		}
	}
	if !c.Get("disabled").Bool() {
		mine := servedPrefixes(c.Config)[name]
		for oname, o := range names(c.Config, ServerPath) {
			if oname == name || o.Get("disabled").Bool() || o.ID == c.Row.ID {
				continue
			}
			for _, p := range servedPrefixes(c.Config)[oname] {
				if slices.Contains(mine, p) {
					c.Error("E-DHCP-27", "interface", "shared-network", "network "+p.String()+" is also served by server "+oname+"; Kea takes a network from one server only")
					break
				}
			}
		}
	}
	for _, r := range c.Config.Rows(RelayPath) {
		if r.Get("interface").Str() == iface && !r.Get("disabled").Bool() && !c.Get("disabled").Bool() && direct {
			c.Error("E-DHCP-2", "interface", "relay-here", "relay "+r.Get("name").Str()+" relays "+iface+"'s clients elsewhere, so a server can't answer them too")
		}
	}
	if pool := c.Get("address-pool"); !pool.IsWord("static-only") {
		if _, ok := names(c.Config, PoolPath)[pool.Str()]; !ok {
			c.Error("E-DHCP-3", "address-pool", "unknown", "no /ip/pool is called "+pool.Str())
		}
	}
	checkRefs(c, "allowed-classes", ClassPath, "E-DHCP-4", "class")
	checkAliases(c)
	checkLifetimes(c, "lease-time", "min-lease-time", "max-lease-time")
	validateTimers(c, "lease-time")
	if !c.Get("disabled").Bool() && len(ServedNetworks(c.Config, c.Row)) == 0 {
		c.Warn("W-DHCP-1", "interface", "no-network", "no /ip/dhcp-server/network covers its pool, its interface's addresses or its relays, so it serves nothing until one does")
	}
	if c.Get("unknown-client-policy").Str() != "parking" && !c.Row.Get("parking-lease-time").IsZero() {
		c.Error("E-DHCP-5", "parking-lease-time", "unused", "only means something with unknown-client-policy=parking")
	}
	if !c.Get("conflict-detection").Bool() {
		for _, fl := range []string{"ping-count", "ping-timeout", "ping-skip-recent"} {
			if !c.Row.Get(fl).IsZero() {
				c.Error("E-DHCP-5", fl, "unused", "only means something with conflict-detection=yes")
			}
		}
	}
	if !direct && c.Get("bootp-support").Str() == "dynamic" {
		c.Notice("N-DHCP-1", "bootp-support", "relayed", "a dynamic BOOTP lease never ends: its address is gone from the pool for good")
	}
	_ = name
}

// relayedOnly says a network is served only through relays: some server with a relay serves it, and
// no /ip/address row of that server's interface is in it.
func relayedOnly(c *schema.Config, id string, p netip.Prefix) bool {
	found := false
	for _, srv := range c.Rows(ServerPath) {
		if srv.Get("disabled").Bool() || len(srv.Get("relay").Items()) == 0 {
			continue
		}
		if !slices.ContainsFunc(ServedNetworks(c, srv), func(n schema.Row) bool { return n.ID == id }) {
			continue
		}
		for _, a := range boxAddrs(c, srv.Get("interface").Str(), false) {
			if p.Contains(a) {
				return false
			}
		}
		found = true
	}
	return found
}

func validateNetwork(c *schema.RowCheck) {
	p, err := netip.ParsePrefix(c.Get("address").Str())
	if err != nil {
		return
	}
	for _, o := range c.Config.Rows(NetworkPath) {
		if o.ID == c.Row.ID {
			continue
		}
		if q, err := netip.ParsePrefix(o.Get("address").Str()); err == nil && q.Overlaps(p) {
			c.Error("E-DHCP-6", "address", "overlap", "overlaps network "+q.String())
		}
	}
	gwSet := false
	if slices.ContainsFunc(c.Get("gateway").Items(), func(v schema.Value) bool { return v.IsWord("self") }) && relayedOnly(c.Config, c.Row.ID, p) {
		c.Warn("W-DHCP-10", "gateway", "self-behind-relay", "self is the box's address on the interface, which isn't in "+p.String()+", so no router is sent for it and the clients behind the relay get none from self; name the relay's address as the gateway")
	}
	for _, g := range strs(c.Get("gateway")) {
		gwSet = true
		if a, err := netip.ParseAddr(g); err == nil && !p.Contains(a) && !routeToHost(c, a) {
			c.Error("E-DHCP-7", "gateway", "off-link", g+" isn't in "+p.String()+", and no route in routes reaches it")
		}
	}
	hasDefault := false
	for _, r := range strs(c.Get("routes")) {
		if rp, _, err := ParseRoute(r); err == nil && rp.Bits() == 0 {
			hasDefault = true
		}
	}
	if len(c.Get("routes").Items()) > 0 && gwSet && !hasDefault {
		c.Warn("W-DHCP-2", "routes", "no-default", "RFC 3442 has clients ignore option 3 when option 121 is sent, so with no 0.0.0.0/0 in routes they lose their default route")
	}
	if n := c.Get("netmask"); !n.IsWord("auto") && int(n.Int()) != p.Bits() {
		c.Notice("N-DHCP-2", "netmask", "differs", "clients are told a different mask from the network's own")
	}
	if c.Get("dns-none").Bool() && !c.Row.Get("dns-server").IsZero() {
		c.Error("E-DHCP-5", "dns-server", "unused", "dns-none sends no DNS servers, so dns-server would be ignored")
	}
	if u := c.Get("captive-portal-url").Str(); u != "" && !strings.HasPrefix(u, "https://") {
		c.Error("E-DHCP-8", "captive-portal-url", "https", "RFC 8910 requires an https URL")
	}
	checkRefs(c, "dhcp-options", OptionPath, "E-DHCP-9", "/ip/dhcp-server/option")
	if c.Get("boot-file-option").Bool() && c.Get("boot-file-name").Str() == "" {
		c.Error("E-DHCP-5", "boot-file-option", "unused", "needs boot-file-name")
	}
}

func routeToHost(c *schema.RowCheck, a netip.Addr) bool {
	for _, r := range strs(c.Get("routes")) {
		if rp, _, err := ParseRoute(r); err == nil && rp.Contains(a) {
			return true
		}
	}
	return false
}

func identifiers(c *schema.RowCheck, fields ...string) []string {
	var set []string
	for _, f := range fields {
		if !c.Row.Get(f).IsZero() {
			set = append(set, f)
		}
	}
	return set
}

// low64 is the host part of an IPv6 address: its lower 64 bits.
func low64(a netip.Addr) uint64 {
	b := a.As16()
	return binary.BigEndian.Uint64(b[8:])
}

// boxAddrs are the addresses (a pool's row holds a host part) the config gives the box on an interface,
// of one family; with an empty interface, on every interface.
func boxAddrs(c *schema.Config, iface string, v6 bool) []netip.Addr {
	var out []netip.Addr
	for _, r := range ipfam.Addresses(c) {
		if r.Get("disabled").Bool() || iface != "" && r.Get("interface").Str() != iface {
			continue
		}
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && p.Addr().Is6() == v6 {
			out = append(out, p.Addr())
		}
	}
	return out
}

// hostOwnedBy says an address a lease reserves, which for IPv6 may be a host part alone, is one the
// box holds on the interface.
func hostOwnedBy(c *schema.Config, iface string, a netip.Addr) bool {
	if a.Is4() {
		return slices.Contains(boxAddrs(c, "", false), a)
	}
	for _, b := range boxAddrs(c, iface, true) {
		// A lease's address is a host part (the upper 64 bits are zero) or a whole address.
		if b == a || a.As16()[0]|a.As16()[1]|a.As16()[2]|a.As16()[3]|a.As16()[4]|a.As16()[5]|a.As16()[6]|a.As16()[7] == 0 && low64(b) == low64(a) {
			return true
		}
	}
	return false
}

func validateLease(c *schema.RowCheck) {
	ids := identifiers(c, "mac-address", "client-id", "agent-circuit-id")
	if len(ids) != 1 {
		c.Error("E-DHCP-12", "mac-address", "one-identifier", "needs exactly one of mac-address, client-id and agent-circuit-id, as Kea matches a static lease by one")
	}
	srvName := c.Get("server").Str()
	srv, ok := names(c.Config, ServerPath)[srvName]
	if !ok {
		c.Error("E-DHCP-13", "server", "unknown", "no /ip/dhcp-server is called "+srvName)
	}
	if a, err := netip.ParseAddr(c.Get("address").Str()); err == nil && ok {
		if hostOwnedBy(c.Config, srv.Get("interface").Str(), a) {
			c.Error("E-DHCP-30", "address", "own-address", c.Get("address").Str()+" is an address of the box's, so a client can't be given it")
		}
		served := false
		for _, p := range servedPrefixes(c.Config)[srvName] {
			if p.Contains(a) {
				served = true
			}
		}
		if !served {
			c.Error("E-DHCP-14", "address", "outside", c.Get("address").Str()+" is in no network server "+srvName+" serves")
		}
		if pool, ok := names(c.Config, PoolPath)[srv.Get("address-pool").Str()]; ok {
			for _, rg := range strs(pool.Get("ranges")) {
				if first, last, ok := RangeBounds(rg); ok && !a.Less(first) && !last.Less(a) {
					c.Notice("N-DHCP-3", "address", "in-pool", "is inside the pool, which then looks bigger than it is")
				}
			}
		}
	}
	if !c.Get("disabled").Bool() {
		counts := leaseCounts(c.Config, LeasePath, leaseFields4)
		// One problem for each other lease with the value, as when each was compared in turn.
		for _, f := range []string{"mac-address", "client-id", "agent-circuit-id"} {
			for range otherLeases(c, counts, srvName, f) {
				c.Error("E-DHCP-15", f, "duplicate", "another static lease on "+srvName+" has the same "+f)
			}
		}
		for range otherLeases(c, counts, srvName, "address") {
			c.Error("E-DHCP-15", "address", "duplicate", "another static lease on "+srvName+" has "+c.Row.Get("address").Str())
		}
		for range otherLeases(c, counts, srvName, "host-name") {
			c.Warn("W-DHCP-3", "host-name", "duplicate", "another static lease on "+srvName+" has the name "+c.Row.Get("host-name").Str())
		}
	}
	checkRefs(c, "classes", ClassPath, "E-DHCP-4", "class")
	checkRefs(c, "dhcp-options", OptionPath, "E-DHCP-9", "/ip/dhcp-server/option")
	checkAliases(c)
	if c.Get("alias-mode").Str() == "always" && c.Get("disabled").Bool() {
		c.Warn("W-DHCP-4", "alias-mode", "disabled", "the lease is disabled, so its address stays out of its aliases")
	}
	if c.Get("alias-mode").Str() == "always" && c.Row.Get("address").IsZero() {
		c.Error("E-DHCP-5", "alias-mode", "no-address", "always needs a fixed address")
	}
}

func validateOption(c *schema.RowCheck, v6 bool) {
	code, typ := int(c.Get("code").Int()), c.Get("type").Str()
	space := c.Get("space").Str()
	std, reserved := Std4, Reserved4
	if v6 {
		std, reserved = Std6, Reserved6
	}
	top := space == "dhcp4" || space == "dhcp6"
	if why, ok := reserved[code]; ok && top {
		c.Error("E-DHCP-16", "code", "reserved", fmt.Sprintf("option %d is set by %s, not by hand", code, why))
	}
	if _, known := std[code]; top && known && typ != "auto" {
		c.Error("E-DHCP-17", "type", "standard", fmt.Sprintf("Kea defines option %d (%s) itself: use type=auto", code, std[code]))
	}
	if _, known := std[code]; (!top || !known) && typ == "auto" {
		c.Error("E-DHCP-17", "type", "needs-type", fmt.Sprintf("option %d in %s has no definition Kea knows, so it needs a type", code, space))
	}
	if !v6 && code > 254 {
		c.Error("E-DHCP-17", "code", "range", "DHCPv4 option codes go to 254")
	}
	if err := CheckOptionValue(typ, c.Get("array").Bool(), c.Get("value").Str(), v6); err != nil {
		c.Error("E-DHCP-18", "value", "type", err.Error())
	}
	if typ != "empty" && typ != "auto" && c.Get("value").Str() == "" {
		c.Error("E-DHCP-18", "value", "required", "needs a value")
	}
	vendorSpace := space == "vivso" || space == "vendor"
	if vendorSpace && c.Get("vendor-id").IsWord("none") {
		c.Error("E-DHCP-19", "vendor-id", "required", space+" sub-options need the vendor's enterprise number")
	}
	if !vendorSpace && !c.Get("vendor-id").IsWord("none") {
		c.Error("E-DHCP-5", "vendor-id", "unused", "only means something with space="+map[bool]string{true: "vendor", false: "vivso"}[v6])
	}
	if space == "vendor-encapsulated" && c.Get("vendor-class").Str() == "" {
		c.Warn("W-DHCP-5", "vendor-class", "every-vendor", "option 43's sub-options go to every client that asks, whatever its vendor")
	}
	if c.Get("force").Bool() && c.Get("never-send").Bool() {
		c.Error("E-DHCP-5", "never-send", "contradiction", "can't be both forced and never sent")
	}
	if !v6 && top {
		if owner, ok := map[int]string{1: "netmask", 3: "gateway", 6: "dns-server", 15: "domain", 26: "mtu", 42: "ntp-server", 44: "wins-server",
			54: "server-identifier", 66: "tftp-server-name", 67: "boot-file-option", 108: "ipv6-only-preferred", 114: "captive-portal-url",
			119: "domain-search", 121: "routes", 249: "routes-legacy"}[code]; ok {
			c.Warn("W-DHCP-6", "code", "overlaps", fmt.Sprintf("option %d is what a network's %s sends: where both are set, this wins", code, owner))
		}
	}
}

func validateClass(c *schema.RowCheck, v6 bool) {
	matchFields := []string{"vendor-class", "user-class", "mac-prefix", "client-arch", "interface", "expression", "remote-id", "relay-address"}
	if v6 {
		matchFields = append(matchFields, "interface-id")
	} else {
		matchFields = append(matchFields, "circuit-id")
	}
	if len(identifiers(c, matchFields...)) == 0 {
		c.Error("E-DHCP-21", "expression", "no-match", "needs at least one match setting, or it would hold every client")
	}
	optPath := OptionPath
	if v6 {
		optPath = Option6Path
	}
	checkRefs(c, "dhcp-options", optPath, "E-DHCP-9", "option")
	checkLifetimes(c, "lease-time", "min-lease-time", "max-lease-time")
	if strings.ContainsAny(c.Get("expression").Str(), "\n") {
		c.Error("E-DHCP-22", "expression", "one-line", "must be one line")
	}
}

func validatePool(c *schema.RowCheck) {
	type rg struct{ a, b netip.Addr }
	var mine []rg
	for _, s := range strs(c.Get("ranges")) {
		a, b, ok := RangeBounds(s)
		if !ok {
			continue
		}
		for _, m := range mine {
			if !b.Less(m.a) && !m.b.Less(a) {
				c.Error("E-DHCP-23", "ranges", "overlap", s+" overlaps another range of this pool")
			}
		}
		mine = append(mine, rg{a, b})
		n, ok := NetworkOf(c.Config, a)
		if !ok {
			c.Error("E-DHCP-24", "ranges", "no-network", s+" is in no /ip/dhcp-server/network")
			continue
		}
		p, _ := netip.ParsePrefix(n.Get("address").Str())
		if !p.Contains(b) {
			c.Error("E-DHCP-24", "ranges", "spans", s+" runs past network "+p.String())
		}
		if a == p.Masked().Addr() {
			c.Warn("W-DHCP-7", "ranges", "network-address", s+" includes the network's own address")
		}
		if bc, _, _ := RangeBounds(p.String()); p.Bits() < 31 {
			_, last, _ := RangeBounds(p.String())
			_ = bc
			if !last.Less(a) && !b.Less(last) {
				c.Warn("W-DHCP-7", "ranges", "broadcast", s+" includes the broadcast address")
			}
		}
		for _, r := range ipfam.Addresses(c.Config) {
			if ip, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && ip.Addr().Is4() && !ip.Addr().Less(a) && !b.Less(ip.Addr()) {
				c.Warn("W-DHCP-7", "ranges", "own-address", s+" includes "+ip.Addr().String()+", an address of the box's")
			}
		}
	}
	for _, o := range c.Config.Rows(PoolPath) {
		if o.ID == c.Row.ID {
			continue
		}
		for _, s := range strs(o.Get("ranges")) {
			a, b, ok := RangeBounds(s)
			if !ok {
				continue
			}
			for _, m := range mine {
				if !b.Less(m.a) && !m.b.Less(a) {
					c.Error("E-DHCP-23", "ranges", "overlap", "overlaps pool "+o.Get("name").Str())
				}
			}
		}
	}
	checkRefs(c, "classes", ClassPath, "E-DHCP-4", "class")
}

func validateServer6(c *schema.RowCheck) {
	iface := c.Get("interface").Str()
	direct := len(c.Get("relay").Items()) == 0
	for _, o := range c.Config.Rows(Server6Path) {
		if o.ID == c.Row.ID || o.Get("disabled").Bool() || c.Get("disabled").Bool() {
			continue
		}
		if o.Get("interface").Str() == iface && direct && len(o.Get("relay").Items()) == 0 {
			c.Error("E-DHCP-1", "interface", "one-per-interface", "server "+o.Get("name").Str()+" already serves "+iface+" directly")
		}
	}
	for _, r := range c.Config.Rows(Relay6Path) {
		if r.Get("interface").Str() == iface && !r.Get("disabled").Bool() && !c.Get("disabled").Bool() && direct {
			c.Error("E-DHCP-2", "interface", "relay-here", "relay "+r.Get("name").Str()+" relays "+iface+"'s clients elsewhere, so a server can't answer them too")
		}
	}
	dp := c.Get("delegate-pool")
	if !dp.IsWord("none") {
		if p, err := netip.ParsePrefix(dp.Str()); err == nil {
			if int(c.Get("delegate-length").Int()) <= p.Bits() {
				c.Error("E-DHCP-25", "delegate-length", "too-short", fmt.Sprintf("a /%d can't be delegated from a /%d", c.Get("delegate-length").Int(), p.Bits()))
			}
			if p.Bits() <= 64 && 64-p.Bits() < 64 {
				for _, x := range c.Get("delegate-exclude").Items() {
					if n, err := strconv.ParseUint(x.Str(), 16, 64); err == nil && n >= 1<<uint(64-p.Bits()) {
						c.Error("E-DHCP-28", "delegate-exclude", "outside", fmt.Sprintf("%s is past the end of %s, which holds %d /64s", x.Str(), p, uint64(1)<<uint(64-p.Bits())))
					}
				}
			}
		} else if !poolExists(c.Config, dp.Str()) {
			c.Error("E-DHCP-26", "delegate-pool", "unknown", "no /ipv6/pool is called "+dp.Str())
		}
	} else if len(c.Get("delegate-exclude").Items()) > 0 {
		c.Error("E-DHCP-5", "delegate-exclude", "unused", "only means something with a delegate-pool")
	}
	if n := c.Get("delegate-length").Int(); n%4 != 0 {
		c.Warn("W-DHCP-8", "delegate-length", "nibble", "isn't on a nibble boundary, so its reverse DNS can't be delegated simply")
	}
	if !c.Get("addresses").Bool() && !c.Row.Get("address-range").IsZero() {
		c.Error("E-DHCP-5", "address-range", "unused", "only means something with addresses=yes")
	}
	if c.Get("addresses").Bool() {
		// The range holds the box's own host part: a client offered it fails duplicate address
		// detection, declines, and the address sits unused, as the IPv4 check says too (W-DHCP-7).
		if lo, hi, ok := strings.Cut(c.Get("address-range").Str(), "-"); ok {
			a, err1 := netip.ParseAddr(lo)
			b, err2 := netip.ParseAddr(hi)
			if err1 == nil && err2 == nil {
				for _, h := range boxAddrs(c.Config, iface, true) {
					if l := low64(h); l >= low64(a) && l <= low64(b) {
						c.Warn("W-DHCP-7", "address-range", "own-address", "includes "+h.String()+", an address of the box's")
					}
				}
			}
		}
	}
	checkRefs(c, "allowed-classes", Class6Path, "E-DHCP-4", "class")
	checkRefs(c, "dhcp-options", Option6Path, "E-DHCP-9", "/ipv6/dhcp-server/option")
	checkAliases(c)
	checkLifetimes(c, "preferred-lifetime", "min-preferred-lifetime", "max-preferred-lifetime")
	checkLifetimes(c, "valid-lifetime", "min-valid-lifetime", "max-valid-lifetime")
	if Seconds(c.Get("preferred-lifetime")) > Seconds(c.Get("valid-lifetime")) {
		c.Error("E-DHCP-10", "preferred-lifetime", "order", "a preferred lifetime can't be longer than the valid one")
	}
	validateTimers(c, "preferred-lifetime")
	if u := c.Get("captive-portal-url").Str(); u != "" && !strings.HasPrefix(u, "https://") {
		c.Error("E-DHCP-8", "captive-portal-url", "https", "RFC 8910 requires an https URL")
	}
	if c.Get("unknown-client-policy").Str() != "parking" && !c.Row.Get("parking-lease-time").IsZero() {
		c.Error("E-DHCP-5", "parking-lease-time", "unused", "only means something with unknown-client-policy=parking")
	}
	if c.Get("rapid-commit").Bool() {
		c.Notice("N-DHCP-4", "rapid-commit", "one-server", "a client that commits to the first answer takes this server's even if another is meant to serve it")
	}
}

func poolExists(c *schema.Config, name string) bool {
	for _, r := range c.Rows("/ipv6/pool") {
		if r.Get("name").Str() == name {
			return true
		}
	}
	return false
}

func validateLease6(c *schema.RowCheck) {
	if len(identifiers(c, "duid", "mac-address")) != 1 {
		c.Error("E-DHCP-12", "duid", "one-identifier", "needs exactly one of duid and mac-address")
	}
	srvName := c.Get("server").Str()
	srv, ok := names(c.Config, Server6Path)[srvName]
	if !ok {
		c.Error("E-DHCP-13", "server", "unknown", "no /ipv6/dhcp-server is called "+srvName)
	}
	if a, err := netip.ParseAddr(c.Get("address").Str()); err == nil && ok && hostOwnedBy(c.Config, srv.Get("interface").Str(), a) {
		c.Error("E-DHCP-30", "address", "own-address", c.Get("address").Str()+" is an address of the box's, so a client can't be given it")
	}
	if ok && !c.Row.Get("address").IsZero() && !srv.Get("addresses").Bool() {
		c.Error("E-DHCP-14", "address", "no-addresses", "server "+srvName+" hands out no addresses")
	}
	if ok && !c.Row.Get("prefix-id").IsZero() {
		dp := srv.Get("delegate-pool").Str()
		if dp == "" || dp == "none" {
			c.Error("E-DHCP-14", "prefix-id", "no-delegation", "server "+srvName+" delegates nothing")
		} else if p, err := netip.ParsePrefix(dp); err == nil {
			n, _ := strconv.ParseUint(c.Get("prefix-id").Str(), 16, 64)
			l := srv.Get("delegate-length").Int()
			if l == 0 {
				l = 60
			}
			if bits := int(l) - p.Bits(); bits < 64 && n >= 1<<uint(bits) {
				c.Error("E-DHCP-14", "prefix-id", "outside", fmt.Sprintf("there are only %d /%d prefixes in %s", uint64(1)<<uint(bits), l, p))
			} else if l <= 64 {
				// A reserved prefix is delegated whether or not a pool holds it, so one that covers a /64
				// the server's delegate-exclude keeps back would delegate it.
				for _, x := range srv.Get("delegate-exclude").Items() {
					if xi, err := strconv.ParseUint(x.Str(), 16, 64); err == nil && xi>>uint(64-l) == n {
						c.Error("E-DHCP-14", "prefix-id", "excluded", fmt.Sprintf("the /%d prefix %s of %s covers /64 %s, which delegate-exclude on %s never delegates", l, c.Get("prefix-id").Str(), p, x.Str(), srvName))
						break
					}
				}
			}
		}
	}
	if !c.Get("disabled").Bool() {
		counts := leaseCounts(c.Config, Lease6Path, leaseFields6)
		for _, f := range leaseFields6 {
			for range otherLeases(c, counts, srvName, f) {
				c.Error("E-DHCP-15", f, "duplicate", "another static lease on "+srvName+" has the same "+f)
			}
		}
	}
	checkRefs(c, "classes", Class6Path, "E-DHCP-4", "class")
	checkRefs(c, "dhcp-options", Option6Path, "E-DHCP-9", "/ipv6/dhcp-server/option")
	checkAliases(c)
}

func validateRelay(c *schema.RowCheck, v6 bool) {
	iface := c.Get("interface").Str()
	path := RelayPath
	if v6 {
		path = Relay6Path
	}
	for _, o := range c.Config.Rows(path) {
		if o.ID != c.Row.ID && o.Get("interface").Str() == iface && !o.Get("disabled").Bool() && !c.Get("disabled").Bool() {
			c.Error("E-RELAY-1", "interface", "one-per-interface", "relay "+o.Get("name").Str()+" already relays "+iface)
		}
	}
	if v6 {
		for _, s := range strs(c.Get("servers")) {
			if a, err := netip.ParseAddr(s); err == nil && (a.IsMulticast() || a.IsLinkLocalUnicast()) && c.Get("upstream-interface").Str() == "" {
				c.Error("E-RELAY-2", "upstream-interface", "required", s+" needs upstream-interface, to know where to send")
			}
			if s == c.Get("link-address").Str() {
				c.Error("E-RELAY-3", "servers", "self", "a relay can't send to its own link address")
			}
		}
		if c.Get("interface-id").IsWord("none") && c.Get("link-address").Str() == "::" {
			c.Error("E-RELAY-4", "interface-id", "needed", "with link-address :: the server can only tell the link by interface-id")
		}
		if !c.Get("remote-id").IsWord("none") && c.Get("remote-id-enterprise").Int() == 0 {
			c.Warn("W-RELAY-1", "remote-id-enterprise", "zero", "option 37 carries an enterprise number, and 0 is reserved")
		}
		if c.Get("upstream-interface").Str() == iface {
			c.Error("E-RELAY-5", "upstream-interface", "loop", "the servers can't be on the clients' own interface")
		}
		if c.Get("delegation-min-length").Int() > c.Get("delegation-max-length").Int() {
			c.Error("E-RELAY-7", "delegation-min-length", "order", "delegation-min-length is longer than delegation-max-length, so no delegation could have a route")
		}
		return
	}
	for _, s := range strs(c.Get("servers")) {
		if s == c.Get("giaddr").Str() {
			c.Error("E-RELAY-3", "servers", "self", "a relay can't send to its own giaddr")
		}
		if a, err := netip.ParseAddr(s); err == nil && (a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255})) {
			c.Error("E-RELAY-6", "servers", "unicast", "servers must be unicast addresses")
		}
	}
	if !c.Get("add-agent-info").Bool() {
		for _, fl := range []string{"circuit-id", "remote-id", "link-selection", "server-id-override"} {
			if !c.Row.Get(fl).IsZero() {
				c.Error("E-DHCP-5", fl, "unused", "only means something with add-agent-info=yes")
			}
		}
	}
}

func validateSettings(c *schema.RowCheck) {
	if !c.Get("multi-threading").Bool() {
		for _, fl := range []string{"thread-pool-size", "packet-queue-size"} {
			if !c.Row.Get(fl).IsZero() {
				c.Error("E-DHCP-5", fl, "unused", "only means something with multi-threading=yes")
			}
		}
	}
	if !c.Get("forensic-log").Bool() {
		for _, fl := range []string{"forensic-request-format", "forensic-response-format", "forensic-log-days"} {
			if !c.Row.Get(fl).IsZero() {
				c.Error("E-DHCP-5", fl, "unused", "only means something with forensic-log=yes")
			}
		}
	}
	if c.Get("lease-checks").Str() == "del" {
		c.Warn("W-DHCP-9", "lease-checks", "deletes", "a lease that no longer fits its network is deleted when Kea starts, so its client loses it at once")
	}
}
