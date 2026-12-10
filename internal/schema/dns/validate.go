package dns

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// Get reads a field with its default applied.
func Get(o *schema.Object, r schema.Row, name string) schema.Value {
	if v := r.Get(name); !v.IsZero() {
		return v
	}
	if fd := declared().Object(o.Path).Field(name); fd != nil {
		return fd.DefaultValue()
	}
	return schema.Value{}
}

var declaredReg *schema.Registry

func declared() *schema.Registry {
	if declaredReg == nil {
		// trusted-certs refers to /system/certificate, which this registry, there for defaults alone,
		// and access refers to /ip/dhcp-server/network, which this registry, there for defaults alone,
		// stands in for with their keys.
		stub := &schema.Object{Path: "/system/certificate", Title: "Certificates", Help: "For references only.", Kind: schema.Collection, Key: "name",
			Fields: []schema.Field{{Name: "name", Type: schema.String(64), Required: true, Group: "General", Help: "Its name."}}}
		net := &schema.Object{Path: "/ip/dhcp-server/network", Title: "DHCP networks", Help: "For references only.", Kind: schema.Collection, Key: "address",
			Fields: []schema.Field{{Name: "address", Type: schema.String(64), Required: true, Group: "General", Help: "Its prefix."}}}
		reg, err := schema.NewRegistry(append(Objects(), stub, net))
		if err != nil {
			panic(err)
		}
		declaredReg = reg
	}
	return declaredReg
}

// Settings is /ip/dns's row.
func Settings(c *schema.Config) schema.Row {
	if r, ok := c.Row(Path, schema.SingletonID); ok {
		return r
	}
	return schema.NewRow(schema.SingletonID, "")
}

// E-DNS-2: use-tls with a server that has no name. E-DNS-3: cache-min-ttl above cache-max-ttl.
// E-DNS-4: an <interface>@<pool> listen address, which waits for /ipv6/pool. W-DNS-1: neither
// private nor authenticated. W-DNS-2: an experimental rate limit. mode=forward with no servers is no
// error, as the singleton is checked on a fresh box too: unbound waits for servers, and its state
// says so, as it will for dynamic servers from the DHCP clients.
func validateResolver(c *schema.RowCheck) {
	if c.Get("use-tls").Bool() {
		for _, it := range c.Get("servers").Items() {
			if s, _ := ParseServer(it.Str()); s.TLSName == "" {
				c.Error("E-DNS-2", "servers", "tls-name", it.Str()+" has no #tls-name, so DNS over TLS can't check whose certificate it is")
			}
		}
	}
	mn, _ := schema.ParseDuration(c.Get("cache-min-ttl").Str())
	mx, _ := schema.ParseDuration(c.Get("cache-max-ttl").Str())
	if mn > mx {
		c.Error("E-DNS-3", "cache-min-ttl", "order", "cache-min-ttl is above cache-max-ttl")
	}
	for _, field := range []string{"listen-address", "outgoing-address"} {
		for _, it := range c.Get(field).Items() {
			if strings.Contains(it.Str(), "@") {
				c.Error("E-DNS-4", field, "pool", it.Str()+": an address from a pool waits for /ipv6/pool")
			}
		}
	}
	if !c.Get("use-tls").Bool() && !c.Get("dnssec").Bool() && c.Get("mode").Str() == "forward" {
		c.Warn("W-DNS-1", "dnssec", "unprotected", "with use-tls=no and dnssec=no, answers are neither private nor authenticated")
	}
	// unbound: a trust anchor for the domain itself overrides domain-insecure, measured, so the
	// exception would do nothing. One for a name under the anchor works.
	for _, it := range c.Get("dnssec-insecure-domains").Items() {
		in, _ := ParseInsecure(it.Str())
		for _, a := range c.Get("trust-anchors").Items() {
			if owner, _ := CanonName(strings.Fields(a.Str())[0]); owner == in.Domain {
				c.Warn("W-DNS-8", "dnssec-insecure-domains", "anchor", in.Domain+" has a trust anchor of its own, which unbound lets win, so this exception does nothing")
			}
		}
	}
	if c.Get("use-tls").Bool() && c.Get("use-dynamic-servers").Bool() {
		if who := peerDNSClient(c.Config); who != "" {
			c.Warn("W-DNS-9", "use-dynamic-servers", "no-tls-name", who+" has use-peer-dns on, and with use-tls=yes the servers it learns have no TLS name, so they aren't used")
		}
	}
	validateEncrypted(c)
	validateListenHeld(c)
	if !c.Get("rebind-protection").Bool() {
		for _, field := range []string{"rebind-allow-domains", "rebind-extra-prefixes"} {
			if len(c.Get(field).Items()) > 0 {
				c.Warn("W-DNS-14", field, "protection-off", field+" is set and rebind-protection is off, so it does nothing")
			}
		}
	}
	if c.Get("rebind-protection").Bool() && c.Get("rebind-protect-own-networks").Bool() {
		validateOwnNetworks(c)
	}
	// E-DNS-25 to E-DNS-27: a transport setting that leaves unbound unable to answer or to ask.
	if !c.Get("do-ip4").Bool() && !c.Get("do-ip6").Bool() {
		c.Error("E-DNS-25", "do-ip4", "no-family", "do-ip4 and do-ip6 are both off, so unbound would neither answer nor ask over any address: leave one on")
	}
	if !c.Get("do-udp").Bool() && !c.Get("do-tcp").Bool() {
		c.Error("E-DNS-27", "do-udp", "no-transport", "do-udp and do-tcp are both off, so unbound would neither answer nor ask: leave one on")
	}
	if !c.Get("do-tcp").Bool() {
		for _, field := range []string{"dot-server", "doh-server"} {
			if c.Get(field).Bool() {
				c.Error("E-DNS-26", "do-tcp", "needs-tcp", field+" is on, and DNS over TLS and HTTPS run over TCP: turn do-tcp on, or "+field+" off")
			}
		}
	}
	if n := c.Get("num-threads").Int(); n > 1 {
		c.Warn("W-DNS-16", "num-threads", "memory", fmt.Sprintf("num-threads is %d: each thread has its own request list of max-concurrent-queries and its own outgoing-range sockets, so memory and open files are about %d times a single thread's. One thread serves a home or small office", n, n))
	}
	if c.Get("serve-expired-ttl").Str() != "1d" && !c.Get("serve-expired").Bool() {
		c.Warn("W-DNS-17", "serve-expired-ttl", "serve-expired-off", "serve-expired-ttl is set and serve-expired is off, so it does nothing")
	}
	// E-DNS-28 and E-DNS-29: what custom text may not hold, for everyone (A-2060).
	for _, field := range []string{"custom-server", "custom-toplevel"} {
		for _, r := range CheckCustom(c.Get(field).Str(), field == "custom-toplevel") {
			if r.Code == "E-DNS-28" {
				c.Error(r.Code, field, "refused-directive", fmt.Sprintf("%s line %d: %s reaches outside the resolver (files, the account it runs as, where it is confined, or code to load), and Flintwall sets those itself: remove it", field, r.Line, r.Word))
			} else {
				c.Error(r.Code, field, "clause-header", fmt.Sprintf("%s line %d: %s starts a clause, and this text is inside the server clause: put whole clauses in custom-toplevel", field, r.Line, r.Word))
			}
		}
	}
	if c.Get("custom-server").Str() != "" || c.Get("custom-toplevel").Str() != "" {
		c.Warn("W-DNS-18", "custom-server", "unsupported", "custom-server and custom-toplevel are written into unbound's config as they are, unsupported: they can undo the hardening defaults and any other setting here, and only unbound's own config check looks at them")
	}
	if c.Get("ratelimit").Int() > 0 || c.Get("ip-ratelimit").Int() > 0 {
		c.Warn("W-DNS-2", "ratelimit", "experimental", "unbound marks its rate limits experimental")
	}
}

// E-DNS-5: a record's data missing or of the wrong family. E-DNS-6: add-ptr on a type with no
// address. E-DNS-7: PTR outside the reverse trees.
func validateStatic(c *schema.RowCheck) {
	t := c.Get("type").Str()
	need := map[string]string{"A": "address", "AAAA": "address", "CNAME": "cname", "PTR": "ptrdname", "TXT": "text", "MX": "mx-exchange", "SRV": "srv-target", "NS": "ns",
		"HTTPS": "data", "SVCB": "data", "CAA": "data", "SSHFP": "data", "TLSA": "data", "NAPTR": "data"}
	hasAlias := !c.Row.Get("address-alias").IsZero()
	if f := need[t]; f != "" && c.Row.Get(f).IsZero() && !(t == "AAAA" && hasAlias) {
		c.Error("E-DNS-5", f, "required", "type "+t+" needs "+f)
	}
	if hasAlias && t != "AAAA" {
		c.Error("E-DNS-34", "address-alias", "type", "address-alias is for an AAAA record: the alias holds IPv6 addresses, and type "+t+" can't answer with them")
	}
	if hasAlias && !c.Row.Get("address").IsZero() {
		c.Error("E-DNS-34", "address-alias", "both", "address and address-alias are both set: give the address or the alias, not both")
	}
	if a := c.Row.Get("address"); !a.IsZero() {
		addr, _ := netip.ParseAddr(a.Str())
		if t == "A" && !addr.Is4() || t == "AAAA" && addr.Is4() {
			c.Error("E-DNS-5", "address", "family", fmt.Sprintf("a %s record needs an %s address", t, map[string]string{"A": "IPv4", "AAAA": "IPv6"}[t]))
		}
	}
	if c.Get("add-ptr").Bool() && t != "A" && t != "AAAA" {
		c.Error("E-DNS-6", "add-ptr", "type", "add-ptr needs an A or AAAA record")
	}
	if _, block := BlockTypes[t]; block && !c.Get("match-subdomain").Bool() {
		c.Error("E-DNS-14", "match-subdomain", "block", "type "+t+" is an unbound local zone, which answers for the name and everything under it: set match-subdomain=yes to say so")
	}
	for _, field := range []string{"text", "data"} {
		if v := c.Row.Get(field).Str(); strings.ContainsAny(v, "'\n\r") {
			c.Error("E-DNS-15", field, "quote", field+" can't hold a single quote or a line break, which unbound's config can't carry")
		}
	}
	if t == "PTR" {
		n := c.Get("name").Str()
		if !strings.HasSuffix(n, ".in-addr.arpa") && !strings.HasSuffix(n, ".ip6.arpa") {
			c.Error("E-DNS-7", "name", "reverse", "a PTR record's name is under in-addr.arpa or ip6.arpa")
		}
	}
}

// E-DNS-8: a prefix forward off its boundary. E-DNS-2 for a forward's own servers.
func validateForward(c *schema.RowCheck) {
	if _, err := EffectiveZone(c.Get("zone").Str()); err != nil {
		c.Error("E-DNS-8", "zone", "boundary", err.Error())
	}
	if c.Get("use-tls").Bool() {
		for _, it := range c.Get("servers").Items() {
			if s, _ := ParseServer(it.Str()); s.TLSName == "" {
				c.Error("E-DNS-2", "servers", "tls-name", it.Str()+" has no #tls-name")
			}
		}
	}
}

// E-DNS-9: the field src-type names is missing, or another is set.
func validateAccess(c *schema.RowCheck) {
	t := c.Get("src-type").Str()
	for _, f := range []string{"zone", "network", "prefix"} {
		has := !c.Row.Get(f).IsZero()
		if f == t && !has {
			c.Error("E-DNS-9", f, "required", "src-type="+t+" needs "+f)
		}
		if f != t && has {
			c.Error("E-DNS-9", f, "other", f+" is set, and src-type is "+t)
		}
	}
}

// lintAliases is E-DNS-35: an address-alias that names no dynamic-ipv6-host alias.
func lintAliases(c *schema.LintCheck) {
	for _, r := range enabledRows(c.Config.Rows(StaticPath)) {
		a := r.Get("address-alias").Str()
		if a == "" {
			continue
		}
		if _, ok := AliasRow(c.Config, a); !ok {
			lerr(c, "E-DNS-35", StaticPath, r.ID, "address-alias", "unknown", "there's no dynamic-ipv6-host alias called "+a+": the record has no addresses to answer with")
		}
	}
}

// Lint is the checks across rows: E-DNS-10, two records where a CNAME is. E-DNS-11, two forwards
// of one zone. E-DNS-12, two access entries for one prefix with different actions. E-DNS-13, an
// access entry naming no zone. W-DNS-3, listen-address with no allow entry. W-DNS-4, a record
// inside a forward's zone, which the record answers first. W-DNS-5, an open resolver.
func Lint(c *schema.LintCheck) {
	cfg := c.Config
	set := Settings(cfg)
	owners := map[string][]string{}
	for _, r := range enabledRows(cfg.Rows(StaticPath)) {
		n := r.Get("name").Str()
		owners[n] = append(owners[n], Get(&Static, r, "type").Str())
	}
	for _, r := range enabledRows(cfg.Rows(StaticPath)) {
		n := r.Get("name").Str()
		if slices.Contains(owners[n], "CNAME") && len(owners[n]) > 1 {
			lerr(c, "E-DNS-10", StaticPath, r.ID, "name", "cname", n+" has a CNAME, and a CNAME can't share its name with anything else")
		}
		for _, fw := range enabledRows(cfg.Rows(ForwardPath)) {
			z, _ := EffectiveZone(fw.Get("zone").Str())
			if n == z || strings.HasSuffix(n, "."+z) {
				lwarn(c, "W-DNS-4", StaticPath, r.ID, "name", "forward", n+" is in forwarded zone "+z+", and this record answers before the forward")
			}
		}
	}
	zones := map[string]string{}
	for _, r := range enabledRows(cfg.Rows(ForwardPath)) {
		z, _ := EffectiveZone(r.Get("zone").Str())
		if other, dup := zones[z]; dup {
			lerr(c, "E-DNS-11", ForwardPath, r.ID, "zone", "duplicate", z+" is forwarded twice, also by "+other)
		}
		zones[z] = r.ID
	}
	actions := map[string]string{}
	allows := 0
	zoneNames := map[string]bool{}
	for _, z := range cfg.Rows("/firewall/zone") {
		zoneNames[z.Get("name").Str()] = true
	}
	for _, r := range enabledRows(cfg.Rows(AccessPath)) {
		act := r.Get("action").Str()
		if act == "allow" || act == "allow-snoop" {
			allows++
		}
		if Get(&Access, r, "src-type").Str() == "zone" && !zoneNames[r.Get("zone").Str()] {
			lerr(c, "E-DNS-13", AccessPath, r.ID, "zone", "unknown", "there's no firewall zone called "+r.Get("zone").Str())
		}
		switch FirewallState(cfg, r) {
		case "firewall-blocks":
			lwarn(c, "W-DNS-6", AccessPath, r.ID, "action", "firewall", "zone "+r.Get("zone").Str()+" may query the resolver, and no firewall rule lets it reach the box on port 53, so its queries time out")
		case "access-refuses":
			lwarn(c, "W-DNS-7", AccessPath, r.ID, "action", "access", "the firewall lets zone "+r.Get("zone").Str()+" reach the box on port 53, and this entry "+act+"s it")
		}
		for _, p := range ExpandAccess(cfg, r) {
			if other, dup := actions[p]; dup && other != act {
				lerr(c, "E-DNS-12", AccessPath, r.ID, "prefix", "conflict", fmt.Sprintf("%s is both %s and %s", p, other, act))
			}
			actions[p] = act
			if (act == "allow" || act == "allow-snoop") && (p == "0.0.0.0/0" || p == "::/0") {
				lwarn(c, "W-DNS-5", AccessPath, r.ID, "prefix", "open", "allowing "+p+" is an open resolver, if the firewall lets the world reach it")
			}
		}
	}
	if len(Get(&Resolver, set, "listen-address").Items()) > 0 && allows == 0 {
		lwarn(c, "W-DNS-3", Path, set.ID, "listen-address", "no-access", "unbound listens for clients, and /ip/dns/access allows none, so every client is refused")
	}
	lintAliases(c)
	lintViews(c, zoneNames)
}

func lerr(c *schema.LintCheck, code, path, id, field, rule, msg string) {
	c.Error(schema.Problem{Code: code, Path: path, ID: id, Field: field, Rule: rule, Message: msg})
}

func lwarn(c *schema.LintCheck, code, path, id, field, rule, msg string) {
	c.Warn(schema.Problem{Code: code, Path: path, ID: id, Field: field, Rule: rule, Message: msg})
}

func enabledRows(rows []schema.Row) []schema.Row {
	return slices.DeleteFunc(slices.Clone(rows), func(r schema.Row) bool { return r.Get("disabled").Bool() })
}

// ExpandAccess is the prefixes an access entry stands for: its prefix, or each prefix of the
// addresses /ip/address puts on its zone's interfaces. An address the config doesn't hold, such as
// one from a DHCP client, isn't known here.
func ExpandAccess(c *schema.Config, r schema.Row) []string {
	return ExpandAccessWith(func(zone string) []string { return ZonePrefixes(c, zone) }, c, r)
}

// ExpandAccessWith is ExpandAccess with the zone's prefixes from where the caller reads them: the
// effective config, which has the prefix a pool gave.
func ExpandAccessWith(zone func(string) []string, c *schema.Config, r schema.Row) []string {
	if Get(&Access, r, "src-type").Str() == "network" {
		if p, ok := NetworkPrefix(c, r.Get("network").Str()); ok {
			return []string{p}
		}
		return nil
	}
	if Get(&Access, r, "src-type").Str() == "prefix" {
		if p := r.Get("prefix").Str(); p != "" {
			return []string{p}
		}
		return nil
	}
	return zone(r.Get("zone").Str())
}

// NetworkPrefix is the prefix of a /ip/dhcp-server/network row, by its id, as written (masked).
func NetworkPrefix(c *schema.Config, id string) (string, bool) {
	if c == nil {
		return "", false
	}
	r, ok := c.Row("/ip/dhcp-server/network", id)
	if !ok {
		return "", false
	}
	p, err := netip.ParsePrefix(r.Get("address").Str())
	if err != nil {
		return "", false
	}
	return p.Masked().String(), true
}

// ZonePrefixesEff are the prefixes the effective config gives a zone's interfaces: an address that is
// bound counts, a DHCP client's and a pool's included, and a pool's row with no piece yet is left out,
// as it holds only a host part.
func ZonePrefixesEff(e *schema.Effective, zone string) []string {
	if e == nil || e.Registry == nil || e.Registry.Object("/ip/address") == nil {
		return nil
	}
	ifs := ZoneInterfaces(e.Config, zone)
	var out []string
	for _, a := range ipfam.EffAddresses(e) {
		if !a.Enabled() || !slices.Contains(ifs, a.Get("interface").Str()) {
			continue
		}
		if a.Get("from-pool").Str() != "" {
			if _, prov := a.Lookup("address"); !strings.HasPrefix(string(prov), "dynamic:") {
				continue
			}
		}
		if p, err := netip.ParsePrefix(a.Get("address").Str()); err == nil {
			if s := p.Masked().String(); !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	slices.Sort(out)
	return out
}

// ZonePrefixes are the prefixes /ip/address gives a zone's interfaces, as the config holds them: a
// row taken from a pool is only a host part there, and is left out.
func ZonePrefixes(c *schema.Config, zone string) []string {
	ifs := ZoneInterfaces(c, zone)
	var out []string
	for _, a := range ipfam.Addresses(c) {
		if a.Get("disabled").Bool() || !slices.Contains(ifs, a.Get("interface").Str()) || a.Get("from-pool").Str() != "" {
			continue
		}
		if p, err := netip.ParsePrefix(a.Get("address").Str()); err == nil {
			if s := p.Masked().String(); !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	slices.Sort(out)
	return out
}

// FirewallState compares an access entry with the firewall's rules to the box on port 53: an allow
// the firewall doesn't let reach unbound times out, and a firewall accept the entry refuses gets
// REFUSED. A rule matching more than a port or a service, such as an address, isn't judged here.
func FirewallState(c *schema.Config, r schema.Row) string {
	if Get(&Access, r, "src-type").Str() != "zone" {
		return "not judged: a prefix or a network isn't tied to one zone"
	}
	open := FirewallOpen(c, r.Get("zone").Str())
	allow := strings.HasPrefix(r.Get("action").Str(), "allow")
	switch {
	case allow && !open:
		return "firewall-blocks"
	case !allow && open:
		return "access-refuses"
	}
	return "consistent"
}

// FirewallOpen says whether a rule from a zone to the box accepts DNS: port 53, the dns service, or
// any port.
func FirewallOpen(c *schema.Config, zone string) bool {
	zoneID := ""
	for _, z := range c.Rows("/firewall/zone") {
		if z.Get("name").Str() == zone {
			zoneID = z.ID
		}
	}
	for _, rule := range enabledRows(c.Rows("/firewall/rule")) {
		from, to := rule.Get("from").Str(), rule.Get("to").Str()
		if to != "self" || from != zoneID && from != "any" {
			continue
		}
		if a := rule.Get("action").Str(); a != "" && a != "accept" {
			continue
		}
		ports := rule.Get("dst-port").Items()
		svc := rule.Get("dst-service").Items()
		if len(ports) == 0 && len(svc) == 0 {
			return true
		}
		for _, p := range ports {
			if p.Str() == "53" {
				return true
			}
		}
		for _, sv := range svc {
			if sv.Str() == "dns" {
				return true
			}
		}
	}
	return false
}

// W-DNS-15 (A-1356): rebind-protect-own-networks is on, the box has a network outside the built-in
// list (a public or documentation block), and a domain is exempt from rebinding protection, by
// rebind-allow-domains or a forward with allow-private. Names under it can answer with an address on
// that network, which the exemption lets through to the clients.
func validateOwnNetworks(c *schema.RowCheck) {
	var own []string
	for _, a := range ipfam.Addresses(c.Config) {
		if a.Get("disabled").Bool() {
			continue
		}
		if s, ok := OwnPrefix(a.Get("address").Str()); ok && !slices.Contains(own, s) {
			own = append(own, s)
		}
	}
	slices.Sort(own)
	own = ownOutsideBuiltin(own)
	if len(own) == 0 {
		return
	}
	var exempt []string
	for _, it := range c.Get("rebind-allow-domains").Items() {
		exempt = append(exempt, it.Str())
	}
	for _, f := range c.Config.Rows(ForwardPath) {
		if !f.Get("disabled").Bool() && Get(&Forward, f, "allow-private").Bool() {
			exempt = append(exempt, f.Get("zone").Str())
		}
	}
	if len(exempt) > 0 {
		c.Warn("W-DNS-15", "rebind-allow-domains", "own-network-exempt", fmt.Sprintf("%s are exempt from rebinding protection and may answer with an address in the box's own network %s, which rebind-protect-own-networks strips for every other name", strings.Join(exempt, ", "), strings.Join(own, ", ")))
	}
}

// W-DNS-19 (A-3953): ip-freebind lets unbound start on a literal address the box does not have, which
// used to be refused at commit. A typing error would then be a resolver that is running and answers
// nowhere, so a literal address no enabled /ip/address row holds is a warning. An address that arrives
// later (DHCP, a router advertisement, a pool) is a false alarm the words allow for; the status and the
// alarm say what the kernel has at run time.
func validateListenHeld(c *schema.RowCheck) {
	held := map[netip.Addr]bool{}
	for _, a := range ipfam.Addresses(c.Config) {
		if a.Get("disabled").Bool() {
			continue
		}
		if p, err := netip.ParsePrefix(a.Get("address").Str()); err == nil {
			held[p.Addr().Unmap()] = true
		}
	}
	for _, field := range []string{"listen-address", "encrypted-listen-address"} {
		for _, it := range c.Get(field).Items() {
			a, err := netip.ParseAddr(it.Str())
			if err != nil || a.IsLoopback() || a.IsUnspecified() || held[a.WithZone("").Unmap()] {
				continue
			}
			c.Warn("W-DNS-19", field, "address-not-held", it.Str()+" is not an address of any /ip/address row here: the resolver starts anyway and answers on it only once the box holds it (an address from DHCP, a router advertisement or a pool counts when it arrives). Check it for a typing error")
		}
	}
}
