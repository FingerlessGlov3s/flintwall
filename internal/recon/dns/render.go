// Package dns applies /ip/dns: unbound's config, written whole by the core and checked with
// unbound-checkconf, applied with unbound-control's fast_reload, which keeps the cache and answers
// on, or a restart for what fast_reload can't change, measured on 1.25.2 (A-252).
package dns

import (
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"net/url"

	"encoding/hex"
	"flintwall.org/flintwall/internal/doh"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/kaddr"
	"flintwall.org/flintwall/internal/schema"
	dnss "flintwall.org/flintwall/internal/schema/dns"
	"flintwall.org/flintwall/internal/schema/ipcfg"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/liveaddr"
	"flintwall.org/flintwall/internal/schema/nd"
	"flintwall.org/flintwall/internal/schema/system"
)

// Paths says where unbound's files are.
type Paths struct {
	Dir  string // the config, pid file and control socket
	User string // what unbound runs as, "" for root
	// CertBundle is the system's CA bundle, for tls-cert-bundle=system.
	CertBundle string
}

func (p Paths) Config() string  { return p.Dir + "/unbound.conf" }
func (p Paths) Control() string { return p.Dir + "/control.sock" }
func (p Paths) PID() string     { return p.Dir + "/unbound.pid" }
func (p Paths) Anchor() string  { return p.Dir + "/trust/root.key" }

// LeaseFile is the lease records, which the config includes. NeighFile is the neighbour table's
// history, for the hold time.
func (p Paths) LeaseFile() string { return p.Dir + "/leases.conf" }
func (p Paths) NeighFile() string { return p.Dir + "/neighbours.json" }

// SourcesFile is the DHCPv6 leases' link-layer sources (A-531).
func (p Paths) SourcesFile() string { return p.Dir + "/sources.json" }

// includeLine is the config's line that reads the lease records.
func includeLine(file string) string { return fmt.Sprintf("include: %q\n", file) }

// Bundle is the TLS bundle's copy, inside the chroot.
func (p Paths) Bundle() string { return p.Dir + "/tls/ca.crt" }

// Rendered is what the config becomes: the whole text, and the part only a restart changes.
type Rendered struct {
	Enabled bool
	Text    string
	// StartKey is everything fast_reload can't change: listening, ports, the user, the TLS bundle.
	// unbound refuses fast_reload when interface changes, measured, and keeps sockets bound at start.
	StartKey string
	// Forwards and Zones are what unbound should list, for Verify and status.
	Forwards []string
	Zones    []string
	// Insecure is the negative trust anchors in effect, with each one's expiry.
	Insecure []dnss.Insecure
	// Bundle is the TLS bundle to copy into the chroot, or "".
	Bundle string
	// Waiting says why unbound isn't run though enabled.
	Waiting string
	// Lines is each static row's lines, by row id, for its status.
	Lines map[string][]string
	// BundleExtra is trusted-certs' rows, which the bundle's copy has after the bundle itself.
	BundleExtra string
	// Dynamic is each server a WAN client learned, and whether the root forward has it.
	Dynamic []DynUse
	// ServiceCert and ServiceKey are what DoT and DoH serve: the chain, and the key's secret
	// reference, resolved only as it's written into the chroot.
	ServiceCert, ServiceKey, ServiceFingerprint string
	// EncryptedWaiting says why DoT and DoH aren't served though on.
	EncryptedWaiting string
	// DoH is the DoH forwarder's config, as JSON, or "" for none.
	DoH string
	// AllowZone is the allowlist's RPZ zone, and FeedZones the feeds', written before a reload.
	AllowZone string
	FeedZones []FeedZone
	// Leases is the lease zones' and records' file (A-421), apart from Text so a lease changing
	// never changes the config. Names is what the registrar decided, and eff the config it read.
	Leases string
	Names  NameState
	eff    *schema.Effective
	// Declared are the zones the config's forwards declare (name and type), which the lease
	// records leave to it, as they do Zones.
	Declared []string
	// Listen is the literal addresses unbound is told to listen on beyond loopback, for the alarm
	// that says the box does not hold one (A-3953).
	Listen []string
	// Resolvers are the servers the box's own lookups go to while unbound doesn't run: the
	// configured and learned ones, as plain addresses.
	Resolvers []string
}

// Inputs are what Render takes from beyond /ip/dns's config: what WAN clients learned, and the
// service certificate, whose chain and key the certificate subsystem may publish dynamically.
type Inputs struct {
	Dyn       []DynServer
	// Feeds are the blocklists that have a list, by name.
	Feeds map[string]FeedData
	Cert, Key string
	// Own are the box's own networks, each enabled /ip/address prefix masked, for
	// rebind-protect-own-networks (A-1356).
	Own []string
	// Eff is the effective config, which has the prefix a pool gave a LAN: a zone's access entry and
	// outgoing-address by interface name read it. Nil reads the config alone.
	Eff *schema.Effective
}

// ServiceCert and ServiceKey are where DoT's and DoH's certificate and key go, inside the chroot.
func (p Paths) ServiceCert() string { return p.Dir + "/tls/service.pem" }
func (p Paths) ServiceKey() string  { return p.Dir + "/tls/service.key" }

// DoHFile is the DoH forwarder's config, and DoHPID its pid file.
func (p Paths) DoHFile() string { return p.Dir + "/doh.json" }
func (p Paths) DoHPID() string  { return p.Dir + "/doh.pid" }

// dohConfig is the forwarder's config: loopback, each upstream with the addresses its host is
// reached at, and the CAs unbound's DoT upstream uses.
func dohConfig(get func(string) schema.Value, p Paths, caHash string) string {
	port := get("doh-forwarder-port").Int()
	c := doh.Config{Listen: []string{fmt.Sprintf("127.0.0.1:%d", port)}, Method: get("doh-upstream-method").Str(),
		Timeout: mustDuration(get("doh-upstream-timeout")).String(), CAFiles: []string{p.Bundle()}, CAHash: caHash,
		MaxQueries: int(get("doh-upstream-max-queries").Int()), Backoff: mustDuration(get("doh-upstream-backoff")).String()}
	addrs := dnss.DoHAddrs(get("doh-upstream-addresses").Items())
	for _, it := range get("doh-upstream").Items() {
		u := doh.Upstream{URL: it.Str()}
		if pu, err := url.Parse(it.Str()); err == nil {
			u.Addrs = addrs[pu.Hostname()]
		}
		c.Upstreams = append(c.Upstreams, u)
	}
	b, _ := json.Marshal(c)
	return string(b)
}

func mustDuration(v schema.Value) time.Duration {
	d, _ := schema.ParseDuration(v.Str())
	return d
}

// DynServer is one server a WAN client learned, from its dynamic row (A-480).
type DynServer struct {
	ID, Owner, Iface string
	Server           dnss.Server
	Exclusive        bool
}

// DynUse is a dynamic server and what became of it.
type DynUse struct {
	DynServer
	InUse  bool
	Reason string
}

// DynamicServers reads the dynamic rows WAN clients published. A row in config can't be there: the
// object is a view.
func DynamicServers(e *schema.Effective) []DynServer {
	if e == nil || e.Registry == nil || e.Registry.Object(dnss.DynamicServerPath) == nil {
		return nil
	}
	var out []DynServer
	for _, r := range e.Rows(dnss.DynamicServerPath) {
		if r.Owner == "" {
			continue
		}
		s, err := dnss.ParseServer(r.Get("address").Str())
		if err != nil {
			continue
		}
		out = append(out, DynServer{ID: r.ID, Owner: r.Owner, Iface: r.Get("interface").Str(), Server: s, Exclusive: r.Get("exclusive").Bool()})
	}
	slices.SortFunc(out, func(a, b DynServer) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// rootServers is the root forward's servers: configured ones first, then what WAN clients learned,
// unless use-dynamic-servers is off, or a client with use-peer-dns=exclusively is up, which leaves
// configured ones out. With use-tls, a learned server has no TLS name, so it's left out and says so.
func rootServers(get func(string) schema.Value, dyn []DynServer) ([]string, []DynUse) {
	useTLS := get("use-tls").Bool()
	exclusive := false
	for _, d := range dyn {
		exclusive = exclusive || d.Exclusive
	}
	var out []string
	seen := map[string]bool{}
	add := func(s string) bool {
		if seen[s] {
			return false
		}
		seen[s] = true
		out = append(out, s)
		return true
	}
	useDyn := get("use-dynamic-servers").Bool()
	if !exclusive || !useDyn {
		for _, it := range get("servers").Items() {
			add(serverAddr(it.Str(), useTLS))
		}
	}
	uses := make([]DynUse, 0, len(dyn))
	for _, d := range dyn {
		u := DynUse{DynServer: d}
		switch {
		case get("mode").Str() != "forward":
			u.Reason = "mode=recursive asks no forwarders"
		case !useDyn:
			u.Reason = "/ip/dns has use-dynamic-servers=no"
		case useTLS:
			u.Reason = "use-tls=yes, and a learned server has no TLS name to check"
		case !add(d.Server.String()):
			u.InUse, u.Reason = true, "also learned from another client or configured"
		default:
			u.InUse = true
		}
		uses = append(uses, u)
	}
	return out, uses
}

// unbound's built-in local zones, read from list_local_zones on 1.25.2 with an empty config. A
// forward for one of these, or for a zone under one, would never be asked, as the local zone answers
// first, so it's made transparent there.
var builtinZones = func() []string {
	out := []string{"localhost", "home.arpa", "service.arpa", "resolver.arpa", "test", "onion", "invalid",
		"0.in-addr.arpa", "10.in-addr.arpa", "127.in-addr.arpa", "254.169.in-addr.arpa", "2.0.192.in-addr.arpa",
		"100.51.198.in-addr.arpa", "113.0.203.in-addr.arpa", "255.255.255.255.in-addr.arpa",
		"0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
		"8.b.d.0.1.0.0.2.ip6.arpa", "d.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa"}
	for i := 64; i <= 127; i++ {
		out = append(out, fmt.Sprintf("%d.100.in-addr.arpa", i))
	}
	for i := 16; i <= 31; i++ {
		out = append(out, fmt.Sprintf("%d.%d.in-addr.arpa", i, 172))
	}
	return append(out, fmt.Sprintf("%d.%d.in-addr.arpa", 168, 192))
}()

// BuiltinCovering is the built-in local zone a name is, or is under, or "".
func BuiltinCovering(name string) string {
	for _, z := range builtinZones {
		if name == z || strings.HasSuffix(name, "."+z) {
			return z
		}
	}
	return ""
}

func yn(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func fqdn(n string) string {
	if n == "." {
		return "."
	}
	return n + "."
}

func seconds(v schema.Value) int64 {
	d, _ := schema.ParseDuration(v.Str())
	return int64(d / time.Second)
}

// quoteData puts a resource record in quotes for local-data: single quotes when it holds double ones.
func quoteData(rr string) string {
	if strings.Contains(rr, `"`) {
		return "'" + rr + "'"
	}
	return `"` + rr + `"`
}

// txtStrings splits text into 255-byte character strings.
func txtStrings(s string) string {
	var parts []string
	for len(s) > 255 {
		parts = append(parts, s[:255])
		s = s[255:]
	}
	parts = append(parts, s)
	for i, p := range parts {
		parts[i] = `"` + strings.ReplaceAll(strings.ReplaceAll(p, `\`, `\\`), `"`, `\"`) + `"`
	}
	return strings.Join(parts, " ")
}

// kernelAddrs reads an interface's addresses from the kernel, for a record's address-alias: the same
// addresses the firewall's alias of that interface holds (A-3733). A test replaces it.
var kernelAddrs = kaddr.Read

// StaticLines is one /ip/dns/static row in unbound's config, and the local zone it makes, if any.
//
// e is the effective config, which a record's address-alias reads its addresses from; nil reads none.
func StaticLines(r schema.Row, e *schema.Effective) (lines []string, zone string) {
	get := func(n string) schema.Value { return dnss.Get(&dnss.Static, r, n) }
	name := r.Get("name").Str()
	t := get("type").Str()
	ttl := seconds(get("ttl"))
	if lz, ok := dnss.BlockTypes[t]; ok {
		return []string{fmt.Sprintf("local-zone: %q %s", fqdn(name), lz)}, fqdn(name) + " " + lz
	}
	var rdata string
	var addrs []string
	switch t {
	case "A", "AAAA":
		rdata = get("address").Str()
		addrs = []string{rdata}
		if al := get("address-alias").Str(); t == "AAAA" && al != "" && rdata == "" {
			addrs = nil
			for _, a := range dnss.AliasAddrsLive(e, al, kernelAddrs) {
				addrs = append(addrs, a.String())
			}
			if len(addrs) == 0 {
				// The alias holds nothing yet (no prefix delegated): the record is dormant, and the
				// name is neither answered nor made a zone.
				return nil, ""
			}
		}
	case "CNAME":
		rdata = fqdn(get("cname").Str())
	case "PTR":
		rdata = fqdn(get("ptrdname").Str())
	case "NS":
		rdata = fqdn(get("ns").Str())
	case "TXT":
		rdata = txtStrings(get("text").Str())
	case "MX":
		rdata = fmt.Sprintf("%d %s", get("mx-preference").Int(), fqdn(get("mx-exchange").Str()))
	case "SRV":
		rdata = fmt.Sprintf("%d %d %d %s", get("srv-priority").Int(), get("srv-weight").Int(), get("srv-port").Int(), fqdn(get("srv-target").Str()))
	default:
		rdata = get("data").Str()
	}
	if get("match-subdomain").Bool() {
		lines = append(lines, fmt.Sprintf("local-zone: %q redirect", fqdn(name)))
		zone = fqdn(name) + " redirect"
	}
	if addrs == nil {
		addrs = []string{rdata}
	}
	for _, a := range addrs {
		if t == "A" || t == "AAAA" {
			rdata = a
		}
		lines = append(lines, "local-data: "+quoteData(fmt.Sprintf("%s %d IN %s %s", fqdn(name), ttl, t, rdata)))
		if get("add-ptr").Bool() {
			lines = append(lines, fmt.Sprintf("local-data-ptr: \"%s %d %s\"", a, ttl, fqdn(name)))
		}
	}
	return lines, zone
}

// Render is the whole config for a config, at a time: an insecure domain past its expiry is left out.
func Render(c *schema.Config, p Paths, now time.Time, in Inputs) Rendered {
	s := dnss.Settings(c)
	get := func(n string) schema.Value { return dnss.Get(&dnss.Resolver, s, n) }
	out := Rendered{Enabled: !get("disabled").Bool(), Lines: map[string][]string{}}
	root, uses := rootServers(get, in.Dyn)
	for _, a := range root {
		addr, _, _ := strings.Cut(strings.Split(a, "#")[0], "@")
		if !slices.Contains(out.Resolvers, addr) {
			out.Resolvers = append(out.Resolvers, addr)
		}
	}
	if len(get("doh-upstream").Items()) > 0 && get("mode").Str() == "forward" {
		// DoH upstream: the root goes to the forwarder on loopback alone (A-309).
		root = []string{fmt.Sprintf("127.0.0.1@%d", get("doh-forwarder-port").Int())}
		for i := range uses {
			uses[i].InUse, uses[i].Reason = false, "doh-upstream forwards the root to the DoH forwarder alone"
		}
		out.DoH = "pending"
	}
	out.Dynamic = uses
	// A box with no /ip/dns row is mode=forward with no servers, which a row can't be (E-DNS-1).
	// unbound waits for some, configured or learned by a WAN client, rather than recursing on its own.
	if get("mode").Str() == "forward" && len(root) == 0 {
		out.Enabled, out.Waiting = false, "mode=forward and no servers yet, configured or learned by a WAN client"
	}
	var b strings.Builder
	line := func(f string, a ...any) { fmt.Fprintf(&b, "\t"+f+"\n", a...) }
	// What only a start reads.
	var start strings.Builder
	sline := func(f string, a ...any) {
		fmt.Fprintf(&start, "\t"+f+"\n", a...)
	}
	sline("username: %q", p.User)
	// unbound is chrooted into its own directory (A-252): everything it reads is copied in.
	sline("chroot: %q", p.Dir)
	sline("directory: %q", p.Dir)
	sline("pidfile: %q", p.PID())
	sline("do-daemonize: yes")
	// An IPv6 address is tentative for a second or more after it is added, and a tentative address
	// cannot be bound: with freebind unbound starts on it and answers once it is usable.
	sline("ip-freebind: yes")
	sline("use-syslog: yes")
	sline("interface: 127.0.0.1")
	sline("interface: ::1")
	for _, it := range mainListen(c, in.Eff, get("listen-address").Items()) {
		sline("interface: %s", it.Str())
		out.noteListen(it.Str())
	}
	sline("port: %d", get("port").Int())
	// The transport and the size of the workers: unbound reads them at start.
	for _, o := range []string{"do-ip4", "do-ip6", "do-udp", "do-tcp"} {
		sline("%s: %s", o, yn(get(o).Bool()))
	}
	sline("num-threads: %d", get("num-threads").Int())
	sline("num-queries-per-thread: %d", get("max-concurrent-queries").Int())
	sline("outgoing-range: %d", get("outgoing-range").Int())
	for _, a := range outgoing(c, in.Eff, get("outgoing-address").Items()) {
		sline("outgoing-interface: %s", a)
	}
	// DoT and DoH to clients (A-309): more interfaces with their ports, and the service key, which
	// unbound reads only at start, so a new certificate restarts it.
	// Plain DNS goes on without them while the certificate isn't there yet, as on a fresh box whose
	// management certificate is still being made, and status says why.
	dot, doh := get("dot-server").Bool(), get("doh-server").Bool()
	if (dot || doh) && (in.Cert == "" || in.Key == "") {
		out.EncryptedWaiting = "service-certificate " + get("service-certificate").Str() + " has no certificate and key yet"
		dot, doh = false, false
	}
	if dot || doh {
		addrs := get("encrypted-listen-address").Items()
		if len(addrs) == 0 {
			addrs = get("listen-address").Items()
		}
		addrs = mainListen(c, in.Eff, addrs)
		names := []string{"127.0.0.1", "::1"}
		for _, it := range addrs {
			names = append(names, it.Str())
			out.noteListen(it.Str())
		}
		for _, n := range names {
			if dot {
				sline("interface: %s@%d", n, get("dot-port").Int())
			}
			if doh {
				sline("interface: %s@%d", n, get("doh-port").Int())
			}
		}
		if dot {
			sline("tls-port: %d", get("dot-port").Int())
		}
		if doh {
			sline("https-port: %d", get("doh-port").Int())
			sline("http-endpoint: %q", get("doh-endpoint").Str())
			sline("http-max-streams: %d", get("doh-max-streams").Int())
			sline("http-query-buffer-size: %d", get("doh-query-buffer-size").Int())
			sline("http-response-buffer-size: %d", get("doh-response-buffer-size").Int())
		}
		sline("tls-service-pem: %q", p.ServiceCert())
		sline("tls-service-key: %q", p.ServiceKey())
		out.ServiceCert, out.ServiceKey = in.Cert, in.Key
		sum := sha256.Sum256([]byte(in.Cert))
		// The leaf's own fingerprint, of its DER, as OpenSSL and the certificate's status give it.
		if blk, _ := pem.Decode([]byte(in.Cert)); blk != nil {
			fp := sha256.Sum256(blk.Bytes)
			out.ServiceFingerprint = hex.EncodeToString(fp[:])
		}

		// The certificate and the key's reference, so a renewal restarts unbound.
		sline("# service certificate %s key %s", hex.EncodeToString(sum[:8]), in.Key)
	}
	bundle := get("tls-cert-bundle").Str()
	if bundle == "system" {
		bundle = p.CertBundle
	}
	// Trusted rows join the bundle's copy in the chroot: unbound takes one file.
	var extra strings.Builder
	for _, it := range get("trusted-certs").Items() {
		if r, ok := c.Row("/system/certificate", it.Str()); ok && system.TrustedPEM(r) != "" {
			extra.WriteString(system.TrustedPEM(r))
		}
	}
	if extra.Len() > 0 {
		out.BundleExtra = extra.String()
		sum := sha256.Sum256([]byte(out.BundleExtra))
		sline("# trusted rows %s", hex.EncodeToString(sum[:8]))
	}
	if bundle != "" {
		out.Bundle = bundle
		sline("tls-cert-bundle: %q", p.Bundle())
		// Where it came from, so a new source restarts unbound, which reads it at start.
		sline("# bundle from %s", bundle)
	}
	out.StartKey = start.String()
	if out.DoH != "" {
		// The CAs are read when the forwarder starts, so what they are is in its config, and a change
		// restarts it.
		sum := sha256.Sum256([]byte(out.Bundle + "\n" + out.BundleExtra))
		out.DoH = dohConfig(get, p, hex.EncodeToString(sum[:8]))
	}
	b.WriteString("# Written by flintwalld from /ip/dns. A change here is drift, and is put back.\nserver:\n")
	b.WriteString(start.String())
	line("verbosity: %d", get("verbosity").Int())
	line("log-replies: %s", yn(get("log-replies").Bool()))
	line("log-local-actions: %s", yn(get("log-local-actions").Bool()))
	line("access-control: 127.0.0.0/8 allow")
	line("access-control: ::1/128 allow")
	// A resolver view's zone is its own unbound's (A-716): refused here, whatever an entry says.
	zp := func(zone string) []string {
		if in.Eff != nil {
			return dnss.ZonePrefixesEff(in.Eff, zone)
		}
		return dnss.ZonePrefixes(c, zone)
	}
	viewPfx := viewPrefixes(c, zp)
	for _, r := range enabled(c.Rows(dnss.AccessPath)) {
		act := strings.ReplaceAll(r.Get("action").Str(), "-", "_")
		for _, pfx := range dnss.ExpandAccessWith(zp, c, r) {
			if slices.Contains(viewPfx, pfx) {
				continue
			}
			line("access-control: %s %s", pfx, act)
		}
	}
	for _, pfx := range viewPfx {
		line("access-control: %s refuse", pfx)
	}
	// Blocklists (A-310): RPZ needs the respip module ahead of the others.
	rpz, allowZone, feedZones := renderBlocklists(c, get, p, in.Feeds)
	out.AllowZone, out.FeedZones = allowZone, feedZones
	respip := ""
	if rpz != "" {
		respip = "respip "
	}
	// dns64 comes ahead of the validator, after respip (unbound.conf(5)).
	if p64 := get("dns64-prefix").Str(); p64 != "" {
		respip += "dns64 "
		line("dns64-prefix: %s", p64)
	}
	// The module list is read only as unbound starts: fast_reload keeps the modules it has, measured
	// with dns64 added and taken out, so a different list is a restart, which the start text says.
	mods := respip + "iterator"
	if get("dnssec").Bool() {
		mods = respip + "validator iterator"
	}
	out.StartKey += "\t# modules " + mods + "\n"
	if get("dnssec").Bool() {
		line("module-config: \"%svalidator iterator\"", respip)
		line("auto-trust-anchor-file: %q", p.Anchor())
		for _, it := range get("trust-anchors").Items() {
			line("trust-anchor: %q", it.Str())
		}
	} else {
		line("module-config: \"%siterator\"", respip)
	}
	for _, it := range get("dnssec-insecure-domains").Items() {
		in, err := dnss.ParseInsecure(it.Str())
		if err != nil || !in.Until.IsZero() && !now.Before(in.Until) {
			continue
		}
		out.Insecure = append(out.Insecure, in)
		line("domain-insecure: %q", fqdn(in.Domain))
	}
	line("ede: %s", yn(get("ede").Bool()))
	line("key-cache-size: %d", get("key-cache-size").Int())
	line("neg-cache-size: %d", get("neg-cache-size").Int())
	line("prefetch-key: %s", yn(get("prefetch-key").Bool()))
	line("serve-expired-ttl: %d", seconds(get("serve-expired-ttl")))
	line("qname-minimisation-strict: %s", yn(get("qname-minimisation-strict").Bool()))
	line("msg-cache-size: %d", get("cache-size").Int())
	line("rrset-cache-size: %d", get("rrset-cache-size").Int())
	line("cache-min-ttl: %d", seconds(get("cache-min-ttl")))
	line("cache-max-ttl: %d", seconds(get("cache-max-ttl")))
	line("cache-max-negative-ttl: %d", seconds(get("cache-max-negative-ttl")))
	line("prefetch: %s", yn(get("prefetch").Bool()))
	line("serve-expired: %s", yn(get("serve-expired").Bool()))
	ms, _ := schema.ParseDuration(get("serve-expired-client-timeout").Str())
	line("serve-expired-client-timeout: %d", ms.Milliseconds())
	line("minimal-responses: %s", yn(get("minimal-responses").Bool()))
	line("qname-minimisation: %s", yn(get("qname-minimisation").Bool()))
	for _, h := range []string{"harden-glue", "harden-dnssec-stripped", "harden-below-nxdomain", "harden-referral-path", "harden-algo-downgrade",
		"use-caps-for-id", "aggressive-nsec", "deny-any"} {
		line("%s: %s", h, yn(get(h).Bool()))
	}
	line("unwanted-reply-threshold: %d", get("unwanted-reply-threshold").Int())
	line("ratelimit: %d", get("ratelimit").Int())
	line("ip-ratelimit: %d", get("ip-ratelimit").Int())
	line("ratelimit-size: %d", get("ratelimit-size").Int())
	line("ip-ratelimit-size: %d", get("ip-ratelimit-size").Int())
	line("ip-ratelimit-factor: %d", get("ip-ratelimit-factor").Int())
	for _, o := range []string{"ratelimit-for-domain", "ratelimit-below-domain"} {
		for _, it := range get(o).Items() {
			name, qps, _ := strings.Cut(it.Str(), " ")
			line("%s: %q %s", o, fqdn(name), qps)
		}
	}
	line("edns-buffer-size: %d", get("edns-buffer-size").Int())
	line("max-udp-size: %d", get("max-udp-packet-size").Int())
	line("hide-identity: %s", yn(get("hide-identity").Bool()))
	line("hide-version: %s", yn(get("hide-version").Bool()))
	line("log-queries: %s", yn(get("log-queries").Bool()))
	line("log-servfail: %s", yn(get("log-servfail").Bool()))
	line("extended-statistics: %s", yn(get("extended-statistics").Bool()))
	line("tcp-upstream: %s", yn(get("tcp-upstream").Bool()))
	allowed := renderRebind(get, line, in.Own, NAT64Prefixes(in.Eff, get("dns64-prefix").Str()))
	if out.DoH != "" {
		// unbound refuses to ask a forwarder on loopback unless told it may.
		line("do-not-query-localhost: no")
	}
	// Static records: zones first, so a record's zone is the one meant, then the data.
	statics := enabled(c.Rows(dnss.StaticPath))
	slices.SortStableFunc(statics, func(a, b schema.Row) int { return strings.Compare(a.ID, b.ID) })
	var zoneLines, dataLines []string
	for _, r := range statics {
		lines, zone := StaticLines(r, in.Eff)
		out.Lines[r.ID] = lines
		if zone != "" {
			out.Zones = append(out.Zones, zone)
		}
		for _, l := range lines {
			if strings.HasPrefix(l, "local-zone:") {
				zoneLines = append(zoneLines, l)
			} else {
				dataLines = append(dataLines, l)
			}
		}
	}
	// Forwards: one under a built-in local zone needs that zone out of its way.
	type fwd struct {
		zone string
		row  schema.Row
	}
	var fwds []fwd
	for _, r := range enabled(c.Rows(dnss.ForwardPath)) {
		z, err := dnss.EffectiveZone(r.Get("zone").Str())
		if err != nil {
			continue
		}
		fwds = append(fwds, fwd{z, r})
	}
	slices.SortFunc(fwds, func(a, b fwd) int { return strings.Compare(a.zone, b.zone) })
	ulaForwarded := false
	for _, f := range fwds {
		if bz := BuiltinCovering(f.zone); bz != "" {
			if bz == f.zone {
				zoneLines = append(zoneLines, fmt.Sprintf("local-zone: %q nodefault", fqdn(f.zone)))
				out.Declared = append(out.Declared, fqdn(f.zone)+" nodefault")
			} else {
				zoneLines = append(zoneLines, fmt.Sprintf("local-zone: %q transparent", fqdn(f.zone)))
				out.Declared = append(out.Declared, fqdn(f.zone)+" transparent")
			}
		}
		ulaForwarded = ulaForwarded || overlaps(strings.TrimSuffix(f.zone, "."), ulaFC)
		if !dnss.Get(&dnss.Forward, f.row, "dnssec").Bool() {
			line("domain-insecure: %q", fqdn(f.zone))
		}
		if dnss.Get(&dnss.Forward, f.row, "allow-private").Bool() && get("rebind-protection").Bool() && !slices.Contains(allowed, fqdn(f.zone)) {
			line("private-domain: %q", fqdn(f.zone))
		}
	}
	// ULA's fc00::/8 is private, as fd00::/8 is, and unbound has no zone of its own for it, so
	// its PTRs are answered here too unless a forward is for it (A-530).
	if !ulaForwarded {
		zoneLines = append(zoneLines, fmt.Sprintf("local-zone: %q static", ulaFC+"."))
		out.Zones = append(out.Zones, ulaFC+". static")
	}
	for _, l := range append(zoneLines, dataLines...) {
		line("%s", l)
	}
	// The unsupported escape hatch: the text goes in as written, at the end of server:.
	if t := get("custom-server").Str(); strings.TrimSpace(t) != "" {
		b.WriteString("\t# custom-server, unsupported\n")
		for _, l := range strings.Split(strings.TrimRight(t, "\n"), "\n") {
			line("%s", l)
		}
	}
	b.WriteString("remote-control:\n")
	line("control-enable: yes")
	line("control-interface: %q", p.Control())
	line("control-use-cert: no")
	if get("mode").Str() == "forward" && len(root) > 0 {
		b.WriteString("forward-zone:\n")
		line("name: \".\"")
		for _, a := range root {
			line("forward-addr: %s", a)
		}
		line("forward-tls-upstream: %s", yn(get("use-tls").Bool()))
		out.Forwards = append(out.Forwards, ".")
	}
	for _, f := range fwds {
		g := func(n string) schema.Value { return dnss.Get(&dnss.Forward, f.row, n) }
		b.WriteString("forward-zone:\n")
		line("name: %q", fqdn(f.zone))
		for _, it := range g("servers").Items() {
			line("forward-addr: %s", serverAddr(it.Str(), g("use-tls").Bool()))
		}
		line("forward-tls-upstream: %s", yn(g("use-tls").Bool()))
		line("forward-tcp-upstream: %s", yn(g("use-tcp").Bool()))
		line("forward-first: %s", yn(g("forward-first").Bool()))
		line("forward-no-cache: %s", yn(g("no-cache").Bool()))
		out.Forwards = append(out.Forwards, fqdn(f.zone))
	}
	b.WriteString(rpz)
	b.WriteString(includeLine(p.LeaseFile()))
	if t := get("custom-toplevel").Str(); strings.TrimSpace(t) != "" {
		b.WriteString("# custom-toplevel, unsupported\n" + strings.TrimRight(strings.ReplaceAll(t, "\r", ""), "\n") + "\n")
	}
	out.Text = b.String()
	return out
}

// serverAddr is a server as forward-addr takes it. With TLS and no port, it's 853.
func serverAddr(in string, tls bool) string {
	s, err := dnss.ParseServer(in)
	if err != nil {
		return in
	}
	if tls && s.Port == 0 {
		s.Port = 853
	}
	return s.String()
}

// outgoing is outgoing-address as addresses: an interface's are those /ip/address gives it.
func outgoing(c *schema.Config, e *schema.Effective, items []schema.Value) []string {
	var out []string
	for _, it := range items {
		if a, err := netip.ParseAddr(it.Str()); err == nil {
			out = append(out, a.String())
			continue
		}
		for _, a := range ifAddrs(c, e, it.Str()) {
			out = append(out, a.String())
		}
	}
	return out
}

func enabled(rows []schema.Row) []schema.Row {
	return slices.DeleteFunc(slices.Clone(rows), func(r schema.Row) bool { return r.Get("disabled").Bool() })
}

// itoa is for status.
func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// mainListen is what of listen-address the main unbound keeps: an interface a resolver view's zone
// has, or an address on one, is the view's to listen on (A-716).
func mainListen(c *schema.Config, e *schema.Effective, items []schema.Value) []schema.Value {
	views := dnss.ViewInterfaces(c)
	if len(views) == 0 {
		return items
	}
	var out []schema.Value
	for _, it := range items {
		s := it.Str()
		ifname, _, _ := strings.Cut(s, "@")
		if _, ok := views[ifname]; ok {
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil && viewAddr(c, e, views, a) {
			continue
		}
		out = append(out, it)
	}
	return out
}

// viewAddr says an address is one /ip/address puts on a view's interface. With the effective config
// it asks what the view itself asks (an address an addon published, a pool's piece); without one,
// the config's own rows.
func viewAddr(c *schema.Config, e *schema.Effective, views map[string]string, a netip.Addr) bool {
	if e != nil {
		for ifname := range views {
			for _, p := range liveaddr.Prefixes(e, ifname) {
				if p.Addr() == a {
					return true
				}
			}
		}
		return false
	}
	for _, r := range enabled(ipfam.Addresses(c)) {
		if _, ok := views[r.Get("interface").Str()]; !ok {
			continue
		}
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && p.Addr() == a {
			return true
		}
	}
	return false
}

// viewPrefixes are the prefixes of every enabled view's zone.
func viewPrefixes(c *schema.Config, zp func(string) []string) []string {
	var out []string
	for _, v := range dnss.Views(c) {
		for _, p := range zp(v.Get("zone").Str()) {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// OwnPrefixes are the networks of the box's enabled /ip/address rows, as the effective config has
// them, so an address a DHCP or PPP client or a pool gave counts once it is bound (A-1356). A row
// taken from a pool that has no piece yet is only a host part and is left out. Sorted, masked, once each.
func OwnPrefixes(e *schema.Effective) []string {
	if e == nil || e.Registry == nil || e.Registry.Object(ipcfg.Address.Path) == nil {
		return nil
	}
	var out []string
	for _, r := range ipfam.EffAddresses(e) {
		if !r.Enabled() {
			continue
		}
		if r.Get("from-pool").Str() != "" {
			if _, prov := r.Lookup("address"); !strings.HasPrefix(string(prov), "dynamic:") {
				continue
			}
		}
		if s, ok := dnss.OwnPrefix(r.Get("address").Str()); ok && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

// renderRebind writes DNS rebinding protection: private-address for each prefix an upstream's
// answer is stripped of, and private-domain for each exception. The exceptions are returned, as
// fully qualified names, so a forward's own is not written a second time. With the protection off it
// writes nothing and returns none.
func renderRebind(get func(string) schema.Value, line func(string, ...any), own []string, nat64 []string) []string {
	if !get("rebind-protection").Bool() {
		return nil
	}
	var seen []string
	// With a NAT64 prefix (dns64-prefix, or one /ipv6/nd advertises) the network has a gateway, and an
	// address under that prefix is a way to the IPv4 address it holds: each IPv4 prefix stripped is
	// stripped under every such prefix too. unbound's own synthesised answers are
	// made after this list is applied.
	add := func(p string) {
		if slices.Contains(seen, p) {
			return
		}
		seen = append(seen, p)
		line("private-address: %s", p)
		for _, n := range nat64 {
			if m, ok := nat64Mapped(n, p); ok {
				line("private-address: %s", m)
			}
		}
	}
	for _, p := range dnss.RebindPrivate {
		add(p)
	}
	for _, it := range get("rebind-extra-prefixes").Items() {
		add(it.Str())
	}
	if get("rebind-protect-own-networks").Bool() {
		for _, p := range own {
			add(p)
		}
	}
	var allowed []string
	for _, it := range get("rebind-allow-domains").Items() {
		if d := fqdn(it.Str()); !slices.Contains(allowed, d) {
			allowed = append(allowed, d)
			line("private-domain: %q", d)
		}
	}
	return allowed
}

// ifAddrs are the addresses of an interface's enabled /ip/address rows: from the effective config when
// there is one, where a pool's row counts once it has a piece, and from the config alone otherwise,
// where a pool's row is only a host part and is left out.
func ifAddrs(c *schema.Config, e *schema.Effective, ifname string) []netip.Addr {
	var out []netip.Addr
	add := func(s string) {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Addr())
		}
	}
	if e != nil && e.Registry != nil && e.Registry.Object(ipcfg.Address.Path) != nil {
		for _, r := range ipfam.EffAddresses(e) {
			if !r.Enabled() || r.Get("interface").Str() != ifname {
				continue
			}
			if r.Get("from-pool").Str() != "" {
				if _, prov := r.Lookup("address"); !strings.HasPrefix(string(prov), "dynamic:") {
					continue
				}
			}
			add(r.Get("address").Str())
		}
		return out
	}
	for _, r := range ipfam.Addresses(c) {
		if r.Get("interface").Str() != ifname || r.Get("disabled").Bool() || r.Get("from-pool").Str() != "" {
			continue
		}
		add(r.Get("address").Str())
	}
	return out
}

// NAT64Prefixes are the NAT64 prefixes the box knows of: dns64-prefix, and the pref64 of each enabled
// /ipv6/nd row of the effective config. Each once, in the order found.
func NAT64Prefixes(e *schema.Effective, dns64 string) []string {
	var out []string
	add := func(s string) {
		if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is6() && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	add(dns64)
	if e != nil && e.Registry != nil && e.Registry.Object(nd.NDPath) != nil {
		for _, r := range e.Rows(nd.NDPath) {
			if r.Enabled() {
				add(r.Get("pref64").Str())
			}
		}
	}
	return out
}

// nat64Mapped is an IPv4 prefix as it is written under a NAT64 prefix of /32, /40, /48, /56, /64 or /96
// (RFC 6052 2.2): the IPv4 address's bits follow the prefix, skipping bits 64 to 71, which are zero.
// A /8 under a /96 is a /104. It reports false for no NAT64 prefix, another length, or an IPv6 prefix.
func nat64Mapped(nat64, v4 string) (string, bool) {
	if nat64 == "" {
		return "", false
	}
	n, err := netip.ParsePrefix(nat64)
	p, err2 := netip.ParsePrefix(v4)
	if err != nil || err2 != nil || !n.Addr().Is6() || !p.Addr().Is4() {
		return "", false
	}
	switch n.Bits() {
	case 32, 40, 48, 56, 64, 96:
	default:
		return "", false
	}
	a := n.Masked().Addr().As16()
	b := p.Addr().As4()
	pos := n.Bits() // the bit the next IPv4 bit goes to
	last := n.Bits()
	for i := 0; i < p.Bits(); i++ {
		if pos == 64 {
			pos = 72
		}
		if b[i/8]>>(7-i%8)&1 == 1 {
			a[pos/8] |= 1 << (7 - pos%8)
		}
		pos++
		last = pos
	}
	return netip.PrefixFrom(netip.AddrFrom16(a), last).String(), true
}

// noteListen records a literal listen address, once.
func (r *Rendered) noteListen(s string) {
	if a, err := netip.ParseAddr(s); err == nil && !a.IsLoopback() && !a.IsUnspecified() && !slices.Contains(r.Listen, s) {
		r.Listen = append(r.Listen, s)
	}
}

// staticReason says why a record that should answer does not, for the cases a status reader cannot see
// from the row: an AAAA record that follows an alias answers nothing while the alias is missing,
// disabled, or holds no address, and the name is then asked upstream. Empty when the record is
// answering, or is off for a reason the row itself shows.
func staticReason(r schema.Row, e *schema.Effective, effective bool) string {
	if effective {
		return ""
	}
	if r.Get("disabled").Bool() {
		return "the record is disabled"
	}
	al := dnss.Get(&dnss.Static, r, "address-alias").Str()
	if r.Get("type").Str() != "AAAA" || al == "" || dnss.Get(&dnss.Static, r, "address").Str() != "" {
		return ""
	}
	ar, ok := dnss.AliasRow(e.Config, al)
	switch {
	case !ok:
		return "no alias named " + al + " exists, so the record has no address and the name is asked upstream"
	case ar.Get("disabled").Bool():
		return "the alias " + al + " is disabled, so the record has no address and the name is asked upstream"
	case len(dnss.AliasAddrsLive(e, al, kernelAddrs)) == 0:
		return "the alias " + al + " holds no address on " + ar.Get("interface").Str() + " yet (no prefix delegated, or no router advertisement received), so the record is dormant and the name is asked upstream"
	}
	return ""
}
