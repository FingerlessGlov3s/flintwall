package dns

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon/dhcpd"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
	dnss "flintwall.org/flintwall/internal/schema/dns"
	"flintwall.org/flintwall/internal/schema/ipcfg"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/nd"
)

// Names from leases (A-421, A-305). The registrar is a function of the effective config, the lease
// table, the neighbour table and the time, so every pass starts from what is true now and a lost
// event or a restart changes nothing. Its output is the include file of unbound's config that holds
// the lease zones and records, which fast_reload re-reads.

// Neigh is one neighbour table entry, for the registrar.
type Neigh struct {
	Addr  netip.Addr
	MAC   string
	State int
	// Iface is the interface the entry is on, and ConfirmedAgo how long ago the kernel last
	// confirmed the neighbour reachable.
	Iface        string
	ConfirmedAgo time.Duration
}

// Kernel neighbour states.
const (
	nudIncomplete = 0x01
	nudReachable  = 0x02
	nudStale      = 0x04
	nudDelay      = 0x08
	nudProbe      = 0x10
	nudFailed     = 0x20
	nudPermanent  = 0x80
)

// inUse is A-532: an address counts as in use while the kernel shows it REACHABLE (or set by
// hand), or has confirmed it within the hold. A stale entry the kernel keeps because its table is
// small doesn't.
func inUse(n Neigh, hold time.Duration) bool {
	switch {
	case n.State&(nudReachable|nudPermanent) != 0:
		return true
	case n.State&(nudStale|nudDelay|nudProbe) != 0:
		return n.ConfirmedAgo <= hold
	}
	return false
}

const neighbourTTL = 300

// LeaseName is the outcome for one lease.
type LeaseName struct {
	Name, State string
	// Who is the binding it was decided for (leaseWho), so a state is never shown for a later
	// binding of the same address before the registrar has seen it.
	Who string
}

// leaseWho names one binding: the client and when it was first bound. A new client at an address,
// or the same client binding it again after its lease ended, is another binding.
func leaseWho(l dhcpd.Lease) string {
	return fmt.Sprintf("%s|%s|%s|%d|%d", strings.ToLower(l.MAC), strings.ToLower(l.ClientID), strings.ToLower(l.DUID), l.IAID, l.Start.UnixNano())
}

// NameState is what the registrar decided, for status and alarms.
type NameState struct {
	// Leases is by lease key (family/address).
	Leases map[string]LeaseName
	// PerNet is each network's names and conflicts, by its address.
	PerNet map[string][2]int
	// Shadows is, by static record id, the lease names it hides or refuses.
	Shadows map[string][]string
	// Conflicts is each conflict, fqdn first, for the log.
	Conflicts []string
	// ConflictNets is the same, by the network (or DHCPv6 server) it is on, for the alarm: one alarm for
	// each network, whatever names its hosts chose.
	ConflictNets map[string][]string
	// Unverified is each DHCPv6 lease or registration refused its host's name because its
	// link-layer source isn't the host's MAC, or isn't known (A-531), for the log.
	Unverified []string
}

// LeaseFile is the registrar's output.
type LeaseFile struct {
	Text  string
	State NameState
}

// Registrar's inputs.
type nameInputs struct {
	E      *schema.Effective
	Leases []dhcpd.Lease
	Neigh  []Neigh
	Track  *neighTracker
	// Forget lets the pass drop addresses gone from the table for longer than the hold. Only the
	// registrar's own pass does, with the running config: a commit's preview reads the table but
	// never changes what is remembered with a hold it may not apply.
	Forget bool
	// Sources remembers the link-layer source of each DHCPv6 lease and registration (A-531).
	Sources *sourceTracker
	Now     time.Time
	// Skip are zone names the main config already declares.
	Skip map[string]bool
}

// SanitizeLabel makes a lease name from what a client sent, by the rules in the catalogue's
// "Hostname selection and sanitising", and says why not when it can't.
func SanitizeLabel(raw, identity string) (string, bool) {
	s := raw
	if i := strings.IndexByte(s, '.'); i >= 0 {
		s = s[:i]
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r + 32)
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := b.String()
	for strings.Contains(out, "--") {
		out = strings.ReplaceAll(out, "--", "-")
	}
	out = strings.Trim(out, "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	if out == "" {
		return "", false
	}
	digits := true
	for _, r := range out {
		if r < '0' || r > '9' {
			digits = false
		}
	}
	if digits {
		return "", false
	}
	switch out {
	case "localhost", "wpad", "isatap", strings.ToLower(identity):
		return "", false
	}
	return out, true
}

type claim struct {
	l      dhcpd.Lease
	fqdn   string
	static bool
	keys   []string
	label  string
	domain string
	ttl    int64
	ptr    bool
	net    string // the network's address, for status
}

// hostKeys are what ties one host's leases together across families: its MAC, and the MAC a
// DUID-LLT or DUID-LL carries.
func hostKeys(mac, duid, clientID string) []string {
	var out []string
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			out = append(out, s)
		}
	}
	add(mac)
	add(macOfDUID(duid))
	if duid != "" {
		add("duid:" + duid)
	}
	if clientID != "" && !strings.HasPrefix(strings.ToLower(clientID), "01:") {
		add("cid:" + clientID)
	}
	return out
}

func macOfDUID(duid string) string {
	d := strings.ReplaceAll(strings.ToLower(duid), ":", "")
	var raw []byte
	for i := 0; i+1 < len(d); i += 2 {
		var v byte
		if _, err := fmt.Sscanf(d[i:i+2], "%02x", &v); err != nil {
			return ""
		}
		raw = append(raw, v)
	}
	if len(raw) >= 14 && raw[0] == 0 && raw[1] == 1 && raw[2] == 0 && raw[3] == 1 {
		return colonMAC(raw[8:14])
	}
	if len(raw) >= 10 && raw[0] == 0 && raw[1] == 3 && raw[2] == 0 && raw[3] == 1 {
		return colonMAC(raw[4:10])
	}
	return ""
}

func colonMAC(b []byte) string {
	parts := make([]string, len(b))
	for i, x := range b {
		parts[i] = fmt.Sprintf("%02x", x)
	}
	return strings.Join(parts, ":")
}

func intersects(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

func anyKey(m map[string]bool, keys []string) bool {
	for _, k := range keys {
		if m[k] {
			return true
		}
	}
	return false
}

// netInfo is a DHCPv4 network as the registrar sees it.
type netInfo struct {
	prefix                  netip.Prefix
	domain, register, ztype string
	ptr                     bool
	ttlMax                  time.Duration
	ignoreClient, generate  bool
	self                    bool
	selfAddr                netip.Addr
	id                      string
}

func readNets(e *schema.Effective) []netInfo {
	var out []netInfo
	for _, r := range e.Rows(dhcpsrv.NetworkPath) {
		if !r.Enabled() {
			continue
		}
		p, err := netip.ParsePrefix(r.Get("address").Str())
		if err != nil {
			continue
		}
		n := netInfo{prefix: p.Masked(), domain: strings.ToLower(strings.TrimSuffix(r.Get("domain").Str(), ".")), register: r.Get("dns-register").Str(),
			ztype: r.Get("dns-zone-type").Str(), ptr: r.Get("dns-ptr").Bool(), ignoreClient: r.Get("ignore-client-names").Bool(),
			generate: r.Get("generate-names").Bool(), self: r.Get("register-self").Bool(), id: p.Masked().String()}
		if v := r.Get("dns-ttl-max"); v.Str() != "" && v.Str() != "unlimited" {
			n.ttlMax = mustDuration(v)
		}
		for _, a := range ipfam.EffAddresses(e) {
			if !a.Enabled() {
				continue
			}
			if ap, err := netip.ParsePrefix(a.Get("address").Str()); err == nil && n.prefix.Contains(ap.Addr()) && ap.Addr().Is4() {
				n.selfAddr = ap.Addr()
				// A network with no domain of its own takes its interface's (A-535).
				if n.domain == "" {
					n.domain = ipcfg.InterfaceDomain(e, a.Get("interface").Str(), 4)
				}
				break
			}
		}
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

func netFor(nets []netInfo, a netip.Addr) (netInfo, bool) {
	best, ok := netInfo{}, false
	for _, n := range nets {
		if n.prefix.Contains(a) && (!ok || n.prefix.Bits() > best.prefix.Bits()) {
			best, ok = n, true
		}
	}
	return best, ok
}

func ttlFor(l dhcpd.Lease, max time.Duration) int64 {
	ttl := l.Valid
	if ttl <= 0 || ttl >= 0xffffffff {
		ttl = 86400
	}
	if max > 0 && ttl > int64(max/time.Second) {
		ttl = int64(max / time.Second)
	}
	return ttl
}

// staticRow is a static lease row, with the identity that ties it to a host.
type staticRow struct {
	r      schema.EffRow
	family int
	keys   []string
}

func readStatics(e *schema.Effective) []staticRow {
	var out []staticRow
	for _, p := range []string{dhcpsrv.LeasePath, dhcpsrv.Lease6Path} {
		for _, r := range e.Rows(p) {
			if !r.Enabled() {
				continue
			}
			fam := 4
			if p == dhcpsrv.Lease6Path {
				fam = 6
			}
			out = append(out, staticRow{r: r, family: fam, keys: hostKeys(r.Get("mac-address").Str(), r.Get("duid").Str(), r.Get("client-id").Str())})
		}
	}
	return out
}

func (s staticRow) matches(l dhcpd.Lease) bool {
	r := s.r
	if r.Get("server").Str() != l.Server || s.family != l.Family {
		return false
	}
	switch {
	case l.Family == 4 && r.Get("mac-address").Str() != "" && r.Get("mac-address").Str() == l.MAC,
		l.Family == 4 && r.Get("client-id").Str() != "" && r.Get("client-id").Str() == l.ClientID,
		l.Family == 4 && r.Get("agent-circuit-id").Str() != "" && dhcpsrv.LeaseAgentIDMatches(r.Get("agent-circuit-id").Str(), l.CircuitID),
		l.Family == 6 && r.Get("duid").Str() != "" && r.Get("duid").Str() == l.DUID,
		l.Family == 6 && r.Get("mac-address").Str() != "" && r.Get("mac-address").Str() == l.MAC:
		return true
	}
	return false
}

// staticRec is an /ip/dns/static record, for conflicts.
type staticRec struct {
	id, name, typ string
	addr          netip.Addr
	addPTR        bool
}

func readStaticRecs(e *schema.Effective) []staticRec {
	var out []staticRec
	for _, r := range e.Rows(dnss.StaticPath) {
		if !r.Enabled() {
			continue
		}
		g := func(n string) schema.Value { return r.Get(n) }
		sr := staticRec{id: r.ID, name: strings.ToLower(strings.TrimSuffix(g("name").Str(), ".")), typ: g("type").Str(), addPTR: g("add-ptr").Bool()}
		if al := g("address-alias").Str(); al != "" && g("type").Str() == "AAAA" {
			// One record for each address the alias holds now.
			for _, a := range dnss.AliasAddrsLive(e, al, kernelAddrs) {
				sr.addr = a
				out = append(out, sr)
			}
			continue
		}
		if a, err := netip.ParseAddr(g("address").Str()); err == nil {
			sr.addr = a
		}
		out = append(out, sr)
	}
	return out
}

func reverseName(a netip.Addr) string {
	if a.Is4() {
		b := a.As4()
		return strconv.Itoa(int(b[3])) + "." + strconv.Itoa(int(b[2])) + "." + strconv.Itoa(int(b[1])) + "." + strconv.Itoa(int(b[0])) + ".in-addr.arpa"
	}
	b := a.As16()
	var parts []string
	for i := 15; i >= 0; i-- {
		parts = append(parts, fmt.Sprintf("%x", b[i]&0xf), fmt.Sprintf("%x", b[i]>>4))
	}
	return strings.Join(parts, ".") + ".ip6.arpa"
}

// reverseZones are the zones a prefix's PTRs go in, on octet boundaries (a /24 or longer: its /24;
// /17 to /23: each /24; a /16 or shorter: each /16, up to 256).
func reverseZones(p netip.Prefix) []string {
	if !p.Addr().Is4() {
		return nil
	}
	b := p.Masked().Addr().As4()
	var out []string
	switch {
	case p.Bits() >= 24:
		out = append(out, fmt.Sprintf("%d.%d.%d.in-addr.arpa", b[2], b[1], b[0]))
	case p.Bits() > 16:
		n := 1 << (24 - p.Bits())
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf("%d.%d.%d.in-addr.arpa", int(b[2])+i, b[1], b[0]))
		}
	default:
		n := 1 << (16 - p.Bits())
		if n > 256 {
			n = 256
		}
		for i := 0; i < n; i++ {
			// A prefix shorter than /16 spans /16s by the second octet.
			second := int(b[1]) + i
			first := int(b[0])
			if second > 255 {
				first, second = first+second/256, second%256
			}
			out = append(out, fmt.Sprintf("%d.%d.in-addr.arpa", second, first))
		}
	}
	return out
}

func reverse64Zone(a netip.Addr) string {
	r := reverseName(a)
	// 32 nibbles, each with a dot: drop the first 16 for the /64.
	parts := strings.Split(strings.TrimSuffix(r, ".ip6.arpa"), ".")
	return strings.Join(parts[16:], ".") + ".ip6.arpa"
}

// PrivateReverse is whether a reverse zone is in private or reserved space: one of unbound's own
// local zones (RFC 1918, RFC 6598, ULA's fd00::/8, link-local, the documentation ranges), or under
// one, or fc00::/8, the rest of ULA, which unbound has no zone for and the config adds (A-530).
func PrivateReverse(z string) bool {
	z = strings.TrimSuffix(z, ".")
	return BuiltinCovering(z) != "" || z == ulaFC || strings.HasSuffix(z, "."+ulaFC)
}

const ulaFC = "c.f.ip6.arpa"

// overlaps is whether one zone is the other or under it, either way.
func overlaps(a, b string) bool {
	return a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a)
}

func reverseZoneType(z string, fwd []string) string {
	if !PrivateReverse(z) {
		return "transparent"
	}
	for _, f := range fwd {
		if overlaps(z, f) {
			return "transparent"
		}
	}
	return "static"
}

func globalV6(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.IsGlobalUnicast() && !a.IsLinkLocalUnicast() && !a.IsLoopback() && !a.IsMulticast()
}

// compute makes the zones, the records and the states.
func compute(in nameInputs) LeaseFile {
	e := in.E
	st := NameState{Leases: map[string]LeaseName{}, PerNet: map[string][2]int{}, Shadows: map[string][]string{}}
	identity := "flintwall"
	if r := e.Rows("/system/identity"); len(r) > 0 {
		identity = r[0].Get("name").Str()
	}
	nets := readNets(e)
	statics := readStatics(e)
	sidx := buildStaticIdx(statics)
	recs := readStaticRecs(e)
	srv6 := map[string]string{}
	// A server with address-registration off takes no registration into DNS. Kea itself still answers
	// one, so the setting is kept true here.
	noReg := map[string]bool{}
	// Each DHCPv6 server's dns-register (A-533): none, static-only or all.
	srvReg := map[string]string{}
	for _, r := range e.Rows(dhcpsrv.Server6Path) {
		if !r.Enabled() {
			continue
		}
		srvReg[r.Get("name").Str()] = r.Get("dns-register").Str()
		if !r.Get("address-registration").Bool() {
			noReg[r.Get("name").Str()] = true
		}
		if items := r.Get("domain-search").Items(); len(items) > 0 {
			srv6[r.Get("name").Str()] = strings.ToLower(strings.TrimSuffix(items[0].Str(), "."))
		} else if d := ipcfg.InterfaceDomain(e, r.Get("interface").Str(), 6); d != "" {
			// The interface's domain, which the server's search list takes (A-535).
			srv6[r.Get("name").Str()] = d
		}
	}
	staticNames := map[string][]staticRec{}
	for _, sr := range recs {
		staticNames[sr.name] = append(staticNames[sr.name], sr)
	}
	staticPTR := map[string]bool{}
	for _, sr := range recs {
		if sr.typ == "PTR" {
			staticPTR[sr.name] = true
		}
		if sr.addPTR && sr.addr.IsValid() {
			staticPTR[reverseName(sr.addr)] = true
		}
	}
	// Reserved names: an enabled static lease's host-name holds its name whether the host is on or not.
	type reserve struct {
		keys []string
	}
	reserved := map[string]reserve{}
	label := func(raw string) (string, bool) { return SanitizeLabel(raw, identity) }
	domainOfStatic := func(s staticRow) string {
		if s.family == 4 {
			if a, err := netip.ParseAddr(s.r.Get("address").Str()); err == nil {
				if n, ok := netFor(nets, a); ok {
					return n.domain
				}
			}
			return ""
		}
		return srv6[s.r.Get("server").Str()]
	}
	for _, s := range statics {
		if !s.r.Get("dns-register").Bool() {
			continue
		}
		if l, ok := label(s.r.Get("host-name").Str()); ok {
			if d := domainOfStatic(s); d != "" {
				reserved[l+"."+d] = reserve{keys: s.keys}
			}
		}
	}

	// Claims from leases: IPv4 first, then DHCPv6 leases, then registrations, each the earliest bound
	// first, so a DHCPv6 lease or a registered address with no name of its own can take the one its
	// host's other lease already has.
	var claims []*claim
	byMAC := map[string]dhcpd.Lease{}
	for _, l := range in.Leases {
		if l.Family == 4 && l.MAC != "" && l.State == "bound" {
			byMAC[l.MAC] = l
		}
	}
	now := in.Now
	rank := func(l dhcpd.Lease) int {
		switch {
		case l.Family == 4:
			return 0
		case l.Type == "registered":
			return 2
		}
		return 1
	}
	// The caller passes a copy of the table (the pass owns it), so it is sorted where it is.
	leases := in.Leases
	sort.SliceStable(leases, func(i, j int) bool {
		a, b := leases[i], leases[j]
		if rank(a) != rank(b) {
			return rank(a) < rank(b)
		}
		if !a.Start.Equal(b.Start) {
			return a.Start.Before(b.Start)
		}
		return a.Key() < b.Key()
	})
	// hostLabel is the label a host's leases have, by each of its keys, as the claims are made.
	// hostOff are the keys of hosts whose static IPv4 lease says dns-register=no: that holds for the
	// host's DHCPv6 leases and registered addresses too, unless a static DHCPv6 lease says otherwise.
	hostLabel := map[string]string{}
	hostOff := map[string]bool{}
	for _, s := range statics {
		if s.family == 4 && !s.r.Get("dns-register").Bool() {
			for _, k := range s.keys {
				hostOff[k] = true
			}
		}
	}
	// The neighbour table's MAC for each address, for a DHCPv6 lease's link-layer source (A-531).
	srcMACs := neighMACs(in.Neigh)
	live := map[string]bool{}
	for _, l := range leases {
		if l.Type == "prefix" || (l.State != "bound" && l.State != "registered") {
			continue
		}
		if exp := l.Expires(); !exp.IsZero() && !exp.After(now) {
			continue
		}
		addr, err := netip.ParseAddr(l.Address)
		if err != nil {
			continue
		}
		live[l.Key()] = true
		set := func(name, state string) {
			st.Leases[l.Key()] = LeaseName{Name: name, State: state, Who: leaseWho(l)}
		}
		// claimed are the identities the client gave, which may only narrow what it gets.
		claimed := hostKeys(l.MAC, l.DUID, l.ClientID)
		c := &claim{l: l, keys: claimed, ptr: true}
		var srow *staticRow
		// For DHCPv6, a host is the MAC its packets came from, as the neighbour table shows, never
		// what its DUID says (A-531). A lease whose source isn't known is a host of its own.
		var src string
		srcOK := false
		var hostRow *staticRow // a static lease the lease would take its name from, unverified
		if l.Family == 6 {
			// A registration is sent from the address it registers (RFC 9686), which Kea checks.
			remote := l.Remote
			if l.Type == "registered" {
				remote = l.Address
			}
			if l.Relay == "" {
				src, srcOK = in.Sources.mac(l.Key(), remote, srcMACs)
			}
			c.keys = []string{"lease:" + l.Key()}
			if srcOK {
				c.keys = []string{src}
			}
			if si, hi := sidx.find6(l, srcOK, src); true {
				if si >= 0 {
					srow = &statics[si]
				}
				if hi >= 0 {
					hostRow = &statics[hi]
				}
			}
			if srow != nil {
				c.static = true
				c.keys = append(c.keys, srow.keys...)
			}
		} else {
			if i := sidx.first4(l); i >= 0 {
				srow = &statics[i]
				c.static = true
				c.keys = append(c.keys, statics[i].keys...)
			}
		}
		var ignoreClient, generate bool
		var n netInfo
		if l.Family == 4 {
			var ok bool
			if n, ok = netFor(nets, addr); !ok {
				set("", "no-domain")
				continue
			}
			c.domain, c.net, c.ptr = n.domain, n.id, n.ptr
			ignoreClient, generate = n.ignoreClient, n.generate
			switch {
			case n.register == "none", n.register == "static-only" && srow == nil, srow != nil && !srow.r.Get("dns-register").Bool():
				set("", "off")
				continue
			}
			c.ttl = ttlFor(l, n.ttlMax)
		} else {
			c.domain = srv6[l.Server]
			c.ttl = ttlFor(l, 0)
			// The host's static IPv4 lease, by the verified source MAC.
			var v4row *staticRow
			if srcOK {
				if list := sidx.v4macAny[src]; len(list) > 0 {
					v4row = &statics[list[0]]
				}
			}
			switch {
			case srvReg[l.Server] == "none", l.Type == "registered" && noReg[l.Server]:
				set("", "off")
				continue
			case srow != nil && !srow.r.Get("dns-register").Bool(), hostRow != nil && !hostRow.r.Get("dns-register").Bool():
				set("", "off")
				continue
			case srow == nil && (anyKey(hostOff, claimed) || srcOK && hostOff[src]):
				// A host's reservation can only narrow: its dns-register=no holds by what the client
				// claims as well as by what it is.
				set("", "off")
				continue
			case srvReg[l.Server] == "static-only" && srow == nil && v4row == nil:
				set("", "off")
				continue
			}
			if srow == nil && v4row != nil {
				c.keys = append(c.keys, v4row.keys...)
			}
		}
		if c.domain == "" {
			set("", "no-domain")
			continue
		}
		// The name: a static lease's (for a DHCPv6 lease or a registration, the host's static IPv4
		// lease's when it has none of its own), the client's, the one the host's other leases have, one
		// made up. For DHCPv6, a name from the host is taken only by the MAC the lease came from.
		raw, have := "", false
		if srow != nil && srow.r.Get("host-name").Str() != "" {
			raw, have = srow.r.Get("host-name").Str(), true
		}
		if !have && l.Family == 6 && srcOK {
			for _, i := range sidx.v4macAny[src] {
				if s := statics[i]; s.r.Get("host-name").Str() != "" && s.r.Get("dns-register").Bool() {
					raw, have = s.r.Get("host-name").Str(), true
					break
				}
			}
		}
		if !have && !ignoreClient && l.Hostname != "" {
			raw, have = l.Hostname, true
		}
		if !have && l.Family == 6 && srcOK {
			// The label the host's IPv4 lease or DHCPv6 lease was given, by the rules of its own
			// network, so ignore-client-names and generate-names hold for it here too.
			if lab, ok := hostLabel[src]; ok {
				raw, have = lab, true
			}
		}
		if !have && l.Family == 6 {
			// What the client claims would have named it: say why it isn't.
			would := hostRow != nil && hostRow.r.Get("host-name").Str() != ""
			for _, k := range claimed {
				_, ok := hostLabel[k]
				would = would || ok
			}
			would = would || anyKey(sidx.v4NamedKeys, claimed)
			if would {
				why, state := "its link-layer source isn't known", "mac-unknown"
				if srcOK {
					why, state = "it came from "+src+", not the MAC it claims", "mac-mismatch"
				}
				set("", state)
				st.Unverified = append(st.Unverified, l.Address+": not named for the host it claims, as "+why)
				continue
			}
		}
		if !have && generate && l.MAC != "" {
			raw, have = "host-"+strings.ReplaceAll(l.MAC, ":", ""), true
		}
		if !have {
			set("", "no-name")
			continue
		}
		lab, ok := label(raw)
		if !ok {
			set("", "invalid-name")
			continue
		}
		c.label = lab
		for _, k := range c.keys {
			if _, ok := hostLabel[k]; !ok {
				hostLabel[k] = lab
			}
		}
		c.fqdn = lab + "." + c.domain
		if len(c.fqdn) > 253 {
			set("", "invalid-name")
			continue
		}
		claims = append(claims, c)
	}

	// Who holds each name: static records first, then reserved names, then the earliest static
	// lease and the earliest binding.
	sort.SliceStable(claims, func(i, j int) bool {
		a, b := claims[i], claims[j]
		if a.static != b.static {
			return a.static
		}
		if !a.l.Start.Equal(b.l.Start) {
			return a.l.Start.Before(b.l.Start)
		}
		return a.l.Key() < b.l.Key()
	})
	type record struct {
		fqdn, typ string
		addr      netip.Addr
		ttl       int64
		ptr       bool
	}
	var out []record
	owners := map[string][][]string{}
	zoneTypes := map[string]string{}
	revZones := map[string]bool{}
	registered := map[string]map[string]bool{}
	revDone := map[netip.Prefix]bool{}
	conflicts := map[string]int{}
	note := func(netID, fqdn string) {
		if registered[netID] == nil {
			registered[netID] = map[string]bool{}
		}
		registered[netID][fqdn] = true
	}
	addConflict := func(netID, fqdn, why string) {
		conflicts[netID]++
		st.Conflicts = append(st.Conflicts, fqdn+": "+why)
		if netID == "" {
			netID = "dhcpv6"
		}
		if st.ConflictNets == nil {
			st.ConflictNets = map[string][]string{}
		}
		st.ConflictNets[netID] = append(st.ConflictNets[netID], fqdn+": "+why)
	}
	addZone := func(d, typ string) {
		if _, ok := zoneTypes[d]; !ok {
			zoneTypes[d] = typ
		}
	}
	for _, n := range nets {
		if n.register != "none" && n.domain != "" {
			addZone(n.domain, n.ztype)
		}
	}
	for _, c := range claims {
		l := c.l
		addr, _ := netip.ParseAddr(l.Address)
		typ := "A"
		if addr.Is6() {
			typ = "AAAA"
		}
		set := func(state string) { st.Leases[l.Key()] = LeaseName{Name: c.fqdn, State: state, Who: leaseWho(l)} }
		if sr := staticNames[c.fqdn]; len(sr) > 0 {
			same := false
			for _, s := range sr {
				if s.typ == typ && s.addr == addr {
					same = true
				}
			}
			if same {
				set("shadowed")
				st.Shadows[sr[0].id] = append(st.Shadows[sr[0].id], c.fqdn+" ("+l.Address+")")
				note(c.net, c.fqdn)
				continue
			}
			set("conflict-static")
			st.Shadows[sr[0].id] = append(st.Shadows[sr[0].id], c.fqdn+" ("+l.Address+")")
			addConflict(c.net, c.fqdn, "a static record holds it")
			continue
		}
		if res, ok := reserved[c.fqdn]; ok && !c.static && !intersects(res.keys, c.keys) {
			set("conflict-lease")
			addConflict(c.net, c.fqdn, "a static lease holds it")
			continue
		}
		held := owners[c.fqdn]
		if len(held) > 0 && !func() bool {
			for _, k := range held {
				if intersects(k, c.keys) {
					return true
				}
			}
			return false
		}() {
			set("conflict-lease")
			addConflict(c.net, c.fqdn, "an earlier lease holds it")
			continue
		}
		owners[c.fqdn] = append(owners[c.fqdn], c.keys)
		state := "registered"
		doPTR := c.ptr
		if doPTR && staticPTR[reverseName(addr)] {
			doPTR, state = false, "registered-no-ptr"
		}
		addZone(c.domain, "static")
		out = append(out, record{c.fqdn, typ, addr, c.ttl, doPTR})
		if doPTR {
			if addr.Is4() {
				if n, ok := netFor(nets, addr); ok && !revDone[n.prefix] {
					// A network's zones are added once, not once for each of its leases.
					revDone[n.prefix] = true
					for _, z := range reverseZones(n.prefix) {
						revZones[z] = true
					}
				}
			} else {
				revZones[reverse64Zone(addr)] = true
			}
		}
		set(state)
		note(c.net, c.fqdn)
	}

	// The box's own name on each network.
	for _, n := range nets {
		if !n.self || n.register == "none" || n.domain == "" || !n.selfAddr.IsValid() {
			continue
		}
		lab, ok := label(identity)
		if !ok {
			// The identity is itself a refused name (rule 7), so build it as it is.
			lab = strings.ToLower(identity)
		}
		fqdn := lab + "." + n.domain
		if len(staticNames[fqdn]) > 0 {
			continue
		}
		doPTR := n.ptr && !staticPTR[reverseName(n.selfAddr)]
		out = append(out, record{fqdn, "A", n.selfAddr, ttlFor(dhcpd.Lease{}, n.ttlMax), doPTR})
		if doPTR {
			for _, z := range reverseZones(n.prefix) {
				revZones[z] = true
			}
		}
		note(n.id, fqdn)
	}

	// Addresses a host with a static IPv4 lease made for itself, from the neighbour table.
	if in.Track != nil {
		s := dnss.Settings(e.Config)
		get := func(n string) schema.Value { return dnss.Get(&dnss.Resolver, s, n) }
		if get("neighbour-aaaa").Bool() {
			hold, max := mustDuration(get("neighbour-aaaa-hold")), int(get("neighbour-aaaa-max").Int())
			// Only hosts with a static IPv4 lease are followed.
			macs := map[string]bool{}
			for _, sr := range statics {
				if sr.family == 4 && sr.r.Get("mac-address").Str() != "" {
					macs[strings.ToLower(sr.r.Get("mac-address").Str())] = true
				}
			}
			// /ipv6/nd's dns-register on the interface the entry is on (A-533). A row counts whether it
			// advertises or not, so none holds for an interface with no router advertisements too.
			ndReg := map[string]string{}
			for _, r := range e.Rows(nd.NDPath) {
				ndReg[r.Get("interface").Str()] = r.Get("dns-register").Str()
			}
			// In use (A-532), and on an interface that registers.
			var cands []Neigh
			for _, nb := range in.Neigh {
				if macs[nb.MAC] && globalV6(nb.Addr) && inUse(nb, hold) && ndReg[nb.Iface] != "none" {
					cands = append(cands, nb)
				}
			}
			// A preview works on a copy: it must see what the pass would, but never change what is
			// remembered or rewrite the file.
			track := in.Track
			if !in.Forget {
				track = in.Track.view()
			}
			track.observe(cands, now)
			if in.Forget {
				track.forget(now, hold)
			}
			// Only what the table shows now is named: an address gone from it is remembered for the
			// hold, so a short absence doesn't start the hour again, but has no record meanwhile. An
			// address a lease or a registration already names is left to it.
			present := map[string]bool{}
			for _, nb := range cands {
				present[neighKey(nb.MAC, nb.Addr.String())] = true
			}
			named := map[netip.Addr]bool{}
			for _, r := range out {
				named[r.addr] = true
			}
			for _, sr := range statics {
				if sr.family != 4 || !sr.r.Get("dns-register").Bool() || sr.r.Get("mac-address").Str() == "" || sr.r.Get("address").Str() == "" {
					continue
				}
				mac := strings.ToLower(sr.r.Get("mac-address").Str())
				a4, err := netip.ParseAddr(sr.r.Get("address").Str())
				if err != nil {
					continue
				}
				n, ok := netFor(nets, a4)
				if !ok || n.register == "none" || n.domain == "" {
					continue
				}
				raw := sr.r.Get("host-name").Str()
				if raw == "" && !n.ignoreClient {
					if o, ok := byMAC[mac]; ok {
						raw = o.Hostname
					}
				}
				if raw == "" && n.generate {
					raw = "host-" + strings.ReplaceAll(mac, ":", "")
				}
				lab, ok := label(raw)
				if !ok {
					continue
				}
				fqdn := lab + "." + n.domain
				if len(staticNames[fqdn]) > 0 {
					continue
				}
				if held := owners[fqdn]; len(held) > 0 && !func() bool {
					for _, k := range held {
						if intersects(k, sr.keys) {
							return true
						}
					}
					return false
				}() {
					continue
				}
				for _, a := range track.eligible(mac, now, hold, max, present, named) {
					doPTR := n.ptr && !staticPTR[reverseName(a)]
					out = append(out, record{fqdn, "AAAA", a, neighbourTTL, doPTR})
					addZone(n.domain, "static")
					if doPTR {
						revZones[reverse64Zone(a)] = true
					}
					note(n.id, fqdn)
				}
			}
		}
	}

	// Text. Zones the main config declares are left to it.
	var b strings.Builder
	b.WriteString("server:\n")
	var zl []string
	for d, typ := range zoneTypes {
		if !in.Skip[d+"."] {
			zl = append(zl, fmt.Sprintf("\tlocal-zone: %q %s", d+".", typ))
		}
	}
	// A reverse zone in private space is static, so what the box doesn't hold is NXDOMAIN here and
	// never asked upstream, unless a forward covers it, or is under it, which then has to be asked
	// (A-530). Public space is transparent.
	var fwd []string
	for _, r := range e.Rows(dnss.ForwardPath) {
		if r.Enabled() {
			if z, err := dnss.EffectiveZone(r.Get("zone").Str()); err == nil {
				fwd = append(fwd, strings.TrimSuffix(z, "."))
			}
		}
	}
	for z := range revZones {
		if !in.Skip[z+"."] {
			zl = append(zl, fmt.Sprintf("\tlocal-zone: %q %s", z+".", reverseZoneType(z, fwd)))
		}
	}
	sort.Strings(zl)
	var dl []string
	seen := map[string]bool{}
	for _, r := range out {
		line := fmt.Sprintf("\tlocal-data: \"%s. %d IN %s %s\"", r.fqdn, r.ttl, r.typ, r.addr)
		if !seen[line] {
			seen[line] = true
			dl = append(dl, line)
		}
		if r.ptr {
			line = fmt.Sprintf("\tlocal-data-ptr: \"%s %d %s.\"", r.addr, r.ttl, r.fqdn)
			if !seen[line] {
				seen[line] = true
				dl = append(dl, line)
			}
		}
	}
	sort.Strings(dl)
	for _, l := range append(zl, dl...) {
		b.WriteString(l + "\n")
	}
	for id, m := range registered {
		st.PerNet[id] = [2]int{len(m), conflicts[id]}
	}
	for id, n := range conflicts {
		if _, ok := st.PerNet[id]; !ok {
			st.PerNet[id] = [2]int{0, n}
		}
	}
	for k := range st.Shadows {
		sort.Strings(st.Shadows[k])
	}
	sort.Strings(st.Conflicts)
	sort.Strings(st.Unverified)
	if in.Forget {
		in.Sources.keep(live)
	}
	return LeaseFile{Text: b.String(), State: st}
}

// staticIdx finds the static lease rows a lease comes from by the identifiers they carry, so a lease
// asks for its row by lookup and not by reading every row. Positions are in the config's
// order, as the walks it replaces took the first row that matched.
type staticIdx struct {
	v4mac, v4cid, v4circ, v6duid, v6mac map[[2]string][]int
	// v4macAny is the IPv4 rows by lower-case MAC, any server.
	v4macAny map[string][]int
	// v4NamedKeys are the host keys of IPv4 rows that carry a host name.
	v4NamedKeys map[string]bool
}

func buildStaticIdx(statics []staticRow) *staticIdx {
	x := &staticIdx{v4mac: map[[2]string][]int{}, v4cid: map[[2]string][]int{}, v4circ: map[[2]string][]int{}, v6duid: map[[2]string][]int{},
		v6mac: map[[2]string][]int{}, v4macAny: map[string][]int{}, v4NamedKeys: map[string]bool{}}
	for i, s := range statics {
		r, server := s.r, s.r.Get("server").Str()
		add := func(m map[[2]string][]int, v string) {
			if v != "" {
				m[[2]string{server, v}] = append(m[[2]string{server, v}], i)
			}
		}
		if s.family == 4 {
			add(x.v4mac, r.Get("mac-address").Str())
			add(x.v4cid, r.Get("client-id").Str())
			if c := r.Get("agent-circuit-id").Str(); c != "" {
				add(x.v4circ, dhcpsrv.AgentIDKey(c))
			}
			if m := strings.ToLower(r.Get("mac-address").Str()); m != "" {
				x.v4macAny[m] = append(x.v4macAny[m], i)
			}
			if r.Get("host-name").Str() != "" {
				for _, k := range s.keys {
					x.v4NamedKeys[k] = true
				}
			}
		} else {
			add(x.v6duid, r.Get("duid").Str())
			add(x.v6mac, strings.ToLower(r.Get("mac-address").Str()))
		}
	}
	return x
}

// first4 is the first IPv4 static row a lease matches, as staticRow.matches would find walking them
// in order, or -1.
func (x *staticIdx) first4(l dhcpd.Lease) int {
	best := -1
	take := func(m map[[2]string][]int, v string) {
		if v == "" {
			return
		}
		if list := m[[2]string{l.Server, v}]; len(list) > 0 && (best < 0 || list[0] < best) {
			best = list[0]
		}
	}
	take(x.v4mac, l.MAC)
	take(x.v4cid, l.ClientID)
	take(x.v4circ, l.CircuitID)
	return best
}

// find6 is what the DHCPv6 walk found: the row by DUID, or by the MAC the lease came from when that
// is verified (srow), or the last row by MAC before either (hostRow). -1 for none.
func (x *staticIdx) find6(l dhcpd.Lease, srcOK bool, src string) (srow, hostRow int) {
	srow, hostRow = -1, -1
	d := -1
	if l.DUID != "" {
		if list := x.v6duid[[2]string{l.Server, l.DUID}]; len(list) > 0 {
			d = list[0]
		}
	}
	var macs []int
	if m := strings.ToLower(l.MAC); m != "" {
		macs = x.v6mac[[2]string{l.Server, m}]
	}
	if len(macs) > 0 && srcOK && src == strings.ToLower(l.MAC) {
		if d >= 0 && d < macs[0] {
			return d, -1
		}
		return macs[0], -1
	}
	for _, i := range macs {
		if d >= 0 && i > d {
			break
		}
		hostRow = i
	}
	return d, hostRow
}
