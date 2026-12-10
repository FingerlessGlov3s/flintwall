// Package ra applies /ipv6/nd and /ipv6/nd/prefix: one radvd.conf, rendered by the core,
// checked with radvd --configtest and applied by SIGHUP, which measured on radvd 2.21 sends
// nothing that takes a host's router, prefix or DNS server away (A-220). What it advertises
// comes from the config, the pools and their deadlines, and what it advertised before: a
// prefix that's no longer wanted is deprecated rather than dropped, and an interface that's
// no longer wanted retires with a router lifetime of 0 rather than going quiet (A-221).
//
// Everything here is pure: the model, the plan with its history, and the text. Only the
// process, the counters and the listener for other routers touch the system.
package ra

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/ipcfg"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/nd"
	"flintwall.org/flintwall/internal/wan"
	"flintwall.org/flintwall/internal/wan/pool"
)

// RFC 9096 L-16's caps, and the step a route's or DNS server's lifetime from a delegation is
// rounded down to, as radvd can't count those down itself.
const (
	CapValid     = 5400
	CapPreferred = 2700
	Quantum      = 300
	// Infinity is how a lifetime of infinity is held.
	Infinity = -1
)

// PrefixSpec is one prefix block.
type PrefixSpec struct {
	Prefix    netip.Prefix `json:"prefix"`
	OnLink    bool         `json:"on-link"`
	Auto      bool         `json:"auto"`
	Valid     int64        `json:"valid"`     // seconds, Infinity
	Preferred int64        `json:"preferred"` // seconds, Infinity
	// ValidUntil and PreferredUntil are deadlines the lifetimes can't outlast: what's left of a
	// delegation. The number written is the lesser of the lifetime and what's left when it's
	// written, and Decrement has radvd count it down from there.
	ValidUntil     time.Time `json:"valid-until,omitzero"`
	PreferredUntil time.Time `json:"preferred-until,omitzero"`
	Decrement      bool      `json:"decrement,omitempty"`
	// Step, for a deprecated prefix with a deadline, is the valid lifetime written in place of
	// radvd counting down, as it drops such a prefix (stepDeprecated). Its change brings a reload.
	Step    int64 `json:"step,omitempty"`
	Stepped bool  `json:"stepped,omitempty"`
	// Deprecating says it's advertised only to deprecate it, until DeprecatingUntil, or until
	// ValidUntil for a prefix a pool replaced.
	Deprecating      bool      `json:"deprecating,omitempty"`
	DeprecatingUntil time.Time `json:"deprecating-until,omitzero"`
	// Source names what asks for it: "prefix:<id>", "address:<id>", "replaced:<pool>" or "removed".
	Source string `json:"source"`
	// What happens when it's no longer wanted.
	OnRemove   bool          `json:"on-remove"`
	DeprFor    time.Duration `json:"deprecate-for"`
	DeprValid  int64         `json:"deprecate-valid"`
	FromPool   string        `json:"pool,omitempty"`
	Delegation bool          `json:"delegation,omitempty"`
	// End is when the delegation it comes from ends: nothing of it is advertised past this.
	End time.Time `json:"end,omitzero"`
	// radvd's own prefix options.
	DeprecateOnExit bool `json:"deprecate-on-exit,omitempty"`
	PDPreferred     bool `json:"pd-preferred,omitempty"`
	// RouterAddr is the box's address in the prefix, written in its place with AdvRouterAddr.
	RouterAddr netip.Prefix `json:"router-addr,omitzero"`
}

// Key names a prefix on an interface.
func Key(iface string, p netip.Prefix) string { return iface + " " + p.String() }

// LifeSpec is a lifetime for an option: a fixed number, or 0 while retiring.
type LifeSpec struct {
	Addr     string `json:"addr"`
	Lifetime int64  `json:"lifetime"` // seconds, Infinity
}

// IfaceSpec is one interface block.
type IfaceSpec struct {
	Name string `json:"name"`
	// Device is the kernel device radvd runs on when it isn't Name: the virtual-MAC macvlan of the
	// IPv6 instance whose link-local VIP the advertisements come from (A-3177). The VIP is on the
	// macvlan, and radvd sends only from an address its interface has.
	Device         string       `json:"device,omitempty"`
	Row            string       `json:"row"`
	Advertise      bool         `json:"advertise"`
	Managed        bool         `json:"managed,omitempty"`
	Other          bool         `json:"other,omitempty"`
	Reachable      int64        `json:"reachable"`
	Retrans        int64        `json:"retrans"`
	HopLimit       int64        `json:"hop-limit"`
	RALifetime     int64        `json:"ra-lifetime"`
	RAPreference   string       `json:"ra-preference"`
	MinInterval    int          `json:"min-interval"`
	MaxInterval    int          `json:"max-interval"`
	MTU            int64        `json:"mtu"`
	SourceLL       bool         `json:"source-ll"`
	RemoveOnExit   bool         `json:"remove-on-exit,omitempty"`
	DNS            []LifeSpec   `json:"dns,omitempty"`
	DNSSL          []string     `json:"dnssl,omitempty"`
	DNSSLLifetime  int64        `json:"dnssl-lifetime"`
	Routes         []LifeSpec   `json:"routes,omitempty"`
	RoutePref      string       `json:"route-preference"`
	Pref64         string       `json:"pref64,omitempty"`
	Pref64Lifetime int64        `json:"pref64-lifetime"`
	Portal         string       `json:"portal,omitempty"`
	Prefixes       []PrefixSpec `json:"prefixes,omitempty"`
	// What A-303 added: radvd's delivery, timing and shutdown knobs.
	MinDelay         int64    `json:"min-delay"`
	UnicastOnly      bool     `json:"unicast-only,omitempty"`
	Unrestricted     bool     `json:"unrestricted,omitempty"`
	SolicitedUnicast bool     `json:"solicited-unicast"`
	IntervalOpt      bool     `json:"interval-opt,omitempty"`
	Clients          []string `json:"clients,omitempty"`
	SrcAddrs         []string `json:"src-addrs,omitempty"`
	FlushRDNSS       bool     `json:"flush-rdnss,omitempty"`
	FlushDNSSL       bool     `json:"flush-dnssl,omitempty"`
	RemoveRoute      bool     `json:"remove-route,omitempty"`
	// DefaultRoute says, for default-router auto, why the router lifetime is what it is.
	DefaultRoute string `json:"default-route,omitempty"`
	// Retiring says the entry is gone, and the block is sending its last advertisements:
	// router lifetime 0 and everything deprecated, until RetireUntil.
	Retiring    bool      `json:"retiring,omitempty"`
	RetireUntil time.Time `json:"retire-until,omitzero"`
}

// Desired is what the config and the pools ask for now.
type Desired struct {
	Ifaces []IfaceSpec `json:"ifaces"`
	// Waiting says why a prefix row, or a dns entry, isn't advertised: by row id, or by
	// "<nd row> dns <entry>".
	Waiting map[string]string `json:"waiting,omitempty"`
	// Held names the interfaces whose entry the HA subsystem holds disabled, because this box is
	// not the active one (settings/ha.md, LAN services must not answer from the standby). Such an
	// entry isn't removed: it goes silent, with no final RA, so hosts keep the router the new active
	// is about to advertise from the same address (T-HA-4).
	Held map[string]bool `json:"held,omitempty"`
}

// Snapshot is what compile needs from outside the config: the pools now, and the clock.
type Snapshot struct {
	Pools  pool.Set
	Pieces []wan.Piece
	Now    time.Time
	// Defaults says, for each advertising interface, whether the table its traffic uses has an
	// IPv6 default route in the kernel now, for default-router auto (A-307).
	Defaults map[string]DefaultRoute
}

// DefaultRoute is what the kernel has for one LAN's table.
type DefaultRoute struct {
	Table  string `json:"table"`
	Has    bool   `json:"has"`
	Detail string `json:"detail"` // such as "via fe80::1 dev wan0", or "none"
}

func lifeOf(v schema.Value, def int64) int64 {
	switch {
	case v.IsZero():
		return def
	case v.IsWord("unlimited"):
		return Infinity
	}
	return v.Int()
}

func minLife(a, b int64) int64 {
	switch {
	case a == Infinity:
		return b
	case b == Infinity:
		return a
	case a < b:
		return a
	}
	return b
}

func secsLeft(deadline, now time.Time) int64 {
	if deadline.IsZero() {
		return Infinity
	}
	d := int64(deadline.Sub(now) / time.Second)
	if d < 0 {
		return 0
	}
	return d
}

// quantised rounds what's left down to Quantum, for options radvd can't count down.
func quantised(left int64) int64 {
	if left == Infinity {
		return Infinity
	}
	return left / Quantum * Quantum
}

// capDelegated applies RFC 9096 L-15 and L-16 to a prefix from a delegation: the lesser of the
// row's lifetimes and the caps, while what's left is above them, and counted down to what's
// left once it isn't. A delegation that can't be used gets a preferred lifetime of 0.
func capDelegated(p *PrefixSpec, pl pool.Pool, now time.Time) {
	p.Valid = minLife(p.Valid, CapValid)
	p.Preferred = minLife(p.Preferred, CapPreferred)
	p.Delegation, p.End = true, pl.Valid
	lv, lp := secsLeft(pl.Valid, now), secsLeft(pl.Preferred, now)
	if (lv != Infinity && lv < p.Valid) || (lp != Infinity && lp < p.Preferred) {
		p.ValidUntil, p.PreferredUntil, p.Decrement = pl.Valid, pl.Preferred, true
	}
	if !pl.Usable {
		p.Preferred, p.PreferredUntil = 0, time.Time{}
	}
}

func capOption(life int64, pl pool.Pool, now time.Time) int64 {
	if !pl.Dynamic {
		return life
	}
	return minLife(minLife(life, CapValid), quantised(secsLeft(pl.Valid, now)))
}

func effAddrIsDynamic(r schema.EffRow) bool {
	_, prov := r.Lookup("address")
	return strings.HasPrefix(string(prov), "dynamic:")
}

// waitsForPool is netdev's rule: an address from a pool has a piece only from the layer.
func waitsForPool(r schema.EffRow) bool {
	return r.Get("from-pool").Str() != "" && !effAddrIsDynamic(r)
}

// routerLifetime is the router lifetime an entry advertises, and why (A-307). always and never
// don't look. auto advertises ra-lifetime, or 3 times the interval's max, only while the table
// this LAN's traffic uses has an IPv6 default route, as RFC 7084 G-4 and G-5 ask, and on a LAN
// whose every prefix is a ULA only behind nptv6, as ULA-5 asks unless the ULA is translated.
func routerLifetime(r schema.EffRow, three int64, spec IfaceSpec, s Snapshot, e *schema.Effective) (int64, string) {
	life := lifeOf(r.Get("ra-lifetime"), three)
	switch r.Get("default-router").Str() {
	case "always":
		return life, ""
	case "never":
		return 0, ""
	}
	dr, ok := s.Defaults[spec.Name]
	if !ok {
		return 0, "no IPv6 default route known for this LAN's table"
	}
	if !dr.Has {
		return 0, "table " + dr.Table + " has no IPv6 default route"
	}
	if ula := allULA(spec.Prefixes); ula && !behindNPTv6(e, spec.Prefixes) {
		return 0, "table " + dr.Table + " has a default " + dr.Detail + ", but every prefix here is a ULA and no nptv6 row translates it"
	}
	return life, "table " + dr.Table + " has a default " + dr.Detail
}

func isULA(p netip.Prefix) bool { return netip.MustParsePrefix("fc00::/7").Contains(p.Addr()) }

// allULA says every prefix advertised for use is a ULA. A LAN with none isn't ULA-only.
func allULA(ps []PrefixSpec) bool {
	n := 0
	for _, p := range ps {
		if p.Deprecating {
			continue
		}
		if !isULA(p.Prefix) {
			return false
		}
		n++
	}
	return n > 0
}

// behindNPTv6 says an nptv6 row translates one of these ULAs, so the LAN reaches the world.
func behindNPTv6(e *schema.Effective, ps []PrefixSpec) bool {
	for _, n := range e.Rows("/firewall/nat") {
		if !n.Enabled() || n.Get("action").Str() != "nptv6" {
			continue
		}
		in, err := netip.ParsePrefix(n.Get("inside-prefix").Str())
		if err != nil {
			continue
		}
		for _, p := range ps {
			if !p.Deprecating && in.Overlaps(p.Prefix) {
				return true
			}
		}
	}
	return false
}

// LANTable is the table a LAN's traffic is looked up in: the first enabled rule that sends all
// of it somewhere, by its interface or its source prefixes alone, or main. Rules with any other
// selector send only some of it, so they don't decide.
func LANTable(e *schema.Effective, iface string, prefixes []netip.Prefix) (ref string) {
	for _, r := range e.Rows("/routing/rule") {
		if !r.Enabled() || r.Get("family").Str() == "ipv4" {
			continue
		}
		if a := r.Get("action").Str(); a != "" && a != "lookup" {
			continue
		}
		other := false
		for _, f := range []string{"dst-address", "oif", "routing-mark", "fwmark", "dst-port", "src-port", "ip-protocol", "dst-service", "src-service", "uid-range", "tos", "dscp", "flow-label", "invert", "goto", "suppress-prefixlength", "suppress-ifgroup", "realm"} {
			if v := r.Get(f); !v.IsZero() && !(f == "invert" && !v.Bool()) && !(f == "suppress-prefixlength" && v.IsWord("off")) {
				other = true
			}
		}
		if other {
			continue
		}
		in := r.Get("interface").Str()
		src, srcErr := netip.ParsePrefix(r.Get("src-address").Str())
		matches := false
		switch {
		case in == iface && r.Get("src-address").IsZero():
			matches = true
		case srcErr == nil && (in == "" || in == iface):
			for _, p := range prefixes {
				if src.Addr().Is6() && src.Contains(p.Addr()) && src.Bits() <= p.Bits() {
					matches = true
				}
			}
		}
		if matches && r.Get("table").Str() != "" {
			return r.Get("table").Str()
		}
	}
	return "main"
}

// TableNumber is a table's number: main, local and default, or a /routing/table row's.
func TableNumber(e *schema.Effective, ref string) (uint32, string, bool) {
	switch ref {
	case "main":
		return 254, "main", true
	case "local":
		return 255, "local", true
	case "default":
		return 253, "default", true
	}
	row, ok := e.Row("/routing/table", ref)
	if !ok {
		for _, t := range e.Rows("/routing/table") {
			if t.Get("name").Str() == ref {
				row, ok = t, true
			}
		}
	}
	if !ok {
		return 0, ref, false
	}
	name := row.Get("name").Str()
	if v := row.Get("table-id"); !v.IsZero() && !v.IsWord("auto") {
		return uint32(v.Int()), name, true
	}
	n, has := e.ID(schema.PoolTable, row.ID)
	return n, name, has
}

// Build works out what's wanted. Pure.
func Build(e *schema.Effective, s Snapshot) Desired {
	d := Desired{Waiting: map[string]string{}}
	pieces := map[string]wan.Piece{}
	for _, pc := range s.Pieces {
		pieces[pc.Row] = pc
	}
	addrs := ipfam.EffAddresses(e)
	prefixRows := e.Rows(nd.PrefixPath)
	for _, r := range e.Rows(nd.NDPath) {
		if !r.Enabled() {
			if _, prov := r.Lookup("disabled"); prov == schema.FromManaged(schemaha.ActiveOnlyOwner) {
				if d.Held == nil {
					d.Held = map[string]bool{}
				}
				d.Held[r.Get("interface").Str()] = true
			}
			continue
		}
		lo, hi, ok := nd.Interval(r.Get("ra-interval").Str())
		if !ok {
			lo, hi = 198, 600
		}
		three := int64(3 * hi)
		spec := IfaceSpec{Name: r.Get("interface").Str(), Row: r.ID, Advertise: r.Get("advertise").Bool(),
			Managed: r.Get("managed-address-configuration").Bool(), Other: r.Get("other-configuration").Bool(),
			Reachable: r.Get("reachable-time").Int(), Retrans: r.Get("retransmit-interval").Int(), HopLimit: r.Get("hop-limit").Int(),
			RAPreference: r.Get("ra-preference").Str(),
			MinInterval:  lo, MaxInterval: hi, MTU: r.Get("mtu").Int(), SourceLL: r.Get("advertise-mac-address").Bool(),
			RemoveOnExit: r.Get("remove-adv-on-exit").Bool(), RoutePref: r.Get("route-preference").Str(),
			DNSSLLifetime: lifeOf(r.Get("dnssl-lifetime"), three), Portal: r.Get("captive-portal-url").Str(),
			MinDelay: r.Get("ra-delay").Int(), UnicastOnly: r.Get("unicast-only").Bool(), Unrestricted: r.Get("unrestricted-unicast").Bool(),
			SolicitedUnicast: r.Get("ra-solicited-unicast").Bool(), IntervalOpt: r.Get("advertise-interval").Bool(),
			FlushRDNSS: r.Get("dns-flush-on-exit").Bool(), FlushDNSSL: r.Get("dnssl-flush-on-exit").Bool(), RemoveRoute: r.Get("route-remove-on-exit").Bool()}
		for _, it := range r.Get("clients").Items() {
			spec.Clients = append(spec.Clients, it.Str())
		}
		for _, it := range r.Get("ra-src-address").Items() {
			spec.SrcAddrs = append(spec.SrcAddrs, it.Str())
		}
		spec.Device = vmacDevice(e, spec.Name, spec.SrcAddrs)
		if p := r.Get("pref64").Str(); p != "" {
			spec.Pref64 = p
			spec.Pref64Lifetime = lifeOf(r.Get("pref64-lifetime"), min(three, 65528))
		}
		for _, it := range r.Get("dnssl").Items() {
			spec.DNSSL = append(spec.DNSSL, it.Str())
		}
		if len(spec.DNSSL) == 0 {
			// The interface's domain (A-535).
			if d := ipcfg.InterfaceDomain(e, r.Get("interface").Str(), 6); d != "" {
				spec.DNSSL = []string{d}
			}
		}
		usedPools := map[string]bool{}
		// Prefixes from addresses, then prefix rows over them.
		byPrefix := map[netip.Prefix]int{}
		add := func(p PrefixSpec) {
			if i, ok := byPrefix[p.Prefix]; ok {
				spec.Prefixes[i] = p
				return
			}
			byPrefix[p.Prefix] = len(spec.Prefixes)
			spec.Prefixes = append(spec.Prefixes, p)
		}
		var replaced []PrefixSpec
		for _, a := range addrs {
			if !a.Enabled() || a.Get("interface").Str() != spec.Name || waitsForPool(a) {
				continue
			}
			ap, err := netip.ParsePrefix(a.Get("address").Str())
			if err != nil || !ap.Addr().Is6() || ap.Addr().IsLinkLocalUnicast() || ap.Addr().IsLoopback() {
				continue
			}
			adv := a.Get("advertise").Str()
			if adv == "no" || (adv == "auto" && ap.Bits() != 64) {
				continue
			}
			p := PrefixSpec{Prefix: ap.Masked(), OnLink: true, Auto: ap.Bits() == 64, Valid: 86400, Preferred: 14400,
				Source: "address:" + a.ID, OnRemove: true, DeprFor: 2 * time.Hour, DeprValid: 7200}
			if pc, ok := pieces[a.ID]; ok && pc.Pool != "" {
				p.FromPool = pc.Pool
				usedPools[pc.Pool] = true
				if pl := s.Pools[pc.Pool]; pl.Dynamic {
					capDelegated(&p, pl, s.Now)
				}
				replaced = append(replaced, oldPieces(pc.Old, p, s.Now)...)
			}
			add(p)
		}
		for _, pr := range prefixRows {
			if !pr.Enabled() || pr.Get("interface").Str() != spec.Name {
				continue
			}
			p := PrefixSpec{OnLink: pr.Get("on-link").Bool(), Auto: pr.Get("autonomous").Bool(),
				Valid: lifeOf(pr.Get("valid-lifetime"), 86400), Preferred: lifeOf(pr.Get("preferred-lifetime"), 14400),
				Decrement: pr.Get("decrement-lifetimes").Bool(), Source: "prefix:" + pr.ID,
				DeprecateOnExit: pr.Get("deprecate-on-exit").Bool(), PDPreferred: pr.Get("dhcp6-pd-preferred").Bool(),
				OnRemove: pr.Get("deprecate-on-remove").Bool(), DeprValid: lifeOf(pr.Get("deprecate-valid-lifetime"), 7200)}
			if dv, err := schema.ParseDuration(pr.Get("deprecate-for").Str()); err == nil {
				p.DeprFor = time.Duration(dv)
			}
			if lit := pr.Get("prefix").Str(); lit != "" {
				pp, err := netip.ParsePrefix(lit)
				if err != nil {
					continue
				}
				p.Prefix = pp.Masked()
				if pr.Get("router-address").Bool() {
					p.RouterAddr = boxAddrIn(addrs, spec.Name, p.Prefix)
				}
				add(p)
				continue
			}
			name := pr.Get("from-pool").Str()
			pl, ok := s.Pools[name]
			if !ok || !pl.Has() {
				d.Waiting[pr.ID] = "pool has no prefix"
				continue
			}
			var piece netip.Prefix
			var olds []pool.Old
			if sid := pr.Get("subnet-id").Str(); sid != "" {
				n, ok := parseHex(sid)
				pc, err := pl.Piece(n)
				if !ok || err != nil {
					d.Waiting[pr.ID] = "subnet-id outside prefix"
					continue
				}
				piece = pc
				for _, o := range pl.Previous {
					op := pool.Pool{Name: name, Prefix: o.Prefix, Length: pl.Length}
					if x, err := op.Piece(n); err == nil && x != piece {
						olds = append(olds, pool.Old{Prefix: x, Until: o.Until})
					}
				}
			} else {
				found := false
				for _, pc := range s.Pieces {
					if pc.Iface == spec.Name && pc.Pool == name && pc.Prefix.IsValid() {
						piece, olds, found = pc.Prefix, pc.Old, true
						break
					}
				}
				if !found {
					d.Waiting[pr.ID] = "no address on " + spec.Name + " takes a piece of " + name
					continue
				}
			}
			p.Prefix, p.FromPool = piece, name
			if pr.Get("router-address").Bool() {
				p.RouterAddr = boxAddrIn(addrs, spec.Name, piece)
			}
			usedPools[name] = true
			if pl.Dynamic {
				p.Decrement = false
				capDelegated(&p, pl, s.Now)
			}
			replaced = append(replaced, oldPieces(olds, p, s.Now)...)
			add(p)
		}
		for _, p := range replaced {
			if _, ok := byPrefix[p.Prefix]; !ok {
				add(p)
			}
		}
		sort.SliceStable(spec.Prefixes, func(i, j int) bool { return spec.Prefixes[i].Prefix.String() < spec.Prefixes[j].Prefix.String() })
		// DNS servers.
		if r.Get("advertise-dns").Bool() {
			life := lifeOf(r.Get("dns-lifetime"), three)
			for _, it := range r.Get("dns").Items() {
				addr, pl, why := resolveDNS(it.Str(), addrs, pieces, s.Pools)
				if why != "" {
					d.Waiting[r.ID+" dns "+it.Str()] = why
					continue
				}
				spec.DNS = append(spec.DNS, LifeSpec{Addr: addr, Lifetime: capOption(life, pl, s.Now)})
			}
		}
		// Routes, and each pool's.
		rlife := lifeOf(r.Get("route-lifetime"), three)
		seen := map[string]bool{}
		addRoute := func(pfx string, pl pool.Pool) {
			if seen[pfx] {
				return
			}
			seen[pfx] = true
			spec.Routes = append(spec.Routes, LifeSpec{Addr: pfx, Lifetime: capOption(rlife, pl, s.Now)})
		}
		for _, it := range r.Get("route").Items() {
			v := it.Str()
			if strings.Contains(v, ":") {
				addRoute(v, pool.Pool{})
				continue
			}
			pl, ok := s.Pools[v]
			if !ok || !pl.Has() {
				d.Waiting[r.ID+" route "+v] = "pool has no prefix"
				continue
			}
			addRoute(pl.Prefix.String(), pl)
		}
		if r.Get("advertise-pool-route").Bool() {
			names := make([]string, 0, len(usedPools))
			for n := range usedPools {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				if pl := s.Pools[n]; pl.Has() && pl.Prefix.Bits() < pl.Length {
					addRoute(pl.Prefix.String(), pl)
				}
			}
		}
		spec.RALifetime, spec.DefaultRoute = routerLifetime(r, three, spec, s, e)
		d.Ifaces = append(d.Ifaces, spec)
	}
	sort.Slice(d.Ifaces, func(i, j int) bool { return d.Ifaces[i].Name < d.Ifaces[j].Name })
	return d
}

// oldPieces are the same subnet's pieces of prefixes a pool replaced: deprecated until the old
// delegation's valid lifetime ends (A-104).
func oldPieces(olds []pool.Old, like PrefixSpec, now time.Time) []PrefixSpec {
	var out []PrefixSpec
	for _, o := range olds {
		if !o.Until.After(now) {
			continue
		}
		valid := like.DeprValid
		if valid == 0 || valid == Infinity {
			valid = 7200
		}
		out = append(out, PrefixSpec{Prefix: o.Prefix, OnLink: like.OnLink, Auto: like.Auto, Valid: valid, Preferred: 0,
			ValidUntil: o.Until, Decrement: true, Deprecating: true, DeprecatingUntil: o.Until,
			Source: "replaced:" + like.FromPool, FromPool: like.FromPool})
	}
	return out
}

func resolveDNS(v string, addrs []schema.EffRow, pieces map[string]wan.Piece, pools pool.Set) (string, pool.Pool, string) {
	if a, err := netip.ParseAddr(v); err == nil {
		return a.String(), pool.Pool{}, ""
	}
	ifn, poolName, at := strings.Cut(v, "@")
	var found []string
	var fromPool pool.Pool
	for _, a := range addrs {
		if !a.Enabled() || a.Get("interface").Str() != ifn {
			continue
		}
		if at && a.Get("from-pool").Str() != poolName {
			continue
		}
		if waitsForPool(a) {
			continue
		}
		p, err := netip.ParsePrefix(a.Get("address").Str())
		if err != nil || !p.Addr().Is6() || p.Addr().IsLinkLocalUnicast() || p.Addr().IsLoopback() {
			continue
		}
		found = append(found, p.Addr().String())
		if pc, ok := pieces[a.ID]; ok {
			fromPool = pools[pc.Pool]
		}
	}
	switch len(found) {
	case 0:
		if at {
			return "", pool.Pool{}, "waiting-for-address: " + ifn + " has no address from " + poolName
		}
		return "", pool.Pool{}, "waiting-for-address: " + ifn + " has no global IPv6 address"
	case 1:
		return found[0], fromPool, ""
	}
	return "", pool.Pool{}, fmt.Sprintf("%s has %d global IPv6 addresses", ifn, len(found))
}

// boxAddrIn is the box's own address on an interface inside a prefix, with the prefix's length,
// for AdvRouterAddr, or nothing.
func boxAddrIn(addrs []schema.EffRow, iface string, p netip.Prefix) netip.Prefix {
	for _, a := range addrs {
		if !a.Enabled() || a.Get("interface").Str() != iface || waitsForPool(a) {
			continue
		}
		ap, err := netip.ParsePrefix(a.Get("address").Str())
		if err == nil && p.Contains(ap.Addr()) {
			return netip.PrefixFrom(ap.Addr(), p.Bits())
		}
	}
	return netip.Prefix{}
}

func parseHex(s string) (uint64, bool) {
	var n uint64
	if s == "" || len(s) > 16 {
		return 0, false
	}
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= '0' && r <= '9':
			n = n<<4 | uint64(r-'0')
		case r >= 'a' && r <= 'f':
			n = n<<4 | uint64(r-'a'+10)
		default:
			return 0, false
		}
	}
	return n, true
}

// vmacDevice is the macvlan radvd advertises on for an interface, or "": when the interface is the
// parent of an IPv6 instance with a virtual MAC whose link-local VIP is the first ra-src-address,
// as E-HA-7 has it on a pair (A-3177). keepalived puts the VIP on the macvlan, so on the parent
// radvd would have no such address and send nothing; on the macvlan the advertisements leave from the
// VIP and the virtual MAC, on the master alone, and move with it.
func vmacDevice(e *schema.Effective, iface string, src []string) string {
	if len(src) == 0 {
		return ""
	}
	want, err := netip.ParseAddr(src[0])
	if err != nil {
		return ""
	}
	macvlans := schemaha.VMACs(e)[iface]
	if len(macvlans) == 0 {
		return ""
	}
	for _, r := range e.Rows(schemaha.VRRPPath) {
		m := schemaha.VMAC(r)
		if !r.Enabled() || r.Get("interface").Str() != iface || schemaha.Family(r) != 6 || !slices.Contains(macvlans, m) {
			continue
		}
		for _, it := range r.Get("virtual-address").Items() {
			a, err := netip.ParsePrefix(it.Str())
			if err != nil {
				aa, err2 := netip.ParseAddr(it.Str())
				if err2 != nil {
					continue
				}
				a = netip.PrefixFrom(aa, 128)
			}
			if a.Addr().IsLinkLocalUnicast() && a.Addr() == want {
				return m
			}
		}
	}
	return ""
}
