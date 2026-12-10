package kea

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
	"flintwall.org/flintwall/internal/schema/ipcfg"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// RFC 9096 L-16's caps on what's handed out from a delegated prefix.
const (
	capPreferred = 2700 * time.Second
	capValid     = 5400 * time.Second
	// Slots is how many subnets an IPv6 server can have: one per /64 of its interface, the last
	// kept for a server with none.
	Slots = 8
)

// ula is fc00::/7.
var ula = netip.MustParsePrefix("fc00::/7")

// sixtyFours are the /64s an interface's addresses are in, that aren't going away, ULA first.
func sixtyFours(addrs []Addr, which string) []Addr {
	seen := map[netip.Prefix]bool{}
	var out []Addr
	for _, a := range addrs {
		p := a.Prefix
		if p.Bits() != 64 || p.Addr().IsLinkLocalUnicast() || a.Deprecated || !p.Addr().Is6() {
			continue
		}
		isULA := ula.Contains(p.Addr())
		if which == "global" && isULA || which == "ula" && !isULA {
			continue
		}
		m := p.Masked()
		if seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, Addr{Prefix: m, Preferred: a.Preferred, Valid: a.Valid, Static: a.Static})
	}
	sort.SliceStable(out, func(i, j int) bool {
		ui, uj := ula.Contains(out[i].Prefix.Addr()), ula.Contains(out[j].Prefix.Addr())
		if ui != uj {
			return ui
		}
		return out[i].Prefix.Addr().Less(out[j].Prefix.Addr())
	})
	return out
}

// capLife is a configured lifetime, capped for a prefix that came from a delegation: by RFC 9096's
// cap, and by what's left of it, rounded down to five minutes so the config only changes that
// often as it runs down.
func capLife(cfg int64, left time.Duration, static bool, cap time.Duration) int64 {
	if static || left == 0 {
		return cfg
	}
	if c := int64(cap.Seconds()); cfg > c {
		cfg = c
	}
	if l := int64(left.Seconds()); l < cfg {
		l -= l % 300
		if l < 0 {
			l = 0
		}
		cfg = l
	}
	return cfg
}

// delegatePrefix resolves a server's delegate-pool, with what's left of its lifetimes.
func (in Input) delegatePrefix(v string) (netip.Prefix, time.Duration, time.Duration, bool, bool) {
	if p, err := netip.ParsePrefix(v); err == nil {
		return p, 0, 0, true, true
	}
	if in.Pools != nil {
		if p, pref, valid, ok := in.Pools(v); ok {
			return p, pref, valid, false, true
		}
	}
	for _, r := range in.Eff.Rows("/ipv6/pool") {
		if r.Get("name").Str() == v {
			if p, err := netip.ParsePrefix(r.Get("prefix").Str()); err == nil {
				return p, 0, 0, true, true
			}
		}
	}
	return netip.Prefix{}, 0, 0, false, false
}

// ownSixtyFours are every /64 the box uses, from every interface's addresses and the config, so
// none is delegated.
func (in Input) ownSixtyFours() []netip.Prefix {
	var out []netip.Prefix
	add := func(p netip.Prefix) {
		if p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() {
			b := p.Bits()
			if b > 64 {
				b = 64
			}
			out = append(out, netip.PrefixFrom(p.Addr(), b).Masked())
		}
	}
	for _, as := range in.Addrs {
		for _, a := range as {
			add(a.Prefix)
		}
	}
	for _, r := range ipfam.EffAddresses(in.Eff) {
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && r.Enabled() && r.Get("from-pool").Str() == "" {
			add(p)
		}
	}
	return out
}

// carve splits a prefix into the fewest aligned prefixes, no longer than length, that hold none
// of the excluded prefixes: what can be delegated from it.
func carve(p netip.Prefix, length int, excluded []netip.Prefix) []netip.Prefix {
	hit := false
	for _, x := range excluded {
		if p.Overlaps(x) {
			hit = true
			break
		}
	}
	if !hit {
		return []netip.Prefix{p}
	}
	if p.Bits() >= length {
		return nil
	}
	lo := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	hiAddr := p.Addr().As16()
	bit := p.Bits()
	hiAddr[bit/8] |= 0x80 >> (bit % 8)
	hi := netip.PrefixFrom(netip.AddrFrom16(hiAddr), p.Bits()+1)
	return append(carve(lo, length, excluded), carve(hi, length, excluded)...)
}

// withHost puts a host part into a /64.
func withHost(p netip.Prefix, host string) (netip.Addr, bool) {
	h, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	a, hb := p.Addr().As16(), h.As16()
	copy(a[8:], hb[8:])
	return netip.AddrFrom16(a), true
}

// nth is the id-th prefix of a length within p.
func nth(p netip.Prefix, length int, id uint64) (netip.Prefix, bool) {
	bits := length - p.Bits()
	if bits < 0 || bits < 64 && id >= 1<<uint(bits) {
		return netip.Prefix{}, false
	}
	a := p.Addr().As16()
	// Write id into the bits between p's length and length.
	for i := 0; i < bits; i++ {
		if id&(1<<uint(bits-1-i)) == 0 {
			continue
		}
		pos := p.Bits() + i
		a[pos/8] |= 0x80 >> (pos % 8)
	}
	return netip.PrefixFrom(netip.AddrFrom16(a), length), true
}

func compile6(in Input, out *Output) (obj, error) {
	e := in.Eff
	s := settingsRow(e, 6)
	opts := newOptionSet(in, 6)
	userClasses, drops, lim := classRows(in, 6, opts, out)
	var subnets, shared, genClasses []any
	var ifaces []string
	// The virtual addresses of every server row's interface, on an HA pair, read from the config: not
	// from the servers that compiled as running, or the pair's DUID would change when an interface comes
	// or goes, and every client's Renew would be discarded.
	haVIP6 := pairVIPs6(e)
	own := in.ownSixtyFours()
	for _, srv := range sortedRows(e.Rows(dhcpsrv.Server6Path), "name") {
		st := Served{Family: 6, Name: srv.Get("name").Str(), Iface: srv.Get("interface").Str(), State: "running"}
		if !srv.Enabled() {
			st.State = "disabled"
			out.Servers[srv.ID] = st
			continue
		}
		// Blocked clients are dropped whatever the server's state or addressing: a server with no /64
		// (delegation only, or waiting for a prefix) must not delegate to a client it blocks.
		drops = blockDrops(e, srv, 6, drops)
		addrs, exists := in.interfaceAddrs(st.Iface, 6)
		if !exists {
			st.State, st.Why = "waiting-for-interface", st.Iface+" doesn't exist"
			out.Servers[srv.ID] = st
			continue
		}
		base, ok := e.ID(schema.PoolDHCPSubnet, srv.ID)
		if !ok {
			st.State, st.Why = "waiting-for-prefix", "no subnet id yet"
			out.Servers[srv.ID] = st
			continue
		}
		relays := strs(srv.Get("relay"))
		srvTest := ifaceTest(st.Iface, relays, 6)
		var poolClass []string
		policy := srv.Get("unknown-client-policy").Str()
		if policy == "deny" {
			poolClass = append(poolClass, "member('KNOWN')")
		}
		if policy == "parking" {
			t := secs(srv.Get("parking-lease-time"))
			genClasses = append(genClasses, obj{"name": "fw-park-" + srv.ID, "test": and([]string{"not member('KNOWN')", srvTest}),
				"valid-lifetime": t, "min-valid-lifetime": t, "max-valid-lifetime": t, "preferred-lifetime": t, "min-preferred-lifetime": t, "max-preferred-lifetime": t})
		}
		var classNames []any
		if len(poolClass) > 0 {
			name := "fw-pool-" + srv.ID
			genClasses = append(genClasses, obj{"name": name, "test": and(poolClass)})
			classNames = []any{name}
		}
		nets := sixtyFours(addrs, srv.Get("address-prefixes").Str())
		dynamic := false
		for _, n := range nets {
			if !n.Static && n.Valid > 0 {
				dynamic = true
			}
		}
		self := selfAddrs6(addrs)
		if v := vipSelf6(haVIPs(e, srv.Get("interface").Str())); len(v) > 0 {
			self = v
		}
		var subs []any
		pref, valid := secs(srv.Get("preferred-lifetime")), secs(srv.Get("valid-lifetime"))
		for i, n := range nets {
			if i >= Slots-1 {
				break
			}
			id := base*Slots + uint32(i)
			sub := obj{"id": id, "subnet": n.Prefix.String()}
			sn := Subnet{ID: id, Prefix: n.Prefix}
			sub["preferred-lifetime"] = capLife(pref, n.Preferred, n.Static, capPreferred)
			sub["valid-lifetime"] = capLife(valid, n.Valid, n.Static, capValid)
			if srv.Get("addresses").Bool() {
				rng := strings.SplitN(srv.Get("address-range").Str(), "-", 2)
				first, ok1 := withHost(n.Prefix, rng[0])
				last, ok2 := withHost(n.Prefix, rng[1])
				if ok1 && ok2 {
					pl := obj{"pool": first.String() + " - " + last.String()}
					if classNames != nil {
						pl["client-classes"] = classNames
					}
					sub["pools"] = []any{pl}
					sn.Pools = append(sn.Pools, first.String()+"-"+last.String())
				}
			}
			if res := reservations6(e, srv, n.Prefix, false, netip.Prefix{}, opts, &genClasses, &drops); len(res) > 0 {
				sub["reservations"] = res
			}
			subs = append(subs, sub)
			st.Subnets = append(st.Subnets, sn)
		}
		// Delegation: the pool's prefix, less every /64 the box uses and those excluded.
		var pdPools []any
		var pdRes []any
		var nothingLeft string // the delegation holds no prefix of delegate-length once the box's /64s are out
		var delegWait string  // the delegation waits for a prefix; the /64s may still be served
		var ignored []string  // excludes past the end of the pool
		var withheld []string // reserved prefixes on an excluded /64
		if dp := srv.Get("delegate-pool"); !dp.IsWord("none") {
			st.Delegates = true
			p, pl, vl, static, ok := in.delegatePrefix(dp.Str())
			if !ok || !p.IsValid() {
				delegWait = "delegate-pool " + dp.Str() + " has no prefix yet"
			} else {
				length := int(srv.Get("delegate-length").Int())
				var excluded []netip.Prefix
				for _, o := range own {
					if p.Overlaps(o) {
						excluded = append(excluded, o)
					}
				}
				for _, x := range strs(srv.Get("delegate-exclude")) {
					n, _ := strconv.ParseUint(x, 16, 64)
					if q, ok := nth(p, 64, n); ok {
						excluded = append(excluded, q)
					} else {
						ignored = append(ignored, x)
					}
				}
				st.Delegate, st.Exclude = p, excluded
				st.DelegateLen = length
				for _, q := range carve(p, length, excluded) {
					if q.Bits() > length {
						continue
					}
					pp := obj{"prefix": q.Addr().String(), "prefix-len": q.Bits(), "delegated-len": length}
					if classNames != nil {
						pp["client-classes"] = classNames
					}
					pdPools = append(pdPools, pp)
				}
				if len(pdPools) == 0 {
					nothingLeft = fmt.Sprintf("the delegation %s has no /%d left after the /64s the box uses and those excluded, so nothing can be delegated", p, length)
				}
				pdRes = reservations6(e, srv, netip.Prefix{}, true, p, opts, &genClasses, &drops)
				// A reserved prefix is delegated whether or not a pool holds it, so one on a /64 the box
				// uses or that is excluded is dropped, and the status says so.
				pdRes, withheld = dropExcluded(pdRes, excluded)
				if !static {
					dynamic = true
					// A delegation still valid but no longer preferred is delegated deprecated.
					if pl <= 0 {
						pref = 0
					} else {
						pref = capLife(pref, pl, false, capPreferred)
					}
					valid = capLife(valid, vl, false, capValid)
				}
			}
		}
		var notes []string
		if nothingLeft != "" {
			notes = append(notes, nothingLeft)
		}
		for _, w := range withheld {
			notes = append(notes, "the reserved prefix "+w+" covers a /64 the box uses or delegate-exclude keeps back, so it is not delegated")
		}
		if len(ignored) > 0 {
			notes = append(notes, "delegate-exclude "+strings.Join(ignored, ", ")+" is outside the delegate-pool and ignored")
		}
		if len(subs) == 0 {
			// A server with no /64 on its interface, delegating or only answering for options,
			// still needs a subnet for Kea to pick by the interface.
			sp := st.Delegate
			if !sp.IsValid() {
				if delegWait != "" {
					st.State, st.Why = "waiting-for-prefix", strings.Join(append([]string{delegWait}, notes...), "; ")
				} else if st.State == "running" {
					st.State, st.Why = "waiting-for-prefix", st.Iface+" has no IPv6 /64 and nothing to delegate"
				}
				out.Servers[srv.ID] = st
				continue
			}
			id := base*Slots + Slots - 1
			subs = append(subs, obj{"id": id, "subnet": sp.String(), "preferred-lifetime": pref, "valid-lifetime": valid})
			st.Subnets = append(st.Subnets, Subnet{ID: id, Prefix: sp})
		}
		if delegWait != "" { // serving /64s, so running: only the delegation waits
			notes = append([]string{delegWait}, notes...)
		}
		if len(notes) > 0 && st.State == "running" {
			st.Why = strings.Join(notes, "; ")
		}
		first := subs[0].(obj)
		if (len(pdPools) > 0 || len(pdRes) > 0) && len(st.Subnets) > 0 && st.Subnets[0].ID != base*Slots+Slots-1 {
			// With /64s to serve, the delegation goes in a subnet of its own, the delegation's prefix,
			// as the case with no /64 does: Kea has no lifetimes for a pd-pool, so on a /64's subnet the
			// delegation's cap fell on that /64's addresses, and a deprecated delegation gave a static
			// ULA address a preferred lifetime of 0. The subnets share a network, from which
			// Kea allocates addresses and prefixes.
			id := base*Slots + Slots - 1
			pd := obj{"id": id, "subnet": st.Delegate.String(), "preferred-lifetime": pref, "valid-lifetime": valid}
			subs = append(subs, pd)
			st.Subnets = append(st.Subnets, Subnet{ID: id, Prefix: st.Delegate})
			first = pd
		}
		if len(pdPools) > 0 {
			first["pd-pools"] = pdPools
		}
		if len(pdRes) > 0 {
			// Kea takes one reservation per client in a subnet, so a delegation joins the
			// client's address reservation there, if it has one.
			res := asList(first["reservations"])
			for _, x := range pdRes {
				xo := x.(obj)
				merged := false
				for _, y := range res {
					yo := y.(obj)
					if yo["duid"] == xo["duid"] && yo["hw-address"] == xo["hw-address"] {
						yo["prefixes"], merged = xo["prefixes"], true
					}
				}
				if !merged {
					res = append(res, xo)
				}
			}
			first["reservations"] = res
		}
		common := obj{"rapid-commit": srv.Get("rapid-commit").Bool(), "allocator": srv.Get("allocator").Str(),
			"pd-allocator": srv.Get("pd-allocator").Str(), "interface": st.Iface}
		// The configured lifetimes go beside their bounds, as Kea wants them at one level; each
		// subnet keeps its own, capped by its prefix.
		common["preferred-lifetime"], common["valid-lifetime"] = secs(srv.Get("preferred-lifetime")), secs(srv.Get("valid-lifetime"))
		for _, kv := range [][2]string{{"min-preferred-lifetime", "min-preferred-lifetime"}, {"max-preferred-lifetime", "max-preferred-lifetime"},
			{"min-valid-lifetime", "min-valid-lifetime"}, {"max-valid-lifetime", "max-valid-lifetime"}} {
			if v := srv.Get(kv[0]); !v.IsWord("none") && !v.IsZero() {
				common[kv[1]] = secs(v)
			}
		}
		timers(common, srv)
		if t := srv.Get("cache-threshold").Int(); t > 0 {
			common["cache-threshold"] = fraction(t, 100)
			if v := srv.Get("cache-max-age"); !v.IsWord("unlimited") {
				common["cache-max-age"] = secs(v)
			}
		} else {
			common["cache-threshold"] = fraction(0, 1)
		}
		if cs := strs(srv.Get("allowed-classes")); len(cs) > 0 {
			var names []any
			for _, c := range cs {
				names = append(names, ClassName(c))
			}
			common["client-classes"] = names
		}
		if len(relays) > 0 {
			common["relay"] = obj{"ip-addresses": toAny(relays)}
		}
		common["option-data"] = options6(srv, self, dynamic, opts, ipcfg.InterfaceDomain(e, srv.Get("interface").Str(), 6))
		uc := obj{}
		l := obj{}
		if v := srv.Get("lease-max"); !v.IsWord("unlimited") && !v.IsZero() {
			l["address-limit"] = v.Int()
		}
		if v := srv.Get("delegation-max"); !v.IsWord("unlimited") && !v.IsZero() {
			l["prefix-limit"] = v.Int()
		}
		if len(l) > 0 {
			uc["limits"] = l
			lim = true
		}
		if len(subs) == 1 {
			sub := subs[0].(obj)
			for k, v := range common {
				if _, own := sub[k]; !own {
					sub[k] = v
				}
			}
			if len(uc) > 0 {
				sub["user-context"] = uc
			}
			subnets = append(subnets, sub)
		} else {
			sn := obj{"name": "fw-" + st.Name, "subnet6": subs}
			for k, v := range common {
				sn[k] = v
			}
			if len(uc) > 0 {
				for _, x := range subs {
					x.(obj)["user-context"] = uc
				}
			}
			shared = append(shared, sn)
		}
		ifaces = appendUnique(ifaces, st.Iface)
		out.Servers[srv.ID] = st
	}
	if len(subnets) == 0 && len(shared) == 0 {
		return nil, nil
	}
	sort.Strings(ifaces)
	out.Interfaces6 = ifaces
	o := obj{}
	globals(o, 6, s, in.Paths)
	o["interfaces-config"] = obj{"interfaces": toAny(ifaces), "service-sockets-require-all": false,
		"service-sockets-max-retries": 120, "service-sockets-retry-wait-time": 1000, "re-detect": false}
	o["host-reservation-identifiers"] = []any{"duid", "hw-address"}
	o["mac-sources"] = []any{"any"}
	sid := obj{"type": s.Get("server-duid-type").Str(), "persist": true}
	if sid["type"] == "EN" {
		sid["enterprise-id"] = s.Get("server-duid-enterprise-id").Int()
		if v := s.Get("server-duid-identifier").Str(); v != "" {
			sid["identifier"] = strings.ReplaceAll(v, ":", "")
		}
	}
	if len(haVIP6) > 0 {
		sid = haServerDUID(s, haVIP6)
	}
	o["server-id"] = sid
	o["compatibility"] = obj{"lenient-option-parsing": s.Get("lenient-option-parsing").Bool()}
	o["hooks-libraries"] = hooks(6, s, in.Paths, false, false, lim)
	if len(opts.defs) > 0 {
		o["option-def"] = opts.defs
	}
	classes := append(append(append([]any{}, userClasses...), opts.vendor...), genClasses...)
	if len(drops) > 0 {
		classes = append(classes, obj{"name": "DROP", "test": or(drops)})
	}
	if len(classes) > 0 {
		o["client-classes"] = classes
	}
	if len(subnets) > 0 {
		o["subnet6"] = subnets
	}
	if len(shared) > 0 {
		o["shared-networks"] = shared
	}
	return o, nil
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

// selfAddrs6 are the box's addresses on an interface clients can use as a DNS or NTP server:
// global and ULA, not deprecated, ULA first.
func selfAddrs6(addrs []Addr) []string {
	var ulas, globals []string
	for _, a := range addrs {
		ad := a.Prefix.Addr()
		if ad.IsLinkLocalUnicast() || a.Deprecated || !ad.Is6() {
			continue
		}
		if ula.Contains(ad) {
			ulas = append(ulas, ad.String())
		} else {
			globals = append(globals, ad.String())
		}
	}
	sort.Strings(ulas)
	sort.Strings(globals)
	return append(ulas, globals...)
}

// ifDomain is the interface's domain, the search list when the server sets none (A-535).
func options6(srv schema.EffRow, self []string, dynamic bool, opts *optionSet, ifDomain string) []any {
	var od []any
	add := func(name, data string) { od = append(od, obj{"name": name, "data": data}) }
	text := func(name, s string) { od = append(od, textOption(name, s)) }
	expand := func(v schema.Value) []string {
		var out []string
		for _, it := range v.Items() {
			if it.IsWord("self") {
				out = append(out, self...)
			} else {
				out = append(out, it.Str())
			}
		}
		return out
	}
	if dns := expand(srv.Get("dns-server")); len(dns) > 0 {
		add("dns-servers", strings.Join(dns, ", "))
	}
	if ds := strs(srv.Get("domain-search")); len(ds) > 0 {
		add("domain-search", strings.Join(ds, ", "))
	} else if d := ifDomain; d != "" {
		// The interface's domain (A-535).
		add("domain-search", d)
	}
	if ntp := expand(srv.Get("ntp-server")); len(ntp) > 0 {
		add("sntp-servers", strings.Join(ntp, ", "))
		od = append(od, obj{"name": "ntp-server"})
		for _, a := range ntp {
			od = append(od, obj{"name": "ntp-server-address", "space": "v6-ntp-server-suboptions", "data": a})
		}
	}
	switch v := srv.Get("information-refresh-time"); {
	case v.IsWord("auto"):
		if dynamic {
			add("information-refresh-time", "14400")
		}
	case v.IsWord("none"):
	default:
		add("information-refresh-time", strconv.FormatInt(secs(v), 10))
	}
	if v := srv.Get("captive-portal-url").Str(); v != "" {
		text("v6-captive-portal", v)
	}
	if p := srv.Get("preference").Int(); p > 0 {
		add("preference", strconv.FormatInt(p, 10))
	}
	if srv.Get("address-registration").Bool() {
		od = append(od, obj{"name": "addr-reg-enable", "always-send": true})
	}
	return append(od, opts.data(strs(srv.Get("dhcp-options")))...)
}

// dropExcluded takes out of the delegation's reservations any prefix that overlaps an excluded /64, and
// names each one it took out.
func dropExcluded(res []any, excluded []netip.Prefix) (kept []any, dropped []string) {
	for _, r := range res {
		bad := ""
		for _, s := range asStrings(r.(obj)["prefixes"]) {
			q, err := netip.ParsePrefix(s)
			if err != nil {
				continue
			}
			for _, x := range excluded {
				if q.Overlaps(x) {
					bad = s
				}
			}
		}
		if bad != "" {
			dropped = append(dropped, bad)
			continue
		}
		kept = append(kept, r)
	}
	return kept, dropped
}

func asStrings(v any) []string {
	var out []string
	for _, x := range asList(v) {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// reservations6 are a server's static leases: their addresses in one /64, or, for the delegation,
// their prefixes.
func reservations6(e *schema.Effective, srv schema.EffRow, p netip.Prefix, pd bool, pool netip.Prefix, opts *optionSet, gen *[]any, drops *[]string) []any {
	var out []any
	length := int(srv.Get("delegate-length").Int())
	for _, l := range e.Rows(dhcpsrv.Lease6Path) {
		if !l.Enabled() || l.Get("server").Str() != srv.Get("name").Str() {
			continue
		}
		if l.Get("block-access").Bool() {
			continue // the DROP class holds it: blockDrops
		}
		r := obj{}
		if !l.Get("duid").IsZero() {
			r["duid"] = l.Get("duid").Str()
		} else {
			r["hw-address"] = l.Get("mac-address").Str()
		}
		if pd {
			if v := l.Get("prefix-id").Str(); v != "" {
				n, _ := strconv.ParseUint(v, 16, 64)
				if q, ok := nth(pool, length, n); ok {
					r["prefixes"] = []any{q.String()}
				}
			}
			if r["prefixes"] == nil {
				continue
			}
		} else {
			if h := l.Get("address").Str(); h != "" && srv.Get("addresses").Bool() {
				if a, ok := withHost(p, h); ok {
					r["ip-addresses"] = []any{a.String()}
				}
			}
			if h := l.Get("host-name").Str(); h != "" {
				r["hostname"] = h
			}
			var classes []any
			for _, c := range strs(l.Get("classes")) {
				classes = append(classes, ClassName(c))
			}
			if len(classes) > 0 {
				r["client-classes"] = classes
			}
			if od := opts.data(strs(l.Get("dhcp-options"))); len(od) > 0 {
				r["option-data"] = od
			}
		}
		out = append(out, r)
	}
	return out
}

// blockDrops adds the identifier test of each of the server's blocked static leases, limited to
// the server's own packets (srvTest): the same client on another server, or relayed, is not
// blocked.
func blockDrops(e *schema.Effective, srv schema.EffRow, family int, drops []string) []string {
	path := dhcpsrv.LeasePath
	if family == 6 {
		path = dhcpsrv.Lease6Path
	}
	srvTest := ifaceTest(srv.Get("interface").Str(), strs(srv.Get("relay")), family)
	for _, l := range e.Rows(path) {
		if l.Enabled() && l.Get("server").Str() == srv.Get("name").Str() && l.Get("block-access").Bool() {
			if t := identifierTest(l, family); t != "" {
				drops = appendTest(drops, and([]string{t, srvTest}))
			}
		}
	}
	return drops
}

func appendTest(ts []string, t string) []string {
	for _, x := range ts {
		if x == t {
			return ts
		}
	}
	return append(ts, t)
}

var _ = fmt.Sprint
