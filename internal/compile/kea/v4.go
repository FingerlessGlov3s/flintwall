package kea

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
	"flintwall.org/flintwall/internal/schema/ipcfg"
)

// compile4 builds kea-dhcp4's config, or nil when no server has anything to serve.
func compile4(in Input, out *Output) (obj, error) {
	e := in.Eff
	s := settingsRow(e, 4)
	opts := newOptionSet(in, 4)
	userClasses, drops, lim := classRows(in, 4, opts, out)
	pools := byName(enabled(e.Rows(dhcpsrv.PoolPath)))
	var subnets, shared, genClasses []any
	var ifaces []string
	ping, bootp := false, false
	for _, srv := range sortedRows(e.Rows(dhcpsrv.ServerPath), "name") {
		st := Served{Family: 4, Name: srv.Get("name").Str(), Iface: srv.Get("interface").Str(), State: "running"}
		if !srv.Enabled() {
			st.State = "disabled"
			out.Servers[srv.ID] = st
			continue
		}
		// Blocked clients are dropped on this server's packets whatever its state.
		drops = blockDrops(e, srv, 4, drops)
		addrs, exists := in.interfaceAddrs(st.Iface, 4)
		if !exists {
			st.State, st.Why = "waiting-for-interface", st.Iface+" doesn't exist"
			out.Servers[srv.ID] = st
			continue
		}
		relays := strs(srv.Get("relay"))
		var nets []schema.EffRow
		for _, n := range dhcpsrv.ServedNetworks(e.Config, schemaRow(e, dhcpsrv.ServerPath, srv.ID)) {
			if r, ok := e.Row(dhcpsrv.NetworkPath, n.ID); ok {
				nets = append(nets, r)
			}
		}
		if len(nets) == 0 {
			st.State, st.Why = "waiting-for-network", "no /ip/dhcp-server/network covers its pool, interface or relays"
			out.Servers[srv.ID] = st
			continue
		}
		// What a pool or a static lease gets, beyond the subnet's own: generated classes, each
		// limited to this server's packets.
		srvTest := ifaceTest(st.Iface, relays, 4)
		var poolClass []string
		policy := srv.Get("unknown-client-policy").Str()
		if policy == "deny" {
			poolClass = append(poolClass, "member('KNOWN')")
		}
		switch srv.Get("bootp-support").Str() {
		case "none":
			drops = append(drops, and([]string{"member('BOOTP')", srvTest}))
		case "static":
			bootp = true
			poolClass = append(poolClass, "not member('BOOTP')")
		case "dynamic":
			bootp = true
		}
		if policy == "parking" {
			name := fmt.Sprintf("fw-park-%s", srv.ID)
			genClasses = append(genClasses, obj{"name": name, "test": and([]string{"not member('KNOWN')", srvTest}),
				"valid-lifetime": secs(srv.Get("parking-lease-time")), "min-valid-lifetime": secs(srv.Get("parking-lease-time")),
				"max-valid-lifetime": secs(srv.Get("parking-lease-time"))})
		}
		var subs []any
		for _, n := range nets {
			id, ok := e.ID(schema.PoolDHCPSubnet, n.ID)
			if !ok {
				continue
			}
			prefix, _ := netip.ParsePrefix(n.Get("address").Str())
			sub := obj{"id": id, "subnet": prefix.String()}
			self := selfAddr(addrs, prefix, relays)
			vip := false
			if v, ok := vipSelf4(haVIPs(e, srv.Get("interface").Str()), prefix); ok {
				self, vip = v, true
			}
			sn := Subnet{ID: id, Prefix: prefix, Network: n.ID}
			if od := networkOptions(n, self, vip, opts, ipcfg.InterfaceDomain(e, srv.Get("interface").Str(), 4)); len(od) > 0 {
				sub["option-data"] = od
			}
			bootFields(sub, n)
			// Pools: the server's ranges that fall in this network.
			var plist []any
			if p, ok := pools[srv.Get("address-pool").Str()]; ok {
				classes := poolClass
				if pc := strs(p.Get("classes")); len(pc) > 0 {
					var alts []string
					for _, c := range pc {
						alts = append(alts, "member('"+ClassName(c)+"')")
					}
					classes = append(append([]string(nil), poolClass...), or(alts))
				}
				for _, rg := range strs(p.Get("ranges")) {
					first, last, ok := dhcpsrv.RangeBounds(rg)
					if !ok || !prefix.Contains(first) {
						continue
					}
					text := first.String() + " - " + last.String()
					pl := obj{"pool": text}
					if len(classes) > 0 {
						cname := fmt.Sprintf("fw-pool-%s-%d", srv.ID, id)
						genClasses = appendOnce(genClasses, obj{"name": cname, "test": and(classes)})
						pl["client-classes"] = []any{cname}
					}
					plist = append(plist, pl)
					sn.Pools = append(sn.Pools, rg)
				}
			}
			if len(plist) > 0 {
				sub["pools"] = plist
			}
			res, inPool := reservations4(e, srv, prefix, nets[0].ID == n.ID, plist, opts, &genClasses, &drops)
			if len(res) > 0 {
				sub["reservations"] = res
			}
			sub["reservations-out-of-pool"] = !inPool
			uc := obj{}
			if srv.Get("conflict-detection").Bool() {
				ping = true
				uc["ping-check"] = obj{"enable-ping-check": true, "min-ping-requests": srv.Get("ping-count").Int(),
					"reply-timeout": srv.Get("ping-timeout").Int(), "ping-cltt-secs": secs(srv.Get("ping-skip-recent"))}
			}
			// The network's own lease-max, or else the server's (A-534).
			lm := srv.Get("lease-max")
			if v := n.Get("lease-max"); !v.IsZero() {
				lm = v
			}
			if !lm.IsWord("unlimited") && !lm.IsZero() {
				lim = true
				uc["limits"] = obj{"address-limit": lm.Int()}
			}
			if len(uc) > 0 {
				sub["user-context"] = uc
			}
			subs = append(subs, sub)
			st.Subnets = append(st.Subnets, sn)
		}
		if len(subs) == 0 {
			st.State, st.Why = "waiting-for-network", "its networks have no subnet id yet"
			out.Servers[srv.ID] = st
			continue
		}
		// What's the server's, rather than one network's, goes on the shared network when there
		// are several, or on the one subnet.
		common := obj{"authoritative": srv.Get("authoritative").Bool(), "match-client-id": srv.Get("match-client-id").Bool(),
			"allocator": srv.Get("allocator").Str()}
		lifetimes(common, srv, "lease-time", "min-lease-time", "max-lease-time", "")
		timers(common, srv)
		if v := srv.Get("offer-lifetime"); !v.IsWord("none") {
			common["offer-lifetime"] = secs(v)
		}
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
			var ra []any
			for _, r := range relays {
				ra = append(ra, r)
			}
			common["relay"] = obj{"ip-addresses": ra}
		}
		common["interface"] = st.Iface
		if len(subs) == 1 {
			sub := subs[0].(obj)
			for k, v := range common {
				sub[k] = v
			}
			subnets = append(subnets, sub)
		} else {
			sn := obj{"name": "fw-" + st.Name, "subnet4": subs}
			for k, v := range common {
				sn[k] = v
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
	out.Interfaces4 = ifaces
	o := obj{}
	globals(o, 4, s, in.Paths)
	ic := obj{"interfaces": toAny(ifaces), "dhcp-socket-type": s.Get("socket-type").Str(), "outbound-interface": s.Get("outbound-interface").Str(),
		"service-sockets-require-all": false, "service-sockets-max-retries": 120, "service-sockets-retry-wait-time": 1000, "re-detect": false}
	o["interfaces-config"] = ic
	o["echo-client-id"] = s.Get("echo-client-id").Bool()
	o["host-reservation-identifiers"] = []any{"hw-address", "client-id", "circuit-id"}
	o["compatibility"] = obj{"lenient-option-parsing": s.Get("lenient-option-parsing").Bool(),
		"ignore-dhcp-server-identifier": s.Get("ignore-server-identifier").Bool(),
		"ignore-rai-link-selection":     s.Get("ignore-link-selection").Bool(),
		"exclude-first-last-24":         s.Get("exclude-first-last-24").Bool()}
	o["hooks-libraries"] = hooks(4, s, in.Paths, ping, bootp, lim)
	defs := opts.defs
	if needLegacyRoutes(e) {
		defs = append(defs, obj{"name": "fw-ms-classless-static-route", "code": 249, "type": "binary", "space": "dhcp4"})
	}
	if len(defs) > 0 {
		o["option-def"] = defs
	}
	if in.ProbeMAC != "" {
		if b, err := dhcpsrv.ParseHex(in.ProbeMAC); err == nil {
			drops = append(drops, "pkt4.mac == "+hexBytes(b))
		}
	}
	classes := append(append(append([]any{}, userClasses...), opts.vendor...), genClasses...)
	if len(drops) > 0 {
		classes = append(classes, obj{"name": "DROP", "test": or(drops)})
	}
	if len(classes) > 0 {
		o["client-classes"] = classes
	}
	if len(subnets) > 0 {
		o["subnet4"] = subnets
	}
	if len(shared) > 0 {
		o["shared-networks"] = shared
	}
	return o, nil
}

func schemaRow(e *schema.Effective, path, id string) schema.Row {
	r, _ := e.Config.Row(path, id)
	return r
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

func appendUnique(ss []string, s string) []string {
	for _, x := range ss {
		if x == s {
			return ss
		}
	}
	return append(ss, s)
}

func appendOnce(cs []any, c obj) []any {
	for _, x := range cs {
		if x.(obj)["name"] == c["name"] {
			return cs
		}
	}
	return append(cs, c)
}

// selfAddr is the box's address a network's clients reach it by: its address on the interface in
// that network, else its first on the interface.
func selfAddr(addrs []Addr, p netip.Prefix, relays []string) netip.Addr {
	for _, a := range addrs {
		if p.Contains(a.Prefix.Addr()) {
			return a.Prefix.Addr()
		}
	}
	if len(addrs) > 0 {
		return addrs[0].Prefix.Addr()
	}
	return netip.Addr{}
}

func selfList(v schema.Value, self netip.Addr) []string {
	var out []string
	for _, it := range v.Items() {
		if it.IsWord("self") {
			if self.IsValid() {
				out = append(out, self.String())
			}
			continue
		}
		out = append(out, it.Str())
	}
	return out
}

func needLegacyRoutes(e *schema.Effective) bool {
	for _, n := range enabled(e.Rows(dhcpsrv.NetworkPath)) {
		if n.Get("routes-legacy").Bool() && len(n.Get("routes").Items()) > 0 {
			return true
		}
	}
	return false
}

// networkOptions are a network's options, in Kea's names.
// ifDomain is the interface's domain (A-535), which the domain and the search list take when the
// network sets neither.
func networkOptions(n schema.EffRow, self netip.Addr, vip bool, opts *optionSet, ifDomain string) []any {
	var od []any
	add := func(name, data string) { od = append(od, obj{"name": name, "data": data}) }
	// text is a string option written as hex, not as Kea's comma-separated data, which cuts a value at
	// its first comma.
	text := func(name, s string) { od = append(od, textOption(name, s)) }
	// self as a router is the box's address in the clients' network. Where none of the interface's
	// addresses is in it (clients behind a relay) the address is outside their subnet and no use as a
	// router, so no router is sent for it (A-3952).
	gwSelf := self
	if pfx, err := netip.ParsePrefix(n.Get("address").Str()); err == nil && self.IsValid() && !pfx.Contains(self) {
		gwSelf = netip.Addr{}
	}
	if gw := selfList(n.Get("gateway"), gwSelf); len(gw) > 0 {
		add("routers", strings.Join(gw, ", "))
	}
	if v := n.Get("netmask"); !v.IsWord("auto") {
		m := uint32(0)
		if bits := int(v.Int()); bits > 0 {
			m = uint32(0xffffffff) << (32 - bits)
		}
		add("subnet-mask", netip.AddrFrom4([4]byte{byte(m >> 24), byte(m >> 16), byte(m >> 8), byte(m)}).String())
	}
	if !n.Get("dns-none").Bool() {
		if dns := selfList(n.Get("dns-server"), self); len(dns) > 0 {
			add("domain-name-servers", strings.Join(dns, ", "))
		}
	}
	if ntp := selfList(n.Get("ntp-server"), self); len(ntp) > 0 {
		add("ntp-servers", strings.Join(ntp, ", "))
	}
	if d := n.Get("domain").Str(); d != "" {
		add("domain-name", d)
	} else if ifDomain != "" {
		add("domain-name", ifDomain)
	}
	if ds := strs(n.Get("domain-search")); len(ds) > 0 {
		add("domain-search", strings.Join(ds, ", "))
	} else if ifDomain != "" {
		add("domain-search", ifDomain)
	}
	if rs := strs(n.Get("routes")); len(rs) > 0 {
		var parts []string
		for _, r := range rs {
			p, gw, _ := dhcpsrv.ParseRoute(r)
			parts = append(parts, p.String()+" - "+gw.String())
		}
		add("classless-static-route", strings.Join(parts, ", "))
		if n.Get("routes-legacy").Bool() {
			od = append(od, obj{"name": "fw-ms-classless-static-route", "csv-format": false, "data": legacyRoutes(rs)})
		}
	}
	if v := n.Get("mtu"); !v.IsWord("none") {
		add("interface-mtu", strconv.FormatInt(v.Int(), 10))
	}
	if ws := strs(n.Get("wins-server")); len(ws) > 0 {
		add("netbios-name-servers", strings.Join(ws, ", "))
	}
	if v := n.Get("server-identifier"); !v.IsWord("auto") {
		add("dhcp-server-identifier", v.Str())
	} else if vip {
		// On a network with a virtual address the server is the VIP, not whichever box holds it: the
		// identifier a client unicasts its renewals to has to be the address the active box answers
		// on, or a takeover leaves every renewal unanswered until the client rebinds.
		add("dhcp-server-identifier", self.String())
	}
	if v := n.Get("ipv6-only-preferred"); !v.IsWord("none") {
		add("v6-only-preferred", strconv.FormatInt(secs(v), 10))
	}
	if v := n.Get("captive-portal-url").Str(); v != "" {
		text("v4-captive-portal", v)
	}
	if v := n.Get("tftp-server-name").Str(); v != "" {
		text("tftp-server-name", v)
	}
	if n.Get("boot-file-option").Bool() {
		text("boot-file-name", n.Get("boot-file-name").Str())
	}
	return append(od, opts.data(strs(n.Get("dhcp-options")))...)
}

// legacyRoutes encodes routes as option 121's wire form, for option 249, which Kea doesn't know.
func legacyRoutes(rs []string) string {
	var b []byte
	for _, r := range rs {
		p, gw, err := dhcpsrv.ParseRoute(r)
		if err != nil {
			continue
		}
		a := p.Addr().As4()
		b = append(b, byte(p.Bits()))
		b = append(b, a[:(p.Bits()+7)/8]...)
		g := gw.As4()
		b = append(b, g[:]...)
	}
	return hex.EncodeToString(b)
}

func bootFields(o obj, r schema.EffRow) {
	if v := r.Get("next-server"); !v.IsWord("none") && !v.IsZero() {
		o["next-server"] = v.Str()
	}
	if v := r.Get("boot-file-name").Str(); v != "" {
		o["boot-file-name"] = v
	}
	if v := r.Get("boot-server-name").Str(); v != "" {
		o["server-hostname"] = v
	}
}

// reservations4 are a server's static leases in one network: those whose address is in it, and on
// the first network those with no address. It reports whether any fixed address is in a pool.
func reservations4(e *schema.Effective, srv schema.EffRow, p netip.Prefix, first bool, pools []any, opts *optionSet, gen *[]any, drops *[]string) ([]any, bool) {
	var out []any
	inPool := false
	madeLT := map[string]bool{}
	for _, l := range e.Rows(dhcpsrv.LeasePath) {
		if !l.Enabled() || l.Get("server").Str() != srv.Get("name").Str() {
			continue
		}
		addr := l.Get("address").Str()
		if addr != "" && !addrIn(p, addr) || addr == "" && !first {
			continue
		}
		if l.Get("block-access").Bool() {
			continue // the DROP class holds it: blockDrops
		}
		r := obj{}
		switch {
		case !l.Get("mac-address").IsZero():
			r["hw-address"] = l.Get("mac-address").Str()
		case !l.Get("client-id").IsZero():
			r["client-id"] = l.Get("client-id").Str()
		case !l.Get("agent-circuit-id").IsZero():
			r["circuit-id"] = dhcpsrv.FormatHex(dhcpsrv.AgentIDBytes(l.Get("agent-circuit-id").Str()))
		default:
			continue
		}
		if addr != "" {
			r["ip-address"] = addr
			a, _ := netip.ParseAddr(addr)
			for _, pl := range pools {
				if first, last, ok := dhcpsrv.RangeBounds(strings.ReplaceAll(pl.(obj)["pool"].(string), " ", "")); ok && !a.Less(first) && !last.Less(a) {
					inPool = true
				}
			}
		}
		if h := l.Get("host-name").Str(); h != "" {
			r["hostname"] = h
		}
		var classes []any
		for _, c := range strs(l.Get("classes")) {
			classes = append(classes, ClassName(c))
		}
		if v := l.Get("lease-time"); !v.IsWord("server") && !v.IsZero() {
			// One class for each lifetime, not for each lease: the config grows with the lifetimes
			// in use, and the scan for a class already made is skipped for one this call has made.
			name := fmt.Sprintf("fw-lt-%d", secs(v))
			if !madeLT[name] {
				madeLT[name] = true
				*gen = appendOnce(*gen, obj{"name": name, "valid-lifetime": secs(v), "min-valid-lifetime": secs(v), "max-valid-lifetime": secs(v)})
			}
			classes = append(classes, name)
		}
		if len(classes) > 0 {
			r["client-classes"] = classes
		}
		od := opts.data(strs(l.Get("dhcp-options")))
		if rs := strs(l.Get("routes")); len(rs) > 0 {
			var parts []string
			for _, rt := range rs {
				pp, gw, _ := dhcpsrv.ParseRoute(rt)
				parts = append(parts, pp.String()+" - "+gw.String())
			}
			od = append(od, obj{"name": "classless-static-route", "data": strings.Join(parts, ", ")})
		}
		if len(od) > 0 {
			r["option-data"] = od
		}
		bootFields(r, l)
		out = append(out, r)
	}
	return out, inPool
}
