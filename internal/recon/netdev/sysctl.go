package netdev

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/schema/ipcfg"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// Values are sysctl paths under /proc/sys/net and what they hold.
type Values map[string]string

func b01(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// globalValues gives the box-wide values: fixed knobs, plus conf/all kept neutral and
// conf/default holding what a new interface should start with, per the catalogue. Linux
// combines conf/all and conf/<if> differently per setting, and a neutral conf/all is what
// makes a per-interface row always mean what it says.
// r is /ip/settings' row and r6 /ipv6/settings' (A-5215): each family's knobs come from its own, and the
// socket and TCP knobs the kernel keeps under ipv4 from r.
func globalValues(r, r6 schema.EffRow) Values {
	g := Values{
		"ipv4/tcp_syncookies":                 strindex(r.Get("tcp-syncookies").Str(), "no", "yes", "force"),
		"ipv4/tcp_l3mdev_accept":              b01(r.Get("tcp-l3mdev-accept").Bool()),
		"ipv4/udp_l3mdev_accept":              b01(r.Get("udp-l3mdev-accept").Bool()),
		"ipv4/raw_l3mdev_accept":              b01(r.Get("raw-l3mdev-accept").Bool()),
		"ipv4/fib_multipath_hash_policy":      strindex(r.Get("multipath-hash-policy").Str(), "l3", "l4", "l3-inner", "custom"),
		"ipv6/fib_multipath_hash_policy":      strindex(r6.Get("multipath-hash-policy").Str(), "l3", "l4", "l3-inner", "custom"),
		"ipv4/fib_multipath_use_neigh":        b01(r.Get("multipath-use-neighbor").Bool()),
		"ipv4/ip_nonlocal_bind":               b01(r.Get("ip-nonlocal-bind").Bool()),
		"ipv6/ip_nonlocal_bind":               b01(r6.Get("ip-nonlocal-bind").Bool()),
		"ipv4/ip_no_pmtu_disc":                strindex(r.Get("no-pmtu-disc").Str(), "no", "mode-1", "mode-2", "mode-3"),
		"ipv4/fwmark_reflect":                 b01(r.Get("fwmark-reflect").Bool()),
		"ipv6/fwmark_reflect":                 b01(r6.Get("fwmark-reflect").Bool()),
		"ipv4/icmp_ratelimit":                 r.Get("icmp-rate-limit").String(),
		"ipv4/icmp_errors_use_inbound_ifaddr": b01(r.Get("icmp-errors-use-inbound-address").Bool()),
		"ipv4/icmp_echo_ignore_broadcasts":    b01(r.Get("icmp-echo-ignore-broadcasts").Bool()),
		"ipv4/neigh/default/gc_thresh1":       r.Get("neighbor-gc-thresh1").String(),
		"ipv4/neigh/default/gc_thresh2":       r.Get("neighbor-gc-thresh2").String(),
		"ipv4/neigh/default/gc_thresh3":       r.Get("neighbor-gc-thresh3").String(),
		"ipv6/neigh/default/gc_thresh1":       r6.Get("neighbor-gc-thresh1").String(),
		"ipv6/neigh/default/gc_thresh2":       r6.Get("neighbor-gc-thresh2").String(),
		"ipv6/neigh/default/gc_thresh3":       r6.Get("neighbor-gc-thresh3").String(),
		"ipv4/conf/all/rp_filter":             "0",
		"ipv4/conf/all/arp_ignore":            "0",
		"ipv4/conf/all/arp_announce":          "0",
		"ipv4/conf/all/arp_filter":            "0",
		"ipv4/conf/all/proxy_arp":             "0",
		"ipv4/conf/all/send_redirects":        "0",
		"ipv4/conf/all/secure_redirects":      "0",
		"ipv4/conf/all/log_martians":          "0",
		// The AND-combined settings: all is the neutral value, so an interface means what it says. For
		// accept_redirects that is on while the box forwards (both must be on) and off when it does not
		// (either is enough). A source route is refused unless the global row accepts it, in which case
		// all lets the interfaces decide. IPv6 redirects are the interface's own.
		"ipv4/conf/all/accept_redirects":     b01(r.Get("forward").Bool()),
		"ipv4/conf/all/accept_source_route":  b01(r.Get("accept-source-route").Bool()),
		"ipv6/conf/all/accept_source_route":  map[bool]string{true: "1", false: "-1"}[r6.Get("accept-source-route").Bool()],
		"ipv4/conf/default/secure_redirects": b01(r.Get("secure-redirects").Bool()),
	}
	if rng := r.Get("local-port-range").Items(); len(rng) == 2 {
		g["ipv4/ip_local_port_range"] = rng[0].String() + "\t" + rng[1].String()
	}
	// The kernel's own defaults stand in for a field left unset, so unset puts them back.
	or := func(r schema.EffRow, name, def string) string {
		if v := r.Get(name); !v.IsZero() {
			return v.String()
		}
		return def
	}
	for k, v := range map[string]string{
		"ipv4/tcp_timestamps":                    strindex(r.Get("tcp-timestamps").Str(), "no", "random-offset", "yes"),
		"ipv4/tcp_mtu_probing":                   strindex(r.Get("tcp-mtu-probing").Str(), "no", "on-black-hole", "always"),
		"ipv4/fib_multipath_hash_fields":         r.Get("multipath-hash-fields").String(),
		"ipv6/fib_multipath_hash_fields":         r6.Get("multipath-hash-fields").String(),
		"ipv4/ip_local_reserved_ports":           canonPorts(strList(r.Get("local-reserved-ports"))),
		"ipv4/ip_unprivileged_port_start":        r.Get("unprivileged-port-start").String(),
		"ipv4/ip_dynaddr":                        strindex(r.Get("ip-dynaddr").Str(), "no", "yes", "verbose"),
		"ipv4/route/min_pmtu":                    r.Get("min-pmtu").String(),
		"ipv4/ip_forward_use_pmtu":               b01(r.Get("forward-use-pmtu").Bool()),
		"ipv4/ip_default_ttl":                    r.Get("default-ttl").String(),
		"ipv4/tcp_fwmark_accept":                 b01(r.Get("tcp-fwmark-accept").Bool()),
		"ipv4/icmp_ratemask":                     r.Get("icmp-rate-mask").String(),
		"ipv6/icmp/ratelimit":                    r6.Get("icmp-rate-limit").String(),
		"ipv4/icmp_echo_ignore_all":              b01(r.Get("icmp-echo-ignore-all").Bool()),
		"ipv4/icmp_ignore_bogus_error_responses": b01(r.Get("icmp-ignore-bogus-errors").Bool()),
		"ipv4/ipfrag_high_thresh":                or(r, "frag-high-thresh", "4194304"),
		"ipv4/ipfrag_time":                       or(r, "frag-time", "30"),
		"ipv4/neigh/default/gc_stale_time":       or(r, "neighbor-gc-stale-time", "60"),
		"ipv6/neigh/default/gc_stale_time":       or(r6, "neighbor-gc-stale-time", "60"),
		"ipv6/route/max_size":                    or(r6, "route-max-size", "2147483647"),
		// IPv6's own knobs the mixed table never had, each the kernel's default unless set (A-5270).
		"ipv6/icmp/echo_ignore_all":       b01(r6.Get("icmp-echo-ignore-all").Bool()),
		"ipv6/icmp/echo_ignore_multicast": b01(r6.Get("icmp-echo-ignore-multicast").Bool()),
		"ipv6/icmp/echo_ignore_anycast":   b01(r6.Get("icmp-echo-ignore-anycast").Bool()),
		"ipv6/icmp/ratemask":              canonPorts(strList(r6.Get("icmp-rate-mask"))),
		"ipv6/ip6frag_high_thresh":        or(r6, "frag-high-thresh", "4194304"),
		"ipv6/ip6frag_time":               or(r6, "frag-time", "60"),
		"ipv6/auto_flowlabels":            strindex(r6.Get("auto-flowlabels").Str(), "no", "yes", "optional", "forced"),
		"ipv6/flowlabel_consistency":      b01(r6.Get("flowlabel-consistency").Bool()),
		"ipv6/flowlabel_state_ranges":     b01(r6.Get("flowlabel-state-ranges").Bool()),
		"ipv6/flowlabel_reflect":          r6.Get("flowlabel-reflect").String(),
		"ipv6/max_dst_opts_number":        r6.Get("max-dst-opts-number").String(),
		"ipv6/max_hbh_opts_number":        r6.Get("max-hbh-opts-number").String(),
		"ipv6/max_dst_opts_length":        or(r6, "max-dst-opts-length", "2147483647"),
		"ipv6/max_hbh_length":             or(r6, "max-hbh-opts-length", "2147483647"),
	} {
		g[k] = v
	}
	return g
}

// canonPorts writes reserved ports as the kernel prints them: sorted, with ranges merged.
func canonPorts(list []string) string {
	var used [65536]bool
	for _, p := range list {
		lo, hi, isRange := strings.Cut(p, "-")
		a, _ := strconv.Atoi(lo)
		b := a
		if isRange {
			b, _ = strconv.Atoi(hi)
		}
		for i := a; i <= b && i < len(used); i++ {
			used[i] = true
		}
	}
	var parts []string
	for i := 0; i < len(used); i++ {
		if !used[i] {
			continue
		}
		j := i
		for j+1 < len(used) && used[j+1] {
			j++
		}
		if j > i {
			parts = append(parts, strconv.Itoa(i)+"-"+strconv.Itoa(j))
		} else {
			parts = append(parts, strconv.Itoa(i))
		}
		i = j
	}
	return strings.Join(parts, ",")
}

func strindex(s string, words ...string) string {
	for i, w := range words {
		if w == s {
			return string(rune('0' + i))
		}
	}
	return "0"
}

// ifDefaults gives the values of every per-interface setting, from a row. The global row
// fills in anything left at inherit. The result names files relative to conf/<if>.
//
// g and r are IPv4's (/ip/settings and the interface's /ip/settings/interface row), g6 and r6 IPv6's (A-5216);
// a nil row is an interface with no row of that family, which takes that family's defaults.
func ifValues(g, g6 schema.EffRow, r4, r6 *schema.EffRow) Values {
	v4 := ifFamilyValues(g, r4, false)
	for k, x := range ifFamilyValues(g6, r6, true) {
		v4[k] = x
	}
	return v4
}

// ifFamilyValues is one family's part of ifValues: v6 says which.
func ifFamilyValues(g schema.EffRow, r *schema.EffRow, v6 bool) Values {
	str := func(name, def string) string {
		if r == nil {
			return def
		}
		if v := r.Get(name).Str(); v != "" {
			return v
		}
		return def
	}
	bval := func(name string, def bool) string {
		if r == nil {
			return b01(def)
		}
		v := r.Get(name)
		if v.IsZero() {
			return b01(def)
		}
		return b01(v.Bool())
	}
	num := func(name, def string) string {
		if r == nil {
			return def
		}
		if v := r.Get(name); !v.IsZero() {
			return v.String()
		}
		return def
	}
	msOr := func(name, def string) string {
		if r == nil {
			return def
		}
		if v := r.Get(name); !v.IsZero() {
			return strconv.FormatInt(millis(v), 10)
		}
		return def
	}
	inherit := func(name string, global bool) string {
		switch str(name, "inherit") {
		case "yes":
			return "1"
		case "no":
			return "0"
		}
		return b01(global)
	}
	rpf := str("rp-filter", "inherit")
	if rpf == "inherit" && !v6 {
		rpf = g.Get("rp-filter").Str()
	}
	ra := str("accept-ra", "0")
	raOn := ra != "0"
	pinfo := bval("accept-ra-pinfo", raOn)
	// A pinned mtu is the file's value, so advertisements are not let to set it unless
	// the row says so (and the schema refuses that pair).
	raMTUFollows := r == nil || r.Get("mtu").IsZero()
	v := Values{
		"ipv4/conf/%s/rp_filter":                    strindex(rpf, "no", "strict", "loose"),
		"ipv4/conf/%s/src_valid_mark":               bval("src-valid-mark", false),
		"ipv4/conf/%s/log_martians":                 inherit("log-martians", g.Get("log-martians").Bool()),
		"ipv4/conf/%s/accept_redirects":             inherit("accept-redirects", g.Get("accept-redirects").Bool()),
		"ipv6/conf/%s/accept_redirects":             inherit("accept-redirects", g.Get("accept-redirects").Bool()),
		"ipv4/conf/%s/send_redirects":               inherit("send-redirects", g.Get("send-redirects").Bool()),
		"ipv4/conf/%s/arp_announce":                 str("arp-announce", "2"),
		"ipv4/conf/%s/arp_filter":                   bval("arp-filter", false),
		"ipv4/conf/%s/proxy_arp":                    bval("proxy-arp", false),
		"ipv6/conf/%s/proxy_ndp":                    bval("proxy-ndp", false),
		"ipv4/conf/%s/promote_secondaries":          bval("promote-secondaries", true),
		"ipv4/conf/%s/ignore_routes_with_linkdown":  bval("ignore-routes-with-linkdown", true),
		"ipv6/conf/%s/ignore_routes_with_linkdown":  bval("ignore-routes-with-linkdown", true),
		"ipv6/conf/%s/disable_ipv6":                 bval("disable-ipv6", false),
		"ipv6/conf/%s/accept_ra":                    ra,
		"ipv6/conf/%s/accept_ra_defrtr":             raDefrtr(r, bval("accept-ra-defrtr", raOn)),
		"ipv6/conf/%s/accept_ra_pinfo":              pinfo,
		"ipv6/conf/%s/autoconf":                     bval("autoconf", pinfo == "1"),
		"ipv6/conf/%s/keep_addr_on_down":            bval("keep-addr-on-down", true),
		"ipv6/conf/%s/hop_limit":                    g.Get("hop-limit").String(),
		"ipv4/conf/%s/arp_accept":                   str("arp-accept", "0"),
		"ipv4/conf/%s/arp_notify":                   bval("arp-notify", false),
		"ipv4/conf/%s/arp_evict_nocarrier":          bval("arp-evict-nocarrier", true),
		"ipv4/conf/%s/drop_gratuitous_arp":          bval("drop-gratuitous-arp", false),
		"ipv4/conf/%s/proxy_arp_pvlan":              bval("proxy-arp-pvlan", false),
		"ipv4/neigh/%s/base_reachable_time_ms":      msOr("arp-timeout", "30000"),
		"ipv6/neigh/%s/base_reachable_time_ms":      msOr("neighbor-timeout", "30000"),
		"ipv4/conf/%s/accept_local":                 bval("accept-local", false),
		"ipv4/conf/%s/route_localnet":               bval("route-localnet", false),
		"ipv4/conf/%s/shared_media":                 bval("shared-media", true),
		"ipv4/conf/%s/drop_unicast_in_l2_multicast": bval("drop-unicast-in-l2-multicast", false),
		"ipv4/conf/%s/medium_id":                    num("medium-id", "0"),
		"ipv6/conf/%s/accept_ra_mtu":                bval("accept-ra-mtu", raOn && raMTUFollows),
		"ipv6/conf/%s/accept_ra_rt_info_max_plen":   num("accept-ra-rt-info-max-plen", "0"),
		"ipv6/conf/%s/use_tempaddr":                 strindex(str("use-tempaddr", "no"), "no", "yes", "prefer"),
		"ipv6/conf/%s/dad_transmits":                num("dad-transmits", "1"),
		"ipv6/conf/%s/router_solicitations":         num("router-solicitations", "-1"),
		"ipv6/conf/%s/ndisc_notify":                 bval("ndisc-notify", false),
		"ipv6/conf/%s/optimistic_dad":               bval("optimistic-dad", false),
		"ipv6/conf/%s/use_optimistic":               bval("use-optimistic", false),
		"ipv6/conf/%s/drop_unsolicited_na":          bval("drop-unsolicited-na", false),
		"ipv6/conf/%s/accept_untracked_na":          str("accept-untracked-na", "0"),
		// The interface's own MTU, unless a row says otherwise: want fills it in.
		fileIPv6MTU: num("mtu", linkMTU),
	}
	// The kernel picks these two by interface type: a device with no ARP has no duplicate
	// detection, and WireGuard no link-local address. So their default is the kernel's: they're
	// written only when a row sets them, and then whatever it sets, the kernel's value included
	// (A-200).
	if r != nil {
		if m := r.Get("addr-gen-mode"); !m.IsZero() {
			v["ipv6/conf/%s/addr_gen_mode"] = strindex(m.Str(), "eui64", "none", "stable-privacy", "random")
		}
		if d := r.Get("accept-dad"); !d.IsZero() {
			v["ipv6/conf/%s/accept_dad"] = d.Str()
		}
	}
	// Linux's IPv6 value 0 still accepts type 2, so off is -1.
	v["ipv4/conf/%s/accept_source_route"] = b01(g.Get("accept-source-route").Bool() && str("accept-source-route", "inherit") == "inherit")
	if g.Get("accept-source-route").Bool() && str("accept-source-route", "inherit") == "inherit" {
		v["ipv6/conf/%s/accept_source_route"] = "1"
	} else {
		v["ipv6/conf/%s/accept_source_route"] = "-1"
	}
	// Each family's half is its own row's: the other's files come from the other row.
	prefix := map[bool]string{false: "ipv4/", true: "ipv6/"}[v6]
	for k := range v {
		if !strings.HasPrefix(k, prefix) {
			delete(v, k)
		}
	}
	return v
}

// forwardValues are the forwarding knobs. They're kept apart from the rest, because
// IPv4 forwarding is decided per device, so writing them early would open a window at boot.
func forwardValues(g, g6 schema.EffRow, r4, r6 *schema.EffRow) Values {
	yes := func(r *schema.EffRow, global bool) string {
		if r != nil {
			switch r.Get("forwarding").Str() {
			case "yes":
				return "1"
			case "no":
				return "0"
			}
		}
		return b01(global)
	}
	return Values{
		"ipv4/conf/%s/forwarding": yes(r4, g.Get("forward").Bool()),
		"ipv6/conf/%s/forwarding": yes(r6, g6.Get("forward").Bool()),
	}
}

// SysctlDesired is what /ip/settings wants.
type SysctlDesired struct {
	Global  Values            // full paths
	Default Values            // %s form: every interface with no row, and conf/default
	Rows    map[string]Values // interface name: %s form
	Auto    map[string]bool   // interfaces with arp-ignore=auto
	Fixed   map[string]string // interfaces with arp-ignore set
	HasV4   map[string]bool   // interfaces with a static IPv4 address
	Extra   map[string]Values // what a bond row's own settings add, %s form
	// Secrets are the stable secrets rows set, by interface, as references. The value is only
	// read inside Apply (A-201).
	Secrets map[string]string
	// PPP is the interfaces enabled PPPoE and L2TP clients make, by name: pppd makes them, after a commit's
	// apply when the commit starts or restarts the client, so verify waits for them (A-5752).
	PPP map[string]bool
}

// IfaceValues reads one interface's settings.
type IfaceValues struct {
	Exists bool
	Values Values // %s form, holding only the files this interface has
	// HasV4 says the kernel holds an IPv4 address on the interface that is not on the address record:
	// one another program put there, such as a PPP session's or a virtual address. An address on the
	// record counts only as the config wants it (SysctlDesired.HasV4), so one the same apply takes away,
	// as a lease's when its client ends, doesn't hold arp_ignore at 1 until the next pass (A-5428).
	HasV4  bool
	MTU    int
	// SecretHash is a keyed hash of the stable secret the kernel holds, or empty for none, and
	// Secret what's on record of the one Flintwall wrote. Neither is the secret.
	SecretHash string
	Secret     SecretApplied
}

const fileStableSecret = "ipv6/conf/%s/stable_secret"
const fileAddrGenMode = "ipv6/conf/%s/addr_gen_mode"

// secretPlan says what an interface's stable secret needs: write the row's, or put back the
// address mode from before one this box wrote and no row sets any more. Pure.
func (d *SysctlDesired) secretPlan(name string, st IfaceValues, want Values) (write string, restore string, forget bool) {
	ref := d.Secrets[name]
	switch {
	case ref != "":
		if st.Secret.Ref != ref || st.SecretHash == "" || st.SecretHash != st.Secret.Hash {
			return ref, "", false
		}
	case st.Secret.Ref != "":
		// The kernel keeps the secret, so all that can go back is the mode it had, unless a row
		// says what the mode is.
		if _, set := want[fileAddrGenMode]; !set {
			restore = st.Secret.ModeBefore
		}
		return "", restore, true
	}
	return "", "", false
}

// pppRouterAdvertisements keeps a PPP client's own accept-ra, accept-ra-defrtr and ipv6-autoconf
// on its interface when an /ip/settings/interface row for it leaves them unset. The client gives
// its interface a row of its own only when there's none in the config, so a row there for anything
// else, such as return-path, used to take router advertisements away from the session: no SLAAC
// address and no learned default, found when the multi-WAN lab restarted an L2TP session.
func pppRouterAdvertisements(e *schema.Effective, row *schema.EffRow, v Values) {
	if row.Owner != "" {
		return // the client's own row, which says them itself
	}
	name := row.Get("interface").Str()
	// Unset is the schema's default: a value equal to it isn't stored, so accept-ra 0 in the row
	// reads as unset, and the client's own setting is the way to turn them off.
	unset := func(f string) bool { _, from := row.Lookup(f); return from == schema.FromDefault }
	for _, path := range []string{"/interface/pppoe-client", "/interface/l2tp-client"} {
		obj := e.Registry.Object(path)
		for _, c := range e.Rows(path) {
			if c.Get("name").Str() != name || !c.Enabled() {
				continue
			}
			get := func(f string) bool {
				if x := c.Get(f); !x.IsZero() {
					return x.Bool()
				}
				if obj != nil {
					if fd := obj.Field(f); fd != nil {
						return fd.DefaultValue().Bool()
					}
				}
				return true // a setting this kind of client hasn't got is on, as in the client's own row
			}
			ra := get("accept-ra")
			if unset("accept-ra") {
				v["ipv6/conf/%s/accept_ra"] = map[bool]string{true: "2", false: "0"}[ra]
				// What follows accept-ra in the row follows the client's now, unless the row says.
				for f, k := range map[string]string{"accept-ra-pinfo": "ipv6/conf/%s/accept_ra_pinfo", "accept-ra-mtu": "ipv6/conf/%s/accept_ra_mtu"} {
					if unset(f) {
						// A pinned mtu keeps advertisements from setting the MTU.
						v[k] = b01(ra && !(f == "accept-ra-mtu" && !row.Get("mtu").IsZero()))
					}
				}
			}
			if unset("accept-ra-defrtr") {
				v["ipv6/conf/%s/accept_ra_defrtr"] = b01(get("accept-ra-defrtr"))
			}
			if unset("autoconf") {
				v["ipv6/conf/%s/autoconf"] = b01(get("ipv6-autoconf"))
			}
			return
		}
	}
}

// SysctlActual is what the kernel holds.
type SysctlActual struct {
	Global Values
	Ifaces map[string]IfaceValues
}

// settingsRows are the global rows of both families' settings.
func settingsRows(e *schema.Effective) (schema.EffRow, schema.EffRow) {
	return e.Rows(ipcfg.Settings.Path)[0], e.Rows(ipcfg.Settings6.Path)[0]
}

// ifRows are each interface's enabled per-interface rows of both families, by name: IPv4's and IPv6's, either
// nil when the interface has none of that family (A-5216).
func ifRows(e *schema.Effective) (names []string, rows map[string][2]*schema.EffRow) {
	rows = map[string][2]*schema.EffRow{}
	for fam, path := range []string{ipcfg.SettingsInterface.Path, ipcfg.SettingsInterface6.Path} {
		list := e.Rows(path)
		for i := range list {
			if !list[i].Enabled() {
				continue
			}
			name := list[i].Get("interface").Str()
			pair, seen := rows[name]
			if !seen {
				names = append(names, name)
			}
			pair[fam] = &list[i]
			rows[name] = pair
		}
	}
	return names, rows
}

func sysctlDesired(e *schema.Effective) SysctlDesired {
	g, g6 := settingsRows(e)
	d := SysctlDesired{Global: globalValues(g, g6), Default: ifValues(g, g6, nil, nil), Rows: map[string]Values{},
		Auto: map[string]bool{}, Fixed: map[string]string{}, HasV4: map[string]bool{}, Extra: map[string]Values{}, Secrets: map[string]string{},
		PPP: map[string]bool{}}
	for _, path := range []string{"/interface/pppoe-client", "/interface/l2tp-client"} {
		for _, c := range e.Rows(path) {
			if c.Enabled() {
				d.PPP[c.Get("name").Str()] = true
			}
		}
	}
	// The box's own services' ports inside the client range are reserved with the operator's list, so
	// a program that asks for any free port is never given one a service is about to bind.
	lo, hi := 32768, 60999
	if rng := g.Get("local-port-range").Items(); len(rng) == 2 {
		lo, hi = int(rng[0].Int()), int(rng[1].Int())
	}
	reserved := strList(g.Get("local-reserved-ports"))
	ports := all.ListenPorts(e.Registry, e.Config)
	// A tunnel on listen-port auto has the allocator's number, which ListenPorts, reading the config,
	// can't see.
	for _, w := range e.Rows(iface.WireGuard.Path) {
		if w.Enabled() && w.Get("listen-port").IsWord("auto") {
			if n, ok := e.ID(schema.PoolWGPort, w.ID); ok && n > 0 {
				ports = append(ports, int(n))
			}
		}
	}
	for _, p := range ports {
		if p >= lo && p <= hi {
			reserved = append(reserved, strconv.Itoa(p))
		}
	}
	d.Global["ipv4/ip_local_reserved_ports"] = canonPorts(reserved)
	// An interface row's own arp and arp-timeout. These kinds have them.
	for _, p := range []string{iface.Ethernet.Path, iface.VLAN.Path, iface.Bridge.Path, iface.Bond.Path, iface.Veth.Path, iface.USBTether.Path} {
		for _, r := range e.Rows(p) {
			if !r.Enabled() {
				continue
			}
			// The row's own values go ahead of /ip/settings/interface, and only where it says
			// something: auto and enabled leave those to that table, whose defaults are the kernel's.
			v := Values{}
			if t := r.Get("arp-timeout"); !t.IsWord("auto") && !t.IsZero() {
				ms := strconv.FormatInt(millis(t), 10)
				v["ipv4/neigh/%s/base_reachable_time_ms"] = ms
				v["ipv6/neigh/%s/base_reachable_time_ms"] = ms
			}
			switch r.Get("arp").Str() {
			case "proxy-arp":
				v["ipv4/conf/%s/proxy_arp"] = "1"
			case "local-proxy-arp":
				v["ipv4/conf/%s/proxy_arp"] = "1"
				v["ipv4/conf/%s/proxy_arp_pvlan"] = "1"
			}
			name := r.Get("name").Str()
			if name == "" {
				name = r.Get("default-name").Str()
			}
			d.Extra[name] = v
			if p == iface.Veth.Path {
				d.Extra[r.Get("peer-name").Str()] = v // both ends of the cable
			}
		}
	}
	names, rows := ifRows(e)
	for _, name := range names {
		r4, r6 := rows[name][0], rows[name][1]
		d.Rows[name] = ifValues(g, g6, r4, r6)
		if r6 != nil {
			pppRouterAdvertisements(e, r6, d.Rows[name])
			if ref := r6.Get("stable-secret").Str(); ref != "" {
				d.Secrets[name] = ref
			}
		}
		if r4 != nil {
			if v := r4.Get("arp-ignore").Str(); v != "auto" {
				d.Fixed[name] = v
			}
		}
	}
	for _, r := range ipfam.EffAddresses(e) {
		if r.Enabled() && !strings.Contains(r.Get("address").Str(), ":") {
			d.HasV4[r.Get("interface").Str()] = true
		}
	}
	vmacValues(e, &d)
	return d
}

// vmacValues gives each virtual-MAC macvlan the settings its parent has, with what a macvlan that
// holds the virtual addresses needs (A-3061). The macvlan is made by keepalived, so it is nobody's
// row. Strict reverse-path filtering would drop the hosts' packets to the virtual address, as the
// connected route is on the parent, so strict becomes loose; the macvlan answers ARP only for the
// addresses it holds, so the box's own address on the parent is not answered by it.
func vmacValues(e *schema.Effective, d *SysctlDesired) {
	for _, r := range vmacRows(e) {
		name := schemaha.VMAC(r)
		parent := d.Default
		if p, ok := d.Rows[r.Get("interface").Str()]; ok {
			parent = p
		}
		v := Values{}
		for k, val := range parent {
			v[k] = val
		}
		if v["ipv4/conf/%s/rp_filter"] == "1" {
			v["ipv4/conf/%s/rp_filter"] = "2"
		}
		// Router advertisements and addresses of its own would make a second, unwanted identity.
		v["ipv6/conf/%s/accept_ra"] = "0"
		v["ipv6/conf/%s/autoconf"] = "0"
		d.Rows[name] = v
		if schemaha.Family(r) == 4 {
			d.Fixed[name] = "1"
		}
	}
}

// vmacRows is the instances whose virtual-MAC macvlan exists, so each consumer that gives the macvlan
// its parent's values reads the same list.
func vmacRows(e *schema.Effective) []schema.EffRow {
	if rows := e.Rows(schemaha.Path); len(rows) == 0 || rows[0].Get("disabled").Bool() {
		return nil
	}
	var out []schema.EffRow
	for _, r := range e.Rows(schemaha.VRRPPath) {
		if r.Enabled() && schemaha.VMAC(r) != "" {
			out = append(out, r)
		}
	}
	return out
}

// setPresets gives each link that can be made the settings a row of /ip/settings/interface gives it, as
// full paths: the per-interface values, and a forwarding of 0, which only closes (a 1 waits for the
// forwarding step, which is written last). A link with no row is left to conf/default, as before.
func setPresets(e *schema.Effective, links []LinkSpec) {
	sd := sysctlDesired(e)
	var fd *ForwardDesired
	if d, err := (&Forwarding{}).Desired(e); err == nil {
		fd = d.(*ForwardDesired)
	}
	preset := func(name string) Values {
		if _, ok := sd.Rows[name]; !ok {
			if fd == nil {
				return nil
			}
			if _, ok := fd.Rows[name]; !ok {
				return nil
			}
		}
		out := Values{}
		for k, v := range sd.wantOn(name, IfaceValues{HasV4: sd.HasV4[name]}) {
			out[strings.Replace(k, "%s", name, 1)] = v
		}
		if fd != nil {
			if r, ok := fd.Rows[name]; ok {
				for k, v := range r {
					if v == "0" {
						out[strings.Replace(k, "%s", name, 1)] = v
					}
				}
			}
		}
		return out
	}
	for i := range links {
		// A port is not made, but its row's settings go on before it is raised: a tether is
		// found by identity and has no row here.
		if links[i].Kind == "ethernet" && links[i].Tether != nil {
			continue
		}
		links[i].Preset = preset(links[i].Name)
		if p := links[i].Peer; p != nil {
			p.Preset = preset(p.Name)
		}
	}
}

// linkMTU stands for an interface's own MTU, which want fills in, as the plan doesn't know it.
const linkMTU = "link-mtu"

// fileIPv6MTU is the interface's IPv6 MTU, which accept_ra_mtu lets the kernel lower.
const fileIPv6MTU = "ipv6/conf/%s/mtu"

// wantOn is want for an interface as the kernel has it now, with its MTU filled in.
func (d *SysctlDesired) wantOn(name string, st IfaceValues) Values {
	out := d.want(name, st.HasV4)
	// While the interface takes its MTU from advertisements the kernel writes this same file, so
	// the link's MTU is not wanted there, or each pass would put it back over the router's.
	// An MTU a row sets is wanted as it says.
	if out[fileIPv6MTU] == linkMTU && out["ipv6/conf/%s/accept_ra_mtu"] == "1" {
		delete(out, fileIPv6MTU)
	}
	for k, v := range out {
		if v == linkMTU {
			if st.MTU == 0 {
				delete(out, k)
			} else {
				out[k] = strconv.Itoa(st.MTU)
			}
		}
	}
	return out
}

// want gives what one interface should hold.
func (d *SysctlDesired) want(name string, hasV4 bool) Values {
	v := d.Default
	if r, ok := d.Rows[name]; ok {
		v = r
	}
	out := make(Values, len(v)+1)
	for k, val := range v {
		out[k] = val
	}
	for k, val := range d.Extra[name] {
		out[k] = val
	}
	switch fixed, isFixed := d.Fixed[name]; {
	case isFixed:
		out["ipv4/conf/%s/arp_ignore"] = fixed
	case hasV4 || d.HasV4[name]:
		out["ipv4/conf/%s/arp_ignore"] = "1"
	default:
		out["ipv4/conf/%s/arp_ignore"] = "0"
	}
	return out
}

type sysctlAction struct {
	Do     string // write
	Writes Values // full paths
	Ensure *SysctlDesired
	Iface  string
	// Secret is a stable secret's reference, to write ahead of Writes, and Forget says to take the
	// one on record off it. Regen makes the kernel's link-local address again, after an address
	// mode or a secret changes.
	Secret string
	Forget bool
	Regen  bool
}

// SysctlGlobal writes conf/all, conf/default and the box-wide knobs. It runs first, so a
// new interface starts safe, with nothing to catch up on.
type SysctlGlobal struct{ k *Kernel }

// Name implements recon.Subsystem.
func (s *SysctlGlobal) Name() string { return "ipsettings-global" }

// DependsOn implements recon.Subsystem.
func (s *SysctlGlobal) DependsOn() []string { return nil }

// Desired implements recon.Subsystem. It's pure.
func (s *SysctlGlobal) Desired(e *schema.Effective) (recon.State, error) {
	d := sysctlDesired(e)
	out := Values{}
	for k, v := range d.Global {
		out[k] = v
	}
	for k, v := range d.Default {
		if v != linkMTU { // a new interface takes its own MTU, so conf/default's is left alone
			out[strings.Replace(k, "%s", "default", 1)] = v
		}
	}
	out["ipv4/conf/default/arp_ignore"] = "0"
	return out, nil
}

// Plan implements recon.Subsystem. It's pure.
func (s *SysctlGlobal) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(Values)
	if actual == nil {
		return []recon.Op{{Kind: "ensure", Object: "global settings", Impact: schema.Live, Data: sysctlAction{Do: "write", Writes: d}}}
	}
	a := actual.(Values)
	w := diffValues(d, a)
	if len(w) == 0 {
		return nil
	}
	return []recon.Op{{Kind: "update", Object: "global settings", Detail: keyList(w), Impact: schema.Live, Data: sysctlAction{Do: "write", Writes: w}}}
}

// diffValues compares the kernel's text with what's wanted. A file the kernel doesn't have, as
// on a kernel without the feature, isn't written. driftValues reports it.
func diffValues(d, a Values) Values {
	w := Values{}
	for k, v := range d {
		got, ok := a[k]
		if ok && normSpace(got) != normSpace(v) {
			w[k] = v
		}
	}
	return w
}

func normSpace(s string) string { return strings.Join(strings.Fields(s), " ") }

func keyList(v Values) string {
	k := make([]string, 0, len(v))
	for n := range v {
		k = append(k, n)
	}
	sort.Strings(k)
	if len(k) > 4 {
		return strings.Join(k[:4], ", ") + " and more"
	}
	return strings.Join(k, ", ")
}

// Check implements recon.Subsystem.
func (s *SysctlGlobal) Check(context.Context, []recon.Op) error { return nil }

// Verify implements recon.Subsystem.
func (s *SysctlGlobal) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	got, err := s.Actual(ctx)
	if err != nil {
		return []recon.Drift{{Object: "global settings", Field: "read", Want: "readable", Got: err.Error()}}
	}
	return driftValues("global settings", desired.(Values), got.(Values))
}

func driftValues(obj string, d, a Values) []recon.Drift {
	var out []recon.Drift
	for k, v := range diffValues(d, a) {
		out = append(out, recon.Drift{Object: obj, Field: k, Want: v, Got: a[k]})
	}
	hasV6 := false
	for k := range a {
		hasV6 = hasV6 || strings.HasPrefix(k, "ipv6/")
	}
	for k, v := range d {
		if _, there := a[k]; there {
			continue
		}
		// With no IPv6 files at all, the interface has no IPv6 now, as under 1280, which the
		// addresses report. Otherwise this kernel doesn't have the setting, and that's said.
		if strings.HasPrefix(k, "ipv6/") && !hasV6 {
			continue
		}
		// A namespace other than the first has no neigh/default at all, measured on 6.18.60.
		// The kernel's own value, written only so unsetting puts it back, isn't missed there.
		// One that was set is.
		if strings.Contains(k, "/neigh/default/") && v == defaultGlobals()[k] {
			continue
		}
		out = append(out, recon.Drift{Object: obj, Field: k, Want: v, Got: "not in this kernel"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Field < out[j].Field })
	return out
}

// SysctlIf writes per-interface settings, on every interface, before addresses go on.
type SysctlIf struct{ k *Kernel }

// Name implements recon.Subsystem.
func (s *SysctlIf) Name() string { return "ipsettings" }

// DependsOn implements recon.Subsystem.
func (s *SysctlIf) DependsOn() []string { return []string{"wireguard"} }

// Desired implements recon.Subsystem. It's pure.
func (s *SysctlIf) Desired(e *schema.Effective) (recon.State, error) {
	d := sysctlDesired(e)
	// The boot record's addresses the core keeps in place count as wanted, as the address reconciler
	// wants them: they go on the address record when put back, and the kernel's count leaves those out.
	if rec, have, config := s.k.bootRecord(e); have && !config {
		for _, b := range bootAddrSpecs(rec) {
			if !b.V6() {
				d.HasV4[b.Iface] = true
			}
		}
	}
	return &d, nil
}

// othersV4 is each interface with an IPv4 address in the kernel that isn't on the address record
// (A-5428). The record's own are counted as the config wants them.
func othersV4(addrs map[string]AddrInfo, owned func(key string) bool) map[string]bool {
	out := map[string]bool{}
	for k, x := range addrs {
		if strings.Contains(x.Addr, ":") || owned(k) {
			continue
		}
		out[x.Iface] = true
	}
	return out
}

// Without implements recon.Cascader. An interface about to appear has to get its settings
// before addresses go on it, so every value counts as different. A write to a file it
// turns out not to have does nothing.
func (s *SysctlIf) Without(actual recon.State, gone []string) recon.State {
	a := actual.(*SysctlActual)
	out := *a
	out.Ifaces = map[string]IfaceValues{}
	for k, v := range a.Ifaces {
		out.Ifaces[k] = v
	}
	// What goes first, and then what's about to appear: a recreate is both.
	for _, g := range gone {
		if !strings.HasPrefix(g, newScope) && !strings.HasPrefix(g, mtuScope) {
			delete(out.Ifaces, strings.TrimPrefix(g, "iface:"))
		}
	}
	// The kernel resets the IPv6 MTU file when the link's MTU changes or it comes up: what a row pins there
	// is unknown, and the link's own MTU is not one to write back.
	for _, g := range gone {
		if name, ok := strings.CutPrefix(g, mtuScope); ok {
			if st, there := out.Ifaces[name]; there {
				v := Values{}
				for k, val := range st.Values {
					v[k] = val
				}
				if _, has := v[fileIPv6MTU]; has {
					v[fileIPv6MTU] = unknownValue
				}
				st.Values, st.MTU = v, 0
				out.Ifaces[name] = st
			}
		}
	}
	for _, g := range gone {
		if name, ok := strings.CutPrefix(g, newScope); ok {
			v := Values{}
			for k := range allIfKeys {
				v[k] = unknownValue
			}
			out.Ifaces[name] = IfaceValues{Exists: true, Values: v}
		}
	}
	return &out
}

const unknownValue = "?"

// Plan implements recon.Subsystem. It's pure.
func (s *SysctlIf) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(*SysctlDesired)
	if actual == nil {
		return []recon.Op{{Kind: "ensure", Object: "per-interface settings", Impact: schema.Live, Data: sysctlAction{Do: "ensure", Ensure: d}}}
	}
	a := actual.(*SysctlActual)
	names := make([]string, 0, len(a.Ifaces))
	for n := range a.Ifaces {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []recon.Op
	for _, n := range names {
		st := a.Ifaces[n]
		want := d.wantOn(n, st)
		w := diffValues(want, st.Values)
		var secret, restore string
		var forget bool
		if hasIPv6(st.Values) {
			secret, restore, forget = d.secretPlan(n, st, want)
		}
		if secret != "" {
			// Writing a secret turns the mode to stable-privacy, so a mode a row sets goes back on after.
			if m, ok := want[fileAddrGenMode]; ok {
				w[fileAddrGenMode] = m
			}
		}
		if restore != "" {
			w[fileAddrGenMode] = restore
		}
		if len(w) == 0 && secret == "" && !forget {
			continue
		}
		full := Values{}
		for k, v := range w {
			full[strings.Replace(k, "%s", n, 1)] = v
		}
		_, mode := w[fileAddrGenMode]
		act := sysctlAction{Do: "write", Writes: full, Iface: n, Secret: secret, Forget: forget, Regen: secret != "" || mode}
		detail := keyList(w)
		imp := schema.Live
		if secret != "" || forget {
			// The name of the setting, never its value.
			detail = strings.TrimPrefix(strings.Join([]string{detail, strings.Replace(fileStableSecret, "%s", n, 1)}, ", "), ", ")
		}
		if act.Regen {
			imp = schema.Flap // the link-local address is made again
		}
		out = append(out, recon.Op{Kind: "update", Object: "settings of " + n, Scope: scope(n), Detail: detail, Impact: imp, Data: act})
	}
	return out
}

// hasIPv6 is whether an interface has IPv6 now: under 1280, or disabled, its files go.
func hasIPv6(v Values) bool {
	for k := range v {
		if strings.HasPrefix(k, "ipv6/conf/") {
			return true
		}
	}
	return false
}

// secretDrift says whether an interface holds the stable secret its row sets, without the value.
func secretDrift(n string, d *SysctlDesired, st IfaceValues) []recon.Drift {
	ref := d.Secrets[n]
	if ref == "" {
		return nil
	}
	switch {
	case st.SecretHash == "":
		return []recon.Drift{{Object: "settings of " + n, Field: "stable_secret", Want: "the row's secret", Got: "none"}}
	case st.Secret.Ref != ref || st.SecretHash != st.Secret.Hash:
		return []recon.Drift{{Object: "settings of " + n, Field: "stable_secret", Want: "the row's secret", Got: "another secret"}}
	}
	return nil
}

// secretState is a row's stable-secret-state.
func secretState(ref string, st IfaceValues) string {
	switch {
	case ref == "" && st.SecretHash == "":
		return "none"
	case ref == "":
		return "kept"
	case st.SecretHash == "":
		return "missing"
	case st.Secret.Ref == ref && st.SecretHash == st.Secret.Hash:
		return "set"
	}
	return "different"
}

// Check implements recon.Subsystem.
func (s *SysctlIf) Check(context.Context, []recon.Op) error { return nil }

// Verify implements recon.Subsystem. Settings are reported, and don't undo a commit.
func (s *SysctlIf) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	if d, ok := desired.(*SysctlDesired); ok {
		s.k.lastSysctl.Store(d)
	}
	got, err := s.Actual(ctx)
	if err != nil {
		return []recon.Drift{{Object: "per-interface settings", Field: "read", Want: "readable", Got: err.Error()}}
	}
	d := desired.(*SysctlDesired)
	a := s.settlePPP(ctx, d, got.(*SysctlActual))
	var out []recon.Drift
	names := make([]string, 0, len(a.Ifaces))
	for n := range a.Ifaces {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		st := a.Ifaces[n]
		out = append(out, driftValues("settings of "+n, d.wantOn(n, st), st.Values)...)
		if hasIPv6(st.Values) {
			out = append(out, secretDrift(n, d, st)...)
		}
	}
	for n := range d.Rows {
		if _, ok := a.Ifaces[n]; !ok {
			missing := "interface-missing"
			if d.PPP[n] {
				missing = fmt.Sprintf("interface-missing: the PPP client's interface did not appear within %s, so its settings are written when it does", pppSettle)
			}
			out = append(out, recon.Drift{Object: "settings of " + n, Field: "exists", Want: "present", Got: missing})
		}
	}
	return out
}

// pppSettle is how long verify waits for a PPP client's interface to appear and take its settings.
var pppSettle = 15 * time.Second

// unsettled is the PPP clients' interfaces with a row of settings that the kernel does not have yet, or does not
// hold as wanted, by name. Pure.
func (d *SysctlDesired) unsettled(a *SysctlActual) []string {
	var out []string
	for n := range d.PPP {
		st, there := a.Ifaces[n]
		switch {
		case !there:
			if _, wanted := d.Rows[n]; wanted {
				out = append(out, n)
			}
		case len(diffValues(d.wantOn(n, st), st.Values)) > 0:
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// settlePPP waits, at most pppSettle, for the interfaces of PPP clients that a commit has just started or
// restarted to appear, and writes their settings as they do, as the commit's apply would have had the interface
// been there (A-5752). pppd makes the interface after apply, and the pass its session's coming up asks for
// waits behind the commit, so verify read the interface missing, or with the kernel's defaults, though nothing
// was wrong: a restart did not verify clean. What is still not there at the end is returned as it is, and
// verify says so. A client whose interface did not appear in one verify is not waited for again until it has
// appeared, so a client that can't connect costs one wait, not one per commit.
func (s *SysctlIf) settlePPP(ctx context.Context, d *SysctlDesired, a *SysctlActual) *SysctlActual {
	pending := d.unsettled(a)
	if len(pending) == 0 {
		return a
	}
	s.k.pppMu.Lock()
	defer s.k.pppMu.Unlock()
	wait := false
	for _, n := range pending {
		if _, there := a.Ifaces[n]; there || !s.k.pppGaveUp[n] {
			wait = true
		}
	}
	deadline := time.Now().Add(pppSettle)
	for wait {
		names := map[string]bool{}
		for _, n := range pending {
			if _, there := a.Ifaces[n]; there {
				names[n] = true
			}
		}
		var ops []recon.Op
		for _, op := range s.Plan(d, a) {
			if x, ok := op.Data.(sysctlAction); ok && names[x.Iface] {
				ops = append(ops, op)
			}
		}
		if len(ops) > 0 {
			s.Apply(ctx, ops) // what failed shows in the read that follows
		}
		if got, err := s.Actual(ctx); err == nil {
			a = got.(*SysctlActual)
		}
		if pending = d.unsettled(a); len(pending) == 0 || !time.Now().Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			wait = false
		case <-time.After(250 * time.Millisecond):
		}
	}
	if s.k.pppGaveUp == nil {
		s.k.pppGaveUp = map[string]bool{}
	}
	for n := range d.PPP {
		_, there := a.Ifaces[n]
		s.k.pppGaveUp[n] = !there
	}
	return a
}

// ForwardDesired says what forwarding should be, and carries the rest, as a change to it
// resets other sysctls, so those have to be written again after.
type ForwardDesired struct {
	Global  Values            // ipv4/ip_forward, ipv6/conf/all/forwarding
	Rows    map[string]Values // interface rows, %s form
	Other   *SysctlDesired
	Default Values
}

// ForwardActual is what the kernel holds.
type ForwardActual struct {
	Global Values
	Ifaces map[string]Values // %s form
}

// Forwarding turns forwarding on last, after the firewall and every interface are in
// place, and off in the same place: until then, what forwards is what the last revision
// allowed, so it's never more open than either (boot sequence step 7).
type Forwarding struct{ k *Kernel }

// Name implements recon.Subsystem.
func (s *Forwarding) Name() string { return "forwarding" }

// DependsOn implements recon.Subsystem.
func (s *Forwarding) DependsOn() []string { return []string{"rules"} }

// Desired implements recon.Subsystem. It's pure.
func (s *Forwarding) Desired(e *schema.Effective) (recon.State, error) {
	g, g6 := settingsRows(e)
	d := &ForwardDesired{Global: Values{
		"ipv4/ip_forward":          b01(g.Get("forward").Bool()),
		"ipv6/conf/all/forwarding": b01(g6.Get("forward").Bool()),
	}, Rows: map[string]Values{}, Default: forwardValues(g, g6, nil, nil)}
	sd := sysctlDesired(e)
	d.Other = &sd
	names, rows := ifRows(e)
	for _, name := range names {
		d.Rows[name] = forwardValues(g, g6, rows[name][0], rows[name][1])
	}
	// A virtual-MAC macvlan forwards as its parent does: the hosts' packets to the virtual address arrive
	// on it.
	for _, r := range vmacRows(e) {
		if p, ok := d.Rows[r.Get("interface").Str()]; ok {
			d.Rows[schemaha.VMAC(r)] = p
		}
	}
	return d, nil
}

// Plan implements recon.Subsystem. It's pure.
func (s *Forwarding) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(*ForwardDesired)
	if actual == nil {
		return []recon.Op{{Kind: "ensure", Object: "forwarding", Impact: schema.Live, Data: forwardAction{D: d, Global: d.Global}}}
	}
	a := actual.(*ForwardActual)
	g := diffValues(d.Global, a.Global)
	writes := Values{}
	names := make([]string, 0, len(a.Ifaces))
	for n := range a.Ifaces {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		want := d.Default
		if r, ok := d.Rows[n]; ok {
			want = r
		}
		for k, v := range diffValues(want, a.Ifaces[n]) {
			writes[strings.Replace(k, "%s", n, 1)] = v
		}
	}
	if len(g)+len(writes) == 0 {
		return nil
	}
	return []recon.Op{{Kind: "update", Object: "forwarding", Detail: keyList(mergeValues(g, writes)), Impact: schema.Live, Data: forwardAction{D: d, Global: g, Iface: writes}}}
}

func mergeValues(a, b Values) Values {
	out := Values{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

type forwardAction struct {
	D      *ForwardDesired
	Global Values
	Iface  Values
}

// runForwarding is the order of a forwarding change. Writing the box-wide switch makes the kernel
// set every interface's own forwarding to the same value, so the rows that say otherwise are put
// back straight after it, before anything else is read or rewritten: an interface set not to
// forward forwards for no longer than the one write. A change to the switch also resets
// other sysctls, which are written again next, and the interfaces' rows once more from a fresh
// read, as that is cheap and the last word.
func runForwarding(a forwardAction, write func(Values) error, others func() ([]Values, error), ifaceRows func() (Values, error)) error {
	if err := write(a.Global); err != nil {
		return err
	}
	restore := func() error {
		iface := a.Iface
		if (iface == nil || len(a.Global) > 0) && a.D != nil {
			// A full apply, or after the global switch, which writes every interface: each
			// one's row goes back on, from a fresh read.
			v, err := ifaceRows()
			if err != nil {
				return err
			}
			iface = v
		}
		return write(iface)
	}
	global := len(a.Global) > 0 && a.D != nil
	if global {
		if err := restore(); err != nil {
			return err
		}
	}
	if global && a.D.Other != nil {
		ws, err := others()
		if err != nil {
			return err
		}
		for _, w := range ws {
			if err := write(w); err != nil {
				return err
			}
		}
		if err := write(a.D.Other.Global); err != nil {
			return err
		}
	}
	return restore()
}

// Without implements recon.Cascader, as SysctlIf does.
func (s *Forwarding) Without(actual recon.State, gone []string) recon.State {
	a := actual.(*ForwardActual)
	out := *a
	out.Ifaces = map[string]Values{}
	for k, v := range a.Ifaces {
		out.Ifaces[k] = v
	}
	for _, g := range gone {
		if name, ok := strings.CutPrefix(g, newScope); ok {
			out.Ifaces[name] = Values{"ipv4/conf/%s/forwarding": unknownValue, "ipv6/conf/%s/forwarding": unknownValue}
		}
	}
	return &out
}

// Check implements recon.Subsystem.
func (s *Forwarding) Check(context.Context, []recon.Op) error { return nil }

// Verify implements recon.Subsystem.
func (s *Forwarding) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	got, err := s.Actual(ctx)
	if err != nil {
		return []recon.Drift{{Object: "forwarding", Field: "read", Want: "readable", Got: err.Error()}}
	}
	d := desired.(*ForwardDesired)
	a := got.(*ForwardActual)
	out := driftValues("forwarding", d.Global, a.Global)
	for n, v := range a.Ifaces {
		want := d.Default
		if r, ok := d.Rows[n]; ok {
			want = r
		}
		out = append(out, driftValues("forwarding on "+n, want, v)...)
	}
	return out
}

var (
	_ recon.Subsystem = (*SysctlGlobal)(nil)
	_ recon.Subsystem = (*SysctlIf)(nil)
	_ recon.Subsystem = (*Forwarding)(nil)
	_ recon.Subsystem = (*Links)(nil)
	_ recon.Subsystem = (*WireGuard)(nil)
	_ recon.Subsystem = (*Addresses)(nil)
	_ recon.Subsystem = (*Neighbours)(nil)
)

// The files each subsystem reads. Actual doesn't see the config, so these come from the
// shape of the values with every default in place.
var allGlobalKeys, allIfKeys = settingKeys()

// defaultGlobals is what the global settings write with nothing set.
var defaultGlobals = sync.OnceValue(func() Values { g, _ := settingKeys(); return g })

func settingKeys() (Values, Values) {
	// The whole schema, as a setting may refer to another area's row, as ra-default-check does.
	reg, err := all.Registry()
	if err != nil {
		panic(err) // a mistake in a declaration, which every test would find
	}
	e := &schema.Effective{Registry: reg, Config: schema.EmptyConfig()}
	g, g6 := settingsRows(e)
	global := globalValues(g, g6)
	per := ifValues(g, g6, nil, nil)
	for k, v := range per {
		if v != linkMTU {
			global[strings.Replace(k, "%s", "default", 1)] = v
		}
	}
	global["ipv4/conf/default/arp_ignore"] = "0"
	per["ipv4/conf/%s/arp_ignore"] = "0"
	per["ipv4/neigh/%s/base_reachable_time_ms"] = "0"
	per["ipv6/neigh/%s/base_reachable_time_ms"] = "0"
	per["ipv4/conf/%s/proxy_arp_pvlan"] = "0"
	per["ipv6/conf/%s/addr_gen_mode"] = "0"
	per["ipv6/conf/%s/accept_dad"] = "1"
	return global, per
}

// Alerts implements recon.Alerter. A setting whose file the kernel doesn't have (a module not
// loaded, another kernel) is skipped by the writer, which can't tell that from an interface
// that just went, so the commit that asked for it succeeds. This says so while it stays true,
// by name. The same keys are drift in Verify.
func (s *SysctlGlobal) Alerts(ctx context.Context, desired recon.State) []recon.Alert {
	d, ok := desired.(Values)
	if !ok {
		return nil
	}
	got, err := s.Actual(ctx)
	if err != nil {
		return []recon.Alert{recon.HoldOnly("sysctl-missing")}
	}
	return missingSettingAlerts(d, got.(Values))
}

func missingSettingAlerts(d, a Values) []recon.Alert {
	var keys []string
	for _, dr := range driftValues("global settings", d, a) {
		if dr.Got == "not in this kernel" {
			keys = append(keys, dr.Field)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	shown := keys
	more := ""
	if len(shown) > 6 {
		shown, more = shown[:6], fmt.Sprintf(" and %d more", len(keys)-6)
	}
	return []recon.Alert{{Kind: "sysctl-missing", Detail: fmt.Sprintf("this kernel has no %s%s, so the setting is not applied", strings.Join(shown, ", "), more)}}
}

var _ recon.Alerter = (*SysctlGlobal)(nil)

// raDefrtr is accept_ra_defrtr: off with ra-default-check, as Flintwall then keeps the advertised
// default itself, where its check can take it out (A-1750); otherwise what the row says.
func raDefrtr(r *schema.EffRow, v string) string {
	if r != nil && !r.Get("ra-default-check").IsZero() {
		return "0"
	}
	return v
}
