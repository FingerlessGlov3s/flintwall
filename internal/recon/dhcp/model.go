// Package dhcp runs the DHCP clients of both families on dhcpcd: one instance per interface and
// family, with noconfigure, so dhcpcd only talks DHCP and the control plane puts what a lease
// gives into the kernel, through the dynamic layer (A-225). A delegated prefix feeds its
// /ipv6/pool. Router advertisements are the kernel's (A-226).
//
// This file is the pure part: the instances' files, what the hook says, and what a lease puts
// in the layer.
package dhcp

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	dschema "flintwall.org/flintwall/internal/schema/dhcp"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// Key names an instance: an interface and a family, as "ether1/4".
func Key(iface string, fam int) string { return fmt.Sprintf("%s/%d", iface, fam) }

// SplitKey reads a key.
func SplitKey(k string) (string, int) {
	i := strings.LastIndex(k, "/")
	if i < 0 {
		return k, 0
	}
	n, _ := strconv.Atoi(k[i+1:])
	return k[:i], n
}

// Paths says where things go, for the instances' files.
type Paths struct {
	Hook, HookSocket string
	RunDir           string // the files and dhcpcd's own logs
}

// Instance is one dhcpcd as the config wants it.
type Instance struct {
	Key    string
	Row    string // the client's row id
	Iface  string
	Fam    int
	Config string
	// CustomDUID is written to dhcpcd's DUID file before it starts, if set.
	CustomDUID string
	IAID       uint32
	// Aliases are the firewall aliases a delegated prefix joins: prefix-aliases.
	Aliases []string
	// Tether says the interface is a USB tether's, whose client stops while it isn't there (A-3115).
	Tether bool
}

// ConfFile is an instance's file.
func (p Paths) ConfFile(key string) string {
	return p.RunDir + "/dhcpcd-" + strings.ReplaceAll(key, "/", "-") + ".conf"
}

// LogFile is where an instance's dhcpcd logs.
func (p Paths) LogFile(key string) string {
	return p.RunDir + "/dhcpcd-" + strings.ReplaceAll(key, "/", "-") + ".log"
}

// IAIDOf is the IAID a DHCPv6 row sends: its own, or one made from its permanent id, so it
// stays the same across restarts, reconnects and a replaced interface (RFC 9096 WPD-10).
func IAIDOf(r schema.EffRow) uint32 {
	if v := r.Get("iaid"); !v.IsZero() && !v.IsWord("auto") {
		return uint32(v.Int())
	}
	h := fnv.New32a()
	h.Write([]byte(r.ID))
	return h.Sum32()
}

func strs(v schema.Value) []string {
	var out []string
	for _, it := range v.Items() {
		out = append(out, it.Str())
	}
	return out
}

// Desired is every instance the config wants, by key.
type Desired struct {
	Instances map[string]Instance
	// Held are the clients whose row is on in config and held off by HA's active-only list or a
	// trigger: their dhcpcd stops, and their lease stays on record until its own end (A-3612).
	Held map[string]bool
}

// heldOff says a row is off only by a hold: its effective `disabled` comes from the managed layer, and
// the configured row is on.
func heldOff(e *schema.Effective, path string, r schema.EffRow) bool {
	v, prov := r.Lookup("disabled")
	if !v.Bool() || !strings.HasPrefix(string(prov), "managed:") {
		return false
	}
	cfg, ok := e.Config.Row(path, r.ID)
	return ok && !cfg.Get("disabled").Bool()
}

// DesiredFor works out the instances. Pure.
func DesiredFor(e *schema.Effective, p Paths) Desired {
	d := Desired{Instances: map[string]Instance{}, Held: map[string]bool{}}
	tethers := map[string]bool{}
	for _, r := range e.Rows("/interface/usb-tether") {
		tethers[r.Get("name").Str()] = true
	}
	for _, r := range e.Rows(dschema.DHCP4ClientPath) {
		if !r.Enabled() {
			if heldOff(e, dschema.DHCP4ClientPath, r) {
				d.Held[Key(r.Get("interface").Str(), 4)] = true
			}
			continue
		}
		in := Instance{Row: r.ID, Iface: r.Get("interface").Str(), Fam: 4}
		in.Key, in.Tether = Key(in.Iface, 4), tethers[in.Iface]
		in.Config = conf4(r, p, in.Key)
		d.Instances[in.Key] = in
	}
	for _, r := range e.Rows(dschema.DHCP6ClientPath) {
		if !r.Enabled() {
			if heldOff(e, dschema.DHCP6ClientPath, r) {
				d.Held[Key(r.Get("interface").Str(), 6)] = true
			}
			continue
		}
		in := Instance{Row: r.ID, Iface: r.Get("interface").Str(), Fam: 6, IAID: IAIDOf(r), CustomDUID: strings.ToLower(r.Get("custom-duid").Str()), Aliases: strs(r.Get("prefix-aliases"))}
		in.Key, in.Tether = Key(in.Iface, 6), tethers[in.Iface]
		in.Config = conf6(r, p, in.Key, in.IAID)
		d.Instances[in.Key] = in
	}
	return d
}

func common(b *strings.Builder, p Paths, key string) {
	fmt.Fprintf(b, "# Written by flintwalld for %s. Changes are lost.\n", key)
	b.WriteString("noconfigure\n")
	fmt.Fprintf(b, "script %s\n", p.Hook)
	fmt.Fprintf(b, "logfile %s\n", p.LogFile(key))
	fmt.Fprintf(b, "env FLINTWALL_HOOK_SOCKET=%s\n", p.HookSocket)
	b.WriteString("env FLINTWALL_HOOK_KIND=dhcpcd\n")
	fmt.Fprintf(b, "env FLINTWALL_HOOK_OWNER=%s\n", key)
}

func conf4(r schema.EffRow, p Paths, key string) string {
	var b strings.Builder
	common(&b, p, key)
	b.WriteString("noipv4ll\nnogateway\nnoipv6\n")
	if v := r.Get("vendor-class").Str(); v != "" {
		fmt.Fprintf(&b, "vendorclassid %s\n", quote(v))
	} else {
		// With none, dhcpcd sends its own, which names the kernel's version (A-225).
		b.WriteString("vendorclassid\n")
	}
	switch id := r.Get("client-id").Str(); id {
	case "mac":
		b.WriteString("clientid\n")
	case "duid":
		b.WriteString("duid\n")
	case "none":
	default:
		fmt.Fprintf(&b, "clientid %s\n", id)
	}
	if h := r.Get("host-name").Str(); h != "" {
		fmt.Fprintf(&b, "hostname %s\n", h)
	}
	if u := r.Get("user-class").Str(); u != "" {
		fmt.Fprintf(&b, "userclass %s\n", quote(u))
	}
	if s := strs(r.Get("accept-servers")); len(s) > 0 {
		fmt.Fprintf(&b, "whitelist %s\n", strings.Join(s, " "))
	}
	if s := strs(r.Get("reject-servers")); len(s) > 0 {
		fmt.Fprintf(&b, "blacklist %s\n", strings.Join(s, " "))
	}
	if r.Get("anonymous").Bool() {
		b.WriteString("anonymous\n")
	}
	if r.Get("last-lease").Bool() {
		b.WriteString("lastlease\n")
	}
	if r.Get("nodelay").Bool() {
		b.WriteString("nodelay\n")
	}
	for _, v := range strs(r.Get("vendor-specific")) {
		fmt.Fprintf(&b, "vendor %s\n", v)
	}
	if m := r.Get("fqdn").Str(); m != "" && m != "no" {
		fmt.Fprintf(&b, "fqdn %s\n", m)
	}
	if r.Get("use-broadcast").Bool() {
		b.WriteString("broadcast\n")
	}
	if r.Get("allow-reconfigure").Bool() {
		b.WriteString("noauthrequired\n")
	}
	if a := r.Get("request-address").Str(); a != "" {
		fmt.Fprintf(&b, "request %s\n", a)
	}
	if v := r.Get("lease-time-request"); !v.IsZero() {
		fmt.Fprintf(&b, "leasetime %d\n", v.Int())
	}
	for _, o := range strs(r.Get("require-options")) {
		fmt.Fprintf(&b, "require %s\n", o)
	}
	if p := r.Get("auth-protocol").Str(); p != "" && p != "none" {
		fmt.Fprintf(&b, "authprotocol %s\n", p)
		// The key is a reference here, so the plan and the instance's state never hold it: Apply
		// puts the value in only as it writes dhcpcd's file.
		fmt.Fprintf(&b, "authtoken %d %s forever %s%s%s\n", r.Get("auth-secret-id").Int(), strconv.Quote(strings.ReplaceAll(r.Get("auth-realm").Str(), secretOpen, "")),
			secretOpen, r.Get("auth-secret").Str(), secretClose)
	}
	fmt.Fprintf(&b, "request_time %d\n", r.Get("request-time").Int())
	fmt.Fprintf(&b, "reboot %d\n", r.Get("reboot-timeout").Int())
	fmt.Fprintf(&b, "timeout %d\n", r.Get("timeout").Int())
	// 212, 6rd, is always asked for, so status shows when an ISP offers it. So are 6 and 42, so
	// status shows the ISP's DNS and NTP servers whether or not use-peer-dns and use-peer-ntp use
	// them, as PPP's usepeerdns always is (A-481). reject-options still stops either being asked for.
	opts := []string{"sixrd", "domain_name_servers", "ntp_servers"}
	if r.Get("use-peer-routes").Bool() {
		opts = append(opts, "classless_static_routes")
	}
	if r.Get("use-peer-mtu").Bool() {
		opts = append(opts, "interface_mtu")
	}
	opts = append(opts, strs(r.Get("request-options"))...)
	// A rejected option isn't asked for either, and its nooption comes last, as a later option line
	// would ask for it again.
	rejected := strs(r.Get("reject-options"))
	for _, o := range opts {
		if !slices.Contains(rejected, o) {
			fmt.Fprintf(&b, "option %s\n", o)
		}
	}
	for _, o := range rejected {
		fmt.Fprintf(&b, "nooption %s\n", o)
	}
	return b.String()
}

func conf6(r schema.EffRow, p Paths, key string, iaid uint32) string {
	var b strings.Builder
	common(&b, p, key)
	// The kernel owns router advertisements (A-226): dhcpcd only does DHCPv6, and starts it with no RA.
	b.WriteString("noipv6rs\nnoipv4\n")
	if r.Get("custom-duid").IsZero() {
		fmt.Fprintf(&b, "duid %s\n", r.Get("duid-type").Str())
	}
	fmt.Fprintf(&b, "iaid %d\n", iaid)
	naID, pdID := int64(iaid), int64(iaid)
	if v := r.Get("custom-iana-id"); !v.IsZero() {
		naID = v.Int()
	}
	if v := r.Get("custom-iapd-id"); !v.IsZero() {
		pdID = v.Int()
	}
	for _, want := range strs(r.Get("request")) {
		switch want {
		case "address":
			fmt.Fprintf(&b, "ia_na %d\n", naID)
		case "prefix":
			hint, length := "::", r.Get("prefix-length").Int()
			if h, err := netip.ParsePrefix(r.Get("prefix-hint").Str()); err == nil {
				hint, length = h.Masked().Addr().String(), int64(h.Bits())
			}
			fmt.Fprintf(&b, "ia_pd %d/%s/%d -\n", pdID, hint, length)
		}
	}
	if r.Get("allow-reconfigure").Bool() {
		b.WriteString("noauthrequired\n")
	}
	// DHCPv6's option names take dhcp6_ in dhcpcd's file, and one it doesn't know drops the whole
	// line it's on, measured, so each goes on its own.
	// 64, the AFTR name, is always asked for, so status shows when an ISP offers DS-Lite.
	// 23, 56 and 31 are always asked for too, so status shows the ISP's DNS and NTP servers whether or
	// not use-peer-dns and use-peer-ntp use them (A-481).
	opts := []string{"dhcp6_sol_max_rt", "dhcp6_aftr_name", "dhcp6_name_servers"}
	if r.Get("use-peer-domain").Bool() {
		opts = append(opts, "dhcp6_domain_search")
	}
	opts = append(opts, "dhcp6_ntp_server", "dhcp6_sntp_servers")
	if r.Get("rapid-commit").Bool() {
		opts = append(opts, "dhcp6_rapid_commit")
	}
	for _, o := range opts {
		fmt.Fprintf(&b, "option %s\n", o)
	}
	if r.Get("anonymous").Bool() {
		b.WriteString("anonymous\n")
	}
	return b.String()
}

// A secret's reference in an instance's file, which Apply replaces with its value as it writes it.
const (
	secretOpen  = "@@secret("
	secretClose = ")@@"
)

// SecretRefs lists the references in a file, for Apply to resolve.
func SecretRefs(conf string) []string {
	var out []string
	for rest := conf; ; {
		i := strings.Index(rest, secretOpen)
		if i < 0 {
			return out
		}
		rest = rest[i+len(secretOpen):]
		j := strings.Index(rest, secretClose)
		if j < 0 {
			return out
		}
		out = append(out, rest[:j])
		rest = rest[j:]
	}
}

// quote writes free text for dhcpcd's file. The text never holds the opening of a secret's
// reference: Apply replaces every reference it finds in the file, so one in free text would read a
// secret and send it to the server. The schema refuses it; this is the same check where the
// text is written.
func quote(s string) string {
	s = strings.ReplaceAll(s, secretOpen, "")
	if strings.ContainsAny(s, " \t\"#") {
		return strconv.Quote(s)
	}
	return s
}

// Route is a classless static route, option 121.
type Route struct {
	Dst netip.Prefix `json:"dst"`
	Via netip.Addr   `json:"via"`
}

// Lease4 is a DHCPv4 lease as the hook gave it.
type Lease4 struct {
	Address   netip.Prefix `json:"address"`
	Routers   []netip.Addr `json:"routers,omitempty"`
	Server    string       `json:"server,omitempty"`
	LeaseTime int64        `json:"lease-time"`
	T1        int64        `json:"t1"`
	T2        int64        `json:"t2"`
	Bound     time.Time    `json:"bound"` // the last BOUND, RENEW or REBIND
	Start     time.Time    `json:"start"` // when this address's lease began
	DNS       []string     `json:"dns,omitempty"`
	NTP       []string     `json:"ntp,omitempty"`
	Classless []Route      `json:"classless,omitempty"`
	// Dropped are option 121 entries that were not routes, or past the cap, and why (A-1160).
	Dropped  []string          `json:"dropped,omitempty"`
	Options  map[string]string `json:"options,omitempty"`
	Renewals int               `json:"renewals"`
}

// End is when the lease runs out.
func (l *Lease4) End() time.Time { return l.Bound.Add(time.Duration(l.LeaseTime) * time.Second) }

// RenewAt and RebindAt are T1 and T2.
func (l *Lease4) RenewAt() time.Time  { return l.Bound.Add(time.Duration(l.T1) * time.Second) }
func (l *Lease4) RebindAt() time.Time { return l.Bound.Add(time.Duration(l.T2) * time.Second) }

// Lease6 is a DHCPv6 reply's IA_NA and IA_PD as the hook gave them.
type Lease6 struct {
	Addr       netip.Addr        `json:"addr,omitzero"`
	AddrPL     int64             `json:"addr-pl,omitempty"`
	AddrVL     int64             `json:"addr-vl,omitempty"`
	Prefix     netip.Prefix      `json:"prefix,omitzero"`
	PL         int64             `json:"pl,omitempty"`
	VL         int64             `json:"vl,omitempty"`
	T1         int64             `json:"t1"`
	T2         int64             `json:"t2"`
	Bound      time.Time         `json:"bound"`
	Start      time.Time         `json:"start"`
	ServerDUID string            `json:"server-duid,omitempty"`
	DNS        []string          `json:"dns,omitempty"`
	Domains    []string          `json:"domains,omitempty"`
	NTP        []string          `json:"ntp,omitempty"`
	Options    map[string]string `json:"options,omitempty"`
	Renewals   int               `json:"renewals"`
}

// End is when the last of it runs out.
func (l *Lease6) End() time.Time {
	vl := l.VL
	if l.AddrVL > vl {
		vl = l.AddrVL
	}
	return l.Bound.Add(time.Duration(vl) * time.Second)
}

// PrefixEnds are when the prefix's preferred and valid lifetimes end.
func (l *Lease6) PrefixEnds() (time.Time, time.Time) {
	return l.Bound.Add(time.Duration(l.PL) * time.Second), l.Bound.Add(time.Duration(l.VL) * time.Second)
}

func (l *Lease6) RenewAt() time.Time  { return l.Bound.Add(time.Duration(l.T1) * time.Second) }
func (l *Lease6) RebindAt() time.Time { return l.Bound.Add(time.Duration(l.T2) * time.Second) }

func atoi(s string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n
}

func addrs(s string) []netip.Addr {
	var out []netip.Addr
	for _, f := range strings.Fields(s) {
		if a, err := netip.ParseAddr(f); err == nil {
			out = append(out, a)
		}
	}
	return out
}

func words(s string) []string { return strings.Fields(s) }

// newOptions keeps every new_ value the hook was given, without the prefix.
func newOptions(env map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range env {
		if name, ok := strings.CutPrefix(k, "new_"); ok {
			out[name] = v
		}
	}
	return out
}

// ParseLease4 reads a DHCPv4 lease from the hook's environment.
func ParseLease4(env map[string]string, now time.Time) (*Lease4, error) {
	a, err := netip.ParseAddr(env["new_ip_address"])
	if err != nil || !a.Is4() {
		return nil, fmt.Errorf("no address in the lease: %q", env["new_ip_address"])
	}
	if !usableUnicast(a) {
		return nil, fmt.Errorf("the leased address %s is not a host's address", a)
	}
	bits := 32
	if c := strings.TrimSpace(env["new_subnet_cidr"]); c != "" {
		n, err := strconv.Atoi(c)
		if err != nil || n < 1 || n > 32 {
			return nil, fmt.Errorf("the lease's prefix length %q is not 1 to 32", c)
		}
		bits = n
	}
	l := &Lease4{Address: netip.PrefixFrom(a, bits), Routers: addrs(env["new_routers"]), Server: env["new_dhcp_server_identifier"],
		LeaseTime: atoi(env["new_dhcp_lease_time"]), T1: atoi(env["new_dhcp_renewal_time"]), T2: atoi(env["new_dhcp_rebinding_time"]),
		Bound: now, Start: now, DNS: words(env["new_domain_name_servers"]), NTP: words(env["new_ntp_servers"]), Options: newOptions(env)}
	if l.LeaseTime == 0 {
		l.LeaseTime = 1<<32 - 1 // infinite
	}
	if l.T1 == 0 {
		l.T1 = l.LeaseTime / 2
	}
	if l.T2 == 0 {
		l.T2 = l.LeaseTime * 7 / 8
	}
	l.Classless, l.Dropped = parseClassless(env["new_classless_static_routes"])
	return l, nil
}

// parseClassless reads dhcpcd's rendering of option 121: "dst/len gateway" pairs. An entry that is
// not an IPv4 prefix and an IPv4 gateway is dropped and said, and so is every route past
// MaxClasslessRoutes (A-1160).
func parseClassless(s string) ([]Route, []string) {
	f := strings.Fields(s)
	var out []Route
	var dropped []string
	over := 0
	for i := 0; i < len(f); i += 2 {
		if i+1 >= len(f) {
			dropped = append(dropped, fmt.Sprintf("option 121 entry %q has no router", f[i]))
			break
		}
		d, err1 := netip.ParsePrefix(f[i])
		g, err2 := netip.ParseAddr(f[i+1])
		if err1 != nil || err2 != nil || !d.Addr().Is4() || !g.Is4() {
			dropped = append(dropped, fmt.Sprintf("option 121 entry %q %q is not an IPv4 prefix and router", f[i], f[i+1]))
			continue
		}
		if len(out) >= MaxClasslessRoutes {
			over++
			continue
		}
		out = append(out, Route{Dst: d.Masked(), Via: g})
	}
	if over > 0 {
		dropped = append(dropped, fmt.Sprintf("option 121: more than %d routes, the last %d ignored", MaxClasslessRoutes, over))
	}
	return out, dropped
}

// ParseLease6 reads a DHCPv6 reply from the hook's environment: the first IA_NA and IA_PD.
func ParseLease6(env map[string]string, now time.Time) (*Lease6, error) {
	l := &Lease6{Bound: now, Start: now, ServerDUID: colons(env["new_dhcp6_server_id"]), DNS: words(env["new_dhcp6_name_servers"]),
		Domains: words(env["new_dhcp6_domain_search"]), Options: newOptions(env)}
	l.NTP = append(words(env["new_dhcp6_ntp_server_addr"]), words(env["new_dhcp6_sntp_servers"])...)
	if a, err := netip.ParseAddr(env["new_dhcp6_ia_na1_ia_addr1"]); err == nil {
		l.Addr, l.AddrPL, l.AddrVL = a, atoi(env["new_dhcp6_ia_na1_ia_addr1_pltime"]), atoi(env["new_dhcp6_ia_na1_ia_addr1_vltime"])
		l.T1, l.T2 = atoi(env["new_dhcp6_ia_na1_t1"]), atoi(env["new_dhcp6_ia_na1_t2"])
	}
	if a, err := netip.ParseAddr(env["new_dhcp6_ia_pd1_prefix1"]); err == nil {
		bits := int(atoi(env["new_dhcp6_ia_pd1_prefix1_length"]))
		l.Prefix = netip.PrefixFrom(a, bits).Masked()
		l.PL, l.VL = atoi(env["new_dhcp6_ia_pd1_prefix1_pltime"]), atoi(env["new_dhcp6_ia_pd1_prefix1_vltime"])
		if t := atoi(env["new_dhcp6_ia_pd1_t1"]); t > 0 {
			l.T1, l.T2 = t, atoi(env["new_dhcp6_ia_pd1_t2"])
		}
	}
	if !l.Addr.IsValid() && !l.Prefix.IsValid() {
		return nil, fmt.Errorf("no address or prefix in the reply")
	}
	if l.T1 == 0 {
		vl := l.VL
		if vl == 0 {
			vl = l.AddrVL
		}
		l.T1, l.T2 = vl/2, vl*4/5
	}
	return l, nil
}

// colons writes hex as bytes with colons, as a DUID is shown.
func colons(h string) string {
	h = strings.ToLower(strings.ReplaceAll(h, ":", ""))
	var parts []string
	for i := 0; i+1 < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// overlapSides says whether the prefixes of own that a lease's subnet lies in (equal to or inside, as
// LeaseAddressFault reads them) include one on the client's port (here), and one elsewhere.
func overlapSides(lease netip.Prefix, own, here []netip.Prefix) (onHere, elsewhere bool) {
	sub := lease.Masked()
	for _, o := range own {
		if !o.Addr().Is4() || !o.Masked().Overlaps(sub) || sub.Bits() < o.Bits() {
			continue
		}
		if slices.Contains(here, o) {
			onHere = true
		} else {
			elsewhere = true
		}
	}
	return onHere, elsewhere
}

// Owner is the owner named on what a client puts in the layer.
func Owner(path, iface string) string { return path + " " + iface }

// left is the seconds from now to a deadline, at least 1 while it's ahead, and 0 once past.
func left(deadline, now time.Time) int64 {
	d := deadline.Sub(now)
	if d <= 0 {
		return 0
	}
	s := int64(d / time.Second)
	if s < 1 {
		s = 1
	}
	return s
}

// LayerRow is one row a lease puts in the dynamic layer.
type LayerRow struct {
	Path, ID, Owner string
	Fields          map[string]any
}

// LeaseRouter is the router a lease gives, which a check with gateway=dhcp follows (A-1749): the
// next hop of the lease's default, as its default route has it, the classless default's when option
// 121 gives one and option 3's first router fit to be one otherwise. No live lease, or no router, is
// none, and such a check has no path.
func LeaseRouter(l *Lease4, now time.Time, own []netip.Prefix) (netip.Addr, bool) {
	if l == nil || !now.Before(l.End()) {
		return netip.Addr{}, false
	}
	if len(l.Classless) > 0 {
		ok, _ := Accepted4(l, "yes", own)
		for _, c := range ok {
			if c.Dst.Bits() == 0 {
				return c.Via, true
			}
		}
	}
	if rs, _ := acceptedRouters(l, own); len(rs) > 0 {
		return rs[0], true
	}
	return netip.Addr{}, false
}

// Rows4 is what a DHCPv4 lease puts in the layer: the address, with what's left of the lease
// as its lifetimes, and the routes. Pure.
//
// own are the prefixes the box has otherwise, which are configured prefixes, pool pieces and its own
// static addresses: a route that would take over one of them, or a next hop that is one, is left out,
// and the second result says each thing left out and why (A-1160). The lease's own subnet is
// compared with these alone: another client's leased subnet is not a network the box has, so two
// WANs on one upstream subnet are each served as sent (A-1160). leased are the other clients'
// leased host addresses, which a route of this lease must not take over or name as its next hop.
// here are those of own that are on the client's own interface.
func Rows4(r schema.EffRow, l *Lease4, now time.Time, own, leased, here []netip.Prefix) ([]LayerRow, []string) {
	if l == nil || !now.Before(l.End()) {
		return nil, nil
	}
	iface := r.Get("interface").Str()
	owner := Owner(dschema.DHCP4ClientPath, iface)
	life := left(l.End(), now)
	addr := l.Address
	var refused []string
	cut, noPrefixRoute := false, false
	mode := r.Get("add-default-route").Str()
	if why := LeaseAddressFault(l.Address, mode, own); why != "" {
		// The lease is kept (A-1160). How its address goes on decides whether a renewal can be one:
		// dhcpcd puts ciaddr in a renewal only when the kernel's address has the lease's mask, and the /32
		// this used to be made every Renew a REQUEST with no ciaddr, which the server refused (real box,
		// V1; A-3339).
		onHere, elsewhere := overlapSides(l.Address, own, here)
		switch {
		case holds(own, l.Address.Addr()) || onHere && elsewhere:
			// The box's own address is already on the box with its own length; and a subnet over prefixes on
			// this port and another can take neither form below. A host address, as before.
			addr, cut = netip.PrefixFrom(l.Address.Addr(), 32), true
			refused = append(refused, fmt.Sprintf("address %s: %s; installed as %s", l.Address, why, addr))
		case onHere && !(l.Address.Masked().Bits() < defaultClassBits && mode == "no"):
			// The subnet is this port's own already: its connected route is this port's whatever this address
			// does, so nothing is taken over, and the address goes on as sent. noprefixroute would not do here:
			// a static address of the subnet added after it would be its secondary and make no route at all.
			// Not an overlap to alarm on; said, as the port has a static address in the subnet too.
			refused = append(refused, fmt.Sprintf("address %s: its subnet is this port's own static subnet, so it goes on as sent beside it", l.Address))
		default:
			// The connected route of its subnet is what would take over a network the box has on another port:
			// the address keeps the lease's length, with no route to its subnet.
			cut, noPrefixRoute = true, true
			refused = append(refused, fmt.Sprintf("address %s: %s; installed with no route to its subnet (noprefixroute)", l.Address, why))
		}
	}
	own = append(append([]netip.Prefix(nil), own...), leased...)
	af := map[string]any{"address": addr.String(), "interface": iface, "valid-lifetime": life, "preferred-lifetime": life}
	if noPrefixRoute {
		af["noprefixroute"] = true
	}
	out := []LayerRow{{Path: dschema.Address4Path, ID: "dhcp4-" + r.ID, Owner: owner, Fields: af}}
	table := r.Get("default-route-table").Str()
	route := func(id string, dst netip.Prefix, via netip.Addr) LayerRow {
		f := map[string]any{"dst-address": dst.String(), "gateway": []any{via.String() + "%" + iface},
			"distance": r.Get("default-route-distance").Int(), "routing-table": table}
		if dst.Bits() == 0 {
			if ps := r.Get("default-route-pref-src").Str(); ps != "" {
				f["pref-src"] = ps
			}
			if c := r.Get("default-route-check").Str(); c != "" {
				f["check"] = c
			}
		}
		if cut {
			// With the address a host address no connected prefix holds the router: the route says it is on
			// the link, or the resolver withholds it and the WAN has an address and no way out.
			f["onlink"] = true
		}
		return LayerRow{Path: ipfam.RoutePathFor(dst.String()), ID: id, Owner: owner, Fields: f}
	}
	if hr, ok := serverHostRoute(r, l, noPrefixRoute, own, owner, iface); ok {
		out = append(out, hr)
	}
	classless := r.Get("use-peer-routes").Bool() && (len(l.Classless) > 0 || len(l.Dropped) > 0)
	if classless {
		var ok []Route
		var why []string
		ok, why = Accepted4(l, mode, own)
		refused = append(refused, why...)
		// Routes keep the index they had in the lease, so a route left out doesn't rename the rest.
		for i, c := range l.Classless {
			if !slices.Contains(ok, c) {
				continue
			}
			if c.Dst.Bits() == 0 {
				out = append(out, route("dhcp4-"+r.ID+"-default", c.Dst, c.Via))
				continue
			}
			out = append(out, route(fmt.Sprintf("dhcp4-%s-r%d", r.ID, i), c.Dst, c.Via))
		}
	} else if mode == "yes" && len(l.Routers) > 0 {
		// Option 3 is ignored when option 121 came, as RFC 3442 says.
		routers, why := acceptedRouters(l, own)
		refused = append(refused, why...)
		if len(routers) > 0 {
			out = append(out, route("dhcp4-"+r.ID+"-default", netip.MustParsePrefix("0.0.0.0/0"), routers[0]))
		}
	}
	return out, refused
}

// serverHostRoute is the host route to the lease's server through the client's port, for a lease put on
// with no route to its subnet (A-3339). dhcpcd renews by unicast to the server with no
// source address or device bound, so the kernel routes it by destination in the main table: with the
// lease's subnet left to another port's connected route (A-3339), the renewal went out that port, where
// the box asked ARP for the server and nothing answered; the lease lived only by the broadcast rebind at
// T2. A /32 to the server, on the lease's port, sends the renewal (and the server's address alone) out
// the port the lease came on; every other address of the subnet still goes by the other port's route.
//
// Only for a server inside the lease's subnet (one on the link; a relayed server is reached by the
// lease's routes as before), a host address that is not the box's own nor another client's lease. It
// goes in main, where the other port's connected route is and where the box's own unbound traffic is
// looked up, whatever default-route-table says (that table is the lease's routes for forwarded
// traffic), with the lease's default-route-distance. It is owned by the lease, so it comes and goes
// with it. IPv4 only: a DHCPv6 address is a /128 with no subnet to overlap.
func serverHostRoute(r schema.EffRow, l *Lease4, noPrefixRoute bool, own []netip.Prefix, owner, iface string) (LayerRow, bool) {
	if !noPrefixRoute {
		return LayerRow{}, false
	}
	srv, err := netip.ParseAddr(strings.TrimSpace(l.Server))
	if err != nil || !srv.Is4() || !usableUnicast(srv) || srv == l.Address.Addr() || !l.Address.Masked().Contains(srv) || holds(own, srv) {
		return LayerRow{}, false
	}
	return LayerRow{Path: ipfam.RoutePathFor(srv.String()), ID: "dhcp4-" + r.ID + "-server", Owner: owner, Fields: map[string]any{
		"dst-address": netip.PrefixFrom(srv, 32).String(), "gateway": []any{iface},
		"distance": r.Get("default-route-distance").Int(), "routing-table": "main"}}, true
}

// Rows6 is what a DHCPv6 reply puts in the layer: the IA_NA address with its lifetimes, and the
// unreachable route for the delegation (RFC 7084 WPD-5). The delegation itself feeds its pool.
func Rows6(r schema.EffRow, l *Lease6, now time.Time) []LayerRow {
	if l == nil {
		return nil
	}
	iface := r.Get("interface").Str()
	owner := Owner(dschema.DHCP6ClientPath, iface)
	var out []LayerRow
	if l.Addr.IsValid() {
		vl, pl := left(l.Bound.Add(time.Duration(l.AddrVL)*time.Second), now), left(l.Bound.Add(time.Duration(l.AddrPL)*time.Second), now)
		if vl > 0 {
			if pl > vl {
				pl = vl
			}
			out = append(out, LayerRow{Path: dschema.AddressPath, ID: "dhcp6-" + r.ID + "-na", Owner: owner, Fields: map[string]any{
				"address": netip.PrefixFrom(l.Addr, 128).String(), "interface": iface, "valid-lifetime": vl, "preferred-lifetime": pl}})
		}
	}
	if l.Prefix.IsValid() {
		if _, valid := l.PrefixEnds(); now.Before(valid) {
			out = append(out, LayerRow{Path: ipfam.Route6, ID: "dhcp6-" + r.ID + "-null", Owner: owner, Fields: map[string]any{
				"dst-address": l.Prefix.String(), "type": "unreachable", "routing-table": "main"}})
		}
	}
	return out
}

// OptionLines writes the options received for status: code, name, raw hex where the lease file
// had it, and the hook's decoded value. Pure.
func OptionLines(decoded map[string]string, raw map[int]string, fam int) []string {
	names := codes4
	if fam == 6 {
		names = codes6
	}
	byName := map[string]int{}
	for c, n := range names {
		byName[n] = c
	}
	seen := map[int]bool{}
	var out []string
	add := func(code int, name, rawHex, value string) {
		line := fmt.Sprintf("%d %s", code, name)
		if code < 0 {
			line = name
		}
		if rawHex != "" {
			line += " raw=" + rawHex
		}
		if value != "" {
			line += " value=" + value
		}
		out = append(out, line)
	}
	// What the server sent, in the file's order of codes, with the hook's value beside it.
	var cs []int
	for c := range raw {
		cs = append(cs, c)
	}
	sort.Ints(cs)
	for _, c := range cs {
		seen[c] = true
		name := names[c]
		if name == "" {
			name = "unknown"
		}
		add(c, name, raw[c], valueFor(decoded, name, fam))
	}
	// What the hook decoded that the file didn't show, such as values dhcpcd works out.
	var ks []string
	for k := range decoded {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		base := k
		if fam == 6 {
			base = strings.TrimPrefix(k, "dhcp6_")
		}
		if c, ok := byName[base]; ok {
			if !seen[c] {
				seen[c] = true
				add(c, base, "", decoded[k])
			}
			continue
		}
		if c, ok := byName[topName(base)]; ok && seen[c] {
			continue // a part of an option already listed, such as ia_pd1_prefix1
		}
		add(-1, k, "", decoded[k])
	}
	return out
}

func topName(n string) string {
	for _, p := range []string{"ia_pd", "ia_na", "ia_ta", "sixrd"} {
		if strings.HasPrefix(n, p) {
			return p
		}
	}
	return n
}

func valueFor(decoded map[string]string, name string, fam int) string {
	key := name
	if fam == 6 {
		key = "dhcp6_" + name
	}
	if v, ok := decoded[key]; ok {
		return v
	}
	// An option dhcpcd decodes into parts, such as 6rd's: list them.
	var parts []string
	for k, v := range decoded {
		if strings.HasPrefix(k, key+"_") {
			parts = append(parts, strings.TrimPrefix(k, key+"_")+"="+v)
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, " ")
}

// codes4 and codes6 name the options dhcpcd 10.5.2 knows, as `dhcpcd -V` lists them.
var codes4 = map[int]string{1: "subnet_mask", 2: "time_offset", 3: "routers", 6: "domain_name_servers", 12: "host_name", 15: "domain_name",
	26: "interface_mtu", 28: "broadcast_address", 42: "ntp_servers", 43: "vendor_encapsulated_options", 51: "dhcp_lease_time",
	53: "dhcp_message_type", 54: "dhcp_server_identifier", 56: "dhcp_message", 58: "dhcp_renewal_time", 59: "dhcp_rebinding_time",
	60: "vendor_class_identifier", 61: "dhcp_client_identifier", 81: "fqdn", 100: "posix_timezone", 101: "tzdb_timezone",
	108: "ipv6_only_preferred", 114: "captive_portal_uri", 119: "domain_search", 121: "classless_static_routes", 145: "forcerenew_nonce_capable",
	212: "sixrd", 249: "ms_classless_static_routes", 252: "wpad_url"}

var codes6 = map[int]string{1: "client_id", 2: "server_id", 3: "ia_na", 5: "ia_addr", 7: "preference", 13: "status_code", 14: "rapid_commit",
	21: "sip_servers_names", 22: "sip_servers_addresses", 23: "name_servers", 24: "domain_search", 25: "ia_pd", 26: "prefix",
	31: "sntp_servers", 32: "info_refresh_time", 56: "ntp_server", 64: "aftr_name", 67: "pd_exclude", 82: "sol_max_rt",
	83: "inf_max_rt", 94: "s46_cont_mape", 95: "s46_cont_mapt", 96: "s46_cont_lw", 103: "captive_portal_uri"}

// ParseOptions4 reads a DHCPv4 message's options, as dhcpcd keeps the last one in its lease
// file: the fixed BOOTP part, the magic cookie, then code, length and value.
func ParseOptions4(msg []byte) map[int]string {
	out := map[int]string{}
	if len(msg) < 240 || msg[236] != 99 || msg[237] != 130 || msg[238] != 83 || msg[239] != 99 {
		return out
	}
	for i := 240; i < len(msg); {
		code := int(msg[i])
		if code == 255 {
			break
		}
		if code == 0 {
			i++
			continue
		}
		if i+1 >= len(msg) {
			break
		}
		n := int(msg[i+1])
		if i+2+n > len(msg) {
			break
		}
		out[code] += fmt.Sprintf("%x", msg[i+2:i+2+n])
		i += 2 + n
	}
	return out
}

// ParseOptions6 reads a DHCPv6 message's top-level options: type and transaction id, then
// code, length and value, two bytes each.
func ParseOptions6(msg []byte) map[int]string {
	out := map[int]string{}
	if len(msg) < 4 {
		return out
	}
	for i := 4; i+4 <= len(msg); {
		code := int(msg[i])<<8 | int(msg[i+1])
		n := int(msg[i+2])<<8 | int(msg[i+3])
		if i+4+n > len(msg) {
			break
		}
		out[code] = fmt.Sprintf("%x", msg[i+4:i+4+n])
		i += 4 + n
	}
	return out
}
