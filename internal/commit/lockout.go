package commit

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/system"
)

// The lockout check, W-FW-38, for the session making a commit (03-config's lockout check). The
// session is followed from its source to the box's address and port it reached, through each
// kind of thing that can cut it: the firewall, which its subsystem answers, the box's own
// address, the route back, and the SSH service. Each compares running with the candidate, and
// speaks only when running lets the session through and the candidate doesn't, so what it can't
// know, such as an address from outside config, stays quiet rather than raising a false warning.

const rulePath = "/routing/rule"

// sessionPath is the actor's session as a path, or false with no network path, as on the
// console or the local socket.
func sessionPath(a Actor) (recon.SessionPath, bool) {
	if a.Local == "" || a.Source == "" {
		return recon.SessionPath{}, false
	}
	local, err := netip.ParseAddrPort(a.Local)
	if err != nil {
		return recon.SessionPath{}, false
	}
	src, err := login.ParseSource(a.Source)
	if err != nil {
		return recon.SessionPath{}, false
	}
	return recon.SessionPath{Source: netip.AddrPortFrom(src, 0), Local: netip.AddrPortFrom(local.Addr().Unmap(), local.Port()), Auth: a.Auth, Via: a.Via}, true
}

// sessionPathOf is sessionPath with the channel a rule sees: a terminal under a web session is held to the
// web service as the session is (A-3921).
func (e *Engine) sessionPathOf(a Actor) (recon.SessionPath, bool) {
	s, ok := sessionPath(a)
	if ok && e.webBound(a) {
		s.Via = "web"
	}
	return s, ok
}

// lockoutProblems is W-FW-38 for each way this commit would cut the actor's session.
func (e *Engine) lockoutProblems(running, next *schema.Config, a Actor) []schema.Problem {
	s, ok := e.sessionPathOf(a)
	if !ok {
		return nil
	}
	var why []string
	if e.graph != nil {
		// Both as the box reads them with the holds now in force, as the compiler does.
		why = append(why, e.graph.Lockout(e.effective(running, nil).HeldConfig(), e.effective(next, nil).HeldConfig(), s)...)
	}
	for _, f := range []func(running, next *schema.Config, s recon.SessionPath) string{addressLockout, routeLockout, e.serviceLockout} {
		if w := f(running, next, s); w != "" {
			why = append(why, w)
		}
	}
	// And the states the candidate's triggers could put the box in, each against the candidate: a
	// trigger that would cut this session once active is said now, not when it fires.
	for _, st := range system.TriggerStates(next) {
		when := "with every trigger active"
		if st.Trigger != "" {
			when = "while trigger " + st.Trigger + " is active"
		}
		when += " (it " + strings.Join(st.Holds, ", ") + ")"
		var tw []string
		if e.graph != nil {
			tw = append(tw, e.graph.Lockout(next, st.Config, s)...)
		}
		for _, f := range []func(running, next *schema.Config, s recon.SessionPath) string{addressLockout, routeLockout, e.serviceLockout} {
			if w := f(next, st.Config, s); w != "" {
				tw = append(tw, w)
			}
		}
		for _, w := range tw {
			why = append(why, when+": "+w)
		}
	}
	var out []schema.Problem
	for _, w := range why {
		out = append(out, schema.Problem{Severity: schema.SevWarning, Code: "W-FW-38", Rule: "lockout", Path: "/commit",
			Message: fmt.Sprintf("this commit may block your current session from %s to %s: %s", s.Source.Addr(), s.Local, w)})
	}
	return out
}

// addressLockout: the address the session reached is gone from the box. Only an address config
// holds counts, as one from elsewhere, such as the installer's, isn't the commit's to remove.
func addressLockout(running, next *schema.Config, s recon.SessionPath) string {
	before, ok := addressRow(running, s.Local.Addr())
	if !ok {
		return ""
	}
	after, ok := addressRow(next, s.Local.Addr())
	switch {
	case !ok:
		return fmt.Sprintf("the address: %s would no longer be on %s", s.Local.Addr(), before.Get("interface").Str())
	case after.Get("interface").Str() != before.Get("interface").Str():
		return fmt.Sprintf("the address: %s would move from %s to %s", s.Local.Addr(), before.Get("interface").Str(), after.Get("interface").Str())
	}
	return ""
}

func addressRow(c *schema.Config, a netip.Addr) (schema.Row, bool) {
	for _, r := range ipfam.Addresses(c) {
		if r.Get("disabled").Bool() {
			continue
		}
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && p.Addr().Unmap() == a {
			return r, true
		}
	}
	return schema.Row{}, false
}

// routeLockout: the replies would go somewhere else. Where they go is worked out from config,
// policy rules first, then the table they lead to, by longest prefix and distance, with the
// addresses' own prefixes as connected routes in main.
func routeLockout(running, next *schema.Config, s recon.SessionPath) string {
	before := replyPath(running, s)
	if !strings.HasPrefix(before, "unicast") {
		return ""
	}
	after := replyPath(next, s)
	if after == before {
		return ""
	}
	return fmt.Sprintf("the route back: replies to %s would go %s, not %s", s.Source.Addr(), after, before)
}

// replyPath is where a reply from the box to the session goes: "unicast on <interface>",
// "blackhole", "unreachable", "prohibit", or "nowhere" with no route.
func replyPath(c *schema.Config, s recon.SessionPath) string {
	dst, src := s.Source.Addr().Unmap(), s.Local.Addr()
	for _, r := range c.Rows(rulePath) {
		if r.Get("disabled").Bool() || !ruleMatchesReply(r, dst, src, int(s.Local.Port()), int(s.Source.Port())) {
			continue
		}
		action := r.Get("action").Str()
		switch action {
		case "blackhole", "unreachable", "prohibit":
			return action + ", by a routing rule"
		}
		table := r.Get("table").Str()
		if got := tablePath(c, table, dst); got != "" {
			return got
		}
		if action == "lookup-only-in-table" {
			return "unreachable, as table " + table + " has no route and its rule doesn't fall through"
		}
	}
	if got := tablePath(c, "main", dst); got != "" {
		return got
	}
	return "nowhere, with no route"
}

// ruleMatchesReply says whether a routing rule picks a reply the box sends: what it can't tell
// of one, such as a mark or a service, means it doesn't, as a reply carries neither.
func ruleMatchesReply(r schema.Row, dst, src netip.Addr, sport, dport int) bool {
	for _, f := range []string{"oif", "routing-mark", "fwmark", "tos", "dst-service", "src-service", "suppress-prefixlength", "vrf"} {
		if !r.Get(f).IsZero() {
			return false
		}
	}
	if in := r.Get("interface").Str(); in != "" && in != "lo" {
		return false
	}
	for f, a := range map[string]netip.Addr{"src-address": src, "dst-address": dst} {
		if v := r.Get(f).Str(); v != "" {
			p, err := netip.ParsePrefix(v)
			if err != nil || !p.Masked().Contains(a) {
				return false
			}
		}
	}
	if fam := r.Get("family").Str(); fam == "ipv4" && !dst.Is4() || fam == "ipv6" && dst.Is4() {
		return false
	}
	if p := r.Get("ip-protocol").Str(); p != "" && p != "tcp" && p != "6" {
		return false
	}
	for f, port := range map[string]int{"src-port": sport, "dst-port": dport} {
		if v := r.Get(f).Str(); v != "" {
			lo, hi, _ := strings.Cut(v, "-")
			l, _ := strconv.Atoi(lo)
			h := l
			if hi != "" {
				h, _ = strconv.Atoi(hi)
			}
			if port == 0 || port < l || port > h {
				return false
			}
		}
	}
	if u := r.Get("uid-range").Str(); u != "" {
		// sshd is root.
		if lo, _, _ := strings.Cut(u, "-"); lo != "0" {
			return false
		}
	}
	return true
}

// tablePath is the best route to dst in a table, or "".
func tablePath(c *schema.Config, table string, dst netip.Addr) string {
	best, bits, dist := "", -1, 1<<30
	if table == "" || table == "main" {
		for _, r := range ipfam.Addresses(c) {
			if r.Get("disabled").Bool() {
				continue
			}
			p, err := netip.ParsePrefix(r.Get("address").Str())
			if err == nil && p.Addr().Is4() == dst.Is4() && p.Masked().Contains(dst) && p.Bits() > bits {
				best, bits, dist = "unicast on "+r.Get("interface").Str(), p.Bits(), 0
			}
		}
	}
	for _, r := range ipfam.Routes(c) {
		if r.Get("disabled").Bool() {
			continue
		}
		t := r.Get("routing-table").Str()
		if t == "" {
			t = "main"
		}
		if t != table && !(table == "" && t == "main") {
			continue
		}
		p, err := netip.ParsePrefix(r.Get("dst-address").Str())
		if err != nil || p.Addr().Is4() != dst.Is4() || !p.Masked().Contains(dst) {
			continue
		}
		d := 1
		if v := r.Get("distance"); !v.IsZero() {
			d = int(v.Int())
		}
		if p.Bits() < bits || p.Bits() == bits && d >= dist {
			continue
		}
		typ := r.Get("type").Str()
		if typ == "" {
			typ = "unicast"
		}
		what := typ
		if typ == "unicast" {
			what = "unicast on " + gatewayDev(c, r)
		}
		best, bits, dist = what, p.Bits(), d
	}
	return best
}

// gatewayDev is the interface a route's first gateway leaves by: named, or the one whose
// address prefix holds the gateway.
func gatewayDev(c *schema.Config, r schema.Row) string {
	items := r.Get("gateway").Items()
	if len(items) == 0 {
		return "?"
	}
	a, dev := schema.SplitGateway(items[0].Str())
	if dev != "" {
		return dev
	}
	if !a.IsValid() {
		return "?"
	}
	for _, x := range ipfam.Addresses(c) {
		if p, err := netip.ParsePrefix(x.Get("address").Str()); err == nil && p.Masked().Contains(a) {
			return x.Get("interface").Str()
		}
	}
	return "via " + a.String()
}

// serviceLockout: the service this session came in by would no longer take a new login like it. A web
// session is held to the web service, a token to the API service, anything else to sshd.
func (e *Engine) serviceLockout(running, next *schema.Config, s recon.SessionPath) string {
	path, obj, name := system.SSHServicePath, &system.SSHService, "the SSH service"
	switch s.Via {
	case "web":
		path, obj, name = system.WebServicePath, &system.WebService, "the web service"
	case "api":
		path, obj, name = system.APIServicePath, &system.APIService, "the API service"
	}
	if ok, _ := serviceAdmits(running, path, obj, s, e.aliasHas(running)); !ok {
		return ""
	}
	if ok, why := serviceAdmits(next, path, obj, s, e.aliasHas(next)); !ok {
		return name + ": " + why
	}
	return ""
}

// aliasHas says whether an alias holds an address, from the firewall's view of it, or always
// with none to ask, so an alias never makes the check speak by itself.
func (e *Engine) aliasHas(c *schema.Config) func(name string, a netip.Addr) bool {
	return func(name string, a netip.Addr) bool {
		if e.opts.AliasHas == nil {
			return true
		}
		return e.opts.AliasHas(c, name, a)
	}
}

// serviceAdmits says whether a service (sshd, the web service or the API service), as this config has
// it, takes a new login from the session's source on the address and port it reached, by the same
// method.
func serviceAdmits(c *schema.Config, path string, obj *schema.Object, s recon.SessionPath, aliasHas func(string, netip.Addr) bool) (bool, string) {
	r, _ := c.Row(path, schema.SingletonID)
	get := func(name string) schema.Value {
		if v := r.Get(name); !v.IsZero() {
			return v
		}
		return system.Default(obj, name)
	}
	src, local := s.Source.Addr().Unmap(), s.Local.Addr()
	if get("disabled").Bool() {
		return false, "it would be off"
	}
	// sshd's port is a list; the web and API services have one.
	ports := get("port").Items()
	if len(ports) == 0 {
		ports = []schema.Value{get("port")}
	}
	if !slices.ContainsFunc(ports, func(v schema.Value) bool { return int(v.Int()) == int(s.Local.Port()) }) {
		return false, fmt.Sprintf("it would no longer listen on port %d", s.Local.Port())
	}
	switch get("address-family").Str() {
	case "inet":
		if !local.Is4() {
			return false, "it would listen on IPv4 only"
		}
	case "inet6":
		if local.Is4() {
			return false, "it would listen on IPv6 only"
		}
	}
	if items := get("listen-address").Items(); len(items) > 0 && !slices.ContainsFunc(items, func(v schema.Value) bool {
		if a, err := netip.ParseAddr(v.Str()); err == nil {
			return a.Unmap() == local
		}
		// An interface's name: its addresses in config, or unknown, which admits.
		row, ok := addressRow(c, local)
		return !ok || row.Get("interface").Str() == v.Str()
	}) {
		return false, fmt.Sprintf("listen-address wouldn't include %s", local)
	}
	in := func(field string) bool {
		items := get(field).Items()
		return len(items) == 0 || slices.ContainsFunc(items, func(v schema.Value) bool { return sourceIn(v.Str(), src, aliasHas) })
	}
	if !in("allowed-from") {
		return false, fmt.Sprintf("allowed-from wouldn't include %s", src)
	}
	// How a session logged in is sshd's to ask: the web and API services have no password-auth or pubkey-auth,
	// and a web session's method is the password, so asking them would say a web session is never admitted and
	// the warning would never be given (A-3922).
	if path != system.SSHServicePath {
		return true, ""
	}
	switch s.Auth {
	case "password":
		if !get("password-auth").Bool() {
			return false, "this session logged in with a password, and password-auth would be off"
		}
		if !in("password-auth-from") {
			return false, fmt.Sprintf("this session logged in with a password, and password-auth-from wouldn't include %s", src)
		}
	case "publickey":
		if !get("pubkey-auth").Bool() {
			return false, "this session logged in with a key, and pubkey-auth would be off"
		}
	}
	return true, ""
}

// sourceIn says whether an allowed-from item, a prefix, an address or an alias's name, holds an
// address, an IPv4-mapped prefix being its IPv4 one.
func sourceIn(item string, a netip.Addr, aliasHas func(string, netip.Addr) bool) bool {
	if p, err := netip.ParsePrefix(item); err == nil {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked().Contains(a)
	}
	if x, err := netip.ParseAddr(item); err == nil {
		return x.Unmap() == a
	}
	return aliasHas(item, a)
}
