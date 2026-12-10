package firewall

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/ppp"
)

// natIfaces lists the interfaces a NAT row names on one side ("out" or "in"): the interface, and the
// interfaces of its zones. Interfaces excluded with ! say what the row doesn't cover and are left out.
func natIfaces(c *schema.Config, r schema.Row, side string) []string {
	var out []string
	add := func(n string) {
		if n != "" && !strings.HasPrefix(n, "!") && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	add(r.Get(side + "-interface").Str())
	for _, z := range r.Get(side + "-zone").Items() {
		if !strings.HasPrefix(z.Str(), "!") {
			for _, n := range ZoneInterfaces(c, z.Str()) {
				add(n)
			}
		}
	}
	return out
}

// ifaceHasIPv6 says whether the config gives an interface an IPv6 address: a static one, one from a
// pool, one an enabled /ipv6/dhcp-client asks for, or a PPP client's own (not delegation-only).
func ifaceHasIPv6(c *schema.Config, name string) bool {
	for _, a := range ipfam.Addresses(c) {
		if a.Get("interface").Str() != name || a.Get("disabled").Bool() {
			continue
		}
		if p, err := netip.ParsePrefix(a.Get("address").Str()); err == nil && p.Addr().Unmap().Is6() && !p.Addr().IsLinkLocalUnicast() {
			// A link-local address is on every interface and is never translated, so it is not an IPv6 address that NAT leaves out.
			return true
		}
		if a.Get("from-pool").Str() != "" {
			return true
		}
	}
	for _, r := range c.Rows("/ipv6/dhcp-client") {
		if r.Get("interface").Str() != name || r.Get("disabled").Bool() {
			continue
		}
		if req := r.Get("request"); req.IsZero() || slices.ContainsFunc(req.Items(), func(v schema.Value) bool { return v.Str() == "address" }) {
			return true
		}
	}
	for _, p := range []string{ppp.PPPoEPath, ppp.L2TPPath} {
		for _, r := range c.Rows(p) {
			if r.Get("name").Str() == name && !r.Get("disabled").Bool() && r.Get("use-ipv6").Str() != "no" && !PPPDelegationOnly(c, name) {
				return true
			}
		}
	}
	return false
}

// natIPv4Only is W-FW-73 (A-4427): a masquerade or dest-nat row that translates IPv4 only (family
// ipv4, written or by default) on an interface that carries IPv6 addresses, with no IPv6 row of the
// same kind beside it. IPv6 through it goes untranslated, with nothing said.
func (l *lintState) natIPv4Only() {
	rows := enabled(l.c.Rows(NATPath))
	kind := func(a string) string {
		switch a {
		case "masquerade", "source-nat":
			return "out"
		case "dest-nat", "redirect":
			return "in"
		}
		return ""
	}
	for _, r := range rows {
		action := Get(&NAT, r, "action").Str()
		side := ""
		if action == "masquerade" {
			side = "out"
		} else if action == "dest-nat" {
			side = "in"
		}
		if side == "" || Get(&NAT, r, "family").Str() != "ipv4" {
			continue
		}
		ifs := natIfaces(l.c, r, side)
		var v6 []string
		for _, n := range ifs {
			if ifaceHasIPv6(l.c, n) {
				v6 = append(v6, n)
			}
		}
		if len(v6) == 0 {
			continue
		}
		beside := false
		for _, o := range rows {
			if o.ID == r.ID || kind(Get(&NAT, o, "action").Str()) != side {
				continue
			}
			if f := Get(&NAT, o, "family").Str(); f != "ipv6" && f != "both" {
				continue
			}
			oi := natIfaces(l.c, o, side)
			if len(oi) == 0 || slices.ContainsFunc(oi, func(n string) bool { return slices.Contains(v6, n) }) {
				beside = true
				break
			}
		}
		if beside {
			continue
		}
		what, way := "masquerade", "leaves by"
		if side == "in" {
			what, way = "dest-nat", "arrives on"
		}
		// The row by its name, else its comment, else what it is: never its id, which means nothing to a person.
		// The text says nothing of acknowledging: a standing warning is listed under "need no acknowledgement
		// again" with the same text.
		row := what + " row"
		switch {
		case r.Get("name").Str() != "":
			row = fmt.Sprintf("%s row %q", what, r.Get("name").Str())
		case r.Get("comment").Str() != "":
			row = fmt.Sprintf("%s row %q", what, r.Get("comment").Str())
		}
		l.warn("W-FW-73", NATPath, r.ID, "family", "ipv4-only", fmt.Sprintf("The %s translates IPv4 only (family ipv4 is the default), and traffic %s %s, which has IPv6 addresses, so its IPv6 connections are not translated. Add a second row with family ipv6 for IPv6, or set family both on a masquerade row. If IPv6 is meant to pass untranslated, nothing needs changing", row, way, strings.Join(v6, ", ")))
	}
}
