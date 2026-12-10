package firewall

import (
	"fmt"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ppp"
)

// MasqCover is one masquerade row and what it covers (A-861): the interfaces it leaves by, named by
// out-interface or by the interfaces of an out-zone, and the families it translates. Interfaces
// excluded with ! are left out, as they say what it doesn't cover, not where it leaves.
type MasqCover struct {
	ID, Name string
	Ifaces   []string
	V4, V6   bool
}

// MasqueradeCovers lists every enabled masquerade row that names an egress.
func MasqueradeCovers(c *schema.Config) []MasqCover {
	var out []MasqCover
	for _, r := range enabled(c.Rows(NATPath)) {
		if Get(&NAT, r, "action").Str() != "masquerade" {
			continue
		}
		mc := MasqCover{ID: r.ID, Name: r.Get("name").Str()}
		switch Get(&NAT, r, "family").Str() {
		case "ipv6":
			mc.V6 = true
		case "both":
			mc.V4, mc.V6 = true, true
		default:
			mc.V4 = true
		}
		add := func(n string) {
			if n != "" && !strings.HasPrefix(n, "!") && !slices.Contains(mc.Ifaces, n) {
				mc.Ifaces = append(mc.Ifaces, n)
			}
		}
		if s := r.Get("out-interface").Str(); s != "" {
			add(s)
		}
		for _, z := range r.Get("out-zone").Items() {
			if !strings.HasPrefix(z.Str(), "!") {
				for _, n := range ZoneInterfaces(c, z.Str()) {
					add(n)
				}
			}
		}
		if len(mc.Ifaces) > 0 {
			out = append(out, mc)
		}
	}
	return out
}

// PPPDelegationOnly says whether a PPP client's IPv6 can bring no address of its own: it has IPv6CP
// on, and neither a SLAAC address (ipv6-autoconf=no, or accept-ra=no, which no advertisement
// reaches) nor an enabled /ipv6/dhcp-client on it asking for an address. A delegated prefix alone
// gives the box no address to translate to.
func PPPDelegationOnly(c *schema.Config, name string) bool {
	found := false
	for _, p := range []string{ppp.PPPoEPath, ppp.L2TPPath} {
		for _, r := range c.Rows(p) {
			if r.Get("name").Str() != name || r.Get("disabled").Bool() {
				continue
			}
			found = true
			if r.Get("use-ipv6").Str() == "no" {
				return false
			}
			if yesDefault(r, "ipv6-autoconf") && yesDefault(r, "accept-ra") {
				return false
			}
		}
	}
	if !found {
		return false
	}
	for _, r := range c.Rows("/ipv6/dhcp-client") {
		if r.Get("interface").Str() != name || r.Get("disabled").Bool() {
			continue
		}
		req := r.Get("request")
		if req.IsZero() {
			return false // the default asks for an address and a prefix
		}
		for _, it := range req.Items() {
			if it.Str() == "address" {
				return false
			}
		}
	}
	return true
}

// yesDefault reads a yes/no field whose default is yes: unset is yes.
func yesDefault(r schema.Row, field string) bool {
	v := r.Get(field)
	return v.IsZero() || v.Bool()
}

// masqNoAddress is W-FW-69 (A-861): a masquerade that includes IPv6 and leaves by a PPP client whose
// IPv6 is delegation-only, so the session will have a link-local address and the prefix it is
// delegated, and nothing for the translation to use. The LAN's IPv6 then fails with nothing said.
// The live half is the row's no-address status and the masquerade-no-address alarm.
func (l *lintState) masqNoAddress() {
	for _, mc := range MasqueradeCovers(l.c) {
		if !mc.V6 {
			continue
		}
		for _, n := range mc.Ifaces {
			if PPPDelegationOnly(l.c, n) {
				l.warn("W-FW-69", NATPath, mc.ID, "out-interface", "no-address", fmt.Sprintf("masquerade %q includes IPv6 and leaves by %s, a PPP client whose IPv6 is delegation-only: it has no SLAAC address (ipv6-autoconf or accept-ra is off) and no /ipv6/dhcp-client on it asks for an address, so the session has a link-local address and the delegated prefix, and nothing for the translation to use, and the LAN's IPv6 will fail. Turn ipv6-autoconf on, or have a /ipv6/dhcp-client on %s request address; or give the row family=ipv4 and route the delegated prefix without translation", mc.Name, n, n))
			}
		}
	}
}
