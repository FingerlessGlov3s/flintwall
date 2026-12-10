package fw

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// sshServicePath is /system/service/ssh, which the failsafe follows as the management row does.
const sshServicePath = "/system/service/ssh"

// failsafeInlineMax is the most ranges of one family an alias puts into a failsafe rule, which has
// no sets to hold them. Past it, that alias narrows nothing there, and sshd's own Match is what's
// left to narrow it.
const failsafeInlineMax = 4096

// failsafeWays is what the failsafe keeps open, as the ssh management row lets it in: the zones
// whose management names ssh, on their interfaces, to sshd's own ports, and, where they're set, to
// its listen addresses and from its allowed-from and the zone's management-src-alias. The failsafe's
// table has no sets, so prefixes and aliases are written out. contents gives an alias's addresses.
func failsafeWays(e *schema.Effective, contents func(name string) (v4, v6 []nft.Range)) []string {
	hc := e.HeldConfig()
	var out []string
	ssh := e.Rows(sshServicePath)
	if len(ssh) == 0 {
		// No ssh object at all is a registry without /system: the defaults.
		out = failsafeFor(hc, "ssh", nil, contents)
	} else {
		out = failsafeFor(hc, "ssh", &ssh[0], contents)
	}
	// The web service's HTTPS port too (A-1562), never the redirect's: a kernel that refuses the core's
	// firewall leaves the core running, so the web UI can still be the way in. With no web row the
	// defaults hold: on, 443.
	if web := e.Rows(fwschema.WebServicePath); len(web) > 0 {
		out = append(out, failsafeFor(hc, "web", &web[0], contents)...)
	} else if e.Registry != nil && e.Registry.Object(fwschema.WebServicePath) != nil {
		out = append(out, failsafeFor(hc, "web", nil, contents)...)
	}
	return out
}

func failsafeFor(c *schema.Config, svc string, ssh *schema.EffRow, contents func(string) (v4, v6 []nft.Range)) []string {
	ports := []int{22}
	if svc == "web" {
		ports = []int{fwschema.DefaultWebPort}
	}
	family := "any"
	var listen [2][]string
	listenAny := true
	var allowed [2][]nft.Range
	allowedAny := [2]bool{true, true}
	if ssh != nil {
		// raw-disabled: the service's own setting, which no trigger holds
		if ssh.Get("disabled").Bool() {
			return nil
		}
		if svc == "web" {
			if v := ssh.Get("port"); !v.IsZero() {
				ports = []int{int(v.Int())}
			}
		} else if items := ssh.Get("port").Items(); len(items) > 0 {
			ports = ports[:0]
			for _, p := range items {
				ports = append(ports, int(p.Int()))
			}
		}
		family = ssh.Get("address-family").Str()
		for _, it := range ssh.Get("listen-address").Items() {
			a, err := netip.ParseAddr(it.Str())
			if err != nil {
				// An interface's name: the addresses follow the interface, which the failsafe
				// can't, so it doesn't narrow by address. The interfaces still narrow.
				listenAny = true
				listen = [2][]string{}
				break
			}
			listenAny = false
			a = a.Unmap()
			listen[fi(a)] = append(listen[fi(a)], a.String())
		}
		if items := ssh.Get("allowed-from").Items(); len(items) > 0 {
			allowedAny = [2]bool{}
			for _, it := range items {
				s := it.Str()
				if r, ok := sourceRange(s); ok {
					allowed[fi(r.First)] = append(allowed[fi(r.First)], r)
					continue
				}
				if contents == nil {
					allowedAny = [2]bool{true, true}
					continue
				}
				v4, v6 := contents(s)
				for i, got := range [][]nft.Range{v4, v6} {
					if len(got) > failsafeInlineMax {
						allowedAny[i] = true
					}
					allowed[i] = append(allowed[i], got...)
				}
			}
		}
	}
	sort.Ints(ports)
	ports = slices.Compact(ports)
	var out []string
	for _, z := range c.Rows(fwschema.ZonePath) {
		// raw-disabled: the config here is the held view (Effective.HeldConfig) on every compile and status path
		if z.Get("disabled").Bool() || !fwschema.ZoneManages(z, svc) {
			continue
		}
		var ifaces []string
		for _, it := range z.Get("interfaces").Items() {
			ifaces = append(ifaces, strconv.Quote(it.Str()))
		}
		if len(ifaces) == 0 {
			continue
		}
		var zoneSrc [2][]nft.Range
		zoneAny := [2]bool{true, true}
		if a := z.Get("management-src-alias").Str(); a != "" && contents != nil {
			v4, v6 := contents(a)
			for i, got := range [][]nft.Range{v4, v6} {
				zoneAny[i] = len(got) > failsafeInlineMax
				zoneSrc[i] = got
			}
		}
		for i, f := range []struct{ nfproto, ip, word string }{{"ipv4", "ip", "inet"}, {"ipv6", "ip6", "inet6"}} {
			if family != "any" && family != f.word {
				continue
			}
			rule := fmt.Sprintf("iifname { %s } meta nfproto %s", strings.Join(ifaces, ", "), f.nfproto)
			if !listenAny {
				if len(listen[i]) == 0 {
					continue
				}
				rule += fmt.Sprintf(" %s daddr { %s }", f.ip, strings.Join(listen[i], ", "))
			}
			ok := true
			for _, cond := range []struct {
				any  bool
				list []nft.Range
			}{{allowedAny[i], allowed[i]}, {zoneAny[i], zoneSrc[i]}} {
				if cond.any {
					continue
				}
				list := nft.Canonical(cond.list)
				if len(list) == 0 {
					ok = false
					break
				}
				texts := make([]string, len(list))
				for j, r := range list {
					texts[j] = rangeText(r)
				}
				rule += fmt.Sprintf(" %s saddr { %s }", f.ip, strings.Join(texts, ", "))
			}
			if !ok {
				continue
			}
			ps := make([]string, len(ports))
			for j, p := range ports {
				ps[j] = strconv.Itoa(p)
			}
			out = append(out, rule+" tcp dport { "+strings.Join(ps, ", ")+" } accept")
		}
	}
	return out
}

// serviceFrom says whether a management service's allowed-from (ssh, web or api) lets a source in, as
// the management row compiles it: a prefix holding it, or an alias that has it.
func serviceFrom(c *schema.Config, name string, src netip.Addr, lk Lookup) bool {
	r, ok := c.Row(fwschema.MgmtServicePath(name), schema.SingletonID)
	if !ok || len(r.Get("allowed-from").Items()) == 0 {
		return true
	}
	src = src.Unmap()
	for _, it := range r.Get("allowed-from").Items() {
		if rg, ok := sourceRange(it.Str()); ok {
			if !src.Less(rg.First) && !rg.Last.Less(src) {
				return true
			}
			continue
		}
		if lk.Alias != nil {
			if ans := lk.Alias(it.Str(), src); ans.Match && !ans.Disabled {
				return true
			}
		}
	}
	return false
}

// failsafeIfaces is the management interfaces, quoted for nft and sorted: those of the enabled zones
// that manage ssh while ssh is on, or web while web is on, as the ways above are written for them. They
// are the only interfaces the failsafe takes router advertisements, redirects, echo and the DHCP
// replies on, so a box managed over the web UI alone keeps its addresses and default route
// there too (A-4060).
func failsafeIfaces(c *schema.Config) []string {
	on := map[string]bool{}
	for svc, path := range map[string]string{"ssh": sshServicePath, "web": fwschema.WebServicePath} {
		r, ok := c.Row(path, schema.SingletonID)
		// raw-disabled: the service's own setting, which no trigger holds
		on[svc] = !ok || !r.Get("disabled").Bool()
	}
	var out []string
	for _, z := range c.Rows(fwschema.ZonePath) {
		// raw-disabled: the config here is the held view (Effective.HeldConfig) on every compile and status path
		if z.Get("disabled").Bool() || !(on["ssh"] && fwschema.ZoneManages(z, "ssh") || on["web"] && fwschema.ZoneManages(z, "web")) {
			continue
		}
		for _, it := range z.Get("interfaces").Items() {
			out = append(out, strconv.Quote(it.Str()))
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

func fi(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

// sourceRange reads a prefix or a bare address, an IPv4-mapped one as its IPv4 form, as sshd and
// the kernel see a mapped client by its IPv4 address.
func sourceRange(s string) (nft.Range, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		a, bits := p.Addr(), p.Bits()
		if a.Is4In6() {
			if bits < 96 {
				return nft.Range{}, false
			}
			a, bits = a.Unmap(), bits-96
		}
		p = netip.PrefixFrom(a, bits).Masked()
		return nft.Range{First: p.Addr(), Last: lastOf(p)}, true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return nft.Range{First: a, Last: a}, true
	}
	return nft.Range{}, false
}

func lastOf(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// rangeText is a range as nft takes it in an anonymous set: a prefix where it is one.
func rangeText(r nft.Range) string {
	bits := r.CommonBits()
	if p := netip.PrefixFrom(r.First, bits).Masked(); p.Addr() == r.First && lastOf(p) == r.Last {
		if bits == r.First.BitLen() {
			return r.First.String()
		}
		return p.String()
	}
	return r.Text()
}
