package liveaddr

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

const poolOwnerPrefix = "ipv6-pool:"

// Held is what changes by itself on the box: the prefixes a delegation gave its interfaces now, and the
// addresses a PPP or DHCP client holds. A static pool's prefix is config, and never moves, so it is not
// here.
type Held struct {
	Prefixes []netip.Prefix
	Addrs    map[netip.Addr]string // address to the interface that holds it, where known
}

// HeldNow reads Held from the effective config: the /ip/address rows the dynamic layer gave an address
// (a delegated pool's pieces, a DHCP client's lease), and the addresses sessions hold that the layer does
// not carry (PPP's, from extra).
func HeldNow(e *schema.Effective, extra map[netip.Addr]string) Held {
	h := Held{Addrs: map[netip.Addr]string{}}
	for a, i := range extra {
		h.Addrs[a] = i
	}
	if e == nil || !ipfam.HasAddresses(e.Registry) {
		return h
	}
	static := map[string]bool{}
	if e.Registry.Object("/ipv6/pool") != nil {
		for _, p := range e.Config.Rows("/ipv6/pool") {
			if p.Get("prefix").Str() != "" {
				static[p.Get("name").Str()] = true
			}
		}
	}
	for _, r := range ipfam.EffAddresses(e) {
		if !r.Enabled() {
			continue
		}
		v, prov := r.Lookup("address")
		pfx, err := netip.ParsePrefix(v.Str())
		if err != nil {
			continue
		}
		owner := r.Owner
		if owner == "" {
			if o, ok := strings.CutPrefix(string(prov), "dynamic:"); ok {
				owner = o
			}
		}
		switch {
		case owner == "":
			continue
		case strings.HasPrefix(owner, poolOwnerPrefix):
			if !static[strings.TrimPrefix(owner, poolOwnerPrefix)] && pfx.Addr().Is6() {
				if m := pfx.Masked(); !slices.Contains(h.Prefixes, m) {
					h.Prefixes = append(h.Prefixes, m)
				}
			}
		default:
			h.Addrs[pfx.Addr()] = r.Get("interface").Str()
		}
	}
	return h
}

// literals are the addresses and prefixes a config value writes: an address, a prefix, a range
// "a-b", an address with a port or a zone, each with a leading "!" left off.
func literals(s string) (addrs []netip.Addr, prefixes []netip.Prefix) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "!")
	if len(s) < 2 || len(s) > 80 || !strings.ContainsAny(s, ".:") {
		return nil, nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return nil, []netip.Prefix{p}
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return []netip.Addr{a}, nil
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return []netip.Addr{ap.Addr()}, nil
	}
	if lo, hi, ok := strings.Cut(s, "-"); ok {
		a, err1 := netip.ParseAddr(lo)
		b, err2 := netip.ParseAddr(hi)
		if err1 == nil && err2 == nil {
			return []netip.Addr{a, b}, nil
		}
	}
	if x, _, ok := strings.Cut(s, "%"); ok {
		if a, err := netip.ParseAddr(x); err == nil {
			return []netip.Addr{a}, nil
		}
	}
	return nil, nil
}

// StaleLiterals is W-ADDR-1: a literal address or prefix anywhere in the config that is inside a prefix
// now delegated, or is an address a PPP or DHCP client now holds. It goes stale when the prefix or the
// address changes, and the box says so, naming what follows the change instead. A /ip/address row is
// one the delegated prefix is carried by, so it is left to its own checks. Rows are listed in the order
// of the config's paths, and a field once.
func StaleLiterals(e *schema.Effective, h Held) []schema.Problem {
	if e == nil || e.Config == nil || e.Registry == nil || (len(h.Prefixes) == 0 && len(h.Addrs) == 0) {
		return nil
	}
	var out []schema.Problem
	for _, path := range e.Config.Paths() {
		o := e.Registry.Object(path)
		if o == nil {
			continue
		}
		for _, r := range e.Config.Rows(path) {
			if r.Get("disabled").Bool() {
				continue
			}
			for _, name := range r.Names() {
				f := o.Field(name)
				if f == nil || name == "comment" || ipfam.IsAddressPath(path) && name == "address" && r.Get("from-pool").Str() != "" {
					continue
				}
				if f.Type.Meta().Kind == "secret" {
					continue
				}
				v := r.Get(name)
				raw := v.String()
				if !strings.ContainsAny(raw, ".:") {
					continue
				}
				cands := []string{v.Str()}
				if items := v.Items(); len(items) > 0 {
					cands = cands[:0]
					for _, it := range items {
						cands = append(cands, it.Str())
					}
				}
				for _, c := range cands {
					if msg := staleMessage(c, h); msg != "" {
						out = append(out, schema.Problem{Severity: schema.SevWarning, Code: "W-ADDR-1", Path: path, ID: r.ID, Field: name, Rule: "follows",
							Shown: c, Message: msg})
						break
					}
				}
			}
		}
	}
	return out
}

func staleMessage(s string, h Held) string {
	as, ps := literals(s)
	for _, a := range as {
		a = a.Unmap()
		if i, ok := h.Addrs[a]; ok {
			use := "the interface's name, which follows its address"
			if i != "" {
				use = "the interface " + i + ", which follows its address"
			}
			return fmt.Sprintf("%s is an address a client holds now, and it changes when the lease or session does: use %s where the setting takes one, or an alias that is kept from the client", a, use)
		}
		for _, d := range h.Prefixes {
			if d.Contains(a) {
				return fmt.Sprintf("%s is inside %s, which is delegated now and changes when the delegation does: use a dynamic-ipv6-host alias, or <interface>@<pool> where the setting takes one", a, d)
			}
		}
	}
	for _, p := range ps {
		if _, ok := h.Addrs[p.Addr().Unmap()]; ok && p.IsSingleIP() {
			return fmt.Sprintf("%s is an address a client holds now, and it changes when the lease or session does: use the interface's name where the setting takes one", p)
		}
		for _, d := range h.Prefixes {
			if d.Contains(p.Addr()) && p.Bits() >= d.Bits() {
				return fmt.Sprintf("%s is inside %s, which is delegated now and changes when the delegation does: use a dynamic-ipv6-host alias, or <interface>@<pool> where the setting takes one", p, d)
			}
		}
	}
	return ""
}
