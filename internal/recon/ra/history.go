package ra

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Record is what's kept on the state dataset: what was last advertised, and what's being
// deprecated or retired, so a restart of the core or the box doesn't cut either short.
type Record struct {
	Applied     []IfaceSpec           `json:"applied"`
	Deprecating map[string]PrefixSpec `json:"deprecating,omitempty"` // by Key
	Retiring    map[string]IfaceSpec  `json:"retiring,omitempty"`    // by interface
}

// minRetire is the least a removed entry keeps sending its last advertisements for, so hosts
// hear at least a few of them, even with no prefix to deprecate.
const minRetire = 30 * time.Second

// Final is what goes into radvd.conf: what's wanted, with what was advertised before and isn't
// any more, deprecated or retiring. It also returns the record to keep. Pure.
func Final(d Desired, rec Record, now time.Time) ([]IfaceSpec, Record) {
	next := Record{Deprecating: map[string]PrefixSpec{}, Retiring: map[string]IfaceSpec{}}
	want := map[string]*IfaceSpec{}
	out := make([]IfaceSpec, len(d.Ifaces))
	for i, s := range d.Ifaces {
		out[i] = s
		out[i].Prefixes = append([]PrefixSpec(nil), s.Prefixes...)
		want[s.Name] = &out[i]
	}
	wanted := func(iface string, p netip.Prefix) bool {
		s, ok := want[iface]
		if !ok {
			return false
		}
		for _, x := range s.Prefixes {
			if x.Prefix == p && !x.Deprecating {
				return true
			}
		}
		return false
	}
	// Deprecations already going on, still to run, and not wanted again.
	for k, p := range rec.Deprecating {
		iface, _, _ := strings.Cut(k, " ")
		if p.DeprecatingUntil.After(now) && !wanted(iface, p.Prefix) {
			next.Deprecating[k] = p
		}
	}
	// What was advertised and isn't wanted now starts deprecating.
	for _, s := range rec.Applied {
		if s.Retiring {
			continue
		}
		if _, ok := want[s.Name]; !ok {
			if d.Held[s.Name] {
				continue // held silent by HA, not removed: no last RA (T-HA-4)
			}
			if _, already := rec.Retiring[s.Name]; !already {
				next.Retiring[s.Name] = retire(s, now)
			}
			continue
		}
		for _, p := range s.Prefixes {
			k := Key(s.Name, p.Prefix)
			if p.Deprecating || !p.OnRemove || wanted(s.Name, p.Prefix) {
				continue
			}
			if _, ok := next.Deprecating[k]; ok {
				continue
			}
			next.Deprecating[k] = deprecate(p, now)
		}
	}
	for name, s := range rec.Retiring {
		if s.RetireUntil.After(now) {
			if _, back := want[name]; !back {
				next.Retiring[name] = s
			}
		}
	}
	// Into the blocks they belong to.
	for k, p := range next.Deprecating {
		iface, _, _ := strings.Cut(k, " ")
		s, ok := want[iface]
		if !ok {
			continue // its interface is retiring, and that block deprecates it
		}
		has := false
		for _, x := range s.Prefixes {
			if x.Prefix == p.Prefix {
				has = true
			}
		}
		if !has {
			s.Prefixes = append(s.Prefixes, p)
		}
	}
	for _, s := range next.Retiring {
		out = append(out, s)
	}
	for i := range out {
		out[i].Prefixes = append([]PrefixSpec(nil), out[i].Prefixes...)
		for j := range out[i].Prefixes {
			stepDeprecated(&out[i].Prefixes[j], now)
		}
		sort.SliceStable(out[i].Prefixes, func(a, b int) bool {
			return out[i].Prefixes[a].Prefix.String() < out[i].Prefixes[b].Prefix.String()
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	next.Applied = out
	if len(next.Deprecating) == 0 {
		next.Deprecating = nil
	}
	if len(next.Retiring) == 0 {
		next.Retiring = nil
	}
	return out, next
}

// stepDeprecated writes a prefix advertised at a preferred lifetime of 0 with a deadline without
// DecrementLifetimes: radvd 2.21 leaves a decrementing prefix out of its RAs once its preferred
// lifetime is 0, measured on the wire by T-PPP-6, so a replaced delegation's /64 was never
// deprecated at all. Its valid lifetime is what's left, a quantum below the last whole quantum,
// so it never outlasts the delegation between the reloads each new step brings.
func stepDeprecated(p *PrefixSpec, now time.Time) {
	if !p.Decrement || p.ValidUntil.IsZero() {
		return
	}
	if _, pr := p.Rendered(now); pr != 0 {
		return
	}
	left := secsLeft(p.ValidUntil, now)
	step := (left/Quantum - 1) * Quantum
	if step < 0 {
		step = 0
	}
	p.Decrement, p.Step, p.Stepped = false, step, true
}

func deprecate(p PrefixSpec, now time.Time) PrefixSpec {
	valid := p.DeprValid
	if valid == 0 || valid == Infinity {
		valid = 7200
	}
	until := now.Add(p.DeprFor)
	// A delegation's prefix can't be advertised past its end, deprecated or not.
	vu := p.ValidUntil
	if !p.End.IsZero() && (vu.IsZero() || p.End.Before(vu)) {
		vu = p.End
	}
	if !vu.IsZero() && vu.Before(until) {
		until = vu
	}
	return PrefixSpec{Prefix: p.Prefix, OnLink: p.OnLink, Auto: p.Auto, Valid: valid, Preferred: 0, ValidUntil: vu,
		Decrement: !vu.IsZero(), Deprecating: true, DeprecatingUntil: until, Source: "removed", FromPool: p.FromPool, End: p.End}
}

// retire turns an entry that's gone into its last advertisements: no default router, every
// prefix that deprecates on removal deprecated, and every option at a lifetime of 0.
func retire(s IfaceSpec, now time.Time) IfaceSpec {
	r := s
	r.Retiring = true
	r.RALifetime = 0
	r.Advertise = true
	longest := minRetire
	r.Prefixes = nil
	for _, p := range s.Prefixes {
		if p.Deprecating {
			r.Prefixes = append(r.Prefixes, p)
			continue
		}
		if !p.OnRemove {
			continue
		}
		if p.DeprFor > longest {
			longest = p.DeprFor
		}
		r.Prefixes = append(r.Prefixes, deprecate(p, now))
	}
	r.RetireUntil = now.Add(longest)
	r.DNS = zeroed(s.DNS)
	r.Routes = zeroed(s.Routes)
	r.DNSSLLifetime = 0
	r.Pref64Lifetime = 0
	return r
}

func zeroed(in []LifeSpec) []LifeSpec {
	out := make([]LifeSpec, len(in))
	for i, l := range in {
		out[i] = LifeSpec{Addr: l.Addr, Lifetime: 0}
	}
	return out
}

// Rendered lifetimes of a prefix, as written at a moment: the lesser of its lifetime and what's
// left of its deadline, and preferred no more than valid.
func (p PrefixSpec) Rendered(now time.Time) (valid, preferred int64) {
	valid, preferred = p.Valid, p.Preferred
	if !p.ValidUntil.IsZero() {
		valid = minLife(valid, secsLeft(p.ValidUntil, now))
	}
	if !p.PreferredUntil.IsZero() {
		preferred = minLife(preferred, secsLeft(p.PreferredUntil, now))
	}
	if p.Deprecating {
		preferred = 0
	}
	if !p.Decrement && !p.ValidUntil.IsZero() && preferred == 0 && p.Stepped && (p.Step < valid || valid == Infinity) {
		valid = p.Step
	}
	if valid != Infinity && (preferred == Infinity || preferred > valid) {
		preferred = valid
	}
	return valid, preferred
}

func life(n int64) string {
	if n == Infinity {
		return "infinity"
	}
	return fmt.Sprint(n)
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// safeDomain says whether s can sit in a DNSSL line as one domain: dotted DNS labels of letters,
// digits and dashes. The schema already holds values to this; the writer checks again because a
// value that got past would add a directive to the file.
func safeDomain(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(strings.TrimSuffix(s, "."), ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// safeAddr says whether s is an IPv6 address with no zone, with an optional ! before it (clients).
func safeAddr(s string, bang bool) bool {
	if bang {
		s = strings.TrimPrefix(s, "!")
	}
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is6() && a.Zone() == ""
}

// Render writes radvd.conf for a moment. The deadlines are what make it depend on the moment.
func Render(ifaces []IfaceSpec, now time.Time) string {
	var b strings.Builder
	b.WriteString("# Written by flintwalld. Changes here are lost at the next apply.\n")
	for _, s := range ifaces {
		w := func(format string, args ...any) { fmt.Fprintf(&b, "\t"+format+"\n", args...) }
		dev := s.Name
		if s.Device != "" {
			dev = s.Device // the virtual MAC's macvlan (A-3177)
		}
		fmt.Fprintf(&b, "interface %s {\n", dev)
		w("IgnoreIfMissing on;")
		w("AdvSendAdvert %s;", onOff(s.Advertise))
		w("MinRtrAdvInterval %d;", s.MinInterval)
		w("MaxRtrAdvInterval %d;", s.MaxInterval)
		w("AdvManagedFlag %s;", onOff(s.Managed))
		w("AdvOtherConfigFlag %s;", onOff(s.Other))
		w("AdvReachableTime %d;", s.Reachable)
		w("AdvRetransTimer %d;", s.Retrans)
		w("AdvCurHopLimit %d;", s.HopLimit)
		w("AdvDefaultLifetime %d;", s.RALifetime)
		w("AdvDefaultPreference %s;", s.RAPreference)
		w("AdvLinkMTU %d;", s.MTU)
		w("AdvSourceLLAddress %s;", onOff(s.SourceLL))
		w("RemoveAdvOnExit %s;", onOff(s.RemoveOnExit))
		if s.MinDelay > 0 {
			w("MinDelayBetweenRAs %d;", s.MinDelay)
		}
		w("UnicastOnly %s;", onOff(s.UnicastOnly))
		w("UnrestrictedUnicast %s;", onOff(s.Unrestricted))
		w("AdvRASolicitedUnicast %s;", onOff(s.SolicitedUnicast))
		w("AdvIntervalOpt %s;", onOff(s.IntervalOpt))
		if s.Portal != "" {
			w("AdvCaptivePortalAPI %q;", s.Portal)
		}
		if len(s.Clients) > 0 {
			w("clients {")
			for _, c := range s.Clients {
				if !safeAddr(c, true) {
					w("# left out, not an IPv6 address: %q", c)
					continue
				}
				w("\t%s;", c)
			}
			w("};")
		}
		if len(s.SrcAddrs) > 0 {
			w("AdvRASrcAddress {")
			for _, a := range s.SrcAddrs {
				if !safeAddr(a, false) {
					w("# left out, not an IPv6 address: %q", a)
					continue
				}
				w("\t%s;", a)
			}
			w("};")
		}
		for _, p := range s.Prefixes {
			v, pr := p.Rendered(now)
			if p.RouterAddr.IsValid() {
				w("prefix %s {", p.RouterAddr)
				w("\tAdvRouterAddr on;")
			} else {
				w("prefix %s {", p.Prefix)
			}
			w("\tAdvOnLink %s;", onOff(p.OnLink))
			w("\tAdvAutonomous %s;", onOff(p.Auto))
			w("\tAdvValidLifetime %s;", life(v))
			w("\tAdvPreferredLifetime %s;", life(pr))
			w("\tDecrementLifetimes %s;", onOff(p.Decrement && v != Infinity))
			w("\tDeprecatePrefix %s;", onOff(p.DeprecateOnExit))
			w("\tAdvDHCPv6PDPreferred %s;", onOff(p.PDPreferred))
			w("};")
		}
		for _, r := range s.Routes {
			w("route %s {", r.Addr)
			w("\tAdvRouteLifetime %s;", life(r.Lifetime))
			w("\tAdvRoutePreference %s;", s.RoutePref)
			w("\tRemoveRoute %s;", onOff(s.RemoveRoute))
			w("};")
		}
		if len(s.DNS) > 0 {
			// One block per lifetime, as a lifetime is per block.
			byLife := map[int64][]string{}
			var lifes []int64
			for _, d := range s.DNS {
				if _, ok := byLife[d.Lifetime]; !ok {
					lifes = append(lifes, d.Lifetime)
				}
				byLife[d.Lifetime] = append(byLife[d.Lifetime], d.Addr)
			}
			for _, l := range lifes {
				w("RDNSS %s {", strings.Join(byLife[l], " "))
				w("\tAdvRDNSSLifetime %s;", life(l))
				w("\tFlushRDNSS %s;", onOff(s.FlushRDNSS))
				w("};")
			}
		}
		var dnssl []string
		for _, d := range s.DNSSL {
			if !safeDomain(d) {
				w("# left out, not a domain name: %q", d)
				continue
			}
			dnssl = append(dnssl, d)
		}
		if len(dnssl) > 0 {
			w("DNSSL %s {", strings.Join(dnssl, " "))
			w("\tAdvDNSSLLifetime %s;", life(s.DNSSLLifetime))
			w("\tFlushDNSSL %s;", onOff(s.FlushDNSSL))
			w("};")
		}
		if s.Pref64 != "" {
			w("nat64prefix %s {", s.Pref64)
			w("\tAdvValidLifetime %d;", s.Pref64Lifetime)
			w("};")
		}
		b.WriteString("};\n")
	}
	return b.String()
}
