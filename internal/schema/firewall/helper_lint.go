package firewall

import (
	"fmt"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// helpers checks /firewall/helper and what names it (A-112, A-250). E-FW-07: a helper in a stateless
// pair. E-FW-53: no such helper. E-FW-54: a rule that can't attach one. W-FW-23: a new helper. W-FW-56:
// a disabled one named. W-FW-57: a helper that rewrites payloads. W-FW-58: one no rule uses. W-FW-59:
// one that can't apply to what the rule matches. W-FW-60: connection-type with no helper of that type.
func (l *lintState) helpers() {
	used := map[string]bool{}
	attached := map[string]bool{} // types some enabled rule attaches
	for _, r := range enabled(l.c.Rows(RulePath)) {
		name := r.Get("helper").Str()
		if name == "" {
			continue
		}
		used[name] = true
		h, ok := HelperRow(l.c, name)
		if !ok {
			l.err("E-FW-53", RulePath, r.ID, "helper", "unknown", "there's no helper called "+name)
			continue
		}
		if a := Get(&Rule, r, "action").Str(); a != "accept" {
			l.err("E-FW-54", RulePath, r.ID, "helper", "not-accept", "a helper tracks a connection this rule accepts, and it "+a+"s")
		}
		if Get(&Rule, r, "track").Str() == "no" {
			l.err("E-FW-54", RulePath, r.ID, "helper", "untracked", "track=no means no connection, so there's nothing for a helper to track")
		}
		if Get(&Rule, r, "stage").Str() == "raw" {
			l.err("E-FW-54", RulePath, r.ID, "helper", "raw", "stage=raw only drops, ahead of connection tracking")
		}
		for _, p := range RowPairs(l.c, r) {
			if Stateless(l.c, p) {
				l.err("E-FW-07", RulePath, r.ID, "helper", "stateless", fmt.Sprintf("%s -> %s is stateless, and a helper needs connection tracking", p.From, p.To))
			}
		}
		if h.Get("disabled").Bool() {
			l.warn("W-FW-56", RulePath, r.ID, "helper", "disabled", "helper "+name+" is disabled, so this attaches nothing, and what it would let in is denied")
			continue
		}
		attached[h.Get("type").Str()] = true
		fam := Get(&Helper, h, "l3proto").Str()
		if rf := Get(&Rule, r, "family").Str(); rf != "both" && fam != "both" && rf != fam {
			l.warn("W-FW-59", RulePath, r.ID, "helper", "family", "helper "+name+" is for "+fam+", and this rule is "+rf+", so it attaches nothing")
		}
		var protos []string
		for _, it := range r.Get("protocol").Items() {
			if !strings.HasPrefix(it.Str(), "!") {
				protos = append(protos, it.Str())
			}
		}
		objs := HelperObjects(h)
		if len(protos) > 0 && r.Get("dst-service").IsZero() && r.Get("src-service").IsZero() &&
			!slices.ContainsFunc(objs, func(o HelperObject) bool { return slices.Contains(protos, o.Kernel.Proto) }) {
			l.warn("W-FW-59", RulePath, r.ID, "helper", "protocol", fmt.Sprintf("helper %s is for %s, which this rule doesn't match, so it attaches nothing", name, objs[0].Kernel.Proto))
		}
	}
	for _, h := range enabled(l.c.Rows(HelperPath)) {
		name := h.Get("name").Str()
		t, _ := HelperTypeOf(h.Get("type").Str())
		if !used[name] {
			l.warn("W-FW-58", HelperPath, h.ID, "name", "unused", "no rule attaches helper "+name+", so it does nothing")
		}
		if t.Rewrites {
			msg := "the kernel's " + t.Type + " helper parses and, through NAT, rewrites this protocol's payload, which is fragile. Most such clients do better with their own NAT traversal"
			if t.Type == "snmp-trap" || t.Type == "snmp" {
				msg += ". Its parser has no SNMPv1 trap, so through NAT it drops one"
			}
			l.warn("W-FW-57", HelperPath, h.ID, "type", "rewrites", msg)
		}
		if prev, ok := HelperRow(l.prevConfig(), name); !ok || prev.Get("disabled").Bool() {
			l.warn("W-FW-23", HelperPath, h.ID, "type", "new", "a helper opens expected connections from what the traffic says, to the addresses and ports it names")
		}
	}
	check := func(path string, id string, items []string) {
		for _, t := range items {
			if !attached[t] {
				l.warn("W-FW-60", path, id, "connection-type", "nothing", "no rule attaches a "+t+" helper, so connection-type="+t+" matches nothing")
			}
		}
	}
	for _, path := range []string{RulePath, NATPath, ManglePath} {
		for _, r := range enabled(l.c.Rows(path)) {
			var items []string
			for _, it := range r.Get("connection-type").Items() {
				items = append(items, it.Str())
			}
			check(path, r.ID, items)
		}
	}
}

// prevConfig is the config before this commit, or an empty one.
func (l *lintState) prevConfig() *schema.Config {
	if l.prev != nil {
		return l.prev
	}
	return schema.EmptyConfig()
}
