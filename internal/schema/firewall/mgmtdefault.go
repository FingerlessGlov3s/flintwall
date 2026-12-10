package firewall

import (
	"fmt"
	"net/netip"

	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/routing"
)

// mgmtDefault is W-MGMT-1 (A-5134): a default route out of an interface in a zone that grants management,
// with a check, that is the only default of its family in its table, and is withdrawn while the check is
// down. A management client beyond the gateway then has no route back to the box. A second default, or
// if-all-checks-down=keep, is the way out, and either one is the near miss.
func (l *lintState) mgmtDefault() {
	mgmtIfs := map[string]string{}
	for _, z := range enabled(l.c.Rows(ZonePath)) {
		if len(ZoneManagement(z)) == 0 {
			continue
		}
		for _, it := range z.Get("interfaces").Items() {
			mgmtIfs[it.Str()] = z.Get("name").Str()
		}
	}
	if len(mgmtIfs) == 0 {
		return
	}
	type dflt struct {
		id, table string
		v6        bool
	}
	var all []dflt
	rows := enabled(ipfam.Routes(l.c))
	for _, r := range rows {
		if t := r.Get("type").Str(); t != "" && t != "unicast" {
			continue
		}
		if dst, err := netip.ParsePrefix(r.Get("dst-address").Str()); err == nil && dst.Bits() == 0 {
			all = append(all, dflt{r.ID, tableOf(r.Get("routing-table").Str()), dst.Addr().Is6()})
		}
	}
	for _, r := range rows {
		dst, err := netip.ParsePrefix(r.Get("dst-address").Str())
		if err != nil || dst.Bits() != 0 {
			continue
		}
		if t := r.Get("type").Str(); t != "" && t != "unicast" {
			continue
		}
		checked := r.Get("check").Str() != ""
		if cg := r.Get("check-gateway").Str(); cg != "" && cg != "none" {
			checked = true
		}
		if !checked || r.Get("if-all-checks-down").IsWord("keep") {
			continue
		}
		via, zone := "", ""
		for _, it := range r.Get("gateway").Items() {
			if in := routing.InterfaceOf(l.c, it.Str()); in != "" && mgmtIfs[in] != "" {
				via, zone = in, mgmtIfs[in]
			}
		}
		if via == "" {
			continue
		}
		table, v6 := tableOf(r.Get("routing-table").Str()), dst.Addr().Is6()
		others := 0
		for _, d := range all {
			if d.id != r.ID && d.table == table && d.v6 == v6 {
				others++
			}
		}
		if others > 0 {
			continue
		}
		l.warn("W-MGMT-1", ipfam.RoutePathOf(r), r.ID, "check", "management-default-checked", fmt.Sprintf(
			"this default route leaves by %s, in zone %s, which grants management, and has a check, and it is the only %s default in its table: while the check is down a management client beyond the gateway has no route back to this box. Add a second default route, or set if-all-checks-down=keep on this one",
			via, zone, map[bool]string{false: "IPv4", true: "IPv6"}[v6]))
	}
}

// tableOf is a routing-table value, with unset as main.
func tableOf(t string) string {
	if t == "" {
		return "main"
	}
	return t
}
