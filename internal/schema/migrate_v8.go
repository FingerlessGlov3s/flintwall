package schema

import (
	"fmt"
	"slices"
	"strings"
)

// migrateV8 is the migration from schema version 7 to 8 (A-5217): static routes leave /routing/route for
// /ip/route and /ipv6/route by their destination's family, keeping their ids and positions, so the netdev record,
// a WAN's pref-src overlay, a trigger's action and everything else keyed by a route's id are unchanged and the kernel
// is not touched.
//
//   - A route whose destination does not parse is an error naming the row: only damaged data gets here, and the
//     update stops before reboot.
//   - A field of the other family is not on the new table. An IPv6 route could hold tos=0 or kernel-scope=auto,
//     which the commit check let through as they say nothing; those go with no note. Anything else of the other
//     family was refused at commit, so only an old snapshot holds it: it is dropped, and the comment starts with
//     FamilyNote saying what was dropped, which N-IP-1 shows.
//   - A trigger condition on a route (object=/routing/route with dst-address) names its destination's table, and a
//     condition or action naming a route row by id names the table the row went to.
//   - Group path rules and token scopes are brought to the new tables as version 7 brought them (A-5221).
func migrateV8(objects map[string]any) error {
	rows, err := rowList(objects, v8RouteFrom)
	if err != nil {
		return err
	}
	to4, err := rowList(objects, "/ip/route")
	if err != nil {
		return err
	}
	to6, err := rowList(objects, "/ipv6/route")
	if err != nil {
		return err
	}
	for _, row := range rows {
		f := row["fields"].(map[string]any)
		v, _ := f["dst-address"].(string)
		is6, ok := valueIs6(v)
		if !ok {
			return fmt.Errorf("%s %v: dst-address %q is neither an IPv4 nor an IPv6 prefix, so the route can't be put in its family's table", v8RouteFrom, row["id"], v)
		}
		if is6 {
			dropV8(f, V8Route4Only, "it applies to IPv4 routes only and this is an IPv6 route")
			to6 = append(to6, row)
		} else {
			dropV8(f, V8Route6Only, "it applies to IPv6 routes only and this is an IPv4 route")
			to4 = append(to4, row)
		}
	}
	delete(objects, v8RouteFrom)
	setRows(objects, "/ip/route", to4)
	setRows(objects, "/ipv6/route", to6)
	if err := moveRouteConditions(objects); err != nil {
		return err
	}
	if err := moveObjectRefs(objects, [][2]string{{v8RouteFrom, "/ip/route"}, {v8RouteFrom, "/ipv6/route"}}); err != nil {
		return err
	}
	return moveRuleFields(objects, V8Moved)
}

// v8RouteFrom is the mixed route table of before version 8.
const v8RouteFrom = "/routing/route"

// The route fields of one family, which the other family's table doesn't have.
var (
	V8Route4Only = []string{"tos", "realm", "kernel-scope"}
	V8Route6Only = []string{"src-address", "route-pref", "expires"}
)

// V8Moved are the paths version 8 moved rows from, each with a table it moved them to: the rules that covered
// /routing/route are brought to both.
var V8Moved = [][2]string{
	{v8RouteFrom, "/ip/route"},
	{v8RouteFrom, "/ipv6/route"},
}

// dropV8 takes the other family's fields off a route: quietly when the value says nothing (tos 0, kernel-scope
// auto), which the commit check let through, and with a note otherwise.
func dropV8(f map[string]any, names []string, why string) {
	var noted []string
	for _, n := range names {
		v, ok := f[n]
		if !ok {
			continue
		}
		if s := fmt.Sprint(v); s == "0" || s == "auto" || s == "" {
			delete(f, n)
			continue
		}
		noted = append(noted, n)
	}
	dropFields(f, noted, why)
}

// moveRouteConditions points a trigger condition on a route's state (object=/routing/route, with dst-address) at
// its destination's table. One with no destination stays, for the trigger's own check to refuse.
func moveRouteConditions(objects map[string]any) error {
	rows, err := rowList(objects, "/system/trigger/condition")
	if err != nil {
		return err
	}
	for _, row := range rows {
		f := row["fields"].(map[string]any)
		if obj, _ := f["object"].(string); obj != v8RouteFrom {
			continue
		}
		dst, _ := f["dst-address"].(string)
		if is6, ok := valueIs6(dst); ok {
			f["object"] = map[bool]string{false: "/ip/route", true: "/ipv6/route"}[is6]
		}
	}
	return nil
}

// stagedV8 is the version 8 move for one staged change: a route goes to its family's table by the destination it
// sets, or else by where this build has the row (A-5220).
func stagedV8(c StagedChange, locate func(string) string) []StagedChange {
	if c.Path != v8RouteFrom {
		if (c.Path == "/system/trigger/condition" || c.Path == "/system/trigger/action") && c.Set != nil {
			obj, _ := c.Set["object"].(string)
			switch {
			case obj == v8RouteFrom && c.Path == "/system/trigger/condition":
				if is6, ok := valueIs6(fmt.Sprint(c.Set["dst-address"])); ok {
					c.Set["object"] = map[bool]string{false: "/ip/route", true: "/ipv6/route"}[is6]
				}
			case isV8RouteRef(obj):
				id := strings.TrimPrefix(obj, v8RouteFrom+"/")
				if p := locate(id); p == "/ip/route" || p == "/ipv6/route" {
					c.Set["object"] = p + "/" + id
				}
			}
		}
		return []StagedChange{c}
	}
	is6 := locate(c.ID) == "/ipv6/route"
	if d, ok := c.Set["dst-address"].(string); ok {
		is6, _ = valueIs6(d)
	}
	drop := V8Route6Only
	c.Path = "/ip/route"
	if is6 {
		drop = V8Route4Only
		c.Path = "/ipv6/route"
	}
	if c.Set != nil {
		dropV8(c.Set, drop, "it applies to the other family only")
	}
	c.Unset = slices.DeleteFunc(c.Unset, func(n string) bool { return slices.Contains(drop, n) })
	return []StagedChange{c}
}

// isV8RouteRef says whether an object reference names a route row of the mixed table.
func isV8RouteRef(obj string) bool {
	id, ok := strings.CutPrefix(obj, v8RouteFrom+"/")
	return ok && id != "" && !strings.Contains(id, "/")
}
