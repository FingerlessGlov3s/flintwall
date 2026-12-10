package schema

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// migrateV7 is the migration from schema version 6 to 7 (A-5211 to A-5218, D-04): IPv4 and IPv6 each have their own
// tables. Addresses and static neighbours move to /ipv6/address and /ipv6/neighbor by their value's family,
// keeping their ids and positions, so everything keyed by a row's id (a pool's subnet-id, a WAN's overlay, the
// owned-address record) is unchanged and the kernel is not touched. The IP settings and per-interface settings
// are split by the field map below: an IPv6 field goes to the IPv6 table under its new name, a field that wrote
// both families is copied into both, and the rest stays.
//
//   - An address or neighbour that does not parse is an error naming the row: only damaged data gets here, and
//     the update stops before reboot.
//   - A field that never had an effect on its row and cannot be on the new table (an IPv4-only field on an IPv6
//     address, which the commit check always refused, so only an old snapshot can hold one) is dropped, and the
//     row's comment starts with FamilyNote saying what was dropped, which N-IP-1 shows.
//   - /ip/settings/interface keeps its id for the IPv4 row, always. The IPv6 row, made when the row sets any IPv6
//     or both-family field, has an id made from the old one, so reading an old config twice gives the same rows,
//     and a staged change to the old row goes to the same two rows the running config's did.
//   - routed-prefix items go to the row of their family; the interface's domain is copied into both (the owner,
//     2026-12-06: two independent values from here on).
func migrateV7(objects map[string]any) error {
	if err := moveByFamily(objects, "/ip/address", "/ipv6/address", "address", v7AddrDrop4, v7AddrDrop6); err != nil {
		return err
	}
	if err := moveByFamily(objects, "/ip/neighbor", "/ipv6/neighbor", "address", nil, v7NeighDrop4); err != nil {
		return err
	}
	if err := splitSettings(objects, "/ip/settings", "/ipv6/settings", V7SettingsMap, false); err != nil {
		return err
	}
	if err := splitSettings(objects, "/ip/settings/interface", "/ipv6/settings/interface", V7SettingsIfMap, true); err != nil {
		return err
	}
	if err := moveObjectRefs(objects, [][2]string{{"/ip/address", "/ipv6/address"}, {"/ip/neighbor", "/ipv6/neighbor"}}); err != nil {
		return err
	}
	return moveRuleFields(objects, V7Moved)
}

// moveObjectRefs points a trigger's condition or action that names a moved row ("<path>/<id>") at the row's new
// path. A row named by anything else than its id (addresses and neighbours have no name) is left to the
// trigger's own check.
func moveObjectRefs(objects map[string]any, moved [][2]string) error {
	for _, path := range []string{"/system/trigger/condition", "/system/trigger/action"} {
		rows, err := rowList(objects, path)
		if err != nil {
			return err
		}
		for _, row := range rows {
			f := row["fields"].(map[string]any)
			obj, _ := f["object"].(string)
			for _, m := range moved {
				id, ok := strings.CutPrefix(obj, m[0]+"/")
				if !ok || strings.Contains(id, "/") {
					continue
				}
				to, err := rowList(objects, m[1])
				if err != nil {
					return err
				}
				for _, r := range to {
					if r["id"] == id {
						f["object"] = m[1] + "/" + id
					}
				}
			}
		}
	}
	return nil
}

// FamilyNote starts the comment of a row the version 7 migration dropped a field from (N-IP-1).
const FamilyNote = "Changed on upgrade:"

// Fields of the old mixed address table that cannot be on the other family's table: IPv6's on an IPv4 row
// (v7AddrDrop6, dropped from a row staying in /ip/address) and IPv4's on an IPv6 row (v7AddrDrop4).
var (
	v7AddrDrop4  = []string{"broadcast", "label", "scope"}
	v7AddrDrop6  = []string{"advertise", "from-pool", "subnet-id", "no-dad", "eui-64", "optimistic", "home", "mngtmpaddr"}
	v7NeighDrop4 = []string{"router"}
)

// Where a field of an old settings row goes: To4 is its name in the IPv4 table ("" when it isn't there), To6 its
// name in the IPv6 table ("" when it isn't there). A field in both is copied.
type v7Field struct{ To4, To6 string }

func keep4(n string) v7Field                        { return v7Field{To4: n} }
func both(n string) v7Field                         { return v7Field{To4: n, To6: n} }
func to6(n string) v7Field                          { return v7Field{To6: n} }
func renamed(n4, n6 string) v7Field                 { return v7Field{To4: n4, To6: n6} }
func renamed6(n string) v7Field                     { return v7Field{To6: n} }
func renamed4(n string) v7Field                     { return v7Field{To4: n} }
func v7Map(m map[string]v7Field) map[string]v7Field { return m }

// V7SettingsMap is /ip/settings' field map (A-5215). A field not listed stays in /ip/settings by its name.
var V7SettingsMap = v7Map(map[string]v7Field{
	"ipv4-forward":               renamed4("forward"),
	"ipv6-forward":               renamed6("forward"),
	"ipv4-multipath-hash-policy": renamed4("multipath-hash-policy"),
	"ipv6-multipath-hash-policy": renamed6("multipath-hash-policy"),
	"ipv4-neighbor-gc-thresh1":   renamed4("neighbor-gc-thresh1"),
	"ipv4-neighbor-gc-thresh2":   renamed4("neighbor-gc-thresh2"),
	"ipv4-neighbor-gc-thresh3":   renamed4("neighbor-gc-thresh3"),
	"ipv6-neighbor-gc-thresh1":   renamed6("neighbor-gc-thresh1"),
	"ipv6-neighbor-gc-thresh2":   renamed6("neighbor-gc-thresh2"),
	"ipv6-neighbor-gc-thresh3":   renamed6("neighbor-gc-thresh3"),
	"ipv4-frag-high-thresh":      renamed4("frag-high-thresh"),
	"ipv4-frag-time":             renamed4("frag-time"),
	"ipv6-hop-limit":             renamed6("hop-limit"),
	"icmp-ipv6-rate-limit":       renamed6("icmp-rate-limit"),
	"ipv6-route-max-size":        renamed6("route-max-size"),
	// Fields that wrote both families' files: each table writes its own from here on.
	"accept-redirects":       both("accept-redirects"),
	"accept-source-route":    both("accept-source-route"),
	"ip-nonlocal-bind":       both("ip-nonlocal-bind"),
	"fwmark-reflect":         both("fwmark-reflect"),
	"multipath-hash-fields":  both("multipath-hash-fields"),
	"neighbor-gc-stale-time": both("neighbor-gc-stale-time"),
})

// V7SettingsIfMap is /ip/settings/interface's field map (A-5216). A field not listed stays in the IPv4 table by
// its name.
var V7SettingsIfMap = v7Map(map[string]v7Field{
	"interface":                   both("interface"),
	"comment":                     both("comment"),
	"disabled":                    both("disabled"),
	"forwarding":                  both("forwarding"),
	"accept-redirects":            both("accept-redirects"),
	"accept-source-route":         both("accept-source-route"),
	"ignore-routes-with-linkdown": both("ignore-routes-with-linkdown"),
	"return-path":                 both("return-path"),
	"domain":                      both("domain"),
	"arp-timeout":                 renamed("arp-timeout", "neighbor-timeout"),
	"routed-prefix":               both("routed-prefix"), // split by each item's family
	"ipv6-mtu":                    renamed6("mtu"),
	"proxy-ndp":                   to6("proxy-ndp"),
	"disable-ipv6":                to6("disable-ipv6"),
	"accept-ra":                   to6("accept-ra"),
	"accept-ra-defrtr":            to6("accept-ra-defrtr"),
	"ra-default-check":            to6("ra-default-check"),
	"ra-default-distance":         to6("ra-default-distance"),
	"accept-ra-pinfo":             to6("accept-ra-pinfo"),
	"autoconf":                    to6("autoconf"),
	"addr-gen-mode":               to6("addr-gen-mode"),
	"stable-secret":               to6("stable-secret"),
	"accept-dad":                  to6("accept-dad"),
	"keep-addr-on-down":           to6("keep-addr-on-down"),
	"accept-ra-mtu":               to6("accept-ra-mtu"),
	"accept-ra-rt-info-max-plen":  to6("accept-ra-rt-info-max-plen"),
	"use-tempaddr":                to6("use-tempaddr"),
	"dad-transmits":               to6("dad-transmits"),
	"optimistic-dad":              to6("optimistic-dad"),
	"use-optimistic":              to6("use-optimistic"),
	"router-solicitations":        to6("router-solicitations"),
	"ndisc-notify":                to6("ndisc-notify"),
	"drop-unsolicited-na":         to6("drop-unsolicited-na"),
	"accept-untracked-na":         to6("accept-untracked-na"),
})

// v7Bookkeeping are the fields copied with any IPv6 part of a row, which don't on their own make one.
var v7Bookkeeping = map[string]bool{"interface": true, "comment": true, "disabled": true}

func v7Where(m map[string]v7Field, name string) v7Field {
	if f, ok := m[name]; ok {
		return f
	}
	return keep4(name)
}

// V7SplitID is the id of the IPv6 row the version 7 migration makes from an /ip/settings/interface row: a
// ULID's form, the same for the same row.
func V7SplitID(id string) string {
	sum := sha256.Sum256([]byte(id + "/ipv6-split"))
	var b [16]byte
	copy(b[:], sum[:16])
	return encodeULID(b)
}

func rowList(objects map[string]any, path string) ([]map[string]any, error) {
	raw, ok := objects[path]
	if !ok {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%s: rows must be a list", path)
	}
	out := make([]map[string]any, 0, len(list))
	for _, r := range list {
		row, ok := r.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: a row must be a JSON object", path)
		}
		if _, ok := row["fields"].(map[string]any); !ok {
			return nil, fmt.Errorf("%s: row fields must be a JSON object", path)
		}
		out = append(out, row)
	}
	return out, nil
}

func setRows(objects map[string]any, path string, rows []map[string]any) {
	if len(rows) == 0 {
		delete(objects, path)
		return
	}
	l := make([]any, len(rows))
	for i, r := range rows {
		l[i] = r
	}
	objects[path] = l
}

// moveByFamily moves the rows of from whose field parses as an IPv6 address or prefix to to, after any rows to
// already has, keeping each row's id and position. drop4 are fields an IPv6 row loses, drop6 those an IPv4 row
// loses.
func moveByFamily(objects map[string]any, from, to, field string, drop4, drop6 []string) error {
	rows, err := rowList(objects, from)
	if err != nil {
		return err
	}
	moved, err := rowList(objects, to)
	if err != nil {
		return err
	}
	var stay []map[string]any
	for _, row := range rows {
		f := row["fields"].(map[string]any)
		v, _ := f[field].(string)
		v6, ok := valueIs6(v)
		if !ok {
			return fmt.Errorf("%s %v: %s %q is neither an IPv4 nor an IPv6 address, so the row can't be put in its family's table", from, row["id"], field, v)
		}
		if v6 {
			dropFields(f, drop4, "it applies to IPv4 only and this is an IPv6 address")
			moved = append(moved, row)
		} else {
			dropFields(f, drop6, "it applies to IPv6 only and this is an IPv4 address")
			stay = append(stay, row)
		}
	}
	setRows(objects, from, stay)
	setRows(objects, to, moved)
	return nil
}

// valueIs6 is whether an address or prefix is IPv6, and whether it is either.
func valueIs6(v string) (is6, ok bool) {
	if p, err := netip.ParsePrefix(v); err == nil {
		return p.Addr().Is6(), true
	}
	if a, err := netip.ParseAddr(v); err == nil {
		return a.Is6(), true
	}
	return false, false
}

// dropFields takes fields that can't stay off a row and says so at the start of its comment.
func dropFields(f map[string]any, names []string, why string) {
	var gone []string
	for _, n := range names {
		if v, ok := f[n]; ok {
			gone = append(gone, fmt.Sprintf("%s=%v", n, v))
			delete(f, n)
		}
	}
	if len(gone) == 0 {
		return
	}
	c := FamilyNote + " " + strings.Join(gone, ", ") + " was dropped, as " + why + " and never had an effect."
	if old, _ := f["comment"].(string); old != "" {
		c += " Its comment was: " + old
	}
	if len(c) > 1024 {
		c = strings.ToValidUTF8(c[:1021], "") + "..."
	}
	f["comment"] = c
}

// splitSettings splits each row of a settings table by the field map. keyed tables (per interface) give the
// IPv6 row an id made from the old one; a singleton's is the singleton's.
func splitSettings(objects map[string]any, from, to string, m map[string]v7Field, keyed bool) error {
	rows, err := rowList(objects, from)
	if err != nil {
		return err
	}
	have6, err := rowList(objects, to)
	if err != nil {
		return err
	}
	var rows4 []map[string]any
	rows6 := have6
	for _, row := range rows {
		f4, f6 := SplitV7Fields(m, row["fields"].(map[string]any))
		row["fields"] = f4
		rows4 = append(rows4, row)
		if f6 == nil {
			continue
		}
		id, _ := row["id"].(string)
		if keyed {
			id = V7SplitID(id)
		}
		r6 := map[string]any{"id": id, "fields": f6}
		if p, ok := row["pos"]; ok {
			r6["pos"] = p
		}
		rows6 = append(rows6, r6)
	}
	setRows(objects, from, rows4)
	setRows(objects, to, rows6)
	return nil
}

// SplitV7Fields is one old settings row's fields as the IPv4 row's and the IPv6 row's; f6 is nil when the row
// sets nothing of IPv6's.
func SplitV7Fields(m map[string]v7Field, fields map[string]any) (f4, f6 map[string]any) {
	f4, f6 = map[string]any{}, map[string]any{}
	any6 := false
	names := make([]string, 0, len(fields))
	for n := range fields {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		v := fields[n]
		w := v7Where(m, n)
		if n == "routed-prefix" {
			p4, p6 := prefixesByFamily(v)
			if len(p4) > 0 {
				f4[n] = p4
			}
			if len(p6) > 0 {
				f6[n] = p6
				any6 = true
			}
			continue
		}
		if w.To4 != "" {
			f4[w.To4] = copyValue(v)
		}
		if w.To6 != "" {
			f6[w.To6] = copyValue(v)
			if !v7Bookkeeping[n] {
				any6 = true
			}
		}
	}
	if !any6 {
		return f4, nil
	}
	return f4, f6
}

func copyValue(v any) any {
	if l, ok := v.([]any); ok {
		return append([]any(nil), l...)
	}
	return v
}

// prefixesByFamily splits a routed-prefix list. An item that doesn't parse stays with IPv4's, where the check
// says what is wrong with it.
func prefixesByFamily(v any) (p4, p6 []any) {
	for _, s := range fieldStrings(v) {
		if is6, ok := valueIs6(s); ok && is6 {
			p6 = append(p6, s)
		} else {
			p4 = append(p4, s)
		}
	}
	return
}

// V7Moved are the paths version 7 gave a twin, each with its twin, shortest first: a group's rules and a
// token's scope are brought to the new paths in this order, so a rule added for one is seen by the next.
var V7Moved = [][2]string{
	{"/ip/address", "/ipv6/address"},
	{"/ip/neighbor", "/ipv6/neighbor"},
	{"/ip/settings", "/ipv6/settings"},
	{"/ip/settings/interface", "/ipv6/settings/interface"},
}

// MovedRules brings path rules (a group's path-rules or a token's scope, "<prefix>:<verbs>") to tables that a
// migration gave a twin (A-5221): for each twin and verb, the old rules are asked about the path the rows came
// from and about the twin, and where they would decide differently one rule is added at the twin that states the
// old decision, a revoke included. A user can do exactly what they could, on the same rows. A whole new area
// (/ipv6) is never granted, which would widen a rule to the pools and DHCPv6 the user was never given.
func MovedRules(rules []string, moved [][2]string) []string {
	out := append([]string(nil), rules...)
	for _, m := range moved {
		var verbs []string
		for _, verb := range []string{"read", "write"} {
			was, now := rulesAllow(out, m[0], verb), rulesAllow(out, m[1], verb)
			switch {
			case was && !now:
				verbs = append(verbs, verb)
			case !was && now:
				verbs = append(verbs, "!"+verb)
			}
		}
		if len(verbs) > 0 {
			out = append(out, m[1]+":"+strings.Join(verbs, ","))
		}
	}
	return out
}

// rulesAllow is the path rules' decision on a verb at a path, as the authorisation check takes it: the longest
// matching prefix that names the verb wins, a ! revokes, no match is no. A test holds it to auth's own check.
func rulesAllow(rules []string, path, verb string) bool {
	best, allowed := -1, false
	for _, s := range rules {
		i := strings.LastIndex(s, ":")
		if i <= 0 || !strings.HasPrefix(s, "/") {
			continue
		}
		prefix := strings.TrimSuffix(s[:i], "/")
		if prefix == "" {
			prefix = "/"
		}
		if prefix != "/" && path != prefix && !strings.HasPrefix(path, prefix+"/") || len(prefix) <= best {
			continue
		}
		for _, v := range strings.Split(s[i+1:], ",") {
			v = strings.TrimSpace(v)
			if strings.TrimPrefix(v, "!") == verb {
				best, allowed = len(prefix), !strings.HasPrefix(v, "!")
			}
		}
	}
	return allowed
}

// moveRuleFields rewrites the path-rule fields of groups and tokens for the twins of moved.
func moveRuleFields(objects map[string]any, moved [][2]string) error {
	for _, pf := range [][2]string{{"/system/user/group", "path-rules"}, {"/system/user/api-token", "scope"}} {
		rows, err := rowList(objects, pf[0])
		if err != nil {
			return err
		}
		for _, row := range rows {
			f := row["fields"].(map[string]any)
			old := fieldStrings(f[pf[1]])
			if len(old) == 0 {
				continue
			}
			if now := MovedRules(old, moved); len(now) != len(old) {
				f[pf[1]] = stringList(now)
			}
		}
	}
	return nil
}
