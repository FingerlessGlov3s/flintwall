package firewall

import (
	"fmt"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// oldShadow is the shadowed-rule check as it was before the index (N-3): each rule against every
// earlier one. It stays here as the independent oracle for the indexed one.
func (l *lintState) oldShadow(rows []schema.Row, i int) {
	r := rows[i]
	pairs := RowPairs(l.c, r)
	fam := Get(&Rule, r, "family").Str()
	for _, earlier := range rows[:i] {
		ef := Get(&Rule, earlier, "family").Str()
		if ef != "both" && ef != fam {
			continue
		}
		if !covers(earlier, r) {
			continue
		}
		ep := RowPairs(l.c, earlier)
		if !all(pairs, func(p Pair) bool { return slices.Contains(ep, p) }) || len(pairs) == 0 {
			continue
		}
		l.warn("W-FW-12", RulePath, r.ID, "from", "shadowed", fmt.Sprintf("rule %s can never match, as rule %s, earlier in the same pair, already covers it", rowName(r), rowName(earlier)))
		return
	}
}

// ShadowWarnings runs the indexed check and the old one over the enabled rules of c, and returns
// what each said.
func ShadowWarnings(c *schema.Config) (indexed, old []schema.Problem) {
	rows := enabled(c.Rows(RulePath))
	n, o := &lintState{c: c}, &lintState{c: c}
	for i := range rows {
		n.shadow(rows, i)
		o.oldShadow(rows, i)
	}
	return n.out, o.out
}

// ShadowOnly runs just one of the two over all rules, for the benchmarks.
func ShadowOnly(c *schema.Config, old bool) int {
	rows := enabled(c.Rows(RulePath))
	l := &lintState{c: c}
	for i := range rows {
		if old {
			l.oldShadow(rows, i)
		} else {
			l.shadow(rows, i)
		}
	}
	return len(l.out)
}

// MatchFieldCount is how many match fields the index has to hold.
func MatchFieldCount() int { return len(matchFieldNames) }

// oldAliasReferrers is AliasReferrers as it was before the index: a scan of the config for
// one alias. It stays as the independent oracle for the index.
func oldAliasReferrers(c *schema.Config, name string) []string {
	var out []string
	for _, p := range []struct{ path, word string }{{RulePath, "rule"}, {NATPath, "NAT rule"}, {ManglePath, "mangle row"}} {
		for _, r := range enabled(c.Rows(p.path)) {
			for _, n := range []string{"src-alias", "dst-alias", "add-src-to-alias", "add-dst-to-alias"} {
				if strings.TrimPrefix(r.Get(n).Str(), "!") == name {
					out = append(out, p.word+" "+rowName(r))
					break
				}
			}
		}
	}
	for _, r := range c.Rows(AliasPath) {
		if slices.ContainsFunc(r.Get("members").Items(), func(v schema.Value) bool { return v.Str() == name }) {
			out = append(out, "alias "+r.Get("name").Str())
		}
	}
	for _, r := range enabled(c.Rows(ZonePath)) {
		if r.Get("management-src-alias").Str() == name {
			out = append(out, "zone "+r.Get("name").Str())
		}
	}
	return out
}

// AliasReferrersBoth is what the index and the old scan each say uses an alias.
func AliasReferrersBoth(c *schema.Config, name string) (indexed, old []string) {
	return AliasReferrers(c, name), oldAliasReferrers(c, name)
}

// AliasEntriesBoth is an alias's entry rows by the index and by a scan, as ids.
func AliasEntriesBoth(c *schema.Config, name string) (indexed, old []string) {
	for _, e := range buildAliasIndex(c).entries[name] {
		indexed = append(indexed, e.ID)
	}
	for _, e := range c.Rows(EntryPath) {
		if e.Get("alias").Str() == name {
			old = append(old, e.ID)
		}
	}
	return indexed, old
}
