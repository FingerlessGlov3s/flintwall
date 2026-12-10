package auth

import (
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// GroupPath is /system/user/group, where a box's own groups are rows.
const GroupPath = "/system/user/group"

// Channels a login can come in on.
var Channels = []string{"console", "ssh", "web", "api"}

// Resolve is the only way from a group's name to a Group: a built-in, or a row of /system/user/group
// by name. One place evaluates a group, so the API socket, the login cache, tokens and the check
// action cannot disagree (A-1490). A name that is neither resolves to nothing and false: no channels,
// no access.
func Resolve(cfg *schema.Config, name string) (Group, bool) {
	if g, ok := Builtin(name); ok {
		return g, true
	}
	if cfg == nil {
		return Group{}, false
	}
	for _, r := range cfg.Rows(GroupPath) {
		if r.Get("name").Str() == name {
			return FromRow(r), true
		}
	}
	return Group{}, false
}

// FromRow reads a group from a row of /system/user/group. A rule that does not parse is left out:
// validation refuses it at commit, and a group read from an old revision must fail closed.
func FromRow(r schema.Row) Group {
	g := Group{Name: r.Get("name").Str(), Perms: map[string]bool{}}
	for _, it := range r.Get("path-rules").Items() {
		if rule, ok := ParseRule(it.Str()); ok {
			g.Rules = append(g.Rules, rule)
		}
	}
	for _, it := range r.Get("permissions").Items() {
		g.Perms[it.Str()] = true
	}
	for _, it := range r.Get("login-channels").Items() {
		g.Channels = append(g.Channels, it.Str())
	}
	g.TOTPRequired = r.Get("totp-required").Bool()
	return g
}

// Covers reports whether holder can already do everything rule grants: for each verb the rule gives,
// the holder is allowed it at the rule's prefix, and none of the holder's own rules below that
// prefix takes it away. A group may be committed, or a user put in it, only by someone for whom this
// holds of every one of its rules (A-1491).
func (holder Group) Covers(rule Rule) bool {
	for _, v := range rule.Verbs {
		if strings.HasPrefix(v, "!") {
			continue // a revocation grants nothing
		}
		if !holder.Check(rule.Prefix, v).Allowed {
			return false
		}
		for _, hr := range holder.Rules {
			if hr.Prefix == rule.Prefix || !(rule.Prefix == "/" || strings.HasPrefix(hr.Prefix, rule.Prefix+"/")) {
				continue
			}
			if slices.Contains(hr.Verbs, "!"+v) {
				return false
			}
		}
	}
	return true
}

// Escalation names what a group has that the holder lacks, or "" when the holder has all of it. The
// holder must hold every permission the group gives, and cover every rule; user-admin additionally
// needs every permission there is. The login channels and the second factor count as things given too
// (A-3041): a group that lets its members in where the holder's own does not, or that does without the
// code the holder's own demands, gives more than the holder has.
func (holder Group) Escalation(g Group) string {
	if w := holder.escalatesAccess(g); w != "" {
		return w
	}
	return holder.escalatesRights(g)
}

// escalatesAccess is the half of Escalation about how a member gets in.
func (holder Group) escalatesAccess(g Group) string {
	for _, c := range g.Channels {
		if !holder.CanLogIn(c) {
			return "the " + c + " login channel"
		}
	}
	if holder.TOTPRequired && !g.TOTPRequired {
		return "a login with no second factor, which yours requires"
	}
	return ""
}

// escalatesRights is the half of Escalation about what a member may do.
func (holder Group) escalatesRights(g Group) string {
	for _, p := range AllPerms {
		if g.Perms[p] && !holder.Perms[p] {
			return "the " + p + " permission"
		}
	}
	if g.Perms[PermUserAdmin] {
		for _, p := range AllPerms {
			if !holder.Perms[p] {
				return "the user-admin permission, which needs every permission (you lack " + p + ")"
			}
		}
	}
	for _, r := range g.Rules {
		if !holder.Covers(r) {
			return "the rule " + r.String()
		}
	}
	return ""
}

// String is the rule as written.
func (r Rule) String() string { return r.Prefix + ":" + strings.Join(r.Verbs, ",") }
