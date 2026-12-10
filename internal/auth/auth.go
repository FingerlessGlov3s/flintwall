// Package auth is authorisation: groups, their path rules, and their permissions. The CLI,
// REST API and web UI share paths, so one check serves all three (system.md, /system/user/group).
//
// At M6 the groups are the built-in full and read (A-146). Groups of your own arrive in M7,
// and are evaluated by the same code.
package auth

import (
	"strings"
)

// Verbs a path rule grants.
const (
	Read  = "read"
	Write = "write"
)

// Rule is <path-prefix>:<verbs>. A verb starting with ! revokes it at that prefix.
type Rule struct {
	Prefix string
	Verbs  []string
}

// ParseRule reads "/firewall:read,write" or "/system/user:!write".
func ParseRule(s string) (Rule, bool) {
	i := strings.LastIndex(s, ":")
	if i <= 0 || !strings.HasPrefix(s, "/") {
		return Rule{}, false
	}
	r := Rule{Prefix: strings.TrimSuffix(s[:i], "/")}
	if r.Prefix == "" {
		r.Prefix = "/"
	}
	for _, v := range strings.Split(s[i+1:], ",") {
		v = strings.TrimSpace(v)
		switch strings.TrimPrefix(v, "!") {
		case Read, Write:
			r.Verbs = append(r.Verbs, v)
		default:
			return Rule{}, false
		}
	}
	return r, len(r.Verbs) > 0
}

// matches reports whether a rule's prefix covers a path, on whole segments: /fire doesn't
// cover /firewall.
func (r Rule) matches(path string) bool {
	if r.Prefix == "/" {
		return true
	}
	return path == r.Prefix || strings.HasPrefix(path, r.Prefix+"/")
}

// Group is a set of permissions.
type Group struct {
	Name     string
	Rules    []Rule
	Perms    map[string]bool // commit, rollback, safe-mode, shell, tools, capture, reboot, user-admin, backup-secrets
	Channels []string        // console, ssh, web, api
	Builtin  bool
	// TOTPRequired makes every member give a TOTP code on a password login (a group's own setting).
	TOTPRequired bool
}

// Permissions a group can hold beyond its path rules.
const (
	PermCommit        = "commit"
	PermRollback      = "rollback"
	PermSafeMode      = "safe-mode"
	PermShell         = "shell"
	PermTools         = "tools"
	PermCapture       = "capture"
	PermReboot        = "reboot"
	PermUserAdmin     = "user-admin"
	PermBackupSecrets = "backup-secrets"
	// PermUpdate installs, keeps, reverts, retries and cancels an update, and trusts and distrusts
	// an operator's release key. Checking for one and reading status need only read (A-138, A-1393).
	PermUpdate = "update"
	// PermAddon installs, upgrades, reverts, removes, restarts and clears addons (A-138, A-1490).
	PermAddon = "addon"
	// PermDNSRaw sets the resolver's custom text (custom-server, custom-toplevel on /ip/dns). It is a
	// permission of its own and not shell, so a group can hold the one without the other, and it means
	// root: the text steers a daemon that starts as root, whatever the path rules say (A-2060, A-2080).
	PermDNSRaw = "dns-raw"
)

// AllPerms is the one list of permissions: the built-in full group holds all of them, the commit
// package's administrator set is made from it, and the schema's enum and the catalogue test read
// it, so a new permission is one line here (A-1490).
var AllPerms = []string{PermCommit, PermRollback, PermSafeMode, PermShell, PermTools, PermCapture, PermReboot,
	PermUserAdmin, PermBackupSecrets, PermAddon, PermUpdate, PermDNSRaw}

// PermHelp says what each permission lets a holder do.
var PermHelp = map[string]string{
	PermCommit:        "May apply the candidate configuration.",
	PermRollback:      "May roll back to an earlier revision.",
	PermSafeMode:      "May enter safe mode.",
	PermShell:         "May open a root shell on the box. Path rules do not limit it.",
	PermTools:         "May run the diagnostic tools: ping, traceroute, DNS lookup and the like.",
	PermCapture:       "May capture traffic, which exposes its contents.",
	PermReboot:        "May reboot the box.",
	PermUserAdmin:     "May change users, groups and API tokens.",
	PermBackupSecrets: "May export secrets under a passphrase.",
	PermAddon:         "May install, upgrade, revert, remove, restart and clear addons.",
	PermUpdate:        "May install, keep, revert, retry and cancel an update.",
	PermDNSRaw:        "May set the resolver's custom text, which can make it do anything its account can. Path rules do not limit it.",
}

// Builtin returns the built-in groups by name.
func Builtin(name string) (Group, bool) {
	switch name {
	case "full":
		g := Group{Name: "full", Builtin: true, Rules: []Rule{{Prefix: "/", Verbs: []string{Read, Write}}},
			Perms: map[string]bool{}, Channels: []string{"console", "ssh", "web", "api"}}
		for _, p := range AllPerms {
			g.Perms[p] = true
		}
		return g, true
	case "read":
		return Group{Name: "read", Builtin: true, Rules: []Rule{{Prefix: "/", Verbs: []string{Read}}},
			Perms: map[string]bool{}, Channels: []string{"ssh", "api"}}, true
	}
	return Group{}, false
}

// Decision is the outcome of a check, with the rule that decided it, for the group's check
// action and for refusals that say why.
type Decision struct {
	Allowed bool
	Rule    string // the deciding rule, or empty when nothing matched
}

// Check decides a verb on a path. The longest matching prefix that mentions the verb wins,
// a ! revokes it there, and no match means no. user-admin is needed to write under
// /system/user as well as the path rule, so a path rule alone can't grant it.
func (g Group) Check(path, verb string) Decision {
	d := g.CheckRules(path, verb)
	if d.Allowed && verb == Write && (path == "/system/user" || strings.HasPrefix(path, "/system/user/")) && !g.Perms[PermUserAdmin] {
		return Decision{Allowed: false, Rule: "user-admin"}
	}
	return d
}

// CheckRules is Check without the user-admin requirement: the path rules alone.
func (g Group) CheckRules(path, verb string) Decision {
	best := -1
	var d Decision
	for _, r := range g.Rules {
		if !r.matches(path) || len(r.Prefix) <= best {
			continue
		}
		for _, v := range r.Verbs {
			if strings.TrimPrefix(v, "!") == verb {
				best = len(r.Prefix)
				d = Decision{Allowed: !strings.HasPrefix(v, "!"), Rule: r.Prefix + ":" + v}
			}
		}
	}
	return d
}

// CanLogIn reports whether the group may log in on a channel.
func (g Group) CanLogIn(channel string) bool {
	for _, c := range g.Channels {
		if c == channel {
			return true
		}
	}
	return false
}
