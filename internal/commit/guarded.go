package commit

import (
	"fmt"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/system"
)

// Settings outside /system/user that are worth a login or the box's secrets (A-3990). The schema marks
// each with a guard word (schema.Field.Guard, schema.Object.Guard, schema.Action.Guard), and this file is the
// one rule that reads the marks: at every commit, whoever staged the rows and however (a candidate, an
// import, a rollback, an action that stages), and in RunAction for a guarded action. The settings were found one by one; the owner's answers (A-3931 to A-3932, A-507) say
// what each needs:
//
//   - login: what a root key needs. A group that holds everything (compared with the built-in full group,
//     as a root key is), never an API token, and the current password from a web session or a terminal under
//     one. The SSH service's trusted-user-ca and revoked-keys; HA's disabled, config-role, peer-certificate
//     and the sync link's interface and addresses; and the pair, promote-config and resync-config actions.
//   - backup-secrets: the permission, while the box's own backups carry secrets or volumes. The backup's
//     passphrase, include-secrets and backup-datasets, and every backup target row.
//   - addon: the permission that installs an addon. allow-unsigned and trusted-keys.
//
// Any change asks, a removal too: clearing revoked-keys lets a key in again, and the cost of asking for the
// rest is that a narrow operator asks someone who holds more. The box's own commits and a replica's (checked
// on the primary, against its author there) are not asked.

// guardChange is one guarded setting a commit changes.
type guardChange struct {
	guard, path, id, field string
}

// what names the change for a message.
func (c guardChange) what() string {
	if c.field == "" {
		return "a row of " + c.path
	}
	return c.field + " of " + c.path
}

// guardChanges lists the guarded settings that differ between two configs, in path order. A singleton's
// absent row reads as its defaults, which an unset field is.
func (e *Engine) guardChanges(prev, next *schema.Config) []guardChange {
	var out []guardChange
	for _, path := range e.reg.Paths() {
		o := e.reg.Object(path)
		var fields []*schema.Field
		for i := range o.Fields {
			if o.Fields[i].Guard != "" {
				fields = append(fields, &o.Fields[i])
			}
		}
		if o.Guard == "" && len(fields) == 0 {
			continue
		}
		ids := map[string]bool{}
		for _, r := range prev.Rows(path) {
			ids[r.ID] = true
		}
		for _, r := range next.Rows(path) {
			ids[r.ID] = true
		}
		sorted := make([]string, 0, len(ids))
		for id := range ids {
			sorted = append(sorted, id)
		}
		sort.Strings(sorted)
		for _, id := range sorted {
			was, had := prev.Row(path, id)
			now, has := next.Row(path, id)
			if o.Guard != "" && (had != has || !was.Equal(now)) {
				out = append(out, guardChange{guard: o.Guard, path: path, id: id})
				continue
			}
			for _, f := range fields {
				if was.Get(f.Name) != now.Get(f.Name) {
					out = append(out, guardChange{guard: f.Guard, path: path, id: id, field: f.Name})
				}
			}
		}
	}
	return out
}

// guardExempt is whether an actor is never asked by the guards: the box's own commits, a replica's, and an
// actor with no path limit and every permission (root, and the box's own actors such as keep-auth).
func guardExempt(a Actor) bool {
	return a.Via == "system" || a.Source == schemaha.ReplicaSource || (a.Allow == nil && hasEvery(a))
}

// backupsCarrySecrets is whether the box's own backups, by cfg, take the secrets or container volumes.
func backupsCarrySecrets(cfg *schema.Config) bool {
	r, ok := cfg.Row(system.BackupPath, schema.SingletonID)
	return ok && (r.Get("include-secrets").Bool() || len(r.Get("backup-datasets").Items()) > 0)
}

// guardProblems is the check at commit. The current password a web session owes for a login setting is
// asked by webLoginProblems, which names these changes among the ways in.
func (e *Engine) guardProblems(prev, next *schema.Config, a Actor) []schema.Problem {
	if guardExempt(a) {
		return nil
	}
	var out []schema.Problem
	carries := backupsCarrySecrets(next)
	for _, c := range e.guardChanges(prev, next) {
		p := schema.Problem{Severity: schema.SevError, Path: c.path, ID: c.id, Field: c.field}
		switch c.guard {
		case schema.GuardLogin:
			if w := loginGuardRefusal(prev, a); w != "" {
				p.Code, p.Rule, p.Message = "E-GROUP-5", "guarded-login", "changing "+c.what()+" "+w
				if a.Token != "" {
					p.Code, p.Rule = "E-USER-7", "token-login"
				}
			}
		case schema.GuardSecrets:
			if carries && !a.Can(PermSecrets) {
				p.Code, p.Rule = "E-PERM", "backup-secrets"
				p.Message = fmt.Sprintf("changing %s needs the backup-secrets permission, which user %q doesn't have: the box's own backups carry the secrets or volumes, sealed under the passphrase and sent to the targets", c.what(), a.User)
			}
		case schema.GuardAddon:
			if !a.Can(PermAddon) {
				p.Code, p.Rule = "E-PERM", "addon"
				p.Message = fmt.Sprintf("changing %s needs the addon permission, which user %q doesn't have: it decides which addons the box will install", c.what(), a.User)
			}
		}
		if p.Code != "" {
			out = append(out, p)
		}
	}
	return out
}

// tokenAccountsText ends a token's refusal for accounts: what it can't do, and where it can be done (A-5734).
const tokenAccountsText = "an API token can't create or change users and groups beyond its own rights, nor its own user's login: restore accounts from a CLI session, or restore a backup"

// tokenAccountsHint is A-5734 (MCP-21): an API token may not restore accounts, and its refusal says why and
// what to use instead. Each E-GROUP-5 and E-USER-7 a token's commit gets ends with that, once.
func tokenAccountsHint(problems []schema.Problem, a Actor) []schema.Problem {
	if a.Token == "" {
		return problems
	}
	hint := upperFirst(tokenAccountsText)
	for i := range problems {
		p := &problems[i]
		if (p.Code == "E-GROUP-5" || p.Code == "E-USER-7") && !strings.HasSuffix(p.Message, hint) {
			p.Message += ". " + hint
		}
	}
	return problems
}

// loginGuardRefusal says why an actor may not change a login setting, ending a sentence that starts with
// "changing <setting>", or "" when it may. It is what a root key needs (A-3931, A-3932): never a token, and a
// group that gives nothing less than full.
func loginGuardRefusal(cfg *schema.Config, a Actor) string {
	if guardExempt(a) {
		return ""
	}
	if a.Token != "" {
		return "logs in as any user or hands the accounts to another box, which an API token can never do: do it from a session"
	}
	compare, exempt := escalationFor(cfg, a)
	if exempt {
		return ""
	}
	full, _ := auth.Builtin("full")
	if w := compare(full); w != "" {
		return "logs in as any user or hands the accounts to another box, so it needs what a root key needs: a group that holds everything; yours lacks " + w
	}
	return ""
}

// loginGuardWays names the login settings a commit changes, for the web rule's list of ways in.
func (e *Engine) loginGuardWays(prev, next *schema.Config) []string {
	var out []string
	for _, c := range e.guardChanges(prev, next) {
		if c.guard == schema.GuardLogin {
			out = append(out, "change "+c.what())
		}
	}
	return out
}

// actionGuard is the guard of a declared action, asked in RunAction after its permissions. For a login guard
// a web session gives its current password in the current-password argument, which is then taken out of the
// arguments so no subsystem, job or record ever holds it.
func (e *Engine) actionGuard(a Actor, path, name string, decl schema.Action, args map[string]any) error {
	switch decl.Guard {
	case "":
		return nil
	case schema.GuardLogin:
		defer delete(args, "current-password")
		_, cfg := e.Running()
		if w := loginGuardRefusal(cfg, a); w != "" {
			code, rule := "E-GROUP-5", "guarded-login"
			if a.Token != "" {
				code, rule = "E-USER-7", "token-login"
			}
			return refuse(ErrForbidden, code, rule, path, name+" "+w)
		}
		if e.webChecked(a) {
			en := a.entry("action." + name + ".current-password")
			en.Path = path
			if err := e.requireCurrentPassword(a, a.User, args, en); err != nil {
				return err
			}
		}
		return nil
	case schema.GuardSecrets:
		return a.require(PermSecrets, path)
	case schema.GuardAddon:
		return a.require(PermAddon, path)
	}
	return fmt.Errorf("%s %s: unknown guard %q", path, name, decl.Guard) // NewRegistry refuses one
}
