package commit

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/system"
)

// membersOf lists the users of a config in a group, by name.
func membersOf(cfg *schema.Config, group string) []string {
	var out []string
	for _, u := range cfg.Rows(system.UserPath) {
		if u.Get("group").Str() == group {
			out = append(out, u.Get("name").Str())
		}
	}
	sort.Strings(out)
	return out
}

// groupHasMembers is E-GROUP-3: removing a group that users are in.
func groupHasMembers(view *schema.Config, row schema.Row) error {
	if m := membersOf(view, row.Get("name").Str()); len(m) > 0 {
		return refuse(ErrConflict, "E-GROUP-3", "has-members", system.GroupPath,
			fmt.Sprintf("group %s has members (%s): move them to another group first", row.Get("name").Str(), strings.Join(m, ", ")))
	}
	return nil
}

// escalationProblems is A-1491: someone who is not root may not commit a group with more than they
// hold, or put a user in one. Every group row that is new or changed, and every user whose group
// changed, is checked against the actor's own group. An actor with no path limit and every permission
// (root, the system) is unaffected. Groups that did not change are left alone, so a commit by
// someone with less rights does not trip over a group it never touched.
func (e *Engine) escalationProblems(prev, next *schema.Config, a Actor, keysOK bool) []schema.Problem {
	own := e.ownCredentialProblems(prev, next, a, keysOK)
	own = append(own, e.webLoginProblems(prev, next, a, keysOK)...)
	escalation, exempt := escalationFor(prev, a)
	if exempt {
		return own
	}
	out := own
	problem := func(path, id, group, what string) {
		out = append(out, schema.Problem{Severity: schema.SevError, Code: "E-GROUP-5", Rule: "no-escalation", Path: path, ID: id,
			Message: fmt.Sprintf("group %s would give %s, which you don't hold: you can only give what you have", group, what)})
	}
	for _, r := range next.Rows(system.GroupPath) {
		if old, found := prev.Row(system.GroupPath, r.ID); found && old.Equal(r) {
			continue
		}
		if w := escalation(auth.FromRow(r)); w != "" {
			problem(system.GroupPath, r.ID, r.Get("name").Str(), w)
		}
	}
	for _, u := range next.Rows(system.UserPath) {
		old, found := prev.Row(system.UserPath, u.ID)
		if found && old.Get("group") == u.Get("group") {
			continue
		}
		g, ok := auth.Resolve(next, u.Get("group").Str())
		if !ok {
			continue // E-USER-5 says so
		}
		if g.Builtin && g.Name == "read" {
			continue // read holds less than anyone who can read
		}
		if w := escalation(g); w != "" {
			problem(system.UserPath, u.ID, g.Name, w)
		}
	}
	out = append(out, credentialProblems(prev, next, a, escalation)...)
	return out
}

// ownCredentialProblems is A-2260 for config rows: a person's own password is changed by the
// action that asks for the current password, not by a config write, and from a web session their own SSH
// keys are changed only with the current password given again (A-2921; keysOK says it was checked). A stolen
// cookie or an unattended session would otherwise lock the owner out, or add a key that logs in with no
// second factor and reaches a shell the web session was kept from. A key from the other channels is the
// person at a terminal and is left alone. The box's own commits (set-password and the rest commit as the
// system) and a replicated one are not checked, nor is root. A token is refused by credentialProblems.
func (e *Engine) ownCredentialProblems(prev, next *schema.Config, a Actor, keysOK bool) []schema.Problem {
	if !ownChecked(a) {
		return nil
	}
	var out []schema.Problem
	// The actor's own row is found in the old config, and followed by its id and by its name: a rename
	// keeps the id, a remove and add keeps the name.
	if old, found := ownRow(prev, a); found {
		for _, u := range ownRowsNow(next, a, old, found) {
			if old.Get("password") != u.Get("password") {
				out = append(out, schema.Problem{Severity: schema.SevError, Code: "E-USER-8", Rule: "current-password", Path: system.UserPath, ID: u.ID, Field: "password",
					Message: "change your own password with set-password, which asks for your current password: a config write doesn't"})
				break
			}
		}
	}
	if !keysOK && e.ownKeysChanged(prev, next, a) {
		out = append(out, schema.Problem{Severity: schema.SevError, Code: "E-USER-8", Rule: "current-password", Path: system.SSHKeyPath,
			Message: "give your current password with this commit to change your own SSH keys from a web session: current-password"})
	}
	return out
}

// webLoginProblems is the rule of A-3311: a web session that adds a way to log in as a
// user who reaches a shell gives the current password with the commit, as it does for its own SSH keys. A
// stolen cookie or a script in the web UI would otherwise make a key login, which asks no second factor, and
// a shell the web channel is kept from (A-2262). keysOK says the password was checked. The box's own
// commits, a replicated one and a token (refused by credentialProblems) are not checked here.
func (e *Engine) webLoginProblems(prev, next *schema.Config, a Actor, keysOK bool) []schema.Problem {
	if keysOK {
		return nil
	}
	ways := e.webLoginWays(prev, next, a)
	if len(ways) == 0 {
		return nil
	}
	return []schema.Problem{{Severity: schema.SevError, Code: "E-USER-8", Rule: "current-password", Path: system.UserPath,
		Message: "give your current password with this commit to " + strings.Join(ways, ", ") + " from a web session: current-password"}}
}

// webChecked is whether the web login rules apply to a commit by a.
func (e *Engine) webChecked(a Actor) bool {
	return e.webBound(a) && a.Token == "" && a.Source != schemaha.ReplicaSource && a.User != ""
}

// webLoginWays names what a web session's commit adds to how someone logs in to a shell: a root key, root-login
// turned to key, a user (new, or moved by group) who holds the shell permission, a key, a password or
// principals for such a user. Removing a way in is not one.
func (e *Engine) webLoginWays(prev, next *schema.Config, a Actor) []string {
	if !e.webChecked(a) {
		return nil
	}
	var ways []string
	add := func(w string) {
		for _, x := range ways {
			if x == w {
				return
			}
		}
		ways = append(ways, w)
	}
	shellUser := func(cfg *schema.Config, id string) bool {
		u, found := cfg.Row(system.UserPath, id)
		if !found {
			return false
		}
		g, ok := auth.Resolve(cfg, u.Get("group").Str())
		return ok && g.Perms[auth.PermShell]
	}
	for _, r := range next.Rows(system.RootKeyPath) {
		if old, found := prev.Row(system.RootKeyPath, r.ID); !found || !old.Equal(r) {
			add("add or change a root key")
		}
	}
	if r, ok := next.Row(system.SSHServicePath, schema.SingletonID); ok && r.Get("root-login").Str() == "key" {
		if old, was := prev.Row(system.SSHServicePath, schema.SingletonID); !was || old.Get("root-login").Str() != "key" {
			add("turn on root login")
		}
	}
	// A setting outside the accounts that logs in as any user or hands them to another box (A-3990).
	for _, w := range e.loginGuardWays(prev, next) {
		add(w)
	}
	for _, u := range next.Rows(system.UserPath) {
		if !shellUser(next, u.ID) {
			continue
		}
		old, found := prev.Row(system.UserPath, u.ID)
		switch {
		case !found || old.Get("group") != u.Get("group") && !shellUser(prev, u.ID):
			add("add a user who reaches a shell")
		case found && (old.Get("principals") != u.Get("principals") || old.Get("password") != u.Get("password")):
			if u.Get("name").Str() != a.User { // own password is ownCredentialProblems's
				add("change how a user who reaches a shell logs in")
			} else if old.Get("principals") != u.Get("principals") {
				add("change your own principals")
			}
		case found && old.Get("disabled").Bool() && !u.Get("disabled").Bool():
			// A disabled user's key or password logs in again.
			add("enable a user who reaches a shell")
		}
	}
	// A group that comes to reach a shell, or to be logged in to by a new channel while it does, makes its
	// members' keys and passwords ways in, those an earlier commit of the same session added included
	// A new group is counted with its members, as new or moved users, above.
	for _, r := range next.Rows(system.GroupPath) {
		old, found := prev.Row(system.GroupPath, r.ID)
		if !found || old.Equal(r) || len(membersOf(next, r.Get("name").Str())) == 0 {
			continue
		}
		g := auth.FromRow(r)
		if !g.Perms[auth.PermShell] {
			continue
		}
		was := auth.FromRow(old)
		widened := !was.Perms[auth.PermShell]
		for _, ch := range g.Channels {
			if !slices.Contains(was.Channels, ch) {
				widened = true
			}
		}
		if widened {
			add("give a group with members a shell or a new login channel")
		}
	}
	// An API token is a login with no second factor that outlives the session (A-3934): a new one, or one
	// changed, from a web session asks for the current password, whoever's it is.
	for _, r := range next.Rows(system.TokenPath) {
		if old, found := prev.Row(system.TokenPath, r.ID); !found || !old.Equal(r) {
			add("make or change an API token")
		}
	}
	for _, k := range next.Rows(system.SSHKeyPath) {
		if old, found := prev.Row(system.SSHKeyPath, k.ID); found && old.Equal(k) {
			continue
		}
		if shellUser(next, k.Get("user").Str()) {
			add("add or change an SSH key of a user who reaches a shell")
		}
	}
	return ways
}

// ownRow is the actor's own user row in a config, found by name.
func ownRow(cfg *schema.Config, a Actor) (schema.Row, bool) {
	for _, u := range cfg.Rows(system.UserPath) {
		if u.Get("name").Str() == a.User {
			return u, true
		}
	}
	return schema.Row{}, false
}

// ownRowsNow is the rows of the next config that carry on the actor's own row of the old config: the row with
// the same id (whatever it is now named) and a row with the actor's name (a remove and add).
func ownRowsNow(next *schema.Config, a Actor, old schema.Row, hadOld bool) []schema.Row {
	var out []schema.Row
	for _, u := range next.Rows(system.UserPath) {
		if (hadOld && u.ID == old.ID) || u.Get("name").Str() == a.User {
			out = append(out, u)
		}
	}
	return out
}

// ownChecked is whether the own-credential rules apply to a commit by a.
func ownChecked(a Actor) bool {
	return a.Token == "" && a.Via != "system" && a.Source != schemaha.ReplicaSource && a.User != "" && a.User != "root"
}

// ownKeysChanged is whether a web session's commit adds, changes or removes an SSH key of its own user. The
// user is the actor's row of the old config, followed to whatever row carries it on: a rename
// keeps the keys with it, and a key that moves to a re-made row is still a key the actor now holds. Keys are
// matched by the key itself, as a re-made row gets new row ids.
func (e *Engine) ownKeysChanged(prev, next *schema.Config, a Actor) bool {
	if !ownChecked(a) || !e.webBound(a) {
		return false
	}
	old, hadOld := ownRow(prev, a)
	now := ownRowsNow(next, a, old, hadOld)
	if len(now) == 0 {
		return false
	}
	before := map[string]bool{a.User: true}
	if hadOld {
		before[old.ID] = true
	}
	after := map[string]bool{a.User: true}
	if hadOld {
		after[old.ID] = true
	}
	for _, u := range now {
		after[u.ID], after[u.Get("name").Str()] = true, true
	}
	keys := func(c *schema.Config, of map[string]bool) map[string]schema.Row {
		m := map[string]schema.Row{}
		for _, k := range c.Rows(system.SSHKeyPath) {
			if of[k.Get("user").Str()] {
				m[k.Get("key").Str()] = k
			}
		}
		return m
	}
	was, is := keys(prev, before), keys(next, after)
	if len(was) != len(is) {
		return true
	}
	for key, k := range is {
		if o, found := was[key]; !found || !equalExcept(o, k, "user") {
			return true
		}
	}
	return false
}

// equalExcept is whether two rows hold the same fields, apart from one. Ids and positions are not looked at.
func equalExcept(a, b schema.Row, field string) bool {
	for _, n := range a.Names() {
		if n != field && a.Get(n) != b.Get(n) {
			return false
		}
	}
	for _, n := range b.Names() {
		if n != field && a.Get(n) != b.Get(n) {
			return false
		}
	}
	return true
}

// ownKeysCheck is A-2921: a web session that changes its own user's SSH keys gives the current password
// with the commit, checked as set-password checks it (the same lockout, the same places). It
// returns whether the keys may change, and the refusal when a password was given and not accepted. With none
// given it returns false and no problem of its own: the escalation check says what to give. Either way the
// attempt is audited.
func (e *Engine) ownKeysCheck(prev, next *schema.Config, req Request) (ok bool, problems []schema.Problem) {
	a := req.Actor
	if !(e.ownKeysChanged(prev, next, a) || len(e.webLoginWays(prev, next, a)) > 0) || req.CurrentPassword == "" {
		return false, nil
	}
	en := a.entry("user.own-ssh-keys")
	en.Path = system.SSHKeyPath
	err := e.requireCurrentPassword(a, a.User, map[string]any{"current-password": req.CurrentPassword}, en)
	if err != nil {
		var ce *Error
		if errors.As(err, &ce) {
			return false, ce.Problems
		}
		return false, []schema.Problem{{Severity: schema.SevError, Code: "E-USER-8", Rule: "current-password", Path: system.SSHKeyPath, Message: "the current password could not be checked"}}
	}
	en.Result, en.Detail = "success", "the current password was given to change the user's own SSH keys from a web session"
	e.mustAudit(en)
	return true, nil
}

// escalationFor is the comparison E-GROUP-5 makes, for an actor: what the actor's group lacks of a
// given group, or "". exempt is true for those it never applies to. A replicated commit was checked on
// the primary, against its author there: the replicator's own permissions (write and commit) say
// nothing of what the author holds, and checking against them refused every pair whose shared tree has
// a user in full (A-1704). An actor with no path limit and every permission (root, the system) is
// unaffected too.
func escalationFor(cfg *schema.Config, a Actor) (compare func(auth.Group) string, exempt bool) {
	if a.Via == "system" || a.Source == schemaha.ReplicaSource || (a.Allow == nil && hasEvery(a)) {
		return nil, true
	}
	holder, ok := auth.Resolve(cfg, a.Group)
	if !ok {
		// No group to compare against (a test actor with its own rules): what the actor can do is
		// what it has.
		holder = auth.Group{Name: a.User, Perms: map[string]bool{}}
		for p, on := range a.Perms {
			holder.Perms[string(p)] = on
		}
		holder.Rules = nil
	}
	if ok && a.Token != "" {
		// A token gives no more than both its user's group and its own scope and permissions (A-2810): it
		// is held to what it holds, and never to a shell or raw resolver text, which it can't hold.
		perms := map[string]bool{}
		for p, on := range a.Perms {
			perms[string(p)] = on
		}
		byGroup := holder
		byGroup.Perms = perms
		byScope := auth.Group{Name: holder.Name, Rules: a.Scope, Perms: perms, Channels: holder.Channels, TOTPRequired: holder.TOTPRequired}
		return func(g auth.Group) string {
			if w := byGroup.Escalation(g); w != "" {
				return w
			}
			return byScope.Escalation(g)
		}, false
	}
	return func(g auth.Group) string {
		if ok {
			return holder.Escalation(g)
		}
		// An actor with rules of its own and no group of the box: its permissions, and its Allow.
		for _, p := range auth.AllPerms {
			if g.Perms[p] && !holder.Perms[p] {
				return "the " + p + " permission"
			}
		}
		for _, r := range g.Rules {
			for _, v := range r.Verbs {
				if !strings.HasPrefix(v, "!") && (a.Allow == nil || !a.Allow(r.Prefix, v)) {
					return "the rule " + r.String()
				}
			}
		}
		return ""
	}, false
}

// credentialFields are the fields of a user's row that decide who can log in as them (A-2261). Their
// group is checked on its own, above.
// name is one of them: a login is by name, and a rename that took a user out of the reach of
// their enrolment or their other rows was a way round the check on the others. must-change-password is one
// (A-3992): expire-password is what an administrator runs on a password no longer trusted, and a
// leaked token of that user setting it back to no would undo it.
var credentialFields = []string{"name", "password", "must-change-password", "allowed-address", "principals", "totp-required", "disabled"}

// credentialEscalation is A-2261 for an action that commits as the system: what the target user's
// group gives that the actor's does not hold, or "". A user's own row is never an escalation.
func credentialEscalation(a Actor, cfg *schema.Config, target schema.Row) string {
	if target.Get("name").Str() == a.User {
		return ""
	}
	compare, exempt := escalationFor(cfg, a)
	if exempt {
		return ""
	}
	g, ok := auth.Resolve(cfg, target.Get("group").Str())
	if !ok {
		return ""
	}
	return compare(g)
}

// credentialProblems is A-2261 for config rows: a change to how another user logs in (their
// credential fields, their SSH keys and their API tokens, added, changed or removed) needs the same
// comparison a group change does, against the group that user is in before and after. Root's keys give
// what the full group does. A token actor may not change how a user logs in at all (A-2260), whatever
// its scope: any such change to a user row, an SSH key or a root key is refused it.
func credentialProblems(prev, next *schema.Config, a Actor, compare func(auth.Group) string) []schema.Problem {
	var out []schema.Problem
	seen := map[string]bool{}
	// The actor's own user is known by its row id in the old config as well as by name, so a rename of
	// it is still its own.
	ownID := ""
	if r, found := ownRow(prev, a); found {
		ownID = r.ID
	}
	var userID string // the user row the flag is about, when there is one
	flag := func(path, id, who, what string, groups ...auth.Group) {
		key := path + "\x00" + id
		if seen[key] {
			return
		}
		// A token with the user-admin permission, which a row has to list on purpose, may change how another
		// user logs in (A-2753). Its own user's login is never its to change, by a config row as by an action
		// (A-2836): a leaked token would otherwise make itself a way to log in as that user.
		if a.Token != "" {
			switch {
			case who == a.User || (ownID != "" && userID == ownID):
				// By name, and by row id: a rename keeps the id and gives the row a new name.
				seen[key] = true
				out = append(out, schema.Problem{Severity: schema.SevError, Code: "E-USER-7", Rule: "token-login", Path: path, ID: id,
					Message: "an API token can't change how its own user logs in (" + what + " of " + who + "): do it from a session"})
				return
			case !a.Can(PermUserAdmin) && path != system.TokenPath: // a user's own tokens are the token's to make, within its scope
				seen[key] = true
				out = append(out, schema.Problem{Severity: schema.SevError, Code: "E-USER-7", Rule: "token-login", Path: path, ID: id,
					Message: "an API token without the user-admin permission can't change how a user logs in (" + what + " of " + who + "): do it from a session"})
				return
			}
		}
		if who == a.User || (ownID != "" && userID == ownID) {
			return
		}
		for _, g := range groups {
			if w := compare(g); w != "" {
				seen[key] = true
				out = append(out, schema.Problem{Severity: schema.SevError, Code: "E-GROUP-5", Rule: "no-escalation", Path: path, ID: id,
					Message: fmt.Sprintf("changing %s of %s would give access as group %s, which has %s, which you don't hold: you can only give what you have", what, who, g.Name, w)})
				return
			}
		}
	}
	// groupsOf is the groups a user is in, in each config that has them.
	groupsOf := func(userID string) (name string, gs []auth.Group) {
		for _, cfg := range []*schema.Config{prev, next} {
			if u, found := cfg.Row(system.UserPath, userID); found {
				name = u.Get("name").Str()
				if g, found := auth.Resolve(cfg, u.Get("group").Str()); found {
					gs = append(gs, g)
				}
			}
		}
		return name, gs
	}
	ids := func(path string) []string {
		set := map[string]bool{}
		for _, r := range prev.Rows(path) {
			set[r.ID] = true
		}
		for _, r := range next.Rows(path) {
			set[r.ID] = true
		}
		l := make([]string, 0, len(set))
		for id := range set {
			l = append(l, id)
		}
		sort.Strings(l)
		return l
	}
	for _, id := range ids(system.UserPath) {
		was, hadIt := prev.Row(system.UserPath, id)
		now, hasIt := next.Row(system.UserPath, id)
		if !hadIt {
			continue // a new user is checked by the group check
		}
		name, gs := groupsOf(id)
		userID = id
		if !hasIt {
			flag(system.UserPath, id, name, "the account", gs...) // a login taken away
			continue
		}
		for _, f := range credentialFields {
			if was.Get(f) != now.Get(f) {
				flag(system.UserPath, id, name, f, gs...)
				break
			}
		}
	}
	for _, path := range []string{system.SSHKeyPath, system.TokenPath} {
		what := "an SSH key"
		if path == system.TokenPath {
			what = "an API token"
		}
		for _, id := range ids(path) {
			was, hadIt := prev.Row(path, id)
			now, hasIt := next.Row(path, id)
			if hadIt && hasIt && was.Equal(now) {
				continue
			}
			for _, r := range []struct {
				row schema.Row
				ok  bool
			}{{was, hadIt}, {now, hasIt}} {
				if r.ok {
					name, gs := groupsOf(r.row.Get("user").Str())
					userID = r.row.Get("user").Str()
					if path == system.TokenPath && a.Token != "" {
						// What the token row itself gives: its scope and its permissions. TOTPRequired is
						// set so the comparison reads only rights; a token has no login channel of its own.
						tg := auth.Group{Name: "the token", Perms: map[string]bool{}, TOTPRequired: true}
						for _, it := range r.row.Get("scope").Items() {
							if rule, ok := auth.ParseRule(it.Str()); ok {
								tg.Rules = append(tg.Rules, rule)
							}
						}
						for _, it := range r.row.Get("permissions").Items() {
							tg.Perms[it.Str()] = true
						}
						gs = append(gs, tg)
					}
					flag(path, id, name, what, gs...)
				}
			}
		}
	}
	full, _ := auth.Builtin("full")
	for _, id := range ids(system.RootKeyPath) {
		was, hadIt := prev.Row(system.RootKeyPath, id)
		now, hasIt := next.Row(system.RootKeyPath, id)
		if !hadIt || !hasIt || !was.Equal(now) {
			userID = ""
			flag(system.RootKeyPath, id, "root", "a root key", full)
		}
	}
	return out
}

// actorIsFull is root, or a user in the built-in full group, with every permission in play and no path
// rule held against them. An addon is never one, and nor is a custom group that happens to list every
// permission (A-3485).
func actorIsFull(a Actor) bool {
	return a.Via != "addon" && hasEvery(a) && (a.Allow == nil || a.Group == "full")
}

func hasEvery(a Actor) bool {
	for _, p := range auth.AllPerms {
		if !a.Perms[Perm(p)] {
			return false
		}
	}
	return true
}

// groupAction answers /system/user/group's two read-only actions.
func (e *Engine) groupAction(a Actor, name string, args map[string]any) (map[string]any, error) {
	if err := a.requirePath(PermRead, system.GroupPath); err != nil {
		return nil, err
	}
	_, cfg := e.Running()
	switch name {
	case "builtins":
		var out []map[string]any
		for _, n := range system.BuiltinGroups {
			g, _ := auth.Builtin(n)
			out = append(out, groupView(g, membersOf(cfg, n)))
		}
		return map[string]any{"groups": out}, nil
	case "check":
		user, _ := args["user"].(string)
		var grp auth.Group
		found := false
		disabled := false
		for _, u := range cfg.Rows(system.UserPath) {
			if u.Get("name").Str() == user {
				grp, found = auth.Resolve(cfg, u.Get("group").Str())
				disabled = u.Get("disabled").Bool()
				if !found {
					return map[string]any{"user": user, "allowed": false, "rule": "", "why": "the user's group does not exist"}, nil
				}
				break
			}
		}
		if !found {
			return nil, refuse(ErrNotFound, "E-ROW", "row", system.UserPath, "no user "+user)
		}
		if disabled {
			return map[string]any{"user": user, "group": grp.Name, "allowed": false, "rule": "", "why": "the user is disabled"}, nil
		}
		if perm, _ := args["permission"].(string); perm != "" {
			return map[string]any{"user": user, "group": grp.Name, "permission": perm, "allowed": grp.Perms[perm], "rule": "permission " + perm}, nil
		}
		path, _ := args["path"].(string)
		verb, _ := args["verb"].(string)
		if path == "" {
			return nil, refuse(ErrInvalid, "E-REQUIRED", "required", system.GroupPath, "give a path, or a permission")
		}
		if verb == "" {
			verb = auth.Read
		}
		d := grp.Check(path, verb)
		return map[string]any{"user": user, "group": grp.Name, "path": path, "verb": verb, "allowed": d.Allowed, "rule": d.Rule}, nil
	}
	return nil, refuse(ErrNotFound, "E-ACTION", "unknown-action", system.GroupPath, "this object has no such action")
}

func groupView(g auth.Group, members []string) map[string]any {
	var rules []string
	for _, r := range g.Rules {
		rules = append(rules, r.String())
	}
	var perms []string
	for _, p := range auth.AllPerms {
		if g.Perms[p] {
			perms = append(perms, p)
		}
	}
	return map[string]any{"name": g.Name, "builtin": g.Builtin, "path-rules": rules, "permissions": perms,
		"login-channels": g.Channels, "members": members}
}
