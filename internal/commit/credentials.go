package commit

import (
	"fmt"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// A rollback can bring back removed users, keys and old password hashes, or take away current ones.
// Without a word, a rollback to last week would give last week's password back its access. The preview
// lists what changes and the rollback needs it acknowledged (W-USER-2, A-1544). Automatic reverts, to the
// checkpoint of safe mode or to before an unconfirmed commit, are a way back and exempt. A token's secret
// never comes back either way: the retired set sees to that (A-1492).

// credentialChanges lists what a move from prev to next does to who can log in, one line each.
func credentialChanges(prev, next *schema.Config) []string {
	var out []string
	userName := func(c *schema.Config, id string) string {
		r, _ := c.Row(system.UserPath, id)
		return r.Get("name").Str()
	}
	// A group's channels, second factor and permissions decide how its members log in, and the SSH service's
	// CA keys, revoked keys and root login whom sshd lets in, as much as a user row does (A-3993).
	fieldsOf := map[string][]string{
		system.UserPath:       {"password", "must-change-password", "group", "disabled", "allowed-address", "principals", "key", "expires", "totp-required"},
		system.SSHKeyPath:     {"key", "expires", "disabled", "allowed-from"},
		system.RootKeyPath:    {"key", "expires", "disabled", "allowed-from"},
		system.GroupPath:      {"login-channels", "totp-required", "permissions"},
		system.SSHServicePath: {"trusted-user-ca", "revoked-keys", "root-login"},
	}
	for _, path := range []string{system.UserPath, system.SSHKeyPath, system.RootKeyPath, system.GroupPath, system.SSHServicePath} {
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
			was, hadIt := prev.Row(path, id)
			now, hasIt := next.Row(path, id)
			what := func(c *schema.Config, r schema.Row) string {
				switch path {
				case system.UserPath:
					return "user " + r.Get("name").Str()
				case system.SSHKeyPath:
					return "an SSH key of " + userName(c, r.Get("user").Str())
				case system.GroupPath:
					return "group " + r.Get("name").Str()
				case system.SSHServicePath:
					return "the SSH service"
				}
				return "a root key"
			}
			singleton := path == system.SSHServicePath
			switch {
			case !singleton && hadIt && !hasIt:
				out = append(out, what(prev, was)+" is removed")
			case !singleton && !hadIt && hasIt:
				out = append(out, what(next, now)+" comes back")
			case !was.Equal(now):
				var f []string
				for _, n := range fieldsOf[path] {
					if was.Get(n) != now.Get(n) {
						f = append(f, n)
					}
				}
				if len(f) > 0 {
					out = append(out, what(next, now)+" changes: "+strings.Join(f, ", "))
				}
			}
		}
	}
	return out
}

// credentialWarning is W-USER-2 for a rollback that changes credentials, or nothing.
func credentialWarning(prev, next *schema.Config) []schema.Problem {
	ch := credentialChanges(prev, next)
	if len(ch) == 0 {
		return nil
	}
	more := ""
	if len(ch) > 8 {
		more, ch = fmt.Sprintf(" (and %d more)", len(ch)-8), ch[:8]
	}
	return []schema.Problem{{Severity: schema.SevWarning, Code: "W-USER-2", Rule: "credentials", Path: system.UserPath, Field: "password",
		Message: "this rollback changes who can log in: " + strings.Join(ch, "; ") + more + ". Acknowledge W-USER-2 to go on"}}
}

// keptUserFields are the user fields a rollback leaves as the running config has them (A-3159).
var keptUserFields = []string{"password", "must-change-password", "principals", "totp-required"}

// keepCredentials is A-3159: a rollback never changes an existing user's credentials. A user the
// target holds that the running config has too, by row id or, failing that, by name (a user removed and made
// again has a new row id), keeps what the running config has: the password with must-change-password, the SSH
// keys and the API tokens (a TOTP enrolment is kept apart from the config, by row id, and a rollback leaves it
// alone). A user matched by name keeps the running row's id, so what refers to it still does. A user the target
// brings back that the running config lacks gets the old row, and one it removes is removed. Root's keys and
// root-login stay as the running config has them. It returns the target with those rows put back, and one line
// for each user whose credentials were kept.
func keepCredentials(running, target *schema.Config) (*schema.Config, []string) {
	runName := map[string]schema.Row{}
	for _, u := range running.Rows(system.UserPath) {
		runName[u.Get("name").Str()] = u
	}
	type pair struct {
		name     string
		tid, rid string
	}
	var pairs []pair
	for _, u := range target.Rows(system.UserPath) {
		if r, found := running.Row(system.UserPath, u.ID); found {
			pairs = append(pairs, pair{u.Get("name").Str(), u.ID, r.ID})
		} else if r, found := runName[u.Get("name").Str()]; found {
			pairs = append(pairs, pair{u.Get("name").Str(), u.ID, r.ID})
		}
	}
	b := target.Edit()
	kept := map[string][]string{}
	toRunning := map[string]string{} // target user id -> running user id
	for _, p := range pairs {
		toRunning[p.tid] = p.rid
		tr, _ := target.Row(system.UserPath, p.tid)
		rr, _ := running.Row(system.UserPath, p.rid)
		if p.tid != p.rid {
			// A user made again: the running row stands in for the target's, under the running id.
			nr := schema.NewRow(p.rid, tr.Pos)
			for _, n := range tr.Names() {
				nr = nr.With(n, tr.Get(n))
			}
			b.Delete(system.UserPath, p.tid)
			for _, f := range keptUserFields {
				nr = nr.With(f, rr.Get(f))
			}
			b.Put(system.UserPath, nr)
			kept[p.name] = append(kept[p.name], "password")
			continue
		}
		// must-change-password belongs to the password it was set on (expire-password, set-password), so it
		// is kept with it: a rollback that brought the old flag back would let an expired password work.
		// principals and totp-required are kept too (A-3159): a rollback never changes how a user logs in.
		nu := tr
		for _, f := range keptUserFields {
			nu = nu.With(f, rr.Get(f))
		}
		if !nu.Equal(tr) {
			b.Put(system.UserPath, nu)
			if tr.Get("password") != rr.Get("password") || tr.Get("must-change-password") != rr.Get("must-change-password") {
				kept[p.name] = append(kept[p.name], "password")
			}
			if tr.Get("principals") != rr.Get("principals") {
				kept[p.name] = append(kept[p.name], "principals")
			}
			if tr.Get("totp-required") != rr.Get("totp-required") {
				kept[p.name] = append(kept[p.name], "totp-required")
			}
		}
	}
	nameOf := map[string]string{} // running user id -> name
	for _, p := range pairs {
		nameOf[p.rid] = p.name
	}
	for _, what := range []struct{ path, label string }{{system.SSHKeyPath, "SSH keys"}, {system.TokenPath, "API tokens"}} {
		changed := map[string]bool{}
		// What the target has for an existing user and the running config does not, or differently, goes.
		for _, r := range target.Rows(what.path) {
			rid, ok := toRunning[r.Get("user").Str()]
			if !ok {
				continue
			}
			if now, found := running.Row(what.path, r.ID); !found || !now.Equal(r) {
				b.Delete(what.path, r.ID)
				changed[rid] = true
			}
		}
		// And what the running config has comes back.
		for _, r := range running.Rows(what.path) {
			if _, ok := nameOf[r.Get("user").Str()]; !ok {
				continue
			}
			if was, found := target.Row(what.path, r.ID); !found || !was.Equal(r) {
				b.Put(what.path, r)
				changed[r.Get("user").Str()] = true
			}
		}
		for id := range changed {
			kept[nameOf[id]] = append(kept[nameOf[id]], what.label)
		}
	}
	// Root's keys and root-login (A-3159): a key removed because it was lost must not log in again.
	var root []string
	for _, r := range target.Rows(system.RootKeyPath) {
		if now, found := running.Row(system.RootKeyPath, r.ID); !found || !now.Equal(r) {
			b.Delete(system.RootKeyPath, r.ID)
			root = append(root, "root's SSH keys")
		}
	}
	for _, r := range running.Rows(system.RootKeyPath) {
		if was, found := target.Row(system.RootKeyPath, r.ID); !found || !was.Equal(r) {
			b.Put(system.RootKeyPath, r)
			root = append(root, "root's SSH keys")
		}
	}
	if tr, ok := target.Row(system.SSHServicePath, schema.SingletonID); ok {
		if rr, ok := running.Row(system.SSHServicePath, schema.SingletonID); ok && tr.Get("root-login") != rr.Get("root-login") {
			b.Put(system.SSHServicePath, tr.With("root-login", rr.Get("root-login")))
			root = append(root, "root-login")
		}
	}
	if len(kept) == 0 && len(root) == 0 {
		return target, nil
	}
	names := make([]string, 0, len(kept))
	for n := range kept {
		names = append(names, n)
	}
	sort.Strings(names)
	var lines []string
	for _, n := range names {
		sort.Strings(kept[n])
		lines = append(lines, strings.Join(kept[n], " and ")+" of "+n)
	}
	sort.Strings(root)
	seen := map[string]bool{}
	for _, r := range root {
		if !seen[r] {
			seen[r] = true
			lines = append(lines, r)
		}
	}
	return b.Done(), lines
}

// keptNotice says what a rollback left as it is (A-3159), or nothing.
func keptNotice(kept []string) []schema.Problem {
	if len(kept) == 0 {
		return nil
	}
	more := ""
	if len(kept) > 8 {
		more, kept = fmt.Sprintf(" (and %d more)", len(kept)-8), kept[:8]
	}
	return []schema.Problem{{Severity: schema.SevNotice, Code: "N-USER-1", Rule: "credentials-kept", Path: system.UserPath,
		Message: "a rollback leaves the credentials of users that still exist as they are now: kept " + strings.Join(kept, "; ") + more}}
}
