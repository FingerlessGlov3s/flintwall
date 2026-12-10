package commit

import (
	"fmt"
	"sync"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// A personal object's row is each user's own, such as /system/user/preferences: not config, so
// it's kept per user in the state directory, outside the commit model, and a write takes effect
// at once. It's in no candidate, export or history, and the audit log has each change.

const preferencesFile = "preferences.json"

var prefMu sync.Mutex

// Personal returns a user's row of a personal object, with only what they've set.
func (e *Engine) Personal(a Actor, path string) (schema.Row, error) {
	o, err := e.personalObject(a, path, PermRead)
	if err != nil {
		return schema.Row{}, err
	}
	if o.Unaudited {
		return e.personalUnaudited(a, o)
	}
	all, err := e.loadPersonal()
	if err != nil {
		return schema.Row{}, err
	}
	return personalRow(o, all[o.Path][a.User]), nil
}

// SetPersonal writes fields of a user's own row, at once. A nil value goes back to the default.
func (e *Engine) SetPersonal(a Actor, path string, fields map[string]any) (schema.Row, error) {
	o, err := e.personalObject(a, path, PermRead)
	if err != nil {
		return schema.Row{}, err
	}
	if a.User == "" {
		return schema.Row{}, refuse(ErrForbidden, "E-PERM", "personal", path, "preferences belong to a user, and this request has none")
	}
	write := e.writePersonal
	if o.Unaudited {
		write = e.writeUnaudited
	}
	if err := write(a, o, path, fields); err != nil {
		return schema.Row{}, err
	}
	return e.Personal(a, path)
}

func (e *Engine) writePersonal(a Actor, o *schema.Object, path string, fields map[string]any) error {
	prefMu.Lock()
	defer prefMu.Unlock()
	all, err := e.loadPersonal()
	if err != nil {
		return err
	}
	mine, err := mergePersonal(o, path, all[o.Path][a.User], fields)
	if err != nil {
		return err
	}
	if all[o.Path] == nil {
		all[o.Path] = map[string]map[string]any{}
	}
	all[o.Path][a.User] = mine
	if err := e.stateDir.Save(preferencesFile, all); err != nil {
		return err
	}
	en := a.entry("personal.set")
	en.Path, en.Result, en.Detail = path, "success", fmt.Sprintf("%d fields", len(fields))
	e.mustAudit(en)
	return nil
}

// mergePersonal is a user's stored fields with the written ones applied: a nil value goes back to the
// default, and a field the object does not have, or a value its type refuses, is a problem.
func mergePersonal(o *schema.Object, path string, cur, fields map[string]any) (map[string]any, error) {
	mine := map[string]any{}
	for k, v := range cur {
		mine[k] = v
	}
	var problems []schema.Problem
	for name, raw := range fields {
		f := o.Field(name)
		if f == nil || name == "id" {
			problems = append(problems, schema.Problem{Severity: schema.SevError, Code: "E-FIELD", Rule: "unknown", Path: path, Field: name, Message: "no such field"})
			continue
		}
		if raw == nil {
			delete(mine, name)
			continue
		}
		v, err := f.Type.Normalize(raw)
		if err != nil {
			problems = append(problems, schema.Problem{Severity: schema.SevError, Code: "E-TYPE", Rule: "type", Path: path, Field: name, Message: err.Error()})
			continue
		}
		mine[name] = v
	}
	if len(problems) > 0 {
		return nil, &Error{Kind: ErrInvalid, Problems: problems}
	}
	return mine, nil
}

func personalRefused(path string) error {
	return refuse(ErrInvalid, "E-PERSONAL", "personal", path, "is your own, not config: a write takes effect at once, with no candidate")
}

func (e *Engine) personalObject(a Actor, path string, p Perm) (*schema.Object, error) {
	o, err := e.object(path)
	if err != nil {
		return nil, err
	}
	// A personal object is a person's: an addon writes managed state only, and each personal write
	// is an audit entry.
	if a.Owner != "" {
		return nil, refuse(ErrForbidden, "E-PERM", "personal", path, "is a person's own, not an addon's")
	}
	if !o.Personal {
		return nil, refuse(ErrInvalid, "E-PATH", "personal", path, "isn't personal: it's config, staged in a candidate")
	}
	return o, a.require(p, path)
}

func (e *Engine) loadPersonal() (map[string]map[string]map[string]any, error) {
	all := map[string]map[string]map[string]any{}
	if _, err := e.stateDir.Load(preferencesFile, &all); err != nil {
		return nil, err
	}
	return all, nil
}

// personalAction carries out a personal object's actions: clear-history is the CLI's own file,
// which it clears itself, so here it's only recorded.
func (e *Engine) personalAction(a Actor, path, name string) (map[string]any, error) {
	if a.Owner != "" {
		return nil, refuse(ErrForbidden, "E-PERM", "personal", path, "is a person's own, not an addon's")
	}
	if err := a.require(PermRead, path); err != nil {
		return nil, err
	}
	if path == system.PreferencesPath && name == "clear-history" {
		en := a.entry("personal.clear-history")
		en.Path, en.Result = path, "success"
		e.mustAudit(en)
		return map[string]any{"done": "history cleared"}, nil
	}
	return nil, refuse(ErrNotFound, "E-ACTION", "action", path, "no action "+name)
}

// dropRemovedUsersPersonal drops the personal rows of the users a commit removed, so a new user
// of the same name does not inherit their preferences, as pruneTOTP does for enrolments (T-BACKUP-1
// found the preferences stayed), and moves those of a user it renamed to the new name, as the web UI
// state and the second factor follow a row (A-3967). Users are matched by row id: a name
// that is in the new config on another row is not the same user. It looks at the edge, the users in
// the config that was running and not in the new one, so the local root and other actors that are in no
// config are never touched. A rollback that brings the user back brings them back with defaults; a
// preference isn't worth keeping for that, unlike an enrolment, which the hourly pass keeps for as long
// as it keeps it.
func (e *Engine) dropRemovedUsersPersonal(prev, next *schema.Config) {
	if prev == nil || next == nil {
		return
	}
	now := map[string]string{}
	for _, r := range next.Rows(system.UserPath) {
		now[r.ID] = r.Get("name").Str()
	}
	var gone []string
	moves := map[string]string{} // old name to new name
	for _, r := range prev.Rows(system.UserPath) {
		old := r.Get("name").Str()
		if old == "" {
			continue
		}
		switch nw, still := now[r.ID]; {
		case !still:
			gone = append(gone, old)
		case nw != old && nw != "":
			moves[old] = nw
		}
	}
	if len(gone) == 0 && len(moves) == 0 {
		return
	}
	prefMu.Lock()
	defer prefMu.Unlock()
	all, err := e.loadPersonal()
	if err != nil {
		e.log.Error("reading the users' preferences to drop a removed user's", "error", err)
		return
	}
	changed := false
	for path, byUser := range all {
		// The rows a rename takes are lifted out first, so two users that swap names do not overwrite each
		// other, and then put down under their new names.
		lifted := map[string]map[string]any{}
		for old, nw := range moves {
			if row, ok := byUser[old]; ok {
				lifted[nw] = row
				delete(byUser, old)
				changed = true
			}
		}
		for _, u := range gone {
			if _, ok := byUser[u]; ok {
				delete(byUser, u)
				changed = true
				e.mustAudit(store.AuditEntry{Event: "preferences.removed", User: "system", Via: "system", Result: "success", Path: path, Detail: u + " was removed"})
			}
		}
		for nw, row := range lifted {
			byUser[nw] = row
			e.mustAudit(store.AuditEntry{Event: "preferences.moved", User: "system", Via: "system", Result: "success", Path: path, Detail: "followed a rename to " + nw})
		}
		if len(byUser) == 0 {
			delete(all, path)
		}
	}
	if changed {
		if err := e.stateDir.Save(preferencesFile, all); err != nil {
			e.log.Error("saving the users' preferences", "error", err)
		}
	}
}
