package commit

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"sync"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// The web UI's own state (A-3479): one file a user in ui-state/ of the state directory, named by the
// user's row id so a rename keeps it and a new user of an old name starts empty, written whole and
// atomically under a lock for that user alone. A write is no audit entry: the UI saves as the user works,
// and two hundred saves would drown the log. Preferences, which a user sets on purpose, stay in
// preferences.json, audited.

// uiStateMax is the most one user's state may hold.
const uiStateMax = 1 << 20

var uiLocks sync.Map // file name -> *sync.Mutex

func uiLock(name string) *sync.Mutex {
	m, _ := uiLocks.LoadOrStore(name, &sync.Mutex{})
	return m.(*sync.Mutex)
}

func (e *Engine) uiDir() (*store.Dir, error) {
	e.uiMu.Lock()
	defer e.uiMu.Unlock()
	if e.uiState == nil {
		d, err := store.OpenDir(filepath.Join(e.stateDir.Path(), "ui-state"))
		if err != nil {
			return nil, err
		}
		e.uiState = d
	}
	return e.uiState, nil
}

// uiFileFor is the file of a user's state: the user's row id, or for an actor with no row in the config
// (the local root) the hex of its name, which no row id can equal.
func (e *Engine) uiFileFor(user string, cfg *schema.Config) string {
	if cfg != nil {
		for _, r := range cfg.Rows(system.UserPath) {
			if r.Get("name").Str() == user {
				return r.ID + ".json"
			}
		}
	}
	return "name-" + hex.EncodeToString([]byte(user)) + ".json"
}

// personalUnaudited reads a user's row of an unaudited personal object.
func (e *Engine) personalUnaudited(a Actor, o *schema.Object) (schema.Row, error) {
	d, err := e.uiDir()
	if err != nil {
		return schema.Row{}, err
	}
	name := e.uiFileFor(a.User, e.runningConfig())
	mu := uiLock(name)
	mu.Lock()
	defer mu.Unlock()
	mine := map[string]any{}
	if _, err := d.Load(name, &mine); err != nil {
		return schema.Row{}, err
	}
	return personalRow(o, mine), nil
}

// personalRow is a row of the values a user has set.
func personalRow(o *schema.Object, mine map[string]any) schema.Row {
	row := schema.NewRow(schema.SingletonID, "")
	for name, raw := range mine {
		// JSON gives numbers back as floats, and the types take them as numbers.
		if n, ok := raw.(float64); ok {
			raw = json.Number(strconv.FormatFloat(n, 'f', -1, 64))
		}
		if f := o.Field(name); f != nil {
			if v, err := f.Type.Normalize(raw); err == nil {
				row = row.With(name, v)
			}
		}
	}
	return row
}

// writeUnaudited writes fields of a user's own row of an unaudited personal object.
func (e *Engine) writeUnaudited(a Actor, o *schema.Object, path string, fields map[string]any) error {
	d, err := e.uiDir()
	if err != nil {
		return err
	}
	name := e.uiFileFor(a.User, e.runningConfig())
	mu := uiLock(name)
	mu.Lock()
	defer mu.Unlock()
	cur := map[string]any{}
	if _, err := d.Load(name, &cur); err != nil {
		return err
	}
	mine, err := mergePersonal(o, path, cur, fields)
	if err != nil {
		return err
	}
	if b, _ := json.Marshal(mine); len(b) > uiStateMax {
		return refuse(ErrInvalid, "E-UISTATE-1", "size", path, fmt.Sprintf("the web UI state would be %d bytes: it holds at most %d", len(b), uiStateMax))
	}
	return d.Save(name, mine)
}

// dropUIState removes the state of the users a commit removed, by row id: a rename is not a removal.
func (e *Engine) dropUIState(prev, next *schema.Config) {
	if prev == nil || next == nil {
		return
	}
	now := map[string]bool{}
	for _, r := range next.Rows(system.UserPath) {
		now[r.ID] = true
	}
	d, err := e.uiDir()
	if err != nil {
		e.log.Error("opening the web UI state to drop a removed user's", "error", err)
		return
	}
	for _, r := range prev.Rows(system.UserPath) {
		if now[r.ID] {
			continue
		}
		mu := uiLock(r.ID + ".json")
		mu.Lock()
		if err := d.Remove(r.ID + ".json"); err != nil {
			e.log.Error("removing a removed user's web UI state", "error", err)
		}
		mu.Unlock()
	}
}

// moveMenuState moves the menu state a user kept in their preferences, before it had an object of its
// own, to the web UI state, once: a user with a stored menu-state gets it in their state file (unless
// that already has one) and loses it from preferences, with one audit line each.
func (e *Engine) moveMenuState() {
	prefMu.Lock()
	defer prefMu.Unlock()
	all, err := e.loadPersonal()
	if err != nil {
		e.log.Error("reading the users' preferences to move the menu state", "error", err)
		return
	}
	d, err := e.uiDir()
	if err != nil {
		e.log.Error("opening the web UI state", "error", err)
		return
	}
	uo := e.reg.Object(system.UIStatePath)
	cfg := e.runningConfig()
	moved := false
	for _, users := range all {
		for user, fields := range users {
			ms, ok := fields["menu-state"]
			if !ok {
				continue
			}
			// The preferences lose it only once the state file holds it, or already holds one of its own
			// (A-4078): a file that cannot be read or written leaves it where it was, said, and
			// the next start tries again.
			detail := "the menu state of " + user + " moved to the web UI state"
			if uo == nil {
				continue
			}
			name := e.uiFileFor(user, cfg)
			mu := uiLock(name)
			mu.Lock()
			cur := map[string]any{}
			_, err := d.Load(name, &cur)
			if err == nil {
				if _, has := cur["menu-state"]; has {
					detail = "the menu state of " + user + " was dropped from the preferences: the web UI state has its own"
				} else {
					cur["menu-state"] = ms
					err = d.Save(name, cur)
				}
			}
			mu.Unlock()
			if err != nil {
				e.log.Error("moving a user's menu state to the web UI state", "user", user, "error", err)
				e.mustAudit(store.AuditEntry{Event: "preferences.moved", User: "system", Via: "system", Result: "failed", Path: system.PreferencesPath,
					Detail: "the menu state of " + user + " stays in the preferences: " + err.Error()})
				continue
			}
			delete(fields, "menu-state")
			moved = true
			e.mustAudit(store.AuditEntry{Event: "preferences.moved", User: "system", Via: "system", Result: "success", Path: system.PreferencesPath,
				Detail: detail})
		}
	}
	if moved {
		if err := e.stateDir.Save(preferencesFile, all); err != nil {
			e.log.Error("saving the users' preferences", "error", err)
		}
	}
}
