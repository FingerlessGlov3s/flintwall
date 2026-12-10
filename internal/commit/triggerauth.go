package commit

import (
	"fmt"

	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/system"
)

// triggerKillPath is the object a kill-connections action acts on.
const triggerKillPath = "/firewall/connection"

// triggerTiming are a trigger row's fields that decide when its actions act (A-3935).
var triggerTiming = []string{"disabled", "match", "activate-after", "clear-after", "boot-grace", "fire-at-boot", "max-changes-per-hour"}

// actsOnRow is whether an action row holds or kills: what acts on a row its author named.
func actsOnRow(r schema.Row) bool {
	typ := r.Get("type").Str()
	return typ == "enable" || typ == "disable" || typ == "kill-connections"
}

// triggerProblems is the check at commit for a trigger's actions (A-3484). An enable or
// disable action holds a field of another row, and kill-connections ends connections, both as the
// trigger's own actor, so whoever decides what such an action does, or when, needs what a direct write needs:
// write on the target's path for a hold, and commit with write on the connection path for a kill. That is the
// author of a new or changed action row (its type, what it names, its trigger and when), and since A-3935
// whoever changes the trigger that runs it (disabled, match, the timing) or that trigger's
// conditions: otherwise write on /system/trigger would be worth every row any trigger holds, by moving an
// administrator's action to a trigger of one's own or making its trigger true now. Only changed rows are asked,
// so another user's unrelated commit is not blamed for a row that was there. The box's own commits and a
// replica's (checked on the primary) are not the author's to answer for, and a rollback returns to rows an
// earlier commit passed.
func (e *Engine) triggerProblems(prev, next *schema.Config, a Actor) []schema.Problem {
	if a.Via == "system" || a.Source == schemaha.ReplicaSource {
		return nil
	}
	// The triggers whose timing or conditions this commit changes.
	moved := map[string]string{} // trigger id -> what changed
	for _, t := range next.Rows(system.TriggerPath) {
		old, ok := prev.Row(system.TriggerPath, t.ID)
		if !ok {
			continue // a new trigger's actions are new rows, asked below
		}
		for _, f := range triggerTiming {
			if old.Get(f) != t.Get(f) {
				moved[t.ID] = "its trigger's " + f
				break
			}
		}
	}
	conds := func(c *schema.Config) map[string]schema.Row {
		m := map[string]schema.Row{}
		for _, r := range c.Rows(system.TriggerConditionPath) {
			m[r.ID] = r
		}
		return m
	}
	was, is := conds(prev), conds(next)
	for id, r := range is {
		if o, ok := was[id]; !ok || !o.Equal(r) {
			moved[r.Get("trigger").Str()] = "its trigger's conditions"
			if ok {
				moved[o.Get("trigger").Str()] = "its trigger's conditions"
			}
		}
	}
	for id, o := range was {
		if _, ok := is[id]; !ok {
			moved[o.Get("trigger").Str()] = "its trigger's conditions"
		}
	}
	var out []schema.Problem
	for _, r := range next.Rows(system.TriggerActionPath) {
		if !actsOnRow(r) {
			continue
		}
		why := ""
		if old, ok := prev.Row(system.TriggerActionPath, r.ID); !ok || !sameAction(old, r) {
			why = "the action"
		} else if m := moved[r.Get("trigger").Str()]; m != "" {
			why = m
		}
		if why == "" {
			continue
		}
		if target, err := actionTargetAllowed(a, r); err != nil {
			out = append(out, schema.Problem{Severity: schema.SevError, Code: "E-PERM", Rule: "trigger-action", Path: system.TriggerActionPath, ID: r.ID, Field: "type",
				Message: fmt.Sprintf("a %s action acts on %s, and user %q may not write there, so may not change %s: %v", r.Get("type").Str(), target, a.User, why, err)})
		}
	}
	return out
}

// actionTargetAllowed says whether a may do what a hold or kill action does directly, and names the target.
func actionTargetAllowed(a Actor, r schema.Row) (string, error) {
	if r.Get("type").Str() == "kill-connections" {
		if err := a.require(PermCommit, triggerKillPath); err != nil {
			return triggerKillPath, err
		}
		return triggerKillPath, a.requirePath(PermWrite, triggerKillPath)
	}
	path, _ := system.SplitObject(r.Get("object").Str())
	return path, a.requirePath(PermWrite, path)
}

// fireAllowed is fire on a trigger's action (A-3935): running a kill or a hold by hand needs what doing it
// directly needs. Other one-shot actions need only what fire declares.
func (e *Engine) fireAllowed(a Actor, args map[string]any) error {
	if a.Via == "system" {
		return nil
	}
	id, _ := args["action"].(string)
	_, cfg := e.Running()
	r, ok := cfg.Row(system.TriggerActionPath, id)
	if !ok || !actsOnRow(r) {
		return nil // the trigger subsystem says what is wrong with it
	}
	if target, err := actionTargetAllowed(a, r); err != nil {
		return refuse(ErrForbidden, "E-PERM", "trigger-action", system.TriggerPath,
			fmt.Sprintf("firing a %s action acts on %s, and user %q may not write there: %v", r.Get("type").Str(), target, a.User, err))
	}
	return nil
}

// sameAction says whether an action row's effect is what it was: its type, what it names, its trigger and when
// it runs.
func sameAction(a, b schema.Row) bool {
	for _, f := range []string{"type", "object", "connection-match", "trigger", "when"} {
		if a.Get(f) != b.Get(f) {
			return false
		}
	}
	return true
}
