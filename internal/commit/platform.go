package commit

import (
	"context"
	"fmt"

	"flintwall.org/flintwall/internal/schema"
)

// reboot is /system/reboot's reboot and shutdown. Either, with a commit waiting for /confirm,
// reverts it at the next boot (A-18), which is right but has to be said first, so it's refused
// unless force says the operator knows.
func (e *Engine) reboot(ctx context.Context, a Actor, name string, args map[string]any) (map[string]any, error) {
	if name != "reboot" && name != "shutdown" {
		return nil, refuse(ErrNotFound, "E-ACTION", "action", "/system/reboot", "no action "+name)
	}
	if err := a.require(PermReboot, "/system/reboot"); err != nil {
		return nil, err
	}
	// As the declaration reads it: yes and true are both a yes.
	force := false
	if v, ok := args["force"]; ok {
		if nv, err := schema.Bool.Normalize(v); err == nil {
			force = nv.Bool()
		}
	}
	if c := e.ConfirmStatusNow(); c != nil && !force {
		return nil, refuse(ErrConflict, "E-REBOOT-1", "confirm-pending", "/system/reboot",
			fmt.Sprintf("commit %d of %s's waits for its confirmation, and a %s reverts it at the next boot: confirm the commit first, or say force=yes", c.Rev, c.User, name))
	}
	if f := e.rebootGuard.Load(); f != nil && *f != nil && !force {
		if why := (*f)(); why != "" {
			return nil, refuse(ErrConflict, "E-REBOOT-2", "update-trial", "/system/reboot", why)
		}
	}
	en := a.entry("system." + name)
	en.Path, en.Result = "/system/reboot", "success"
	if force {
		en.Detail = "force"
	}
	e.mustAudit(en)
	if e.opts.Power == nil {
		return nil, refuse(ErrConflict, "E-REBOOT-3", "unsupported", "/system/reboot", "this box has no way to "+name+" configured")
	}
	if err := e.opts.Power(ctx, name); err != nil {
		return nil, err
	}
	return map[string]any{"done": name + " started"}, nil
}

// ConsoleSessions lists who's logged in on a console, for /system/console's status.
func (e *Engine) ConsoleSessions() []string {
	var out []string
	for _, s := range e.sessionRows() {
		if s["via"] == "console" {
			out = append(out, fmt.Sprintf("%s since %s", s["user"], s["started"]))
		}
	}
	return out
}
