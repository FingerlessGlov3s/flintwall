package container

import "flintwall.org/flintwall/internal/schema"

// Lint holds the container rule that needs the running config: a pool-dataset the box now refuses (A-3367).
// A value that is being set is an error, E-CT-78. A value the box already stands on and that this commit
// leaves alone is a warning, W-CT-71 (and an alarm), so the config is not shut out of every commit by a
// value an older version accepted; the move to an allowed place is the way out, and the purge stays refused
// (A-3969). It is checked whether or not the component is on, as the purge reads the value with it off.
func Lint(c *schema.LintCheck) {
	now := poolOf(c.Config)
	if now == "" {
		return
	}
	why := PoolProblem(now)
	if why == "" {
		return
	}
	msg := "pool-dataset " + now + " " + why
	if c.Previous != nil && poolOf(c.Previous) == now {
		c.Warn(schema.Problem{Code: "W-CT-71", Path: SettingsPath, ID: schema.SingletonID, Field: "pool-dataset", Rule: "pool-unsafe-standing",
			Message: msg + ": it was accepted before and stands, but nothing can be destroyed there by the box's purge; set pool-dataset to an allowed place, with no images or containers left on this one"})
		return
	}
	c.Error(schema.Problem{Code: "E-CT-78", Path: SettingsPath, ID: schema.SingletonID, Field: "pool-dataset", Rule: "pool-unsafe", Message: msg})
}

func poolOf(c *schema.Config) string {
	r, ok := c.Row(SettingsPath, schema.SingletonID)
	if !ok {
		return ""
	}
	return r.Get("pool-dataset").Str()
}
