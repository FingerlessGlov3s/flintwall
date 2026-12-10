package netdev

import "flintwall.org/flintwall/internal/schema"

// haEnabled reports an HA pair: only then does a route's ha-role hold it to a role.
func haEnabled(e *schema.Effective) bool {
	if e.Registry == nil || e.Registry.Object("/system/ha") == nil {
		return false
	}
	rows := e.Rows("/system/ha")
	return len(rows) > 0 && !rows[0].Get("disabled").Bool()
}
