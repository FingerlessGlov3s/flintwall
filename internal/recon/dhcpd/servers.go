package dhcpd

import (
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// anyServer says a family has an enabled server in a config.
func anyServer(e *schema.Effective, family int) bool {
	path := dhcpsrv.ServerPath
	if family == 6 {
		path = dhcpsrv.Server6Path
	}
	return len(enabledRows(e.Rows(path))) > 0
}
