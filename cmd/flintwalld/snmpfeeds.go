package main

import (
	"context"
	"fmt"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/snmpd"
	"flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/services"
	"flintwall.org/flintwall/internal/schema/system"
)

// snmpFeeds are the statuses the core already has that SNMP's extend programs alarms, update-state,
// ntp-offset and ha-role serve: each is the value the object's own status gives, read as the system.
// A status that cannot be read says unreadable, and one that has no such value says nothing, which the
// program answers as none: a poller can tell a box that could not look from a box with nothing to say.
func snmpFeeds(ctx context.Context, e *commit.Engine) snmpd.Feeds {
	sys := commit.Actor{User: "root", Via: "system", Perms: commit.AllPerms()}
	field := func(path, name string) string {
		st, err := e.RowStatus(ctx, sys, path, "")
		if err != nil {
			return snmpd.FeedUnreadable
		}
		v, ok := st[name]
		if !ok || v == nil {
			return ""
		}
		return fmt.Sprint(v)
	}
	return snmpd.Feeds{
		Alarms: func() (raised, acknowledged int) {
			for _, a := range e.Alarms() {
				raised++
				if a.Ack != nil {
					acknowledged++
				}
			}
			return
		},
		Update:    func() string { return field(system.UpdatePath, "state") },
		NTPOffset: func() string { return field(services.NTPClientPath, "offset") },
		HARole:    func() string { return field(ha.StatusPath, "role") },
	}
}
