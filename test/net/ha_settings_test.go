package nettest

import (
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ha"
)

// HA's settings are read back by TestHASettingsReadBack in ha_linux_test.go, from keepalived's own
// parse of the generated file (keepalived --config-test, and the dump it writes with --dump-conf)
// and conntrackd's -s output, and each one's line is unit-tested in internal/ha. The role
// machine's settings are its unit tests', and what the two-box tests that exist read: T-HA-1's first
// half (TestHAFailoverKeepsFlows), the gate (TestHAGate), T-HA-7's first half (TestHAReplicates) and the
// role tests in ha_leftovers_linux_test.go. T-HA-4, T-HA-5 and T-HA-6 are built (ha_view, ha_standby and ha_split tests); T-HA-3 and T-HA-8
// have no lab test yet (they wait for /system/update), so nothing here claims them.
func init() {
	const why = "read back from keepalived's or conntrackd's own parse of the generated file by TestHASettingsReadBack, with each line unit-tested in internal/ha/keepalived and internal/ha/conntrackd"
	const machine = "a role machine or replicator setting: unit-tested in internal/ha/role and internal/recon/ha; the two-box tests that exist (TestHAFailoverKeepsFlows, TestHAGate, TestHAReplicates, TestHACoreRestartKeepsRole) read the roles it produces, split-brain-hold, split-brain-action and the witness are read by TestHASplitBrainAction and TestHASplitWitness, and hold-down and soak have no lab test"
	roleFields := map[string]bool{"config-role": true, "peer-certificate": true, "active-only": true, "takeover-gate": true, "failover-hold-down": true,
		"split-brain-hold": true, "split-brain-action": true, "witness": true, "clock-skew-warn": true, "soak-time": true,
		"track-check": true, "track-check-mode": true, "notify-event": true, "notify-log-level": true, "name": true, "comment": true, "disabled": true,
		"conntrack-sync": true, "config-sync": true, "config-port": true, "commit-queue-depth": true, "runtime-state-sync": true,
		"runtime-delete-ack-timeout": true, "runtime-rate": true}
	for _, o := range ha.Objects() {
		for _, f := range o.Fields {
			if roleFields[f.Name] {
				systemNotRead[o.Path+" "+f.Name] = machine
			} else {
				systemNotRead[o.Path+" "+f.Name] = why
			}
		}
		if o.Kind != schema.Singleton {
			systemNotRead[o.Path+" comment"] = "a note in config, which nothing outside it holds"
			systemNotRead[o.Path+" disabled"] = "a disabled instance isn't written, unit-tested in internal/ha/keepalived"
		}
	}
}
