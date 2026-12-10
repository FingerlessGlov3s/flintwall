package commit

import "testing"

// A subsystem's alarm now carries its source, so the kinds no longer need listing. The list
// that is left is for alarms saved before that, and must never name one the engine raises itself,
// which a subsystem pass would then clear.
func TestLegacySubsystemAlarmsAreNotTheEngines(t *testing.T) {
	for _, k := range []string{"audit-records", "commit-log", "reconcile", "integrity", "failsafe", "managed", "guard", "secrets", "audit"} {
		if legacySubsystemAlarm(k) {
			t.Errorf("the engine's own %q would be cleared by a subsystem pass", k)
		}
	}
	if !legacySubsystemAlarm("ha-sync-link-down") {
		t.Error("control: a subsystem's alarm saved before the flag is not recognised")
	}
}
