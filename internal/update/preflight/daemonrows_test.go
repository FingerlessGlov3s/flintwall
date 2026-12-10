package preflight

import "testing"

// A-2069: a daemon's row says what its check said: a daemon the config does not run is "not in use",
// not a pass on a config it never read; a check that printed nothing keeps the old wording; a failure
// is the check's own words with the code.
func TestDaemonRowsSayWhatTheCheckSaid(t *testing.T) {
	rows := DaemonRows([]DaemonCheck{
		{Name: "bird", OK: true, Output: "not in use"},
		{Name: "sshd", OK: true},
		{Name: "unbound", Output: "unbound-checkconf refuses the config: line 9: syntax error"},
	})
	if len(rows) != 3 {
		t.Fatalf("%d rows", len(rows))
	}
	if r := rows[0]; r.Name != "daemon bird" || r.Status != Pass || r.Value != "not in use" {
		t.Errorf("a daemon not in use: %+v", r)
	}
	if r := rows[1]; r.Status != Pass || r.Value != "accepts this box's migrated config" {
		t.Errorf("control, a pass with no words: %+v", r)
	}
	if r := rows[2]; r.Status != Fail || r.Code != "E-UPDATE-PREFLIGHT" || r.Value != "unbound-checkconf refuses the config: line 9: syntax error" {
		t.Errorf("a failure: %+v", r)
	}
}
