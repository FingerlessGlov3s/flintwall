package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

// The login summary lists the alarms that count. The control is the unacknowledged one, which is
// listed in the same document; an alarm whose source could not be read says since when, and one that
// was read does not.
func TestLoginSummaryLeavesOutAcknowledgedAlarms(t *testing.T) {
	var doc alarmDoc
	body := `{"alarms":[
	 {"kind":"ntp-no-source","detail":"nothing answers","time":"2026-01-02T03:04:05Z"},
	 {"kind":"disk-temperature:S1","detail":"63 C","ack":{"user":"alice"}},
	 {"kind":"disk-pool:zroot","detail":"zroot is DEGRADED","not-read-since":"2026-01-02T03:05:05Z"},
	 {"kind":"dns-down","detail":"x","not-read-since":"0001-01-01T00:00:00Z"}]}`
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(alarmLines(doc), "\n")
	for _, want := range []string{"ALARM ntp-no-source: nothing answers", "ALARM disk-pool:zroot: zroot is DEGRADED (not read since 2026-01-02T03:05:05Z)", "ALARM dns-down: x\n", "1 acknowledged alarm(s) not shown"} {
		if !strings.Contains(got+"\n", want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "disk-temperature") {
		t.Errorf("an acknowledged alarm was listed:\n%s", got)
	}
	if lines := alarmLines(alarmDoc{}); len(lines) != 0 {
		t.Errorf("no alarms: %v", lines)
	}
}
