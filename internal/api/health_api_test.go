package api_test

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// The alarms over the API: listed with their severity and counts, acknowledged by a user who may
// write, refused for one who may only read (the control is the one who may), and counted apart once
// acknowledged. The source is a header here and a socket's peer on the box.
func TestHealthOverTheAPI(t *testing.T) {
	b := newBoxWith(t, testbox.With{Objects: []*schema.Object{&system.Health, &system.HealthHistory, &system.HealthSettings}})
	b.Engine.RaiseAlarm("ntp-no-source", "no source answers")
	rows := b.call("GET", "/rest/system/health", nil, nil).json(t)["rows"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["severity"] != "warning" || rows[0].(map[string]any)["id"] != "ntp-no-source" {
		t.Fatalf("rows: %v", rows)
	}
	al := b.call("GET", "/rest/alarm", nil, nil).json(t)
	if c := al["counts"].(map[string]any); c["warning"] != float64(1) || c["highest"] != "warning" {
		t.Errorf("counts: %v", al)
	}
	r := b.call("POST", "/rest/system/health/action/acknowledge", map[string]any{"id": "ntp-no-source", "comment": "known"}, nil)
	if r.status != 200 {
		t.Fatalf("acknowledge: %d %s", r.status, r.body)
	}
	if c := b.call("GET", "/rest/alarm", nil, nil).json(t)["counts"].(map[string]any); c["warning"] != float64(0) || c["acknowledged"] != float64(1) {
		t.Errorf("counts after: %v", c)
	}
	if st := b.call("GET", "/rest/system/health/settings/status", nil, nil).json(t); st["count-warning"] != float64(0) || st["acknowledged"] != float64(1) {
		t.Errorf("status: %v", st)
	}
	if h := b.call("GET", "/rest/system/health/history?kind=ntp-no-source", nil, nil).json(t)["rows"].([]any); len(h) != 2 {
		t.Errorf("history: %v", h)
	}
	if r := b.call("POST", "/rest/system/health/action/acknowledge", map[string]any{"id": "nothing-raised"}, nil); r.status != 404 {
		t.Errorf("an alarm that isn't raised: %d %s", r.status, r.body)
	}
	// A group that may not write the path is refused (the allow rule is the header's).
	if r := b.call("POST", "/rest/system/health/action/unacknowledge", map[string]any{"id": "ntp-no-source"}, hdr{"X-Test-Deny-Path": "/system/health"}); r.status != 403 {
		t.Errorf("a user denied the path: %d %s", r.status, r.body)
	}
	if c := b.call("GET", "/rest/alarm", nil, nil).json(t)["counts"].(map[string]any); c["acknowledged"] != float64(1) {
		t.Errorf("the refused unacknowledge changed it: %v", c)
	}
	if r := b.call("POST", "/rest/system/health/action/unacknowledge", map[string]any{"id": "ntp-no-source"}, nil); r.status != 200 {
		t.Errorf("control: %d %s", r.status, r.body)
	}
}
