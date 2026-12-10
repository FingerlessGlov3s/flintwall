package addon

import (
	"encoding/json"
	"testing"
)

func TestMayPublishFollowsTheRole(t *testing.T) {
	item := func(role string) map[string]json.RawMessage {
		return map[string]json.RawMessage{"box": json.RawMessage(`{"role":"` + role + `","peer-role":"standby"}`)}
	}
	for role, want := range map[string]bool{"active": true, "disabled": true, "standby": false, "fault": false, "mixed": false, "": false, "other": false} {
		got, r := MayPublish(item(role))
		if got != want || r != role {
			t.Errorf("role %q: publish %v, role %q; want %v", role, got, r, want)
		}
	}
	// No state, or a box item that is not an object: unknown, so quiet.
	if p, _ := MayPublish(nil); p {
		t.Error("no state said to publish")
	}
	if p, _ := MayPublish(map[string]json.RawMessage{"box": json.RawMessage(`"active"`)}); p {
		t.Error("a malformed item said to publish")
	}
}
