//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestTriggerWatchesAnAddonsState: a trigger's condition on an installed addon's state commits and
// reads the state the supervisor says. The addon runs, so the condition naming running reads true and the one
// naming failed reads false (the control: the reading is the addon's, not a constant); a condition on a field of
// the addon that is not watchable is still refused E-TRIG-WATCH.
func TestTriggerWatchesAnAddonsState(t *testing.T) {
	l := newADLab(t)
	k := newADKey(t)
	l.trust("lab:" + k.Public().String())
	code, out := l.install(l.packAddon("ddns.fwa", "ddns", "lab", "0.1.0", k), nil)
	if code != 200 || out["installed"] != true {
		t.Fatalf("install: %d %v\n%s", code, out, l.b.Log())
	}
	l.restart()
	x := l.b.Begin()
	x.Add("/system/addon", obj{"name": "ddns", "disabled": false})
	x.Commit()
	eventually(t, 60*time.Second, "the addon runs", func() bool { return fmt.Sprint(l.b.Status("/system/addon", "ddns")["state"]) == "running" })

	x = l.b.Begin()
	ids := map[string]string{}
	for _, want := range []string{"running", "failed"} {
		tid := x.Add("/system/trigger", obj{"name": "addon-" + want, "boot-grace": "0s", "activate-after": "0s", "clear-after": "0s"})
		x.Add("/system/trigger/condition", obj{"trigger": tid, "object": "/system/addon/ddns", "state": want})
		x.Add("/system/trigger/action", obj{"trigger": tid, "when": "on-activate", "type": "log"})
		ids[want] = tid
	}
	x.Commit()
	if reading, isTrue := triggerTest(t, l.b, ids["running"]); reading != "running" || !isTrue {
		t.Errorf("the condition naming running reads %q, true=%v", reading, isTrue)
	}
	if reading, isTrue := triggerTest(t, l.b, ids["failed"]); reading != "running" || isTrue {
		t.Errorf("control: the condition naming failed reads %q, true=%v", reading, isTrue)
	}

	x = l.b.Begin()
	tid := x.Add("/system/trigger", obj{"name": "addon-signer", "boot-grace": "0s", "activate-after": "0s", "clear-after": "0s"})
	x.Add("/system/trigger/condition", obj{"trigger": tid, "object": "/system/addon/ddns", "field": "signer", "state": "x"})
	x.Add("/system/trigger/action", obj{"trigger": tid, "when": "on-activate", "type": "log"})
	if r := x.commitAcked(); r.Status == "applied" || !strings.Contains(r.raw, "E-TRIG-WATCH") {
		t.Errorf("a condition on a field that is not watchable: %s", r.raw)
	}
}
