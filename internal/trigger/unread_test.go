package trigger

import (
	"testing"
	"time"
)

// A-4033: a watched value that could not be read, did not fit its type or is not known holds the
// condition at the answer it had, and says why. Absent (a row that is not there) is still a reading: the
// control is the last step, where a row that went away counts as absent and the trigger acts on it.
// T-STATUS-4.
func TestAnUnreadValueHoldsTheTriggersState(t *testing.T) {
	ev := New(t0)
	tr := Trigger{Name: "rpki", MaxChangesPerHour: 20,
		Conditions: []Condition{{ID: "c", Object: "/routing/rpki/cache", State: "!up"}}}
	w := world{"c": {Value: "up"}}
	ev.Step(tr, w.read, t0)
	if ev.Status("rpki", t0).State != Clear {
		t.Fatalf("up with !up: %v", ev.Status("rpki", t0).State)
	}
	// The value cannot be read: the condition stays false, and the trigger does not activate on "unknown".
	w["c"] = Reading{Unread: "the value is not known"}
	if ch := ev.Step(tr, w.read, t0.Add(10*time.Second)); len(ch) != 0 || ev.IsActive("rpki") {
		t.Fatalf("an unread value moved the trigger: %+v", ch)
	}
	st := ev.Status("rpki", t0.Add(10*time.Second))
	if len(st.Unread) != 1 || st.Unread[0] != "c: the value is not known" {
		t.Errorf("status does not say why: %v", st.Unread)
	}
	// It goes down for real: activates.
	w["c"] = Reading{Value: "down"}
	if ch := ev.Step(tr, w.read, t0.Add(20*time.Second)); len(ch) != 1 || ch[0].To != Active {
		t.Fatalf("down: %+v", ch)
	}
	if len(ev.Status("rpki", t0.Add(20*time.Second)).Unread) != 0 {
		t.Error("a value that was read still says unread")
	}
	// Active, then unread: it stays active, and does not clear for being unread.
	w["c"] = Reading{Unread: "the status could not be read"}
	if ch := ev.Step(tr, w.read, t0.Add(30*time.Second+time.Hour)); len(ch) != 0 || !ev.IsActive("rpki") {
		t.Fatalf("an unread value cleared an active trigger: %+v", ch)
	}
	// Absent is a reading of its own: a trigger on "absent" is true for a row that is gone and not for one that
	// could not be read.
	ev2 := New(t0)
	gone := Trigger{Name: "gone", MaxChangesPerHour: 20, Conditions: []Condition{{ID: "g", Object: "/interface/pppoe-client/wan0", State: "absent"}}}
	w2 := world{"g": {Value: "up"}}
	ev2.Step(gone, w2.read, t0)
	w2["g"] = Reading{Unread: "the status could not be read"}
	if ch := ev2.Step(gone, w2.read, t0.Add(time.Minute)); len(ch) != 0 || ev2.IsActive("gone") {
		t.Fatalf("an unread value was taken for a row that is gone: %+v", ch)
	}
	w2["g"] = Reading{Absent: true}
	if ch := ev2.Step(gone, w2.read, t0.Add(2*time.Minute)); len(ch) != 1 || ch[0].To != Active {
		t.Fatalf("a row that is gone: %+v", ch)
	}
}
