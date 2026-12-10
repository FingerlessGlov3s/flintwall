package commit_test

import (
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// A web session's idle and lifetime limits run on the elapsed clock, so a wall clock stepped back
// an hour or forward a day neither keeps an idle session nor ends a busy one. Each step is beside the
// control: with no step the session ends at the same elapsed time.
func TestWebSessionClockStep(t *testing.T) {
	for _, step := range []time.Duration{-time.Hour, 24 * time.Hour, 0} {
		w := newWebBox(t)
		w.setWeb(system.WebServicePath, testbox.F{"session-lifetime": "30m"})
		live := func(tok string) bool { _, ok := w.Engine.WebSessionByToken(tok); return ok }
		tick := func() { w.Engine.Tick(t.Context()) }
		a, _ := w.login("alice", w.pw, "192.0.2.10")
		b, _ := w.login("alice", w.pw, "2001:db8:1::5")
		vb, _ := w.Engine.WebSessionByToken(b.Token)
		// Eight minutes of work, then the clock steps.
		w.Clock.Advance(8 * time.Minute)
		w.Engine.Touch(vb.ID)
		w.Clock.Step(step)
		tick()
		if !live(a.Token) || !live(b.Token) {
			t.Fatalf("step %v: a session ended before its limit (a %v, b %v)", step, live(a.Token), live(b.Token))
		}
		// Three more minutes: a's idle limit (10 minutes) has passed on the elapsed clock, b's has not.
		w.Clock.Advance(3 * time.Minute)
		tick()
		if live(a.Token) {
			t.Errorf("step %v: an idle session was kept", step)
		}
		if !live(b.Token) {
			t.Errorf("step %v: a session in use was ended", step)
		}
		// b is kept busy to its lifetime: 30 minutes of elapsed time since login, whatever the wall clock says.
		for i := 0; i < 3; i++ {
			w.Clock.Advance(5 * time.Minute)
			w.Engine.Touch(vb.ID)
			tick()
		}
		if !live(b.Token) {
			t.Fatalf("step %v: the lifetime ended early (26m elapsed)", step)
		}
		w.Clock.Advance(5 * time.Minute)
		w.Engine.Touch(vb.ID)
		tick()
		if live(b.Token) {
			t.Errorf("step %v: the lifetime did not end the session at 30m elapsed", step)
		}
	}
}
