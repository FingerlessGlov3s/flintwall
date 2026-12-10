package ha

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/ha/hatest"
	"flintwall.org/flintwall/internal/recon"
)

// speakFails is the actor whose speak-set write fails while err is set, as with the firewall's table not
// as wanted (an apply that failed, the failsafe table).
type speakFails struct {
	fakeActor
	err *error
}

func (a speakFails) VMACSpeak(ctx context.Context, names []string) error {
	if *a.err != nil {
		return *a.err
	}
	return a.fakeActor.VMACSpeak(ctx, names)
}

// A-3179: a speak-set write that fails leaves the master's virtual MAC quiet, which only a
// counter showed. It is an alarm while it lasts, and one log line for each new reason, not one a poll;
// the next write that works clears the alarm and says so. The control is the same polls with the
// write working: no alarm, no error line.
func TestVMACSpeakFailureIsAnAlarmOnce(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, t.TempDir())
	var logs bytes.Buffer
	var fail error
	w.s.o.Log = slog.New(slog.NewTextHandler(&logs, nil))
	w.s.o.Actor = speakFails{fakeActor{w.r}, &fail}
	e := hatest.Pair().Set(hatest.LAN4, hatest.M{"use-vmac": true}).Effective(t)
	w.commit(t, e)
	d, err := w.s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	alerted := func() int {
		n := 0
		for _, a := range w.s.Alerts(ctx, d) {
			if a.Kind == "ha-vmac-speak" {
				n++
				if !strings.Contains(a.Detail, "table missing") {
					t.Errorf("the alarm doesn't say why: %q", a.Detail)
				}
			}
		}
		return n
	}
	errLines := func() int { return strings.Count(logs.String(), "can't be set") }
	w.s.HandleLine(ctx, line(hatest.LAN4, "master"))
	if alerted() != 0 || errLines() != 0 {
		t.Fatalf("control: the write works: alarm %d, error lines %d\n%s", alerted(), errLines(), logs.String())
	}
	fail = errors.New("table missing")
	for i := 0; i < 10; i++ {
		w.now = w.now.Add(6 * time.Second)
		w.s.Poll(ctx)
	}
	if n := alerted(); n != 1 {
		t.Errorf("ten failed writes: %d alarms, want 1", n)
	}
	if n := errLines(); n != 1 {
		t.Errorf("ten failed writes: %d error lines, want 1:\n%s", n, logs.String())
	}
	fail = nil
	w.now = w.now.Add(6 * time.Second)
	w.s.Poll(ctx)
	if n := alerted(); n != 0 {
		t.Errorf("the write works again and the alarm is still there")
	}
	if !strings.Contains(logs.String(), "set again") {
		t.Errorf("the recovery isn't said:\n%s", logs.String())
	}
}

// A-3441: the alarm ends with its cause. A failing write is raised while a virtual-MAC instance
// is there; once the last one is removed there is nothing to write and nothing left to clear it, so the
// alarm goes with the instance. The control is the same failure while the instance is still configured.
func TestVMACSpeakAlarmEndsWithTheLastVirtualMAC(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, t.TempDir())
	var fail error
	w.s.o.Actor = speakFails{fakeActor{w.r}, &fail}
	e := hatest.Pair().Set(hatest.LAN4, hatest.M{"use-vmac": true}).Effective(t)
	w.commit(t, e)
	d, err := w.s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	raised := func(d recon.State) bool {
		for _, a := range w.s.Alerts(ctx, d) {
			if a.Kind == "ha-vmac-speak" {
				return true
			}
		}
		return false
	}
	w.s.HandleLine(ctx, line(hatest.LAN4, "master"))
	fail = errors.New("table missing")
	w.now = w.now.Add(6 * time.Second)
	w.s.Poll(ctx)
	if !raised(d) {
		t.Fatal("control: the failing write is not raised while the instance is there")
	}
	e2 := hatest.Pair().Effective(t)
	w.commit(t, e2)
	d2, err := w.s.Desired(e2)
	if err != nil {
		t.Fatal(err)
	}
	w.now = w.now.Add(6 * time.Second)
	w.s.Poll(ctx)
	if raised(d2) {
		t.Error("ha-vmac-speak is still raised with no virtual-MAC instance left")
	}
}
