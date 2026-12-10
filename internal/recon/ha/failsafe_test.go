package ha

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/ha/hatest"
	"flintwall.org/flintwall/internal/recon"
)

var (
	_ recon.Failsafer      = (*Subsystem)(nil)
	_ recon.FailsafeLeaver = (*Subsystem)(nil)
)

// A-3948, A-4061: in the failsafe state every instance faults through the track file, written
// at once, and while it stands the give-up's steps that would change the config or the table (the gate,
// the active-only rows) wait. It stays while the alarm stands, through LeaveFailsafe, and goes once the
// alarm has. The value is written by hand from the track file's bits (32 is the failsafe's). Controls:
// the track file is 0 before, and the ordinary give-up of TestTakeoverAndGiveUp does run those steps.
func TestTheFailsafeStateFaultsEveryInstance(t *testing.T) {
	w := newWorld(t, t.TempDir())
	alarm := false
	w.s.o.InFailsafe = func() bool { return alarm }
	e := hatest.Pair().Set("/system/ha", hatest.M{"active-only": []any{"/ipv6/nd:lan0"}}).
		With(hatest.Row{Path: "/ipv6/nd", Fields: hatest.M{"interface": "lan0", "ra-src-address": []any{"fe80::1"}}}).Effective(t)
	w.commit(t, e)
	ctx := context.Background()
	for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
		w.s.HandleLine(ctx, line(id, "master"))
	}
	track := func() string { data, _ := os.ReadFile(w.s.TrackFile()); return strings.TrimSpace(string(data)) }
	if track() != "0" {
		t.Fatalf("track file before the failsafe: %q", track())
	}
	w.r.take()
	if err := w.s.Failsafe(ctx); err != nil {
		t.Fatal(err)
	}
	if track() != "32" {
		t.Fatalf("track file in the failsafe state: %q, want 32", track())
	}
	alarm = true
	// keepalived faults the instances; the give-up runs what it can and holds the rest.
	for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
		w.s.HandleLine(ctx, line(id, "fault"))
	}
	w.s.Poll(ctx)
	for _, l := range w.r.take() {
		if strings.HasPrefix(l, "gate ") || strings.HasPrefix(l, "active-only ") {
			t.Errorf("a step that changes the config or the table ran in the failsafe state: %q", l)
		}
	}
	d, err := w.s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	al := w.s.Alerts(ctx, d)
	if !slices.ContainsFunc(al, func(a recon.Alert) bool { return a.Kind == "ha-held" && strings.Contains(a.Detail, "failsafe") }) {
		t.Errorf("the hold does not say it is the failsafe's: %+v", al)
	}
	// The subsystem is told the box left, but the alarm still stands: the fault stays.
	w.s.LeaveFailsafe(ctx)
	w.s.Poll(ctx)
	if track() != "32" {
		t.Fatalf("the fault went while the alarm stands: %q", track())
	}
	alarm = false
	w.s.Poll(ctx)
	if track() != "0" {
		t.Fatalf("the fault stayed after the box left the failsafe state: %q", track())
	}
	// Out of the failsafe state, the give-up's held steps run: the active-only rows stop on a box that isn't active.
	if got := w.r.take(); !slices.ContainsFunc(got, func(l string) bool { return strings.HasPrefix(l, "active-only start=false") }) {
		t.Errorf("the held active-only stop did not run after the box left the failsafe state: %q", got)
	}
}

// A core restarted while the failsafe alarm stands faults the instances from the alarm alone, as its
// own failsafe call was in the process before (the alarm outlives a restart). Control: the same new
// subsystem with no alarm writes 0.
func TestTheFailsafeAlarmFaultsAfterARestart(t *testing.T) {
	for _, alarm := range []bool{true, false} {
		w := newWorld(t, t.TempDir())
		w.s.o.InFailsafe = func() bool { return alarm }
		w.commit(t, hatest.Pair().Effective(t))
		w.s.Poll(context.Background())
		data, _ := os.ReadFile(w.s.TrackFile())
		want := map[bool]string{true: "32", false: "0"}[alarm]
		if got := strings.TrimSpace(string(data)); got != want {
			t.Errorf("alarm %v: track file %q, want %q", alarm, got, want)
		}
	}
}
