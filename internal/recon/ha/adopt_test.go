package ha

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/ha/hatest"
	"flintwall.org/flintwall/internal/ha/keepalived"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// dump is keepalived's state dump for the pair's three instances, all in one state.
func dump(state string) string {
	var b strings.Builder
	for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
		fmt.Fprintf(&b, " VRRP Instance = %s\n   VRRP Version = 3\n   State = %s\n   Wantstate = BACKUP\n", keepalived.InstanceName(id), state)
	}
	return b.String()
}

// A core restarted beside a keepalived and a conntrackd it left running (A-775): the role, the
// gate, the active-only list and the status are what keepalived has, read from its dump, before any
// commit and after the first, with nothing restarted and no takeover step run (conntrackd isn't
// committed or flushed: nothing transitioned). The control: the same restart beside a keepalived
// that's backup is standby with the gate closed.
func TestAdoptAfterCoreRestart(t *testing.T) {
	for _, tc := range []struct {
		state, role string
		gate        bool
	}{{"MASTER", "active", true}, {"BACKUP", "standby", false}} {
		t.Run(tc.role, func(t *testing.T) {
			dir := t.TempDir()
			pair := hatest.Pair().Set("/system/ha", hatest.M{"active-only": []any{"/ipv6/nd:lan0"}}).
				With(hatest.Row{Path: "/ipv6/nd", Fields: hatest.M{"interface": "lan0", "ra-src-address": []any{"fe80::1"}}})
			w := newWorld(t, dir)
			w.commit(t, pair.Effective(t))
			// The new core: both daemons running, started by the old one.
			w2 := newWorld(t, dir)
			w2.kaUp, w2.ctUp, w2.kaDump = true, true, dump(tc.state)
			if got := w2.s.Role(); got != tc.role {
				t.Fatalf("Role before the first commit: %q, want %q", got, tc.role)
			}
			if got := w2.r.take(); !slices.Equal(got, []string{"keepalived USR1"}) {
				t.Fatalf("adopting ran %v", got)
			}
			if ops := w2.commit(t, pair.Effective(t)); len(ops) != 0 {
				t.Fatalf("the first pass after the restart planned %v", kinds(ops))
			}
			ctx := context.Background()
			w2.s.Poll(ctx)
			got := w2.r.take()
			wantGate := fmt.Sprintf("gate open=%v", tc.gate)
			wantAO := fmt.Sprintf("active-only start=%v [/ipv6/nd:lan0]", tc.gate)
			if !slices.Contains(got, wantGate) || !slices.Contains(got, wantAO) {
				t.Fatalf("the first poll ran %v, want %q and %q", got, wantGate, wantAO)
			}
			for _, g := range got {
				if strings.HasPrefix(g, "conntrackd -c") || strings.HasPrefix(g, "conntrackd -f") || strings.HasPrefix(g, "conntrackd -B") {
					t.Fatalf("adopting ran a takeover step: %v", got)
				}
			}
			st, _ := w2.s.Status(ctx, statusRow(t))
			if st["role"] != tc.role || !strings.Contains(fmt.Sprint(st["keepalived-state"]), "its state read from its dump") ||
				!strings.HasPrefix(fmt.Sprint(st["conntrackd-state"]), "running since") {
				t.Fatalf("status %v", st)
			}
			e := pair.Effective(t)
			vr, _ := w2.s.Status(ctx, e.Rows("/system/ha/vrrp")[0])
			if vr["state"] != strings.ToLower(tc.state) {
				t.Fatalf("vrrp row %v", vr)
			}
			// conntrackd counts as started, so takeover-ready doesn't wait for a start that won't come.
			w2.now = w2.now.Add(time.Minute)
			w2.s.Poll(ctx)
			if st, _ := w2.s.Status(ctx, statusRow(t)); !strings.Contains(fmt.Sprint(st["takeover-ready"]), "conntrackd resynced true") {
				t.Fatalf("takeover-ready after a minute: %v", st["takeover-ready"])
			}
		})
	}
	// keepalived that doesn't dump: said, and nothing guessed.
	dir := t.TempDir()
	w := newWorld(t, dir)
	w.commit(t, hatest.Pair().Effective(t))
	w2 := newWorld(t, dir)
	w2.kaUp = true
	if got := w2.s.Role(); got != "" {
		t.Fatalf("with no dump, Role is %q", got)
	}
	st, _ := w2.s.Status(context.Background(), statusRow(t))
	if !strings.Contains(fmt.Sprint(st["keepalived-state"]), "couldn't be read") {
		t.Fatalf("no dump: %v", st["keepalived-state"])
	}
}

// conntrackd that keeps ending (A-774): the first end is restarted at once, the next waits 10 s,
// then 20, each said in status and the alarm with how it ended; a changed file starts it at once;
// up for two minutes, its failures are forgotten. The positive control: the first restart happens.
func TestConntrackdBackoff(t *testing.T) {
	w := newWorld(t, t.TempDir())
	pair := hatest.Pair()
	w.commit(t, pair.Effective(t))
	w.r.take()
	ctx := context.Background()
	d, _ := w.s.Desired(pair.Effective(t))
	alert := func() string {
		for _, a := range w.s.Alerts(ctx, d) {
			if strings.HasPrefix(a.Kind, "ha-conntrackd") {
				return a.Kind + ": " + a.Detail
			}
		}
		return ""
	}
	// It ends: started again at once.
	w.ctUp = false
	if got := kinds(w.commit(t, pair.Effective(t))); !slices.Equal(got, []string{opStartConntrackd}) {
		t.Fatalf("after the first end: %v", got)
	}
	// It ends again: held for 10 s, and said.
	w.ctUp = false
	w.advance(time.Second)
	if got := kinds(w.commitDrift(t, pair.Effective(t))); len(got) != 0 {
		t.Fatalf("after the second end, within the wait: %v", got)
	}
	st, _ := w.s.Status(ctx, statusRow(t))
	if cs := fmt.Sprint(st["conntrackd-state"]); !strings.HasPrefix(cs, "stopped") || !strings.Contains(cs, "2 failures") || !strings.Contains(cs, "not started again before") {
		t.Fatalf("conntrackd-state %q", cs)
	}
	if a := alert(); !strings.HasPrefix(a, "ha-conntrackd-not-running") || !strings.Contains(a, "failed 2 times") {
		t.Fatalf("alarm %q", a)
	}
	w.advance(11 * time.Second)
	if got := kinds(w.commit(t, pair.Effective(t))); !slices.Equal(got, []string{opStartConntrackd}) {
		t.Fatalf("after the wait: %v", got)
	}
	// Up, but it has failed twice in a row: said until it stays up.
	if a := alert(); !strings.HasPrefix(a, "ha-conntrackd-restarting") {
		t.Fatalf("restarting alarm %q", a)
	}
	// The third end waits 20 s, but a changed file starts it at once.
	w.ctUp = false
	w.advance(time.Second)
	if got := kinds(w.commitDrift(t, pair.Effective(t))); len(got) != 0 {
		t.Fatalf("after the third end: %v", got)
	}
	w.advance(15 * time.Second)
	if got := kinds(w.commitDrift(t, pair.Effective(t))); len(got) != 0 {
		t.Fatalf("15 s into a 20 s wait: %v", got)
	}
	changed := pair.Set("/system/ha/sync", hatest.M{"purge-timeout": 90})
	if got := kinds(w.commit(t, changed.Effective(t))); !slices.Equal(got, []string{opStartConntrackd}) {
		t.Fatalf("a changed file: %v", got)
	}
	// Up for two minutes: the failures are forgotten, and the next end is restarted at once.
	w.advance(3 * time.Minute)
	w.s.Poll(ctx)
	if a := alert(); a != "" {
		t.Fatalf("an alarm after two minutes up: %q", a)
	}
	w.ctUp = false
	if got := kinds(w.commit(t, changed.Effective(t))); !slices.Equal(got, []string{opStartConntrackd}) {
		t.Fatalf("an end after a stable run: %v", got)
	}
	// A start that fails is a failure too, with its reason, and the next waits.
	w.ctUp = false
	w.ctFail = errors.New("conntrackd ended as it started: killed by signal 6 (aborted): Assertion failed: copy_attr_array[i] (api.c: nfct_copy: 1321)")
	w.s.Actual(ctx) // the end is seen, and the next start waits 10 s
	w.advance(time.Minute)
	dd, _ := w.s.Desired(changed.Effective(t))
	a, _ := w.s.Actual(ctx)
	ops := w.s.Plan(dd, a)
	if err := w.s.Apply(ctx, ops); err == nil || !strings.Contains(err.Error(), "nfct_copy") {
		t.Fatalf("a failed start: %v", err)
	}
	st, _ = w.s.Status(ctx, statusRow(t))
	if cs := fmt.Sprint(st["conntrackd-state"]); !strings.Contains(cs, "the start failed") || !strings.Contains(cs, "Flintwall's patch") {
		t.Fatalf("after a failed start: %q", cs)
	}
}

// commitDrift is commit for a pass that may leave drift: conntrackd held stopped is drift.
func (w *world) commitDrift(t *testing.T, e *schema.Effective) []recon.Op {
	t.Helper()
	ctx := context.Background()
	d, err := w.s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	a, err := w.s.Actual(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ops := w.s.Plan(d, a)
	if err := w.s.Apply(ctx, ops); err != nil {
		t.Fatal(err)
	}
	return ops
}

// A file in world-writable /tmp is not keepalived's dump. Only the state_dump_file the core
// wrote into keepalived.conf is read; a keepalived that never writes it leaves the role unknown,
// even when another file with a newer mtime and State = MASTER appears at keepalived's default path.
// The control: the same text in the configured dump is adopted.
func TestAdoptIgnoresTmpDump(t *testing.T) {
	if err := os.WriteFile("/tmp/keepalived.data", nil, 0o666); err != nil {
		t.Skip("no writable /tmp")
	}
	defer os.Remove("/tmp/keepalived.data")
	dir := t.TempDir()
	w := newWorld(t, dir)
	w.commit(t, hatest.Pair().Effective(t))
	w2 := newWorld(t, dir)
	w2.kaUp, w2.kaStray = true, dump("MASTER")
	if got := w2.s.Role(); got != "" {
		t.Fatalf("a dump in /tmp was adopted: role %q", got)
	}
	st, _ := w2.s.Status(context.Background(), statusRow(t))
	if !strings.Contains(fmt.Sprint(st["keepalived-state"]), "couldn't be read") {
		t.Fatalf("status %v", st["keepalived-state"])
	}
	w3 := newWorld(t, dir)
	w3.kaUp, w3.kaDump = true, dump("MASTER")
	if got := w3.s.Role(); got != "active" {
		t.Fatalf("control: the configured dump gave role %q", got)
	}
}

// A start under way is said as one (N-24): conntrackd's pid file is written as it's started, so
// for the second its start watches it, a status read that took it for running said "running since"
// the last run's start, before the failure that started this one. The control: the same status
// once the start has ended says running, since now.
func TestConntrackdStartingIsSaid(t *testing.T) {
	w := newWorld(t, t.TempDir())
	pair := hatest.Pair()
	w.commit(t, pair.Effective(t))
	ctx := context.Background()
	first := w.now
	// It ends, and a start begins a minute later.
	w.ctUp = false
	w.s.Actual(ctx)
	w.advance(time.Minute)
	w.ctUp = true
	w.s.mu.Lock()
	w.s.ctStarting, w.s.ctStartAt = true, w.now
	w.s.mu.Unlock()
	st, _ := w.s.Status(ctx, statusRow(t))
	want := "starting since " + w.now.UTC().Format(time.RFC3339)
	if cs := fmt.Sprint(st["conntrackd-state"]); !strings.HasPrefix(cs, want) || strings.Contains(cs, "running since") {
		t.Fatalf("during a start: %q, want it to begin %q (the last run began %s)", cs, want, first.UTC().Format(time.RFC3339))
	}
	// The start through Apply, as the real one ends: running, since now.
	w.s.mu.Lock()
	w.s.ctStarting = false
	w.s.mu.Unlock()
	w.ctUp = false
	if got := kinds(w.commit(t, pair.Effective(t))); !slices.Equal(got, []string{opStartConntrackd}) {
		t.Fatalf("the start: %v", got)
	}
	st, _ = w.s.Status(ctx, statusRow(t))
	if cs := fmt.Sprint(st["conntrackd-state"]); !strings.HasPrefix(cs, "running since "+w.now.UTC().Format(time.RFC3339)) || !strings.Contains(cs, "1 restarts") {
		t.Fatalf("after the start: %q", cs)
	}
}

// What a signal 6 means is said (N-24): with conntrackd's assertion, the library's; with none, that
// it came from outside, said once however often the text is wrapped. Near misses: another signal,
// or an exit status, gets no hint.
func TestConntrackdAbortHint(t *testing.T) {
	for _, tc := range []struct{ text, want string }{
		{"killed by signal 6 (aborted): Assertion failed: copy_attr_array[i] (api.c: nfct_copy: 1321)", "without Flintwall's patch"},
		{"killed by signal 6 (aborted): [notice] resync requested", "another process"},
		{"killed by signal 6 (aborted): Assertion failed: x (y.c: f: 1)", ""},
		{"killed by signal 9 (killed): [notice] resync requested", ""},
		{"exited with status 1: [ERROR] can't open logfile", ""},
	} {
		got := ctHint(tc.text)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("ctHint(%q) = %q, want one with %q", tc.text, got, tc.want)
		}
		if got != "" && ctHint(tc.text+got) != "" {
			t.Errorf("the hint for %q is added twice", tc.text)
		}
	}
	ex := ctExit{At: time.Unix(0, 0), Detail: "the start failed: conntrackd ended as it started: killed by signal 6 (aborted): [notice] resync requested" + ctHint("killed by signal 6 (aborted)")}
	if s := ex.String(); strings.Count(s, "another process") != 1 {
		t.Errorf("the hint in a failed start's text: %q", s)
	}
}
