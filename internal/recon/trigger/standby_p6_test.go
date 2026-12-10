package trigger_test

import (
	"context"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/fake"
	rtrig "flintwall.org/flintwall/internal/recon/trigger"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
	tr "flintwall.org/flintwall/internal/trigger"
)

// roleBox is a box whose HA role the test moves, with a trigger that changes when lte0 goes, and an
// alarm, a log and a webhook action on it.
type roleBox struct {
	b                          *testbox.Box
	sub                        *rtrig.Subsystem
	now                        *time.Time
	standby                    *bool
	h                          *hook
	alarmID, logID, hookID, evID string
}

func newRoleBox(t *testing.T, host string) *roleBox {
	t.Helper()
	ln, err := net.Listen("tcp", host)
	if err != nil {
		t.Skipf("no listener on %s: %v", host, err)
	}
	h := &hook{}
	srv := httptest.NewUnstartedServer(h)
	srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	standby := false
	rb := &roleBox{standby: &standby, h: h}
	var box *testbox.Box
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	system.HoldPaths = append(system.HoldPaths, fake.Tunnel.Path)
	t.Cleanup(func() { system.HoldPaths = system.HoldPaths[:len(system.HoldPaths)-1] })
	sub, err := rtrig.New(rtrig.Options{Dir: t.TempDir(), Sender: tr.InProcess{}, Standby: func() bool { return standby }, Now: func() time.Time { return now },
		Core: func() rtrig.Core { return box.Engine }})
	if err != nil {
		t.Fatal(err)
	}
	box = testbox.NewWith(t, testbox.With{Objects: system.TriggerObjects, Subsystems: []recon.Subsystem{sub}})
	a := box.Session("alice")
	box.Base(a)
	c := box.Candidate(a)
	box.Add(a, c, fake.Link.Path, F{"name": "lte0"})
	box.MustApply(a, c)
	c = box.Candidate(a)
	tid := box.Add(a, c, system.TriggerPath, F{"name": "lte-down", "clear-after": "0s", "boot-grace": "0s"})
	box.Add(a, c, system.TriggerConditionPath, F{"trigger": tid, "object": "/test/link/lte0", "field": "running", "state": "no"})
	rb.alarmID = box.Add(a, c, system.TriggerActionPath, F{"trigger": tid, "when": "on-activate", "type": "alarm", "message": "lte0 is down"})
	rb.logID = box.Add(a, c, system.TriggerActionPath, F{"trigger": tid, "when": "on-activate", "type": "log", "message": "lte0 is down"})
	rb.hookID = box.Add(a, c, system.TriggerActionPath, F{"trigger": tid, "when": "on-activate", "type": "webhook", "url": srv.URL + "/fw", "allow-http": true, "allow-local": true})
	// An outward action that is not a webhook: with no addons it reports so when it runs.
	rb.evID = box.Add(a, c, system.TriggerActionPath, F{"trigger": tid, "when": "on-activate", "type": "addon-event", "event": "lte down"})
	box.MustApply(a, c)
	rb.b, rb.sub, rb.now = box, sub, &now
	return rb
}

func (r *roleBox) alarmed() bool {
	for _, a := range r.b.Engine.Alarms() {
		if a.Kind == "trigger" && strings.Contains(a.Detail, "lte0 is down") {
			return true
		}
	}
	return false
}

func (r *roleBox) result(t *testing.T, id string) string {
	t.Helper()
	as, err := r.b.Engine.RowStatus(context.Background(), r.b.Session("alice"), system.TriggerActionPath, id)
	if err != nil {
		t.Fatal(err)
	}
	return as["last-result"].(string)
}

// A standby's own condition raises its alarm and writes its log, and the webhook it does not send says
// so in its status. The active box, as the control, does all three. The role is read at each step.
func TestStandbyRunsLocalActionsAndRecordsTheSkippedOne(t *testing.T) {
	for _, host := range []string{"127.0.0.1:0", "[::1]:0"} {
		for _, standby := range []bool{false, true} {
			name := host + " active"
			if standby {
				name = host + " standby"
			}
			t.Run(name, func(t *testing.T) {
				r := newRoleBox(t, host)
				ctx := context.Background()
				*r.standby = standby
				r.sub.Step(ctx)
				if err := r.b.Kernel.Do("delete", "link/lte0", nil); err != nil {
					t.Fatal(err)
				}
				*r.now = r.now.Add(time.Second)
				r.sub.Step(ctx)
				r.sub.SendDue(ctx)
				if !r.alarmed() {
					t.Errorf("no alarm on a box with standby=%v", standby)
				}
				if got := r.result(t, r.logID); !strings.HasSuffix(got, "done") {
					t.Errorf("log result %q", got)
				}
				wantHooks, hookRes, evRes := 1, "HTTP 204", "no addons"
				if standby {
					wantHooks, hookRes, evRes = 0, "skipped", "skipped"
				}
				if got := r.result(t, r.evID); !strings.Contains(got, evRes) {
					t.Errorf("addon-event result %q, want %q", got, evRes)
				}
				if r.h.n() != wantHooks || !strings.Contains(r.result(t, r.hookID), hookRes) {
					t.Errorf("%d webhooks, result %q", r.h.n(), r.result(t, r.hookID))
				}
			})
		}
	}
}

// A box that was active when the trigger changed still sends its webhook, though its role moved just
// before the step; a box that has been standby for longer than that window does not. IPv4 and IPv6.
func TestRecentlyActiveBoxStillSendsItsWebhook(t *testing.T) {
	for _, host := range []string{"127.0.0.1:0", "[::1]:0"} {
		for _, tc := range []struct {
			name  string
			quiet time.Duration // how long the box has been standby when the link goes
			want  int
		}{{"just demoted", time.Second, 1}, {"standby for a minute", time.Minute, 0}} {
			t.Run(host+" "+tc.name, func(t *testing.T) {
				r := newRoleBox(t, host)
				ctx := context.Background()
				r.sub.Step(ctx) // active, link up
				*r.standby = true
				*r.now = r.now.Add(tc.quiet / 2)
				r.sub.Step(ctx) // the first step as a standby: nothing changed
				if err := r.b.Kernel.Do("delete", "link/lte0", nil); err != nil {
					t.Fatal(err)
				}
				*r.now = r.now.Add(tc.quiet / 2)
				r.sub.Step(ctx)
				r.sub.SendDue(ctx)
				if r.h.n() != tc.want {
					t.Fatalf("%d webhooks, want %d (%q)", r.h.n(), tc.want, r.result(t, r.hookID))
				}
				if !r.alarmed() {
					t.Error("the alarm is local and must be raised either way")
				}
			})
		}
	}
}
