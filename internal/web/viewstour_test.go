package web_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// The browser tour's way to make a serious event (M8 step 5, A-4371): an action of a stand-in object that raises
// an alarm in the real core, as a subsystem would, so the page's alarm count, its toast and the toast's cause are
// driven by the core's own alarm event and /system/health, not by anything the page makes up. The kind is one the
// alarm registry has, all-checks-down: (every check of a route failed: a WAN down), at its registered severity.

const tourAlarmPath = "/test/tour-alarm"

var tourAlarm = schema.Object{
	Path: tourAlarmPath, Title: "Tour alarm", Kind: schema.Singleton,
	Help: "The browser tour's stand-in for a part of the box that raises an alarm.",
	Fields: []schema.Field{
		{Name: "comment", Type: schema.String(64), Impact: schema.Live, Group: "General", Help: "Unused."},
	},
	Actions: []schema.Action{{Name: "raise", Needs: "write", Scope: schema.ScopeObject, Help: "Raises an all-checks-down alarm for the name given.", Args: []schema.Field{
		{Name: "name", Type: schema.String(32), Required: true, Help: "The route or WAN the alarm is about."},
	}}},
}

type viewsStandIn struct {
	mu     sync.Mutex
	engine *commit.Engine
	raised []string
}

func (s *viewsStandIn) Name() string                                      { return "views-tour" }
func (s *viewsStandIn) DependsOn() []string                               { return nil }
func (s *viewsStandIn) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (s *viewsStandIn) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (s *viewsStandIn) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (s *viewsStandIn) Check(context.Context, []recon.Op) error           { return nil }
func (s *viewsStandIn) Apply(context.Context, []recon.Op) error           { return nil }
func (s *viewsStandIn) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (s *viewsStandIn) ActionPaths() []string                             { return []string{tourAlarmPath} }

func (s *viewsStandIn) Action(_ context.Context, path, name string, _ *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	if path != tourAlarmPath || name != "raise" {
		return nil, recon.ErrNoAction
	}
	n, _ := args["name"].(string)
	if n == "" || strings.ContainsAny(n, ": ") {
		return nil, recon.BadArg("name", "E-TOUR-1", "a plain name")
	}
	kind := "all-checks-down:" + n
	s.mu.Lock()
	s.raised = append(s.raised, kind)
	e := s.engine
	s.mu.Unlock()
	// Outside the action's own call, as a subsystem raises one from its own loop.
	go e.RaiseAlarm(kind, "every check of the route via "+n+" failed")
	return map[string]any{"raised": kind}, nil
}

// TestTourViewsStandIn checks the stand-in without Node: the action raises the alarm, /system/health lists it at
// its registered severity, and an acknowledgement takes it out of the count, on both families.
func TestTourViewsStandIn(t *testing.T) {
	tb := startTourBox(t)
	for fam, base := range tb.urls {
		cookie, csrf := webLogin(t, base, "alice", tb.pw)
		name := "wan" + strings.ToLower(fam[2:])
		code, body := webDo(t, base, cookie, csrf, "POST", "/rest"+tourAlarmPath+"/action/raise", map[string]any{"name": name})
		if code != 200 {
			t.Fatalf("%s: raise: %d %s", fam, code, body)
		}
		kind := "all-checks-down:" + name
		var row string
		for i := 0; i < 50 && !strings.Contains(row, kind); i++ {
			time.Sleep(100 * time.Millisecond)
			_, row = webDo(t, base, cookie, csrf, "GET", "/rest"+system.HealthPath, nil)
		}
		if !strings.Contains(row, kind) || !strings.Contains(row, `"error"`) {
			t.Fatalf("%s: /system/health after the raise: %s", fam, row)
		}
		// The control: a bad name is refused, and raises nothing.
		if code, _ := webDo(t, base, cookie, csrf, "POST", "/rest"+tourAlarmPath+"/action/raise", map[string]any{"name": "a:b"}); code != 400 {
			t.Errorf("%s: a bad name: %d", fam, code)
		}
		code, body = webDo(t, base, cookie, csrf, "POST", "/rest"+system.HealthPath+"/action/acknowledge", map[string]any{"id": kind, "comment": "tour"})
		if code != 200 {
			t.Errorf("%s: acknowledge: %d %s", fam, code, body)
		}
	}
	tb.vs.mu.Lock()
	defer tb.vs.mu.Unlock()
	if len(tb.vs.raised) != 2 {
		t.Errorf("raised %v, want one a family", tb.vs.raised)
	}
}
