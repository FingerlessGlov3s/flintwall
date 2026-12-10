package apisock

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/addon/events"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/testbox"
	sdk "flintwall.org/flintwall/sdk/addon"
)

const dd = `{"name":"dd","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"Test",
"processes":[{"name":"main","binary":"bin/x86_64/dd"}],
"capabilities":{"events":["commit.applied","interface.state"],"secrets":true},
"objects":[{"path":"account","kind":"collection","key":"name","title":"Accounts","help":"Accounts.",
 "fields":[{"name":"name","type":"label","required":true,"help":"Name."},
           {"name":"host","type":"host","help":"The name to update."},
           {"name":"password","type":"secret","help":"The password."}],
 "actions":[{"name":"update-now","help":"Sends an update now."}]}]}`

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("never: " + what)
}

// The SDK's event connection against the real socket and engine: state first, a commit's change,
// the core's validate refusing and allowing a commit, an action, and the addon's own secret.
func TestEventsAndCallsAgainstTheBox(t *testing.T) {
	_, _, b, s, p := setupWith(t, dd, 3000, func(b *testbox.Box, a commit.Actor, c string) {
		b.Add(a, c, "/addon/dd/account", map[string]any{"name": "a1", "host": "home.example.org", "password": "hunter2-not-real"})
	})
	hub := events.NewHub()
	hub.Interval = time.Hour
	s.Events = hub
	var mu sync.Mutex
	rev := map[string]any{}
	hub.Source("commit.applied", func(context.Context, string) (map[string]any, error) {
		r, _ := b.Engine.Running()
		return map[string]any{"running": map[string]any{"revision": r}}, nil
	})
	sub, unsub := b.Engine.Subscribe()
	defer unsub()
	go func() {
		for range sub.C {
			hub.Poke()
		}
	}()

	c := sdk.Dial(p)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var validated, acted int
	h := sdk.Handler{
		Update: func(ev string, st map[string]json.RawMessage) {
			mu.Lock()
			defer mu.Unlock()
			if ev == "commit.applied" {
				var v map[string]any
				json.Unmarshal(st["running"], &v)
				rev = v
			}
		},
		Validate: func(_ context.Context, req sdk.ValidateRequest) []sdk.ValidateProblem {
			mu.Lock()
			validated++
			mu.Unlock()
			for _, ch := range req.Changes {
				if pw, _ := ch.Row["password"].(map[string]any); pw != nil && pw["set"] != true {
					return []sdk.ValidateProblem{{Path: ch.Path, ID: ch.ID, Field: "password", Message: "needs a password"}}
				}
				if strings.HasSuffix(ch.Row["host"].(string), ".invalid") {
					return []sdk.ValidateProblem{{Path: ch.Path, ID: ch.ID, Field: "host", Message: "not a name this provider serves"}}
				}
			}
			return nil
		},
		Action: func(_ context.Context, req sdk.ActionRequest) (map[string]any, error) {
			mu.Lock()
			acted++
			mu.Unlock()
			return map[string]any{"sent": req.Row["host"]}, nil
		},
	}
	// An event the manifest doesn't list isn't served; the control is the connection below.
	short, stop := context.WithTimeout(ctx, 2*time.Second)
	err := c.Watch(short, []string{"neighbor"}, sdk.Handler{})
	timedOut := short.Err() != nil
	stop()
	if err == nil || timedOut {
		t.Fatalf("an event outside the manifest was served: %v", err)
	}
	// While the supervisor says it isn't running (failed, say, or not started yet), a commit to its
	// objects isn't refused for want of an answer: its checks run when it starts, and the notice
	// says so (A-671; the lab's probe, whose targets couldn't be set in the commit that enabled it,
	// nor after it failed to start). The controls: running and not connected is refused, here, and
	// running and connected is asked, below.
	running := false
	s.Running = func(string) bool { return running }
	{
		a := b.Session("alice")
		cand := b.Candidate(a)
		b.Set(a, cand, "/addon/dd/account", "a1", map[string]any{"host": "home1.example.org"})
		rep := b.Commit(a, cand)
		if rep.Status != commit.StatusApplied || !strings.Contains(problemsText(rep), "isn't running now") {
			t.Fatalf("a commit while the addon isn't running: %s %v", rep.Status, rep.Problems)
		}
		running = true
		cand = b.Candidate(a)
		b.Set(a, cand, "/addon/dd/account", "a1", map[string]any{"host": "home2.example.org"})
		if rep := b.Commit(a, cand); rep.Status != commit.StatusRejected || !strings.Contains(problemsText(rep), "validate-timeout") {
			t.Fatalf("a commit while the addon runs and isn't connected: %s %v", rep.Status, rep.Problems)
		}
	}
	go c.Watch(ctx, nil, h)
	first, _ := b.Engine.Running()
	eventually(t, "the state", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return rev["revision"] == float64(first)
	})

	// A commit the addon refuses is refused, with its reason; the control, one it accepts, applies
	// and arrives as a change.
	a := b.Session("alice")
	cand := b.Candidate(a)
	b.Set(a, cand, "/addon/dd/account", "a1", map[string]any{"host": "home.invalid"})
	rep := b.Commit(a, cand)
	if rep.Status != commit.StatusRejected || !strings.Contains(problemsText(rep), "not a name this provider serves") {
		t.Fatalf("refused commit: %s %v", rep.Status, rep.Problems)
	}
	cand = b.Candidate(a)
	b.Set(a, cand, "/addon/dd/account", "a1", map[string]any{"host": "home2.example.org"})
	b.MustApply(a, cand)
	now, _ := b.Engine.Running()
	eventually(t, "the commit's change", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return rev["revision"] == float64(now)
	})

	// The secret the addon was given never reached it in validate, only through its own call.
	if v, err := c.Secret(ctx, "/addon/dd/account", "a1", "password"); err != nil || v != "hunter2-not-real" {
		t.Fatalf("its own secret: %q %v", v, err)
	}
	if _, err := c.Secret(ctx, "/system/user", "admin", "password"); err == nil {
		t.Fatal("an addon read a secret that isn't its own")
	}

	out, err := b.Engine.RunAction(ctx, a, "/addon/dd/account", "a1", "update-now", nil)
	if err != nil || out["sent"] != "home2.example.org" {
		t.Fatalf("action: %v %v", out, err)
	}

	// No answer refuses the commit: the addon goes away, and the next commit to its objects is
	// refused with the reason, where before it applied.
	cancel()
	eventually(t, "the connection gone", func() bool {
		_, err := s.Call(context.Background(), "dd", "validate", nil)
		return err != nil
	})
	cand = b.Candidate(a)
	b.Set(a, cand, "/addon/dd/account", "a1", map[string]any{"host": "home3.example.org"})
	rep = b.Commit(a, cand)
	if rep.Status != commit.StatusRejected || !strings.Contains(problemsText(rep), "validate-timeout") {
		t.Fatalf("a commit with nobody to check it: %s %v", rep.Status, rep.Problems)
	}
	mu.Lock()
	defer mu.Unlock()
	if validated < 2 || acted != 1 {
		t.Fatalf("validated %d, acted %d", validated, acted)
	}
}

func problemsText(rep *commit.Report) string {
	var out []string
	for _, p := range rep.Problems {
		out = append(out, p.Message)
	}
	return strings.Join(out, "; ")
}
