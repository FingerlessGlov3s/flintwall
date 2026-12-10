package addon_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/sdk/addon"
	"flintwall.org/flintwall/sdk/addon/fake"
)

type seen struct {
	mu    sync.Mutex
	state map[string]map[string]json.RawMessage
	n     int
}

func (s *seen) update(ev string, st map[string]json.RawMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == nil {
		s.state = map[string]map[string]json.RawMessage{}
	}
	s.state[ev] = st
	s.n++
}

func (s *seen) has(ev, key string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.state[ev][key]
	return string(v), ok
}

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

func TestWatchAgainstTheFake(t *testing.T) {
	f := fake.New()
	f.SetEvent("interface.state", "wan0", map[string]any{"running": true})
	f.Secrets["/addon/ddns/account/a1/password"] = "s3cret"
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := addon.NewHTTP(srv.Client(), srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var s seen
	h := addon.Handler{
		Update: s.update,
		Validate: func(_ context.Context, req addon.ValidateRequest) []addon.ValidateProblem {
			for _, ch := range req.Changes {
				if ch.Row["host"] == "bad" {
					return []addon.ValidateProblem{{Path: ch.Path, ID: ch.ID, Field: "host", Message: "not a name this provider has"}}
				}
			}
			return nil
		},
		Action: func(_ context.Context, req addon.ActionRequest) (map[string]any, error) {
			if req.Action == "update-now" {
				return map[string]any{"sent": req.Selector}, nil
			}
			return nil, errors.New("no such action")
		},
	}
	done := make(chan error, 1)
	go func() { done <- c.Watch(ctx, nil, h) }()
	eventually(t, "the state", func() bool { _, ok := s.has("interface.state", "wan0"); return ok })

	f.SetEvent("interface.state", "wan0", map[string]any{"running": false})
	eventually(t, "the change", func() bool { v, _ := s.has("interface.state", "wan0"); return v == `{"running":false}` })
	f.DropEvent("interface.state", "wan0")
	eventually(t, "the item going", func() bool { _, ok := s.has("interface.state", "wan0"); return !ok })

	// A gap: the SDK asks for the state again, and what it holds is the state, so a change it
	// missed is still seen.
	f.Gap()
	f.SetEvent("interface.state", "lan0", map[string]any{"running": true})
	eventually(t, "a resync", func() bool { return f.Resyncs() == 1 })
	eventually(t, "lan0 from the state", func() bool { _, ok := s.has("interface.state", "lan0"); return ok })
	// The control: changes in order ask for nothing.
	f.SetEvent("interface.state", "lan1", map[string]any{"running": true})
	eventually(t, "lan1", func() bool { _, ok := s.has("interface.state", "lan1"); return ok })
	if f.Resyncs() != 1 {
		t.Fatalf("%d resyncs, want 1", f.Resyncs())
	}

	probs, err := f.Validate(ctx, addon.ValidateRequest{Changes: []addon.RowChange{{Path: "/addon/ddns/host", ID: "h1", Op: "add", Row: map[string]any{"host": "bad"}}}})
	if err != nil || len(probs) != 1 || probs[0].Field != "host" {
		t.Fatalf("validate refusing: %v %v", probs, err)
	}
	probs, err = f.Validate(ctx, addon.ValidateRequest{Changes: []addon.RowChange{{Path: "/addon/ddns/host", ID: "h1", Op: "add", Row: map[string]any{"host": "ok"}}}})
	if err != nil || len(probs) != 0 {
		t.Fatalf("validate accepting: %v %v", probs, err)
	}
	out, err := f.Action(ctx, addon.ActionRequest{Path: "/addon/ddns/host", Action: "update-now", Selector: "h1"})
	if err != nil || out["sent"] != "h1" {
		t.Fatalf("action: %v %v", out, err)
	}
	if _, err := f.Action(ctx, addon.ActionRequest{Path: "/addon/ddns/host", Action: "nope"}); err == nil {
		t.Fatal("an unknown action ran")
	}

	if v, err := c.Secret(ctx, "/addon/ddns/account", "a1", "password"); err != nil || v != "s3cret" {
		t.Fatalf("secret: %q %v", v, err)
	}
	if _, err := c.Secret(ctx, "/addon/ddns/account", "a1", "other"); err == nil {
		t.Fatal("a secret that isn't the addon's was read")
	}
	cancel()
	<-done
}
