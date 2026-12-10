package events

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

type recorder struct {
	mu   sync.Mutex
	msgs []Message
	got  chan struct{}
}

func newRecorder() *recorder { return &recorder{got: make(chan struct{}, 100)} }

func (r *recorder) send(m Message) error {
	r.mu.Lock()
	r.msgs = append(r.msgs, m)
	r.mu.Unlock()
	r.got <- struct{}{}
	return nil
}

func (r *recorder) wait(t *testing.T, n int) []Message {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		r.mu.Lock()
		if len(r.msgs) >= n {
			out := append([]Message(nil), r.msgs...)
			r.mu.Unlock()
			return out
		}
		r.mu.Unlock()
		select {
		case <-r.got:
		case <-deadline:
			t.Fatalf("waited for %d messages, have %d", n, len(r.msgs))
		}
	}
}

func TestStateFirstThenChanges(t *testing.T) {
	var mu sync.Mutex
	state := map[string]any{"wan0": map[string]any{"running": true}, "lan0": map[string]any{"running": true}}
	fail := false
	h := NewHub()
	h.Interval = time.Hour
	h.Source("interface.state", func(_ context.Context, addon string) (map[string]any, error) {
		mu.Lock()
		defer mu.Unlock()
		if fail {
			return nil, errors.New("not now")
		}
		out := map[string]any{}
		for k, v := range state {
			out[k] = v
		}
		return out, nil
	})
	s := h.Open("probe", []string{"interface.state", "system.ha.state"})
	defer s.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := newRecorder()
	go s.Run(ctx, r.send)

	msgs := r.wait(t, 2)
	if msgs[0].Type != "state" || msgs[0].Seq != 1 || msgs[0].Event != "interface.state" || len(msgs[0].Items) != 2 {
		t.Fatalf("first message isn't the state: %+v", msgs[0])
	}
	// An event with no source yet is an empty state, not a missing one.
	if msgs[1].Type != "state" || msgs[1].Seq != 2 || msgs[1].Event != "system.ha.state" || len(msgs[1].Items) != 0 {
		t.Fatalf("second message: %+v", msgs[1])
	}

	// No change, no message: the control for the change below.
	h.Poke()
	mu.Lock()
	state["wan0"] = map[string]any{"running": false}
	delete(state, "lan0")
	mu.Unlock()
	h.Poke()
	msgs = r.wait(t, 4)
	if msgs[2].Type != "change" || msgs[2].Seq != 3 || msgs[2].Key != "lan0" || !msgs[2].Gone {
		t.Fatalf("lan0 going: %+v", msgs[2])
	}
	var v map[string]bool
	if err := json.Unmarshal(msgs[3].Value, &v); err != nil || msgs[3].Key != "wan0" || msgs[3].Seq != 4 || v["running"] {
		t.Fatalf("wan0 down: %+v", msgs[3])
	}

	// A failed read keeps the last state: nothing is said to be gone.
	mu.Lock()
	fail = true
	mu.Unlock()
	h.Poke()
	mu.Lock()
	fail = false
	state["lan0"] = map[string]any{"running": true}
	mu.Unlock()
	h.Poke()
	msgs = r.wait(t, 5)
	if msgs[4].Key != "lan0" || msgs[4].Gone || msgs[4].Seq != 5 {
		t.Fatalf("after a failed read: %+v", msgs[4])
	}

	// A resync sends the state again, numbered on.
	s.Resync()
	msgs = r.wait(t, 7)
	if msgs[5].Type != "state" || msgs[5].Seq != 6 || len(msgs[5].Items) != 2 {
		t.Fatalf("resync: %+v", msgs[5])
	}
	r.mu.Lock()
	n := len(r.msgs)
	r.mu.Unlock()
	if n != 7 {
		t.Fatalf("%d messages, want 7", n)
	}
}

func TestSourceScopedToAddon(t *testing.T) {
	h := NewHub()
	h.Interval = time.Hour
	h.Source("managed.release", func(_ context.Context, addon string) (map[string]any, error) {
		return map[string]any{"/addon/" + addon: true}, nil
	})
	s := h.Open("ddns", []string{"managed.release"})
	defer s.Close()
	r := newRecorder()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx, r.send)
	msgs := r.wait(t, 1)
	if _, ok := msgs[0].Items["/addon/ddns"]; !ok || len(msgs[0].Items) != 1 {
		t.Fatalf("items: %v", msgs[0].Items)
	}
}

func TestCalls(t *testing.T) {
	var c Calls
	id, ch, err := c.Start()
	if err != nil {
		t.Fatal(err)
	}
	if c.Reply(Message{Type: "reply", ID: "nope", OK: true}) {
		t.Fatal("a reply to no call was taken")
	}
	if !c.Reply(Message{Type: "reply", ID: id, OK: true}) {
		t.Fatal("the reply wasn't taken")
	}
	if m := <-ch; !m.OK {
		t.Fatalf("reply: %+v", m)
	}
	// A late reply, after the call gave up, is dropped.
	id2, _, _ := c.Start()
	c.Done(id2)
	if c.Reply(Message{Type: "reply", ID: id2, OK: true}) {
		t.Fatal("a late reply was taken")
	}
	// Closing fails what's waiting, and refuses new calls.
	_, ch3, _ := c.Start()
	c.Close()
	if m := <-ch3; m.OK || m.Error == "" {
		t.Fatalf("a call on a closed connection: %+v", m)
	}
	if _, _, err := c.Start(); err == nil {
		t.Fatal("a call started on a closed connection")
	}
}

// A source that fails when the state is sent is never sent as an empty state: a resync
// sends the last known items, and a first state that could not be read waits for one that can.
// Control: the same source, read again, is sent whole.
func TestFailedSourceIsNotAnEmptyState(t *testing.T) {
	var mu sync.Mutex
	fail := false
	h := NewHub()
	h.Interval = time.Hour
	h.Source("dhcp.lease", func(context.Context, string) (map[string]any, error) {
		mu.Lock()
		defer mu.Unlock()
		if fail {
			return nil, errors.New("lease view failed")
		}
		return map[string]any{"192.0.2.10": map[string]any{"mac-address": "02:00:00:00:00:01"}}, nil
	})
	s := h.Open("pm", []string{"dhcp.lease"})
	defer s.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := newRecorder()
	go s.Run(ctx, r.send)
	msgs := r.wait(t, 1)
	if len(msgs[0].Items) != 1 {
		t.Fatalf("first state: %+v", msgs[0])
	}
	mu.Lock()
	fail = true
	mu.Unlock()
	s.Resync()
	msgs = r.wait(t, 2)
	if msgs[1].Type != "state" || len(msgs[1].Items) != 1 {
		t.Fatalf("a resync during a failed read sent %+v", msgs[1])
	}

	// A stream that has never read the source: nothing is sent while it fails, and the state is
	// sent whole once it reads.
	s2 := h.Open("pm2", []string{"dhcp.lease"})
	defer s2.Close()
	r2 := newRecorder()
	go s2.Run(ctx, r2.send)
	time.Sleep(200 * time.Millisecond)
	r2.mu.Lock()
	n := len(r2.msgs)
	r2.mu.Unlock()
	if n != 0 {
		t.Fatalf("a failed first read sent %d messages", n)
	}
	mu.Lock()
	fail = false
	mu.Unlock()
	h.Poke()
	m2 := r2.wait(t, 1)
	if m2[0].Type != "state" || len(m2[0].Items) != 1 {
		t.Fatalf("state after the source read: %+v", m2[0])
	}
}
