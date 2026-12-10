package manager

import (
	"context"
	"net"
	"path/filepath"
	"runtime"
	"testing"

	"flintwall.org/flintwall/internal/container/spec"
)

func TestProtocolRoundTrip(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Unix sockets work on Windows 10 and later, though a short path is needed.
		t.Log("using a unix socket on Windows")
	}
	m, h, _ := setup()
	path := filepath.Join(t.TempDir(), "m.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Skip("no unix sockets here:", err)
	}
	defer l.Close()
	go m.Serve(l, func(r Request) (any, error) { return map[string]string{"echo": r.Op}, nil })
	c := Client{Path: path}
	resp, err := c.Call(Request{Op: "apply", Containers: []spec.Container{ctSpec("solo", false)}, Boot: true})
	if err != nil || len(resp.Statuses) != 1 {
		t.Fatalf("%v %+v", err, resp)
	}
	if h.take() != "prepare solo, attach solo, spawn solo" {
		t.Error("apply didn't reach the manager")
	}
	if _, err := c.Call(Request{Op: "action", ID: "nope", Action: "start"}); err == nil {
		t.Error("an action on nothing succeeded")
	}
	resp, err = c.Call(Request{Op: "pull"})
	if err != nil || string(resp.Result) != `{"echo":"pull"}` {
		t.Errorf("extra: %v %s", err, resp.Result)
	}
}

// Status over the wire says how many pulls run and how many wait (A-824). The control is the
// idle answer, which says neither.
func TestStatusCarriesThePullQueue(t *testing.T) {
	m, _, _ := setup()
	path := filepath.Join(t.TempDir(), "m.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Skip("no unix sockets here:", err)
	}
	defer l.Close()
	go m.Serve(l, nil)
	c := Client{Path: path}
	if resp, err := c.Call(Request{Op: "status"}); err != nil || resp.PullsRunning != 0 || resp.PullsQueued != 0 {
		t.Fatalf("idle: %v %+v", err, resp)
	}
	hold := make(chan struct{})
	for i := 0; i < MaxPulls+3; i++ {
		go m.Pulls.Do(context.Background(), 0, func() (any, error) { <-hold; return nil, nil })
	}
	defer close(hold)
	waitFor(t, "queue", func() bool { r, q := m.Pulls.Counts(); return r == MaxPulls && q == 3 })
	resp, err := c.Call(Request{Op: "status"})
	if err != nil || resp.PullsRunning != MaxPulls || resp.PullsQueued != 3 {
		t.Fatalf("busy: %v %+v", err, resp)
	}
}
