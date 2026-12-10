//go:build linux

package logd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Against the built logd: a follow with the SSH watcher's text filter gets a matching line
// that was there before it, then one that comes after, and not a line that doesn't match. This is
// what the core's watcher now does in place of polling.
func TestFollowWithATextFilterSeesThePastAndTheNew(t *testing.T) {
	needRoot(t)
	p := newProc(t)
	p.start()
	p.syslog("<38>Nov 11 12:00:00 sshd[1]: Accepted publickey for root from 192.0.2.5 port 1 ssh2: ED25519 SHA256:old")
	p.syslog("<38>Nov 11 12:00:00 sshd[1]: Accepted password for root from 192.0.2.5 port 1 ssh2")
	time.Sleep(500 * time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan string, 8)
	go p.client().Follow(ctx, Filter{Text: "Accepted publickey", Limit: 1000}, func(e Entry) { got <- e.Message }, nil)
	want := func(sub string) {
		t.Helper()
		select {
		case m := <-got:
			if !strings.Contains(m, sub) {
				t.Fatalf("got %q, want %q", m, sub)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("nothing arrived, want %q", sub)
		}
	}
	want("SHA256:old")
	p.syslog("<38>Nov 11 12:00:01 sshd[1]: Accepted publickey for root from 2001:db8::5 port 1 ssh2: ED25519 SHA256:new")
	want("SHA256:new")
	select {
	case m := <-got:
		t.Fatalf("the control, a line that does not match, arrived: %q", m)
	case <-time.After(300 * time.Millisecond):
	}
}

// Against the built logd: a collector action with a queue on disk whose spool directory
// cannot be made is refused a forward (the audit log's copy is not acknowledged into nothing),
// says why in its status, and is made again, and takes a forward, when the fault is gone. The
// control is the plain disk action, which takes a forward throughout.
func TestAnActionThatCouldNotBeMadeRefusesAForwardAndRecovers(t *testing.T) {
	needRoot(t)
	c := newCollector(t, "tcp4", false)
	p := newProc(t)
	if err := os.MkdirAll(p.logs, 0o755); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(p.logs, "spool")
	if err := os.WriteFile(blocker, []byte("in the way"), 0o644); err != nil {
		t.Fatal(err)
	}
	p.start()
	// The commit is told, and the config is kept and in use
	_, err := p.client().SetConfig(context.Background(), remoteConfig(c, Action{QueueToDisk: true}))
	if err == nil {
		t.Fatal("a config with an action that could not be made was taken without a word")
	}
	e := []Entry{{Message: "an audit record", Topic: "audit", Time: time.Now()}}
	if err := p.client().Forward(context.Background(), "collector", e, true); err == nil || !strings.Contains(err.Error(), "could not be made") {
		t.Fatalf("a forward to it: %v", err)
	}
	if err := p.client().Forward(context.Background(), "disk", e, true); err != nil {
		t.Fatalf("control: a forward to the disk action: %v", err)
	}
	a := p.action("collector")
	if why, _ := a["setup-error"].(string); why == "" {
		t.Fatalf("status says nothing: %v", a)
	}
	// The fault goes
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the action to be made again", 15*time.Second, func() bool {
		_, still := p.action("collector")["setup-error"]
		return !still
	})
	if err := p.client().Forward(context.Background(), "collector", e, true); err != nil {
		t.Fatalf("a forward once it was made: %v", err)
	}
	if got := c.wait(1, hasText("an audit record"), 10*time.Second); len(got) != 1 {
		t.Fatalf("%d of 1 reached the collector", len(got))
	}
}
