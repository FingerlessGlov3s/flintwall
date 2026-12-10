package accounts

import (
	"context"
	"errors"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/logd/logdtest"
	"flintwall.org/flintwall/internal/login"
)

// The watcher gives only sshd's own lines, from root, to the login state. Each refused line has
// the good one as its control; the Linux test in internal/login covers what NoteAccepted then does.
func TestWatchSSHTakesOnlyRootsSSHDLines(t *testing.T) {
	root, user := 0, 1001
	const fp = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
	line := "Accepted publickey for root from 2001:db8::5 port 50000 ssh2: ED25519 " + fp
	now := time.Now()
	s := New(Options{CacheDir: t.TempDir()})
	var seen []login.Accepted
	s.noted = func(a login.Accepted, _ time.Time) { seen = append(seen, a) }
	for _, e := range []logd.Entry{
		{Program: "sshd-session", PID: 4242, UID: &user, Message: line, Time: now},                                                    // not from root
		{Program: "someone", PID: 4242, UID: &root, Message: line, Time: now},                                                         // not sshd
		{Program: "sshd-session", PID: 4242, UID: nil, Message: line, Time: now},                                                      // sender unknown
		{Program: "sshd-session", PID: 4242, UID: &root, Message: "Accepted password for root from 192.0.2.1 port 1 ssh2", Time: now}, // no key
	} {
		s.noteSSHLine(&e)
	}
	if len(seen) != 0 {
		t.Fatalf("refused lines were noted: %+v", seen)
	}
	s.noteSSHLine(&logd.Entry{Program: "sshd-session", PID: 4242, UID: &root, Message: line, Time: now})
	if len(seen) != 1 || seen[0].PID != 4242 || seen[0].Key != fp || seen[0].User != "root" || seen[0].From != "2001:db8::5" {
		t.Fatalf("control: the good line: %+v", seen)
	}
}

// replayReader is a LogReader that sends the same lines on every follow, as logd's look back does
// after a break, and records the after it was asked from.
type replayReader struct {
	entries []logd.Entry
	afters  []uint64
	cancel  context.CancelFunc
}

func (r *replayReader) Follow(_ context.Context, f logd.Filter, each func(logd.Entry), _ func(uint64)) error {
	r.afters = append(r.afters, f.After)
	for _, e := range r.entries {
		each(e)
	}
	if len(r.afters) == 2 {
		r.cancel()
	}
	return errors.New("broken")
}

// A line seen before a break is not noted again after it, and the second follow asks from the
// newest id seen (so logd's look back, which searches its files, finds only what is new).
func TestWatchSSHNotesALineOnceAcrossABreak(t *testing.T) {
	root := 0
	const fp = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
	e := logd.Entry{ID: 9, Program: "sshd-session", PID: 4242, UID: &root, Time: time.Now(),
		Message: "Accepted publickey for root from 192.0.2.5 port 50000 ssh2: ED25519 " + fp}
	s := New(Options{CacheDir: t.TempDir()})
	n := 0
	s.noted = func(login.Accepted, time.Time) { n++ }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &replayReader{entries: []logd.Entry{e}, cancel: cancel}
	s.WatchSSH(ctx, r)
	if n != 1 || len(r.afters) != 2 || r.afters[0] != 0 || r.afters[1] != 9 {
		t.Fatalf("noted %d times; follows asked from %v", n, r.afters)
	}
}

// The watcher does not poll. Every read asks logd to search its log files, and a poll
// twice a second, for the life of the core, made logd parse every file on disk each time. A login
// that comes after the watcher started must still be noted, which is the control.
func TestWatchSSHReadsNothingAndStillSeesALogin(t *testing.T) {
	f := logdtest.Start(t)
	root := 0
	const fp = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
	s := New(Options{CacheDir: t.TempDir()})
	got := make(chan login.Accepted, 4)
	s.noted = func(a login.Accepted, _ time.Time) { got <- a }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { s.WatchSSH(ctx, logd.NewClient(f.Path)); close(done) }()
	time.Sleep(1300 * time.Millisecond) // two or three polls of the old watcher
	f.Submit([]logd.Entry{{Program: "sshd-session", PID: 4242, UID: &root, Time: time.Now(),
		Message: "Accepted publickey for root from 192.0.2.5 port 50000 ssh2: ED25519 " + fp}})
	select {
	case a := <-got:
		if a.PID != 4242 || a.Key != fp {
			t.Fatalf("noted %+v", a)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a login after the watcher started was not noted")
	}
	if n := f.Reads(); n != 0 {
		t.Errorf("the watcher made %d read requests of logd, each a search of its log files", n)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("the watcher did not stop with its context")
	}
}
