package commit_test

import (
	"errors"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

func setSSHMax(t *testing.T, b *testbox.Box, n int) {
	t.Helper()
	root := testbox.Admin("root")
	c := b.Candidate(root)
	b.Set(root, c, system.SSHServicePath, "", F{"max-sessions": testbox.Num(n)})
	b.MustApply(root, c)
}

// Sessions a client only declares as SSH don't use up max-sessions, so they can't lock real
// SSH logins out; sessions whose channel the login record established still do. Controls: the real
// logins are counted and the limit is still enforced for them, on an IPv4 and an IPv6 source.
func TestDeclaredSSHSessionsDontCountAgainstTheLimit(t *testing.T) {
	b := testbox.New(t)
	logins := withLogins(b)
	b.Restart()
	setSSHMax(t, b, 2)
	root := testbox.Admin("root")
	for i := 0; i < 5; i++ {
		if _, err := b.Engine.NewSessionWith(root, commit.SessionOptions{Via: "ssh", Source: "192.0.2.50", Declared: true}); err != nil {
			t.Fatalf("a script session %d: %v", i, err)
		}
	}
	real := func(pid int, from string) error {
		a := root
		a.PID = pid
		logins[pid] = login.SessionRecord{User: "root", Channel: login.ChannelSSH, From: from, Method: "publickey"}
		_, err := b.Engine.NewSessionWith(a, commit.SessionOptions{Via: "ssh", Declared: true})
		return err
	}
	if err := real(2001, "192.0.2.10"); err != nil {
		t.Fatalf("a real SSH login after 5 declared sessions: %v", err)
	}
	if err := real(2002, "2001:db8::10"); err != nil {
		t.Fatalf("the second real SSH login: %v", err)
	}
	var ce *commit.Error
	if err := real(2003, "192.0.2.11"); !errors.As(err, &ce) || (len(ce.Problems) == 0 || ce.Problems[0].Code != "E-SESSION") {
		t.Fatalf("a third real SSH login with max-sessions=2: %v", err)
	}
}

// One user can hold only MaxSessionsPerUser sessions; another user is unaffected; sessions
// idle for SessionIdleReap that no login record stands behind are reaped to make room.
func TestSessionsPerUserAreBounded(t *testing.T) {
	b := testbox.New(t)
	bob, carol := testbox.Admin("bob"), testbox.Admin("carol")
	var first commit.Session
	for i := 0; i < commit.MaxSessionsPerUser; i++ {
		s, err := b.Engine.NewSessionWith(bob, commit.SessionOptions{Declared: true})
		if err != nil {
			t.Fatalf("session %d: %v", i, err)
		}
		if i == 0 {
			first = s
		}
		b.Clock.Advance(time.Second)
	}
	var ce *commit.Error
	if _, err := b.Engine.NewSessionWith(bob, commit.SessionOptions{Declared: true}); !errors.As(err, &ce) || (len(ce.Problems) == 0 || ce.Problems[0].Code != "E-SESSION") {
		t.Fatalf("session %d for bob: %v", commit.MaxSessionsPerUser+1, err)
	}
	if _, err := b.Engine.NewSessionWith(carol, commit.SessionOptions{Declared: true}); err != nil {
		t.Errorf("control: carol is refused because of bob's sessions: %v", err)
	}
	// Control: a session in use keeps its place; the idle ones go.
	b.Clock.Advance(commit.SessionIdleReap)
	b.Engine.Touch(first.ID)
	if _, err := b.Engine.NewSessionWith(bob, commit.SessionOptions{Declared: true}); err != nil {
		t.Fatalf("idle sessions weren't reaped: %v", err)
	}
	if _, ok := b.Engine.SessionInfo(first.ID); !ok {
		t.Error("a session in use was reaped")
	}
}
