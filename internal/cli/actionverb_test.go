package cli

import (
	"context"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	clockrecon "flintwall.org/flintwall/internal/recon/clock"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

type setSys struct{ set []time.Time }

func (s *setSys) Adjtimex() (clockrecon.Adj, error) { return clockrecon.Adj{}, nil }
func (s *setSys) SetTime(t time.Time) error         { s.set = append(s.set, t); return nil }
func (s *setSys) RTCSet(time.Time) error            { return nil }

// An object's own command that shares its name with a verb (/system/clock set, found in the lab, where
// the verb took it and answered "what to do with it is missing") is run by `action`. The control is the
// verb itself, which still stages a change, and a command that has no such name, which is refused.
func TestActionVerbReachesACommandNamedLikeAVerb(t *testing.T) {
	sys := &setSys{}
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	sub := clockrecon.New(clockrecon.Options{Dir: t.TempDir(), Sys: sys, Now: func() time.Time { return now },
		Exec: func(context.Context, string, ...string) ([]byte, error) { return nil, context.DeadlineExceeded }})
	f := newFixtureWith(t, testbox.With{Objects: []*schema.Object{&system.Clock}, Subsystems: []recon.Subsystem{sub}})
	s := f.session()
	// Before: the verb answers, and runs nothing.
	if code, msg := s.code("/system/clock set time=2026-03-01T13:00:00Z"); code == ExitOK && len(sys.set) != 0 {
		t.Fatalf("the verb set the clock: %d %q", code, msg)
	}
	if len(sys.set) != 0 {
		t.Fatalf("control: the verb ran the action: %v", sys.set)
	}
	if code, msg := s.code("/system/clock action set time=2026-03-01T13:00:00Z"); code != ExitOK {
		t.Fatalf("action set: exit %d %q", code, msg)
	}
	if len(sys.set) != 1 || !sys.set[0].Equal(now.Add(time.Hour)) {
		t.Errorf("the clock was set to %v, want %v", sys.set, now.Add(time.Hour))
	}
	if code, msg := s.code("/system/clock action no-such-thing"); code == ExitOK || !strings.Contains(msg, "no-such-thing") {
		t.Errorf("an unknown command: %d %q", code, msg)
	}
	if code, _ := s.code("/system/clock action"); code == ExitOK {
		t.Error("action with no name was accepted")
	}
}
