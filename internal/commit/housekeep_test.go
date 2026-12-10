package commit_test

import (
	"context"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/testbox"
)

// A-2935: a housekeeping pass that takes a long time, as the first after a start does
// with a large history, doesn't hold off a confirm that falls due meanwhile. The pass is held open
// by the test's gate; the confirm must still revert, by Run's own ticks. The control is the pass
// itself, which ends once the gate opens, and the confirm's five minutes, short of which nothing
// reverts.
func TestTimersRunDuringHousekeeping(t *testing.T) {
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	b := testbox.New(t, func(o *commit.Options) {
		o.FirstHousekeep = time.Millisecond
		o.HousekeepGate = func() {
			close(entered)
			<-release
		}
	})
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	b.MustApply(a, c, func(r *commit.Request) { r.Confirm = 5 * time.Minute })

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		b.Engine.Run(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("housekeeping never started")
	}

	b.Clock.Advance(4 * time.Minute)
	time.Sleep(500 * time.Millisecond) // a few of Run's ticks
	if got := mtuOf(t, b, "wan0"); got != "1400" {
		t.Fatalf("control: reverted before the confirm was due: %s", got)
	}
	b.Clock.Advance(time.Minute + time.Second)
	deadline := time.Now().Add(5 * time.Second)
	for b.Engine.ConfirmStatusNow() != nil && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if st := b.Engine.ConfirmStatusNow(); st != nil {
		t.Errorf("the confirm fell due while housekeeping ran, and wasn't acted on: %+v", st)
	} else if got := mtuOf(t, b, "wan0"); got != "1500" {
		t.Errorf("after the revert: mtu %s", got)
	}
	close(release)
	released = true
}
