package commit_test

import (
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/testbox"
)

// A-2931: lab: the engine on the real clock, as the daemon runs it, with the system clock
// stepped by `date -s` while a confirm waits. Stepped back an hour, a 4 s confirm still reverts
// after about 4 s; stepped forward an hour, one of 8 s doesn't revert at once. It sets the
// machine's clock, so it runs only as root with FW_CLOCK_STEP=1, on a VM no one else is using, and
// puts the clock back by the time it measured. The controls are each step's own expected time:
// not reverted before it, reverted after.
func TestConfirmSurvivesARealClockStep(t *testing.T) {
	if os.Getenv("FW_CLOCK_STEP") != "1" || os.Geteuid() != 0 {
		t.Skip("sets the system clock: root and FW_CLOCK_STEP=1 only")
	}
	step := func(d time.Duration) {
		t.Helper()
		if out, err := exec.Command("date", "-s", "@"+strconv.FormatInt(time.Now().Add(d).Unix(), 10)).CombinedOutput(); err != nil {
			t.Fatalf("date: %v %s", err, out)
		}
	}
	for _, c := range []struct {
		step    time.Duration
		confirm time.Duration
	}{{-time.Hour, 4 * time.Second}, {time.Hour, 8 * time.Second}} {
		b := testbox.New(t, func(o *commit.Options) { o.Now, o.Elapsed = time.Now, nil })
		a := b.Session("alice")
		b.Base(a)
		cand := b.Candidate(a)
		b.Set(a, cand, fake.Link.Path, "wan0", F{"mtu": num(1400)})
		b.MustApply(a, cand, func(r *commit.Request) { r.Confirm = c.confirm })
		start := time.Now()
		step(c.step)
		func() {
			defer step(-c.step) // the clock back, whatever happens
			half := c.confirm / 2
			time.Sleep(half)
			b.Engine.Tick(bg)
			if b.Engine.ConfirmStatusNow() == nil {
				t.Errorf("stepped %v: reverted at %v of %v", c.step, time.Since(start).Round(time.Millisecond), c.confirm)
				return
			}
			time.Sleep(c.confirm - half + 500*time.Millisecond)
			b.Engine.Tick(bg)
			if b.Engine.ConfirmStatusNow() != nil {
				t.Errorf("stepped %v: not reverted at %v of %v", c.step, time.Since(start).Round(time.Millisecond), c.confirm)
			}
		}()
		t.Logf("stepped %v: confirm %v handled on time passed", c.step, c.confirm)
	}
}
