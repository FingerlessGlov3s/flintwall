package dhcp

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// slowRelease is a dhcpcd whose -k gives up ("failed to exit") while the instance goes on
// releasing, then ends after endAfter polls of Running (never if endAfter is 0).
type slowRelease struct {
	Proc
	polls    atomic.Int32
	endAfter int32
	ctlErr   error
	notUp    bool
}

func (p *slowRelease) Running(string) (int, bool) {
	if p.notUp {
		return 0, false
	}
	n := p.polls.Add(1)
	return 42, p.endAfter == 0 || n <= p.endAfter
}
func (p *slowRelease) Control(context.Context, int, string, string) error { return p.ctlErr }

// N-28: dhcpcd -k stops waiting before a DHCPv6 release that the server answers late is done.
func TestReleaseWaitsForASlowRelease(t *testing.T) {
	old := releaseWait
	releaseWait = 2 * time.Second
	defer func() { releaseWait = old }()
	failed := errors.New("dhcpcd -k: exit status 1: pid 42 failed to exit")
	for _, fam := range []int{4, 6} {
		// Ends after a few polls: a slow release, which succeeds.
		s := &Subsystem{proc: &slowRelease{ctlErr: failed, endAfter: 5}}
		if err := s.release(context.Background(), Key("wan0", fam), fam, "wan0"); err != nil {
			t.Errorf("family %d: a release that finished late failed: %v", fam, err)
		}
		// Never ends: the failure is said, with the pid and the wait.
		s = &Subsystem{proc: &slowRelease{ctlErr: failed}}
		err := s.release(context.Background(), Key("wan0", fam), fam, "wan0")
		if err == nil || !strings.Contains(err.Error(), "failed to exit") || !strings.Contains(err.Error(), "pid 42") {
			t.Errorf("family %d: a release that never finished: %v", fam, err)
		}
		// Not running before: dhcpcd's failure is returned as it is.
		s = &Subsystem{proc: &slowRelease{ctlErr: failed, notUp: true}}
		if err := s.release(context.Background(), Key("wan0", fam), fam, "wan0"); err != failed {
			t.Errorf("family %d: an instance that was not running: %v", fam, err)
		}
		// -k worked.
		s = &Subsystem{proc: &slowRelease{}}
		if err := s.release(context.Background(), Key("wan0", fam), fam, "wan0"); err != nil {
			t.Errorf("family %d: %v", fam, err)
		}
	}
}
