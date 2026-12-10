package dhcpd

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// The parts of the measurement that differ between the code before A-1359 and after it.

func measureSock(tb testing.TB, l4 []Lease4, l6 []Lease6) string { return pagedSock(tb, l4, l6) }

func measureRead(ctx context.Context, t *leaseTable, sock string, fam int, serverOf func(int, uint32) string) error {
	return readStore(ctx, t, Control{Socket: sock}, fam, LeasePage, serverOf)
}

func startWorker(ctx context.Context, s *Subsystem) { go s.followWorker(ctx) }

// waitIdle waits until the follow worker has made its last pass, and says when that was.
func waitIdle(s *Subsystem) time.Time {
	last, since := s.passes.Load(), time.Now()
	for time.Since(since) < 500*time.Millisecond {
		time.Sleep(20 * time.Millisecond)
		if p := s.passes.Load(); p != last {
			last, since = p, time.Now()
		}
	}
	fmt.Println("MEASURE follow passes:", last)
	return since
}
