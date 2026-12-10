//go:build linux

package fw

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/ti-mo/conntrack"
	"github.com/ti-mo/netfilter"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/testenv"
)

// fakeDump stands in for the kernel's dumps: each call hands over flows (IPv4 and IPv6, offloaded) and
// expectations, and the first interrupted calls end marked interrupted, as NLM_F_DUMP_INTR does.
func fakeDump(t *testing.T, interrupted int) *int {
	t.Helper()
	calls := 0
	saved := dumpWalk
	t.Cleanup(func() { dumpWalk = saved })
	dumpWalk = func(sub netfilter.SubsystemID, _ []netfilter.Attribute, fn func(*conntrack.Event) bool) error {
		calls++
		if sub == netfilter.NFSubsysCTNetlinkExp {
			fn(&conntrack.Event{Expect: &conntrack.Expect{HelpName: "ftp"}})
		} else {
			for i, a := range []string{"192.0.2.10", "2001:db8::10"} {
				f := &conntrack.Flow{ID: uint32(100 + i), Status: conntrack.StatusOffload}
				f.TupleOrig.IP.SourceAddress = netip.MustParseAddr(a)
				f.TupleOrig.IP.DestinationAddress = netip.MustParseAddr(a)
				f.TupleOrig.Proto.Protocol = 17
				f.TupleReply = f.TupleOrig
				fn(&conntrack.Event{Flow: f})
			}
		}
		if calls <= interrupted {
			return errCTDumpInterrupted
		}
		return nil
	}
	return &calls
}

// A-4069: a walk of the connection table that the kernel marked interrupted is never taken as
// whole. A purge walks again until a walk held still, up to walkTries, and says what may be left when
// none did; the offloaded count and the expectations are read again and are each the last walk's, not
// a sum; the connection view says the table was changing (409, try again). IPv4 and IPv6 flows. Controls:
// a walk that held still is read once.
func TestAnInterruptedConnectionWalkIsNotTakenAsWhole(t *testing.T) {
	calls := fakeDump(t, 1)
	if n, err := countOffloaded(); err != nil || n != 2 || *calls != 2 {
		t.Errorf("an interrupted count then a whole one: %d, %v after %d walks; want 2 from the second walk", n, err, *calls)
	}
	calls = fakeDump(t, 0)
	if n, err := countOffloaded(); err != nil || n != 2 || *calls != 1 {
		t.Errorf("control: a whole walk: %d, %v after %d walks", n, err, *calls)
	}
	calls = fakeDump(t, walkTries)
	if _, err := countOffloaded(); !errors.Is(err, recon.ErrViewChanging) || *calls != walkTries {
		t.Errorf("a table that never held still: %v after %d walks", err, *calls)
	}
	calls = fakeDump(t, 1)
	if x, err := dumpExpectations(); err != nil || len(x) != 1 || *calls != 2 {
		t.Errorf("expectations: %d, %v after %d walks; want the second walk's one", len(x), err, *calls)
	}
	testenv.NeedRoot(t, "a purge sends its deletes to the kernel's connection table")
	calls = fakeDump(t, walkTries)
	matched, _, err := killWalk(func(c *Conn) bool { return true })
	if !errors.Is(err, recon.ErrViewChanging) || !strings.Contains(err.Error(), "may be left") || *calls != walkTries || matched != 2*walkTries {
		t.Errorf("a purge on a table that never held still: matched %d, %v after %d walks", matched, err, *calls)
	}
	calls = fakeDump(t, 1)
	if _, _, err := killWalk(func(c *Conn) bool { return true }); err != nil || *calls != 2 {
		t.Errorf("a purge walks again after an interrupted walk and then ends: %v after %d walks", err, *calls)
	}
	fakeDump(t, 1)
	if _, err := walkConnections(func(*Conn) bool { return true }); !errors.Is(err, recon.ErrViewChanging) {
		t.Errorf("the view's walk does not say the table was changing: %v", err)
	}
}
