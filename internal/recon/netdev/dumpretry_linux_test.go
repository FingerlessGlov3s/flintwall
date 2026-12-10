//go:build linux

package netdev

import (
	"errors"
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
)

// interrupted makes the first n calls report an interrupted dump, as the kernel does when the
// table changed mid-dump, and counts the calls.
type interrupted struct{ n, calls int }

func (i *interrupted) next() error {
	i.calls++
	if i.calls <= i.n {
		return netlink.ErrDumpInterrupted
	}
	return nil
}

func TestInterruptedDumpsAreRetried(t *testing.T) {
	cases := []struct {
		name string
		run  func(i *interrupted) error
	}{
		{"links", func(i *interrupted) error {
			execDump = func(*nl.NetlinkRequest, int, uint16) ([][]byte, error) { return nil, i.next() }
			_, err := readLinks()
			return err
		}},
		{"addresses", func(i *interrupted) error {
			addrListAll = func() ([]netlink.Addr, error) { return nil, i.next() }
			_, err := readAddrs(map[string]LinkInfo{})
			return err
		}},
		{"neighbours", func(i *interrupted) error {
			neighListAll = func(int, bool) ([]netlink.Neigh, error) { return nil, i.next() }
			_, err := readNeighs(map[string]LinkInfo{"eth0": {Index: 2}})
			return err
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			oe, oa, on := execDump, addrListAll, neighListAll
			t.Cleanup(func() { execDump, addrListAll, neighListAll = oe, oa, on })

			// Positive control: two interruptions then a clean dump succeeds.
			i := &interrupted{n: 2}
			if err := c.run(i); err != nil {
				t.Fatalf("two interruptions should be retried, got %v", err)
			}
			if i.calls < 3 {
				t.Fatalf("expected a retry, dump ran %d times", i.calls)
			}
			// A dump that is always interrupted is bounded and reported.
			i = &interrupted{n: 1 << 30}
			err := c.run(i)
			if !errors.Is(err, netlink.ErrDumpInterrupted) {
				t.Fatalf("a dump interrupted every time must be reported, got %v", err)
			}
			if i.calls != dumpTries {
				t.Fatalf("tries = %d, want %d", i.calls, dumpTries)
			}
		})
	}
}

func TestRetryDumpOtherErrorsNotRetried(t *testing.T) {
	calls := 0
	_, err := retryDump(func() (net.IP, error) { calls++; return nil, errBoom })
	if !errors.Is(err, errBoom) || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}
