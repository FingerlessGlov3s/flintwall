//go:build linux

package netdev

import (
	"net"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// What a probe's error says: a firewall that drops the probe (EPERM from the output hook) and
// a socket set up wrong (EINVAL) aren't a missing route. The controls: no route is still no-route.
func TestProbeErrorsSayWhatHappened(t *testing.T) {
	wrap := func(e error) error {
		return &net.OpError{Op: "write", Net: "ip6:ipv6-icmp", Err: os.NewSyscallError("sendto", e)}
	}
	for _, c := range []struct {
		err  error
		want string
	}{
		{wrap(unix.EPERM), "blocked-by-firewall"},
		{wrap(unix.EINVAL), "invalid-argument"},
		{wrap(unix.ENETUNREACH), "no-route"},
		{wrap(unix.EHOSTUNREACH), "no-route"},
		{wrap(unix.ENODEV), "interface-missing"},
	} {
		if got := errWord(c.err); !strings.HasPrefix(got, c.want) {
			t.Errorf("%v: %q, want %s", c.err, got, c.want)
		}
	}
}
