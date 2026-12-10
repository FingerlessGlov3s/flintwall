//go:build linux

package chrony

import (
	"net/netip"
	"strings"
	"testing"
)

// On a kernel: the real lookup answers for the box's own loopback of each family, and the two
// probe addresses, in one line each, whatever the size of the tables.
func TestRouteSigAsksTheKernel(t *testing.T) {
	got := routeSig([]netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}, true)
	lines := strings.Split(strings.TrimSpace(got), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "127.0.0.1 ") || !strings.HasPrefix(lines[1], "::1 ") || strings.Contains(lines[0], " none") || strings.Contains(lines[1], " none") {
		t.Errorf("%q", got)
	}
	if again := routeSig([]netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}, true); again != got {
		t.Errorf("the same routes read differently:\n%s\n%s", got, again)
	}
}
