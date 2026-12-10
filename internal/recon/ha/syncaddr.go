package ha

import (
	"context"
	"net/netip"
	"time"
)

// syncAddrWait is how long conntrackd's start waits for an IPv6 sync address to leave duplicate address
// detection. conntrackd binds the address as it starts and a tentative one is "Address not available":
// at boot the apply came before the address was usable and the whole apply failed into the failsafe
// state (found with an IPv6 sync link on two real boxes, HA-SYNC6-1). An IPv4 address has no such wait.
const syncAddrWait = 15 * time.Second

// Replaceable for the tests.
var (
	addrIsTentative = tentativeAddr
	syncAddrSleep   = func(ctx context.Context, d time.Duration) {
		select {
		case <-ctx.Done():
		case <-time.After(d):
		}
	}
)

// waitSyncAddr returns when the sync address is not tentative, when it was not an IPv6 address, or
// after syncAddrWait (the start then says what is wrong, as before). It says whether it had to wait.
func waitSyncAddr(ctx context.Context, local string) (waited time.Duration) {
	a, err := netip.ParseAddr(local)
	if err != nil || !a.Is6() {
		return 0
	}
	step := 100 * time.Millisecond
	for waited < syncAddrWait && addrIsTentative(a.String()) && ctx.Err() == nil {
		syncAddrSleep(ctx, step)
		waited += step
	}
	return waited
}
