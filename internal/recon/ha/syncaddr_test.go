package ha

import (
	"context"
	"testing"
	"time"
)

func TestWaitSyncAddrWaitsForDuplicateAddressDetection(t *testing.T) {
	sleeps := 0
	oldT, oldS := addrIsTentative, syncAddrSleep
	t.Cleanup(func() { addrIsTentative, syncAddrSleep = oldT, oldS })
	syncAddrSleep = func(context.Context, time.Duration) { sleeps++ }
	addrIsTentative = func(ip string) bool {
		if ip != "2001:db8:905::2" {
			t.Fatalf("asked about %s", ip)
		}
		return sleeps < 7
	}
	if w := waitSyncAddr(context.Background(), "2001:db8:905::2"); w != 700*time.Millisecond || sleeps != 7 {
		t.Fatalf("waited %s over %d sleeps, want 700ms over 7", w, sleeps)
	}
	// control: an address that is usable is not waited for, and an IPv4 address is never asked about
	sleeps = 100
	if w := waitSyncAddr(context.Background(), "2001:db8:905::2"); w != 0 {
		t.Fatalf("a usable address waited %s", w)
	}
	addrIsTentative = func(string) bool { t.Fatal("an IPv4 address was looked up"); return true }
	if w := waitSyncAddr(context.Background(), "203.0.113.2"); w != 0 {
		t.Fatalf("an IPv4 address waited %s", w)
	}
}

func TestWaitSyncAddrGivesUpAndAnAddressThatNeverComesIsNotWaitedForever(t *testing.T) {
	oldT, oldS := addrIsTentative, syncAddrSleep
	t.Cleanup(func() { addrIsTentative, syncAddrSleep = oldT, oldS })
	syncAddrSleep = func(context.Context, time.Duration) {}
	addrIsTentative = func(string) bool { return true }
	if w := waitSyncAddr(context.Background(), "2001:db8:905::2"); w != syncAddrWait {
		t.Fatalf("waited %s, want the limit %s", w, syncAddrWait)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if w := waitSyncAddr(ctx, "2001:db8:905::2"); w != 0 {
		t.Fatalf("a cancelled start waited %s", w)
	}
}
