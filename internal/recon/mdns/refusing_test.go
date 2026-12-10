package mdns

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// An alarm is raised while the relay refuses packets for want of room in its tables of names (A-3620): the
// refusal is the claim-limit counter rising. Quiet, and a source within its share (the controls), raise
// nothing; a source past its share does, in both families, and the alarm clears refusingClear after the
// last rise, and not before.
func TestAnAlarmWhileTheRelayRefusesForWantOfRoom(t *testing.T) {
	for _, fam := range []int{4, 6} {
		t.Run(fmt.Sprintf("v%d", fam), func(t *testing.T) {
			now := time.Unix(1_800_000_000, 0)
			s := New(slog.New(slog.NewTextHandler(io.Discard, nil)))
			s.e.core = newTestCore(fastRule())
			clock := now
			s.watch.now = func() time.Time { return clock }
			alerts := func() []string {
				var out []string
				for _, a := range s.Alerts(context.Background(), nil) {
					if strings.HasPrefix(a.Kind, "mdns-relay-refusing:") {
						out = append(out, a.Kind)
					}
				}
				return out
			}
			src := netip.MustParseAddrPort("198.51.100.77:5353")
			if fam == 6 {
				src = netip.MustParseAddrPort("[2001:db8:2::77]:5353")
			}
			if got := alerts(); len(got) != 0 {
				t.Fatalf("a quiet relay raised %v", got)
			}
			// Within the source's share: 1000 names, in packets of 32.
			for p := 0; p*32 < 1000; p++ {
				floodNames(t, s.e.core, now, fam, src, "ok", p*32, 32)
			}
			if st, _ := s.e.core.Stats("r1", now); st.Dropped[DropClaimLimit] != 0 {
				t.Fatalf("setup: %d refused within the share", st.Dropped[DropClaimLimit])
			}
			if got := alerts(); len(got) != 0 {
				t.Fatalf("a source within its share raised %v", got)
			}
			// Past it: the rest are refused.
			for p := 32; p < 40; p++ {
				floodNames(t, s.e.core, now, fam, src, "ok", p*32, 32)
			}
			if st, _ := s.e.core.Stats("r1", now); st.Dropped[DropClaimLimit] == 0 {
				t.Fatal("setup: nothing was refused past the share")
			}
			if got := alerts(); len(got) != 1 || got[0] != "mdns-relay-refusing:r1" {
				t.Fatalf("a source past its share raised %v", got)
			}
			// It stays while it is recent, and goes once the counter has not risen for the hold.
			clock = clock.Add(refusingClear - time.Second)
			if got := alerts(); len(got) != 1 {
				t.Errorf("the alarm went before its hold ended: %v", got)
			}
			clock = clock.Add(2 * time.Second)
			if got := alerts(); len(got) != 0 {
				t.Errorf("the alarm stayed past its hold: %v", got)
			}
		})
	}
}
