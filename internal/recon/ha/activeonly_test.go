package ha

import (
	"context"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/ha/hatest"
)

// A box that comes up as standby holds its active-only list at once, before any transition, and
// once only; taking over releases it.
func TestActiveOnlyHeldFromBoot(t *testing.T) {
	w := newWorld(t, t.TempDir())
	w.commit(t, hatest.Pair().Set("/system/ha", hatest.M{"active-only": []any{"/ipv6/nd:lan0"}}).
		With(hatest.Row{Path: "/ipv6/nd", Fields: hatest.M{"interface": "lan0", "ra-src-address": []any{"fe80::1"}}}).Effective(t))
	w.r.take()
	ctx := context.Background()
	w.s.Poll(ctx)
	w.s.Poll(ctx)
	var held []string
	for _, l := range w.r.take() {
		if strings.HasPrefix(l, "active-only") {
			held = append(held, l)
		}
	}
	if !slices.Equal(held, []string{"active-only start=false [/ipv6/nd:lan0]"}) {
		t.Fatalf("at boot: %v", held)
	}
	for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
		w.s.HandleLine(ctx, line(id, "master"))
	}
	if got := w.r.take(); !slices.Contains(got, "active-only start=true [/ipv6/nd:lan0]") {
		t.Fatalf("takeover: %v", got)
	}
	w.s.Poll(ctx)
	for _, l := range w.r.take() {
		if strings.HasPrefix(l, "active-only") {
			t.Errorf("an active box asserted the list again: %s", l)
		}
	}
}
