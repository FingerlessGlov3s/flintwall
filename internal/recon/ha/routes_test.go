package ha

import (
	"context"
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/ha/hatest"
	"flintwall.org/flintwall/internal/ha/role"
)

// The routes' role is standby on a fresh box, active after a takeover, and standby again the moment
// a planned failover runs its give-up steps, before keepalived says so; each change reconciles.
func TestRouteRole(t *testing.T) {
	w := newWorld(t, t.TempDir())
	if w.s.Role() != "" {
		t.Fatalf("before HA: %q", w.s.Role())
	}
	w.commit(t, hatest.Pair().Effective(t))
	if w.s.Role() != "standby" {
		t.Fatalf("a fresh box: %q", w.s.Role())
	}
	ctx := context.Background()
	for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
		w.s.HandleLine(ctx, line(id, "master"))
	}
	if w.s.Role() != "active" || !slices.Contains(w.r.take(), "routes active=true") {
		t.Fatalf("after takeover: %q", w.s.Role())
	}
	w.s.SetReplica(&fakeReplica{peer: role.Peer{Reachable: true, Role: "standby", Priority: 100}})
	w.s.Poll(ctx)
	if _, err := w.s.Action(ctx, "/system/ha", "failover", nil, "", nil); err != nil {
		t.Fatal(err)
	}
	if w.s.Role() != "standby" {
		t.Errorf("after a planned failover, before keepalived's event: %q", w.s.Role())
	}
}
