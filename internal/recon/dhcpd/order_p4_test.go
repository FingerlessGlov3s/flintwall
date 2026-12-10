package dhcpd

import (
	"strconv"
	"testing"
	"time"
)

// The order of a lease's events is Kea's, the lease's own time, before the hook's wall clock.
func TestHookOrderFollowsTheLeaseTimeNotTheHooksClock(t *testing.T) {
	t0 := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	type fam struct {
		kind, commit, release, one, many, addr string
		n                                      int
	}
	for _, f := range []fam{
		{"kea4", "leases4_committed", "lease4_release", "LEASE4_", "LEASES4_AT0_", "192.0.2.100", 4},
		{"kea6", "leases6_committed", "lease6_release", "LEASE6_", "LEASES6_AT0_", "2001:db8::100", 6},
	} {
		bind := func(at time.Time, cltt time.Time, mac string) HookMessage {
			env := map[string]string{f.many + "ADDRESS": f.addr, f.many + "HOSTNAME": "twin", f.many + "SUBNET_ID": "1",
				f.many + "VALID_LIFETIME": "600", f.many + "CLTT": strconv.FormatInt(cltt.Unix(), 10)}
			if f.n == 4 {
				env["LEASES4_SIZE"], env[f.many+"HWADDR"] = "1", mac
			} else {
				env["LEASES6_SIZE"], env[f.many+"DUID"] = "1", mac
			}
			return HookMessage{Kind: f.kind, At: at, Args: []string{"hook", f.commit}, Env: env}
		}
		release := func(at time.Time, cltt time.Time, mac string) HookMessage {
			env := map[string]string{f.one + "ADDRESS": f.addr, f.one + "SUBNET_ID": "1", f.one + "CLTT": strconv.FormatInt(cltt.Unix(), 10)}
			if f.n == 4 {
				env[f.one+"HWADDR"] = mac
			} else {
				env[f.one+"DUID"] = mac
			}
			return HookMessage{Kind: f.kind, At: at, Args: []string{"hook", f.release}, Env: env}
		}
		held := func(tb *leaseTable) (string, bool) {
			for _, l := range tb.All() {
				if l.Address == f.addr {
					return firstNonEmpty(l.MAC, l.DUID), true
				}
			}
			return "", false
		}
		serverOf := func(int, uint32) string { return "lan" }
		id1, id2 := "02:00:00:00:00:01", "02:00:00:00:00:02"
		if f.n == 6 {
			id1, id2 = "00:01:00:01:aa:bb:cc:dd:02:00:00:00:00:01", "00:01:00:01:aa:bb:cc:dd:02:00:00:00:00:02"
		}
		for _, c := range []struct {
			name string
			msgs []HookMessage
			held bool
			id   string
		}{
			// The hook of the older binding's release started later than the newer bind's (a busy box):
			// by the hook's clock it is last, by the lease's own time it is for the binding before.
			{"a release of the binding before, whose hook started later", []HookMessage{bind(t0, t0, id1), bind(t0.Add(2*time.Second), t0.Add(2*time.Second), id2), release(t0.Add(5*time.Second), t0, id1)}, true, id2},
			// The wall clock stepped back an hour between two events: the later lease wins.
			{"a bind after the clock stepped back", []HookMessage{bind(t0.Add(time.Hour), t0, id1), bind(t0, t0.Add(10*time.Second), id2)}, true, id2},
			{"a release after the clock stepped back", []HookMessage{bind(t0.Add(time.Hour), t0, id1), release(t0, t0, id1)}, false, ""},
			// The hook of the newer binding started first, within the minute (a busy box): the lease's time says
			// which is newer, and an older bind whose hook started later does not replace the newer one.
			{"a newer bind whose hook started earlier", []HookMessage{bind(t0.Add(5*time.Second), t0, id1), bind(t0.Add(3*time.Second), t0.Add(2*time.Second), id2)}, true, id2},
			{"an older bind whose hook started later", []HookMessage{bind(t0.Add(2*time.Second), t0.Add(2*time.Second), id2), bind(t0.Add(5*time.Second), t0, id1)}, true, id2},
			// Controls: the release of the binding held, later by both clocks, still ends it; and an
			// older bind that arrives late is still dropped.
			{"control: the release of the held binding", []HookMessage{bind(t0, t0, id1), release(t0.Add(time.Second), t0, id1)}, false, ""},
			{"control: an older bind arriving late", []HookMessage{bind(t0.Add(2*time.Second), t0.Add(2*time.Second), id2), bind(t0, t0, id1)}, true, id2},
		} {
			tb := newLeaseTable("", 100, func() time.Time { return t0 })
			for _, m := range c.msgs {
				tb.apply(m, serverOf)
			}
			id, ok := held(tb)
			if ok != c.held || (ok && id != c.id) {
				t.Errorf("v%d %s: held %v by %q, want %v by %q", f.n, c.name, ok, id, c.held, c.id)
			}
		}
		// Past the stamps' life the table's own lease time still refuses a release of an older binding.
		tb := newLeaseTable("", 100, func() time.Time { return t0 })
		tb.apply(bind(t0.Add(2*time.Second), t0.Add(2*time.Second), id2), serverOf)
		tb.mu.Lock()
		tb.stamps = nil
		tb.mu.Unlock()
		tb.apply(release(t0.Add(3*time.Second), t0, id1), serverOf)
		if id, ok := held(tb); !ok || id != id2 {
			t.Errorf("v%d: a release of the older binding, after the stamps were forgotten: held %v by %q", f.n, ok, id)
		}
	}
}

// A stamp is forgotten by its age however few there are, by the process's own clock.
func TestStampsAreForgottenByAge(t *testing.T) {
	t0 := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	tb := newLeaseTable("", 100, func() time.Time { return t0 })
	tb.mu.Lock()
	tb.stampLocked("a", t0, t0)
	tb.stamps["a"] = stamp{at: t0, cltt: t0, seen: time.Now().Add(-2 * time.Minute)}
	tb.stampSweep = time.Time{}
	tb.stampLocked("b", t0, t0)
	_, oldKept := tb.stamps["a"]
	_, newKept := tb.stamps["b"]
	tb.mu.Unlock()
	if oldKept || !newKept {
		t.Errorf("old kept %v, new kept %v", oldKept, newKept)
	}
}
