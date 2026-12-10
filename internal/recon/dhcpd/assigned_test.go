package dhcpd

import (
	"strconv"
	"testing"
	"time"
)

// The leases a network shows as active are counted from the lease table, so a lease added, renewed,
// renamed, taken by another client, released twice or released unseen never moves the count below
// what is held. Kea's own counter showed -3 once. The model is a set of addresses kept beside the
// table; the count is read after every step. The control is a lease in another subnet and one that
// is not bound, which a count of everything would include.
func TestAssignedIsCountedFromTheLeaseSet(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	tb := newLeaseTable("", 100, func() time.Time { return now })
	s := &Subsystem{leases: tb}
	mk := func(addr, mac, host string, sub uint32) Lease {
		return Lease{Family: 4, Address: addr, Type: "address", State: "bound", MAC: mac, Hostname: host, SubnetID: sub, Valid: 600, CLTT: now, Start: now}
	}
	held := map[string]bool{}
	check := func(step string, want int64) {
		t.Helper()
		if got := s.assigned(4, []uint32{1}, "address"); got != want {
			t.Errorf("%s: %d assigned, want %d", step, got, want)
		}
		if got, n := s.assigned(4, []uint32{1}, "address"), int64(len(held)); got != n {
			t.Errorf("%s: %d assigned, the set holds %d", step, got, n)
		}
	}
	add := func(l Lease) {
		tb.mu.Lock()
		tb.upsertLocked(l, false)
		tb.mu.Unlock()
		if l.SubnetID == 1 && l.State == "bound" {
			held[l.Address] = true
		}
	}
	del := func(addr string) {
		tb.mu.Lock()
		tb.removeLocked(4, addr, "released")
		tb.mu.Unlock()
		delete(held, addr)
	}
	check("empty", 0)
	// Released with nothing held: Kea's counter goes to -1 here, the set stays at 0.
	del("192.0.2.50")
	check("a release of nothing", 0)
	add(mk("192.0.2.50", "02:00:00:00:00:01", "laptop1", 1))
	add(mk("192.0.2.51", "02:00:00:00:00:02", "twin", 1))
	add(mk("192.0.2.52", "02:00:00:00:00:03", "twin", 1)) // a duplicate name is still a lease
	check("three leases", 3)
	add(mk("192.0.2.50", "02:00:00:00:00:01", "renamed", 1)) // the same client, a new name
	check("a rename", 3)
	add(mk("192.0.2.50", "02:00:00:00:00:09", "other", 1)) // another client at the address
	check("another client at the address", 3)
	// Controls: another subnet and an offer are not counted in subnet 1.
	add(mk("198.51.100.5", "02:00:00:00:00:04", "far", 2))
	off := mk("192.0.2.70", "02:00:00:00:00:05", "offered", 1)
	off.State = "offered"
	add(off)
	check("a lease in another subnet and an offer", 3)
	if got := s.assigned(4, []uint32{2}, "address"); got != 1 {
		t.Errorf("subnet 2: %d, want 1", got)
	}
	if got := s.assigned(6, []uint32{1}, "address"); got != 0 {
		t.Errorf("the other family: %d, want 0", got)
	}
	del("192.0.2.51")
	del("192.0.2.51") // twice
	check("a lease released twice", 2)
	del("192.0.2.50")
	del("192.0.2.52")
	del("192.0.2.52")
	del("192.0.2.99")
	check("all released and more", 0)
}

// Kea runs its hook for each event without waiting, so a release can reach the core after the lease
// its client took next at the same address. Each message carries when its hook started: the core
// applies them as Kea ran them, whatever order they arrive in (dns-conflicts-2026-11-21.md: the
// lease went missing from the table and its name went to the next claimant). The in-order run and a
// release that really is last are the controls: those do end the lease.
func TestHookEventsAreAppliedInTheOrderKeaRanThem(t *testing.T) {
	t0 := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	bind := func(at time.Time, mac string) HookMessage {
		return HookMessage{Kind: "kea4", At: at, Args: []string{"hook", "leases4_committed"}, Env: map[string]string{
			"LEASES4_SIZE": "1", "LEASES4_AT0_ADDRESS": "192.0.2.100", "LEASES4_AT0_HWADDR": mac, "LEASES4_AT0_HOSTNAME": "twin",
			"LEASES4_AT0_SUBNET_ID": "1", "LEASES4_AT0_VALID_LIFETIME": "600", "LEASES4_AT0_CLTT": strconv.FormatInt(at.Unix(), 10)}}
	}
	release := func(at time.Time, mac string) HookMessage {
		return HookMessage{Kind: "kea4", At: at, Args: []string{"hook", "lease4_release"}, Env: map[string]string{
			"LEASE4_ADDRESS": "192.0.2.100", "LEASE4_HWADDR": mac, "LEASE4_SUBNET_ID": "1"}}
	}
	expire := func(at time.Time, mac string) HookMessage {
		return HookMessage{Kind: "kea4", At: at, Args: []string{"hook", "lease4_expire"}, Env: map[string]string{
			"LEASE4_ADDRESS": "192.0.2.100", "LEASE4_HWADDR": mac, "LEASE4_SUBNET_ID": "1"}}
	}
	mac := "02:00:00:00:00:01"
	held := func(tb *leaseTable) bool {
		for _, l := range tb.All() {
			if l.Address == "192.0.2.100" {
				return true
			}
		}
		return false
	}
	serverOf := func(int, uint32) string { return "lan" }
	for _, c := range []struct {
		name string
		msgs []HookMessage // in the order they arrive
		held bool
	}{
		{"in order: bound, released, bound", []HookMessage{bind(t0, mac), release(t0.Add(time.Second), mac), bind(t0.Add(2*time.Second), mac)}, true},
		{"the release arrives after the next bind", []HookMessage{bind(t0, mac), bind(t0.Add(2*time.Second), mac), release(t0.Add(time.Second), mac)}, true},
		{"control: the release really is last", []HookMessage{bind(t0, mac), bind(t0.Add(2*time.Second), mac), release(t0.Add(3*time.Second), mac)}, false},
		{"control: in order, released", []HookMessage{bind(t0, mac), release(t0.Add(time.Second), mac)}, false},
		// An expiry of the binding before, run by Kea after the client bound again: the lease has time left.
		{"an expiry of the binding before arrives after the next bind", []HookMessage{bind(t0, mac), bind(t0.Add(2*time.Second), mac), expire(t0.Add(3*time.Second), mac)}, true},
		{"control: the expiry is of the lease held, whose time has run out", []HookMessage{bind(t0.Add(-time.Hour), mac), expire(t0.Add(3*time.Second), mac)}, false},
		{"a bind arrives after the release that followed it", []HookMessage{release(t0.Add(time.Second), mac), bind(t0, mac)}, false},
	} {
		tb := newLeaseTable("", 100, func() time.Time { return t0 })
		for _, m := range c.msgs {
			tb.apply(m, serverOf)
		}
		if got := held(tb); got != c.held {
			t.Errorf("%s: held %v, want %v", c.name, got, c.held)
		}
	}
}
