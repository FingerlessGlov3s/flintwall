package dhcpd

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A registration keeps its type and its source when the resync reads Kea's store, which lists it
// as a plain address lease without the source. The address lease beside it, never registered, is
// the control: it stays an address. Found by T-DNS-17 on a net VM: the row said type=address.
func TestResyncKeepsARegistration(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	tb := newLeaseTable("", 100, func() time.Time { return now })
	reg := Lease{Family: 6, Address: "2001:db8:0:100::beef", Type: "registered", State: "registered", DUID: "00:03:00:01:02:00:00:00:00:01",
		MAC: "02:00:00:00:00:01", Valid: 7200, CLTT: now, Remote: "2001:db8:0:100::beef"}
	tb.upsertLocked(reg, false)
	plain := Lease{Family: 6, Address: "2001:db8:0:100::1000", Type: "address", State: "bound", DUID: reg.DUID, MAC: reg.MAC, IAID: 1,
		Valid: 3600, CLTT: now, Remote: "fe80::1"}
	tb.upsertLocked(plain, false)
	fromStore := func(l Lease) Lease {
		l.Type, l.State, l.Remote = "address", "bound", ""
		return l
	}
	tb.sync(6, []Lease{fromStore(reg), fromStore(plain)})
	got := map[string]Lease{}
	for _, l := range tb.All() {
		got[l.Address] = l
	}
	if l := got[reg.Address]; l.Type != "registered" || l.State != "registered" || l.Remote != reg.Address {
		t.Errorf("the registration after a resync: %+v", l)
	}
	if l := got[plain.Address]; l.Type != "address" || l.Remote != "fe80::1" {
		t.Errorf("the address lease after a resync: %+v", l)
	}
	// A renewal from the store, a later CLTT, keeps it too.
	later := fromStore(reg)
	later.CLTT = now.Add(time.Minute)
	tb.sync(6, []Lease{later, fromStore(plain)})
	for _, l := range tb.All() {
		if l.Address == reg.Address && l.Type != "registered" {
			t.Errorf("the registration after a renewal in the store: %+v", l)
		}
	}
}

// A registration from the lease hook is known by Kea's state for it or by ADDR-REG-INFORM, the
// query that made it, whichever Kea gives; a lease from a REQUEST is an address, the control.
func TestHookKnowsARegistration(t *testing.T) {
	base := map[string]string{"LEASES6_AT0_ADDRESS": "2001:db8:0:100::beef", "LEASES6_AT0_TYPE": "IA_NA", "LEASES6_AT0_DUID": "00:03:00:01:02:00:00:00:00:01"}
	for _, c := range []struct {
		env  map[string]string
		want string
	}{
		{map[string]string{"QUERY6_TYPE": "REQUEST", "LEASES6_AT0_STATE": "default"}, "address"},
		{map[string]string{"QUERY6_TYPE": "ADDR-REG-INFORM"}, "registered"},
		{map[string]string{"QUERY6_TYPE": "36"}, "registered"},
		{map[string]string{"QUERY6_TYPE": "UNKNOWN", "LEASES6_AT0_STATE": "registered"}, "registered"},
		{map[string]string{"LEASES6_AT0_STATE": "4"}, "registered"},
	} {
		env := map[string]string{}
		for k, v := range base {
			env[k] = v
		}
		for k, v := range c.env {
			env[k] = v
		}
		if l := leaseFromEnv(env, "LEASES6_AT0_", 6); l.Type != c.want || (c.want == "registered") != (l.State == "registered") {
			t.Errorf("%v: type %s, state %s, want %s", c.env, l.Type, l.State, c.want)
		}
	}
}

// A client binding again after its lease ended takes nothing from the ended one: Kea's store keeps
// a released lease, which the resync reads back, and a new binding with no name of its own must not
// get the old one's (found by T-DNS-16's break checks on a net VM: "a client with no name:
// invalid-name", the name being the previous client's "wpad"). A renewal of a held lease with no
// name in the message keeps its name, the control.
func TestNewBindingTakesNoNameFromAnEndedLease(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	tb := newLeaseTable("", 100, func() time.Time { return now })
	mac := "02:00:00:00:00:01"
	bound := Lease{Family: 4, Address: "192.0.2.100", Type: "address", State: "bound", MAC: mac, Hostname: "wpad", Valid: 600, CLTT: now}
	tb.upsertLocked(bound, false)
	renewal := bound
	renewal.Hostname, renewal.CLTT = "", now.Add(time.Minute)
	tb.upsertLocked(renewal, true)
	if l := tb.All()[0]; l.Hostname != "wpad" {
		t.Errorf("a renewal with no name lost the binding's: %+v", l)
	}
	released := bound
	released.State, released.CLTT = "released", now.Add(2*time.Minute)
	tb.sync(4, []Lease{released})
	again := bound
	again.Hostname, again.CLTT = "", now.Add(3*time.Minute)
	tb.upsertLocked(again, false)
	if l := tb.All()[0]; l.Hostname != "" || l.State != "bound" {
		t.Errorf("a new binding after the lease ended: %+v", l)
	}
}

// pdMsg is a Kea lease6 hook message for a delegated prefix, as the hook script sends it.
func pdMsg(point, remote, iface string, relayed bool) HookMessage {
	env := map[string]string{
		"QUERY6_IFACE_NAME": iface, "QUERY6_REMOTE_ADDR": remote,
		"LEASE6_ADDRESS": "2001:db8:100::", "LEASE6_PREFIX_LEN": "56", "LEASE6_TYPE": "IA_PD",
		"LEASE6_DUID": "00:03:00:01:02:00:00:00:00:01", "LEASE6_IAID": "7", "LEASE6_SUBNET_ID": "1",
		"LEASE6_VALID_LIFETIME": "7200", "LEASE6_PREFERRED_LIFETIME": "3600",
		"LEASES6_SIZE": "1", "DELETED_LEASES6_SIZE": "0",
		"LEASES6_AT0_ADDRESS": "2001:db8:100::", "LEASES6_AT0_PREFIX_LEN": "56", "LEASES6_AT0_TYPE": "IA_PD",
		"LEASES6_AT0_DUID": "00:03:00:01:02:00:00:00:00:01", "LEASES6_AT0_IAID": "7", "LEASES6_AT0_SUBNET_ID": "1",
		"LEASES6_AT0_VALID_LIFETIME": "7200",
	}
	if relayed {
		env["QUERY6_RELAYED"], env["QUERY6_RELAY_LINK_ADDR"] = "true", "2001:db8:ffff::1"
	}
	return HookMessage{Kind: "kea6", Args: []string{"hook", point}, Env: env}
}

func routerOf(t *testing.T, tb *leaseTable) Lease {
	t.Helper()
	var out []Lease
	for _, l := range tb.All() {
		if l.Type == "prefix" {
			out = append(out, l)
		}
	}
	if len(out) != 1 {
		t.Fatalf("want one delegation, got %+v", tb.All())
	}
	return out[0]
}

// A delegation's route follows the router it was established with. A renew naming the same
// DUID and IAID from another link-local address, or from another interface, must not move it; the
// refusal is visible. The renew from the established router, and a new binding after the lease ended,
// are the controls: they work.
func TestPDRouterIsNotMovedByARenewFromAnotherSource(t *testing.T) {
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	tb := newLeaseTable("", 100, func() time.Time { return now })
	var warned []string
	tb.warn = func(msg string, args ...any) { warned = append(warned, msg) }
	serverOf := func(int, uint32) string { return "lan" }

	tb.apply(pdMsg("leases6_committed", "fe80::1", "lan0", false), serverOf)
	if l := routerOf(t, tb); l.Router != "fe80::1" || l.Iface != "lan0" {
		t.Fatalf("the established router: %+v", l)
	}
	// Positive control: a renew from the same router works and is not an alarm.
	tb.apply(pdMsg("lease6_renew", "fe80::1", "lan0", false), serverOf)
	if l := routerOf(t, tb); l.Router != "fe80::1" || l.RouterNote != "" || l.Renewals != 1 || len(warned) != 0 {
		t.Fatalf("a renew from the established router: %+v warned %v", l, warned)
	}
	// The attack: another host's link-local address, and the same address on another interface.
	for _, c := range []struct{ remote, iface string }{{"fe80::bad", "lan0"}, {"fe80::1", "lan1"}} {
		tb.apply(pdMsg("lease6_renew", c.remote, c.iface, false), serverOf)
		tb.apply(pdMsg("lease6_rebind", c.remote, c.iface, false), serverOf)
		l := routerOf(t, tb)
		if l.Router != "fe80::1" || l.Iface != "lan0" {
			t.Errorf("a renew from %s on %s moved the route to %s on %s", c.remote, c.iface, l.Router, l.Iface)
		}
		if l.RouterNote == "" {
			t.Errorf("a renew from %s on %s was refused silently: %+v", c.remote, c.iface, l)
		}
	}
	if len(warned) == 0 {
		t.Errorf("nothing was logged")
	}
	// A source that is not link-local is no router.
	fresh := newLeaseTable("", 100, func() time.Time { return now })
	fresh.apply(pdMsg("leases6_committed", "2001:db8::bad", "lan0", false), serverOf)
	if l := routerOf(t, fresh); l.Router != "" {
		t.Errorf("a global source became the router: %+v", l)
	}
	// Control: when the lease has ended, the next binding takes its router from its own exchange.
	tb.apply(pdMsg("lease6_release", "fe80::1", "lan0", false), serverOf)
	tb.apply(pdMsg("leases6_committed", "fe80::2", "lan0", false), serverOf)
	if l := routerOf(t, tb); l.Router != "fe80::2" || l.RouterNote != "" {
		t.Errorf("a new binding after release: %+v", l)
	}
}

// Relayed: the router is not taken from the relay's source at all, so a forged relayed renew does
// not move an established route either, and a relayed binding has no router of its own.
func TestPDRouterRelayed(t *testing.T) {
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	tb := newLeaseTable("", 100, func() time.Time { return now })
	serverOf := func(int, uint32) string { return "lan" }
	tb.apply(pdMsg("leases6_committed", "fe80::1", "lan0", false), serverOf)
	tb.apply(pdMsg("lease6_renew", "fe80::bad", "lan0", true), serverOf)
	if l := routerOf(t, tb); l.Router != "fe80::1" {
		t.Errorf("a relayed renew moved the route: %+v", l)
	}
	rel := newLeaseTable("", 100, func() time.Time { return now })
	rel.apply(pdMsg("leases6_committed", "fe80::bad", "lan0", true), serverOf)
	if l := routerOf(t, rel); l.Router != "" {
		t.Errorf("a relayed binding took a router from the relay's source: %+v", l)
	}
}

// A-1381: Kea's script hook doesn't say a DHCPv6 message was relayed, so a delegation's first message
// is looked up in Kea's store. A relay sending from its link-local address is then no router. The
// controls: the store saying the message was direct gives the router, as does no store lookup at all;
// a store that can't be read gives none yet.
func TestPDRouterRelayedFromTheStore(t *testing.T) {
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	serverOf := func(int, uint32) string { return "lan" }
	run := func(store func(Lease) (string, bool)) Lease {
		tb := newLeaseTable("", 100, func() time.Time { return now })
		tb.storeRelay = store
		// The hook's environment has no relay information: relayed is false, as Kea's really is.
		tb.apply(pdMsg("leases6_committed", "fe80::bad", "lan0", false), serverOf)
		return routerOf(t, tb)
	}
	if l := run(func(Lease) (string, bool) { return "2001:db8:ffff::1", true }); l.Router != "" || l.Relay != "2001:db8:ffff::1" {
		t.Errorf("a delegation relayed from a link-local source took the relay as its router: %+v", l)
	}
	if l := run(func(Lease) (string, bool) { return "", true }); l.Router != "fe80::bad" {
		t.Errorf("a direct delegation, as the store says: %+v", l)
	}
	if l := run(nil); l.Router != "fe80::bad" {
		t.Errorf("with no store lookup the hook's source is the router: %+v", l)
	}
	if l := run(func(Lease) (string, bool) { return "", false }); l.Router != "" {
		t.Errorf("a store that can't be read gave a router: %+v", l)
	}
}

// T-DHCP6-16 (A-1357): a delegation's message from a new link-local source makes the table probe the
// established router. A router that is gone hands the route to the new source at once and publishes
// the move; one that answers keeps the route and the lease's alarm names both addresses; one that
// can't be probed is treated as answering (fail closed). One probe runs however many messages
// arrive while it does. IPv6 only: DHCPv4 has no delegation.
func TestPDRouterMovesOnlyWhenTheOldOneIsGone(t *testing.T) {
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	serverOf := func(int, uint32) string { return "lan" }
	type probed struct{ router, iface string }
	run := func(t *testing.T, alive bool, perr error, newSource string) (*leaseTable, []Event, []probed) {
		tb := newLeaseTable("", 100, func() time.Time { return now })
		var mu sync.Mutex
		var evs []Event
		var calls []probed
		tb.emit = func(e Event) { mu.Lock(); evs = append(evs, e); mu.Unlock() }
		release := make(chan struct{})
		tb.probe = func(r, i string) (bool, error) {
			mu.Lock()
			calls = append(calls, probed{r, i})
			mu.Unlock()
			<-release
			return alive, perr
		}
		tb.apply(pdMsg("leases6_committed", "fe80::1", "lan0", false), serverOf)
		mu.Lock()
		evs = nil
		mu.Unlock()
		// A burst from the new source while the probe is out.
		for i := 0; i < 3; i++ {
			tb.apply(pdMsg("lease6_renew", newSource, "lan0", false), serverOf)
		}
		if l := routerOf(t, tb); l.Router != "fe80::1" || l.RouterNote != "" {
			t.Fatalf("while the probe was out the route was %+v", l)
		}
		close(release)
		deadline := time.Now().Add(5 * time.Second)
		for {
			l := routerOf(t, tb)
			if l.Router != "fe80::1" || l.RouterNote != "" || time.Now().After(deadline) {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		return tb, append([]Event(nil), evs...), append([]probed(nil), calls...)
	}
	t.Run("the old router is gone", func(t *testing.T) {
		tb, evs, calls := run(t, false, nil, "fe80::2")
		l := routerOf(t, tb)
		if l.Router != "fe80::2" || l.Iface != "lan0" || l.RouterNote != "" {
			t.Errorf("the route did not move: %+v", l)
		}
		if len(calls) != 1 || calls[0] != (probed{"fe80::1", "lan0"}) {
			t.Errorf("probes: %v", calls)
		}
		moved := false
		for _, e := range evs {
			moved = moved || e.Kind == "dhcp.lease.changed" && e.Reason == "router moved" && e.Lease.Router == "fe80::2"
		}
		if !moved {
			t.Errorf("no move was published: %+v", evs)
		}
		// The next renew from the new router is the established router's, and raises nothing.
		var extra atomic.Int32
		tb.mu.Lock()
		tb.probe = func(string, string) (bool, error) { extra.Add(1); return true, nil }
		tb.mu.Unlock()
		tb.apply(pdMsg("lease6_renew", "fe80::2", "lan0", false), serverOf)
		time.Sleep(50 * time.Millisecond)
		if l := routerOf(t, tb); l.Router != "fe80::2" || l.RouterNote != "" || extra.Load() != 0 {
			t.Errorf("a renew after the move: %+v, %d probes", l, extra.Load())
		}
	})
	t.Run("the old router answers", func(t *testing.T) {
		tb, _, calls := run(t, true, nil, "fe80::bad")
		l := routerOf(t, tb)
		if l.Router != "fe80::1" || !strings.Contains(l.RouterNote, "fe80::bad") || !strings.Contains(l.RouterNote, "fe80::1") {
			t.Errorf("the route moved or the alarm doesn't name both: %+v", l)
		}
		if len(calls) != 1 {
			t.Errorf("probes: %v", calls)
		}
	})
	t.Run("the probe failed", func(t *testing.T) {
		tb, _, _ := run(t, false, errors.New("no such interface"), "fe80::bad")
		l := routerOf(t, tb)
		if l.Router != "fe80::1" || !strings.Contains(l.RouterNote, "could not be checked") {
			t.Errorf("a failed probe moved the route or raised nothing: %+v", l)
		}
	})
}
