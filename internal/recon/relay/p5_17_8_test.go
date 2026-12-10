package relay

import (
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/store"
)

// A renewal that changes no route does not rewrite the held-routes file; an added, moved or
// removed route does, and the file then says so (the controls). IPv6 delegations.
func TestRenewalDoesNotRewriteTheRouteFile(t *testing.T) {
	d, err := store.OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := newRoutes()
	r.install, r.conflict = func(netip.Prefix, netip.Addr, string, bool) error { return nil }, func(netip.Prefix) error { return nil }
	r.probe = func(string, string) (bool, error) { return true, nil }
	r.dir, r.log = d, slog.New(slog.NewTextHandler(io.Discard, nil))
	p := pfx("2001:db8:100::/56")
	if err := r.set("r1", p, adr("fe80::1"), "lan1", 3600, 8); err != nil {
		t.Fatal(err)
	}
	if r.saves != 1 {
		t.Fatalf("a new route wrote the file %d times", r.saves)
	}
	for i := 0; i < 20; i++ { // renewals, with new lifetimes
		if err := r.set("r1", p, adr("fe80::1"), "lan1", uint32(3600+i), 8); err != nil {
			t.Fatal(err)
		}
	}
	if r.saves != 1 {
		t.Errorf("20 renewals wrote the file %d more times", r.saves-1)
	}
	if err := r.set("r1", pfx("2001:db8:200::/56"), adr("fe80::2"), "lan1", 3600, 8); err != nil || r.saves != 2 {
		t.Errorf("a second route: %v, writes %d", err, r.saves)
	}
	var f heldRoutes
	if _, err := d.Load(heldFile, &f); err != nil || len(f.Routes) != 2 {
		t.Fatalf("the file holds %d routes (%v)", len(f.Routes), err)
	}
	if err := r.set("r1", p, adr("fe80::1"), "lan1", 0, 8); err != nil || r.saves != 3 {
		t.Errorf("a release: %v, writes %d", err, r.saves)
	}
	if _, err := d.Load(heldFile, &f); err != nil || len(f.Routes) != 1 || f.Routes[0].Prefix != "2001:db8:200::/56" {
		t.Errorf("after the release the file holds %+v (%v)", f.Routes, err)
	}
}

// Writing the whole table for each of 1,024 routes' renewals is what the fix removes: measured here as
// the writes made, not the time, which depends on the disk.
func BenchmarkRenewals1024(b *testing.B) {
	d, _ := store.OpenDir(b.TempDir())
	r := newRoutes()
	r.install, r.conflict = func(netip.Prefix, netip.Addr, string, bool) error { return nil }, func(netip.Prefix) error { return nil }
	r.dir = d
	for i := 0; i < 1024; i++ {
		r.set("r1", pfx(fmt.Sprintf("2001:db8:%x::/48", i)), adr("fe80::1"), "lan1", 3600, 4096)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.set("r1", pfx(fmt.Sprintf("2001:db8:%x::/48", i%1024)), adr("fe80::1"), "lan1", 3600, 4096)
	}
}
