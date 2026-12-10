package dhcp

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	dschema "flintwall.org/flintwall/internal/schema/dhcp"
	"flintwall.org/flintwall/internal/schema/statuscheck"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/wan"
)

// The lease and prefix histories hold every value to the type their object declares (A-3590): the
// address of a lease carries its prefix length, as the client was given it, and the core used to drop it.
// Both families are read, an ended row and the current one.
func TestHistoryRowsFitTheirTypes(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir, err := store.OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	rt := wan.New(effective(t, nil).Registry, log, func() time.Time { return clock })
	cl, err := NewClients(rt, dir, log)
	if err != nil {
		t.Fatal(err)
	}
	cl.rec.Clients["wan0/4"] = &Client{Iface: "wan0", History4: []History4{
		{Interface: "wan0", Acquired: clock.Add(-2 * time.Hour), Ended: clock.Add(-time.Hour), EndReason: "released", Address: "192.0.2.51/24", Gateway: "192.0.2.1", Server: "192.0.2.2", LeaseTime: 3600, Renewals: 1},
		{Interface: "wan0", Acquired: clock.Add(-time.Hour), DownBefore: time.Minute, Address: "198.51.100.7/25", LeaseTime: 7200},
	}}
	cl.rec.Clients["wan0/6"] = &Client{Iface: "wan0", History6: []History6{
		{Interface: "wan0", Prefix: "2001:db8:66::/56", Acquired: clock.Add(-time.Hour), T1: 1800, T2: 2880, VL: 3600, PL: 1800},
	}}
	s := &Subsystem{Clients: cl, rt: rt}
	for _, p := range []string{dschema.LeaseHistoryPath, dschema.PrefixHistoryPath} {
		rows, err := s.View(context.Background(), p, nil)
		if err != nil || len(rows) == 0 {
			t.Fatalf("%s: %d rows, %v", p, len(rows), err)
		}
		o := effective(t, nil).Registry.Object(p)
		for _, r := range rows {
			seen := statuscheck.Check(t, o, r)
			key := "address"
			if p == dschema.PrefixHistoryPath {
				key = "prefix"
			}
			if !slices.Contains(seen, key) {
				t.Errorf("%s: no %s checked in %v", p, key, seen)
			}
		}
	}
}
