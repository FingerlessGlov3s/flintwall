package web_test

import (
	"context"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipcfg"
	"flintwall.org/flintwall/internal/schema/routing"
	"flintwall.org/flintwall/internal/schema/services"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// This part of the tour box (ui/e2e/uxm3.mjs, T-UI-40, A-5260 to A-5269). It answers, through the real
// core, the status of the singletons the web UI must read at their own path (the clock and the time client; the
// resources object is the platform producer's own, as it is for the tour's other parts), a lease's address the DHCP
// client made, and a health check with three targets. The values are made up, of the documentation's ranges.

const (
	uxm3LeaseID    = "dhcp4-01TOURM3LEASE0000000000000"
	uxm3LeaseOwner = "/ip/dhcp-client eth1"
	uxm3Check      = "wan-check"
	uxm3Check6     = "wan-check6"
)

func uxm3TourObjects() []*schema.Object {
	ntp := services.NTPClient
	// The certificates it trusts are named, as the tour's other objects name theirs, the certificate object not being here.
	ntp.Fields = append([]schema.Field(nil), ntp.Fields...)
	for i := range ntp.Fields {
		if ntp.Fields[i].Name == "trusted-certs" {
			ntp.Fields[i].Type = schema.List(schema.String(64), 16)
		}
	}
	return []*schema.Object{&ipcfg.Address, &routing.Check, &routing.Table, &ntp}
}

type uxm3StandIn struct{}

func (uxm3StandIn) Name() string                                      { return "uxm3-tour" }
func (uxm3StandIn) DependsOn() []string                               { return nil }
func (uxm3StandIn) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (uxm3StandIn) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (uxm3StandIn) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (uxm3StandIn) Check(context.Context, []recon.Op) error           { return nil }
func (uxm3StandIn) Apply(context.Context, []recon.Op) error           { return nil }
func (uxm3StandIn) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (uxm3StandIn) StatusPaths() []string {
	return []string{system.ClockPath, services.NTPClientPath, ipcfg.Address.Path, routing.Check.Path}
}

func (uxm3StandIn) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	now := time.Now().UTC()
	switch row.Path() {
	case system.ClockPath:
		return map[string]any{"time": now.Format("15:04:05"), "date": now.Format("2006-01-02"), "gmt-offset": "+00:00", "dst-active": false,
			"synced": true, "kernel-sync": true, "max-error": "16 ms", "est-error": "1 ms", "rtc-present": false, "clock-source": "tsc",
			"time-source-at-boot": "floor", "tzdata": "2026b"}, nil
	case services.NTPClientPath:
		return map[string]any{"status": "synchronised", "synced-server": "192.0.2.123", "stratum": "2", "offset": "0.000012", "frequency": "1.5", "leap-status": "Normal"}, nil
	case ipcfg.Address.Path:
		// What the kernel read says of a lease's address: one of its own, so static and not dynamic. The core knows who
		// published it and says so over this (A-5261).
		return map[string]any{"present": true, "dynamic": false, "owner": "static", "family": "ipv4", "actual-interface": "eth1", "vrf": "main"}, nil
	case routing.Check.Path:
		return uxm3CheckStatus(row.Get("name").Str() == uxm3Check6), nil
	}
	return map[string]any{}, nil
}

// uxm3CheckStatus is a check with three targets, two of them failing, and the fields a measurement leaves empty.
func uxm3CheckStatus(v6 bool) map[string]any {
	a1, a2, a3 := "198.51.100.1", "198.51.100.2", "198.51.100.3"
	if v6 {
		a1, a2, a3 = "2001:db8:fe::1", "2001:db8:fe::2", "2001:db8:fe::3"
	}
	target := func(addr, state, errw string, lat string, loss float64, fails, oks int) map[string]any {
		r := map[string]any{"target": addr, "state": state, "last-probe": "2026-12-06T03:00:00Z " + map[bool]string{true: "ok", false: "failed"}[errw == ""],
			"latency-avg": lat, "loss": loss, "consecutive-failures": fails, "consecutive-successes": oks, "sent": 120, "received": 118 - fails}
		if errw != "" {
			r["last-error"] = errw
		} else {
			r["latency"] = lat
		}
		return r
	}
	return map[string]any{
		"state": "down", "last-change": "2026-12-06T03:00:00Z", "last-probe": "2026-12-06T03:00:00Z failed", "last-error": "timeout",
		"latency": "", "latency-avg": "", "latency-min": "", "latency-max": "", "jitter": "", "loss": 66.0, "sent": 360, "received": 120, "probes-done": 360,
		"probes-failed": 240, "last-http-status": 0, "consecutive-failures": 4, "consecutive-successes": 0, "drives": "", "probe-path": "",
		"quorum": "2 of 3 targets failing (down at 2 failing, up at 2 passing)",
		"targets": []map[string]any{
			target(a1, "down", "timeout", "", 100, 8, 0),
			target(a2, "up", "", "269us", 0, 0, 40),
			target(a3, "down", "no-route", "", 100, 8, 0),
		},
	}
}

// uxm3TourRows are the rows of the part: an address of the configuration (the control for the lease's, which the layer
// publishes) and a health check with three targets of both families.
func uxm3TourRows(b *testbox.Box, root commit.Actor, c string) {
	b.Add(root, c, ipcfg.Address.Path, testbox.F{"address": "203.0.113.9/24", "interface": "ether3"})
	b.Add(root, c, routing.Check.Path, testbox.F{"name": uxm3Check, "target": []any{"198.51.100.1", "198.51.100.2", "198.51.100.3"}})
	b.Add(root, c, routing.Check.Path, testbox.F{"name": uxm3Check6, "target": []any{"2001:db8:fe::1", "2001:db8:fe::2", "2001:db8:fe::3"}})
}
