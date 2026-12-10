package dhcpd

import (
	"context"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/compile/kea"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// When Kea's statistics cannot be read, the server row has no counters (a 0 would say no packet
// came), while a read that works gives the numbers. Both families: the IPv6 row keeps its own control.
func TestFailedStatisticsLeaveTheCountersOut(t *testing.T) {
	e := mixedEffective(t)
	for _, c := range []struct {
		path, key string
		fam       int
	}{{"/ip/dhcp-server", "pkt4-received", 0}, {"/ipv6/dhcp-server", "pkt6-received", 1}} {
		rows := e.Rows(c.path)
		if len(rows) == 0 {
			t.Fatalf("no %s row in the test config", c.path)
		}
		s, err := New(Options{})
		if err != nil {
			t.Fatal(err)
		}
		s.stats[c.fam] = map[string]int64{c.key: 7}
		s.statsAt = time.Now().Add(time.Hour) // the cache holds: no read is made
		got, err := s.Status(context.Background(), rows[0])
		if err != nil || got["packets-received"] != int64(7) {
			t.Errorf("%s control: %v %v", c.path, got["packets-received"], err)
		}
		s.statsFail[c.fam] = true
		got, err = s.Status(context.Background(), rows[0])
		if _, there := got["packets-received"]; err != nil || there {
			t.Errorf("%s: a failed read still has packets-received %v (%v)", c.path, got["packets-received"], err)
		}
		if _, there := got["active-leases"]; !there {
			t.Errorf("%s: the counters of the lease table were left out too", c.path)
		}
	}
}

// The packet counters the first fix left behind, and the IPv6 delegation counts, are left out too
// when the statistics could not be read, and the allocation alarm that stands is held. The control is a
// read that works, with every one of them present.
func TestFailedStatisticsLeaveOutEveryKeaCounter(t *testing.T) {
	e := mixedEffective(t)
	v4 := e.Rows("/ip/dhcp-server")
	v6 := e.Rows("/ipv6/dhcp-server")
	if len(v4) == 0 || len(v6) == 0 {
		t.Fatal("the test config has no server")
	}
	s, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	s.stats[0] = map[string]int64{"pkt4-discover-received": 3, "pkt4-offer-sent": 3, "pkt4-ack-sent": 2, "pkt4-nak-sent": 1, "pkt4-inform-received": 1}
	s.stats[1] = map[string]int64{"subnet[1].total-pds": 8, "subnet[1].assigned-pds": 2}
	s.statsAt = time.Now().Add(time.Hour)
	// Which fields exist depends on the served subnets; the control and the failure use the same row.
	for _, c := range []struct {
		row  schema.EffRow
		fam  int
		keys []string
	}{{v4[0], 0, []string{"discovers", "offers", "acks", "naks", "informs"}}, {v6[0], 1, []string{"delegations-total", "delegations-free"}}} {
		good, err := s.Status(context.Background(), c.row)
		if err != nil {
			t.Fatal(err)
		}
		present := 0
		for _, k := range c.keys {
			if _, has := good[k]; has {
				present++
			}
		}
		if present == 0 {
			t.Logf("family %d: the row has none of %v with statistics read (no served subnet in the test config)", c.fam, c.keys)
			continue
		}
		s.statsFail[c.fam] = true
		bad, _ := s.Status(context.Background(), c.row)
		for _, k := range c.keys {
			if _, has := bad[k]; has {
				t.Errorf("family %d: %s is still there after a failed read: %v", c.fam, k, bad[k])
			}
		}
		s.statsFail[c.fam] = false
	}
}

// Every state Kea reports for a lease fits the declared type of the lease's status (a registered
// or released lease had no status; any number Kea adds is unknown), and a lease with no end says unlimited, which
// the core keeps, where never was dropped. The control is the first case, bound.
func TestLeaseStatesFitTheirType(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/ip/dhcp-server/active", "/ipv6/dhcp-server/active"} {
		var typ schema.Type
		for _, f := range reg.Object(path).Status {
			if f.Name == "status" {
				typ = f.Type
			}
		}
		if typ == nil {
			t.Fatalf("%s has no status field", path)
		}
		for n := 0; n <= 9; n++ {
			if err := schema.CheckStatusValue(typ, keaState(n)); err != nil {
				t.Errorf("%s: Kea's state %d reads %q, which the type refuses: %v", path, n, keaState(n), err)
			}
		}
		if keaState(0) != "bound" || keaState(3) != "released" || keaState(4) != "registered" || keaState(9) != "unknown" {
			t.Errorf("the words moved: %q %q %q %q", keaState(0), keaState(3), keaState(4), keaState(9))
		}
	}
	// A lease with no end.
	span := schema.Timespan("s").OrUnlimited()
	if v, keep := schema.NormalizeStatusValue(span, schema.Unlimited); !keep || v != schema.Unlimited {
		t.Errorf("unlimited is not kept: %v %v", v, keep)
	}
}

// A failed statistics read is not a count of 0. The allocation alarm that stands is held, and the next good
// read of the same total is not taken for allocations that just failed (which a baseline reset to 0 did). The control
// is a count that really went up, which raises.
func TestAFailedStatisticsReadDoesNotRaiseTheAllocationAlarmLater(t *testing.T) {
	s, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	st := State{Out: &kea.Output{Servers: map[string]kea.Served{"x": {Family: 4, Name: "lan", Subnets: []kea.Subnet{{ID: 1}}}}}}
	const key = "4/lan"
	read := func(n int64, failed bool) []recon.Alert {
		s.mu.Lock()
		s.stats[0] = map[string]int64{}
		if !failed {
			s.stats[0]["subnet[1].v4-allocation-fail"] = n
		}
		s.statsFail[0] = failed
		s.statsAt = time.Now().Add(time.Hour)
		s.mu.Unlock()
		return s.Alerts(context.Background(), st)
	}
	kinds := func(as []recon.Alert) (set, holds []string) {
		for _, a := range as {
			if a.Kind != "" {
				set = append(set, a.Kind)
			}
			holds = append(holds, a.Hold...)
		}
		return
	}
	read(5, false)
	s.mu.Lock()
	s.failedAt[key] = time.Now().Add(-time.Hour) // the burst was long ago
	s.mu.Unlock()
	if k, _ := kinds(read(5, false)); len(k) != 0 {
		t.Fatalf("an unchanged total raised %v", k)
	}
	k, h := kinds(read(0, true))
	if len(k) != 0 || len(h) != 1 || h[0] != "dhcp-server-allocation-failed:"+key {
		t.Errorf("a failed read said kinds %v, holds %v", k, h)
	}
	if k, _ := kinds(read(5, false)); len(k) != 0 {
		t.Errorf("the same total after a failed read raised %v: the failed read reset the baseline", k)
	}
	if k, _ := kinds(read(9, false)); len(k) != 1 {
		t.Errorf("a count that went up raised %v", k)
	}
}
