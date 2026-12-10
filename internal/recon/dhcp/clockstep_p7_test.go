package dhcp

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testclock"
	"flintwall.org/flintwall/internal/wan"
	"flintwall.org/flintwall/internal/wan/hook"
)

// A step of the wall clock made while the core runs is not written into the record. A lease
// bound before the step and saved after it is read by the next core as it was: held for its hour, not
// older by the step. IPv4 and DHCPv6. The control is the same without a step, and a lease that really
// has run out after the restart still ends.
func TestAStepWhileRunningIsNotSavedIntoTheLease(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, step := range []time.Duration{0, 72 * time.Hour} {
		root := t.TempDir()
		cur := time.Now
		open := func(now func() time.Time) *Clients {
			dir, err := store.OpenDir(root)
			if err != nil {
				t.Fatal(err)
			}
			c, err := NewClients(wan.New(effective(t, nil).Registry, log, now), dir, log)
			if err != nil {
				t.Fatal(err)
			}
			return c
		}
		first := open(func() time.Time { return cur() })
		first.Hook(hook.Message{Owner: Key("wan0", 4), Env: map[string]string{"reason": "BOUND", "protocol": "dhcp", "new_ip_address": "192.0.2.100", "new_subnet_cidr": "24",
			"new_dhcp_lease_time": "3600"}})
		first.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("2001:db8:ff::5", "2001:db8:100::", 56)})
		// The first sync steps the clock forward while the core runs, and the record is saved again.
		cur = func() time.Time { return testclock.StepWall(time.Now(), step) }
		first.mu.Lock()
		first.save()
		first.mu.Unlock()

		// The core restarts after the step: the wall clock reads what it reads now.
		second := open(cur)
		second.Tick(cur())
		if cl, _ := second.Snapshot(Key("wan0", 4)); cl.L4 == nil {
			t.Errorf("step %v, IPv4: a lease with an hour left was ended by a step saved into the record", step)
		}
		if cl, _ := second.Snapshot(Key("wan0", 6)); cl.L6 == nil {
			t.Errorf("step %v, IPv6: a delegation with its lifetime left was ended by a step saved into the record", step)
		}
		third := open(cur)
		third.Tick(cur().Add(72 * time.Hour))
		if cl, _ := third.Snapshot(Key("wan0", 4)); cl.L4 != nil {
			t.Errorf("step %v, control: a lease three days past its end still stands", step)
		}
	}
}
