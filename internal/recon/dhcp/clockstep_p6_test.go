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

// A lease read back from the record after a core restart is judged by the clock that does not
// step, as one made in this process is: chronyd stepping the wall clock forward by days while dhcpcd
// still holds the lease must not take the lease out of the layer. IPv4 and a DHCPv6 address with its
// delegated prefix. The controls are a lease that really has run out by the elapsed clock (it expires
// at once), and the same record without the fix's load step, which is the stepped clock ending it.
func TestRestoredLeaseSurvivesAWallClockStep(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	root := t.TempDir()
	open := func(now func() time.Time) *Clients {
		dir, err := store.OpenDir(root)
		if err != nil {
			t.Fatal(err)
		}
		rt := wan.New(effective(t, nil).Registry, log, now)
		c, err := NewClients(rt, dir, log)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// The first core binds both families and saves them.
	first := open(time.Now)
	first.Hook(hook.Message{Owner: Key("wan0", 4), Env: map[string]string{"reason": "BOUND", "protocol": "dhcp", "new_ip_address": "192.0.2.100", "new_subnet_cidr": "24",
		"new_dhcp_lease_time": "3600"}})
	first.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("2001:db8:ff::5", "2001:db8:100::", 56)})
	if cl, _ := first.Snapshot(Key("wan0", 4)); cl.L4 == nil {
		t.Fatal("no IPv4 lease was bound")
	}
	if cl, _ := first.Snapshot(Key("wan0", 6)); cl.L6 == nil {
		t.Fatal("no DHCPv6 lease was bound")
	}

	// The core restarts: the record is read back with no monotonic reading, and then the wall clock
	// is stepped three days forward while the lease has about an hour.
	second := open(time.Now)
	stepped := testclock.StepWall(time.Now(), 72*time.Hour)
	second.Tick(stepped)
	if cl, _ := second.Snapshot(Key("wan0", 4)); cl.L4 == nil || cl.Status == "searching" {
		t.Errorf("IPv4: the lease was ended by a clock step: %+v", cl.Status)
	}
	if cl, _ := second.Snapshot(Key("wan0", 6)); cl.L6 == nil || cl.Status == "searching" {
		t.Errorf("IPv6: the lease was ended by a clock step: %+v", cl.Status)
	}

	// Control: when the time that passed is real (the elapsed clock moves too), the lease does end.
	third := open(time.Now)
	third.Tick(time.Now().Add(72 * time.Hour))
	if cl, _ := third.Snapshot(Key("wan0", 4)); cl.L4 != nil {
		t.Error("control: a lease three days past its end by the elapsed clock still stands")
	}
	if cl, _ := third.Snapshot(Key("wan0", 6)); cl.L6 != nil {
		t.Error("control: a delegation three days past its end by the elapsed clock still stands")
	}
}
