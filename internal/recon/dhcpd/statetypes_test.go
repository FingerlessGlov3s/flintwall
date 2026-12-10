package dhcpd

import (
	"context"
	"testing"

	"flintwall.org/flintwall/internal/compile/kea"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
	"flintwall.org/flintwall/internal/schema/statuscheck"
)

// A server that waits says why after the word, "waiting-for-interface: vlan10 doesn't exist", and the
// core must keep that as its state (A-3590): a waiting server showed no state at all. The control is a
// running server, whose state is the bare word. Both families, every waiting state the compiler has.
func TestServerStateWithItsReasonFitsItsType(t *testing.T) {
	e := scaleEffective(t, 0)
	for _, c := range []struct {
		path, state, why string
	}{
		{dhcpsrv.ServerPath, "waiting-for-interface", "vlan10 doesn't exist"},
		{dhcpsrv.ServerPath, "waiting-for-network", "no /ip/dhcp-server/network covers its pool, interface or relays"},
		{dhcpsrv.ServerPath, "running", ""},
		{dhcpsrv.Server6Path, "waiting-for-interface", "vlan10 doesn't exist"},
		{dhcpsrv.Server6Path, "waiting-for-prefix", "vlan10 has no IPv6 /64 and nothing to delegate"},
		{dhcpsrv.Server6Path, "running", ""},
	} {
		rows := e.Rows(c.path)
		if len(rows) == 0 {
			t.Fatalf("%s: no rows", c.path)
		}
		s := &Subsystem{}
		s.procs = [2]*proc{newProc(4, &s.o, nil), newProc(6, &s.o, nil)}
		s.leases, _ = scaleTable(t, 0)
		s.routes = newPDRoutes(nil)
		s.snoop = newSnooper(nil)
		s.last = &kea.Output{Servers: map[string]kea.Served{rows[0].ID: {Family: familyOf(c.path), Name: "x", Iface: "vlan10", State: c.state, Why: c.why}}}
		st, err := s.Status(context.Background(), rows[0])
		if err != nil {
			t.Fatal(err)
		}
		seen := statuscheck.Check(t, e.Registry.Object(c.path), st)
		found := false
		for _, k := range seen {
			found = found || k == "state"
		}
		if !found {
			t.Errorf("%s %s: the state did not fit its type, %v", c.path, c.state, st["state"])
		}
	}
}
