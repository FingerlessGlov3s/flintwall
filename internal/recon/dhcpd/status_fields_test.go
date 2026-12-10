package dhcpd

import (
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// A lease's status has every field its object declares, whether or not there is anything to say in
// it (A-1697): an address and a prefix, bound or still waiting, with no router alarm, in both families.
func TestLeaseStatusHasEveryDeclaredField(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	s := &Subsystem{aliasEntries: map[string]bool{}, followKick: make(chan struct{}, 1)}
	s.snoop = newSnooper(nil)
	s.routes = newPDRoutes(nil)
	now := time.Now()
	for _, c := range []struct {
		path string
		l    Lease
	}{
		{"/ip/dhcp-server/lease", Lease{Family: 4, State: "waiting"}},
		{"/ip/dhcp-server/lease", Lease{Family: 4, State: "bound", Address: "192.0.2.51", MAC: "02:00:00:00:00:51", Start: now, CLTT: now, Valid: 600}},
		{"/ipv6/dhcp-server/lease", Lease{Family: 6, State: "waiting"}},
		{"/ipv6/dhcp-server/lease", Lease{Family: 6, State: "bound", Type: "address", Address: "2001:db8:0:100::52", DUID: "00:03:00:01:02:00:00:00:00:52", Start: now, CLTT: now, Valid: 600}},
		{"/ipv6/dhcp-server/lease", Lease{Family: 6, State: "bound", Type: "prefix", Address: "2001:db8:66::/48", Router: "fe80::1", Start: now, CLTT: now, Valid: 600}},
	} {
		o := reg.Object(c.path)
		if o == nil || len(o.Status) == 0 {
			t.Fatalf("%s declares no status", c.path)
		}
		got := s.leaseFields(c.l, false)
		// What the core would send: each value brought to its declared type, then held to it (A-3462, A-3548).
		for _, f := range o.Status {
			if v, ok := got[f.Name]; ok {
				nv, keep := schema.NormalizeStatusValue(f.Type, v)
				if !keep {
					continue
				}
				if err := schema.CheckStatusValue(f.Type, nv); err != nil {
					t.Errorf("%s (%s %s): %s %v (%T) %v", c.path, c.l.State, c.l.Type, f.Name, nv, nv, err)
				}
			}
		}
		for _, f := range o.Status {
			if _, ok := got[f.Name]; !ok && !strings.Contains(strings.ToLower(f.Help), "left out") {
				t.Errorf("%s (%s %s): no %s", c.path, c.l.State, c.l.Type, f.Name)
			}
		}
	}
}
