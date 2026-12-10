package dhcpd

import (
	"fmt"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// A lease through a relay is tied to its circuit-id reservation by the bytes: the lease's id is the
// one form Kea stores, lower-case hex (A-2326), and a row's text or 0x spelling of the same bytes is
// equal to it. A lease id in any other spelling is not an id, the control. The rows have no mac
// address or client id, so only the circuit id can match.
func TestCircuitIDReservationMatchesKeasSpelling(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	cb := schema.EmptyConfig().Edit()
	n := 0
	put := func(path string, f map[string]any) {
		n++
		r := schema.NewRow(fmt.Sprintf("01J%023d", n), "")
		for k, v := range f {
			val, err := reg.Object(path).Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", path, k, err)
			}
			r = r.With(k, val)
		}
		cb.Put(path, r)
	}
	put(dhcpsrv.ServerPath, map[string]any{"name": "lan", "interface": "vlan10"})
	put(dhcpsrv.LeasePath, map[string]any{"server": "lan", "agent-circuit-id": "eth1", "address": "192.0.2.10"})
	put(dhcpsrv.LeasePath, map[string]any{"server": "lan", "agent-circuit-id": "0x65746832", "address": "192.0.2.11"})
	e := &schema.Effective{Registry: reg, Config: cb.Done()}
	idx := buildStaticIndex(e)
	for _, c := range []struct {
		circuit string
		want    int
	}{{"65746831", 1}, {"65746832", 1}, {"65746833", 0}, {"0x65746831", 0}, {"eth1", 0}, {"", 0}} {
		got := idx.staticFor(Lease{Family: 4, Server: "lan", CircuitID: c.circuit})
		if len(got) != c.want {
			t.Errorf("circuit %q: %d rows, want %d", c.circuit, len(got), c.want)
		}
	}
}

// A relayed lease's circuit id is read from the member Kea stores it in (A-2326): sub-option 1 of
// "sub-options", whose text is as the lab's Kea wrote it for circuit id lan0 and remote id r1. A
// member named circuit-id is not Kea's and is not read, and a lease with no option 82 has no id.
func TestExtendedReadsTheCircuitIDKeaStores(t *testing.T) {
	_, circuit, remote, _ := extended([]byte(`{"ISC":{"relay-agent-info":{"remote-id":"7231","sub-options":"0x01046C616E3002027231"}}}`))
	if circuit != "6c616e30" || remote != "7231" {
		t.Errorf("circuit %q remote %q, want 6c616e30 and 7231", circuit, remote)
	}
	for _, raw := range []string{
		`{"ISC":{"relay-agent-info":{"circuit-id":"6c616e30","remote-id":"7231"}}}`,
		`{"ISC":{"client-classes":["KNOWN"]}}`,
		`{"ISC":{"relay-info":[{"hop":0,"options":"0x001200046C616E30"}]}}`,
	} {
		if _, c, _, _ := extended([]byte(raw)); c != "" {
			t.Errorf("%s: circuit %q, want none", raw, c)
		}
	}
}
