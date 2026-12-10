package relay

import (
	"context"
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// A-5749 (MCP-25): one commit that removes a DHCP relay's row and adds a row of the same family and name. The
// policy (owner, 2026-12-10): a new object, so the old relay stops, with its delegation routes, before the new
// one starts with the new row's settings only. Before, the new relay started beside the old one and the old
// one's stop came in the reverse pass, after, and dropped the routes by the name the new one has. The relays
// here wait for their interface, so nothing binds a socket. Controls: no row, another name, the other family
// with the same name, the row kept.
func TestARelayReplacedInOneCommitIsStoppedBeforeTheNewOneStarts(t *testing.T) {
	const oldID, newID = "01J00000000000000000000R0A", "01J00000000000000000000R0B"
	old := Model{Family: 6, Name: "lan", Iface: "eth2", Waiting: "waiting-for-interface", MaxHops: 8}
	nw := Model{Family: 6, Name: "lan", Iface: "eth3", Waiting: "waiting-for-interface", MaxHops: 4}
	s := New(Options{ReadAddrs: func() map[string][]netip.Prefix { return nil }})
	if err := s.Apply(context.Background(), s.Plan(State{oldID: old}, State{})); err != nil {
		t.Fatal(err)
	}
	oldIn := s.running[oldID]
	if oldIn == nil {
		t.Fatal("the old relay is not running")
	}

	ops := s.Plan(State{newID: nw}, State{oldID: old})
	if len(ops) != 1 || ops[0].Remove || ops[0].Data.(op).from != oldID || ops[0].Data.(op).id != newID {
		t.Fatalf("want one forward op that stops the old relay and starts the new one, got %+v", ops)
	}
	if err := s.Apply(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
	select {
	case <-oldIn.done:
	default:
		t.Error("the old relay was not stopped")
	}
	if _, still := s.running[oldID]; still || s.running[newID] == nil || s.running[newID].m.Iface != "eth3" || s.running[newID].m.MaxHops != 4 {
		t.Errorf("after the replace: old there %v, new %+v; want only the new one, with its own settings", still, s.running[newID])
	}

	str := func(ops []recon.Op) (kinds []string) {
		for _, o := range ops {
			x := o.Data.(op)
			k := o.Kind
			if x.from != "" {
				k += " from " + x.from
			}
			kinds = append(kinds, k)
		}
		return
	}
	// Controls: no row: a stop in the reverse pass. Another name, or the other family: a start and a stop.
	if ops := s.Plan(State{}, State{oldID: old}); len(ops) != 1 || !ops[0].Data.(op).stop || !ops[0].Remove {
		t.Errorf("control, no row: %q", str(ops))
	}
	other := nw
	other.Name = "lan2"
	if ops := s.Plan(State{newID: other}, State{oldID: old}); len(ops) != 2 || ops[0].Data.(op).from != "" || !ops[1].Data.(op).stop {
		t.Errorf("control, another name: %q", str(ops))
	}
	v4 := nw
	v4.Family = 4
	if ops := s.Plan(State{newID: v4}, State{oldID: old}); len(ops) != 2 || ops[0].Data.(op).from != "" || !ops[1].Data.(op).stop {
		t.Errorf("control, the IPv4 relay of the same name: %q", str(ops))
	}
	if ops := s.Plan(State{oldID: old}, State{oldID: old}); len(ops) != 0 {
		t.Errorf("control, the row kept: %q", str(ops))
	}
	// IPv4: the same as IPv6.
	old4, new4 := old, nw
	old4.Family, new4.Family = 4, 4
	if ops := s.Plan(State{newID: new4}, State{oldID: old4}); len(ops) != 1 || ops[0].Data.(op).from != oldID {
		t.Errorf("an IPv4 relay replaced: %q", str(ops))
	}
}
