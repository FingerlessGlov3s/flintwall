package netdev

import (
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A-5750 (MCP-25): one commit that removes a nexthop with a number set by hand and adds a row of the same name
// and number. The policy (owner, 2026-12-10): the new row keeps the kernel's nexthop, and every route through it
// stays; the record moves to the new row. Before, the kernel's object was on record as the removed row's, the
// plan was a conflict and the commit was refused at check. Both families. Controls: a row of another name with
// the number (still refused), the old row still in the config (disabled or renamed), and the row kept. A
// record with no name (written before names were kept) and a kernel that holds other settings than the row:
// judged by the kernel, whose object is made what the new row says.
func TestANexthopReplacedInOneCommitKeepsTheKernelsObject(t *testing.T) {
	const oldRow, newRow = "01J000000000000000000000O1", "01J000000000000000000000O2"
	s := &Nexthops{}
	for _, fam := range []struct {
		name, gw, dev string
		want          int
	}{{"ipv4", "192.0.2.1", "eth1", 4}, {"ipv6", "2001:db8::1", "eth2", 6}} {
		t.Run(fam.name, func(t *testing.T) {
			desired := func(id, name, gw string, extra map[string]map[string]any) *NexthopsDesired {
				e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
					b.Put("/routing/nexthop", row(t, o["/routing/nexthop"], id, map[string]any{"name": name, "gateway": gw, "interface": fam.dev, "nexthop-id": 5000}))
					for xid, f := range extra {
						b.Put("/routing/nexthop", row(t, o["/routing/nexthop"], xid, f))
					}
				})
				return nhDesired(t, e)
			}
			// The kernel: 5000, made by the old row, named "a" on record.
			kernel := func(name string) *NexthopsActual {
				a := kernelFrom(desired(oldRow, "a", fam.gw, nil))
				a.Owned[5000] = oldRow
				if name != "" {
					a.Names = map[uint32]string{5000: name}
				}
				return a
			}
			d := desired(newRow, "a", fam.gw, nil)
			if len(d.NHs) != 1 || d.NHs[0].Family != fam.want {
				t.Fatalf("the desired nexthop: %+v", d.NHs)
			}
			ops := s.Plan(d, kernel("a"))
			if len(ops) != 1 || ops[0].Kind != "handover" || ops[0].Data.(nexthopAction).NH.RowID != newRow || len(ops[0].Destroys) != 0 || s.Check(bg(), ops) != nil {
				t.Fatalf("want the kernel's 5000 handed to the new row, nothing destroyed: %s", opsOf(ops))
			}
			// A field changed as well: written in place, not a conflict, the routes through it kept.
			other := "192.0.2.2"
			if fam.want == 6 {
				other = "2001:db8::2"
			}
			ops = s.Plan(desired(newRow, "a", other, nil), kernel("a"))
			if len(ops) != 1 || ops[0].Kind != "update" || len(ops[0].Destroys) != 0 || s.Check(bg(), ops) != nil {
				t.Errorf("a new row of the name with another gateway: %s", opsOf(ops))
			}

			// Controls: a row of another name taking the number is still a conflict, refused at check.
			if ops := s.Plan(desired(newRow, "b", fam.gw, nil), kernel("a")); len(ops) != 1 || ops[0].Kind != "conflict" || s.Check(bg(), ops) == nil {
				t.Errorf("control, another name: %s", opsOf(ops))
			}
			// The old row still in the config, disabled: its nexthop is not taken.
			off := map[string]map[string]any{oldRow: {"name": "a-old", "gateway": fam.gw, "interface": fam.dev, "nexthop-id": 5001, "disabled": true}}
			if ops := s.Plan(desired(newRow, "a", fam.gw, off), kernel("a")); len(ops) != 1 || ops[0].Kind != "conflict" {
				t.Errorf("control, the old row still there: %s", opsOf(ops))
			}
			// The old row still in the config and enabled, renamed and given another number: the kernel's 5000 is
			// still its own until this commit moves it, so it is not taken.
			moved := map[string]map[string]any{oldRow: {"name": "a-old", "gateway": fam.gw, "interface": fam.dev, "nexthop-id": 5001}}
			if ops := s.Plan(desired(newRow, "a", fam.gw, moved), kernel("a")); strings.Contains(opsOf(ops), "handover") || !strings.Contains(opsOf(ops), "conflict") {
				t.Errorf("control, the old row still there and enabled: %s", opsOf(ops))
			}
			// No name on record (written before names were kept): judged by the kernel alone. The same settings
			// hand it over; another gateway writes the kernel's object, so nothing goes by the old one.
			if ops := s.Plan(d, kernel("")); len(ops) != 1 || ops[0].Kind != "handover" {
				t.Errorf("no name on record, the kernel's object as the row says: %s", opsOf(ops))
			}
			if ops := s.Plan(desired(newRow, "a", other, nil), kernel("")); len(ops) != 1 || ops[0].Kind != "update" || s.Check(bg(), ops) != nil ||
				ops[0].Data.(nexthopAction).NH.Gateway.String() != other {
				t.Errorf("no name on record, another gateway: want the new gateway written: %s", opsOf(ops))
			}
			// The kernel's truth, not the record: the record names the row's nexthop, but the kernel holds another
			// gateway (changed behind the box's back), so the new row writes it.
			k := kernel("a")
			kn := k.Kernel[5000]
			kn.Gateway = netip.MustParseAddr(other)
			k.Kernel[5000] = kn
			if ops := s.Plan(d, k); len(ops) != 1 || ops[0].Kind != "update" || ops[0].Data.(nexthopAction).NH.Gateway.String() != fam.gw {
				t.Errorf("the kernel holds another gateway than the record's row: want the row's written: %s", opsOf(ops))
			}
			if dr := verifyNexthops(d, k); len(dr) != 1 || dr[0].Field != "gateway" || dr[0].Want != fam.gw || dr[0].Got != other || !dr[0].MustHold {
				t.Errorf("verify of a kernel nexthop with another gateway: %+v", dr)
			}
			// The row kept: nothing.
			if ops := s.Plan(desired(oldRow, "a", fam.gw, nil), kernel("a")); len(ops) != 0 {
				t.Errorf("control, the row kept: %s", opsOf(ops))
			}
			if !strings.Contains(opsOf(s.Plan(d, kernel("a"))), "routes through it stay") {
				t.Error("the preview does not say the routes stay")
			}
		})
	}
}
