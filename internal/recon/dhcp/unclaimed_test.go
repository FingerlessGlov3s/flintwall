package dhcp

import (
	"context"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// unclaimedProc has the interfaces it is given, by name, and nothing running.
type unclaimedProc struct {
	Proc
	ifaces map[string]int
}

func (p unclaimedProc) HasIface(n string) bool { _, ok := p.ifaces[n]; return ok }
func (p unclaimedProc) IfIndex(n string) int   { return p.ifaces[n] }
func (p unclaimedProc) Running(string) (int, bool) { return 0, false }
func (p unclaimedProc) StartedOn(string) int       { return 0 }

// A client row for eth9 starts dhcpcd on a link of that name, unless the link is a USB tether
// device no tether row has (the kernel may give a phone that name), which is not that row's interface.
// The controls: the same name as an ordinary link starts it, and a client on a tether row's own name
// starts even with the hook saying the link is unclaimed (the hook is asked of names no tether row has).
func TestAClientDoesNotRaiseAPhoneNoTetherRowHas(t *testing.T) {
	for _, fam := range []int{4, 6} {
		in := func(iface string, tether bool) Instance {
			return Instance{Key: Key(iface, fam), Iface: iface, Fam: fam, Tether: tether}
		}
		for _, c := range []struct {
			name      string
			iface     string
			tether    bool
			unclaimed bool
			start     bool
		}{
			{"a phone no tether row has, under a client row's name", "eth9", false, true, false},
			{"control: an ordinary link of that name", "eth9", false, false, true},
			{"control: a tether row's own client", "tether0", true, true, true},
		} {
			s := &Subsystem{o: Options{Unclaimed: func(n string) bool { return c.unclaimed }}, proc: unclaimedProc{ifaces: map[string]int{c.iface: 7}}}
			s.last = Desired{Instances: map[string]Instance{in(c.iface, c.tether).Key: in(c.iface, c.tether)}}
			st, err := s.Actual(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			var starts int
			for _, op := range s.Plan(s.last, st) {
				if op.Kind == "start" {
					starts++
				}
			}
			if (starts == 1) != c.start {
				t.Errorf("IPv%d, %s: %d starts, want start=%v", fam, c.name, starts, c.start)
			}
		}
	}
	_ = recon.Op{}
}
