package netdev

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// An ethernet port's IFF_UP is its row's disabled: a port brought down by hand (ip link set down)
// on a row that says enabled is brought back up, as the config says, and disabled=yes keeps it down
// (the lab's eth3 for a trigger's no-link). Each case has the other as its control.
func TestEthernetDisabledKeepsThePortDown(t *testing.T) {
	const id = "01J000000000000000000000E3"
	port := func(disabled bool) LinksDesired {
		d, _ := linksFor(t, func(b *schema.Builder, o map[string]*schema.Object) {
			b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], id, map[string]any{"name": "eth3", "default-name": "eth3", "disabled": disabled}))
		})
		return d
	}
	s := &Links{}
	upOps := func(d LinksDesired, kernelUp bool) (ups int, want bool) {
		a := actualFrom(d)
		l := a.Links["eth3"]
		l.Up = kernelUp
		a.Links["eth3"] = l
		a.Ports["eth3"] = "eth3"
		for _, op := range s.Plan(d, a) {
			la, ok := op.Data.(linkAction)
			if !ok {
				continue
			}
			for _, c := range la.Changes {
				if c.What == "up" {
					ups++
					want = la.Spec.Up
				}
			}
		}
		return ups, want
	}
	if n, up := upOps(port(true), true); n != 1 || up {
		t.Errorf("disabled=yes on a port the kernel has up: %d up changes, to up=%v; want it taken down", n, up)
	}
	if n, _ := upOps(port(true), false); n != 0 {
		t.Errorf("disabled=yes on a port that's down: %d up changes, want none", n)
	}
	if n, up := upOps(port(false), false); n != 1 || !up {
		t.Errorf("an enabled port taken down by hand: %d up changes, to up=%v; want it brought up", n, up)
	}
	if n, _ := upOps(port(false), true); n != 0 {
		t.Errorf("an enabled port that's up: %d up changes, want none", n)
	}
}
