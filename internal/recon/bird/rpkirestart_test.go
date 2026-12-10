package bird

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/bird/conf"
	"flintwall.org/flintwall/internal/bird/ctl"
	"flintwall.org/flintwall/internal/schema/routing"
)

// RPKI-APPLY-1: a cache whose source address or version limits changed is restarted, because BIRD
// takes those at the next session start. A change BIRD applies by itself, and a cache that did not
// change, are the controls, and so is a BGP block that changes the same words.
func TestRPKIRestartsOnlyForWhatBIRDDoesNotApply(t *testing.T) {
	blk := func(extra string) string {
		return "protocol rpki rpki_a {\n\tremote \"192.0.2.1\" port 323;\n" + extra + "\trefresh 3600;\n}\n"
	}
	names := map[string]conf.Origin{
		"rpki_a": {Path: routing.RPKIPath, ID: "A"}, "rpki_b": {Path: routing.RPKIPath, ID: "B"}, "bgp_c": {Path: routing.BGPPeerPath, ID: "C"},
	}
	prev := Model{Names: names, Sessions: map[string]string{"rpki_a": blk(""), "rpki_b": blk(""), "bgp_c": blk("")}}
	next := Model{Names: names, Sessions: map[string]string{
		"rpki_a": blk("\tlocal address 192.0.2.9;\n\tmax version 0;\n"), // source and version changed: restart
		"rpki_b": blk("\trefresh 1800;\n"),                              // only the refresh changed: BIRD applies it
		"bgp_c":  blk("\tlocal address 192.0.2.9;\n"),                   // not a cache
	}}
	if got, want := rpkiRestarts(prev, next), []string{"rpki_a"}; !reflect.DeepEqual(got, want) {
		t.Errorf("restarts %v, want %v", got, want)
	}
	if got := rpkiRestarts(prev, prev); len(got) != 0 {
		t.Errorf("nothing changed, and restarts are %v", got)
	}
}

// BGP-TABLE-1: a table BIRD no longer has a kernel protocol for is flushed; one that any family still has,
// and the main table, are not.
func TestRemovedKernelTables(t *testing.T) {
	k := func(n string) conf.Origin { return conf.Origin{Path: routing.Table.Path, Name: n} }
	prev := Model{Names: map[string]conf.Origin{
		"kernel4_254": k("254"), "kernel4_100": k("100"), "kernel6_100": k("100"), "kernel4_200": k("200"), "kernel6_300": k("300"), "bgp_x": {Path: routing.BGPPeerPath, ID: "X"},
	}}
	next := Model{Names: map[string]conf.Origin{"kernel4_254": k("254"), "kernel6_100": k("100"), "bgp_x": {Path: routing.BGPPeerPath, ID: "X"}}}
	if got, want := removedKernelTables(prev, next), []uint32{200, 300}; !reflect.DeepEqual(got, want) {
		t.Errorf("gone %v, want %v", got, want)
	}
	if got := removedKernelTables(next, next); len(got) != 0 {
		t.Errorf("nothing changed, and tables gone are %v", got)
	}
}

type protoCtl struct {
	lists [][]string // the lines of each "show protocols", in turn; the last repeats
	n     int
}

func (c *protoCtl) Do(_ context.Context, cmd string) (ctl.Reply, error) {
	i := min(c.n, len(c.lists)-1)
	c.n++
	var r ctl.Reply
	for _, l := range c.lists[i] {
		r = append(r, ctl.Line{Code: 1002, Text: l})
	}
	return r, nil
}

// BGP-TABLE-1: BIRD 3.2.4 answers configure while the removed kernel protocols are still shutting
// down, so the flush waits until they are off the list. The control is a protocol that leaves.
func TestWaitProtocolsGone(t *testing.T) {
	prev := Model{Names: map[string]conf.Origin{"kernel4_1000": {Path: routing.Table.Path, Name: "1000"}, "kernel4_254": {Path: routing.Table.Path, Name: "254"}}}
	next := Model{Names: map[string]conf.Origin{"kernel4_254": {Path: routing.Table.Path, Name: "254"}}}
	names := removedKernelProtocols(prev, next)
	if !reflect.DeepEqual(names, []string{"kernel4_1000"}) {
		t.Fatalf("removed protocols %v", names)
	}
	c := &protoCtl{lists: [][]string{{"kernel4_254 Kernel master4 up", "kernel4_1000 Kernel t1000 up"}, {"kernel4_254 Kernel master4 up", "kernel4_1000 Kernel t1000 down"}, {"kernel4_254 Kernel master4 up"}}}
	s := &Subsystem{o: Options{Ctl: c, Sleep: func(context.Context, time.Duration) error { return nil }}}
	s.waitProtocolsGone(context.Background(), names)
	if c.n != 3 {
		t.Errorf("polled %d times, want 3 (until the protocol left the list)", c.n)
	}
	c = &protoCtl{lists: [][]string{{"kernel4_254 Kernel master4 up"}}}
	s.o.Ctl = c
	s.waitProtocolsGone(context.Background(), names)
	if c.n != 1 {
		t.Errorf("a protocol already gone was polled %d times", c.n)
	}
}

// BFD-MULTIHOP-1: BIRD matches a configured BFD neighbour by address and interface, so one whose local address or
// multihop word changed keeps its old session after a configure and the protocol is restarted; a neighbour added or
// removed, a timer changed, and a block that is not BFD are the controls.
func TestBFDRestartsOnlyForANeighbourBIRDKeeps(t *testing.T) {
	blk := func(lines ...string) string {
		out := "protocol bfd bfd_main {\n\tmultihop {\n\t\tmin rx interval 300 ms;\n\t};\n"
		for _, l := range lines {
			out += "\t" + l + "\n"
		}
		return out + "}\n"
	}
	names := map[string]conf.Origin{"bfd_main": {Path: routing.BFDPath}, "bgp_c": {Path: routing.BGPPeerPath, ID: "C"}}
	model := func(bfd string) Model {
		return Model{Names: names, Sessions: map[string]string{"bfd_main": bfd, "bgp_c": "neighbor 192.0.2.1 local 192.0.2.2;\n"}}
	}
	base := model(blk("neighbor 198.51.100.77 local 203.0.113.2 multihop yes;", "neighbor 192.0.2.9 dev \"wan0\";"))
	for _, c := range []struct {
		name string
		next Model
		want bool
	}{
		{"local address changed", model(blk("neighbor 198.51.100.77 local 203.0.113.3 multihop yes;", "neighbor 192.0.2.9 dev \"wan0\";")), true},
		{"multihop word removed", model(blk("neighbor 198.51.100.77 local 203.0.113.2;", "neighbor 192.0.2.9 dev \"wan0\";")), true},
		{"neighbour added", model(blk("neighbor 198.51.100.77 local 203.0.113.2 multihop yes;", "neighbor 192.0.2.9 dev \"wan0\";", "neighbor 192.0.2.10 dev \"wan0\";")), false},
		{"neighbour removed", model(blk("neighbor 192.0.2.9 dev \"wan0\";")), false},
		{"only the timers changed", model(strings.Replace(blk("neighbor 198.51.100.77 local 203.0.113.2 multihop yes;", "neighbor 192.0.2.9 dev \"wan0\";"), "300 ms", "500 ms", 1)), false},
		{"nothing changed", base, false},
	} {
		got := bfdRestarts(base, c.next)
		if (len(got) == 1 && got[0] == "bfd_main") != c.want || len(got) > 1 {
			t.Errorf("%s: restarts %v, want restart=%v", c.name, got, c.want)
		}
	}
}
