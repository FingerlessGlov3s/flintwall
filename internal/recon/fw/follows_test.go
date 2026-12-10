package fw

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
)

// The real box's case (RB7-DRIFT-1, A-5530): a commit, or the boot's restore, builds the firewall before
// the links and addresses are applied, so the pass after them builds what a new VLAN makes (its WAN guard
// counter, its chains, its address set) while the kernel still holds exactly what the core last put there.
// Those ops follow the build and are not drift; the same ops on a table changed by hand are drift. The
// expected answer for each case comes from what the kernel holds against the record of the last apply,
// written out here, not from the code under test.
func TestFirewallOpsFollowABuildNotDrift(t *testing.T) {
	chain := func(name string, rules ...string) *nft.Chain {
		c := &nft.Chain{Name: name}
		for _, r := range rules {
			c.Rules = append(c.Rules, nft.Rule{Text: r, Tag: r})
		}
		return c
	}
	v4 := func(s string) nft.Range { a := netip.MustParseAddr(s); return nft.Range{First: a, Last: a} }
	// Before vlan12: the WAN guard covers eth0 alone.
	before := &Desired{World: "w1", Contents: map[string][]nft.Range{"d_if_eth0_4": {v4("198.51.100.245")}}, Out: &nft.Output{
		Chains:   []*nft.Chain{chain("wan_guard", "eth0"), chain("to_eth0_o", "a")},
		Counters: []string{"wan_guard_eth0"},
		Sets:     []nft.Set{{Name: "d_if_eth0_4", Alias: "=eth0", Family: 4}},
	}}
	// After: vlan12 and its address are in the kernel, and the build reads them.
	after := &Desired{World: "w2", Contents: map[string][]nft.Range{
		"d_if_eth0_4":   {v4("198.51.100.245")},
		"d_if_vlan12_4": {v4("203.0.113.3")},
	}, Out: &nft.Output{
		Chains:   []*nft.Chain{chain("wan_guard", "eth0", "vlan12"), chain("to_eth0_o", "a"), chain("to_vlan12_o", "b")},
		Counters: []string{"wan_guard_eth0", "wan_guard_vlan12"},
		Sets:     []nft.Set{{Name: "d_if_eth0_4", Alias: "=eth0", Family: 4}, {Name: "d_if_vlan12_4", Alias: "=vlan12", Family: 4}},
	}}
	// asApplied is the kernel as the apply of d left it, with the record that apply wrote.
	asApplied := func(d *Desired) *Actual {
		a := &Actual{Exists: true, Chains: map[string]tableBlock{}, Sets: map[string]tableBlock{}, Counters: map[string]bool{}, Known: map[string][]nft.Range{},
			Rec: record{Chains: map[string]applied{}, Sets: map[string]applied{}}}
		for _, ch := range d.Out.Chains {
			k := "k-" + ch.Name + "-" + ch.Hash()[:8]
			a.Chains[ch.Name] = tableBlock{Hash: k}
			a.Rec.Chains[ch.Name] = applied{D: ch.Hash(), K: k}
		}
		for _, c := range d.Out.Counters {
			a.Counters[c] = true
		}
		for i := range d.Out.Sets {
			a.Sets[d.Out.Sets[i].Name] = tableBlock{}
			a.Known[d.Out.Sets[i].Name] = d.Contents[d.Out.Sets[i].Name]
		}
		a.Rec.Made = madeOf(d)
		return a
	}
	s := &Firewall{}
	byObject := func(ops []recon.Op) map[string]recon.Op {
		m := map[string]recon.Op{}
		for _, o := range ops {
			m[o.Object] = o
		}
		return m
	}
	want := []string{"counter wan_guard_vlan12", "chain wan_guard", "chain to_vlan12_o", "set d_if_vlan12_4"}

	t.Run("the pass after a new VLAN follows the build", func(t *testing.T) {
		ops := byObject(s.Plan(after, asApplied(before)))
		if len(ops) != len(want) {
			t.Fatalf("ops %v, want exactly %v", ops, want)
		}
		for _, o := range want {
			if ops[o].Follows != followsWorld {
				t.Errorf("%s: follows %q, want the interfaces' words", o, ops[o].Follows)
			}
		}
	})
	t.Run("a build that moved with the same interfaces says so", func(t *testing.T) {
		after2 := *after
		after2.World = "w1"
		for _, o := range s.Plan(&after2, asApplied(before)) {
			if o.Follows != followsBuild {
				t.Errorf("%s: follows %q", o.Object, o.Follows)
			}
		}
	})
	t.Run("control: nothing changed, nothing to do", func(t *testing.T) {
		if ops := s.Plan(after, asApplied(after)); len(ops) != 0 {
			t.Errorf("a kernel as applied with the same build: %v", ops)
		}
	})
	t.Run("a chain edited by hand is drift", func(t *testing.T) {
		a := asApplied(before)
		a.Chains["wan_guard"] = tableBlock{Hash: "edited"}
		ops := byObject(s.Plan(after, a))
		if ops["chain wan_guard"].Follows != "" {
			t.Error("a chain changed behind the core's back is said to follow")
		}
		if ops["counter wan_guard_vlan12"].Follows == "" {
			t.Error("the new counter beside it no longer follows")
		}
		// The same edit with no new build: drift too.
		a = asApplied(after)
		a.Chains["to_vlan12_o"] = tableBlock{Hash: "edited"}
		ops = byObject(s.Plan(after, a))
		if o, ok := ops["chain to_vlan12_o"]; !ok || o.Follows != "" {
			t.Errorf("an edited chain: %+v", o)
		}
	})
	t.Run("a chain deleted by hand is drift", func(t *testing.T) {
		a := asApplied(after)
		delete(a.Chains, "to_vlan12_o")
		if o := byObject(s.Plan(after, a))["chain to_vlan12_o"]; o.Object == "" || o.Follows != "" {
			t.Errorf("a deleted chain: %+v", o)
		}
	})
	t.Run("a counter deleted by hand is drift", func(t *testing.T) {
		a := asApplied(after)
		delete(a.Counters, "wan_guard_vlan12")
		if o := byObject(s.Plan(after, a))["counter wan_guard_vlan12"]; o.Object == "" || o.Follows != "" {
			t.Errorf("a deleted counter: %+v", o)
		}
	})
	t.Run("a set emptied by hand is drift", func(t *testing.T) {
		a := asApplied(after)
		a.Known["d_if_vlan12_4"] = nil
		if o := byObject(s.Plan(after, a))["set d_if_vlan12_4"]; o.Object == "" || o.Follows != "" {
			t.Errorf("an emptied set: %+v", o)
		}
		a = asApplied(after)
		delete(a.Sets, "d_if_vlan12_4")
		if o := byObject(s.Plan(after, a))["set d_if_vlan12_4"]; o.Object == "" || o.Follows != "" {
			t.Errorf("a deleted set: %+v", o)
		}
	})
	t.Run("an address that moved follows", func(t *testing.T) {
		moved := *after
		moved.World = "w3"
		moved.Contents = map[string][]nft.Range{"d_if_eth0_4": {v4("198.51.100.245")}, "d_if_vlan12_4": {v4("203.0.113.4")}}
		ops := s.Plan(&moved, asApplied(after))
		if len(ops) != 1 || ops[0].Object != "set d_if_vlan12_4" || ops[0].Follows != followsWorld {
			t.Errorf("a lease's new address: %+v", ops)
		}
	})
	t.Run("what the build drops, as applied, follows; one never made is drift", func(t *testing.T) {
		ops := byObject(s.Plan(before, asApplied(after)))
		for _, o := range []string{"counter wan_guard_vlan12", "chain to_vlan12_o", "set d_if_vlan12_4", "chain wan_guard"} {
			if ops[o].Object == "" || ops[o].Follows == "" {
				t.Errorf("%s: %+v", o, ops[o])
			}
		}
		a := asApplied(before)
		a.Chains["stray"] = tableBlock{Hash: "x"}
		a.Counters["stray_ctr"] = true
		ops = byObject(s.Plan(before, a))
		for _, o := range []string{"chain stray", "counter stray_ctr"} {
			if ops[o].Object == "" || ops[o].Follows != "" {
				t.Errorf("%s: %+v", o, ops[o])
			}
		}
	})
	t.Run("a record from before the build's names: everything stays drift", func(t *testing.T) {
		a := asApplied(before)
		a.Rec.Made = nil
		for _, o := range s.Plan(after, a) {
			if o.Follows != "" {
				t.Errorf("%s follows with no record of what was made", o.Object)
			}
		}
	})
	t.Run("a full apply never follows", func(t *testing.T) {
		for _, o := range s.Plan(after, nil) {
			if o.Follows != "" {
				t.Errorf("%s", o.Object)
			}
		}
	})
	t.Run("words", func(t *testing.T) {
		for _, w := range []string{followsWorld, followsBuild} {
			if strings.Contains(w, "A-") {
				t.Errorf("an id in %q", w)
			}
		}
	})
}

// The digest names what the build read of the interfaces, whatever order the maps are in, and moves with
// an address of either family.
func TestWorldDigest(t *testing.T) {
	ka := func(s string, bits int) IfAddr {
		return IfAddr{Addr: netip.MustParseAddr(s), Bits: bits, Global: true}
	}
	w := World{MTU: map[string]int{"eth0": 1500, "vlan12": 1500}, Addrs: map[string][]IfAddr{"eth0": {ka("198.51.100.245", 24), ka("2001:db8::1", 64)}}}
	w2 := World{MTU: map[string]int{"vlan12": 1500, "eth0": 1500}, Addrs: map[string][]IfAddr{"eth0": {ka("2001:db8::1", 64), ka("198.51.100.245", 24)}}}
	if w.digest() != w2.digest() {
		t.Error("the same interfaces in another order differ")
	}
	w4 := World{MTU: w.MTU, Addrs: map[string][]IfAddr{"eth0": {ka("198.51.100.245", 24)}}}
	w6 := World{MTU: w.MTU, Addrs: map[string][]IfAddr{"eth0": {ka("2001:db8::1", 64)}}}
	if w4.digest() == w.digest() || w6.digest() == w.digest() {
		t.Error("an address of one family gone does not move the digest")
	}
	if (World{MTU: map[string]int{"eth0": 1500}}).digest() == (World{MTU: map[string]int{"eth0": 1400}}).digest() {
		t.Error("an MTU does not move the digest")
	}
}

// An apply records what it made by name, and every read of the table carries the whole record back, the arp
// table's entry and the names included: without them every op of the next pass is drift, and before this the
// arp table's entry was dropped from each read (A-5530).
func TestAnApplyRecordsWhatItMade(t *testing.T) {
	f, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	f.fakeNft = func(string, []string) (string, error) { return arpListing, nil }
	d := &Desired{World: "w1", Contents: map[string][]nft.Range{}, Out: &nft.Output{
		Counters: []string{"wan_guard_vlan12"},
		Sets:     []nft.Set{{Name: "d_if_vlan12_4", Alias: "=vlan12", Family: 4}},
		ARP:      &nft.ARPQuiet{Macvlans: []string{`"fwv1-4"`}},
	}}
	if err := f.recordApplied(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	raw, err := f.Actual(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rec := raw.(*Actual).Rec
	if rec.Made == nil || !slices.Contains(rec.Made.Counters, "wan_guard_vlan12") || !slices.Contains(rec.Made.Sets, "d_if_vlan12_4") || rec.Made.World != "w1" {
		t.Errorf("what the apply made, as a read carries it: %+v", rec.Made)
	}
	if rec.ARP == nil {
		t.Error("a read of the table drops the arp table's record")
	}
}
