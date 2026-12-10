package fw

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
)

// The arp table's listing as nft 1.1.6 printed it on a lab VM (`nft -t -s list table arp flintwall`).
const arpListing = `table arp flintwall {
	counter ha-vmac-quiet-arp {
	}

	set ha_vmac_speak {
		type ifname
	}

	chain output {
		type filter hook output priority filter; policy accept;
		oifname "fwv1-4" oifname != @ha_vmac_speak counter name "ha-vmac-quiet-arp" drop comment "implicit:ha-vmac-quiet"
	}
}
`

// The firewall loads, keeps and verifies the arp table's quiet row as it does the inet table's chains
// (A-3110): a full apply, or a kernel without the table, makes it; one as applied is left alone, so its
// speak set keeps what the HA subsystem put there; one changed behind the firewall's back is made again
// and is drift. The control is a config with no virtual MAC: no arp table is made, and one left over is
// taken away.
func TestARPQuietTableIsLoadedAndKept(t *testing.T) {
	out := &nft.Output{ARP: &nft.ARPQuiet{Macvlans: []string{`"fwv1-4"`, `"fwv1-6"`}}}
	d := &Desired{Out: out}
	s := &Firewall{}
	kernel := func() *Actual {
		a := &Actual{Exists: true, Chains: map[string]tableBlock{}, Sets: map[string]tableBlock{}, Counters: map[string]bool{}, Known: map[string][]nft.Range{}}
		readARP(arpListing, a)
		return a
	}
	asApplied := func() *Actual {
		a := kernel()
		a.Rec.ARP = &applied{D: hashText(out.ARPText()), K: a.ARP.Hash}
		return a
	}

	t.Run("the listing", func(t *testing.T) {
		a := kernel()
		if !a.ARPExists || !a.ARPSet || a.ARP.Hash == "" || len(a.ARP.Tags) != 1 || a.ARP.Tags[0] != nft.VMACQuietTag {
			t.Fatalf("the arp listing read as %+v", a)
		}
	})
	t.Run("a full apply makes it", func(t *testing.T) {
		data := s.planData(d, nil)
		if !data.arp || data.arpGone {
			t.Errorf("a full apply leaves the arp table out: %+v", data)
		}
		first, second := arpScripts(data)
		if first != out.ARPDecl() || second != out.ARPRules() {
			t.Errorf("the apply's arp lines: first %q, second %q", first, second)
		}
		if !hasOp(s.Plan(d, nil), "table "+nft.ARPTableRef) {
			t.Error("the plan does not say it loads the arp table")
		}
	})
	t.Run("missing", func(t *testing.T) {
		a := &Actual{Exists: true, Chains: map[string]tableBlock{}, Sets: map[string]tableBlock{}, Counters: map[string]bool{}, Known: map[string][]nft.Range{}}
		if !s.planData(d, a).arp {
			t.Error("a kernel without the arp table: not made")
		}
		if dr := verify(d, a); len(dr) != 1 || dr[0].Object != "table "+nft.ARPTableRef || !dr[0].MustHold {
			t.Errorf("a missing arp table is drift that must hold: %v", dr)
		}
	})
	t.Run("as applied (positive control)", func(t *testing.T) {
		a := asApplied()
		data := s.planData(d, a)
		if data.arp || data.arpGone {
			t.Errorf("an arp table as applied is written again, which would disturb it: %+v", data)
		}
		if first, second := arpScripts(data); first != "" || second != "" {
			t.Errorf("nothing to send, got %q %q", first, second)
		}
		if dr := verify(d, a); len(dr) != 0 {
			t.Errorf("an arp table as applied is drift: %v", dr)
		}
	})
	t.Run("the speak set is gone", func(t *testing.T) {
		a := asApplied()
		a.ARPSet = false
		if !s.planData(d, a).arp {
			t.Error("an arp table without its speak set is not made again")
		}
		if dr := verify(d, a); len(dr) != 1 || !dr[0].MustHold {
			t.Errorf("a missing arp speak set: %v", dr)
		}
	})
	t.Run("changed in the kernel", func(t *testing.T) {
		a := kernel()
		readARP(strings.Replace(arpListing, ` counter name "ha-vmac-quiet-arp" drop`, ` counter name "ha-vmac-quiet-arp" accept`, 1), a)
		a.Rec.ARP = &applied{D: hashText(out.ARPText()), K: kernel().ARP.Hash}
		if !s.planData(d, a).arp {
			t.Error("an arp row changed behind the firewall's back is left")
		}
		if dr := verify(d, a); len(dr) != 1 || dr[0].Object != "table "+nft.ARPTableRef || !dr[0].MustHold {
			t.Errorf("a changed arp row is drift: %v", dr)
		}
	})
	t.Run("the macvlans changed", func(t *testing.T) {
		a := asApplied()
		d2 := &Desired{Out: &nft.Output{ARP: &nft.ARPQuiet{Macvlans: []string{`"fwv2-4"`}}}}
		if !s.planData(d2, a).arp {
			t.Error("a new arp row is not loaded")
		}
	})
	t.Run("control: no virtual MAC", func(t *testing.T) {
		none := &Desired{Out: &nft.Output{}}
		empty := &Actual{Exists: true, Chains: map[string]tableBlock{}, Sets: map[string]tableBlock{}, Counters: map[string]bool{}, Known: map[string][]nft.Range{}}
		data := s.planData(none, empty)
		if data.arp || data.arpGone {
			t.Errorf("no virtual MAC: %+v", data)
		}
		if first, second := arpScripts(data); first != "" || second != "" {
			t.Errorf("no virtual MAC sends %q %q", first, second)
		}
		if dr := verify(none, empty); len(dr) != 0 {
			t.Errorf("no virtual MAC, no arp table, is drift: %v", dr)
		}
		// One left over from a config that had them is taken away.
		left := asApplied()
		data = s.planData(none, left)
		if data.arp || !data.arpGone {
			t.Errorf("a leftover arp table is kept: %+v", data)
		}
		if _, second := arpScripts(data); second != nft.ARPRemove {
			t.Errorf("a leftover arp table: %q", second)
		}
		if dr := verify(none, left); len(dr) != 1 || dr[0].Object != "table "+nft.ARPTableRef {
			t.Errorf("a leftover arp table is drift: %v", dr)
		}
	})
}

func hasOp(ops []recon.Op, object string) bool {
	for _, o := range ops {
		if o.Object == object {
			return true
		}
	}
	return false
}
