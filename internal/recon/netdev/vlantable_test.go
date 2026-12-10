package netdev

import (
	"crypto/sha256"
	"fmt"
	"math/rand"
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// refEntryDiff is the plain, quadratic comparison entryDiff replaced. It is the independent
// result the fast one is held to.
func refEntryDiff(want, got []VLANEntry) (add, del []VLANEntry) {
	for _, w := range want {
		if !slices.Contains(got, w) {
			add = append(add, w)
		}
	}
	for _, g := range got {
		if !slices.Contains(want, g) {
			del = append(del, g)
		}
	}
	return add, del
}

// refMerge is the list scan mergeEntry replaced.
func refMerge(list []VLANEntry, e VLANEntry) []VLANEntry {
	for i := range list {
		if list[i].Port == e.Port && list[i].VID == e.VID {
			list[i].Untagged = list[i].Untagged || e.Untagged
			return list
		}
	}
	return append(list, e)
}

func TestEntryDiffMatchesTheScan(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	mk := func(n int) []VLANEntry {
		out := make([]VLANEntry, n)
		for i := range out {
			out[i] = VLANEntry{Port: fmt.Sprintf("p%d", rng.Intn(4)), VID: 1 + rng.Intn(30), PVID: rng.Intn(5) == 0, Untagged: rng.Intn(3) == 0}
		}
		return out
	}
	for i := 0; i < 300; i++ {
		want, got := mk(rng.Intn(60)), mk(rng.Intn(60)) // duplicates and empty lists included
		wa, wd := refEntryDiff(want, got)
		ga, gd := entryDiff(want, got)
		if !slices.Equal(wa, ga) || !slices.Equal(wd, gd) {
			t.Fatalf("case %d: add %v del %v, want add %v del %v", i, ga, gd, wa, wd)
		}
	}
	// A positive control: the reference does see a difference, so equality above is not two empties.
	if a, _ := refEntryDiff([]VLANEntry{{Port: "p", VID: 1}}, nil); len(a) != 1 {
		t.Fatal("the reference sees no difference where there is one")
	}
}

func TestMergeEntryMatchesTheScan(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	for i := 0; i < 200; i++ {
		var want, got []VLANEntry
		idx := newEntryIndex()
		for j := 0; j < rng.Intn(80); j++ {
			e := VLANEntry{Port: fmt.Sprintf("p%d", rng.Intn(3)), VID: 1 + rng.Intn(12), Untagged: rng.Intn(2) == 0}
			if rng.Intn(6) == 0 { // a pvid row appended without a merge, as Desired does
				e.PVID = true
				want = append(want, e)
				got = idx.add(got, e)
				continue
			}
			want = refMerge(want, e)
			got = idx.merge(got, e)
		}
		if !slices.Equal(want, got) {
			t.Fatalf("case %d: %v, want %v", i, got, want)
		}
	}
}

// TestVLANTableDigest holds Desired and tableDiff to what they gave before the rewrite: a bridge
// with 12 ports, VLANs 1 to 4094 tagged, a second row that makes some of them untagged on
// overlapping ports, and ports with a pvid. The digest was taken from the code before the change.
func TestVLANTableDigest(t *testing.T) {
	const nports = 12
	var tagged, untagged []any
	for i := 0; i < nports; i++ {
		tagged = append(tagged, fmt.Sprintf("eth%d", i+1))
		if i%3 == 0 {
			untagged = append(untagged, fmt.Sprintf("eth%d", i+1))
		}
	}
	tagged = append(tagged, "br0")
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/bridge", row(t, o["/interface/bridge"], "01J0000000000000000000000B", map[string]any{"name": "br0", "vlan-filtering": true}))
		for i := 0; i < nports; i++ {
			f := map[string]any{"interface": fmt.Sprintf("eth%d", i+1), "bridge": "br0"}
			if i%4 == 0 {
				f["frame-types"], f["pvid"] = "admit-all", 100+i
			}
			b.Put("/interface/bridge/port", row(t, o["/interface/bridge/port"], fmt.Sprintf("01J00000000000000000P%05d", i), f))
		}
		b.Put("/interface/bridge/vlan", row(t, o["/interface/bridge/vlan"], "01J0000000000000000000000V", map[string]any{"bridge": "br0", "vlan-ids": []any{"1-4094"}, "tagged": tagged}))
		b.Put("/interface/bridge/vlan", row(t, o["/interface/bridge/vlan"], "01J0000000000000000000000W", map[string]any{"bridge": "br0", "vlan-ids": []any{"90-130", "2000-2100"}, "untagged": untagged}))
	})
	st, err := (&Links{k: &Kernel{}}).Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	d := st.(LinksDesired)
	h := sha256.New()
	fmt.Fprintf(h, "%d\n", len(d.Tables["br0"]))
	for _, en := range d.Tables["br0"] {
		fmt.Fprintf(h, "%+v\n", en)
	}
	a := vlanActual(&d, func(i int) bool { return i%5 != 0 })
	a.Tables["br0"] = append(a.Tables["br0"], VLANEntry{Port: "eth1", VID: 4095, Untagged: true}, VLANEntry{Port: "foreign", VID: 7})
	a.Members["foreign"] = "br0"
	delete(a.Links, "eth5") // a port that is not there yet: its entries are missing, not planned
	add, del, missing := tableDiff(&d, a, "br0", nil)
	for _, l := range [][]VLANEntry{add, del, missing} {
		fmt.Fprintf(h, "list %d\n", len(l))
		for _, en := range l {
			fmt.Fprintf(h, "%+v\n", en)
		}
	}
	got := fmt.Sprintf("%x", h.Sum(nil))
	t.Logf("entries %d, add %d, del %d, missing %d", len(d.Tables["br0"]), len(add), len(del), len(missing))
	if len(add) == 0 || len(del) == 0 {
		t.Fatal("the diff found nothing to add or remove: the digest would hold nothing")
	}
	const want = "79551ac91c844d84536b7bbd7b91b0b71df779c489272f3d3fa51ed022fa32b1"
	if got != want {
		t.Fatalf("digest %s, want %s", got, want)
	}
}
