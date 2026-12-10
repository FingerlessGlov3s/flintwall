package netdev

import (
	"slices"
	"strings"
	"testing"
)

// T-LINK-OWN. A removal or a release compares what is under the recorded name with
// what Flintwall recorded. Link planning is address-family neutral, so there is no IPv6 half.
func TestOwnedByComparesKindAndIndex(t *testing.T) {
	rec := OwnedLink{Name: "vlan10", Kind: "vlan", Index: 7, Boot: "b1"}
	cases := []struct {
		name string
		cur  LinkInfo
		boot string
		bad  string // a word the reason must hold; "" is a match
	}{
		{"the same interface", LinkInfo{Name: "vlan10", Kind: "vlan", Index: 7}, "b1", ""},
		{"another kind took the name", LinkInfo{Name: "vlan10", Kind: "bridge", Index: 7}, "b1", "bridge"},
		{"same kind, a different interface", LinkInfo{Name: "vlan10", Kind: "vlan", Index: 9}, "b1", "index 9"},
		{"an index from another boot says nothing", LinkInfo{Name: "vlan10", Kind: "vlan", Index: 9}, "b2", ""},
	}
	for _, c := range cases {
		got := ownedBy(rec, c.cur, c.boot)
		if (c.bad == "") != (got == "") || !strings.Contains(got, c.bad) {
			t.Errorf("%s: reason %q, want one with %q", c.name, got, c.bad)
		}
	}
	// A record from before indexes were kept has neither, so only the kind is compared.
	if got := ownedBy(OwnedLink{Name: "vlan10", Kind: "vlan"}, LinkInfo{Kind: "vlan", Index: 3}, "b1"); got != "" {
		t.Errorf("an old record: %q", got)
	}
	if got := ownedBy(OwnedLink{Name: "vlan10", Kind: "vlan"}, LinkInfo{Kind: "veth", Index: 3}, "b1"); got == "" {
		t.Error("an old record, another kind: not refused")
	}
}

func TestReleaseChangesPutBackWhatTheRowSet(t *testing.T) {
	// The port as found: auto-negotiating, 1G, tso on, ARP on, up.
	found := LinkInfo{Index: 2, Name: "eth0", Kind: "ethernet", Up: true, MTU: 1500, TxQLen: 1000, GSOMax: 65536, GROMax: 65536}
	foundEth := EthInfo{Autoneg: true, AutonegSupported: true, Advertising: []string{"1000baseT/Full", "100baseT/Full"}, SpeedMbps: 1000, Duplex: "full",
		RxPause: "on", TxPause: "on", PauseSupported: true, Features: map[string]string{"tso": "on", "gro": "on"}}
	base := baselineOf(found, &foundEth)

	// A row forced it: 100M, no negotiation, tso off, ARP off, shorter queue, down.
	forced := found
	forced.Up, forced.NoARP, forced.TxQLen = false, true, 100
	forcedEth := foundEth
	forcedEth.Autoneg, forcedEth.SpeedMbps, forcedEth.Advertising = false, 100, nil
	forcedEth.Features = map[string]string{"tso": "off", "gro": "on"}

	var got []string
	for _, c := range releaseChanges(base, forced, &forcedEth) {
		got = append(got, c.Field+"="+c.To)
	}
	want := []string{"arp=false", "tx-queue-len=1000", "auto-negotiation=true", "advertise=1000baseT/Full,100baseT/Full", "tso=on", "disabled=true"}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("changes %v, want %v", got, want)
	}

	// Controls: the port as found needs nothing, and a record from before baselines gets nothing.
	if cs := releaseChanges(base, found, &foundEth); len(cs) != 0 {
		t.Errorf("a port as found: %+v", cs)
	}
	if cs := releaseChanges(nil, forced, &forcedEth); len(cs) != 0 {
		t.Errorf("no baseline: %+v", cs)
	}
	// A baseline of a forced port puts it back forced: speed and duplex, not negotiation.
	slow := foundEth
	slow.Autoneg, slow.SpeedMbps = false, 100
	b2 := baselineOf(found, &slow)
	if b2.Eth.Speed != "100M" || b2.Eth.Autoneg {
		t.Errorf("baseline of a forced port: %+v", b2.Eth)
	}
}
